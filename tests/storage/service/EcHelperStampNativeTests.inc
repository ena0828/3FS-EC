// Included by the native TCP/Rust fixture.
using StampBoundary = StageReplyDropState::StampClock::Boundary;
using StampConditions = StageReplyDropState::StampClock::Conditions;

// A single real ten-hop request. The innermost reply enables the returning
// clock sequence on position zero only. Its predecessor is empty and its own
// two grants remain active throughout, including at both negative boundaries.
void TestEcNativeRepairService::exerciseFinalHandoff(bool direct, bool clocked, uint64_t handoff, bool catchUp) {
  auto value = prepare({0, 11}, kEcIntegrityBlockBytes, 1);
  ASSERT_OK(value);
  auto claims = makeEcHelperClaims(*value->plan, 9, 1, 1000, 3);
  ASSERT_OK(claims);
  auto grant = signEcHelperGrant(*helperKey_, *claims, 1000);
  ASSERT_OK(grant);
  value->helpers[9] = *grant;
  ASSERT_EQ(value->helpers[0].claims.issuedAtSeconds, 1000u);
  ASSERT_EQ(value->helpers[0].claims.expiresAtSeconds, 1100u);
  ASSERT_EQ(value->bindings.sources[0].grant.claims.issuedAtSeconds, 1000u);
  ASSERT_EQ(value->bindings.sources[0].grant.claims.expiresAtSeconds, 1100u);
  std::array<uint64_t, 2> before{};
  if (direct) {
    for (uint8_t t = 0; t < 2; ++t) {
      auto used = committedBytes(value->plan->input().targets[t]);
      ASSERT_OK(used);
      before[t] = *used;
    }
    ASSERT_OK(beginDirect(*value));
  }
  armDirect(*value);
  auto &watch = replyDrop_.stampClock;
  auto ticks = std::make_shared<std::vector<uint64_t>>();
  {
    std::lock_guard lock(watch.mutex);
    watch.operation = value->plan->input().operationId;
    watch.selected = StampBoundary::Final;
    watch.enabled.store(true);
  }
  StorageEcStageAuthorizationTestAccess::clock(components_->storageOperator, [&watch, ticks, handoff, catchUp] {
    using Node = StageReplyDropState::StampClock::Node;
    const auto context = folly::RequestContext::try_get();
    auto *node = context ? dynamic_cast<Node *>(context->getContextData(Node::token())) : nullptr;
    if (!node || node->position >= 10) return uint64_t{1001};
    std::lock_guard lock(watch.mutex);
    if (node->position == 9) return uint64_t{1002};
    if (!watch.observations) return uint64_t{1001};
    if (node->position != 0) return uint64_t{1002};
    // Optionally observe a one-tick activation, then recover to 1002,
    // and only after proof verification step to the selected handoff time.
    const auto i = ticks->size();
    const uint64_t now = catchUp && !i ? 1001 : i == size_t(catchUp) ? 1002 : handoff;
    ticks->push_back(now);
    return now;
  });
  config_.storage().set_require_ec_helper_clock_handshake(clocked);
  const bool live = handoff == 1002;
  auto code = StatusCode::kOK;
  size_t hops = 0;
  if (direct) {
    auto wire = directRequest(*value);
    ASSERT_OK(wire);
    bool sent = false;
    if (clocked) {
      wire->version = kEcHelperClockedDirectVersion;
      wire->deadlineUnixMillis = 0;
    }
    auto result = clocked ? blockingWait(client_->executeClockedEcHelperDirect(*wire, control(), sent))
                          : blockingWait(client_->executeEcHelperDirect(*wire, control()));
    if (clocked) EXPECT_TRUE(sent);
    code = result ? StatusCode::kOK : result.error().code();
    if (result) {
      EXPECT_TRUE(verifyEcHelperDirectResult(*helperKey_, *value->plan, *wire, *result, 1002));
      EXPECT_EQ(bool(verifyEcHelperDirectResult(*helperKey_, *value->plan, *wire, *result, handoff)), live);
      EXPECT_EQ(result->appendedTargetMask, 3u);
    }
    hops = clocked ? clockDirects_.load() : directTrace().entered;
  } else {
    auto wire = request(*value);
    if (clocked) wire.deadlineUnixMillis = 0;
    auto result = clocked ? blockingWait(client_->executeClockedEcHelper(std::move(wire), control()))
                          : blockingWait(client_->executeEcHelper(std::move(wire), control()));
    code = result ? StatusCode::kOK : result.error().code();
    if (result) {
      EXPECT_TRUE(verifyEcHelperFinal(*helperKey_, *value->plan, *result, 1002, clocked));
      EXPECT_EQ(bool(verifyEcHelperFinal(*helperKey_, *value->plan, *result, handoff, clocked)), live);
      EXPECT_EQ(result->packet.outputs[0].data, value->data.shards[0]);
      EXPECT_EQ(result->packet.outputs[1].data, value->data.shards[11]);
    }
    hops = clocked ? clockReturns_.load() : helperDispatches_.load();
  }

  const auto trace = directTrace();
  RecordProperty("business_status", code);
  RecordProperty("helper_calls", static_cast<int>(hops));
  RecordProperty("successful_appends", static_cast<int>(trace.appends.size()));
  EXPECT_EQ(hops, 10u);
  {
    std::lock_guard lock(watch.mutex);
    watch.enabled.store(false);
    EXPECT_EQ(watch.observations, 1u);
    EXPECT_EQ(watch.issued, 1002u);
    EXPECT_EQ(watch.expires, 1003u);
    const std::vector<uint64_t> expected = catchUp ? std::vector<uint64_t>{1001, 1002, handoff}
                                                    : std::vector<uint64_t>{1002, handoff};
    EXPECT_EQ(*ticks, expected);
    RecordProperty("handoff_samples", static_cast<int>(ticks->size()));
    if (!ticks->empty()) RecordProperty("final_tick", static_cast<int>(ticks->back()));
  }
  EXPECT_EQ(code, live ? StatusCode::kOK : direct ? StorageCode::kEcSealOutcomeUnknown
                                                  : StatusCode::kAuthenticationFail);
  if (!direct) {
    EXPECT_TRUE(trace.appendAttempts.empty());
    return;
  }
  // A rejected handoff cannot undo either already acknowledged target write.
  // Release the actual Engine, reopen its original directory, and reconcile
  // the same two allocations. Seal and repeat-read must not add an Append.
  ASSERT_EQ(trace.appendAttempts.size(), 2u);
  ASSERT_EQ(trace.appends, trace.appendAttempts);
  ASSERT_NO_FATAL_FAILURE(reopenStorage());
  for (uint8_t t = 0; t < 2; ++t) {
    const auto &fixed = value->bindings.targets[t];
    ASSERT_EQ(trace.appends[t].first, fixed.request.targetId);
    ASSERT_EQ(trace.appends[t].second, 0u);
    auto state = blockingWait(client_->queryEcStageV2Controlled({fixed.request, fixed.grant}, control()));
    ASSERT_OK(state);
    ASSERT_OK(validateEcStageStateV2(*state, fixed.request, fixed.grant.claims));
    ASSERT_EQ(state->state, 1u);
    ASSERT_EQ(state->revision, 3u);
    ASSERT_EQ(state->prefixBytes, kEcIntegrityBlockBytes);
    ASSERT_TRUE(state->needsReconcile);
    ASSERT_FALSE(state->pendingBlock);
    auto confirmed = blockingWait(client_->reconcileEcStageV2Controlled({fixed.request, fixed.grant}, control()));
    ASSERT_OK(confirmed);
    ASSERT_OK(validateEcStageStateV2(*confirmed, fixed.request, fixed.grant.claims));
    ASSERT_EQ(confirmed->state, state->state);
    ASSERT_EQ(confirmed->revision, state->revision);
    ASSERT_EQ(confirmed->prefixBytes, state->prefixBytes);
    ASSERT_FALSE(confirmed->pendingBlock || confirmed->needsReconcile);
  }
  ASSERT_NO_FATAL_FAILURE(expectDirectSealedBytes(*value));
  ASSERT_EQ(directTrace().appendAttempts, trace.appendAttempts);
  for (uint8_t t = 0; t < 2; ++t) {
    auto used = committedBytes(value->plan->input().targets[t]);
    ASSERT_OK(used);
    EXPECT_EQ(*used, before[t] + kEcIntegrityBlockBytes);
  }
  RecordProperty("reopened_and_checked", 2);
}

TEST_F(TestEcNativeRepairService, ClockedReturnFinalHandoffStable) {
  exerciseFinalHandoff(false, true, 1002);
}
TEST_F(TestEcNativeRepairService, ClockedDirectFinalHandoffStable) {
  exerciseFinalHandoff(true, true, 1002);
}
TEST_F(TestEcNativeRepairService, ClockedReturnFinalHandoffRollback) {
  exerciseFinalHandoff(false, true, 1001);
}
TEST_F(TestEcNativeRepairService, ClockedDirectFinalHandoffRollback) {
  exerciseFinalHandoff(true, true, 1001);
}
TEST_F(TestEcNativeRepairService, ClockedReturnFinalHandoffRollbackAfterActivation) {
  exerciseFinalHandoff(false, true, 1000, true);
}
TEST_F(TestEcNativeRepairService, ClockedDirectFinalHandoffRollbackAfterActivation) {
  exerciseFinalHandoff(true, true, 1000, true);
}
TEST_F(TestEcNativeRepairService, ClockedReturnFinalHandoffExpiry) {
  exerciseFinalHandoff(false, true, 1003);
}
TEST_F(TestEcNativeRepairService, ClockedDirectFinalHandoffExpiry) {
  exerciseFinalHandoff(true, true, 1003);
}
TEST_F(TestEcNativeRepairService, LegacyReturnFinalHandoffRollback) {
  exerciseFinalHandoff(false, false, 1001);
}
TEST_F(TestEcNativeRepairService, LegacyDirectFinalHandoffRollback) {
  exerciseFinalHandoff(true, false, 1001);
}

void TestEcNativeRepairService::exerciseStampBoundary(StampBoundary boundary, bool direct, bool clocked,
                                                      StampConditions conditions) {
  auto value = prepare({0, 11}, 257, 1);
  ASSERT_OK(value);
  const bool signerRollback = conditions == StampConditions::SignerRollback;
  if (signerRollback) {
    ASSERT_EQ(value->helpers[0].claims.issuedAtSeconds, 1000u);
    ASSERT_EQ(value->bindings.sources[0].grant.claims.issuedAtSeconds, 1000u);
  }
  if (direct) {
    ASSERT_OK(beginDirect(*value));
  }
  armDirect(*value);
  auto &watch = replyDrop_.stampClock;
  {
    std::lock_guard lock(watch.mutex);
    watch.operation = value->plan->input().operationId;
    watch.selected = boundary;
    watch.frozen = conditions == StampConditions::Frozen || conditions == StampConditions::ShortDeadline;
    watch.rollbackOnWorker = conditions == StampConditions::WorkerRollback;
    watch.rollbackAtStamp = signerRollback;
    if (conditions == StampConditions::ShortCatchUp) watch.untilTick = std::chrono::milliseconds(100);
    watch.enabled.store(true, std::memory_order_relaxed);
  }
  auto &op = components_->storageOperator;
  // A client deadline can expire before the remote handler returns. Both
  // references outlive the server join in TearDown; leave this clock installed.
  StorageEcStageAuthorizationTestAccess::clock(op, [&watch, &op] {
    return watch.now(StorageEcStageAuthorizationTestAccess::onUpdateWorker(op));
  });
  config_.storage().set_require_ec_helper_clock_handshake(clocked);
  auto code = StatusCode::kOK;
  uint64_t finalIssued = 0;
  size_t hops = 0;
  const auto requestControl = [&] {
    auto ctl = control();
    if (conditions == StampConditions::ShortDeadline || conditions == StampConditions::ShortCatchUp)
      ctl.deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(950);
    return ctl;
  };
  if (direct) {
    auto wire = directRequest(*value);
    ASSERT_OK(wire);
    bool dispatched = false;
    if (clocked) {
      wire->version = kEcHelperClockedDirectVersion;
      wire->deadlineUnixMillis = 0;
    }
    auto result = clocked ? blockingWait(client_->executeClockedEcHelperDirect(*wire, requestControl(), dispatched))
                          : blockingWait(client_->executeEcHelperDirect(*wire, requestControl()));
    if (clocked) {
      EXPECT_TRUE(dispatched);
    }
    code = result ? StatusCode::kOK : result.error().code();
    if (result) {
      finalIssued = result->finalStamp.issuedAtSeconds;
      EXPECT_EQ(result->appendedTargetMask, 3);
      EXPECT_TRUE(verifyEcHelperDirectResult(*helperKey_, *value->plan, *wire, *result, 1002));
    }
    hops = clocked ? clockDirects_.load() : directTrace().entered;
  } else {
    auto wire = request(*value);
    if (clocked) wire.deadlineUnixMillis = 0;
    auto result = clocked ? blockingWait(client_->executeClockedEcHelper(std::move(wire), requestControl()))
                          : blockingWait(client_->executeEcHelper(std::move(wire), requestControl()));
    code = result ? StatusCode::kOK : result.error().code();
    if (result) {
      finalIssued = result->finalStamp.issuedAtSeconds;
      EXPECT_TRUE(verifyEcHelperFinal(*helperKey_, *value->plan, *result, 1002, clocked));
      EXPECT_EQ(result->packet.outputs[0].data, value->data.shards[0]);
      EXPECT_EQ(result->packet.outputs[1].data, value->data.shards[11]);
    }
    hops = clocked ? clockReturns_.load() : helperDispatches_.load();
  }
  const auto trace = directTrace();
  const bool catchUp = conditions == StampConditions::CatchUp || conditions == StampConditions::ShortCatchUp;
  RecordProperty("business_status", code);
  RecordProperty("helper_calls", static_cast<int>(hops));
  RecordProperty("successful_appends", static_cast<int>(trace.appends.size()));
  if (signerRollback) {
    std::lock_guard lock(watch.mutex);
    RecordProperty("hop1_incoming_issued", static_cast<int>(watch.incomingIssued[1]));
    RecordProperty("post_read_samples", static_cast<int>(watch.firstHopSamplesAfterRead));
    EXPECT_EQ(watch.regressions, 1u);
    EXPECT_EQ(watch.sourceChecks[0], 1u);
    EXPECT_EQ(watch.firstHopSamplesAfterRead, 3u);
    EXPECT_EQ(watch.incomingIssued[1], 0u);
    EXPECT_EQ(hops, 1u);
    EXPECT_TRUE(trace.appendAttempts.empty());
    EXPECT_EQ(code, direct ? StorageCode::kEcSealOutcomeUnknown : StatusCode::kAuthenticationFail);
    return;
  }
  {
    std::lock_guard lock(watch.mutex);
    EXPECT_EQ(watch.observations, 1u);
    EXPECT_EQ(watch.issued, 1002u);
    // Actual authenticated RPCs show that all predecessors arriving at the
    // faster signer were issued on 1001. In particular position 8's own
    // predecessor was live before it receives a newly issued final proof.
    const size_t signer = boundary == StampBoundary::Predecessor ? 3 : 9;
    for (size_t pos = 1; pos <= signer; ++pos) EXPECT_EQ(watch.incomingIssued[pos], 1001u) << pos;
    RecordProperty("signer_incoming_issued", static_cast<int>(watch.incomingIssued[signer]));
    RecordProperty("observed_proof_issued", static_cast<int>(watch.issued));
    RecordProperty("node_clock_regressions", static_cast<int>(watch.regressions));
    const bool rollback = conditions == StampConditions::WorkerRollback;
    EXPECT_EQ(watch.regressions, rollback ? 1u : 0u);
    if (clocked && (catchUp || rollback)) {
      const size_t reads = rollback ? 5 : 10;
      for (size_t pos = 0; pos < watch.sourceChecks.size(); ++pos)
        EXPECT_EQ(watch.sourceChecks[pos], pos < reads ? 1u : 0u) << pos;
      EXPECT_GT(watch.caughtUpSamples, 0u);
    }
    const size_t receiver = boundary == StampBoundary::Predecessor ? 4 : 8;
    RecordProperty("receiver_worker_checks", static_cast<int>(watch.sourceChecks[receiver]));
    if (boundary == StampBoundary::Final) {
      RecordProperty("returning_verifier_incoming_issued", static_cast<int>(watch.incomingIssued[8]));
    }
    EXPECT_GT(watch.earlySamples, 0u);
    RecordProperty("slow_samples", static_cast<int>(watch.earlySamples));
    RecordProperty("caught_up_samples", static_cast<int>(watch.caughtUpSamples));
    RecordProperty("scheduled_tick_ms", watch.frozen ? -1 : static_cast<int>(watch.untilTick.count()));
    if (watch.firstCaughtUp && watch.firstSample)
      RecordProperty("observed_tick_us", static_cast<int>(std::chrono::duration_cast<std::chrono::microseconds>(
          *watch.firstCaughtUp - *watch.firstSample).count()));
    if (conditions == StampConditions::ShortDeadline || conditions == StampConditions::ShortCatchUp) {
      RecordProperty("receiver_budget_us", static_cast<int>(watch.receiverBudgetMicros));
      EXPECT_GT(watch.receiverBudgetMicros, 0u);
      EXPECT_LT(watch.receiverBudgetMicros, 1'000'000u);
    }
  }
  // Even when the previous implementation loses the small final response,
  // inspect the *original* two physical allocations and verify their contents.
  if (direct && (boundary == StampBoundary::Final || code == StatusCode::kOK)) {
    ASSERT_EQ(trace.appendAttempts.size(), 2u);
    ASSERT_EQ(trace.appends, trace.appendAttempts);
    EXPECT_NE(trace.appends[0].first, trace.appends[1].first);
    EXPECT_EQ(trace.appends[0].second, 0u);
    EXPECT_EQ(trace.appends[1].second, 0u);
    ASSERT_NO_FATAL_FAILURE(expectDirectSealedBytes(*value));
  } else {
    EXPECT_TRUE(trace.appendAttempts.empty());
  }
  if (clocked && catchUp) {
    EXPECT_EQ(code, StatusCode::kOK);
    EXPECT_EQ(finalIssued, 1002u);
    EXPECT_EQ(hops, 10u);
  } else {
    const auto expected = conditions == StampConditions::ShortDeadline ? StorageClientCode::kTimeout
                                                                        : StatusCode::kAuthenticationFail;
    EXPECT_EQ(code, direct ? StorageCode::kEcSealOutcomeUnknown : expected);
    EXPECT_EQ(hops, boundary == StampBoundary::Final ? 10u : 5u);
  }
}

TEST_F(TestEcNativeRepairService, ClockedReturnAcceptsPredecessorAfterReceiverTick) {
  exerciseStampBoundary(StampBoundary::Predecessor, false, true);
}

TEST_F(TestEcNativeRepairService, ClockedReturnRejectsReceiverRollbackOnUpdateWorker) {
  exerciseStampBoundary(StampBoundary::Predecessor, false, true, StampConditions::WorkerRollback);
}

TEST_F(TestEcNativeRepairService, ClockedDirectRejectsReceiverRollbackOnUpdateWorker) {
  exerciseStampBoundary(StampBoundary::Predecessor, true, true, StampConditions::WorkerRollback);
}

TEST_F(TestEcNativeRepairService, ClockedReturnRejectsRollbackAtFirstStamp) {
  exerciseStampBoundary(StampBoundary::Predecessor, false, true, StampConditions::SignerRollback);
}

TEST_F(TestEcNativeRepairService, ClockedDirectRejectsRollbackAtFirstStamp) {
  exerciseStampBoundary(StampBoundary::Predecessor, true, true, StampConditions::SignerRollback);
}

TEST_F(TestEcNativeRepairService, ClockedReturnAcceptsFinalAfterReceiverTick) {
  exerciseStampBoundary(StampBoundary::Final, false, true);
}

TEST_F(TestEcNativeRepairService, ClockedDirectAcceptsPredecessorAfterReceiverTick) {
  exerciseStampBoundary(StampBoundary::Predecessor, true, true);
}

TEST_F(TestEcNativeRepairService, ClockedDirectAcceptsFinalAfterBothTargetsAppend) {
  exerciseStampBoundary(StampBoundary::Final, true, true);
}

TEST_F(TestEcNativeRepairService, ClockedDirectFrozenFinalKeepsOriginalAppendsUnknown) {
  exerciseStampBoundary(StampBoundary::Final, true, true, StampConditions::Frozen);
}

TEST_F(TestEcNativeRepairService, ClockedReturnShortDeadlineStopsAtPredecessor) {
  exerciseStampBoundary(StampBoundary::Predecessor, false, true, StampConditions::ShortDeadline);
}

TEST_F(TestEcNativeRepairService, ClockedDirectShortDeadlineKeepsFinalAppendsUnknown) {
  exerciseStampBoundary(StampBoundary::Final, true, true, StampConditions::ShortDeadline);
}

TEST_F(TestEcNativeRepairService, ClockedReturnShortBudgetObservesPredecessorInTime) {
  exerciseStampBoundary(StampBoundary::Predecessor, false, true, StampConditions::ShortCatchUp);
}

TEST_F(TestEcNativeRepairService, ClockedDirectShortBudgetObservesFinalWithoutAnotherAppend) {
  exerciseStampBoundary(StampBoundary::Final, true, true, StampConditions::ShortCatchUp);
}

TEST_F(TestEcNativeRepairService, LegacyReturnStillRejectsAnAdjacentPredecessor) {
  exerciseStampBoundary(StampBoundary::Predecessor, false, false);
}

TEST_F(TestEcNativeRepairService, LegacyDirectAdjacentFinalKeepsOriginalAppendsUnknown) {
  exerciseStampBoundary(StampBoundary::Final, true, false);
}

TEST_F(TestEcNativeRepairService, ClockedReturnRechecksAcceptedPredecessorAfterNextPrepare) {
  auto value = prepare({0, 11}, 257, 1);
  ASSERT_OK(value);
  auto wire = request(*value);
  wire.deadlineUnixMillis = 0;
  // Position 3 legitimately holds a shorter grant. Its stamped result at
  // position 4 expires at 1003, while position 4's own grant is still live.
  auto claims = makeEcHelperClaims(*value->plan, 3, 1, 1000, 3);
  ASSERT_OK(claims);
  auto grant = signEcHelperGrant(*helperKey_, *claims, 1000);
  ASSERT_OK(grant);
  wire.helpers[3] = *grant;
  auto &watch = replyDrop_.stampClock;
  {
    std::lock_guard lock(watch.mutex);
    watch.operation = value->plan->input().operationId;
    watch.enabled.store(true, std::memory_order_relaxed);
  }
  struct Clock {
    std::atomic<uint64_t> now{1002};
    std::atomic<unsigned> confirmations{0};
  };
  auto clock = std::make_shared<Clock>();
  {
    std::lock_guard lock(replyDrop_.mutex);
    replyDrop_.observeConfirmedClock = [clock, digest = value->plan->digest()](const EcHelperClockBinding &b) {
      if (b.planDigest == digest && b.mode == kEcHelperClockReturn && b.block == 0 && b.position == 5) {
        ++clock->confirmations;
        clock->now.store(1003);
      }
    };
  }
  StorageEcStageAuthorizationTestAccess::clock(components_->storageOperator, [clock] { return clock->now.load(); });
  config_.storage().set_require_ec_helper_clock_handshake(true);
  auto result = blockingWait(client_->executeClockedEcHelper(std::move(wire), control()));
  RecordProperty("helper_calls", static_cast<int>(clockReturns_.load()));
  RecordProperty("next_prepare_receipts", static_cast<int>(clock->confirmations.load()));
  ASSERT_ERROR(result, StatusCode::kAuthenticationFail);
  EXPECT_GT(clock->confirmations.load(), 0u);
  EXPECT_EQ(clockReturns_.load(), 5u);
  std::lock_guard lock(watch.mutex);
  EXPECT_EQ(watch.observations, 1u);
  EXPECT_EQ(watch.issued, 1002u);
  EXPECT_EQ(watch.expires, 1003u);
}
