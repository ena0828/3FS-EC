// Included in the real TCP/Rust Engine fixture. No transport or disk result is
// synthesized; faults wrap actual handlers, replies or a matched data syscall.
TEST_F(TestEcNativeRepairService, HelperDirectPendingWriteEioReopensAndReplaysSameAllocation) {
  namespace fault = hf3fs::test::ec_pending;
  constexpr uint32_t blockBytes = kEcIntegrityBlockBytes;
  SCOPE_EXIT { fault::reset(); };
  auto value = prepare({0, 11}, 2 * blockBytes, 2);
  ASSERT_OK(value);
  ASSERT_OK(beginDirect(*value));
  armDirect(*value);
  std::array<uint64_t, 2> initialUsed{};
  for (uint8_t i = 0; i != 2; ++i) {
    auto used = committedBytes(value->plan->input().targets[i]);
    ASSERT_OK(used);
    initialUsed[i] = *used;
  }
  const auto firstBytes = repair_test::blockBytes(value->data, value->plan->input().targets[1], 0);
  const auto pendingBytes = repair_test::blockBytes(value->data, value->plan->input().targets[1], 1);
  const auto classDirectory = std::filesystem::canonical(directory_.path().string()) / "engine-ec-v2" / "128KiB";

  // Only target one is written while capturing: equal bytes on target zero
  // cannot select a different allocation. Both writes still come from the
  // real last helper's reconstruction and authenticated Append RPC.
  fault::captureNext(classDirectory, firstBytes);
  auto first = directRequest(*value, 0, 2);
  ASSERT_OK(first);
  ASSERT_OK(blockingWait(client_->executeEcHelperDirect(*first, control())));
  ASSERT_TRUE(replyDrop_.waitDirect([](const auto &t) { return t.entered == t.finished; }));
  const auto captured = fault::observation();
  ASSERT_EQ(captured.captures, 1);
  ASSERT_EQ(captured.failures, 0);
  ASSERT_EQ(captured.interceptionErrors, 0);
  auto other = directRequest(*value, 0, 1);
  ASSERT_OK(other);
  ASSERT_OK(blockingWait(client_->executeEcHelperDirect(*other, control())));
  ASSERT_TRUE(replyDrop_.waitDirect([](const auto &t) { return t.entered == t.finished; }));
  for (const auto &fixed : value->bindings.targets) {
    auto state = blockingWait(client_->queryEcStageV2Controlled({fixed.request, fixed.grant}, control()));
    ASSERT_OK(state);
    ASSERT_EQ(state->prefixBytes, blockBytes);
    ASSERT_FALSE(state->pendingBlock);
    ASSERT_FALSE(state->needsReconcile);
  }
  fault::failNext(captured, blockBytes, pendingBytes);
  auto both = directRequest(*value, 1);
  ASSERT_OK(both);
  ASSERT_ERROR(blockingWait(client_->executeEcHelperDirect(*both, control())), StorageCode::kEcSealOutcomeUnknown);
  ASSERT_TRUE(replyDrop_.waitDirect([](const auto &t) { return t.entered == t.finished; }));
  const auto failed = fault::observation();
  ASSERT_EQ(failed.captures, 1);
  ASSERT_EQ(failed.failures, 1);
  ASSERT_EQ(failed.interceptionErrors, 0);
  ASSERT_EQ(failed.device, captured.device);
  ASSERT_EQ(failed.inode, captured.inode);
  ASSERT_EQ(failed.offset, captured.offset + blockBytes);
  ASSERT_EQ(directTrace().appends.size(), 3);  // Target zero's second block completed before the EIO.
  ASSERT_EQ(directTrace().appendAttempts.size(), 4);
  std::array<EcStageStateV2, 2> reconciled{};
  for (uint8_t i = 0; i != 2; ++i) {
    const auto &fixed = value->bindings.targets[i];
    auto state = blockingWait(client_->queryEcStageV2Controlled({fixed.request, fixed.grant}, control()));
    ASSERT_OK(state);
    ASSERT_OK(validateEcStageStateV2(*state, fixed.request, fixed.grant.claims));
    EXPECT_EQ(state->state, 1);
    EXPECT_EQ(state->prefixBytes, i == 0 ? 2 * blockBytes : blockBytes);
    EXPECT_EQ(state->pendingBlock, i == 1);
    if (i == 1) ASSERT_TRUE(state->needsReconcile);
    auto barrier = blockingWait(client_->reconcileEcStageV2Controlled({fixed.request, fixed.grant}, control()));
    ASSERT_OK(barrier);
    ASSERT_FALSE(barrier->needsReconcile);
    ASSERT_EQ(barrier->pendingBlock, i == 1);
    ASSERT_EQ(barrier->prefixBytes, state->prefixBytes);
    ASSERT_EQ(barrier->revision, state->revision);
    reconciled[i] = *barrier;
    auto used = committedBytes(value->plan->input().targets[i]);
    ASSERT_OK(used);
    EXPECT_EQ(*used, initialUsed[i]);  // Neither unsealed stage can count as committed data.
  }

  // Only scalar observations and immutable request identities cross this
  // boundary. No Engine/target/fd lease survives the actual stop/join/reopen.
  fault::reset();
  ASSERT_NO_FATAL_FAILURE(reopenStorage());
  for (uint8_t i = 0; i != 2; ++i) {
    const auto &fixed = value->bindings.targets[i];
    auto state = blockingWait(client_->queryEcStageV2Controlled({fixed.request, fixed.grant}, control()));
    ASSERT_OK(state);
    ASSERT_OK(validateEcStageStateV2(*state, fixed.request, fixed.grant.claims));
    ASSERT_EQ(state->state, 1);
    ASSERT_TRUE(state->needsReconcile);
    EXPECT_EQ(state->pendingBlock, i == 1);
    EXPECT_EQ(state->prefixBytes, reconciled[i].prefixBytes);
    EXPECT_EQ(state->revision, reconciled[i].revision);
    auto barrier = blockingWait(client_->reconcileEcStageV2Controlled({fixed.request, fixed.grant}, control()));
    ASSERT_OK(barrier);
    ASSERT_FALSE(barrier->needsReconcile);
    ASSERT_EQ(barrier->pendingBlock, i == 1);
    ASSERT_EQ(barrier->prefixBytes, reconciled[i].prefixBytes);
  }
  fault::captureNext(classDirectory, pendingBytes);
  auto replay = directRequest(*value, 1);
  ASSERT_OK(replay);
  ASSERT_OK(blockingWait(client_->executeEcHelperDirect(*replay, control())));
  ASSERT_TRUE(replyDrop_.waitDirect([](const auto &t) { return t.entered == t.finished; }));
  const auto resumed = fault::observation();
  ASSERT_EQ(resumed.captures, 1);
  ASSERT_EQ(resumed.failures, 0);
  ASSERT_EQ(resumed.interceptionErrors, 0);
  EXPECT_EQ(resumed.device, captured.device);
  EXPECT_EQ(resumed.inode, captured.inode);
  EXPECT_EQ(resumed.offset, captured.offset + blockBytes);
  EXPECT_EQ(directTrace().appends.size(), 5);  // The already-complete target still receives real duplicate Append.
  EXPECT_EQ(directTrace().appendAttempts.size(), 6);
  ASSERT_NO_FATAL_FAILURE(expectDirectSealedBytes(*value));
  for (uint8_t i = 0; i != 2; ++i) {
    auto used = committedBytes(value->plan->input().targets[i]);
    ASSERT_OK(used);
    EXPECT_EQ(*used, initialUsed[i] + 2 * blockBytes);
  }
  RecordProperty("coverage", "Storage50 direct reconstruction; real target-one pending pwrite EIO after target-zero "
                             "success; original allocation dev/ino/offset after orderly Engine reopen; real duplicate "
                             "Append/Seal/readback; not Meta publication or power-failure recovery");
}

TEST_F(TestEcNativeRepairService, HelperDirectGlobalBudgetSaturationKeepsControlResponsive) {
  ASSERT_NO_FATAL_FAILURE(checkHelperDispatch(true));
}

TEST_F(TestEcNativeRepairService, HelperDispatchLeavesDefaultCapacityForScopeDrain) {
  DynamicCoroutinesPool::Config defaults;
  dispatchSlots_ = defaults.coroutines_num();
  ASSERT_EQ(dispatchSlots_, 64);
  config_.coroutines_pool_default().set_coroutines_num(dispatchSlots_);
  ASSERT_NO_FATAL_FAILURE(checkHelperDispatch(false));
}

void TestEcNativeRepairService::checkHelperDispatch(bool fillBudget) {
  // Enable the real control executor. Reopen before starting
  // requests so its key/authority and system clock are initialized normally;
  // the fixture's later data/helper clock=1000 does not replace that clock.
  const auto controlPath = traces_.path() / "direct-budget-control.key";
  std::array<uint8_t, 32> controlBytes{};
  for (size_t i = 0; i != controlBytes.size(); ++i) controlBytes[i] = uint8_t(i + 151);
  const int fd = ::open(controlPath.c_str(), O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
  ASSERT_GE(fd, 0);
  const auto written = ::write(fd, controlBytes.data(), controlBytes.size());
  const auto closed = ::close(fd);
  ASSERT_EQ(written, ssize_t(controlBytes.size()));
  ASSERT_EQ(closed, 0);
  auto key = EcScopeControlKey::loadFile(std::filesystem::path(controlPath.string()));
  ASSERT_OK(key);
  const auto authority = Uuid::random();
  config_.storage().set_enable_ec_scope_control(true);
  config_.storage().set_ec_scope_control_key_file(controlPath);
  config_.storage().set_ec_scope_control_authority(fmt::to_string(authority));
  ASSERT_NO_FATAL_FAILURE(reopenStorage());
  ASSERT_EQ(config_.coroutines_pool_default().coroutines_num(), fillBudget ? 128 : 64);
  const size_t heldPlans = fillBudget ? 16 : 8;
  std::vector<Case> values;
  values.reserve(heldPlans + 1);
  auto hold = std::make_shared<StageReplyDropState::DirectBudgetHold>();
  hold->barrierPosition = fillBudget ? 4 : 7;
  // Prepare the extra plan before saturation as well. Every plan has
  // independent real source stages and operation scopes; no admission token
  // or private semaphore is synthesized to fill the budget.
  for (size_t i = 0; i != heldPlans + 1; ++i) {
    auto value = prepare({0}, 31, 1);
    ASSERT_OK(value);
    ASSERT_OK(beginDirect(*value));
    for (const auto &existing : values)
      ASSERT_NE(existing.plan->input().operationId, value->plan->input().operationId);
    if (i != heldPlans) ASSERT_TRUE(hold->allowed.insert(value->plan->digest()).second);
    values.push_back(std::move(*value));
  }
  ASSERT_EQ(hold->allowed.size(), heldPlans);
  ASSERT_FALSE(hold->allowed.contains(values.back().plan->digest()));
  {
    std::lock_guard lock(replyDrop_.mutex);
    replyDrop_.directBudget = hold;
  }
  std::vector<std::future<Result<EcHelperDirectHopResult>>> calls;
  calls.reserve(heldPlans);
  SCOPE_EXIT {
    hold->unblock();
    for (auto &call : calls) if (call.valid()) call.wait();
    // A timed-out client does not prove remote completion. The shared tracker
    // remains in the service fixture through its normal stop/join teardown.
  };
  for (size_t i = 0; i != heldPlans; ++i) {
    auto wire = directRequest(values[i]);
    ASSERT_OK(wire);
    wire->deadlineUnixMillis =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
            .count() + 30000;
    calls.push_back(std::async(std::launch::async, [this, request = std::move(*wire)]() mutable {
      auto ctl = control();
      ctl.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(40);
      return blockingWait(client_->executeEcHelperDirect(std::move(request), ctl));
    }));
    // Reach a real downstream TCP handler before starting the next
    // chain. This keeps the two data permits out of the experiment.
    ASSERT_TRUE(hold->waitFor([expected = i + 1](const auto &state) { return state.held == expected; }));
  }
  ASSERT_TRUE(hold->waitFor([heldPlans](const auto &state) { return state.held == heldPlans; }));
  const auto expectHeld = [&] {
    const auto snapshot = hold->snapshot();
    ASSERT_EQ(snapshot.held, heldPlans);
    ASSERT_EQ(snapshot.duplicateAtBarrier, 0);
    ASSERT_EQ(snapshot.entered, fillBudget ? 80 : 64);
    ASSERT_EQ(snapshot.finished, 0);
    for (auto &call : calls) ASSERT_EQ(call.wait_for(std::chrono::seconds(0)), std::future_status::timeout);
  };
  ASSERT_NO_FATAL_FAILURE(expectHeld());
  net::UserRequestOptions options;
  options.timeout = 2_s;
  options.sendRetryTimes = 0;
  if (fillBudget) {
    auto extra = directRequest(values.back());
    ASSERT_OK(extra);
    auto rejected = blockingWait(messenger_->executeEcHelperDirect(address_, *extra, &options));
    ASSERT_OK(rejected);
    ASSERT_ERROR(rejected->result, StorageClientCode::kResourceBusy);
    ASSERT_NO_FATAL_FAILURE(expectHeld());
  }

  const auto &plan = values.front().plan->input();
  const auto &source = plan.sources[0];
  EcScopeControlClaims claims;
  claims.clusterAuthority = authority;
  claims.nodeId = source.endpoint.nodeId;
  claims.chainId = source.endpoint.chainId;
  claims.targetId = source.endpoint.targetId;
  claims.engineUuid = source.endpoint.engineUuid;
  claims.targetIncarnation = source.endpoint.targetIncarnation;
  claims.object = source.identity.object;
  claims.scopeKind = EcGrantScope::WriteOperation;
  claims.scopeId = plan.operationId;
  claims.ownerUid = plan.ownerUid;
  claims.clientNamespace = plan.clientNamespace;
  claims.revocationId = Uuid::random();
  claims.nonce = Uuid::random();
  claims.endpointSetDigest = values.front().plan->endpointSetDigest();
  claims.issuedAtSeconds =
      std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
  claims.expiresAtSeconds = claims.issuedAtSeconds + 120;
  auto revoke = signEcScopeControl(**key, claims, claims.issuedAtSeconds);
  ASSERT_OK(revoke);
  auto pending = blockingWait(messenger_->revokeEcScope(address_, *revoke, &options));
  ASSERT_OK(pending);
  ASSERT_OK(pending->result);
  ASSERT_OK(verifyEcScopeControlAck(**key, *pending->result, *revoke));
  EXPECT_EQ(pending->result->claims.state, EcScopeControlState::Pending);
  EXPECT_TRUE(pending->result->claims.durable);
  EXPECT_GE(pending->result->claims.inflight, 1u);
  ASSERT_NO_FATAL_FAILURE(expectHeld());
  claims.action = EcScopeControlAction::Query;
  claims.nonce = Uuid::random();
  auto query = signEcScopeControl(**key, claims, claims.issuedAtSeconds);
  ASSERT_OK(query);
  auto stillPending = blockingWait(messenger_->queryEcScopeDrain(address_, *query, &options));
  ASSERT_OK(stillPending);
  ASSERT_OK(stillPending->result);
  ASSERT_OK(verifyEcScopeControlAck(**key, *stillPending->result, *query));
  EXPECT_EQ(stillPending->result->claims.state, EcScopeControlState::Pending);
  EXPECT_TRUE(stillPending->result->claims.durable);
  EXPECT_GE(stillPending->result->claims.inflight, 1u);
  ASSERT_NO_FATAL_FAILURE(expectHeld());

  hold->unblock();
  for (size_t i = 0; i != calls.size(); ++i) {
    auto result = calls[i].get();
    if (i == 0 || !result) {
      ASSERT_ERROR(result, StorageCode::kEcSealOutcomeUnknown);
    } else {
      EXPECT_EQ(result->appendedTargetMask, 1);
      EXPECT_EQ(result->planDigest, values[i].plan->digest());
    }
  }
  // Released children can race for admission and fail conservatively. Joining
  // frontend calls alone is insufficient; observe the actual tracked bodies.
  ASSERT_TRUE(hold->waitFor([](const auto &state) { return state.entered == state.finished; }));
  EXPECT_EQ(hold->snapshot().duplicateAtBarrier, 0);
  claims.nonce = Uuid::random();
  auto finalQuery = signEcScopeControl(**key, claims, claims.issuedAtSeconds);
  ASSERT_OK(finalQuery);
  auto drained = blockingWait(messenger_->queryEcScopeDrain(address_, *finalQuery, &options));
  ASSERT_OK(drained);
  ASSERT_OK(drained->result);
  ASSERT_OK(verifyEcScopeControlAck(**key, *drained->result, *finalQuery));
  EXPECT_EQ(drained->result->claims.state, EcScopeControlState::Drained);
  EXPECT_TRUE(drained->result->claims.durable);
  EXPECT_EQ(drained->result->claims.inflight, 0);
  // An independent plan outside the revoked scope can now use the permits.
  auto admitted = directRequest(values.back());
  ASSERT_OK(admitted);
  ASSERT_OK(blockingWait(client_->executeEcHelperDirect(*admitted, control())));
  ASSERT_NO_FATAL_FAILURE(expectDirectSealedBytes(values.back()));
  RecordProperty("held_rpc_frames", fillBudget ? 80 : 64);
  RecordProperty("upstream_permits", fillBudget ? 64 : 56);
  RecordProperty("default_dispatch_slots", static_cast<int>(dispatchSlots_));
  RecordProperty("coverage", "independent TCP chains, signed control25/26 Pending then Drained, permit reuse");
}

TEST_F(TestEcNativeRepairService, HelperDirectW1W2W4WriteOriginalTargetsWithSmallReplies) {
  // Each live direct chain awaits one local Read, target Query or Append at a
  // time. Four chains need four data permits on this colocated host; upstream
  // helper frames retain their separate permits, not a data permit. Reconstruct
  // the real Operator because its semaphore captures the setting at creation.
  // Other cases keep the fixture's original two-permit admission boundary.
  config_.storage().set_max_concurrent_ec_requests(4);
  ASSERT_NO_FATAL_FAILURE(reopenStorage());
  ASSERT_EQ(config_.storage().max_concurrent_ec_requests(), 4);
  for (uint8_t window : {1, 2, 4}) {
    auto value = prepare(window == 1 ? std::vector<uint16_t>{0} : std::vector<uint16_t>{0, 11},
                         window == 4 ? 16 * kEcIntegrityBlockBytes : kEcIntegrityBlockBytes + 7, window);
    ASSERT_OK(value);
    ASSERT_OK(beginDirect(*value));
    armDirect(*value);
    client::EcRpcObservation observation;
    for (uint32_t base = 0; base < value->plan->blockCount(); base += window) {
      std::vector<std::future<Result<EcHelperDirectHopResult>>> calls;
      for (uint32_t block = base; block < std::min<uint32_t>(base + window, value->plan->blockCount()); ++block) {
        auto wire = directRequest(*value, block);
        ASSERT_OK(wire);
        calls.push_back(std::async(std::launch::async, [this, wire = std::move(*wire), &observation]() mutable {
          auto ctl = control();
          ctl.observation = &observation;
          return blockingWait(client_->executeEcHelperDirect(std::move(wire), ctl));
        }));
      }
      for (auto &call : calls) {
        auto result = call.get();
        ASSERT_OK(result);
        EXPECT_EQ(result->appendedTargetMask, (1u << value->plan->input().targetCount) - 1);
        EXPECT_LE(serde::serialize(*result).size(), 8192u);
      }
    }
    ASSERT_TRUE(replyDrop_.waitDirect([](const auto &t) { return t.entered == t.finished; }));
    const auto trace = directTrace();
    ASSERT_EQ(trace.successfulResponseBytes.size(), 10u * value->plan->blockCount());
    for (const auto size : trace.successfulResponseBytes) EXPECT_LE(size, 8192u);
    EXPECT_EQ(trace.appends.size(), size_t(value->plan->blockCount()) * value->plan->input().targetCount);
    const auto metrics = observation.snapshot();
    const auto &direct = metrics.at(client::EcRpcMethod::HelperDirect);
    EXPECT_EQ(direct.messengerInvocations, value->plan->blockCount());
    EXPECT_EQ(direct.observedEncodedResponseFrames, value->plan->blockCount());
    EXPECT_LT(direct.responseFrameBytes, uint64_t(value->plan->blockCount()) * 16384);
    EXPECT_EQ(metrics.at(client::EcRpcMethod::Append).messengerInvocations, 0u);
    EXPECT_EQ(metrics.at(client::EcRpcMethod::Helper).messengerInvocations, 0u);
    for (const auto &limiter : direct.limiters) EXPECT_EQ(limiter.entered, 0u);
    EXPECT_FALSE(metrics.overflow);
    ASSERT_NO_FATAL_FAILURE(expectDirectSealedBytes(*value));
  }
  RecordProperty("coverage", "real TCP ten-hop Storage50 W1/W2/W4 and Append42; 16 blocks; first-hop encoded frames; "
                              "each handler small response; original target Seal/readback; not full-wire accounting");
}

// Retain the original regression identifier. Adjacent subscriptions and
// sufficient time on both clocks still cannot prove an unchanged prefix.
// DirectRetriesProbeTheLaggingTargetAndRecheckBothBeforeAppend covers the
// required probes. Here we check which timers a notice can actually wake.
TEST_F(TestEcNativeRepairService, PrefixProbeDeferralRequiresAdjacentLiveSubscriptionsAndBothBudgets) {
  using namespace std::chrono_literals;
  // Bound the real timer at its longest slot, including either clock just below it.
  EXPECT_EQ(ecHelperPrefixDelay(9, 50ms, 50000), 50ms);
  EXPECT_EQ(ecHelperPrefixDelay(9, 49999us, UINT64_MAX), 49999us);
  EXPECT_EQ(ecHelperPrefixDelay(9, 1s, 49999), 49999us);
  auto made = EcHelperRuntime::create(config_.forward_client(), std::move(helperKey_));
  ASSERT_OK(made);
  auto &runtime = **made;
  const std::string key(33, 'a'), other(33, 'b');
  size_t combinations = 0;
  for (uint32_t block = 2; block != kEcIntegrityMaxBlocks; ++block) {
    const auto high = uint16_t(1u << block);
    const auto low = uint16_t(high >> 1);
    const auto first = uint16_t(low >> 1);
    for (uint8_t lower : {1, 2, 3}) {
      for (uint8_t upper : {1, 2, 3}) {
        SCOPED_TRACE(fmt::format("block={} lower={} upper={}", block, lower, upper));
        ASSERT_OK(runtime.enterBlock(key, high, 4));
        ASSERT_OK(runtime.enterBlock(other, high, 4));
        EcHelperPrefixWait wait{runtime.watchPredecessor(key, block, upper)};
        auto separate = runtime.watchPredecessor(other, block, upper);
        ASSERT_TRUE(wait.wake && wait.wake->canBeCancelled());
        ASSERT_TRUE(separate && separate->canBeCancelled());
        ASSERT_OK(runtime.enterBlock(key, low, 4));
        auto prior = runtime.watchPredecessor(key, block - 1, lower);
        ASSERT_TRUE(prior && prior->canBeCancelled());

        // Only the immediate successor should wake. Keep the upper token
        // through a timer expiry and the next prefix query.
        ASSERT_OK(runtime.enterBlock(key, first, 4));
        runtime.notifySuccessor(key, block - 2, lower);
        runtime.leaveBlock(key, first);
        EXPECT_TRUE(prior->isCancellationRequested());
        ASSERT_TRUE(wait.shouldSleep());
        wait.finishRound();
        ASSERT_FALSE(wait.needsWatch());
        runtime.notifySuccessor(key, block - 1, lower);
        runtime.leaveBlock(key, low);
        const bool overlap = (lower & upper) != 0;
        EXPECT_EQ(wait.shouldSleep(), !overlap);
        wait.finishRound();
        EXPECT_EQ(wait.needsWatch(), overlap);

        // The previous admission may have completed only one target.
        if (wait.needsWatch()) wait.wake = runtime.watchPredecessor(key, block, upper);
        ASSERT_TRUE(wait.wake);
        const bool remaining = (upper & ~lower) != 0;
        EXPECT_EQ(wait.wake->canBeCancelled(), remaining);
        if (remaining) {
          ASSERT_OK(runtime.enterBlock(key, low, 4));
          runtime.notifySuccessor(key, block - 1, upper);
          runtime.leaveBlock(key, low);
          EXPECT_FALSE(wait.shouldSleep());
        }
        auto spent = runtime.watchPredecessor(key, block, upper);
        ASSERT_TRUE(spent && !spent->canBeCancelled());
        runtime.leaveBlock(key, high);

        // A stale notice from a departed predecessor cannot wake a new owner.
        ASSERT_OK(runtime.enterBlock(key, high, 4));
        EcHelperPrefixWait retry{runtime.watchPredecessor(key, block, upper)};
        ASSERT_TRUE(retry.wake && retry.wake->canBeCancelled());
        runtime.notifySuccessor(key, block - 1, upper);
        EXPECT_TRUE(retry.shouldSleep());
        ASSERT_OK(runtime.enterBlock(key, low, 4));
        runtime.notifySuccessor(key, block - 1, upper);
        EXPECT_FALSE(retry.shouldSleep());
        EXPECT_FALSE(separate->isCancellationRequested());
        runtime.leaveBlock(key, low);
        runtime.leaveBlock(key, high);
        runtime.leaveBlock(other, high);
        ++combinations;
      }
    }
  }
  EXPECT_EQ(combinations, 9u * (kEcIntegrityMaxBlocks - 2));
  RecordProperty("prefix_window_combinations", combinations);
}

TEST_F(TestEcNativeRepairService, PrefixHintsAreOneShotAndScopedToTheAdmittedSuccessor) {
  using namespace std::chrono_literals;
  for (uint32_t round = 0; round < 63; ++round) {
    const auto backoff = std::chrono::milliseconds(std::min(50u, 5 * (round + 1)));
    EXPECT_EQ(ecHelperPrefixDelay(round, 1s, std::nullopt), backoff);
    EXPECT_EQ(ecHelperPrefixDelay(round, 1s, UINT64_MAX), backoff);
    EXPECT_EQ(ecHelperPrefixDelay(round, 1s, 1750), 1750us);
    EXPECT_EQ(ecHelperPrefixDelay(round, 980us, 1750), 980us);
    EXPECT_EQ(ecHelperPrefixDelay(round, 1s, 0), 0us);
    EXPECT_EQ(ecHelperPrefixDelay(round, -1ms, 1750), 0us);
  }
  auto made = EcHelperRuntime::create(config_.forward_client(), std::move(helperKey_));
  ASSERT_OK(made);
  auto &runtime = **made;
  const std::string key(33, 'a'), other(33, 'b');
  for (const auto &k : {key, other}) {
    ASSERT_OK(runtime.enterBlock(k, 1, 4));
    ASSERT_OK(runtime.enterBlock(k, 2, 4));
  }
  ASSERT_OK(runtime.enterBlock(key, 4, 4));
  ASSERT_ERROR(runtime.enterBlock(key, 2, 4), StorageClientCode::kResourceBusy);
  // A notice arriving with the target Query in flight is remembered once.
  runtime.notifySuccessor(key, 0, 1);
  EcHelperPrefixWait early{runtime.watchPredecessor(key, 1, 1)};
  EXPECT_FALSE(early.wake);
  EXPECT_FALSE(early.shouldSleep());
  early.finishRound();
  EXPECT_TRUE(early.shouldSleep());
  runtime.notifySuccessor(key, 0, 1);
  auto spent = runtime.watchPredecessor(key, 1, 1);
  ASSERT_TRUE(spent);
  EXPECT_FALSE(spent->canBeCancelled());
  auto later = runtime.watchPredecessor(key, 2, 1);
  auto unrelated = runtime.watchPredecessor(other, 1, 1);
  ASSERT_TRUE(later && unrelated);
  EXPECT_FALSE(later->isCancellationRequested());
  EXPECT_FALSE(unrelated->isCancellationRequested());

  // A callback may execute inline and reacquire the same window mutex.
  bool callback = false;
  folly::CancellationCallback observe(*later, [&] {
    auto next = runtime.watchPredecessor(key, 2, 1);
    callback = next.has_value() && !next->canBeCancelled();
  });
  runtime.notifySuccessor(key, 1, 1);
  EXPECT_TRUE(callback);
  EXPECT_FALSE(unrelated->isCancellationRequested());

  // Block 2's timer ran to completion. Its next Query sampled a stale
  // prefix before block 1 finished, but the reply is still in flight.
  ASSERT_OK(runtime.enterBlock(other, 4, 4));
  EcHelperPrefixWait retry{runtime.watchPredecessor(other, 2, 1)};
  ASSERT_TRUE(retry.shouldSleep());
  retry.finishRound();
  ASSERT_TRUE(retry.shouldSleep());
  EXPECT_FALSE(retry.needsWatch());
  runtime.notifySuccessor(other, 1, 1);
  // A second subscription here would receive a spent, uncancellable token.
  auto replaced = runtime.watchPredecessor(other, 2, 1);
  ASSERT_TRUE(replaced && !replaced->canBeCancelled());
  EXPECT_FALSE(retry.shouldSleep());
  retry.finishRound();
  EXPECT_TRUE(retry.needsWatch());
  runtime.notifySuccessor(other, 1, 1);
  ASSERT_TRUE(retry.shouldSleep());
  EXPECT_FALSE(retry.wake->canBeCancelled());
  EXPECT_FALSE(unrelated->isCancellationRequested());
  runtime.leaveBlock(other, 4);

  // A new owner of block one receives a fresh token, even when a waiter
  // from its previous admission still holds the old token.
  runtime.leaveBlock(other, 2);
  runtime.notifySuccessor(other, 0, 1);
  ASSERT_OK(runtime.enterBlock(other, 2, 4));
  auto fresh = runtime.watchPredecessor(other, 1, 1);
  ASSERT_TRUE(fresh && fresh->canBeCancelled());
  runtime.notifySuccessor(other, 0, 2);
  EXPECT_FALSE(fresh->isCancellationRequested());
  runtime.notifySuccessor(other, 0, 1);
  EXPECT_TRUE(fresh->isCancellationRequested());
  EXPECT_FALSE(unrelated->isCancellationRequested());
  runtime.leaveBlock(key, 4);
  for (const auto &k : {key, other}) {
    runtime.leaveBlock(k, 2);
    runtime.leaveBlock(k, 1);
  }

  // A predecessor can deliver different subsets on successive admissions.
  // Exercise both target orders and both sides of the subscription race.
  constexpr uint16_t low = 1u << 14, high = 1u << 15;
  for (uint8_t first : {1, 2}) {
    for (bool earlyFirst : {false, true}) {
      ASSERT_OK(runtime.enterBlock(key, high, 2));
      EcHelperPrefixWait wait;
      ASSERT_TRUE(wait.needsWatch());
      if (!earlyFirst) wait.wake = runtime.watchPredecessor(key, 15, 3);
      ASSERT_OK(runtime.enterBlock(key, low, 2));
      runtime.notifySuccessor(key, 14, first);
      runtime.leaveBlock(key, low);
      if (earlyFirst) wait.wake = runtime.watchPredecessor(key, 15, 3);
      ASSERT_FALSE(wait.shouldSleep());
      wait.finishRound();
      ASSERT_TRUE(wait.needsWatch());
      ASSERT_OK(runtime.enterBlock(key, low, 2));
      if (earlyFirst) {
        wait.wake = runtime.watchPredecessor(key, 15, 3);
        runtime.notifySuccessor(key, 14, first);  // Duplicate cannot consume the other wakeup.
        ASSERT_TRUE(wait.shouldSleep());
        wait.finishRound();
        ASSERT_FALSE(wait.needsWatch());
      }
      runtime.notifySuccessor(key, 14, 3);  // Overlap with the already delivered subset.
      runtime.leaveBlock(key, low);
      if (!earlyFirst) wait.wake = runtime.watchPredecessor(key, 15, 3);
      ASSERT_FALSE(wait.shouldSleep());
      wait.finishRound();
      auto done = runtime.watchPredecessor(key, 15, 3);
      ASSERT_TRUE(done && !done->canBeCancelled());
      runtime.leaveBlock(key, high);
    }
  }

  // Coalesce two early completions. Reusing the successor slot resets both
  // spent bits even if its predecessor remains admitted.
  ASSERT_OK(runtime.enterBlock(key, low, 2));
  ASSERT_OK(runtime.enterBlock(key, high, 2));
  runtime.notifySuccessor(key, 14, 2);
  runtime.notifySuccessor(key, 14, 1);
  EXPECT_FALSE(runtime.watchPredecessor(key, 15, 3));
  auto coalesced = runtime.watchPredecessor(key, 15, 3);
  ASSERT_TRUE(coalesced && !coalesced->canBeCancelled());
  runtime.leaveBlock(key, high);
  ASSERT_OK(runtime.enterBlock(key, high, 2));
  auto completing = std::async(std::launch::async, [&] { runtime.notifySuccessor(key, 14, 3); });
  auto racing = runtime.watchPredecessor(key, 15, 3);
  completing.get();
  EXPECT_TRUE(!racing || racing->isCancellationRequested());
  auto exhausted = runtime.watchPredecessor(key, 15, 3);
  ASSERT_TRUE(exhausted && !exhausted->canBeCancelled());
  runtime.leaveBlock(key, high);
  runtime.leaveBlock(key, low);
}

TEST_F(TestEcNativeRepairService, HelperDirectReverseArrivalWaitsForDurablePrefixAcrossWindows) {
  // Each live direct chain awaits one local Read, target Query or Append at a
  // time. Four chains need four data permits on this colocated host; upstream
  // helper frames retain their separate permits, not a data permit. Reconstruct
  // the real Operator because its semaphore captures the setting at creation.
  // Other cases keep the fixture's original two-permit admission boundary.
  config_.storage().set_max_concurrent_ec_requests(4);
  ASSERT_NO_FATAL_FAILURE(reopenStorage());
  ASSERT_EQ(config_.storage().max_concurrent_ec_requests(), 4);
  for (uint8_t window : {2, 4}) {
    auto value = prepare({0, 11}, window * kEcIntegrityBlockBytes + 7, window);
    ASSERT_OK(value);
    ASSERT_OK(beginDirect(*value));
    armDirect(*value);
    std::vector<std::future<Result<EcHelperDirectHopResult>>> calls;
    SCOPE_EXIT { for (auto &call : calls) if (call.valid()) call.wait(); };
    // Force every high block to reach the real last-hop Query while block zero
    // has not been dispatched. Lower block still has a legal window slot.
    for (uint32_t block = 1; block != window; ++block) {
      auto wire = directRequest(*value, block);
      ASSERT_OK(wire);
      calls.push_back(std::async(std::launch::async, [this, wire = std::move(*wire)]() mutable {
        return blockingWait(client_->executeEcHelperDirect(std::move(wire), control()));
      }));
    }
    const auto highMask = uint16_t((1u << window) - 2);
    ASSERT_TRUE(replyDrop_.waitDirect([&](const auto &t) {
      return (t.enteredBlocks[9] & highMask) == highMask && t.zeroPrefixQueries >= window - 1;
    }));
    EXPECT_TRUE(directTrace().appends.empty());
    auto first = directRequest(*value, 0);
    ASSERT_OK(first);
    ASSERT_OK(blockingWait(client_->executeEcHelperDirect(*first, control())));
    for (auto &call : calls) ASSERT_OK(call.get());
    ASSERT_TRUE(replyDrop_.waitDirect([](const auto &t) { return t.entered == t.finished; }));
    // Empty activeBlocks_ is not loss of ordering state: a new batch observes
    // the target's real prefix and proceeds without an in-memory nextIndex.
    auto tail = directRequest(*value, window);
    ASSERT_OK(tail);
    ASSERT_OK(blockingWait(client_->executeEcHelperDirect(*tail, control())));
    ASSERT_TRUE(replyDrop_.waitDirect([](const auto &t) { return t.entered == t.finished; }));
    const auto trace = directTrace();
    for (uint8_t target = 0; target != 2; ++target) {
      std::vector<uint32_t> order;
      for (const auto &[id, block] : trace.appendAttempts)
        if (id == value->plan->input().targets[target].endpoint.targetId) order.push_back(block);
      std::vector<uint32_t> expected;
      for (uint32_t block = 0; block <= window; ++block) expected.push_back(block);
      EXPECT_EQ(order, expected);
    }
    ASSERT_NO_FATAL_FAILURE(expectDirectSealedBytes(*value));
  }
}

TEST_F(TestEcNativeRepairService, PartialPredecessorDoesNotReleaseTheOtherTarget) {
  auto value = prepare({0, 11}, kEcIntegrityBlockBytes + 7, 2);
  ASSERT_OK(value);
  ASSERT_OK(beginDirect(*value));
  armDirect(*value);
  auto high = directRequest(*value, 1);
  ASSERT_OK(high);
  auto waiter = std::async(std::launch::async, [&] {
    return blockingWait(client_->executeEcHelperDirect(*high, control()));
  });
  SCOPE_EXIT { if (waiter.valid()) waiter.wait(); };
  ASSERT_TRUE(replyDrop_.waitDirect([](const auto &trace) { return trace.zeroPrefixQueries >= 2; }));
  auto first = directRequest(*value, 0, 1);
  ASSERT_OK(first);
  ASSERT_OK(blockingWait(client_->executeEcHelperDirect(*first, control())));
  auto queried = directTrace().zeroPrefixQueries;
  ASSERT_TRUE(replyDrop_.waitDirect([&](const auto &trace) { return trace.zeroPrefixQueries > queried; }));
  const auto trace = directTrace();
  ASSERT_EQ(trace.appendAttempts.size(), 1u);
  EXPECT_EQ(trace.appendAttempts.front().first, value->plan->input().targets[0].endpoint.targetId);
  EXPECT_EQ(trace.appendAttempts.front().second, 0u);
  auto second = directRequest(*value, 0, 2);
  ASSERT_OK(second);
  ASSERT_OK(blockingWait(client_->executeEcHelperDirect(*second, control())));
  ASSERT_OK(waiter.get());
  ASSERT_NO_FATAL_FAILURE(expectDirectSealedBytes(*value));
}

TEST_F(TestEcNativeRepairService, DirectRetriesProbeTheLaggingTargetAndRecheckBothBeforeAppend) {
  auto value = prepare({0, 11}, kEcIntegrityBlockBytes + 7, 2);
  ASSERT_OK(value);
  ASSERT_OK(beginDirect(*value));
  armDirect(*value);
  auto high = directRequest(*value, 1);
  ASSERT_OK(high);
  auto waiter = std::async(std::launch::async, [&] {
    return blockingWait(client_->executeEcHelperDirect(*high, control()));
  });
  SCOPE_EXIT { if (waiter.valid()) waiter.wait(); };
  ASSERT_TRUE(replyDrop_.waitDirect([](const auto &t) { return t.prefixQueries.size() >= 6; }));
  const auto left = value->plan->input().targets[0].endpoint.targetId;
  const auto right = value->plan->input().targets[1].endpoint.targetId;
  const auto before = directTrace();
  ASSERT_TRUE(before.appendAttempts.empty());
  for (size_t i = 0; i < before.prefixQueries.size(); ++i) {
    EXPECT_EQ(before.prefixQueries[i].first, i == 1 ? right : left);
    EXPECT_EQ(before.prefixQueries[i].second, 0u);
  }

  auto first = directRequest(*value, 0, 1);
  ASSERT_OK(first);
  ASSERT_OK(blockingWait(client_->executeEcHelperDirect(*first, control())));
  const auto offset = directTrace().prefixQueries.size();
  ASSERT_TRUE(replyDrop_.waitDirect([&](const auto &t) { return t.prefixQueries.size() >= offset + 5; }));
  const auto blocked = directTrace();
  ASSERT_EQ(blocked.appendAttempts.size(), 1u);
  // Allow one in-flight observation and the switch to the other target.
  for (size_t i = offset + 2; i < blocked.prefixQueries.size(); ++i)
    EXPECT_EQ(blocked.prefixQueries[i].first, right);
  auto second = directRequest(*value, 0, 2);
  ASSERT_OK(second);
  ASSERT_OK(blockingWait(client_->executeEcHelperDirect(*second, control())));
  ASSERT_OK(waiter.get());
  const auto completed = directTrace();
  const auto count = completed.prefixQueries.size();
  ASSERT_GE(count, blocked.prefixQueries.size() + 2);
  EXPECT_EQ(completed.prefixQueries[count - 2].first, right);
  EXPECT_EQ(completed.prefixQueries[count - 1].first, left);
  EXPECT_EQ(completed.prefixQueries[count - 2].second, kEcIntegrityBlockBytes);
  EXPECT_EQ(completed.prefixQueries[count - 1].second, kEcIntegrityBlockBytes);
  ASSERT_EQ(completed.appendAttempts.size(), 4u);
  EXPECT_EQ(completed.appendAttempts[2], std::make_pair(left, 1u));
  EXPECT_EQ(completed.appendAttempts[3], std::make_pair(right, 1u));
  ASSERT_NO_FATAL_FAILURE(expectDirectSealedBytes(*value));
}

TEST_F(TestEcNativeRepairService, ClockedDirectStopsWhenAnEarlierHelperGrantExpiresWhileWaitingForPrefix) {
  auto value = prepare({0, 11}, kEcIntegrityBlockBytes + 7, 2);
  ASSERT_OK(value);
  ASSERT_OK(beginDirect(*value));
  armDirect(*value);
  auto high = directRequest(*value, 1);
  ASSERT_OK(high);
  auto claims = makeEcHelperClaims(*value->plan, 3, 3, 1000, 3);
  ASSERT_OK(claims);
  auto shorter = signEcHelperGrant(*helperKey_, *claims, 1000);
  ASSERT_OK(shorter);
  high->helpers[3] = *shorter;
  high->version = kEcHelperClockedDirectVersion;
  high->deadlineUnixMillis = 0;
  config_.storage().set_require_ec_helper_clock_handshake(true);
  auto now = std::make_shared<std::atomic<uint64_t>>(1002);
  StorageEcStageAuthorizationTestAccess::clock(components_->storageOperator, [now] { return now->load(); });
  SCOPE_EXIT {
    StorageEcStageAuthorizationTestAccess::clock(components_->storageOperator, [] { return uint64_t{1000}; });
  };
  bool dispatched = false;
  auto waiter = std::async(std::launch::async, [&] {
    return blockingWait(client_->executeClockedEcHelperDirect(*high, control(), dispatched));
  });
  SCOPE_EXIT { if (waiter.valid()) waiter.wait(); };
  ASSERT_TRUE(replyDrop_.waitDirect([](const auto &t) { return t.zeroPrefixQueries >= 4; }));
  now->store(1003);
  ASSERT_ERROR(waiter.get(), StorageCode::kEcSealOutcomeUnknown);
  ASSERT_TRUE(dispatched);
  {
    std::unique_lock lock(replyDrop_.mutex);
    ASSERT_TRUE(replyDrop_.directChanged.wait_for(lock, std::chrono::seconds(15),
        [&] { return replyDrop_.clockedDirectFinished == 10; }));
  }
  EXPECT_EQ(clockDirects_.load(), 10u);
  const auto stopped = directTrace();
  EXPECT_TRUE(stopped.appendAttempts.empty());
  EXPECT_LT(stopped.zeroPrefixQueries, 64u);
}

TEST_F(TestEcNativeRepairService, MissingPrefixStopsOnTheWireDeadlineBeforePollExhaustion) {
  auto value = prepare({0, 11}, kEcIntegrityBlockBytes + 7, 2);
  ASSERT_OK(value);
  ASSERT_OK(beginDirect(*value));
  armDirect(*value);
  auto high = directRequest(*value, 1);
  ASSERT_OK(high);
  using namespace std::chrono;
  const auto started = steady_clock::now();
  high->deadlineUnixMillis = duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count() + 800;
  ASSERT_ERROR(blockingWait(client_->executeEcHelperDirect(*high, control())), StorageCode::kEcSealOutcomeUnknown);
  ASSERT_TRUE(replyDrop_.waitDirect([](const auto &trace) { return trace.entered == trace.finished; }));
  EXPECT_LT(steady_clock::now() - started, seconds(2)); // The 64-round backoff alone takes over 2.9 seconds.
  const auto trace = directTrace();
  EXPECT_GT(trace.zeroPrefixQueries, 0u);
  EXPECT_TRUE(trace.appendAttempts.empty());
}

TEST_F(TestEcNativeRepairService, HelperDirectLostSecondAppendReplyReconcilesOriginalAllocations) {
  auto value = prepare({0, 11});
  ASSERT_OK(value);
  ASSERT_OK(beginDirect(*value));
  armDirect(*value);
  replyDrop_.armAppend(value->bindings.targets[1].request, 0);
  auto wire = directRequest(*value);
  ASSERT_OK(wire);
  ASSERT_ERROR(blockingWait(client_->executeEcHelperDirect(*wire, control())), StorageCode::kEcSealOutcomeUnknown);
  ASSERT_TRUE(replyDrop_.waitDirect([](const auto &t) { return t.entered == t.finished; }));
  auto trace = directTrace();
  ASSERT_EQ(trace.shutdownCalls, 1);
  ASSERT_TRUE(trace.tcp);
  ASSERT_EQ(trace.shutdownResult, 0) << trace.shutdownErrno;
  ASSERT_EQ(trace.appends.size(), 2);
  ASSERT_TRUE(replyDrop_.snapshot().droppedAppend);
  std::array<uint64_t, 2> before{};
  for (uint8_t i = 0; i != 2; ++i) {
    const auto &fixed = value->bindings.targets[i];
    auto queried = blockingWait(client_->queryEcStageV2Controlled({fixed.request, fixed.grant}, control()));
    ASSERT_OK(queried);
    EXPECT_EQ(queried->prefixBytes, kEcIntegrityBlockBytes);
    auto barrier = blockingWait(client_->reconcileEcStageV2Controlled({fixed.request, fixed.grant}, control()));
    ASSERT_OK(barrier);
    EXPECT_EQ(barrier->prefixBytes, kEcIntegrityBlockBytes);
    EXPECT_FALSE(barrier->needsReconcile);
    auto size = committedBytes(value->plan->input().targets[i]);
    ASSERT_OK(size);
    before[i] = *size;
  }
  // A renewed delegation still names the same plan/stage. Both block-zero
  // Appends really execute again, rather than accepting Query as a substitute.
  auto replay = directRequest(*value);
  ASSERT_OK(replay);
  ASSERT_OK(blockingWait(client_->executeEcHelperDirect(*replay, control())));
  ASSERT_TRUE(replyDrop_.waitDirect([](const auto &t) { return t.entered == t.finished; }));
  EXPECT_EQ(directTrace().appends.size(), 4);
  for (uint8_t i = 0; i != 2; ++i) {
    auto size = committedBytes(value->plan->input().targets[i]);
    ASSERT_OK(size);
    EXPECT_EQ(*size, before[i]);
  }
  auto tail = directRequest(*value, 1);
  ASSERT_OK(tail);
  ASSERT_OK(blockingWait(client_->executeEcHelperDirect(*tail, control())));
  ASSERT_NO_FATAL_FAILURE(expectDirectSealedBytes(*value));
}

TEST_F(TestEcNativeRepairService, HelperDirectLostFinalAndIntermediateSmallRepliesRemainUnknown) {
  for (uint8_t dropPosition : {9, 4}) {
    auto value = prepare({0, 11}, 31);
    ASSERT_OK(value);
    ASSERT_OK(beginDirect(*value));
    armDirect(*value);
    {
      std::lock_guard lock(replyDrop_.mutex);
      replyDrop_.direct.dropResultPosition = dropPosition;
    }
    auto wire = directRequest(*value);
    ASSERT_OK(wire);
    ASSERT_ERROR(blockingWait(client_->executeEcHelperDirect(*wire, control())), StorageCode::kEcSealOutcomeUnknown);
    ASSERT_TRUE(replyDrop_.waitDirect([](const auto &t) { return t.entered == t.finished; }));
    const auto trace = directTrace();
    EXPECT_EQ(trace.appends.size(), 2);
    ASSERT_EQ(trace.shutdownCalls, 1);
    ASSERT_TRUE(trace.tcp);
    ASSERT_EQ(trace.shutdownResult, 0) << trace.shutdownErrno;
    for (uint8_t i = 0; i != 2; ++i) {
      const auto &fixed = value->bindings.targets[i];
      ASSERT_OK(blockingWait(client_->queryEcStageV2Controlled({fixed.request, fixed.grant}, control())));
      ASSERT_OK(blockingWait(client_->reconcileEcStageV2Controlled({fixed.request, fixed.grant}, control())));
    }
    auto replay = directRequest(*value);
    ASSERT_OK(replay);
    ASSERT_OK(blockingWait(client_->executeEcHelperDirect(*replay, control())));
    ASSERT_NO_FATAL_FAILURE(expectDirectSealedBytes(*value));
  }
}

TEST_F(TestEcNativeRepairService, HelperDirectMissingPredecessorAndDuplicateHaveFiniteOwnedLifetime) {
  auto value = prepare({0}, kEcIntegrityBlockBytes + 7, 2);
  ASSERT_OK(value);
  ASSERT_OK(beginDirect(*value));
  armDirect(*value);
  auto wire = directRequest(*value, 1);
  ASSERT_OK(wire);
  wire->deadlineUnixMillis -= 2000;  // Eight seconds, fixed across every hop/query; no renewed poll deadline.
  auto future = std::async(std::launch::async, [&, request = *wire] {
    return blockingWait(client_->executeEcHelperDirect(request, control()));
  });
  SCOPE_EXIT { if (future.valid()) future.wait(); };
  ASSERT_TRUE(replyDrop_.waitDirect([](const auto &t) { return t.zeroPrefixQueries > 0; }));
  auto duplicate = directRequest(*value, 1);  // Different grant IDs cannot escape the live plan/hop/block key.
  ASSERT_OK(duplicate);
  ASSERT_ERROR(blockingWait(client_->executeEcHelperDirect(*duplicate, control())), StorageCode::kEcSealOutcomeUnknown);
  ASSERT_EQ(future.wait_for(std::chrono::seconds(12)), std::future_status::ready);
  ASSERT_ERROR(future.get(), StorageCode::kEcSealOutcomeUnknown);
  ASSERT_TRUE(replyDrop_.waitDirect([](const auto &t) { return t.entered == t.finished; }));
  EXPECT_TRUE(directTrace().appends.empty());
  auto zero = directRequest(*value, 0);
  ASSERT_OK(zero);
  ASSERT_OK(blockingWait(client_->executeEcHelperDirect(*zero, control())));
  auto one = directRequest(*value, 1);
  ASSERT_OK(one);
  ASSERT_OK(blockingWait(client_->executeEcHelperDirect(*one, control())));
  ASSERT_NO_FATAL_FAILURE(expectDirectSealedBytes(*value));
}

TEST_F(TestEcNativeRepairService, DirectRejectsMalformedRetriesAndDamagedOutputsBeforeTargetContact) {
  auto value = prepare({0, 11}, kEcIntegrityBlockBytes);
  ASSERT_OK(value);
  ASSERT_OK(beginDirect(*value));
  armDirect(*value);
  auto wire = directRequest(*value);
  ASSERT_OK(wire);

  // Enter the server directly. Client-side request checks must not account
  // for these rejections. No rejected request may seed a subsequent attempt.
  auto &op = components_->storageOperator;
  for (int n = 0; n != 3; ++n) {
    auto malformed = *wire;
    if (n == 0) malformed.activeTargetMask = 0;
    if (n == 1) malformed.sourceRouteVersions[9] = ChainVer{};
    if (n == 2) malformed.packet.outputs[1].data.front() ^= 1;
    auto rejected = blockingWait(op.executeEcHelperDirect(malformed, net::Address::TCP));
    ASSERT_OK(rejected);
    ASSERT_ERROR(rejected->result, StatusCode::kInvalidArg);
  }

  // A valid predecessor proves who supplied the partial sum. The tenth
  // contribution must still expose a wrong result, even for a masked target.
  for (uint8_t mask : {1, 2, 3}) {
    auto input = *wire;
    input.activeTargetMask = mask;
    for (uint8_t i = 0; i != 9; ++i) {
      auto step = EcRepairBlockCore::advance(*value->plan, i, repairBlock(input.packet),
          repair_test::blockBytes(value->data, value->plan->input().sources[i], 0));
      ASSERT_OK(step);
      auto packet = helperPacket(std::move(*step));
      if (i == 8) {
        for (uint8_t j = 0; j != 2; ++j) {
          auto bad = input;
          bad.packet = packet;
          bad.packet.outputs[j].data.back() ^= 1;
          auto proof = ec_helper_direct_detail::stamp(*helperKey_, *value->plan, input, bad.packet, 1000);
          ASSERT_OK(proof);
          bad.predecessor = std::move(*proof);
          ASSERT_OK(verifyEcHelperDirectPredecessor(*helperKey_, *value->plan, bad, 1000));
          auto rejected = blockingWait(op.executeEcHelperDirect(bad, net::Address::TCP));
          ASSERT_OK(rejected);
          ASSERT_ERROR(rejected->result, StatusCode::kDataCorruption);
        }
        break;
      }
      auto proof = ec_helper_direct_detail::stamp(*helperKey_, *value->plan, input, packet, 1000);
      ASSERT_OK(proof);
      input.packet = std::move(packet);
      input.predecessor = std::move(*proof);
    }
  }
  EXPECT_TRUE(directTrace().prefixQueries.empty());
  EXPECT_TRUE(directTrace().appendAttempts.empty());
  ASSERT_OK(blockingWait(client_->executeEcHelperDirect(*wire, control())));
  EXPECT_EQ(directTrace().appends.size(), 2u);
  ASSERT_NO_FATAL_FAILURE(expectDirectSealedBytes(*value));
}

TEST_F(TestEcNativeRepairService, DirectSameBlockRetriesRequireTheirOwnContextAndTargetMask) {
  auto value = prepare({0, 11}, 31);
  ASSERT_OK(value);
  ASSERT_OK(beginDirect(*value));
  armDirect(*value);
  auto left = directRequest(*value, 0, 1);
  auto retry = directRequest(*value, 0, 1);
  auto right = directRequest(*value, 0, 2);
  ASSERT_OK(left);
  ASSERT_OK(retry);
  ASSERT_OK(right);
  auto first = blockingWait(client_->executeEcHelperDirect(*left, control()));
  ASSERT_OK(first);
  ASSERT_OK(verifyEcHelperDirectResult(*helperKey_, *value->plan, *left, *first, 1000));
  // A renewed delegation changes the context even with the same plan,
  // position, block, mask and deadline. A prior receipt cannot satisfy it.
  retry->deadlineUnixMillis = left->deadlineUnixMillis;
  auto renewed = digestEcHelperDirectContext(*value->plan, *retry);
  ASSERT_OK(renewed);
  ASSERT_NE(first->contextDigest, *renewed);
  ASSERT_ERROR(verifyEcHelperDirectResult(*helperKey_, *value->plan, *retry, *first, 1000),
               StatusCode::kDataCorruption);
  auto replayed = blockingWait(client_->executeEcHelperDirect(*retry, control()));
  ASSERT_OK(replayed);
  EXPECT_EQ(replayed->contextDigest, *renewed);
  ASSERT_OK(verifyEcHelperDirectResult(*helperKey_, *value->plan, *retry, *replayed, 1000));
  EXPECT_TRUE(serde::equals(first->states[0], replayed->states[0]));
  EXPECT_TRUE(serde::equals(replayed->states[1], EcStageStateV2{}));
  ASSERT_ERROR(verifyEcHelperDirectResult(*helperKey_, *value->plan, *right, *replayed, 1000),
               StatusCode::kDataCorruption);
  auto other = blockingWait(client_->executeEcHelperDirect(*right, control()));
  ASSERT_OK(other);
  ASSERT_OK(verifyEcHelperDirectResult(*helperKey_, *value->plan, *right, *other, 1000));
  EXPECT_TRUE(serde::equals(other->states[0], EcStageStateV2{}));
  EXPECT_EQ(other->appendedTargetMask, 2);

  // Replay from a signed interior hop with both accumulators populated.
  // Call the Operator directly so the borrowed input isn't hidden by RPC
  // serialization. The fixture clock and the original allocation are fixed.
  auto interior = *right;
  auto computed = EcRepairBlockCore::advance(*value->plan, 0, repairBlock(interior.packet),
      repair_test::blockBytes(value->data, value->plan->input().sources[0], 0));
  ASSERT_OK(computed);
  auto packet = helperPacket(std::move(*computed));
  auto stamp = ec_helper_direct_detail::stamp(*helperKey_, *value->plan, interior, packet, 1000);
  ASSERT_OK(stamp);
  interior.packet = std::move(packet);
  interior.predecessor = std::move(*stamp);
  const auto wire = serde::serialize(interior);
  auto resumed = blockingWait(components_->storageOperator.executeEcHelperDirect(interior, net::Address::TCP));
  ASSERT_OK(resumed);
  ASSERT_OK(resumed->result);
  EXPECT_EQ(serde::serialize(interior), wire);
  EXPECT_EQ(serde::serialize(*resumed->result), serde::serialize(*other));
  ASSERT_NO_FATAL_FAILURE(expectDirectSealedBytes(*value));
}

TEST_F(TestEcNativeRepairService, HelperDirectMaskSkipsSealedTargetAndBadDataMacCannotAppend) {
  auto value = prepare({0, 11}, 31);
  ASSERT_OK(value);
  ASSERT_OK(beginDirect(*value));
  armDirect(*value);
  auto bad = directRequest(*value);
  ASSERT_OK(bad);
  // The trusted helper authenticates this delegation's digest. Only the real
  // destination's data-key check can reject the empty opaque Append signature.
  auto damaged = bad->delegation.appendGrants;
  const auto claims = damaged[1].claims;
  damaged[1] = EcCapabilityV2{};
  damaged[1].claims = claims;
  auto resigned = issueEcHelperDirectDelegation(*helperKey_, *value->plan, damaged,
                                                bad->delegation.queryGrants, 1, 1000, 100);
  ASSERT_OK(resigned);
  bad->delegation = *resigned;
  ASSERT_ERROR(blockingWait(client_->executeEcHelperDirect(*bad, control())), StorageCode::kEcSealOutcomeUnknown);
  ASSERT_TRUE(replyDrop_.waitDirect([](const auto &t) { return t.entered == t.finished; }));
  EXPECT_EQ(directTrace().appends.size(), 1);  // target zero committed; target one's real auth denied.
  for (uint8_t i = 0; i != 2; ++i) {
    const auto &fixed = value->bindings.targets[i];
    auto state = blockingWait(client_->queryEcStageV2Controlled({fixed.request, fixed.grant}, control()));
    ASSERT_OK(state);
    EXPECT_EQ(state->prefixBytes, i == 0 ? 31 : 0);
    ASSERT_OK(blockingWait(client_->reconcileEcStageV2Controlled({fixed.request, fixed.grant}, control())));
  }
  const auto &first = value->bindings.targets[0];
  ASSERT_OK(blockingWait(client_->sealEcStageV2Controlled({first.request, first.grant}, control())));
  auto secondOnly = directRequest(*value, 0, 2);
  ASSERT_OK(secondOnly);
  auto result = blockingWait(client_->executeEcHelperDirect(*secondOnly, control()));
  ASSERT_OK(result);
  EXPECT_EQ(result->appendedTargetMask, 2);
  EXPECT_TRUE(serde::equals(result->states[0], EcStageStateV2{}));
  ASSERT_NO_FATAL_FAILURE(expectDirectSealedBytes(*value));
}

TEST_F(TestEcNativeRepairService, HelperDirectCancellationAndSourceFenceKeepRealDownstreamJoined) {
  auto value = prepare({0}, 31, 1);
  ASSERT_OK(value);
  ASSERT_OK(beginDirect(*value));
  armDirect(*value);
  auto delay = std::make_shared<StageReplyDropState::ReadDelay>();
  auto entered = delay->entered.get_future();
  {
    std::lock_guard lock(replyDrop_.mutex);
    replyDrop_.directDelay = delay;
  }
  auto wire = directRequest(*value);
  ASSERT_OK(wire);
  CancellationSource cancel;
  auto ctl = control();
  ctl.cancellation = cancel.getToken();
  auto future = std::async(std::launch::async, [&] {
    return blockingWait(client_->executeEcHelperDirect(*wire, ctl));
  });
  SCOPE_EXIT { delay->unblock(); if (future.valid()) future.wait(); };
  ASSERT_EQ(entered.wait_for(std::chrono::seconds(3)), std::future_status::ready);
  cancel.requestCancellation();
  auto target = components_->targetMap.getByTargetId(value->plan->input().sources[0].endpoint.targetId);
  ASSERT_OK(target);
  auto scope = (*target)->storageTarget->ecScopeState();
  ASSERT_OK(scope);
  EcScopeRevocation revoke{};
  revoke.binding.target = scope->second;
  revoke.binding.kind = 2;
  const auto copyUuid = [](auto &to, const Uuid &from) {
    std::copy(std::begin(from.data), std::end(from.data), to.begin());
  };
  copyUuid(revoke.binding.object, value->plan->input().sources[0].identity.object);
  copyUuid(revoke.binding.scope, value->plan->input().operationId);
  copyUuid(revoke.binding.client_namespace, value->plan->input().clientNamespace);
  revoke.binding.owner_uid = value->plan->input().ownerUid.toUnderType();
  copyUuid(revoke.id, Uuid::random());
  revoke.endpoint_set_digest = value->plan->endpointSetDigest();
  auto pending = scope->first->revoke(revoke);
  ASSERT_OK(pending);
  EXPECT_TRUE(pending->durable);
  EXPECT_FALSE(pending->drained);
  EXPECT_GE(pending->inflight, 1);
  delay->unblock();
  ASSERT_ERROR(future.get(), StorageCode::kEcSealOutcomeUnknown);
  ASSERT_TRUE(replyDrop_.waitDirect([](const auto &t) { return t.entered == t.finished; }));
  auto drained = scope->first->drainStatus(revoke);
  ASSERT_OK(drained);
  EXPECT_TRUE(drained->drained);
  auto late = directRequest(*value);
  ASSERT_OK(late);
  ASSERT_ERROR(blockingWait(client_->executeEcHelperDirect(*late, control())), StorageCode::kEcSealOutcomeUnknown);
  // Downstream effects may have finished after upstream cancellation. They are
  // intentionally not promoted into a successful repair or Meta publication.
}
