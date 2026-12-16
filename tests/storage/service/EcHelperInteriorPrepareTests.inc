// Exercise the receiver inside the chain, while its parent still owns a ticket.
void TestEcDefaultRepairClock::exerciseInteriorPrepare(bool direct, bool ceiling, Action action) {
  struct Trace {
    struct Reply {
      EcHelperClockBinding binding;
      status_code_t code;
    };
    // replies is written under replyDrop_.mutex and read only after server join.
    std::vector<Reply> replies;
    std::atomic<bool> sawFirst{false}, confirmed{false};
    std::atomic<unsigned> earlySamples{0}, parentRollbackSamples{0};
    std::promise<void> refused;
  };

  using namespace std::chrono_literals;
  ASSERT_TRUE(client_->useEcHelperClockHandshake());
  ASSERT_TRUE(config_.storage().require_ec_helper_clock_handshake());
  config_.storage().set_ec_helper_shorten_forward_budget(ceiling);
  auto value = prepare({0, 11}, 257, 1);
  ASSERT_OK(value);
  auto wire = directRequest(*value);
  ASSERT_OK(wire);
  wire->version = kEcHelperClockedDirectVersion;
  wire->deadlineUnixMillis = 0;
  if (direct) {
    ASSERT_OK(beginDirect(*value));
  }
  armDirect(*value);
  const auto digest = value->plan->digest();
  const auto trace = std::make_shared<Trace>();
  auto refused = trace->refused.get_future();
  auto &watch = replyDrop_.stampClock;
  {
    std::lock_guard lock(watch.mutex);
    watch.operation = value->plan->input().operationId;
    watch.enabled.store(true);
  }
  {
    std::lock_guard lock(replyDrop_.mutex);
    replyDrop_.observeProbeReply = [trace, digest](const EcHelperClockBinding &b, status_code_t code) {
      if (b.planDigest != digest || b.position != 4 || b.block != 0) return;
      trace->replies.push_back({b, code});
      if (code == StatusCode::kOK) trace->confirmed.store(true);
      if (!trace->sawFirst.exchange(true) && code == StorageCode::kEcGrantAwaitingActivation)
        trace->refused.set_value();
    };
  }

  // Each service wrapper sets a per-RPC RequestContext. A resumed caller
  // must be in position 3's context even after a wait on the helper executor.
  // The clock outlives all handlers, including a caller timeout or a failed
  // assertion. Do not reset its std::function before joining the server.
  StorageEcStageAuthorizationTestAccess::clock(components_->storageOperator, [trace, action] {
    using Node = StageReplyDropState::StampClock::Node;
    const auto context = folly::RequestContext::try_get();
    auto *node = context ? dynamic_cast<Node *>(context->getContextData(Node::token())) : nullptr;
    if (node && node->position == 4 && !trace->sawFirst.load()) {
      ++trace->earlySamples;
      return uint64_t{999};
    }
    if (node && node->position == 3 && action == Action::Rollback && trace->confirmed.load()) {
      ++trace->parentRollbackSamples;
      return uint64_t{999};
    }
    return uint64_t{1000};
  });

  const auto mode = direct ? (ceiling ? kEcHelperClockDirectCeiling : kEcHelperClockDirect)
                           : (ceiling ? kEcHelperClockReturnCeiling : kEcHelperClockReturn);
  const bool success = action == Action::Continue;
  if (direct) {
    bool sent = false;
    auto call = std::async(std::launch::async, [this, request = *wire, &sent]() mutable {
      return blockingWait(client_->executeClockedEcHelperDirect(std::move(request), control(), sent));
    });
    if (action == Action::Close) {
      const auto hit = refused.wait_for(8s);
      EXPECT_EQ(hit, std::future_status::ready);
      if (hit == std::future_status::ready) {
        EXPECT_EQ(call.wait_for(0s), std::future_status::timeout);
        server_->stopAndJoin();
        std::lock_guard lock(replyDrop_.mutex);
        EXPECT_EQ(replyDrop_.clockedDirectFinished, 4u);
      }
    }
    auto result = call.get();
    ASSERT_TRUE(sent);
    if (success) {
      ASSERT_OK(result);
      ASSERT_OK(verifyEcHelperDirectResult(*helperKey_, *value->plan, *wire, *result, 1000));
      ASSERT_NO_FATAL_FAILURE(expectDirectSealedBytes(*value));
    } else {
      ASSERT_ERROR(result, StorageCode::kEcSealOutcomeUnknown);
    }
  } else {
    auto input = request(*value);
    input.deadlineUnixMillis = 0;
    auto result = blockingWait(client_->executeClockedEcHelper(std::move(input), control()));
    if (success) {
      ASSERT_OK(result);
      ASSERT_OK(verifyEcHelperFinal(*helperKey_, *value->plan, *result, 1000, true));
      EXPECT_EQ(result->packet.outputs[0].data, value->data.shards[0]);
      EXPECT_EQ(result->packet.outputs[1].data, value->data.shards[11]);
    } else {
      ASSERT_ERROR(result, StatusCode::kAuthenticationFail);
    }
  }
  server_->stopAndJoin();
  {
    std::lock_guard lock(replyDrop_.mutex);
    replyDrop_.observeProbeReply = {};
    EXPECT_EQ(replyDrop_.clockedDirectFinished, direct ? (success ? 10u : 4u) : 0u);
  }
  const auto directLog = directTrace();
  const auto calls = direct ? clockDirects_.load() : clockReturns_.load();
  RecordProperty("interior_prepare_count", static_cast<int>(trace->replies.size()));
  RecordProperty("executions", static_cast<int>(calls));
  RecordProperty("parent_rollback_samples", static_cast<int>(trace->parentRollbackSamples.load()));
  EXPECT_EQ(calls, success ? 10u : 4u);
  EXPECT_EQ(direct ? clockReturns_.load() : clockDirects_.load(), 0u);
  EXPECT_EQ(directLog.appendAttempts.size(), direct && success ? 2u : 0u);
  EXPECT_EQ(directLog.appends, directLog.appendAttempts);
  EXPECT_EQ(trace->earlySamples.load(), 1u);
  EXPECT_EQ(trace->parentRollbackSamples.load() > 0, action == Action::Rollback);
  ASSERT_EQ(trace->replies.size(), action == Action::Close ? 1u : 2u);
  const auto &first = trace->replies[0];
  ASSERT_EQ(first.code, StorageCode::kEcGrantAwaitingActivation);
  ASSERT_EQ(first.binding.mode, mode);
  ASSERT_TRUE(first.binding.valid());
  if (action != Action::Close) {
    const auto &second = trace->replies[1];
    ASSERT_EQ(second.code, StatusCode::kOK);
    ASSERT_TRUE(second.binding.valid());
    ASSERT_NE(second.binding.nonce, first.binding.nonce);
    ASSERT_LT(second.binding.budgetMicros, first.binding.budgetMicros);
    auto same = first.binding;
    same.nonce = second.binding.nonce;
    same.budgetMicros = second.binding.budgetMicros;
    ASSERT_EQ(same, second.binding);
  }

  if (direct && !success) {
    watch.enabled.store(false);
    ASSERT_NO_FATAL_FAILURE(reopenStorage());
    for (const auto &target : value->bindings.targets) {
      auto observed = blockingWait(client_->queryEcStageV2Controlled({target.request, target.grant}, control()));
      ASSERT_OK(observed);
      ASSERT_OK(validateEcStageStateV2(*observed, target.request, target.grant.claims));
      ASSERT_EQ(observed->state, 1u);
      ASSERT_EQ(observed->prefixBytes, 0u);
      ASSERT_FALSE(observed->pendingBlock);
    }
    ASSERT_OK(beginDirect(*value));
    armDirect(*value);
    bool sent = false;
    auto replay = blockingWait(client_->executeClockedEcHelperDirect(*wire, control(), sent));
    ASSERT_TRUE(sent);
    ASSERT_OK(replay);
    ASSERT_OK(verifyEcHelperDirectResult(*helperKey_, *value->plan, *wire, *replay, 1000));
    ASSERT_EQ(directTrace().appendAttempts.size(), 2u);
    ASSERT_NO_FATAL_FAILURE(expectDirectSealedBytes(*value));
  }
}

TEST_F(TestEcDefaultRepairClock, InteriorReproposesReturn) {
  exerciseInteriorPrepare(false, false, Action::Continue);
}

TEST_F(TestEcDefaultRepairClock, InteriorReproposesDirect) {
  exerciseInteriorPrepare(true, false, Action::Continue);
}

TEST_F(TestEcDefaultRepairClock, InteriorReproposesCeilingReturn) {
  exerciseInteriorPrepare(false, true, Action::Continue);
}

TEST_F(TestEcDefaultRepairClock, InteriorReproposesCeilingDirect) {
  exerciseInteriorPrepare(true, true, Action::Continue);
}

TEST_F(TestEcDefaultRepairClock, InteriorReturnRechecksParent) {
  exerciseInteriorPrepare(false, false, Action::Rollback);
}

TEST_F(TestEcDefaultRepairClock, InteriorDirectRechecksParent) {
  exerciseInteriorPrepare(true, true, Action::Rollback);
}

TEST_F(TestEcDefaultRepairClock, InteriorDirectCloseAfterRefusal) {
  exerciseInteriorPrepare(true, false, Action::Close);
}
