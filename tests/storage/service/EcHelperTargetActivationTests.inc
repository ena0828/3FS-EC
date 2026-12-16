// The target sees the prior tick only at its own pre-admission check. The
// ten helpers already agree on the newer tick. Use real Storage replies.
void TestEcDefaultRepairClock::exerciseTargetActivation(bool append, Activation action) {
  using Clock = StageReplyDropState::TargetClock;
  auto value = prepare({0}, 257, 1);
  ASSERT_OK(value);
  auto wire = directRequest(*value);
  ASSERT_OK(wire);
  wire->version = kEcHelperClockedDirectVersion;
  wire->deadlineUnixMillis = 0;
  ASSERT_OK(beginDirect(*value));
  armDirect(*value);
  auto clock = std::make_shared<Clock>();
  clock->phase = append ? Clock::kAppend : Clock::kQuery;
  clock->limit = action == Activation::Frozen ? 2 : 1;
  clock->wrongTag = action == Activation::Unrelated;
  size_t before;
  {
    std::lock_guard lock(replyDrop_.mutex);
    before = replyDrop_.queryCalls;
    replyDrop_.targetClock = clock;
    replyDrop_.stampClock.enabled.store(true);
  }
  StorageEcStageAuthorizationTestAccess::clock(components_->storageOperator, [clock] { return clock->now(); });
  auto budget = control();
  if (action == Activation::Short)
    budget.deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(800);
  bool sent = false;
  auto result = blockingWait(client_->executeClockedEcHelperDirect(*wire, budget, sent));
  ASSERT_TRUE(sent);
  const bool retry = action == Activation::CatchUp || action == Activation::Frozen;
  const auto trace = directTrace();
  RecordProperty("target_refusals", static_cast<int>(clock->refusals.load()));
  RecordProperty("target_append_calls", static_cast<int>(trace.appendAttempts.size()));
  {
    std::lock_guard lock(replyDrop_.mutex);
    RecordProperty("target_query_calls", static_cast<int>(replyDrop_.queryCalls - before));
    EXPECT_EQ(replyDrop_.queryCalls - before, 1u + (!append && retry));
  }
  EXPECT_EQ(clock->refusals.load(), clock->limit);
  EXPECT_EQ(clockDirects_.load(), 10u);
  const bool success = action == Activation::CatchUp;
  EXPECT_EQ(trace.appendAttempts.size(), append ? 1u + retry : unsigned(success));
  EXPECT_EQ(trace.appends.size(), unsigned(success));
  if (success) {
    ASSERT_OK(result);
    ASSERT_OK(verifyEcHelperDirectResult(*helperKey_, *value->plan, *wire, *result, 1000));
    ASSERT_NO_FATAL_FAILURE(expectDirectSealedBytes(*value));
  } else {
    ASSERT_ERROR(result, StorageCode::kEcSealOutcomeUnknown);
    // Neither refusal admitted an append. Check the actual allocation after
    // reopening and recover on the same plan, without changing its identity.
    server_->stopAndJoin();
    replyDrop_.stampClock.enabled.store(false);
    {
      std::lock_guard lock(replyDrop_.mutex);
      replyDrop_.targetClock.reset();
    }
    ASSERT_NO_FATAL_FAILURE(reopenStorage());
    const auto &fixed = value->bindings.targets[0];
    auto state = blockingWait(client_->queryEcStageV2Controlled({fixed.request, fixed.grant}, control()));
    ASSERT_OK(state);
    EXPECT_EQ(state->state, 1);
    EXPECT_EQ(state->prefixBytes, 0u);
    EXPECT_EQ(state->revision, 1u);
    EXPECT_FALSE(state->pendingBlock);
    EXPECT_TRUE(state->needsReconcile);
    ASSERT_OK(beginDirect(*value));
    armDirect(*value);
    bool dispatched = false;
    auto resumed = blockingWait(client_->executeClockedEcHelperDirect(*wire, control(), dispatched));
    ASSERT_TRUE(dispatched);
    ASSERT_OK(resumed);
    ASSERT_OK(verifyEcHelperDirectResult(*helperKey_, *value->plan, *wire, *resumed, 1000));
    ASSERT_NO_FATAL_FAILURE(expectDirectSealedBytes(*value));
  }
}

TEST_F(TestEcDefaultRepairClock, TargetQueryRechecksAfterTick) {
  exerciseTargetActivation(false, Activation::CatchUp);
}
TEST_F(TestEcDefaultRepairClock, TargetAppendRechecksAfterTick) {
  exerciseTargetActivation(true, Activation::CatchUp);
}
TEST_F(TestEcDefaultRepairClock, TargetAppendStopsOnSecondRefusal) {
  exerciseTargetActivation(true, Activation::Frozen);
}
TEST_F(TestEcDefaultRepairClock, TargetAppendNeverRetriesUnrelatedRefusal) {
  exerciseTargetActivation(true, Activation::Unrelated);
}
TEST_F(TestEcDefaultRepairClock, TargetQueryRetainsTheOriginalDeadline) {
  exerciseTargetActivation(false, Activation::Short);
}
