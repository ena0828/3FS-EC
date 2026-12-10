class TestEcRevokeGrantClock : public TestEcV2NativeLifecycle {
 protected:
  using Mode = detail::EcRmwClockFault::Mode;
  bool enableRmwClockFault() const override { return true; }

  void closing(EcV2DrainRecord &out) {
    auto create = request<CreateEcFileV2Req>();
    create.path = PathAt(parent_, "revoke-clock");
    create.shardBytes = kShardBytes;
    auto file = blockingWait(metaClient_->createEcFileV2(create));
    ASSERT_OK(file);
    Mutation mutation;
    ASSERT_NO_FATAL_FAILURE(prepare(mutation, file->object.object, 0, 17));
    auto tx = kv_->createReadWriteTransaction();
    const EcOwner owner{user_.uid, metaClient_->clientId().uuid};
    auto started = blockingWait(EcV2DrainCatalog::startCancel(
        *tx, file->object.object, mutation.begin.operation, owner, authority_, Uuid::random()));
    ASSERT_OK(started);
    ASSERT_GT(started->identity.endpoints.count, 0);
    ASSERT_OK(blockingWait(tx->commit()));
    out = std::move(*started);
  }
  void arm(const EcV2DrainRecord &record, Mode mode) {
    auto &probe = *controlFault_.rmwClock;
    std::lock_guard lock(probe.mutex);
    probe.revokeScope = record.identity.scopeId;
    probe.revokeTarget = record.identity.endpoints.endpoints[0].placement.target;
    probe.revokeMode = mode;
    probe.revokeCalls.clear();
    probe.until = {};
  }
  auto calls() {
    auto &probe = *controlFault_.rmwClock;
    std::lock_guard lock(probe.mutex);
    return probe.revokeCalls;
  }
  auto exchange(const EcV2DrainRecord &record, storage::client::EcRequestControl budget,
                storage::EcScopeControlAction action = storage::EcScopeControlAction::Revoke) {
    EcV2Coordinator coordinator(metaConfig_, mgmtd_, storageClient_);
    return blockingWait(exchangeEcDrain(*storageClient_, record, 0, coordinator.controlKey(),
                                        detail::EcRmwClockFault::wall, budget, action));
  }
};

TEST_F(TestEcRevokeGrantClock, CatchUpReturnsDurableAckForTheOriginalRequest) {
  EcV2DrainRecord record;
  ASSERT_NO_FATAL_FAILURE(closing(record));
  arm(record, Mode::CatchUp);
  auto observed = exchange(record, control());
  ASSERT_OK(observed);
  const auto delivered = calls();
  ASSERT_EQ(delivered.size(), 2u);
  EXPECT_EQ(delivered[0].second, delivered[1].second);
  EXPECT_EQ(delivered[1].second, serde::serialize(observed->request));
  EXPECT_GE(delivered[1].first - delivered[0].first, std::chrono::seconds(1));
  EXPECT_EQ(observed->ack.claims.state, storage::EcScopeControlState::Drained);
  EXPECT_TRUE(observed->ack.claims.durable);
  EXPECT_EQ(observed->ack.claims.inflight, 0);
  auto cancel = request<CancelEcMutationV2Req>();
  cancel.object = record.identity.object;
  cancel.operation = record.identity.scopeId;
  // Complete using the original T0 identity; only Meta's ordinary T1/T2 can
  // persist a receipt and release the candidate.
  arm(record, Mode::Normal);
  ASSERT_OK(blockingWait(metaClient_->cancelEcMutationV2(cancel)));
  auto tx = kv_->createReadWriteTransaction();
  auto saved = blockingWait(EcV2DrainCatalog::get(*tx, record.identity.object, record.identity.kind,
                                                  record.identity.scopeId, record.identity.owner));
  ASSERT_OK(saved);
  ASSERT_TRUE(*saved);
  EXPECT_EQ((**saved).state, EcV2DrainState::Aborted);
  EXPECT_EQ((**saved).identity.revocationId, record.identity.revocationId);
}

TEST_F(TestEcRevokeGrantClock, FrozenDistantAndShortBudgetCannotProduceADeny) {
  EcV2DrainRecord record;
  ASSERT_NO_FATAL_FAILURE(closing(record));
  arm(record, Mode::Normal);
  CancellationSource canceled;
  canceled.requestCancellation();
  auto stopped = control();
  stopped.cancellation = canceled.getToken();
  ASSERT_ERROR(exchange(record, stopped), StorageClientCode::kRequestCanceled);
  EXPECT_TRUE(calls().empty());
  auto expired = control();
  expired.deadline = SteadyClock::time_point::min();
  ASSERT_ERROR(exchange(record, expired), StorageClientCode::kTimeout);
  EXPECT_TRUE(calls().empty());
  for (const auto mode : {Mode::Distant, Mode::Frozen, Mode::CatchUp}) {
    arm(record, mode);
    auto budget = control();
    if (mode == Mode::CatchUp) budget.deadline = SteadyClock::now() + 500_ms;
    auto result = exchange(record, budget);
    ASSERT_FALSE(result);
    EXPECT_EQ(result.error().code(), mode == Mode::CatchUp ? StorageClientCode::kTimeout : StatusCode::kAuthenticationFail);
    EXPECT_EQ(calls().size(), mode == Mode::Frozen ? 2u : 1u);
    arm(record, Mode::Normal);
    auto queried = exchange(record, control(), storage::EcScopeControlAction::Query);
    ASSERT_ERROR(queried, StorageClientCode::kResourceBusy);
  }
  EcV2Coordinator coordinator(metaConfig_, mgmtd_, storageClient_);
  auto refused = [&](Duration rpcBudget, Duration metaBudget, status_code_t expected) {
    arm(record, Mode::Frozen);
    storageClientConfig_.retry().set_max_wait_time(rpcBudget);
    auto observed = blockingWait(coordinator.observeDrain(record, 0, storage::EcScopeControlAction::Revoke,
                                                          SteadyClock::now() + metaBudget));
    ASSERT_ERROR(observed, expected);
    EXPECT_EQ(calls().size(), 1u);
  };
  refused(5_s, 500_ms, MetaCode::kOperationTimeout);
  refused(500_ms, 5_s, StorageClientCode::kTimeout);
}

TEST_F(TestEcRevokeGrantClock, PostCommitAuthenticationErrorDoesNotRedeliverRevoke) {
  EcV2DrainRecord record;
  ASSERT_NO_FATAL_FAILURE(closing(record));
  arm(record, Mode::Normal);
  {
    std::lock_guard lock(controlFault_.mutex);
    controlFault_.scope = record.identity.scopeId;
    controlFault_.fail = true;
    controlFault_.failureCode = StatusCode::kAuthenticationFail;
  }
  ASSERT_ERROR(exchange(record, control()), StatusCode::kAuthenticationFail);
  EXPECT_EQ(calls().size(), 1u);
  auto query = exchange(record, control(), storage::EcScopeControlAction::Query);
  ASSERT_OK(query);
  EXPECT_EQ(query->request.claims.revocationId, record.identity.revocationId);
  EXPECT_TRUE(query->ack.claims.durable);
  EXPECT_EQ(query->ack.claims.state, storage::EcScopeControlState::Drained);
  EXPECT_EQ(calls().size(), 1u);
}
