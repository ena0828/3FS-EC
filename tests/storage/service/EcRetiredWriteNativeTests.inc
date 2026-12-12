class TestEcRetiredWrite : public TestEcNativeRepairService {
 protected:
  const Uuid authority_ = Uuid::from(810, 821);
  std::shared_ptr<const EcScopeControlKey> key_;

  bool legacyHelperProtocol() const override { return false; }
  void configureEcAuthorization() override {
    ASSERT_NO_FATAL_FAILURE(TestEcNativeRepairService::configureEcAuthorization());
    const auto path = traces_.path() / "retirement.key";
    const int fd = ::open(path.c_str(), O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
    ASSERT_GE(fd, 0);
    const std::string data(32, 'R');
    const auto written = ::write(fd, data.data(), data.size());
    ASSERT_EQ(::close(fd), 0);
    ASSERT_EQ(written, static_cast<ssize_t>(data.size()));
    auto key = EcScopeControlKey::loadFile(std::filesystem::path(path.string()));
    ASSERT_OK(key);
    key_ = std::move(*key);
    config_.storage().set_enable_ec_scope_control(true);
    config_.storage().set_enable_ec_target_retirement(true);
    config_.storage().set_ec_scope_control_key_file(path);
    config_.storage().set_ec_scope_control_authority(fmt::to_string(authority_));
  }

  void checkOriginalPrefix(const EcBeginStageV2Req &fixed, uint64_t revision, bool reopened) {
    // A query sent as the retired writer must fail too. Inspect the original
    // local engine directly, without replaying a mutation or reconciling it.
    auto target = components_->targetMap.getByTargetId(fixed.request.targetId);
    ASSERT_OK(target);
    EcStageRequest query;
    query.operation = EcStageOperation::Query;
    query.identity = fixed.request.identity;
    query.vChainId = fixed.request.vChainId;
    query.targetId = fixed.request.targetId;
    query.operationId = fixed.request.operationId;
    query.integrity = fixed.request.integrity;
    auto raw = (*target)->storageTarget->executeEcStage(query);
    ASSERT_OK(raw);
    ASSERT_TRUE(raw->state.has_value());
    EXPECT_EQ(raw->state->state, 1);
    EXPECT_EQ(raw->state->prefix_bytes, kEcIntegrityBlockBytes);
    EXPECT_EQ(raw->state->revision, revision);
    EXPECT_FALSE(raw->state->pending_block);
    EXPECT_EQ(raw->state->needs_reconcile, reopened);
  }
};

TEST_F(TestEcRetiredWrite, DelayedAppendAndOldRequestsStayRejectedAfterEngineReopen) {
  using namespace std::chrono_literals;
  auto value = prepare({0, 11}, kEcIntegrityBlockBytes + 257, 2);
  ASSERT_OK(value);
  const auto &fixed = value->bindings.targets[0];
  const auto &fragment = value->plan->input().targets[0];
  ASSERT_OK(blockingWait(client_->beginEcStageV2Controlled(fixed, control())));
  EcAppendStageV2Req append{fixed.request, 0, {}, fixed.grant};
  append.payload.data = repair_test::blockBytes(value->data, fragment, 0);
  auto first = blockingWait(client_->appendEcStageV2Controlled(append, control()));
  ASSERT_OK(first);
  ASSERT_EQ(first->prefixBytes, kEcIntegrityBlockBytes);
  const auto revision = first->revision;
  append.blockIndex = 1;
  append.payload.data = repair_test::blockBytes(value->data, fragment, 1);

  auto delay = std::make_shared<StageReplyDropState::ReadDelay>();
  auto entered = delay->entered.get_future();
  {
    std::lock_guard lock(replyDrop_.mutex);
    replyDrop_.delayedAppend = delay;
  }
  auto pending = std::async(std::launch::async, [&] {
    return blockingWait(client_->appendEcStageV2Controlled(append, control()));
  });
  auto release = folly::makeGuard([&] {
    delay->unblock();
    if (pending.valid()) pending.wait();
  });
  ASSERT_EQ(entered.wait_for(5s), std::future_status::ready);
  ASSERT_EQ(pending.wait_for(0s), std::future_status::timeout);
  EcTargetRetirementClaims intent;
  intent.clusterAuthority = authority_;
  intent.nodeId = fragment.endpoint.nodeId;
  intent.chainId = fragment.endpoint.chainId;
  intent.targetId = fragment.endpoint.targetId;
  intent.engineUuid = fragment.endpoint.engineUuid;
  intent.targetIncarnation = fragment.endpoint.targetIncarnation;
  intent.retirementId = Uuid::random();
  intent.nonce = Uuid::random();
  intent.issuedAtSeconds = std::chrono::duration_cast<std::chrono::seconds>(
                               std::chrono::system_clock::now().time_since_epoch()).count();
  intent.expiresAtSeconds = intent.issuedAtSeconds + 120;
  auto request = signEcTargetRetirement(*key_, intent, intent.issuedAtSeconds);
  ASSERT_OK(request);
  auto retired = blockingWait(client_->prepareEcTargetRetirement(*request, key_, control()));
  ASSERT_OK(retired);
  ASSERT_OK(verifyEcTargetRetirementObservation(*key_, *retired, *request));
  ASSERT_EQ(retired->claims.state, EcTargetRetirementState::LocalDataDrained);
  ASSERT_TRUE(retired->claims.durable);
  ASSERT_EQ(retired->claims.inflight, 0u);
  // This RPC reached the handler but had no admission ticket at retirement.
  delay->unblock();
  ASSERT_EQ(pending.wait_for(5s), std::future_status::ready);
  ASSERT_ERROR(pending.get(), StatusCode::kTokenStale);
  ASSERT_NO_FATAL_FAILURE(checkOriginalPrefix(fixed, revision, false));
  const auto replay = [&] {
    ASSERT_ERROR(blockingWait(client_->beginEcStageV2Controlled(fixed, control())), StatusCode::kTokenStale);
    ASSERT_ERROR(blockingWait(client_->appendEcStageV2Controlled(append, control())), StatusCode::kTokenStale);
    ASSERT_ERROR(blockingWait(client_->queryEcStageV2Controlled({fixed.request, fixed.grant}, control())),
                 StatusCode::kTokenStale);
    ASSERT_ERROR(blockingWait(client_->reconcileEcStageV2Controlled({fixed.request, fixed.grant}, control())),
                 StatusCode::kTokenStale);
    ASSERT_ERROR(blockingWait(client_->sealEcStageV2Controlled({fixed.request, fixed.grant}, control())),
                 StatusCode::kTokenStale);
  };
  ASSERT_NO_FATAL_FAILURE(replay());
  ASSERT_NO_FATAL_FAILURE(checkOriginalPrefix(fixed, revision, false));
  ASSERT_NO_FATAL_FAILURE(reopenStorage());
  intent.action = EcTargetRetirementAction::Query;
  intent.nonce = Uuid::random();
  auto query = signEcTargetRetirement(*key_, intent, intent.issuedAtSeconds);
  ASSERT_OK(query);
  auto restored = blockingWait(client_->queryEcTargetRetirement(*query, key_, control()));
  ASSERT_OK(restored);
  ASSERT_OK(verifyEcTargetRetirementObservation(*key_, *restored, *query));
  EXPECT_EQ(restored->claims.retirementDigest, retired->claims.retirementDigest);
  EXPECT_EQ(restored->claims.state, EcTargetRetirementState::LocalDataDrained);
  EXPECT_EQ(restored->claims.inflight, 0u);
  ASSERT_NO_FATAL_FAILURE(replay());
  ASSERT_NO_FATAL_FAILURE(checkOriginalPrefix(fixed, revision, true));

  // The rejection is local to this target. The peer uses the same operation.
  const auto &peer = value->bindings.targets[1];
  ASSERT_OK(blockingWait(client_->beginEcStageV2Controlled(peer, control())));
  ASSERT_NO_FATAL_FAILURE(appendAll(peer.request, peer.grant, value->data.shards[11]));
  ASSERT_OK(blockingWait(client_->sealEcStageV2Controlled({peer.request, peer.grant}, control())));
  auto read = blockingWait(client_->readEcBlockV2Controlled({peer.request, 1, peer.grant}, control()));
  ASSERT_OK(read);
  EXPECT_EQ(read->payload.data, repair_test::blockBytes(value->data, value->plan->input().targets[1], 1));
  ASSERT_NO_FATAL_FAILURE(checkOriginalPrefix(fixed, revision, true));
}
