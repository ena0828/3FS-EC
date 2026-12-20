// Whole-fragment methods on the actual TCP/Engine fixture. Runtime replacement
// below tests the authorization incarnation; it is not a process/engine restart.
class TestEcFragmentReceiverService : public TestEcAuthorizedService {
 protected:
  static constexpr uint64_t kBoot = 10'000'000;
  static constexpr uint64_t kLifetime = 1'000'000;
  enum class Boundary : unsigned { None, Worker, Delivery, Failed };
  struct ClockState {
    std::atomic<uint64_t> now{kBoot}, end{kBoot + kLifetime};
    std::atomic<Boundary> boundary{Boundary::None};
    std::atomic<bool> workerSeen{false};
    std::atomic<size_t> workerSamples{0};
    std::atomic<size_t> wallCalls{0};
  };
  void SetUp() override {
    ASSERT_NO_FATAL_FAILURE(TestEcAuthorizedService::SetUp());
    ASSERT_OK(installClock());
    StorageEcAuthorizationTestAccess::clock(components_->storageOperator, [state = clock_] {
      ++state->wallCalls;
      return uint64_t{0};
    });
  }
  Result<Void> installClock() {
    auto *op = &components_->storageOperator;
    CHECK_RESULT(runtime, EcReadAuthorizationRuntime::create(components_->sharedEcCapabilityKey(), nodeId_,
                                                            kLifetime, [op, state = clock_]() -> std::optional<uint64_t> {
      const auto fault = state->boundary.load();
      if (fault == Boundary::Failed) return std::nullopt;
      const bool worker = StorageEcStageAuthorizationTestAccess::onUpdateWorker(*op);
      auto samples = state->workerSamples.load();
      if (worker) {
        state->workerSeen.store(true);
        samples = state->workerSamples.fetch_add(1) + 1;
      }
      // The worker authorization samples twice before Engine I/O. Completion
      // may resume inline on that same worker, so thread identity alone is
      // insufficient to distinguish the final output validation.
      if ((worker && fault == Boundary::Worker) ||
          (fault == Boundary::Delivery && (worker ? samples > 2 : samples >= 2))) return state->end.load();
      return state->now.load();
    }));
    runtime_ = runtime;
    StorageEcStageAuthorizationTestAccess::receiverRuntime(*op, std::move(runtime));
    return Void{};
  }
  void arm(Boundary boundary) {
    clock_->workerSeen.store(false);
    clock_->workerSamples.store(0);
    clock_->boundary.store(boundary);
  }
  void advance() {
    clock_->now.store(clock_->end.load());
    arm(Boundary::None);
  }
  Result<EcCapability> receiverGrant(const EcCreateReq &request, uint8_t rights = 7, bool readPin = false) {
    EcStageClockReq sampleRequest{nodeId_, Uuid::random(), kLifetime};
    client::EcRequestControl control{std::chrono::steady_clock::now() + std::chrono::seconds(5), {}};
    CHECK_RESULT(sample, blockingWait(client_->sampleEcStageClockControlled(sampleRequest, control)));
    CHECK_RESULT(verified, verifyEcStageClockSample(*signingKey_, sample, sampleRequest));
    EcGrantBinding binding;
    binding.identity = request.identity;
    binding.fragmentOperationId = request.operationId;
    binding.chainId = request.vChainId.chainId;
    binding.targetId = request.targetId;
    binding.nodeId = nodeId_;
    binding.expectedLength = request.payload.data.size();
    binding.expectedCrc32c = ~request.checksum.value;
    binding.ownerUid = flat::Uid(1234);
    binding.clientUuid = Uuid::from(55, 66);
    binding.scopeObject = request.identity.object;
    binding.scopeKind = readPin ? EcGrantScope::ReadPin : EcGrantScope::WriteOperation;
    binding.scopeId = Uuid::from(161, readPin ? 1 : 2);
    clock_->end.store(sample.window.expiresBootMicros);
    return signEcReceiverFragmentGrant(*signingKey_, verified, binding, rights, 1);
  }
  std::shared_ptr<ClockState> clock_ = std::make_shared<ClockState>();
  std::shared_ptr<EcReadAuthorizationRuntime> runtime_;
};

TEST_F(TestEcFragmentReceiverService, WholeFragmentTcpRoundtripUsesReceiverTimeAndExactMethodRights) {
  for (size_t length : {size_t{0}, size_t{65543}}) {
    const auto create = createRequest(length, 161000 + length);
    auto grant = receiverGrant(create);
    ASSERT_OK(grant);
    EXPECT_EQ(grant->claims.version, kEcFragmentReceiverGrantVersion);
    ASSERT_OK(blockingWait(client_->authorizedCreateEcFragment({create, *grant})));
    auto read = blockingWait(client_->authorizedReadEcFragment({readFor(create), *grant}));
    ASSERT_OK(read);
    EXPECT_EQ(read->payload.data, create.payload.data);
    ASSERT_OK(blockingWait(client_->authorizedReconcileEcFragment({reconcileFor(create), *grant})));
    auto readPin = receiverGrant(create, static_cast<uint8_t>(EcGrantRight::Read), true);
    ASSERT_OK(readPin);
    auto pinned = blockingWait(client_->authorizedReadEcFragment({readFor(create), *readPin}));
    ASSERT_OK(pinned);
    EXPECT_EQ(pinned->payload.data, create.payload.data);
    ASSERT_ERROR(blockingWait(client_->authorizedCreateEcFragment({create, *readPin})), StatusCode::kAuthenticationFail);
    ASSERT_ERROR(blockingWait(client_->authorizedReconcileEcFragment({reconcileFor(create), *readPin})),
                 StatusCode::kAuthenticationFail);
    ASSERT_ERROR(blockingWait(client_->createEcFragment(create)), StatusCode::kAuthenticationFail);
    ASSERT_ERROR(blockingWait(client_->readEcFragment(readFor(create))), StatusCode::kAuthenticationFail);
    ASSERT_ERROR(blockingWait(client_->reconcileEcFragment(reconcileFor(create))), StatusCode::kAuthenticationFail);
  }
  EXPECT_EQ(clock_->wallCalls.load(), 0u);
}

TEST_F(TestEcFragmentReceiverService, AuthorizationRuntimeRestartAndClockFailureNeverFallBackToWallTime) {
  const auto create = createRequest(4097, 161201);
  auto original = receiverGrant(create);
  ASSERT_OK(original);
  ASSERT_OK(blockingWait(client_->authorizedCreateEcFragment({create, *original})));
  const auto firstRuntime = runtime_->runtime();
  runtime_->stop();
  EcAuthorizedReadReq read{readFor(create), *original};
  auto stopped = blockingWait(messenger_->authorizedReadEcFragment(address_, read, &options_));
  ASSERT_OK(stopped);
  ASSERT_ERROR(stopped->result, StorageClientCode::kRequestCanceled);
  ASSERT_OK(installClock());
  EXPECT_NE(runtime_->runtime(), firstRuntime);
  ASSERT_ERROR(blockingWait(client_->authorizedReadEcFragment(read)), StatusCode::kAuthenticationFail);
  auto fresh = receiverGrant(create);
  ASSERT_OK(fresh);
  read.grant = *fresh;
  auto reopened = blockingWait(client_->authorizedReadEcFragment(read));
  ASSERT_OK(reopened);
  EXPECT_EQ(reopened->payload.data, create.payload.data);
  ASSERT_OK(blockingWait(client_->authorizedReconcileEcFragment({reconcileFor(create), *fresh})));
  arm(Boundary::Failed);
  auto failed = blockingWait(messenger_->authorizedReadEcFragment(address_, read, &options_));
  ASSERT_OK(failed);
  ASSERT_ERROR(failed->result, StorageCode::kEcReadClockInvalid);
  arm(Boundary::None);
  auto latched = blockingWait(messenger_->authorizedReadEcFragment(address_, read, &options_));
  ASSERT_OK(latched);
  ASSERT_ERROR(latched->result, StorageCode::kEcReadClockInvalid);
  ASSERT_OK(installClock());
  auto renewed = receiverGrant(create);
  ASSERT_OK(renewed);
  ASSERT_ERROR(blockingWait(client_->authorizedReadEcFragment(read)), StatusCode::kAuthenticationFail);
  auto recovered = blockingWait(client_->authorizedReadEcFragment({readFor(create), *renewed}));
  ASSERT_OK(recovered);
  EXPECT_EQ(recovered->payload.data, create.payload.data);
  EXPECT_EQ(clock_->wallCalls.load(), 0u);
}

TEST_F(TestEcFragmentReceiverService, WorkerRefusalAndPostCommitExpiryKeepDifferentDurabilityOutcomes) {
  const auto refused = createRequest(257, 161301);
  auto first = receiverGrant(refused);
  ASSERT_OK(first);
  arm(Boundary::Worker);
  ASSERT_ERROR(blockingWait(client_->authorizedCreateEcFragment({refused, *first})), StatusCode::kAuthenticationFail);
  EXPECT_TRUE(clock_->workerSeen.load());
  advance();
  auto retry = receiverGrant(refused);
  ASSERT_OK(retry);
  ASSERT_OK(blockingWait(client_->authorizedCreateEcFragment({refused, *retry})));

  const auto committed = createRequest(65543, 161302);
  auto original = receiverGrant(committed);
  ASSERT_OK(original);
  arm(Boundary::Delivery);
  ASSERT_ERROR(blockingWait(client_->authorizedCreateEcFragment({committed, *original})), StorageCode::kEcSealOutcomeUnknown);
  EXPECT_TRUE(clock_->workerSeen.load());
  advance();
  ASSERT_ERROR(blockingWait(client_->authorizedReadEcFragment({readFor(committed), *original})), StatusCode::kAuthenticationFail);
  auto renewed = receiverGrant(committed);
  ASSERT_OK(renewed);
  auto durable = blockingWait(client_->authorizedReadEcFragment({readFor(committed), *renewed}));
  ASSERT_OK(durable);
  EXPECT_EQ(durable->payload.data, committed.payload.data);
  ASSERT_OK(blockingWait(client_->authorizedReconcileEcFragment({reconcileFor(committed), *renewed})));
  arm(Boundary::Delivery);
  ASSERT_ERROR(blockingWait(client_->authorizedReconcileEcFragment({reconcileFor(committed), *renewed})),
               StorageCode::kEcSealOutcomeUnknown);
  EXPECT_TRUE(clock_->workerSeen.load());
  advance();
  auto final = receiverGrant(committed);
  ASSERT_OK(final);
  arm(Boundary::Delivery);
  ASSERT_ERROR(blockingWait(client_->authorizedReadEcFragment({readFor(committed), *final})), StatusCode::kAuthenticationFail);
  EXPECT_TRUE(clock_->workerSeen.load());
  advance();
  auto visible = receiverGrant(committed);
  ASSERT_OK(visible);
  auto recovered = blockingWait(client_->authorizedReadEcFragment({readFor(committed), *visible}));
  ASSERT_OK(recovered);
  EXPECT_EQ(recovered->payload.data, committed.payload.data);
  EXPECT_EQ(clock_->wallCalls.load(), 0u);
}
