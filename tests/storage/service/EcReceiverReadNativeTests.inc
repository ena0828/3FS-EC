// Included in the existing real StorageService/engine fixture translation unit.
// The test issuer stands in for Meta only at its MAC boundary; Meta transaction
// commit and permission tests are separate from these Storage lifecycle tests.
class TestEcReceiverReadService : public TestEcStageService {
 protected:
  static constexpr uint64_t kBootNow = 10000000;
  static constexpr uint64_t kLifetime = 1000000;
  struct StoredRead {
    EcFragmentAccessV2 request;
    std::string data;
    EcReadPinBinding binding;
  };
  Result<StoredRead> storeForReceiver(size_t length, uint64_t index) {
    StoredRead value;
    value.request = access(length, index, value.data);
    const auto writer = grant(value.request);
    RETURN_ON_ERROR(blockingWait(client_->beginEcStageV2({value.request, writer})));
    for (uint32_t block = 0; block < value.request.integrity.blockCount; ++block) {
      EcAppendStageV2Req append;
      append.request = value.request;
      append.grant = writer;
      append.blockIndex = block;
      append.payload.data = value.data.substr(size_t(block) * kEcIntegrityBlockBytes, kEcIntegrityBlockBytes);
      RETURN_ON_ERROR(blockingWait(client_->appendEcStageV2(append)));
    }
    RETURN_ON_ERROR(blockingWait(client_->sealEcStageV2({value.request, writer})));
    auto &b = value.binding;
    std::copy(instance_.engine.begin(), instance_.engine.end(), b.engineUuid.data);
    std::copy(instance_.incarnation.begin(), instance_.incarnation.end(), b.targetIncarnation.data);
    b.identity = value.request.identity;
    b.fragmentOperationId = value.request.operationId;
    b.chainId = chainId_;
    b.targetId = targetId_;
    b.nodeId = nodeId_;
    b.expectedLength = value.request.integrity.wholeLength;
    b.expectedCrc32c = value.request.integrity.wholeCrc32c;
    CHECK_RESULT(integrity, digestEcIntegrityV2(b.identity, value.request.integrity));
    b.integrityDigest = integrity;
    b.ownerUid = flat::Uid{1234};
    b.clientNamespace = Uuid::from(500, index);
    b.scopeObject = b.identity.object;
    b.scopeKind = EcGrantScope::ReadPin;
    b.scopeId = Uuid::from(600, index);
    b.revision = 1;
    b.descriptorDigest.fill(0x52);
    RETURN_ON_ERROR(validateEcReadPinBinding(b));
    return value;
  }
  Result<Void> installClock(EcReadAuthorizationRuntime::Clock clock) {
    CHECK_RESULT(runtime, EcReadAuthorizationRuntime::create(components_->sharedEcCapabilityKey(), nodeId_,
                                                            kLifetime, std::move(clock)));
    StorageEcStageAuthorizationTestAccess::receiverRuntime(components_->storageOperator, std::move(runtime));
    return Void{};
  }
  Result<EcReadBlockBoundV2Req> approved(const StoredRead &value, bool tcp = false) {
    EcReadPinChallengeReq request;
    request.tag = value.request.tag;
    request.binding = value.binding;
    request.vChainId = value.request.vChainId;
    request.requestedLifetimeMicros = kLifetime;
    auto response = tcp ? blockingWait(messenger_->challengeEcReadPin(address_, request, &options_))
                        : blockingWait(components_->storageOperator.challengeEcReadPin(request));
    RETURN_ON_ERROR(response);
    RETURN_ON_ERROR(response->result);
    CHECK_RESULT(challenge, verifyEcReadReceiverChallenge(*signingKey_, *response->result, value.binding, kLifetime));
    CHECK_RESULT(capability, signEcReceiverReadCapability(*signingKey_, challenge, kLifetime));
    return EcReadBlockBoundV2Req{value.request, 0, std::move(capability)};
  }
  EcScopeBinding scopeBinding(const EcReadPinBinding &binding) const {
    EcScopeBinding out{};
    out.target = instance_;
    out.kind = 1;
    std::copy_n(binding.scopeObject.data, 16, out.object.begin());
    std::copy_n(binding.scopeId.data, 16, out.scope.begin());
    std::copy_n(binding.clientNamespace.data, 16, out.client_namespace.begin());
    out.owner_uid = binding.ownerUid;
    return out;
  }
};

TEST_F(TestEcReceiverReadService, TcpReadUsesReceiverTimeAndChallengeDoesNotPrepareScope) {
  auto stored = storeForReceiver(65543, 152001);
  ASSERT_OK(stored);
  auto now = std::make_shared<std::atomic<uint64_t>>(kBootNow);
  ASSERT_OK(installClock([now] { return std::optional<uint64_t>{now->load()}; }));
  auto wallCalls = std::make_shared<std::atomic<size_t>>(0);
  StorageEcStageAuthorizationTestAccess::clock(components_->storageOperator, [wallCalls] {
    ++*wallCalls;
    return uint64_t{0};
  });
  auto target = components_->targetMap.getByTargetId(targetId_);
  ASSERT_OK(target);
  auto scope = (*target)->storageTarget->ecScopeState();
  ASSERT_OK(scope);
  const auto binding = scopeBinding(stored->binding);
  ASSERT_FALSE(scope->first->tryAdmit(binding));
  auto wire = approved(*stored, true);
  ASSERT_OK(wire);
  ASSERT_FALSE(scope->first->tryAdmit(binding));
  std::string restored;
  for (uint32_t block = 0; block < stored->request.integrity.blockCount; ++block) {
    wire->blockIndex = block;
    auto response = blockingWait(messenger_->readEcBlockBoundV2(address_, *wire, &options_));
    ASSERT_OK(response);
    ASSERT_OK(response->result);
    ASSERT_OK(validateEcReceiverReadBlock(*response->result, wire->request, block, stored->binding));
    restored += response->result->payload.data;
  }
  EXPECT_EQ(restored, stored->data);
  EXPECT_EQ(wallCalls->load(), 0u);
  now->store(kBootNow + kLifetime);
  auto expired = blockingWait(messenger_->readEcBlockBoundV2(address_, *wire, &options_));
  ASSERT_OK(expired);
  ASSERT_ERROR(expired->result, StorageCode::kEcReadReceiverExpired);
  EXPECT_EQ(wallCalls->load(), 0u);
}

TEST_F(TestEcReceiverReadService, WrongInstanceAndRestartAreRejectedWhileReadonlyReadsRemainAllowed) {
  auto stored = storeForReceiver(4097, 152002);
  ASSERT_OK(stored);
  ASSERT_OK(installClock([] { return std::optional<uint64_t>{kBootNow}; }));
  EcReadPinChallengeReq wrong;
  wrong.binding = stored->binding;
  wrong.binding.targetIncarnation = Uuid::random();
  wrong.vChainId = stored->request.vChainId;
  wrong.requestedLifetimeMicros = kLifetime;
  auto denied = blockingWait(components_->storageOperator.challengeEcReadPin(wrong));
  ASSERT_OK(denied);
  ASSERT_ERROR(denied->result, StatusCode::kAuthenticationFail);
  auto wire = approved(*stored);
  ASSERT_OK(wire);
  ASSERT_OK(installClock([] { return std::optional<uint64_t>{kBootNow}; }));
  auto stale = blockingWait(components_->storageOperator.readEcBlockBoundV2(*wire));
  ASSERT_OK(stale);
  ASSERT_ERROR(stale->result, StorageCode::kEcReadRuntimeChanged);
  wire = approved(*stored);
  ASSERT_OK(wire);
  ASSERT_TRUE(config_.storage().set_read_only(true));
  auto read = blockingWait(components_->storageOperator.readEcBlockBoundV2(*wire));
  ASSERT_OK(read);
  ASSERT_OK(read->result);
  EXPECT_EQ(read->result->payload.data, stored->data);
  ASSERT_NO_FATAL_FAILURE(publishRouting(true));
  auto changed = blockingWait(components_->storageOperator.readEcBlockBoundV2(*wire));
  ASSERT_OK(changed);
  ASSERT_ERROR(changed->result, StorageCode::kTargetStateInvalid);
}

TEST_F(TestEcReceiverReadService, DeadlineFailureAndRollbackAreRecheckedAtEveryActualWorkerBoundary) {
  enum class Boundary { BeforeScope, AfterScope, BeforeData, BeforeDelivery };
  enum class Fault { Expired, Failed, Backwards };
  struct Probe {
    bool armed = false, returned = false, data = false, cut = false;
    size_t admission = 0;
    Boundary boundary;
    Fault fault;
  };
  uint64_t index = 152010;
  auto &op = components_->storageOperator;
  for (auto boundary : {Boundary::BeforeScope, Boundary::AfterScope, Boundary::BeforeData, Boundary::BeforeDelivery}) {
    for (auto fault : {Fault::Expired, Fault::Failed, Fault::Backwards}) {
      SCOPED_TRACE(::testing::Message() << "boundary=" << int(boundary) << " fault=" << int(fault));
      auto stored = storeForReceiver(4097, index++);
      ASSERT_OK(stored);
      auto probe = std::make_shared<Probe>();
      probe->boundary = boundary;
      probe->fault = fault;
      ASSERT_OK(installClock([probe, &op]() -> std::optional<uint64_t> {
        if (!probe->armed) return kBootNow;
        const bool worker = StorageEcStageAuthorizationTestAccess::onUpdateWorker(op);
        bool cut = false;
        if (worker && !probe->returned) {
          ++probe->admission;
          cut = (probe->boundary == Boundary::BeforeScope && probe->admission == 1) ||
                (probe->boundary == Boundary::AfterScope && probe->admission == 3);
        } else if (worker) {
          probe->data = true;
          cut = probe->boundary == Boundary::BeforeData;
        } else if (probe->admission) {
          probe->returned = true;
          cut = probe->data && probe->boundary == Boundary::BeforeDelivery;
        }
        if (!cut) return kBootNow;
        probe->cut = true;
        if (probe->fault == Fault::Failed) return std::nullopt;
        return probe->fault == Fault::Backwards ? kBootNow - 1 : kBootNow + kLifetime;
      }));
      auto wire = approved(*stored);
      ASSERT_OK(wire);
      probe->armed = true;
      auto response = blockingWait(op.readEcBlockBoundV2(*wire));
      ASSERT_OK(response);
      ASSERT_ERROR(response->result, fault == Fault::Expired ? StorageCode::kEcReadReceiverExpired
                                                             : StorageCode::kEcReadClockInvalid);
      EXPECT_TRUE(probe->cut);
      if (boundary == Boundary::BeforeDelivery) EXPECT_TRUE(probe->data && probe->returned);
      auto target = components_->targetMap.getByTargetId(targetId_);
      ASSERT_OK(target);
      auto scope = (*target)->storageTarget->ecScopeState();
      ASSERT_OK(scope);
      EcScopeRevocation revoke{};
      revoke.binding = scopeBinding(stored->binding);
      std::copy_n(Uuid::random().data, 16, revoke.id.begin());
      revoke.endpoint_set_digest.fill(0x72);
      auto drained = scope->first->revoke(revoke);
      ASSERT_OK(drained);
      EXPECT_TRUE(drained->durable && drained->drained);
      EXPECT_EQ(drained->inflight, 0u);
    }
  }
}

TEST_F(TestEcReceiverReadService, CancelledReadRetainsItsTicketUntilTheActualQueuedJobCompletes) {
  using namespace std::chrono_literals;
  auto stored = storeForReceiver(4097, 152030);
  ASSERT_OK(stored);
  struct Gate {
    std::mutex mutex;
    std::condition_variable cv;
    bool armed = false, admission = false, returned = false, release = false, entered = false;
    std::promise<void> enteredPromise;
    void unblock() {
      std::lock_guard lock(mutex);
      release = true;
      cv.notify_all();
    }
  };
  auto gate = std::make_shared<Gate>();
  auto entered = gate->enteredPromise.get_future();
  auto &op = components_->storageOperator;
  ASSERT_OK(installClock([gate, &op]() -> std::optional<uint64_t> {
    std::unique_lock lock(gate->mutex);
    if (!gate->armed) return kBootNow;
    const bool worker = StorageEcStageAuthorizationTestAccess::onUpdateWorker(op);
    if (worker && gate->returned) {
      if (!gate->entered) {
        gate->entered = true;
        gate->enteredPromise.set_value();
      }
      gate->cv.wait(lock, [&] { return gate->release; });
      return kBootNow + kLifetime;
    }
    if (worker) gate->admission = true;
    if (!worker && gate->admission) gate->returned = true;
    return kBootNow;
  }));
  auto wire = approved(*stored);
  ASSERT_OK(wire);
  {
    std::lock_guard lock(gate->mutex);
    gate->armed = true;
  }
  CancellationSource cancel;
  auto future = std::async(std::launch::async, [&] {
    return blockingWait(folly::coro::co_withCancellation(cancel.getToken(), op.readEcBlockBoundV2(*wire)));
  });
  SCOPE_EXIT {
    gate->unblock();
    if (future.valid()) future.wait();
  };
  ASSERT_EQ(entered.wait_for(5s), std::future_status::ready);
  cancel.requestCancellation();
  EXPECT_EQ(future.wait_for(20ms), std::future_status::timeout);
  auto target = components_->targetMap.getByTargetId(targetId_);
  ASSERT_OK(target);
  auto scope = (*target)->storageTarget->ecScopeState();
  ASSERT_OK(scope);
  EcScopeRevocation revoke{};
  revoke.binding = scopeBinding(stored->binding);
  std::copy_n(Uuid::random().data, 16, revoke.id.begin());
  revoke.endpoint_set_digest.fill(0x73);
  auto pending = scope->first->revoke(revoke);
  ASSERT_OK(pending);
  EXPECT_TRUE(pending->durable);
  EXPECT_FALSE(pending->drained);
  EXPECT_EQ(pending->inflight, 1u);
  gate->unblock();
  auto response = future.get();
  ASSERT_OK(response);
  ASSERT_ERROR(response->result, StorageCode::kEcReadReceiverExpired);
  auto drained = scope->first->drainStatus(revoke);
  ASSERT_OK(drained);
  EXPECT_TRUE(drained->drained);
  EXPECT_EQ(drained->inflight, 0u);
}
