// Real scope tickets, NativeEcRmwIo, runtime thread and TCP/Engine data I/O.
// Only the result binder is private to this fixture. These tests do not claim
// Meta transactions or production Install47, which have separate native tests.
class RmwReceiverFixtureBinder final : public EcRmwOutputBinder {
 public:
  RmwReceiverFixtureBinder(std::shared_ptr<const EcCapabilityKey> data, std::shared_ptr<const EcRmwKey> key,
                           VerifiedEcStageClock sample, Uuid execution)
      : data_(std::move(data)), key_(std::move(key)), sample_(std::move(sample)), execution_(execution) {}
  CoTryTask<std::array<EcCapabilityV2, 12>> bind(const EcRmwPlan &plan,
                                                const EcRmwComputedCommitment &computed,
                                                client::EcRequestControl control) override {
    auto checkedPlan = EcRmwPlan::create(plan.input());
    CO_RETURN_ON_ERROR(checkedPlan);
    CO_RETURN_ON_ERROR(EcRmwComputationAuthorization::verify(*key_, *checkedPlan, computed, execution_));
    if (!control.workerReceiver || control.workerWindow || !control.helperBootDeadlineMicros)
      co_return makeError(StatusCode::kInvalidArg);
    std::array<EcCapabilityV2, 12> grants;
    for (size_t n = 0; n < grants.size(); ++n) {
      auto issued = credential(plan, n, computed.output.descriptors[n]);
      CO_RETURN_ON_ERROR(issued);
      grants[n] = std::move(*issued);
    }
    observedExecution = computed.executionGrantId;
    observedVersion = computed.version;
    ++calls;
    if (block) {
      entered.set_value();
      co_await release;
    }
    ++completed;
    co_return grants;
  }
  Result<EcCapabilityV2> credential(const EcRmwPlan &plan, size_t n, const EcIntegrityDescriptor &descriptor) const {
    const auto &p = plan.input();
    const auto &target = p.targets[n];
    EcGrantBindingV2 binding;
    binding.engineUuid = target.endpoint.engineUuid;
    binding.targetIncarnation = target.endpoint.targetIncarnation;
    binding.identity = target.identity;
    binding.fragmentOperationId = p.operationId;
    binding.chainId = target.endpoint.chainId;
    binding.targetId = target.endpoint.targetId;
    binding.nodeId = target.endpoint.nodeId;
    binding.expectedLength = descriptor.wholeLength;
    binding.expectedCrc32c = descriptor.wholeCrc32c;
    CHECK_RESULT(hash, digestEcIntegrityV2(target.identity, descriptor));
    binding.integrityDigest = hash;
    binding.ownerUid = p.ownerUid;
    binding.clientNamespace = p.clientNamespace;
    binding.scopeObject = p.object;
    binding.scopeKind = EcGrantScope::WriteOperation;
    binding.scopeId = p.operationId;
    return signEcStageGrant(*data_, sample_, binding, kEcGrantAllRightsV2, 300);
  }
  bool block = false;  // Set before any owned worker starts.
  std::promise<void> entered;
  folly::coro::Baton release;
  std::atomic<size_t> calls{0}, completed{0};
  Uuid observedExecution = Uuid::zero();
  uint16_t observedVersion = 0;

 private:
  std::shared_ptr<const EcCapabilityKey> data_;
  std::shared_ptr<const EcRmwKey> key_;
  VerifiedEcStageClock sample_;
  Uuid execution_;
};

class TestEcRmwReceiverIo : public TestEcRmwNative {
 protected:
  static constexpr uint64_t kLifetime = 30'000'000;
  struct FaultClock {
    enum Mode : unsigned { Live, Expired, Failed, Regressed };
    std::atomic<unsigned> mode{Live};
    std::atomic<uint64_t> end{0};
    std::optional<uint64_t> sample() const {
      switch (mode.load()) {
        case Expired: return end.load();
        case Failed: return std::nullopt;
        case Regressed: return uint64_t{0};
        default: return ecHelperBootMicros();
      }
    }
  };
  struct Receiver {
    std::shared_ptr<EcReadAuthorizationRuntime> clock;
    std::shared_ptr<const EcRmwKey> key;
    std::shared_ptr<const EcCapabilityKey> data;
    std::shared_ptr<FaultClock> fault;
    std::shared_ptr<RmwReceiverFixtureBinder> binder;
    EcRmwGrant grant;
  };
  void SetUp() override {
    ASSERT_NO_FATAL_FAILURE(TestEcRmwNative::SetUp());
    StorageEcStageAuthorizationTestAccess::clock(components_->storageOperator, wall());
  }
  std::function<uint64_t()> wall() const {
    return [calls = wallCalls_] {
      ++*calls;
      return uint64_t{0};
    };
  }
  Result<std::shared_ptr<const EcRmwPlan>> planFor(std::string_view patch, uint64_t index = 0) const {
    auto input = ec_rmw_detail::zeroPlan(patch, 31);
    input.planId = Uuid::from(159000 + index, 1);
    input.operationId = Uuid::from(159000 + index, 2);
    for (size_t n = 0; n < input.targets.size(); ++n) {
      input.targets[n].endpoint = endpoints_[n];
      input.targets[n].identity.allocation = Uuid::from(159000 + index, 100 + n);
    }
    return EcRmwPlan::create(input);
  }
  Result<Receiver> receiverFor(const EcRmwPlan &plan) {
    auto data = components_->sharedEcCapabilityKey();
    auto fault = std::make_shared<FaultClock>();
    CHECK_RESULT(runtime, EcReadAuthorizationRuntime::create(data, nodeId_, kLifetime,
                                                            [fault] { return fault->sample(); }));
    StorageEcStageAuthorizationTestAccess::receiverRuntime(components_->storageOperator, runtime);
    EcStageClockReq request{nodeId_, Uuid::random(), kLifetime};
    CHECK_RESULT(sample, blockingWait(client_->sampleEcStageClockControlled(request, control())));
    CHECK_RESULT(verified, verifyEcStageClockSample(*data, sample, request));
    fault->end.store(sample.window.expiresBootMicros);
    auto key = ec_rmw_detail::AuthorizationTestAccess::key();
    CHECK_RESULT(grant, ec_rmw_detail::AuthorizationTestAccess::receiverGrant(*key, plan, sample.window));
    auto binder = std::make_shared<RmwReceiverFixtureBinder>(data, key, verified, grant.claims.grantId);
    return Receiver{std::move(runtime), std::move(key), std::move(data), std::move(fault), std::move(binder), grant};
  }
  Result<std::shared_ptr<NativeEcRmwIo>> receiverIo(std::shared_ptr<const EcRmwPlan> plan, const Receiver &auth,
                                                   std::shared_ptr<EcRmwResources> resources,
                                                   std::function<void()> onRoute = {},
                                                   std::function<void()> onFence = {}) {
    return makeIo(std::move(plan), auth.grant, auth.key, auth.data, auth.binder, std::move(resources), {},
                  EcRmwRuntime::TransportPolicy::TcpOnly, {}, {}, wall(), std::move(onRoute), std::move(onFence),
                  auth.clock);
  }
  Result<EcScopeRevocation> revocation(const EcRmwPlan &plan) const {
    CHECK_RESULT(loaded, components_->targetMap.getByTargetId(plan.worker().targetId));
    CHECK_RESULT(scope, loaded->storageTarget->ecScopeState());
    EcScopeRevocation request{};
    request.binding.target = scope.second;
    request.binding.kind = 2;
    const auto &p = plan.input();
    std::copy_n(p.object.data, 16, request.binding.object.begin());
    std::copy_n(p.operationId.data, 16, request.binding.scope.begin());
    std::copy_n(p.clientNamespace.data, 16, request.binding.client_namespace.begin());
    request.binding.owner_uid = p.ownerUid.toUnderType();
    std::copy_n(Uuid::from(159, 555).data, 16, request.id.begin());
    request.endpoint_set_digest.fill(0x59);
    return request;
  }
  std::shared_ptr<std::atomic<size_t>> wallCalls_ = std::make_shared<std::atomic<size_t>>(0);
};

TEST_F(TestEcRmwReceiverIo, RuntimeCompletesRealTcpWritesAndAuthenticatesItsOriginalExecutionId) {
  const std::string patch = "receiver-runtime";
  auto plan = planFor(patch);
  ASSERT_OK(plan);
  auto auth = receiverFor(**plan);
  ASSERT_OK(auth);
  auto resources = EcRmwResources::create();
  auto runtime = EcRmwRuntime::create(auth->key, auth->grant.claims.authority, nodeId_, wall(), auth->clock);
  ASSERT_OK(runtime);
  auto io = receiverIo(*plan, *auth, resources);
  SCOPE_EXIT {
    if (io) io->reset();
    EXPECT_TRUE(bool((*runtime)->stopAndJoin()));
    resources->closeAndWait();
  };
  ASSERT_OK(io);
  ASSERT_OK((*runtime)->install(*plan, auth->grant, std::move(*io)));
  const auto id = (*plan)->input().planId;
  ASSERT_OK((*runtime)->put(id, auth->grant, 0, patch));
  ASSERT_OK((*runtime)->submit(id, auth->grant));
  Result<EcRmwObservation> observed = makeError(StorageClientCode::kTimeout);
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
  do {
    observed = blockingWait((*runtime)->waitForCompletion(id, auth->grant));
    ASSERT_OK(observed);
    if (observed->state == EcRmwLocalState::Complete) break;
  } while (std::chrono::steady_clock::now() < deadline);
  ASSERT_EQ(observed->state, EcRmwLocalState::Complete);
  ASSERT_EQ(observed->error, StatusCode::kOK);
  ASSERT_TRUE(observed->sealed);
  ASSERT_EQ(auth->binder->calls.load(), 1u);
  ASSERT_EQ(auth->binder->completed.load(), 1u);
  EXPECT_EQ(auth->binder->observedVersion, kEcRmwReceiverVersion);
  EXPECT_EQ(auth->binder->observedExecution, auth->grant.claims.grantId);
  std::string logical(3, '\0');
  logical += patch;
  auto expected = EcCodec::encode(logical, (*plan)->input().shardBytes);
  ASSERT_OK(expected);
  for (size_t n = 0; n < 12; ++n) {
    const auto &p = (*plan)->input();
    const auto &descriptor = observed->sealed->commitment.descriptors[n];
    auto token = auth->binder->credential(**plan, n, descriptor);
    ASSERT_OK(token);
    EcReadBlockV2Req request;
    request.request.identity = p.targets[n].identity;
    request.request.operationId = p.operationId;
    request.request.vChainId = {p.targets[n].endpoint.chainId, ChainVer(1)};
    request.request.targetId = p.targets[n].endpoint.targetId;
    request.request.integrity = descriptor;
    request.grant = *token;
    auto read = blockingWait(client_->readEcBlockV2Controlled(request, control()));
    ASSERT_OK(read);
    ASSERT_OK(validateEcReadBlockV2(*read, request));
    EXPECT_EQ(read->payload.data, (*expected)[n]);
  }
  ASSERT_OK(resources->acquire());
  EXPECT_EQ(wallCalls_->load(), 0u);
}

TEST_F(TestEcRmwReceiverIo, IdleUploadsReleaseTheirActualTicketOnExpiryFailureRollbackOrStop) {
  using namespace std::chrono_literals;
  for (unsigned fault = 0; fault < 4; ++fault) {
    SCOPED_TRACE(fault);
    auto plan = planFor("idle", 10 + fault);
    ASSERT_OK(plan);
    auto auth = receiverFor(**plan);
    ASSERT_OK(auth);
    auto resources = EcRmwResources::create();
    auto runtime = EcRmwRuntime::create(auth->key, auth->grant.claims.authority, nodeId_, wall(), auth->clock);
    ASSERT_OK(runtime);
    auto io = receiverIo(*plan, *auth, resources);
    std::future<void> drained;
    SCOPE_EXIT {
      if (io) io->reset();
      EXPECT_TRUE(bool((*runtime)->stopAndJoin()));
      resources->closeAndWait();
      if (drained.valid()) drained.wait();
    };
    ASSERT_OK(io);
    ASSERT_OK((*runtime)->install(*plan, auth->grant, std::move(*io)));
    const auto id = (*plan)->input().planId;
    ASSERT_OK((*runtime)->put(id, auth->grant, 0, "idle"));
    ASSERT_ERROR(resources->acquire(), StorageClientCode::kResourceBusy);
    if (fault == 3) auth->clock->stop();
    else auth->fault->mode.store(fault == 0 ? FaultClock::Expired : fault == 1 ? FaultClock::Failed : FaultClock::Regressed);
    ASSERT_ERROR((*runtime)->query(id, auth->grant), StatusCode::kAuthenticationFail);
    // closeAndWait observes real job ownership; it cannot release the ticket.
    drained = std::async(std::launch::async, [resources] { resources->closeAndWait(); });
    ASSERT_EQ(drained.wait_for(5s), std::future_status::ready);
    drained.get();
    auto revoke = revocation(**plan);
    ASSERT_OK(revoke);
    auto loaded = components_->targetMap.getByTargetId((*plan)->worker().targetId);
    ASSERT_OK(loaded);
    auto scope = (*loaded)->storageTarget->ecScopeState();
    ASSERT_OK(scope);
    auto status = scope->first->revoke(*revoke);
    ASSERT_OK(status);
    EXPECT_TRUE(status->durable && status->drained);
    EXPECT_EQ(status->inflight, 0u);
    EXPECT_EQ(auth->binder->calls.load(), 0u);
    EXPECT_EQ(wallCalls_->load(), 0u);
  }
  std::lock_guard lock(replyDrop_.mutex);
  EXPECT_EQ(replyDrop_.beginCalls, 0u);
  EXPECT_EQ(replyDrop_.state.appendCalls, 0u);
  EXPECT_EQ(replyDrop_.state.sealCalls, 0u);
}

TEST_F(TestEcRmwReceiverIo, StopJoinsTheBlockedOwnedBinderBeforeReleasingItsLeaseAndScopeTicket) {
  using namespace std::chrono_literals;
  auto plan = planFor("joined", 20);
  ASSERT_OK(plan);
  auto auth = receiverFor(**plan);
  ASSERT_OK(auth);
  auth->binder->block = true;
  auto entered = auth->binder->entered.get_future();
  auto resources = EcRmwResources::create();
  auto runtime = EcRmwRuntime::create(auth->key, auth->grant.claims.authority, nodeId_, wall(), auth->clock);
  ASSERT_OK(runtime);
  auto io = receiverIo(*plan, *auth, resources);
  std::future<Result<Void>> stopped;
  SCOPE_EXIT {
    auth->binder->release.post();
    if (io) io->reset();
    if (stopped.valid()) stopped.wait();
    EXPECT_TRUE(bool((*runtime)->stopAndJoin()));
    resources->closeAndWait();
  };
  ASSERT_OK(io);
  ASSERT_OK((*runtime)->install(*plan, auth->grant, std::move(*io)));
  const auto id = (*plan)->input().planId;
  ASSERT_OK((*runtime)->put(id, auth->grant, 0, "joined"));
  ASSERT_OK((*runtime)->submit(id, auth->grant));
  ASSERT_EQ(entered.wait_for(5s), std::future_status::ready);
  entered.get();
  auto active = (*runtime)->query(id, auth->grant);
  ASSERT_OK(active);
  ASSERT_EQ(active->state, EcRmwLocalState::Running);
  stopped = std::async(std::launch::async, [&] { return (*runtime)->stopAndJoin(); });
  bool closing = false;
  const auto deadline = std::chrono::steady_clock::now() + 5s;
  while (std::chrono::steady_clock::now() < deadline) {
    auto prepared = (*runtime)->prepareInstall(*plan, auth->grant);
    if (!prepared) {
      ASSERT_ERROR(prepared, StorageClientCode::kResourceBusy);
      closing = true;
      break;
    }
    EXPECT_FALSE(prepared->needed);
    std::this_thread::yield();
  }
  ASSERT_TRUE(closing);
  auth->clock->stop();
  EXPECT_EQ(stopped.wait_for(0ms), std::future_status::timeout);
  EXPECT_EQ(auth->binder->completed.load(), 0u);
  ASSERT_ERROR(resources->acquire(), StorageClientCode::kResourceBusy);
  auto revoke = revocation(**plan);
  ASSERT_OK(revoke);
  auto loaded = components_->targetMap.getByTargetId((*plan)->worker().targetId);
  ASSERT_OK(loaded);
  auto scope = (*loaded)->storageTarget->ecScopeState();
  ASSERT_OK(scope);
  auto pending = scope->first->revoke(*revoke);
  ASSERT_OK(pending);
  EXPECT_TRUE(pending->durable);
  EXPECT_FALSE(pending->drained);
  EXPECT_EQ(pending->inflight, 1u);
  auth->binder->release.post();
  ASSERT_EQ(stopped.wait_for(5s), std::future_status::ready);
  ASSERT_OK(stopped.get());
  EXPECT_EQ(auth->binder->completed.load(), 1u);
  auto finished = scope->first->drainStatus(*revoke);
  ASSERT_OK(finished);
  EXPECT_TRUE(finished->durable && finished->drained);
  EXPECT_EQ(finished->inflight, 0u);
  ASSERT_OK(resources->acquire());
  EXPECT_EQ(wallCalls_->load(), 0u);
  std::lock_guard lock(replyDrop_.mutex);
  EXPECT_EQ(replyDrop_.beginCalls, 0u);
  EXPECT_EQ(replyDrop_.state.appendCalls, 0u);
  EXPECT_EQ(replyDrop_.state.sealCalls, 0u);
}

TEST_F(TestEcRmwReceiverIo, ReceiverFaultAfterTargetLookupRefusesTheFirstDataDispatch) {
  const std::string patch = "route-boundary";
  for (unsigned fault = 0; fault < 4; ++fault) {
    SCOPED_TRACE(fault);
    auto plan = planFor(patch, 30 + fault);
    ASSERT_OK(plan);
    auto auth = receiverFor(**plan);
    ASSERT_OK(auth);
    auto time = auth->clock->sampleGrantTime();
    ASSERT_OK(time);
    auto verified = EcRmwAuthorization::verify(*auth->key, auth->grant, *plan, (*plan)->worker(),
                                               auth->grant.claims.authority, EcRmwRight::Execute, *time);
    ASSERT_OK(verified);
    size_t routes = 0;
    auto onRoute = [&] {
      ++routes;
      if (fault == 3) auth->clock->stop();
      else auth->fault->mode.store(fault == 0 ? FaultClock::Expired : fault == 1 ? FaultClock::Failed : FaultClock::Regressed);
    };
    auto resources = EcRmwResources::create();
    auto io = receiverIo(*plan, *auth, resources, onRoute);
    SCOPE_EXIT {
      if (io) io->reset();
      resources->closeAndWait();
    };
    ASSERT_OK(io);
    ASSERT_ERROR(blockingWait(EcRmwExecution::run(*verified, patch, *io)), StatusCode::kAuthenticationFail);
    EXPECT_EQ(routes, 1u);
    EXPECT_EQ(auth->binder->calls.load(), 1u);
    EXPECT_EQ(auth->binder->completed.load(), 1u);
    EXPECT_EQ(wallCalls_->load(), 0u);
  }
  std::lock_guard lock(replyDrop_.mutex);
  EXPECT_EQ(replyDrop_.beginCalls, 0u);
  EXPECT_EQ(replyDrop_.queryCalls, 0u);
  EXPECT_EQ(replyDrop_.reconcileCalls, 0u);
  EXPECT_EQ(replyDrop_.state.appendCalls, 0u);
  EXPECT_EQ(replyDrop_.state.sealCalls, 0u);
}
