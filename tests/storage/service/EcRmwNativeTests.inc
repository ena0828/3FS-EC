// Included inside TestEcStageService.cc's existing anonymous namespace.
// This is actual TCP/Engine I/O with a PRIVATE fixture binder. It does not
// claim a mode4 birth/WRITE ACL/Meta issuance or root-publication end-to-end test.
class RmwFixtureBinder final : public EcRmwOutputBinder {
 public:
  RmwFixtureBinder(std::shared_ptr<const EcCapabilityKey> key, std::shared_ptr<const EcRmwKey> rmw)
      : key_(std::move(key)),
        rmw_(std::move(rmw)) {}
  CoTryTask<std::array<EcCapabilityV2, 12>> bind(const EcRmwPlan &plan,
                                                 const EcRmwComputedCommitment &computed,
                                                 client::EcRequestControl) override {
    auto checkedPlan = EcRmwPlan::create(plan.input());
    CO_RETURN_ON_ERROR(checkedPlan);
    auto verified = EcRmwComputationAuthorization::verify(*rmw_, *checkedPlan, computed);
    CO_RETURN_ON_ERROR(verified);
    const auto &output = computed.output;
    if (first_ && (first_->planDigest != output.planDigest || first_->logicalSha256 != output.logicalSha256 ||
                   first_->descriptors != output.descriptors))
      co_return makeError(StatusCode::kTokenMismatch);
    first_ = output;
    std::array<EcCapabilityV2, 12> grants;
    for (size_t i = 0; i < 12; ++i) {
      auto token = credential(plan, i, output.descriptors[i]);
      if (!token) co_return makeError(std::move(token.error()));
      grants[i] = std::move(*token);
    }
    if (alterLastAfterSigning) grants.back().claims.rights = kEcGrantAllRightsV2;
    co_return grants;
  }
  Result<EcCapabilityV2> credential(const EcRmwPlan &plan, size_t i, const EcIntegrityDescriptor &d) const {
    const auto &p = plan.input();
    const auto &t = p.targets[i];
    EcGrantClaimsV2 c;
    c.engineUuid = t.endpoint.engineUuid;
    c.targetIncarnation = t.endpoint.targetIncarnation;
    c.identity = t.identity;
    c.fragmentOperationId = p.operationId;
    c.chainId = t.endpoint.chainId;
    c.targetId = t.endpoint.targetId;
    c.nodeId = t.endpoint.nodeId;
    c.expectedLength = d.wholeLength;
    c.expectedCrc32c = d.wholeCrc32c;
    CHECK_RESULT(hash, digestEcIntegrityV2(t.identity, d));
    c.integrityDigest = hash;
    c.ownerUid = p.ownerUid;
    c.clientNamespace = p.clientNamespace;
    c.scopeObject = p.object;
    c.scopeKind = EcGrantScope::WriteOperation;
    c.scopeId = p.operationId;
    c.rights = i + 1 == p.targets.size() ? lastRights : kEcGrantAllRightsV2;
    c.grantId = Uuid::random();
    c.issuedAtSeconds = 1000;
    c.expiresAtSeconds = 1100;
    return signEcGrantV2(*key_, c, 1000);
  }

  uint16_t lastRights = kEcGrantAllRightsV2;
  bool alterLastAfterSigning = false;

 private:
  std::shared_ptr<const EcCapabilityKey> key_;
  std::shared_ptr<const EcRmwKey> rmw_;
  std::optional<EcRmwOutputCommitment> first_;
};
class TestEcRmwNative : public TestEcNativeRepairService {
 protected:
  Result<std::shared_ptr<NativeEcRmwIo>> makeIo(std::shared_ptr<const EcRmwPlan> plan,
                                                const EcRmwGrant &grant,
                                                std::shared_ptr<const EcRmwKey> key,
                                                std::shared_ptr<const EcCapabilityKey> data,
                                                std::shared_ptr<EcRmwOutputBinder> binder,
                                                std::shared_ptr<EcRmwResources> resources,
                                                std::array<EcCapabilityV2, 12> reads = {},
                                                client::EcRequestControl::TransportPolicy transport =
                                                    client::EcRequestControl::TransportPolicy::TcpOnly,
                                                std::shared_ptr<EcRmwJobLease> lease = {},
                                                folly::CancellationToken cancellation = {},
                                                std::function<uint64_t()> clock = [] { return uint64_t{1000}; },
                                                std::function<void()> onRoute = {},
                                                std::function<void()> onFence = {},
                                                std::shared_ptr<EcReadAuthorizationRuntime> receiver = {}) {
    CHECK_RESULT(loaded, components_->targetMap.getByTargetId(plan->worker().targetId));
    auto target = loaded->storageTarget;
    CHECK_RESULT(state, target->ecScopeState());
    EcScopeBinding binding{};
    binding.target = state.second;
    binding.kind = 2;
    const auto &p = plan->input();
    std::copy(std::begin(p.object.data), std::end(p.object.data), binding.object.begin());
    std::copy(std::begin(p.operationId.data), std::end(p.operationId.data), binding.scope.begin());
    std::copy(std::begin(p.clientNamespace.data), std::end(p.clientNamespace.data), binding.client_namespace.begin());
    binding.owner_uid = p.ownerUid.toUnderType();
    RETURN_ON_ERROR(state.first->prepare(binding));
    auto ticket = state.first->tryAdmit(binding);
    RETURN_ON_ERROR(ticket);
    if (!lease) {
      CHECK_RESULT(acquired, resources->acquire());
      lease = std::move(acquired);
    }
    const auto actual = state.second;
    const auto targetId = plan->worker().targetId;
    auto requestControl = control();
    requestControl.transport = transport;
    requestControl.cancellation = std::move(cancellation);
    if (receiver) {
      requestControl.workerReceiver = receiver->sendFence();
      requestControl.helperBootDeadlineMicros = grant.claims.receiver.expiresBootMicros;
    }
    return NativeEcRmwIo::create(
        plan,
        grant,
        std::move(key),
        std::move(data),
        Uuid::from(91, 92),
        plan->worker(),
        target,
        std::move(*ticket),
        std::move(lease),
        client_,
        std::move(reads),
        std::move(binder),
        [onRoute = std::move(onRoute)](const EcScopeEndpoint &e) -> Result<VersionedChainId> {
          if (onRoute) onRoute();
          return VersionedChainId{e.chainId, ChainVer(1)};
        },
        std::move(clock),
        [this, target, targetId, actual, onFence = std::move(onFence)]() -> Result<Void> {
          CHECK_RESULT(current, components_->targetMap.getByTargetId(targetId));
          if (current->storageTarget != target) return makeError(StorageCode::kTargetStateInvalid);
          if (onFence) onFence();
          return target->checkEcScopeTarget(actual);
        },
        requestControl,
        std::move(receiver));
  }
};
TEST_F(TestEcRmwNative, ReceivingRenewalKeepsAcknowledgedBlocksUntilCommit) {
  using namespace ec_rmw_detail;
  using namespace std::chrono_literals;
  using Clock = std::chrono::steady_clock;
  constexpr auto tcp = EcRmwRuntime::TransportPolicy::TcpOnly;
  const std::string patch(kEcRmwPatchBlockBytes + 9, 'p');
  const auto first = std::string_view(patch).substr(0, kEcRmwPatchBlockBytes);
  const auto last = std::string_view(patch).substr(kEcRmwPatchBlockBytes);
  auto input = zeroPlan(patch);
  for (size_t i = 0; i < 12; ++i) input.targets[i].endpoint = endpoints_[i];
  auto plan = EcRmwPlan::create(input);
  ASSERT_OK(plan);
  auto key = AuthorizationTestAccess::key();
  auto grant = AuthorizationTestAccess::grant(*key, **plan);
  auto shortGrant = AuthorizationTestAccess::grant(*key, **plan, kEcRmwAllRights, 901);
  ASSERT_OK(grant);
  ASSERT_OK(shortGrant);
  auto data = std::make_shared<EcCapabilityKey>(std::span<const uint8_t, 32>(keyBytes_));
  auto binder = std::make_shared<RmwFixtureBinder>(data, key);
  auto resources = EcRmwResources::create();
  const auto caller = std::this_thread::get_id();
  unsigned expireAt = 0;
  auto runtime = EcRmwRuntime::create(key, Uuid::from(91, 92), (*plan)->worker().nodeId, [&] {
    if (std::this_thread::get_id() == caller && expireAt && !--expireAt) return uint64_t{1001};
    return uint64_t{1000};
  });
  ASSERT_OK(runtime);
  auto cleanup = folly::makeGuard([&] {
    EXPECT_TRUE(bool((*runtime)->stopAndJoin()));
    resources->closeAndWait();
  });
  auto io = makeIo(*plan, *grant, key, data, binder, resources);
  ASSERT_OK(io);
  ASSERT_OK((*runtime)->install(*plan, *grant, std::move(*io)));
  const auto id = input.planId;
  auto upload = AuthorizationTestAccess::grant(*key, **plan, uint16_t(EcRmwRight::Upload));
  ASSERT_OK(upload);
  ASSERT_ERROR((*runtime)->put(id, *upload, 0, first), StatusCode::kAuthenticationFail);
  auto empty = (*runtime)->query(id, *grant);
  ASSERT_OK(empty);
  ASSERT_TRUE(empty->received.none());
  auto ack = (*runtime)->put(id, *grant, 0, first);
  ASSERT_OK(ack);
  ASSERT_EQ(ack->state, EcRmwLocalState::Receiving);
  ASSERT_TRUE(ack->received[0]);
  const auto original = RuntimeTestAccess::receivingBuffer(**runtime);
  ASSERT_GE(original.second, patch.size());
  const auto retained = [&] {
    auto old = (*runtime)->query(id, *grant);
    ASSERT_OK(old);
    ASSERT_EQ(old->state, EcRmwLocalState::Receiving);
    ASSERT_EQ(old->received.count(), 1);
    ASSERT_TRUE(old->received[0]);
    ASSERT_ERROR((*runtime)->put(id, *grant, 0, std::string(first.size(), 'x')), StatusCode::kTokenMismatch);
    ASSERT_ERROR(resources->acquire(), StorageClientCode::kResourceBusy);
  };
  // The installer can also unwind immediately after prepare, before it
  // acquires any new scope ticket. No successful Install has taken place.
  ASSERT_OK((*runtime)->prepareInstall(*plan, *grant));
  ASSERT_NO_FATAL_FAILURE(retained());
  ASSERT_ERROR((*runtime)->prepareInstall(*plan, *grant, tcp, Clock::now()), StorageClientCode::kTimeout);
  ASSERT_NO_FATAL_FAILURE(retained());
  // A canceled candidate releases its slot, never the original job lease.
  {
    auto prepared = (*runtime)->prepareInstall(*plan, *grant);
    ASSERT_OK(prepared);
    ASSERT_TRUE(prepared->renewal);
    ASSERT_ERROR((*runtime)->prepareInstall(*plan, *grant), StorageClientCode::kResourceBusy);
    folly::CancellationSource cancel;
    auto next = makeIo(*plan, *grant, key, data, binder, resources, {}, tcp, prepared->renewal->lease, cancel.getToken());
    ASSERT_OK(next);
    cancel.requestCancellation();
    ASSERT_ERROR((*runtime)->install(*plan, *grant, std::move(*next), prepared->renewal),
                 StorageClientCode::kRequestCanceled);
    ASSERT_NO_FATAL_FAILURE(retained());
  }
  for (bool expireGrant : {false, true}) {
    SCOPED_TRACE(expireGrant);
    const auto &token = expireGrant ? *shortGrant : *grant;
    const auto deadline = Clock::now() + (expireGrant ? 10s : 200ms);
    auto prepared = (*runtime)->prepareInstall(*plan, token, tcp, deadline);
    ASSERT_OK(prepared);
    ASSERT_TRUE(prepared->needed && prepared->renewal);
    auto next = makeIo(*plan, token, key, data, binder, resources, {}, tcp, prepared->renewal->lease);
    ASSERT_OK(next);
    // Cross the deadline after admission, or the signed expiry between
    // install's entry check and its locked replacement. The old grant stays live.
    if (expireGrant)
      expireAt = 2;
    else
      std::this_thread::sleep_until(deadline);
    ASSERT_ERROR((*runtime)->install(*plan, token, std::move(*next), prepared->renewal),
                 expireGrant ? StatusCode::kAuthenticationFail : StorageClientCode::kTimeout);
    ASSERT_EQ(expireAt, 0);
    ASSERT_NO_FATAL_FAILURE(retained());
  }
  // Corruption in an untrusted block may become visible only at Submit.
  // A successful replacement must allow that block to be corrected.
  auto bad = (*runtime)->put(id, *grant, 1, std::string(last.size(), 'z'));
  ASSERT_OK(bad);
  ASSERT_EQ(bad->received.count(), 2);
  ASSERT_ERROR((*runtime)->submit(id, *grant), StatusCode::kDataCorruption);
  ASSERT_ERROR((*runtime)->put(id, *grant, 1, last), StatusCode::kTokenMismatch);
  {
    auto prepared = (*runtime)->prepareInstall(*plan, *grant);
    ASSERT_OK(prepared);
    ASSERT_TRUE(prepared->renewal);
    auto next = makeIo(*plan, *grant, key, data, binder, resources, {}, tcp, prepared->renewal->lease);
    ASSERT_OK(next);
    ASSERT_OK((*runtime)->install(*plan, *grant, std::move(*next), prepared->renewal));
    auto fresh = (*runtime)->query(id, *grant);
    ASSERT_OK(fresh);
    ASSERT_EQ(fresh->state, EcRmwLocalState::Receiving);
    ASSERT_TRUE(fresh->received.none());
    auto replayIo = makeIo(*plan, *grant, key, data, binder, resources, {}, tcp, prepared->renewal->lease);
    ASSERT_OK(replayIo);
    ASSERT_ERROR((*runtime)->install(*plan, *grant, std::move(*replayIo), prepared->renewal),
                 StatusCode::kTokenMismatch);
    const auto renewed = RuntimeTestAccess::receivingBuffer(**runtime);
    ASSERT_TRUE(original == renewed);
    RecordProperty("reused_patch_capacity_bytes", std::to_string(renewed.second));
    auto tail = (*runtime)->put(id, *grant, 1, last);
    ASSERT_OK(tail);
    ASSERT_EQ(tail->received.count(), 1);
    ASSERT_FALSE(tail->received[0]);
    ASSERT_ERROR((*runtime)->submit(id, *grant), StorageClientCode::kResourceBusy);
  }
  // Submit on the original upload wins while another candidate is in admission.
  {
    auto prepared = (*runtime)->prepareInstall(*plan, *grant);
    ASSERT_OK(prepared);
    ASSERT_TRUE(prepared->renewal);
    auto next = makeIo(*plan, *grant, key, data, binder, resources, {}, tcp, prepared->renewal->lease);
    ASSERT_OK(next);
    ASSERT_OK((*runtime)->put(id, *grant, 0, first));
    ASSERT_OK((*runtime)->submit(id, *grant));
    ASSERT_OK((*runtime)->install(*plan, *grant, std::move(*next), prepared->renewal));
  }
  const auto until = Clock::now() + 30s;
  for (;;) {
    auto observed = blockingWait((*runtime)->waitForCompletion(id, *grant));
    ASSERT_OK(observed);
    ASSERT_NE(observed->state, EcRmwLocalState::Receiving);
    if (observed->state == EcRmwLocalState::Complete) {
      ASSERT_EQ(observed->error, StatusCode::kOK);
      ASSERT_TRUE(observed->sealed);
      ASSERT_EQ(observed->received.count(), 2);
      break;
    }
    ASSERT_LT(Clock::now(), until);
  }
  auto replay = (*runtime)->prepareInstall(*plan, *grant);
  ASSERT_OK(replay);
  EXPECT_FALSE(replay->needed);
  ASSERT_OK(resources->acquire());
}
TEST_F(TestEcRmwNative, ChecksEveryRequiredRightOfLastTargetBeforeFirstBegin) {
  using namespace ec_rmw_detail;
  const std::string patch = "target-preflight";
  auto input = zeroPlan(patch, 31);
  for (size_t i = 0; i < 12; ++i) input.targets[i].endpoint = endpoints_[i];
  auto plan = EcRmwPlan::create(input);
  ASSERT_OK(plan);
  auto key = AuthorizationTestAccess::key();
  auto grant = AuthorizationTestAccess::grant(*key, **plan);
  ASSERT_OK(grant);
  auto authority = EcRmwAuthorization::verify(*key, *grant, *plan, (*plan)->worker(),
                                              Uuid::from(91, 92), EcRmwRight::Execute, 1000);
  ASSERT_OK(authority);
  auto data = std::make_shared<EcCapabilityKey>(std::span<const uint8_t, 32>(keyBytes_));
  auto binder = std::make_shared<RmwFixtureBinder>(data, key);
  auto resources = EcRmwResources::create();
  auto io = makeIo(*plan, *grant, key, data, binder, resources);
  auto cleanup = folly::makeGuard([&] {
    if (io) io->reset();
    resources->closeAndWait();
  });
  ASSERT_OK(io);
  for (auto right : {EcGrantRightV2::Begin, EcGrantRightV2::Append, EcGrantRightV2::Query,
                     EcGrantRightV2::Reconcile, EcGrantRightV2::Seal}) {
    SCOPED_TRACE(uint16_t(right));
    binder->lastRights = kEcGrantAllRightsV2 ^ uint16_t(right);
    for (bool tamper : {false, true}) {
      SCOPED_TRACE(tamper);
      binder->alterLastAfterSigning = tamper;
      ASSERT_ERROR(blockingWait(EcRmwExecution::run(*authority, patch, *io)), StatusCode::kAuthenticationFail);
      std::lock_guard lock(replyDrop_.mutex);
      EXPECT_EQ(replyDrop_.beginCalls, 0u);
    }
  }
  // No target ReadBlock permission is required by this write path.
  binder->lastRights = kEcGrantAllRightsV2 ^ uint16_t(EcGrantRightV2::ReadBlock);
  binder->alterLastAfterSigning = false;
  auto result = blockingWait(EcRmwExecution::run(*authority, patch, *io));
  ASSERT_OK(result);
  std::lock_guard lock(replyDrop_.mutex);
  EXPECT_EQ(replyDrop_.beginCalls, 12u);
  EXPECT_EQ(replyDrop_.state.sealCalls, 12u);
}
TEST_F(TestEcRmwNative, LostSealReplyReopensSamePlanAndVerifiesAllTwelveActualOutputs) {
  using namespace ec_rmw_detail;
  const std::string patch(65536 + 17, 'w');
  auto input = zeroPlan(patch, 65536 + 31);
  input.lengthAtPlan = 10ull * input.shardBytes;
  input.targetLogicalLength = input.lengthAtPlan;
  for (size_t i = 0; i < 12; ++i) input.targets[i].endpoint = endpoints_[i];
  auto plan = EcRmwPlan::create(input);
  ASSERT_OK(plan);
  auto key = AuthorizationTestAccess::key();
  auto grant = AuthorizationTestAccess::grant(*key, **plan);
  ASSERT_OK(grant);
  // Real 47 receiver and fixed codec reject a disabled production runtime;
  // the private NativeIo fixture below cannot implicitly enable that service.
  auto network = std::make_shared<client::EcRmwTransport>(messengerConfig_);
  ASSERT_OK(network->start());
  auto stopNetwork = folly::makeGuard([&] { network->stopAndJoin(); });
  EcRmwInstallReq install;
  install.plan.input = input;
  install.grant = *grant;
  install.deadlineUnixMillis = uint64_t(std::chrono::duration_cast<std::chrono::milliseconds>(
                                            std::chrono::system_clock::now().time_since_epoch())
                                            .count()) +
                               10000;
  auto blocked = blockingWait(network->install(address_, std::move(install), control()));
  ASSERT_FALSE(blocked);
  EXPECT_EQ(blocked.error().code(), StatusCode::kAuthenticationFail);
  network->stopAndJoin();
  stopNetwork.dismiss();
  network.reset();

  auto data = std::make_shared<EcCapabilityKey>(std::span<const uint8_t, 32>(keyBytes_));
  auto binder = std::make_shared<RmwFixtureBinder>(data, key);
  auto resources = EcRmwResources::create();
  auto authority =
      EcRmwAuthorization::verify(*key, *grant, *plan, (*plan)->worker(), Uuid::from(91, 92), EcRmwRight::Execute, 1000);
  ASSERT_OK(authority);
  auto io = makeIo(*plan, *grant, key, data, binder, resources);
  ASSERT_OK(io);
  replyDrop_.arm();
  auto failed = blockingWait(EcRmwExecution::run(*authority, patch, *io));
  ASSERT_FALSE(failed);
  EXPECT_EQ(failed.error().code(), StorageCode::kEcSealOutcomeUnknown);
  ASSERT_TRUE(replyDrop_.snapshot().droppedReceipt);
  {
    std::lock_guard lock(replyDrop_.mutex);
    EXPECT_EQ(replyDrop_.beginCalls, 1u);
    EXPECT_EQ(replyDrop_.queryCalls, 0u);
    EXPECT_EQ(replyDrop_.reconcileCalls, 1u);
  }
  // Drop the actual ticket/target references only AFTER the owned execution
  // has completed, then reopen the same physical root/target incarnations.
  io->reset();
  resources->closeAndWait();
  resources.reset();
  ASSERT_NO_FATAL_FAILURE(reopenStorage());
  resources = EcRmwResources::create();
  io = makeIo(*plan, *grant, key, data, binder, resources);
  ASSERT_OK(io);
  auto result = blockingWait(EcRmwExecution::run(*authority, patch, *io));
  ASSERT_OK(result);
  {
    // Reopen queries the sealed target whose reply was lost. The eleven
    // empty reservations each keep their barrier without an extra Query.
    std::lock_guard lock(replyDrop_.mutex);
    EXPECT_EQ(replyDrop_.beginCalls, 13u);
    EXPECT_EQ(replyDrop_.queryCalls, 1u);
    EXPECT_EQ(replyDrop_.reconcileCalls, 13u);
  }
  io->reset();
  resources->closeAndWait();
  resources.reset();
  std::string logical(input.targetLogicalLength, '\0');
  logical.replace(input.patchOffset, patch.size(), patch);
  auto expected = EcCodec::encode(logical, input.shardBytes);
  ASSERT_OK(expected);
  EcCodec::Shards actual;
  std::array<EcCodecShardView, 12> views;
  for (size_t i = 0; i < 12; ++i) {
    const auto &descriptor = result->commitment.descriptors[i];
    auto token = binder->credential(**plan, i, descriptor);
    ASSERT_OK(token);
    EcFragmentAccessV2 access;
    access.identity = input.targets[i].identity;
    access.operationId = input.operationId;
    access.vChainId = {endpoints_[i].chainId, ChainVer(1)};
    access.targetId = endpoints_[i].targetId;
    access.integrity = descriptor;
    for (uint32_t block = 0; block < descriptor.blockCount; ++block) {
      EcReadBlockV2Req request;
      request.request = access;
      request.grant = *token;
      request.blockIndex = block;
      auto read = blockingWait(client_->readEcBlockV2Controlled(request, control()));
      ASSERT_OK(read);
      ASSERT_OK(validateEcReadBlockV2(*read, request));
      actual[i] += read->payload.data;
    }
    EXPECT_EQ(actual[i], (*expected)[i]);
    views[i] = {uint16_t(i), actual[i]};
  }
  ASSERT_OK(EcCodec::verify(views, input.targetLogicalLength, input.shardBytes));
  EXPECT_EQ(result->commitment.logicalSha256, *sha256(logical));
  // Same real old bytes now feed a distinct TruncateTail execution. Its new
  // twelve identities cannot alias the original candidate; full old SHA is
  // verified before taking the prefix and encoding zero-padded new shards.
  auto tail = input;
  tail.action = EcRmwAction::TruncateTail;
  tail.planId = Uuid::from(8100, 1);
  tail.parentId = Uuid::from(8101, 1);
  tail.operationId = Uuid::from(8102, 1);
  tail.sourceKind = EcRmwSourceKind::Data;
  tail.sourceRoot = Uuid::from(8103, 1);
  tail.sourcePin = Uuid::from(8104, 1);
  tail.sourceRevision = input.targetRevision;
  tail.sourceGeneration = input.targetGeneration;
  tail.sourceLogicalLength = input.targetLogicalLength;
  tail.sourceLogicalSha256 = result->commitment.logicalSha256;
  tail.patchOffset = 0;
  tail.patchLength = 0;
  tail.patchSha256 = *sha256({});
  tail.targetLogicalLength = 65536 + 7;
  tail.targetRevision = input.targetRevision + 1;
  tail.targetGeneration = input.targetGeneration + 1;
  std::array<EcCapabilityV2, 12> reads;
  for (size_t i = 0; i < 12; ++i) {
    auto &source = tail.sources[i];
    source.identity = input.targets[i].identity;
    source.endpoint = endpoints_[i];
    source.operationId = input.operationId;
    source.writerNamespace = input.clientNamespace;
    source.integrity = result->commitment.descriptors[i];
    tail.targets[i].identity.generation = tail.targetGeneration;
    tail.targets[i].identity.allocation = Uuid::from(8200 + i, 1);
    auto sourceGrant = binder->credential(**plan, i, source.integrity);
    ASSERT_OK(sourceGrant);
    auto claims = sourceGrant->claims;
    claims.scopeKind = EcGrantScope::ReadPin;
    claims.scopeId = tail.sourcePin;
    claims.rights = uint16_t(EcGrantRightV2::ReadBlock);
    claims.grantId = Uuid::from(8300 + i, 1);
    auto signedRead = signEcGrantV2(*data, claims, 1000);
    ASSERT_OK(signedRead);
    reads[i] = std::move(*signedRead);
  }
  // A replacement may finish scope admission just as one read grant
  // expires. Neither the installer grant nor the old job expires here.
  {
    auto overwrite = tail;
    overwrite.action = EcRmwAction::Pwrite;
    overwrite.planId = Uuid::from(8500, 1);
    overwrite.operationId = Uuid::from(8501, 1);
    overwrite.patchLength = 1;
    overwrite.patchSha256 = *sha256("x");
    overwrite.targetLogicalLength = input.targetLogicalLength;
    for (size_t i = 0; i < 12; ++i) overwrite.targets[i].identity.allocation = Uuid::from(8600 + i, 1);
    auto dataPlan = EcRmwPlan::create(overwrite);
    ASSERT_OK(dataPlan);
    auto permit = AuthorizationTestAccess::grant(*key, **dataPlan);
    ASSERT_OK(permit);
    auto pool = EcRmwResources::create();
    auto dataBinder = std::make_shared<RmwFixtureBinder>(data, key);
    std::atomic<uint64_t> epoch{1000};
    auto now = [&] { return epoch.load(); };
    const auto installer = std::this_thread::get_id();
    unsigned advanceAt = 0;
    auto runtime = EcRmwRuntime::create(key, Uuid::from(91, 92), (*dataPlan)->worker().nodeId, [&] {
      if (std::this_thread::get_id() == installer && advanceAt && !--advanceAt) epoch.store(1001);
      return now();
    });
    ASSERT_OK(runtime);
    auto cleanup = folly::makeGuard([&] {
      EXPECT_TRUE(bool((*runtime)->stopAndJoin()));
      pool->closeAndWait();
    });
    auto initial = makeIo(*dataPlan, *permit, key, data, dataBinder, pool, reads);
    ASSERT_OK(initial);
    ASSERT_OK((*runtime)->install(*dataPlan, *permit, std::move(*initial)));
    ASSERT_OK((*runtime)->put(overwrite.planId, *permit, 0, "x"));
    auto prepared = (*runtime)->prepareInstall(*dataPlan, *permit);
    ASSERT_OK(prepared);
    ASSERT_TRUE(prepared->renewal);
    auto shorter = reads;
    auto claims = shorter.back().claims;
    claims.expiresAtSeconds = 1001;
    auto token = signEcGrantV2(*data, claims, 1000);
    ASSERT_OK(token);
    shorter.back() = *token;
    for (bool crossInsideLock : {false, true}) {
      SCOPED_TRACE(crossInsideLock);
      epoch.store(1000);
      auto candidate = makeIo(*dataPlan, *permit, key, data, dataBinder, pool, shorter,
                              EcRmwRuntime::TransportPolicy::TcpOnly, prepared->renewal->lease, {}, now);
      ASSERT_OK(candidate);
      // Expire only the last source grant, either before Install or in
      // its final clock read after checking the worker ticket.
      if (crossInsideLock)
        advanceAt = 2;
      else
        epoch.store(1001);
      ASSERT_ERROR((*runtime)->install(*dataPlan, *permit, std::move(*candidate), prepared->renewal),
                   StatusCode::kAuthenticationFail);
      ASSERT_EQ(advanceAt, 0u);
      ASSERT_EQ(now(), 1001u);
      auto kept = (*runtime)->query(overwrite.planId, *permit);
      ASSERT_OK(kept);
      ASSERT_EQ(kept->state, EcRmwLocalState::Receiving);
      ASSERT_TRUE(kept->received[0]);
    }
  }
  auto tailPlan = EcRmwPlan::create(tail);
  ASSERT_OK(tailPlan);
  auto tailGrant = AuthorizationTestAccess::grant(*key, **tailPlan);
  ASSERT_OK(tailGrant);
  auto tailAuth = EcRmwAuthorization::verify(*key,
                                             *tailGrant,
                                             *tailPlan,
                                             (*tailPlan)->worker(),
                                             Uuid::from(91, 92),
                                             EcRmwRight::Execute,
                                             1000);
  ASSERT_OK(tailAuth);
  auto tailBinder = std::make_shared<RmwFixtureBinder>(data, key);
  resources = EcRmwResources::create();
  io = makeIo(*tailPlan, *tailGrant, key, data, tailBinder, resources, std::move(reads));
  ASSERT_OK(io);

  // Lose the reply after the last, 31-byte block reaches disk. The
  // allocation is complete but still Active. Replay must skip both blocks.
  EcFragmentAccessV2 first;
  first.identity = tail.targets[0].identity;
  first.operationId = tail.operationId;
  first.vChainId = {endpoints_[0].chainId, ChainVer(1)};
  first.targetId = endpoints_[0].targetId;
  replyDrop_.armAppend(first, 1);
  ASSERT_ERROR(blockingWait(EcRmwExecution::run(*tailAuth, {}, *io)), StorageCode::kEcSealOutcomeUnknown);
  const auto lost = replyDrop_.snapshot();
  ASSERT_TRUE(lost.droppedAppend);
  ASSERT_EQ(lost.droppedAppend->state, 1);
  ASSERT_EQ(lost.droppedAppend->prefixBytes, tail.shardBytes);
  ASSERT_EQ(lost.appendCalls, 2u);
  ASSERT_EQ(lost.sealCalls, 0u);
  {
    // A Begin reply claiming a later revision than Query must stop
    // recovery before any seal, even at the same complete prefix.
    std::lock_guard lock(replyDrop_.mutex);
    replyDrop_.observeBegin = [](const auto &, auto &reply, auto &) {
      if (reply.result) ++reply.result->revision;
    };
  }
  ASSERT_ERROR(blockingWait(EcRmwExecution::run(*tailAuth, {}, *io)), StorageCode::kEcSealOutcomeUnknown);
  ASSERT_EQ(replyDrop_.snapshot().appendCalls, 2u);
  ASSERT_EQ(replyDrop_.snapshot().sealCalls, 0u);
  size_t confirmations = 0;
  SCOPE_EXIT {
    std::lock_guard lock(replyDrop_.mutex);
    replyDrop_.observeBegin = {};
  };
  {
    std::lock_guard lock(replyDrop_.mutex);
    replyDrop_.observeBegin = [&](const auto &req, auto &reply, auto &) {
      if (StageReplyDropState::sameStage(req.request, first) && reply.result && ++confirmations == 1)
        reply.result = makeError(StorageCode::kEcSealOutcomeUnknown);
    };
  }
  auto shortened = blockingWait(EcRmwExecution::run(*tailAuth, {}, *io));
  ASSERT_OK(shortened);
  {
    std::lock_guard lock(replyDrop_.mutex);
    replyDrop_.observeBegin = {};
    ASSERT_EQ(confirmations, 2u);
    // The growing revision, uncertain Begin and sealed replay each need
    // their own Query. The rejected revision must not reach Reconcile.
    EXPECT_EQ(replyDrop_.queryCalls, 3u);
    EXPECT_EQ(replyDrop_.reconcileCalls, 26u);
  }
  ASSERT_EQ(replyDrop_.snapshot().appendCalls, 24u);
  ASSERT_EQ(replyDrop_.snapshot().sealCalls, 12u);
  io->reset();
  resources->closeAndWait();
  resources.reset();
  const auto prefix = logical.substr(0, tail.targetLogicalLength);
  auto tailExpected = EcCodec::encode(prefix, tail.shardBytes);
  ASSERT_OK(tailExpected);
  EcCodec::Shards tailActual;
  for (size_t i = 0; i < 12; ++i) {
    const auto &descriptor = shortened->commitment.descriptors[i];
    auto token = tailBinder->credential(**tailPlan, i, descriptor);
    ASSERT_OK(token);
    EcReadBlockV2Req request;
    request.request.identity = tail.targets[i].identity;
    request.request.operationId = tail.operationId;
    request.request.vChainId = {endpoints_[i].chainId, ChainVer(1)};
    request.request.targetId = endpoints_[i].targetId;
    request.request.integrity = descriptor;
    request.grant = *token;
    for (uint32_t block = 0; block < descriptor.blockCount; ++block) {
      request.blockIndex = block;
      auto read = blockingWait(client_->readEcBlockV2Controlled(request, control()));
      ASSERT_OK(read);
      ASSERT_OK(validateEcReadBlockV2(*read, request));
      tailActual[i] += read->payload.data;
    }
    EXPECT_EQ(tailActual[i], (*tailExpected)[i]);
    views[i] = {uint16_t(i), tailActual[i]};
  }
  ASSERT_OK(EcCodec::verify(views, tail.targetLogicalLength, tail.shardBytes));
  EXPECT_EQ(shortened->commitment.logicalSha256, *sha256(prefix));

  // Seed a real stage with a different writer through the local engine.
  // Its operation, allocation, length and CRC all match. Query and
  // Reconcile can therefore succeed even though Begin rejects this writer.
  auto other = input;
  other.planId = Uuid::from(8400, 1);
  other.operationId = Uuid::from(8401, 1);
  for (size_t i = 0; i < 12; ++i) other.targets[i].identity.allocation = Uuid::from(8500 + i, 1);
  auto otherPlan = EcRmwPlan::create(other);
  ASSERT_OK(otherPlan);
  auto otherGrant = AuthorizationTestAccess::grant(*key, **otherPlan);
  ASSERT_OK(otherGrant);
  auto otherAuth = EcRmwAuthorization::verify(*key, *otherGrant, *otherPlan, (*otherPlan)->worker(),
                                               Uuid::from(91, 92), EcRmwRight::Execute, 1000);
  ASSERT_OK(otherAuth);
  EcStageRequest reserved;
  reserved.operation = EcStageOperation::Begin;
  reserved.identity = other.targets[0].identity;
  reserved.vChainId = first.vChainId;
  reserved.targetId = first.targetId;
  reserved.operationId = other.operationId;
  reserved.writerNamespace = Uuid::from(8600, 1);
  auto descriptor = computeEcIntegrity(reserved.identity, (*expected)[0]);
  ASSERT_OK(descriptor);
  reserved.integrity = *descriptor;
  auto physical = components_->targetMap.getByTargetId(reserved.targetId);
  ASSERT_OK(physical);
  auto target = (*physical)->storageTarget;
  ASSERT_OK(target->executeEcStage(reserved));
  resources = EcRmwResources::create();
  io = makeIo(*otherPlan, *otherGrant, key, data, std::make_shared<RmwFixtureBinder>(data, key), resources);
  ASSERT_OK(io);
  size_t conflicts = 0, queries, reconciles;
  {
    std::lock_guard lock(replyDrop_.mutex);
    queries = replyDrop_.queryCalls;
    reconciles = replyDrop_.reconcileCalls;
    replyDrop_.observeBegin = [&](const auto &, auto &reply, auto &) {
      if (!reply.result && reply.result.error().code() == StatusCode::kTokenMismatch && ++conflicts == 1)
        reply.result = makeError(StorageCode::kEcSealOutcomeUnknown);
    };
  }
  SCOPE_EXIT {
    std::lock_guard lock(replyDrop_.mutex);
    replyDrop_.observeBegin = {};
  };
  // Hide only the first refusal. The second Begin must detect the real
  // mismatch. A later explicit refusal must not trigger another barrier.
  for (size_t i = 0; i < 2; ++i) {
    ASSERT_ERROR(blockingWait(EcRmwExecution::run(*otherAuth, patch, *io)), StorageCode::kEcSealOutcomeUnknown);
    std::lock_guard lock(replyDrop_.mutex);
    ASSERT_EQ(conflicts, 2u + i);
    ASSERT_EQ(replyDrop_.queryCalls, queries + 1);
    ASSERT_EQ(replyDrop_.reconcileCalls, reconciles + 1);
    ASSERT_EQ(replyDrop_.state.appendCalls, 24u);
    ASSERT_EQ(replyDrop_.state.sealCalls, 12u);
  }
  auto unchanged = target->executeEcStage(reserved);
  ASSERT_OK(unchanged);
  ASSERT_TRUE(unchanged->state);
  ASSERT_EQ(unchanged->state->state, 1);
  ASSERT_EQ(unchanged->state->revision, 1u);
  ASSERT_EQ(unchanged->state->prefix_bytes, 0u);
  io->reset();
  resources->closeAndWait();
}


TEST_F(TestEcRmwNative, WorkerLifetimeCrossedInTargetRouteDoesNotBegin) {
  using namespace ec_rmw_detail;
  const std::string patch = "worker-lifetime";
  auto input = zeroPlan(patch, 31);
  for (size_t i = 0; i < 12; ++i) input.targets[i].endpoint = endpoints_[i];
  auto plan = EcRmwPlan::create(input);
  ASSERT_OK(plan);
  auto key = AuthorizationTestAccess::key();
  // The worker is valid in [901, 1001). The target clock stays at 1000
  // and the fixture binder issues independent data grants for [1000, 1100).
  auto grant = AuthorizationTestAccess::grant(*key, **plan, kEcRmwAllRights, 901);
  ASSERT_OK(grant);
  auto authority = EcRmwAuthorization::verify(*key, *grant, *plan, (*plan)->worker(),
                                              Uuid::from(91, 92), EcRmwRight::Execute, 1000);
  ASSERT_OK(authority);
  auto data = std::make_shared<EcCapabilityKey>(std::span<const uint8_t, 32>(keyBytes_));
  auto binder = std::make_shared<RmwFixtureBinder>(data, key);
  auto resources = EcRmwResources::create();
  std::atomic<uint64_t> now{1000};
  uint64_t afterRoute = 1000;
  std::optional<uint64_t> inFence;
  std::optional<size_t> firstQueries;
  size_t routes = 0;
  auto onRoute = [&] {
    ++routes;
    now.store(afterRoute);
  };
  auto onFence = [&] {
    if (inFence) now.store(*inFence);
  };
  auto io = makeIo(*plan, *grant, key, data, binder, resources, {}, EcRmwRuntime::TransportPolicy::TcpOnly,
                   {}, {}, [&] { return now.load(); }, onRoute, onFence);
  auto cleanup = folly::makeGuard([&] {
    {
      std::lock_guard lock(replyDrop_.mutex);
      replyDrop_.observeBegin = {};
    }
    if (io) io->reset();
    resources->closeAndWait();
  });
  ASSERT_OK(io);
  for (const auto boundary : {1001u, 900u}) {
    SCOPED_TRACE(boundary);
    // The initial Execute check succeeds, then a local identity lookup
    // crosses the lifetime before the scope ticket check returns.
    now.store(1000);
    inFence = boundary;
    auto checked = (*io)->check();
    EXPECT_FALSE(checked);
    if (!checked) EXPECT_EQ(checked.error().code(), StatusCode::kAuthenticationFail);
    inFence.reset();

    now.store(1000);
    afterRoute = boundary;
    routes = 0;
    ASSERT_ERROR(blockingWait(EcRmwExecution::run(*authority, patch, *io)), StatusCode::kAuthenticationFail);
    ASSERT_EQ(routes, 1u);
    std::lock_guard lock(replyDrop_.mutex);
    EXPECT_EQ(replyDrop_.beginCalls, 0u);
    EXPECT_EQ(replyDrop_.queryCalls, 0u);
    EXPECT_EQ(replyDrop_.reconcileCalls, 0u);
    EXPECT_EQ(replyDrop_.state.appendCalls, 0u);
    EXPECT_EQ(replyDrop_.state.sealCalls, 0u);
  }
  // Now cross expiry only after the first real reservation. Its reply
  // cannot be discarded as a clean refusal. Reopen with the same writer.
  now.store(1000);
  afterRoute = 1000;
  {
    std::lock_guard lock(replyDrop_.mutex);
    replyDrop_.observeBegin = [&](const auto &, auto &reply, auto &) {
      if (!reply.result) return;
      if (replyDrop_.beginCalls == 1) now.store(1001);
      if (replyDrop_.beginCalls == 3) firstQueries = replyDrop_.queryCalls;
    };
  }
  ASSERT_ERROR(blockingWait(EcRmwExecution::run(*authority, patch, *io)), StorageCode::kEcSealOutcomeUnknown);
  {
    std::lock_guard lock(replyDrop_.mutex);
    EXPECT_EQ(replyDrop_.beginCalls, 1u);
    EXPECT_EQ(replyDrop_.queryCalls, 0u);
    EXPECT_EQ(replyDrop_.reconcileCalls, 0u);
    EXPECT_EQ(replyDrop_.state.appendCalls, 0u);
    EXPECT_EQ(replyDrop_.state.sealCalls, 0u);
  }
  now.store(1000);
  routes = 0;
  auto result = blockingWait(EcRmwExecution::run(*authority, patch, *io));
  ASSERT_OK(result);
  EXPECT_EQ(routes, 12u);
  std::lock_guard lock(replyDrop_.mutex);
  // Target 0 was empty but unconfirmed. Query it before reaching target 1.
  ASSERT_TRUE(firstQueries);
  EXPECT_EQ(*firstQueries, 1u);
  EXPECT_EQ(replyDrop_.beginCalls, 13u);
  EXPECT_EQ(replyDrop_.reconcileCalls, 12u);
  EXPECT_EQ(replyDrop_.state.appendCalls, 12u);
  EXPECT_EQ(replyDrop_.state.sealCalls, 12u);
}
TEST_F(TestEcRmwNative, ExplicitRdmaNativeIoRejectsTcpOnlyTargetsBeforeBegin) {
  using namespace ec_rmw_detail;
  using Policy = client::EcRequestControl::TransportPolicy;
  const std::string patch = "strict-rdma";
  auto input = zeroPlan(patch, 31);
  for (size_t i = 0; i != 12; ++i) input.targets[i].endpoint = endpoints_[i];
  auto plan = EcRmwPlan::create(input);
  ASSERT_OK(plan);
  auto key = AuthorizationTestAccess::key();
  auto grant = AuthorizationTestAccess::grant(*key, **plan);
  ASSERT_OK(grant);
  auto authority = EcRmwAuthorization::verify(*key, *grant, *plan, (*plan)->worker(),
                                              Uuid::from(91, 92), EcRmwRight::Execute, 1000);
  ASSERT_OK(authority);
  auto data = std::make_shared<EcCapabilityKey>(std::span<const uint8_t, 32>(keyBytes_));
  auto binder = std::make_shared<RmwFixtureBinder>(data, key);
  auto resources = EcRmwResources::create();
  auto io = makeIo(*plan, *grant, key, data, binder, resources, {}, Policy::RdmaOnly);
  auto cleanup = folly::makeGuard([&] {
    if (io) io->reset();
    resources->closeAndWait();
  });
  ASSERT_OK(io);
  EXPECT_EQ((*io)->transportPolicy(), Policy::RdmaOnly);
  size_t begins, queries;
  {
    std::lock_guard lock(replyDrop_.mutex);
    begins = replyDrop_.beginCalls;
    queries = replyDrop_.queryCalls;
  }
  const auto before = replyDrop_.snapshot();
  auto result = blockingWait(EcRmwExecution::run(*authority, patch, *io));
  ASSERT_ERROR(result, StorageClientCode::kRoutingError);
  {
    std::lock_guard lock(replyDrop_.mutex);
    EXPECT_EQ(replyDrop_.beginCalls, begins);
    EXPECT_EQ(replyDrop_.queryCalls, queries);
  }
  EXPECT_EQ(replyDrop_.snapshot().appendCalls, before.appendCalls);
  net::Client::Config networkConfig;
  smallClient(networkConfig);
  networkConfig.set_force_use_tcp(true);
  auto network = std::make_shared<client::EcRmwTransport>(networkConfig);
  ASSERT_OK(network->start());
  auto stopNetwork = folly::makeGuard([&] { network->stopAndJoin(); });
  auto selected = address_;
  selected.type = net::Address::RDMA;
  auto requestControl = control();
  requestControl.transport = Policy::RdmaOnly;
  EcRmwInstallReq install;
  install.plan.input = input;
  install.grant = *grant;
  install.deadlineUnixMillis = uint64_t(std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::system_clock::now().time_since_epoch()).count()) + 10000;
  // Without requireRdma propagation, force_use_tcp would reach the live TCP
  // receiver and report its disabled-runtime AuthenticationFail instead.
  ASSERT_ERROR(blockingWait(network->install(selected, install, requestControl)), StatusCode::kInvalidArg);
  EcRmwActionReq action;
  action.planId = input.planId;
  action.grant = *grant;
  action.action = EcRmwActionRequest::Query;
  ASSERT_ERROR(blockingWait(network->action(selected, action, requestControl)), StatusCode::kInvalidArg);
  action.action = EcRmwActionRequest::Submit;
  ASSERT_ERROR(blockingWait(network->action(selected, action, requestControl)), StorageCode::kEcSealOutcomeUnknown);
  RecordProperty("transport_coverage", "real target ticket and NativeEcRmwIo with RDMA policy; TCP-only route "
                                      "rejected before Begin; fixture binder is not Meta; no RDMA hardware run");
}

#include "EcRmwReceiverNativeTests.inc"
