// Flat repair only. Mode4 keeps its separately tested H1/D2 contract.
class TestEcHelperReceiverNative : public TestEcV2NativeHelperPlan {
 protected:
  struct Repair {
    EcObjectRef object;
    Mutation original, replacement;
    AcquireEcReadV2Req pin;
    AcquireEcReadV2Rsp base;
    PrepareEcRepairV2Req prepare;
  };
  void setupRepair(Repair &r, uint16_t mask, const char *name) {
    auto create = request<CreateEcFileV2Req>();
    create.path = PathAt(parent_, name);
    create.shardBytes = kShardBytes;
    auto created = blockingWait(metaClient_->createEcFileV2(create));
    ASSERT_OK(created);
    r.object = created->object.object;
    ASSERT_NO_FATAL_FAILURE(prepare(r.original, r.object, 0, 631));
    ASSERT_NO_FATAL_FAILURE(writeFragments(r.original));
    ASSERT_OK(blockingWait(metaClient_->publishEcMutationV2(r.original.publish)));
    r.pin = readRequest(r.object);
    auto pin = blockingWait(metaClient_->acquireEcReadV2(r.pin));
    ASSERT_OK(pin);
    r.base = *pin;
    ASSERT_NO_FATAL_FAILURE(prepareRepairMetadata(r.replacement, r.base, mask));
    r.prepare = planRequest(r.replacement);
    const auto &bound = r.replacement.reservation;
    ASSERT_TRUE(bound.allocations);
    ASSERT_TRUE(bound.reservation);
    ASSERT_TRUE(r.original.reservation.allocations);
    for (size_t i = 0; i < 12; ++i) {
      const auto &allocation = (*bound.allocations)[i];
      if (mask & (1u << i)) {
        EXPECT_TRUE(ec_v2_lifecycle::same(allocation.fragment.identity, bound.record.candidate.fragments[i].identity));
        EXPECT_EQ(allocation.fragment.operation, bound.record.candidate.fragments[i].operation);
        EXPECT_EQ(allocation.endpoint(), bound.reservation->candidates[i].endpoint);
        EXPECT_TRUE(ec_v2_lifecycle::same(allocation.writer, bound.record.owner));
        EXPECT_NE(allocation.fragment.identity.allocation, r.base.manifest.fragments[i].identity.allocation);
      } else {
        EXPECT_EQ(allocation, (*r.original.reservation.allocations)[i]);
      }
      EXPECT_EQ(allocation.fragment.integrity, r.base.manifest.fragments[i].integrity);
    }
    ASSERT_NO_FATAL_FAILURE(checkGrants(r, bound, metaConfig_.ec_v2_stage_legacy_timing() ? kEcAllShards : mask));
  }
  uint16_t selected(const Repair &r) const {
    auto mask = r.replacement.begin.replacementMask;
    for (auto shard : r.prepare.sourceOrder) mask |= uint16_t{1} << shard;
    return mask;
  }
  void checkGrants(const Repair &r, const EcV2MutationRsp &response, uint16_t mask) {
    ASSERT_TRUE(response.allocations);
    EXPECT_TRUE(ec_v2_lifecycle::same(response.allocations, r.replacement.reservation.allocations));
    EXPECT_TRUE(ec_v2_lifecycle::same(response.record.owner, r.replacement.reservation.record.owner));
    for (size_t i = 0; i < 12; ++i) {
      ASSERT_EQ(response.grants[i].has_value(), bool(mask & (1u << i)));
      if (!response.grants[i]) continue;
      const auto &g = response.grants[i]->claims;
      const auto &a = (*response.allocations)[i];
      EXPECT_EQ(g.version, metaConfig_.ec_v2_stage_legacy_timing() ? storage::kEcGrantVersionV2 :
                                                                storage::kEcReceiverGrantVersion);
      EXPECT_EQ(g.engineUuid, a.engineUuid);
      EXPECT_EQ(g.targetIncarnation, a.targetIncarnation);
      EXPECT_EQ(g.nodeId, a.fragment.placement.node);
      EXPECT_EQ(g.chainId, a.fragment.placement.chain);
      EXPECT_EQ(g.targetId, a.fragment.placement.target);
      EXPECT_TRUE(ec_v2_lifecycle::same(g.identity, a.fragment.identity));
      EXPECT_EQ(g.fragmentOperationId, a.fragment.operation);
      EXPECT_EQ(g.ownerUid, response.record.owner.uid);
      EXPECT_EQ(g.clientNamespace, response.record.owner.client);
      EXPECT_EQ(g.scopeId, r.replacement.begin.operation);
      EXPECT_EQ(g.rights, r.replacement.begin.replacementMask & (1u << i) ? storage::kEcGrantAllRightsV2 :
                          static_cast<uint16_t>(storage::EcGrantRightV2::ReadBlock));
    }
  }
  void returnRequest(storage::EcHelperHopReq &request, const Repair &r, const PrepareEcRepairV2Rsp &issued) {
    ASSERT_TRUE(issued.helpers);
    auto plan = storage::EcRepairPlan::create(issued.plan);
    ASSERT_OK(plan);
    auto seed = storage::EcRepairBlockCore::begin(**plan, 0);
    ASSERT_OK(seed);
    request.plan = issued.plan;
    request.helpers = *issued.helpers;
    request.packet = storage::helperPacket(*seed);
    for (size_t i = 0; i < 10; ++i) {
      const auto shard = r.prepare.sourceOrder[i];
      ASSERT_TRUE(issued.mutation.grants[shard]);
      request.reads[i] = *issued.mutation.grants[shard];
      request.routeVersions[i] = storage::ChainVer{1};
    }
  }
  void rejectMixedAtStorage(const storage::EcHelperHopReq &request) {
    auto binding = storage::makeEcHelperClockBinding(request.packet.planDigest, 0, 0,
                                                      storage::kEcHelperClockReturn, 2'000'000);
    ASSERT_OK(binding);
    auto prepared = blockingWait(components_->storageOperator.prepareEcHelperClock(
        {*binding, request.helpers[0]}, net::Address::TCP));
    ASSERT_OK(prepared);
    ASSERT_OK(prepared->result);
    storage::EcClockedHelperReq wire{*prepared->result, request, {}};
    // Invoke real Storage admission directly so client-side public binding
    // checks cannot conceal a missing server-side rejection.
    auto rejected = blockingWait(components_->storageOperator.executeClockedEcHelper(wire, net::Address::TCP));
    ASSERT_OK(rejected);
    ASSERT_ERROR(rejected->result, StatusCode::kAuthenticationFail);
  }
  Result<uint64_t> sequence(const Repair &r) {
    auto tx = kv_->createReadWriteTransaction();
    if (!tx) return makeError(StatusCode::kKVStoreNotFound);
    return blockingWait(ec_v2_lifecycle::readIssuanceSequence(
        *tx, r.object, storage::EcGrantScope::WriteOperation, r.replacement.begin.operation));
  }
  void verifyPublishedAndRelease(const Repair &r) {
    auto requestPin = readRequest(r.object);
    auto read = blockingWait(metaClient_->acquireEcReadV2(requestPin));
    ASSERT_OK(read);
    EXPECT_EQ(read->manifest.revision, r.replacement.reservation.record.candidate.revision);
    EXPECT_EQ(read->contentSha256, r.base.contentSha256);
    for (size_t i = 0; i < 12; ++i) {
      auto block = readOne(*read, i);
      ASSERT_OK(block);
      EXPECT_EQ(block->payload.data, r.original.shards[i]);
    }
    auto release = request<ReleaseEcReadV2Req>();
    release.object = r.object;
    release.pin = requestPin.pin;
    ASSERT_OK(blockingWait(metaClient_->releaseEcReadV2(release)));
    release.uuid = Uuid::random();
    release.pin = r.pin.pin;
    ASSERT_OK(blockingWait(metaClient_->releaseEcReadV2(release)));
  }
};

TEST_F(TestEcHelperReceiverNative, SingleReplacementOmitsUnusedGrantAndStorageRejectsMixedBatches) {
  ASSERT_FALSE(metaConfig_.ec_v2_stage_legacy_timing());
  Repair r;
  ASSERT_NO_FATAL_FAILURE(setupRepair(r, 1, "receiver-helper-mixed"));
  auto issued = blockingWait(metaClient_->prepareEcRepairV2(r.prepare));
  auto renewed = blockingWait(metaClient_->prepareEcRepairV2(r.prepare));
  ASSERT_OK(issued);
  ASSERT_OK(renewed);
  ASSERT_NO_FATAL_FAILURE(checkGrants(r, issued->mutation, selected(r)));
  ASSERT_NO_FATAL_FAILURE(checkGrants(r, renewed->mutation, selected(r)));
  EXPECT_FALSE(issued->mutation.grants[11]);
  EXPECT_TRUE(ec_v2_lifecycle::same(issued->plan, renewed->plan));
  ASSERT_TRUE(issued->helpers);
  ASSERT_TRUE(renewed->helpers);
  EXPECT_NE(issued->helpers->front().claims.batchDigest, renewed->helpers->front().claims.batchDigest);
  storage::EcHelperHopReq first, second;
  ASSERT_NO_FATAL_FAILURE(returnRequest(first, r, *issued));
  ASSERT_NO_FATAL_FAILURE(returnRequest(second, r, *renewed));
  auto mixed = first;
  mixed.helpers[5] = second.helpers[5];
  ASSERT_NO_FATAL_FAILURE(rejectMixedAtStorage(mixed));
  mixed = first;
  mixed.reads[5] = second.reads[5];
  ASSERT_NO_FATAL_FAILURE(rejectMixedAtStorage(mixed));
  auto recovered = blockingWait(storageClient_->executeClockedEcHelper(second, control()));
  ASSERT_OK(recovered);
  EXPECT_EQ(recovered->finalStamp.version, storage::kEcReceiverHelperVersion);
  EXPECT_EQ(recovered->packet.outputs[0].data, r.original.shards[0]);
  r.replacement.reservation = renewed->mutation;
  r.replacement.shards[0] = recovered->packet.outputs[0].data;
  ASSERT_NO_FATAL_FAILURE(writeFragments(r.replacement));
  ASSERT_OK(blockingWait(metaClient_->publishEcMutationV2(r.replacement.publish)));
  auto before = sequence(r);
  ASSERT_OK(before);
  auto trace = std::make_shared<StageReceiverTrace>();
  trace->operation = r.replacement.begin.operation;
  trace->refuse = StatusCode::kNotImplemented;
  {
    std::lock_guard lock(controlFault_.mutex);
    controlFault_.stageReceiver = trace;
  }
  auto history = blockingWait(metaClient_->prepareEcRepairV2(r.prepare));
  ASSERT_OK(history);
  EXPECT_FALSE(history->helpers);
  for (const auto &grant : history->mutation.grants) EXPECT_FALSE(grant);
  EXPECT_TRUE(ec_v2_lifecycle::same(history->mutation.allocations, r.replacement.reservation.allocations));
  auto after = sequence(r);
  ASSERT_OK(after);
  EXPECT_EQ(*after, *before);
  {
    std::lock_guard lock(controlFault_.mutex);
    EXPECT_TRUE(trace->calls.empty());
    controlFault_.stageReceiver.reset();
  }
  ASSERT_NO_FATAL_FAILURE(verifyPublishedAndRelease(r));
}

TEST_F(TestEcHelperReceiverNative, ExplicitLegacyRepairKeepsFullDataGrantsAndExecutesTheOriginalProtocol) {
  metaConfig_.set_ec_v2_stage_legacy_timing(true);
  ASSERT_NO_FATAL_FAILURE(restartCoordinator());
  Repair r;
  ASSERT_NO_FATAL_FAILURE(setupRepair(r, 1, "legacy-helper-explicit"));
  auto issued = blockingWait(metaClient_->prepareEcRepairV2(r.prepare));
  ASSERT_OK(issued);
  ASSERT_NO_FATAL_FAILURE(checkGrants(r, issued->mutation, kEcAllShards));
  ASSERT_TRUE(issued->helpers);
  for (const auto &helper : *issued->helpers) EXPECT_EQ(helper.claims.version, storage::kEcHelperVersion);
  storage::EcHelperHopReq wire;
  ASSERT_NO_FATAL_FAILURE(returnRequest(wire, r, *issued));
  auto recovered = blockingWait(storageClient_->executeClockedEcHelper(wire, control()));
  ASSERT_OK(recovered);
  EXPECT_EQ(recovered->finalStamp.version, storage::kEcHelperClockedStampVersion);
  EXPECT_EQ(recovered->packet.outputs[0].data, r.original.shards[0]);
  r.replacement.reservation = issued->mutation;
  r.replacement.shards[0] = recovered->packet.outputs[0].data;
  ASSERT_NO_FATAL_FAILURE(writeFragments(r.replacement));
  ASSERT_OK(blockingWait(metaClient_->publishEcMutationV2(r.replacement.publish)));
  ASSERT_NO_FATAL_FAILURE(verifyPublishedAndRelease(r));
}

TEST_F(TestEcHelperReceiverNative, DirectReplyLossAndCallerDeadlinePreserveUnknownOutcomeAndRecoverTheSamePlan) {
  ASSERT_FALSE(metaConfig_.ec_v2_stage_legacy_timing());
  for (auto fault : {HelperReceiverTrace::Fault::DropReply, HelperReceiverTrace::Fault::HoldReply}) {
    const bool held = fault == HelperReceiverTrace::Fault::HoldReply;
    SCOPED_TRACE(held);
    Repair r;
    ASSERT_NO_FATAL_FAILURE(setupRepair(r, (1u << 0) | (1u << 11),
                                       held ? "receiver-direct-late" : "receiver-direct-lost"));
    PrepareEcRepairDirectV2Req prepareDirect;
    static_cast<PrepareEcRepairV2Req &>(prepareDirect) = r.prepare;
    auto issued = blockingWait(metaClient_->prepareEcRepairDirectV2(prepareDirect));
    ASSERT_OK(issued);
    ASSERT_TRUE(issued->delegation);
    ASSERT_NO_FATAL_FAILURE(checkGrants(r, issued->base.mutation, selected(r)));
    storage::EcHelperHopReq asReturn;
    ASSERT_NO_FATAL_FAILURE(returnRequest(asReturn, r, issued->base));
    // Direct's H is signed for a batch containing its delegation, not for the
    // return-payload family, even when every source and receiver is identical.
    ASSERT_NO_FATAL_FAILURE(rejectMixedAtStorage(asReturn));
    storage::EcHelperDirectHopReq wire;
    wire.version = storage::kEcHelperClockedDirectVersion;
    wire.plan = asReturn.plan;
    wire.helpers = asReturn.helpers;
    wire.reads = asReturn.reads;
    wire.sourceRouteVersions = asReturn.routeVersions;
    wire.packet = asReturn.packet;
    wire.delegation = *issued->delegation;
    wire.activeTargetMask = 3;
    wire.targetRouteVersions.fill(storage::ChainVer{1});
    EXPECT_EQ(wire.delegation.directGrant.claims.version, storage::kEcReceiverHelperVersion);
    for (const auto shard : {uint16_t{0}, uint16_t{11}}) {
      storage::EcBeginStageV2Req begin{access((*issued->base.mutation.allocations)[shard]),
                                      *issued->base.mutation.grants[shard]};
      ASSERT_OK(blockingWait(storageClient_->beginEcStageV2Controlled(begin, control())));
    }
    auto wallCalls = std::make_shared<std::atomic<size_t>>(0);
    storage::StorageEcStageAuthorizationTestAccess::clock(components_->storageOperator, [wallCalls]() -> uint64_t {
      ++*wallCalls;
      throw std::runtime_error("receiver direct/data must not sample the wall clock");
    });
    const auto restoreWall = [&] {
      storage::StorageEcStageAuthorizationTestAccess::clock(components_->storageOperator, [] {
        return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
      });
    };
    auto restoreClock = folly::makeGuard(restoreWall);
    auto trace = std::make_shared<HelperReceiverTrace>();
    trace->operation = r.replacement.begin.operation;
    trace->fault = fault;
    {
      std::lock_guard lock(controlFault_.mutex);
      controlFault_.helperReceiver = trace;
    }
    bool dispatched = false;
    auto options = control();
    if (held) options.deadline = SteadyClock::now() + std::chrono::seconds(5);
    auto pending = std::async(std::launch::async, [&] {
      return blockingWait(storageClient_->executeClockedEcHelperDirect(wire, options, dispatched));
    });
    // The held server response is always released before future destruction
    // joins its client, including every fatal assertion below.
    auto releaseHeld = folly::makeGuard([&] { trace->held.release.post(); });
    if (held) ASSERT_TRUE(trace->held.waitForRead());
    ASSERT_EQ(pending.wait_for(std::chrono::seconds(25)), std::future_status::ready);
    ASSERT_ERROR(pending.get(), StorageCode::kEcSealOutcomeUnknown);
    EXPECT_TRUE(dispatched);
    trace->held.release.post();
    releaseHeld.dismiss();
    {
      std::unique_lock lock(controlFault_.mutex);
      ASSERT_TRUE(trace->changed.wait_for(lock, std::chrono::seconds(10), [&] { return trace->finished; }));
      EXPECT_EQ(trace->entries, 1u);
      EXPECT_EQ(trace->completed, 1u);
      if (!held) EXPECT_EQ(trace->shutdown, 0);
      controlFault_.helperReceiver.reset();
    }
    auto renewed = blockingWait(metaClient_->prepareEcRepairDirectV2(prepareDirect));
    ASSERT_OK(renewed);
    ASSERT_TRUE(renewed->delegation);
    ASSERT_NO_FATAL_FAILURE(checkGrants(r, renewed->base.mutation, selected(r)));
    EXPECT_TRUE(ec_v2_lifecycle::same(renewed->base.plan, issued->base.plan));
    EXPECT_TRUE(ec_v2_lifecycle::same(renewed->base.mutation.allocations, issued->base.mutation.allocations));
    EXPECT_NE(renewed->delegation->directGrant.claims.grantId, issued->delegation->directGrant.claims.grantId);
    for (const auto shard : {uint16_t{0}, uint16_t{11}}) {
      const auto &g = *renewed->base.mutation.grants[shard];
      const auto a = access((*renewed->base.mutation.allocations)[shard]);
      auto observed = blockingWait(storageClient_->queryEcStageV2Controlled({a, g}, control()));
      ASSERT_OK(observed);
      ASSERT_EQ(observed->state, 1);
      ASSERT_EQ(observed->prefixBytes, kShardBytes);
      EXPECT_FALSE(observed->needsReconcile);
      auto sealed = blockingWait(storageClient_->sealEcStageV2Controlled({a, g}, control()));
      ASSERT_OK(sealed);
      ASSERT_OK(storage::validateEcReceiptV2(*sealed, a, g.claims));
    }
    auto published = blockingWait(metaClient_->publishEcMutationV2(r.replacement.publish));
    ASSERT_OK(published);
    EXPECT_EQ(published->record.state, EcOperationState::Published);
    EXPECT_EQ(published->record.intent.operation, r.replacement.begin.operation);
    EXPECT_TRUE(ec_v2_lifecycle::same(published->allocations, r.replacement.reservation.allocations));
    EXPECT_EQ(wallCalls->load(), 0u);
    restoreWall();
    restoreClock.dismiss();
    ASSERT_NO_FATAL_FAILURE(verifyPublishedAndRelease(r));
  }
  RecordProperty("direct_uncertainty", "actual first-hop TCP shutdown or reply held past caller deadline; real Query/Seal/Publish recovery");
}
