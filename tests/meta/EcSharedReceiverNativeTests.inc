// Real single-node Meta/FDB and Storage TCP coverage. Source and replacement
// samples are deduplicated on the one actual Storage node; this is not a
// multi-node failure experiment.
class TestEcSharedReceiverNative : public TestEcFileNativeRepair {
 protected:
  struct Prepared {
    EcFileRepairProgress progress;
    std::optional<EcSharedFileRepairAccess> access;
    std::optional<std::array<storage::EcHelperCapability, 10>> helpers;
    std::optional<storage::EcHelperDirectDelegation> delegation;
  };
  Result<Prepared> prepare(const hf3fs::client::ec::EcTreeRepairRun &run) {
    if (run.intent.version == kEcSharedHelperRepairVersion) {
      auto req = request<PrepareEcSharedHelperRepairReq>();
      req.intent = run.intent;
      req.uuid = run.prepareRequest;
      CHECK_RESULT(rsp, blockingWait(metaClient_->prepareEcSharedHelperRepair(req)));
      Prepared out;
      out.progress = std::move(rsp.progress);
      if (rsp.access) {
        out.access = std::move(rsp.access->base);
        out.helpers = std::move(rsp.access->helpers);
        out.delegation = std::move(rsp.access->delegation);
      }
      return out;
    }
    auto req = request<PrepareEcSharedFileRepairReq>();
    req.intent = run.intent;
    req.uuid = run.prepareRequest;
    CHECK_RESULT(rsp, blockingWait(metaClient_->prepareEcSharedFileRepair(req)));
    return Prepared{std::move(rsp.progress), std::move(rsp.access), std::nullopt, std::nullopt};
  }
  auto layout(const EcFileRepairIntent &intent) {
    auto raw = kv_->createReadWriteTransaction();
    EcFileTreeTxnBudget tx(*raw, EcFileTreeTxnBudget::Profile::Repair);
    return blockingWait(EcSharedRepairCatalog::get(tx, intent.owner, intent.object, intent.child));
  }
  auto source(const EcFileRepairRecord &record) {
    auto raw = kv_->createReadWriteTransaction();
    EcFileTreeTxnBudget tx(*raw, EcFileTreeTxnBudget::Profile::Repair);
    return blockingWait(EcTreeSourcePinCatalog::query(tx, EcFileRepairCatalog::sourceIntent(record)));
  }
  void checkLayout(const EcFileRepairLayout &actual, const EcFileRepairLayout &expected) {
    EXPECT_EQ(actual.replacementMask, expected.replacementMask);
    EXPECT_EQ(actual.activeNewAllocations, expected.activeNewAllocations);
    EXPECT_EQ(actual.digest, expected.digest);
    EXPECT_EQ(serde::serialize(actual.allocations), serde::serialize(expected.allocations));
    EXPECT_EQ(serde::serialize(actual.source), serde::serialize(expected.source));
    EXPECT_EQ(serde::serialize(actual.target), serde::serialize(expected.target));
  }
  void checkAccess(const Prepared &prepared, const EcFileRepairIntent &intent, bool legacy) {
    ASSERT_TRUE(prepared.access);
    const auto &a = *prepared.access;
    auto stored = layout(intent);
    ASSERT_OK(stored);
    ASSERT_TRUE(stored->plan);
    EXPECT_EQ(serde::serialize(a.plan), serde::serialize(stored->plan->input()));
    const bool helper = intent.version == kEcSharedHelperRepairVersion;
    const bool direct = intent.mode == EcFileRepairMode::HelperChainDirect;
    ASSERT_EQ(prepared.helpers.has_value(), helper);
    ASSERT_EQ(prepared.delegation.has_value(), direct);
    ASSERT_EQ(a.plan.targetCount, std::popcount(intent.replacementMask));
    ASSERT_EQ(a.secondWrite.has_value(), std::popcount(intent.replacementMask) == 2);
    const auto checkGrant = [&](const storage::EcCapabilityV2 &grant, const storage::EcRepairFragment &fragment,
                                storage::EcGrantScope scope, const Uuid &scopeId, uint16_t rights) {
      const auto &c = grant.claims;
      EXPECT_EQ(c.version, legacy ? storage::kEcGrantVersionV2 : storage::kEcReceiverGrantVersion);
      EXPECT_EQ(c.scopeKind, scope);
      EXPECT_EQ(c.scopeId, scopeId);
      EXPECT_EQ(c.scopeObject, intent.object.incarnation);
      EXPECT_EQ(c.ownerUid, intent.owner.uid);
      EXPECT_EQ(c.clientNamespace, intent.owner.client);
      EXPECT_EQ(c.rights, rights);
      EXPECT_TRUE(serde::equals(c.identity, fragment.identity));
      EXPECT_EQ(c.fragmentOperationId, fragment.operationId);
      EXPECT_EQ(c.nodeId, fragment.endpoint.nodeId);
      EXPECT_EQ(c.chainId, fragment.endpoint.chainId);
      EXPECT_EQ(c.targetId, fragment.endpoint.targetId);
      EXPECT_EQ(c.engineUuid, fragment.endpoint.engineUuid);
      EXPECT_EQ(c.targetIncarnation, fragment.endpoint.targetIncarnation);
      auto digest = storage::digestEcIntegrityV2(fragment.identity, fragment.integrity);
      ASSERT_OK(digest);
      EXPECT_EQ(c.integrityDigest, *digest);
      EXPECT_EQ(c.expectedLength, fragment.integrity.wholeLength);
      EXPECT_EQ(c.expectedCrc32c, fragment.integrity.wholeCrc32c);
      if (legacy) {
        EXPECT_EQ(c.receiver, storage::EcDataWindow{});
        EXPECT_GT(c.expiresAtSeconds, c.issuedAtSeconds);
      } else {
        EXPECT_EQ(c.issuedAtSeconds, 0u);
        EXPECT_EQ(c.expiresAtSeconds, 0u);
        EXPECT_FALSE(c.receiver.runtime.is_nil());
        EXPECT_GT(c.receiver.expiresBootMicros, c.receiver.issuedBootMicros);
      }
    };
    for (size_t n = 0; n != a.sourceReads.size(); ++n)
      ASSERT_NO_FATAL_FAILURE(checkGrant(a.sourceReads[n], a.plan.sources[n],
          helper ? storage::EcGrantScope::WriteOperation : storage::EcGrantScope::ReadPin,
          helper ? intent.child : intent.sourcePin, uint16_t(storage::EcGrantRightV2::ReadBlock)));
    for (size_t n = 0; n != a.plan.targetCount; ++n)
      ASSERT_NO_FATAL_FAILURE(checkGrant(n ? *a.secondWrite : a.firstWrite, a.plan.targets[n],
          storage::EcGrantScope::WriteOperation, intent.child, storage::kEcSharedRepairTargetRights));
    if (helper) {
      auto key = storage::EcHelperKey::loadFile(helperKeyPath_.string());
      ASSERT_OK(key);
      for (size_t n = 0; n != prepared.helpers->size(); ++n) {
        const auto &h = (*prepared.helpers)[n];
        EXPECT_EQ(h.claims.version, legacy ? storage::kEcHelperVersion : storage::kEcReceiverHelperVersion);
        const auto at = legacy ? storage::EcGrantTime(h.claims.issuedAtSeconds)
            : storage::EcGrantTime::receiver(h.claims.receiver.runtime, h.claims.receiver.issuedBootMicros);
        ASSERT_OK(storage::verifyEcHelperGrant(**key, h, *stored->plan, a.plan.sources[n].endpoint,
                                               static_cast<uint8_t>(n), 0, at));
      }
      if (!legacy)
        ASSERT_OK(storage::validateEcHelperBatch(*stored->plan, *prepared.helpers, a.sourceReads,
                                                prepared.delegation ? &*prepared.delegation : nullptr));
      if (direct)
        ASSERT_NO_FATAL_FAILURE(checkFileDirectActivation(**key, *stored->plan, *prepared.helpers,
                                                           a.sourceReads, *prepared.delegation));
    }
  }

  void exercise(EcFileRepairMode mode, bool legacy) {
    using namespace hf3fs::client::ec;
    const bool helper = mode == EcFileRepairMode::HelperChain || mode == EcFileRepairMode::HelperChainDirect;
    const uint16_t mask = mode == EcFileRepairMode::CentralSerial || mode == EcFileRepairMode::HelperChain ? 1 : 2049;
    auto open = request<OpenEcFileSessionReq>();
    open.createNew = true;
    open.path = PathAt(parent_, fmt::format("shared-receiver-{}-{}", unsigned(mode), legacy));
    open.session = Uuid::random();
    open.shardBytes = kShardBytes;
    open.rights = 3;
    open.perm = Permission{0600};
    auto opened = blockingWait(metaClient_->openEcFileSession(open));
    ASSERT_OK(opened);
    const auto logical = bytes(3 * kShardBytes + 17, 157);
    auto encoded = storage::EcCodec::encode(logical, kShardBytes);
    ASSERT_OK(encoded);
    AdvanceEcFilePwriteReq written;
    ASSERT_NO_FATAL_FAILURE(writePatch(*opened, 0, logical, false, written));
    opened = blockingWait(metaClient_->openEcFileSession(open));
    ASSERT_OK(opened);
    auto run = prepareEcTreeRepair(opened->session, opened->root, "shared-receiver", 0, mask, mode,
                                   {1, 2, 3, 4, 5, 6, 7, 8, 9, 10}, 1,
                                   hf3fs::client::ec::EcFileRepairLayout::Shared);
    ASSERT_OK(run);
    const auto &intent = run->intent;
    EXPECT_EQ(intent.version, helper ? kEcSharedHelperRepairVersion : kEcSharedFileRepairVersion);
    auto begin = request<BeginEcFileRepairReq>();
    begin.intent = intent;
    begin.uuid = intent.request;
    auto begun = blockingWait(metaClient_->beginEcFileRepair(begin));
    ASSERT_OK(begun);
    ASSERT_TRUE(begun->progress.record);
    auto pin = source(*begun->progress.record);
    ASSERT_OK(pin);
    ASSERT_EQ(pin->issuanceSequence, 0u);
    auto trace = std::make_shared<StageReceiverTrace>();
    trace->operation = intent.child;
    trace->refuse = StatusCode::kNotImplemented;
    {
      std::lock_guard lock(controlFault_.mutex);
      controlFault_.stageReceiver = trace;
    }
    auto clearTrace = folly::makeGuard([&] {
      std::lock_guard lock(controlFault_.mutex);
      controlFault_.stageReceiver.reset();
    });
    if (!legacy) {
      ASSERT_ERROR(prepare(*run), StatusCode::kNotImplemented);
      auto unissued = source(*begun->progress.record);
      ASSERT_OK(unissued);
      EXPECT_EQ(unissued->issuanceSequence, 0u);
      EXPECT_EQ(serde::serialize(unissued->allocations), serde::serialize(pin->allocations));
      std::string execution(kv::toStr(kv::KeyPrefix::EcFileExecution));
      execution.append(intent.object.incarnation.asStringView());
      execution.append(intent.child.asStringView());
      auto raw = kv_->createReadWriteTransaction();
      auto stored = blockingWait(raw->get(execution));
      ASSERT_OK(stored);
      EXPECT_FALSE(*stored);
      {
        std::lock_guard lock(controlFault_.mutex);
        ASSERT_EQ(trace->calls.size(), 1u);
        EXPECT_EQ(trace->calls.at(storageNode_), 1u);
        EXPECT_TRUE(trace->samples.empty());
        for (auto count : trace->receiver) EXPECT_EQ(count, 0u);
        for (auto count : trace->legacy) EXPECT_EQ(count, 0u);
        trace->refuse.reset();
      }
    }
    auto issued = prepare(*run);
    ASSERT_OK(issued);
    ASSERT_NO_FATAL_FAILURE(checkAccess(*issued, intent, legacy));
    auto fixed = layout(intent);
    ASSERT_OK(fixed);
    EXPECT_EQ(fixed->issuanceSequence, 1u);
    EXPECT_EQ(serde::serialize(fixed->sources), serde::serialize(pin->allocations));
    for (size_t n = 0; n != 12; ++n) {
      if (mask & (1u << n)) {
        EXPECT_NE(fixed->layout.allocations[n].fragment.identity.allocation,
                  pin->allocations[n].fragment.identity.allocation);
      } else {
        EXPECT_EQ(serde::serialize(fixed->layout.allocations[n]), serde::serialize(pin->allocations[n]));
      }
    }
    if (!legacy) {
      {
        std::lock_guard lock(controlFault_.mutex);
        EXPECT_EQ(trace->calls.at(storageNode_), 2u);
        ASSERT_EQ(trace->samples.size(), 1u);
        EXPECT_EQ(issued->access->firstWrite.claims.receiver, trace->samples.front().window);
        trace->refuseResult = StatusCode::kAuthenticationFail;
      }
      ASSERT_ERROR(prepare(*run), StatusCode::kAuthenticationFail);
      auto refused = layout(intent);
      auto heldPin = source(*begun->progress.record);
      ASSERT_OK(refused);
      ASSERT_OK(heldPin);
      EXPECT_EQ(refused->issuanceSequence, 1u);
      EXPECT_EQ(heldPin->issuanceSequence, 1u);
      ASSERT_NO_FATAL_FAILURE(checkLayout(refused->layout, fixed->layout));
      {
        std::lock_guard lock(controlFault_.mutex);
        trace->refuseResult.reset();
      }
      // These are real accepted requests before restart, not merely shaped
      // bearers. Reopening the same Engine must invalidate their runtime.
      storage::EcReadBlockV2Req oldRead;
      oldRead.request = access(fixed->sources[intent.selection.sourceOrder[0]]);
      oldRead.grant = issued->access->sourceReads[0];
      ASSERT_OK(blockingWait(storageClient_->readEcBlockV2Controlled(oldRead, control())));
      storage::EcBeginStageV2Req oldBegin;
      oldBegin.request = access(fixed->layout.allocations[0]);
      oldBegin.grant = issued->access->firstWrite;
      ASSERT_OK(blockingWait(storageClient_->beginEcStageV2Controlled(oldBegin, control())));
      ASSERT_NO_FATAL_FAILURE(reopenStorageKeepingMeta());
      ASSERT_ERROR(blockingWait(storageClient_->readEcBlockV2Controlled(oldRead, control())), StatusCode::kAuthenticationFail);
      ASSERT_ERROR(blockingWait(storageClient_->beginEcStageV2Controlled(oldBegin, control())), StatusCode::kAuthenticationFail);
      auto renewed = prepare(*run);
      ASSERT_OK(renewed);
      ASSERT_NO_FATAL_FAILURE(checkAccess(*renewed, intent, false));
      auto restored = layout(intent);
      ASSERT_OK(restored);
      EXPECT_EQ(restored->issuanceSequence, 2u);
      ASSERT_NO_FATAL_FAILURE(checkLayout(restored->layout, fixed->layout));
      EXPECT_EQ(serde::serialize(restored->sources), serde::serialize(fixed->sources));
      EXPECT_EQ(serde::serialize(renewed->access->plan), serde::serialize(issued->access->plan));
      EXPECT_NE(renewed->access->firstWrite.claims.receiver.runtime, issued->access->firstWrite.claims.receiver.runtime);
      oldRead.grant = renewed->access->sourceReads[0];
      ASSERT_OK(blockingWait(storageClient_->readEcBlockV2Controlled(oldRead, control())));
    }
    {
      std::lock_guard lock(controlFault_.mutex);
      if (legacy) EXPECT_TRUE(trace->calls.empty());
      trace->calls.clear();
      trace->samples.clear();
      trace->receiver.fill(0);
      trace->legacy.fill(0);
      trace->receiverShards.fill(0);
      trace->legacyShards.fill(0);
      if (!legacy) trace->refuseAfterSamples = 1;
    }
    auto wallCalls = std::make_shared<std::atomic<size_t>>(0);
    const auto restoreWall = [&] {
      storage::StorageEcStageAuthorizationTestAccess::clock(components_->storageOperator, [] {
        return uint64_t(std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
      });
    };
    auto wallGuard = folly::makeGuard(restoreWall);
    if (!legacy)
      storage::StorageEcStageAuthorizationTestAccess::clock(components_->storageOperator, [wallCalls]() -> uint64_t {
        ++*wallCalls;
        throw std::runtime_error("shared receiver repair must not read wall time");
      });
    auto metadata = std::shared_ptr<meta::client::MetaClient>(metaClient_.get(), [](auto *) {});
    auto client = EcFileRepairClient::connect(metadata, storageClient_, mgmtd_, user_, metaClientId_.uuid);
    ASSERT_OK(client);
    auto journal = EcTreeRepairJournal::create(std::filesystem::path(traces_.path().string()) /
        fmt::format("receiver-{}-{}", unsigned(mode), legacy), *run);
    ASSERT_OK(journal);
    const auto ctl = [] { return EcStripeControl{SteadyClock::now() + 120_s, {}}; };
    auto repaired = (*client)->repair(**journal, ctl(), true);
    if (!legacy) {
      ASSERT_TRUE(repaired.failure);
      EXPECT_EQ(repaired.failure->code(), StatusCode::kNotImplemented) << repaired.failure->describe();
      ASSERT_TRUE((*journal)->latest());
      EXPECT_TRUE((*journal)->latest()->dataComplete);
      for (const auto &rpc : repaired.metrics.healthyCopyRpc.methods) EXPECT_EQ(rpc.entered, 0u);
      auto withheld = layout(intent);
      auto withheldSource = source(*begun->progress.record);
      ASSERT_OK(withheld);
      ASSERT_OK(withheldSource);
      EXPECT_EQ(withheld->state, EcSharedRepairState::Issued);
      EXPECT_FALSE(withheld->drain);
      EXPECT_EQ(withheld->issuanceSequence, 3u);  // only Prepare, not the failed publication sample
      EXPECT_EQ(withheldSource->issuanceSequence, 3u);
      ASSERT_NO_FATAL_FAILURE(checkLayout(withheld->layout, fixed->layout));
      {
        std::lock_guard lock(controlFault_.mutex);
        EXPECT_EQ(trace->calls.at(storageNode_), 2u);
        EXPECT_EQ(trace->samples.size(), 1u);
        trace->refuseAfterSamples.reset();
      }
      repaired = (*client)->repair(**journal, ctl(), true);
      // Persisted dataComplete resumes only the Meta publication step. Its
      // internal replacement verification is observed separately below.
      for (const auto &rpc : repaired.metrics.storageRpc.methods) EXPECT_EQ(rpc.entered, 0u);
    }
    ASSERT_FALSE(repaired.failure) << (repaired.failure ? repaired.failure->describe() : "");
    ASSERT_TRUE(repaired.progress.record);
    ASSERT_EQ(repaired.progress.record->state, EcFileRepairState::Published);
    for (const auto &rpc : repaired.metrics.healthyCopyRpc.methods) EXPECT_EQ(rpc.entered, 0u);
    auto published = layout(intent);
    ASSERT_OK(published);
    EXPECT_EQ(published->issuanceSequence, legacy ? 3u : 4u);
    EXPECT_EQ(serde::serialize(published->layout.allocations), serde::serialize(fixed->layout.allocations));
    size_t sampleCount = 0;
    {
      std::lock_guard lock(controlFault_.mutex);
      sampleCount = trace->samples.size();
      if (legacy) {
        EXPECT_TRUE(trace->calls.empty());
        for (auto count : trace->receiver) EXPECT_EQ(count, 0u);
        EXPECT_EQ(trace->legacyShards[0], mask);
        EXPECT_EQ(trace->legacyShards[5], mask);
      } else {
        ASSERT_EQ(trace->calls.size(), 1u);
        EXPECT_EQ(trace->calls.at(storageNode_), 3u);  // Prepare, refused Publish, successful Publish
        EXPECT_EQ(sampleCount, 2u);
        for (auto count : trace->legacy) EXPECT_EQ(count, 0u);
        EXPECT_EQ(trace->receiverShards[0], mask);
        EXPECT_EQ(trace->receiverShards[5], mask);
        EXPECT_EQ(wallCalls->load(), 0u);
      }
      for (auto count : trace->unexpected) EXPECT_EQ(count, 0u);
      trace->refuse = StatusCode::kNotImplemented;
    }
    auto historical = prepare(*run);
    ASSERT_OK(historical);
    EXPECT_FALSE(historical->access);
    EXPECT_FALSE(historical->helpers);
    EXPECT_FALSE(historical->delegation);
    auto closed = (*client)->closeDebt(**journal, ctl(), true);
    ASSERT_FALSE(closed.failure);
    EXPECT_TRUE(closed.progress.outputDrained && closed.progress.sourceReleased);
    auto terminal = layout(intent);
    ASSERT_OK(terminal);
    EXPECT_EQ(terminal->issuanceSequence, published->issuanceSequence);
    {
      std::lock_guard lock(controlFault_.mutex);
      EXPECT_EQ(trace->samples.size(), sampleCount);
      if (!legacy) EXPECT_EQ(trace->calls.at(storageNode_), 3u);
      else EXPECT_TRUE(trace->calls.empty());
      controlFault_.stageReceiver.reset();
    }
    EXPECT_EQ(wallCalls->load(), 0u);
    restoreWall();
    wallGuard.dismiss();
    auto range = request<AcquireEcTreeReadReq>();
    range.intent.session = open.session;
    range.intent.request = Uuid::random();
    range.intent.range = Uuid::random();
    range.intent.selection.object = intent.object;
    range.intent.selection.length = logical.size();
    range.intent.selection.pinCount = 1;
    range.intent.selection.pins[0].pin = Uuid::random();
    ASSERT_OK(blockingWait(metaClient_->acquireEcTreeRead(range)));
    range.stripeIndex = 0;
    auto read = blockingWait(metaClient_->acquireEcTreeRead(range));
    ASSERT_OK(read);
    ASSERT_TRUE(read->read);
    for (size_t n = 0; n != 12; ++n) {
      auto block = readOne(*read->read, n);
      ASSERT_OK(block);
      EXPECT_EQ(block->payload.data, (*encoded)[n]);
      EXPECT_EQ(serde::serialize(read->read->manifest.fragments[n]),
                serde::serialize(fixed->layout.allocations[n].fragment));
    }
    auto release = request<ReleaseEcTreeReadReq>();
    release.intent = range.intent;
    release.revocations[0] = Uuid::random();
    ASSERT_OK(blockingWait(metaClient_->releaseEcTreeRead(release)));
    auto end = request<CloseEcFileSessionReq>();
    end.object = intent.object;
    end.session = open.session;
    ASSERT_OK(blockingWait(metaClient_->closeEcFileSession(end)));
  }
};

TEST_F(TestEcSharedReceiverNative, SamplingFailureDoesNotIssueAndReopenRenewsOnlyTheSameRepair) {
  for (const auto mode : {EcFileRepairMode::CentralSerial, EcFileRepairMode::ClientPipeline,
                          EcFileRepairMode::HelperChain, EcFileRepairMode::HelperChainDirect}) {
    SCOPED_TRACE(unsigned(mode));
    ASSERT_NO_FATAL_FAILURE(exercise(mode, false));
  }
}

TEST_F(TestEcSharedReceiverNative, ExplicitLegacySharedModesNeverRequireReceiverSampling) {
  metaConfig_.set_ec_v2_stage_legacy_timing(true);
  ASSERT_NO_FATAL_FAILURE(restartCoordinator());
  for (const auto mode : {EcFileRepairMode::CentralSerial, EcFileRepairMode::ClientPipeline,
                          EcFileRepairMode::HelperChain, EcFileRepairMode::HelperChainDirect}) {
    SCOPED_TRACE(unsigned(mode));
    ASSERT_NO_FATAL_FAILURE(exercise(mode, true));
  }
}
