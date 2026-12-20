// Real Meta/FDB, TCP Storage and Engine. All twelve targets and all healthy
// sources share one Storage node in this fixture; sample counts prove node
// deduplication here, not a multi-node placement or failure experiment.
class TestEcFullReceiverNative : public TestEcFileNativeRepair {
 protected:
  struct Prepared {
    EcFileRepairProgress progress;
    std::optional<EcFileRepairAccess> access;
    std::optional<storage::EcHelperDirectDelegation> delegation;
  };
  Result<Prepared> prepare(const hf3fs::client::ec::EcTreeRepairRun &run) {
    if (run.intent.mode == EcFileRepairMode::HelperChainDirect) {
      auto req = request<PrepareEcFileRepairDirectReq>();
      req.intent = run.intent;
      req.uuid = run.prepareRequest;
      CHECK_RESULT(rsp, blockingWait(metaClient_->prepareEcFileRepairDirect(req)));
      Prepared out;
      out.progress = std::move(rsp.progress);
      if (rsp.access) {
        out.access = std::move(rsp.access->base);
        out.delegation = std::move(rsp.access->delegation);
      }
      return out;
    }
    auto req = request<AdvanceEcFileRepairReq>();
    req.intent = run.intent;
    req.uuid = run.prepareRequest;
    req.action = EcFileRepairAdvance::Prepare;
    CHECK_RESULT(rsp, blockingWait(metaClient_->advanceEcFileRepair(req)));
    return Prepared{std::move(rsp.progress), std::move(rsp.access), std::nullopt};
  }
  auto execution(const EcFileRepairIntent &intent) {
    auto raw = kv_->createReadWriteTransaction();
    EcFileTreeTxnBudget tx(*raw, EcFileTreeTxnBudget::Profile::Repair);
    return blockingWait(EcFileExecutionCatalog::get(tx, intent.owner, intent.object, intent.child));
  }
  auto source(const EcFileRepairRecord &record) {
    auto raw = kv_->createReadWriteTransaction();
    EcFileTreeTxnBudget tx(*raw, EcFileTreeTxnBudget::Profile::Repair);
    return blockingWait(EcTreeSourcePinCatalog::query(tx, EcFileRepairCatalog::sourceIntent(record)));
  }
  void checkPrepared(const Prepared &prepared, const EcFileRepairIntent &intent) {
    ASSERT_TRUE(prepared.access);
    ASSERT_NO_FATAL_FAILURE(checkFullAccess(*prepared.access, intent));
    ASSERT_EQ(prepared.delegation.has_value(), intent.mode == EcFileRepairMode::HelperChainDirect);
    if (prepared.delegation) {
      auto key = storage::EcHelperKey::loadFile(helperKeyPath_.string());
      auto plan = storage::EcRepairPlan::create(prepared.access->plan);
      ASSERT_OK(key);
      ASSERT_OK(plan);
      ASSERT_TRUE(prepared.access->helpers);
      ASSERT_NO_FATAL_FAILURE(checkFileDirectActivation(**key, **plan, *prepared.access->helpers,
                                                         prepared.access->pipelineReads, *prepared.delegation));
    }
  }
  void exercise(EcFileRepairMode mode, bool legacy) {
    using namespace hf3fs::client::ec;
    using storage::client::EcRpcMethod;
    const uint16_t mask = mode == EcFileRepairMode::CentralSerial || mode == EcFileRepairMode::HelperChain ? 1 : 2049;
    auto open = request<OpenEcFileSessionReq>();
    open.createNew = true;
    open.path = PathAt(parent_, fmt::format("full-receiver-{}-{}", unsigned(mode), legacy));
    open.session = Uuid::random();
    open.shardBytes = kShardBytes;
    open.rights = 3;
    open.perm = Permission{0600};
    auto opened = blockingWait(metaClient_->openEcFileSession(open));
    ASSERT_OK(opened);
    const auto logical = bytes(3 * kShardBytes + 17, 158);
    auto encoded = storage::EcCodec::encode(logical, kShardBytes);
    ASSERT_OK(encoded);
    AdvanceEcFilePwriteReq written;
    ASSERT_NO_FATAL_FAILURE(writePatch(*opened, 0, logical, false, written));
    opened = blockingWait(metaClient_->openEcFileSession(open));
    ASSERT_OK(opened);
    auto run = prepareEcTreeRepair(opened->session, opened->root, "full-receiver", 0, mask, mode,
                                   {1, 2, 3, 4, 5, 6, 7, 8, 9, 10}, 1,
                                   hf3fs::client::ec::EcFileRepairLayout::Full);
    ASSERT_OK(run);
    const auto &intent = run->intent;
    EXPECT_EQ(intent.version, 1);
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
      auto raw = kv_->createReadWriteTransaction();
      auto stored = blockingWait(raw->get(ec_tree_detail::idKey(
          kv::KeyPrefix::EcFileExecution, intent.object, intent.child)));
      ASSERT_OK(stored);
      EXPECT_FALSE(*stored);  // Sampling precedes the atomic Reserve+Bind.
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
    ASSERT_NO_FATAL_FAILURE(checkPrepared(*issued, intent));
    auto fixed = execution(intent);
    auto issuedPin = source(*begun->progress.record);
    ASSERT_OK(fixed);
    ASSERT_OK(issuedPin);
    EXPECT_EQ(fixed->record.issuanceSequence, legacy ? 2u : 1u);
    EXPECT_EQ(issuedPin->issuanceSequence, legacy ? 2u : 1u);
    ASSERT_TRUE(fixed->record.allocations);
    EXPECT_EQ(serde::serialize(*fixed->record.allocations), serde::serialize(issued->access->targets));
    EXPECT_EQ(serde::serialize(pin->allocations), serde::serialize(issued->access->sources));
    for (size_t n = 0; n != 12; ++n)
      EXPECT_NE((*fixed->record.allocations)[n].fragment.identity.allocation,
                pin->allocations[n].fragment.identity.allocation);
    if (!legacy) {
      {
        std::lock_guard lock(controlFault_.mutex);
        EXPECT_EQ(trace->calls.at(storageNode_), 2u);
        ASSERT_EQ(trace->samples.size(), 1u);
        for (const auto &g : issued->access->writes) EXPECT_EQ(g.claims.receiver, trace->samples.front().window);
        trace->refuseResult = StatusCode::kAuthenticationFail;
      }
      ASSERT_ERROR(prepare(*run), StatusCode::kAuthenticationFail);
      auto refused = execution(intent);
      auto refusedPin = source(*begun->progress.record);
      ASSERT_OK(refused);
      ASSERT_OK(refusedPin);
      EXPECT_EQ(refused->record.issuanceSequence, 1u);
      EXPECT_EQ(refusedPin->issuanceSequence, 1u);
      EXPECT_EQ(serde::serialize(refused->record.allocations), serde::serialize(fixed->record.allocations));
      {
        std::lock_guard lock(controlFault_.mutex);
        trace->refuseResult.reset();
      }
      auto renewed = prepare(*run);
      ASSERT_OK(renewed);
      ASSERT_NO_FATAL_FAILURE(checkPrepared(*renewed, intent));
      auto refreshed = execution(intent);
      ASSERT_OK(refreshed);
      EXPECT_EQ(refreshed->record.issuanceSequence, 2u);
      EXPECT_EQ(serde::serialize(renewed->access->targets), serde::serialize(issued->access->targets));
      EXPECT_EQ(serde::serialize(renewed->access->sources), serde::serialize(issued->access->sources));
      EXPECT_EQ(serde::serialize(renewed->access->plan), serde::serialize(issued->access->plan));
    }
    {
      std::lock_guard lock(controlFault_.mutex);
      if (legacy) EXPECT_TRUE(trace->calls.empty());
      trace->calls.clear();
      trace->samples.clear();
      trace->receiver.fill(0);
      trace->legacy.fill(0);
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
        throw std::runtime_error("full receiver repair must not read wall time");
      });
    auto metadata = std::shared_ptr<meta::client::MetaClient>(metaClient_.get(), [](auto *) {});
    auto client = EcFileRepairClient::connect(metadata, storageClient_, mgmtd_, user_, metaClientId_.uuid);
    ASSERT_OK(client);
    auto journal = EcTreeRepairJournal::create(std::filesystem::path(traces_.path().string()) /
        fmt::format("full-receiver-{}-{}", unsigned(mode), legacy), *run);
    ASSERT_OK(journal);
    const auto ctl = [] { return EcStripeControl{SteadyClock::now() + 120_s, {}}; };
    auto repaired = (*client)->repair(**journal, ctl(), true);
    // Full deliberately copies every healthy fragment, including the one not
    // selected for a one-erasure reconstruction. This is not Shared repair.
    EXPECT_EQ(repaired.metrics.healthyCopyRpc.at(EcRpcMethod::Append).entered, 12u - std::popcount(mask));
    if (!legacy) {
      ASSERT_TRUE(repaired.failure);
      EXPECT_EQ(repaired.failure->code(), StatusCode::kNotImplemented) << repaired.failure->describe();
      ASSERT_TRUE((*journal)->latest());
      EXPECT_TRUE((*journal)->latest()->dataComplete);
      auto withheld = execution(intent);
      auto withheldPin = source(*begun->progress.record);
      ASSERT_OK(withheld);
      ASSERT_OK(withheldPin);
      EXPECT_EQ(withheld->record.state, EcFileExecutionState::Bound);
      EXPECT_FALSE(withheld->record.drain);
      EXPECT_EQ(withheld->record.issuanceSequence, 3u);
      EXPECT_EQ(withheldPin->issuanceSequence, 3u);
      EXPECT_EQ(serde::serialize(withheld->record.allocations), serde::serialize(fixed->record.allocations));
      {
        std::lock_guard lock(controlFault_.mutex);
        EXPECT_EQ(trace->calls.at(storageNode_), 2u);
        EXPECT_EQ(trace->samples.size(), 1u);
        trace->refuseAfterSamples.reset();
        trace->receiver.fill(0);
        trace->receiverShards.fill(0);
        trace->receiverRights.fill(0);
        for (auto &allocations : trace->receiverAllocations) allocations.clear();
      }
      repaired = (*client)->repair(**journal, ctl(), true);
      for (const auto &rpc : repaired.metrics.storageRpc.methods) EXPECT_EQ(rpc.entered, 0u);
    }
    ASSERT_FALSE(repaired.failure) << (repaired.failure ? repaired.failure->describe() : "");
    ASSERT_TRUE(repaired.progress.record);
    ASSERT_EQ(repaired.progress.record->state, EcFileRepairState::Published);
    auto published = execution(intent);
    ASSERT_OK(published);
    EXPECT_EQ(published->record.issuanceSequence, legacy ? 5u : 4u);
    EXPECT_EQ(serde::serialize(published->record.allocations), serde::serialize(fixed->record.allocations));
    size_t sampleCount = 0;
    {
      std::lock_guard lock(controlFault_.mutex);
      sampleCount = trace->samples.size();
      if (legacy) {
        EXPECT_TRUE(trace->calls.empty());
        for (auto count : trace->receiver) EXPECT_EQ(count, 0u);
        EXPECT_EQ(trace->legacyShards[0], kEcAllShards);
        EXPECT_EQ(trace->legacyShards[5], kEcAllShards);
      } else {
        ASSERT_EQ(trace->calls.size(), 1u);
        EXPECT_EQ(trace->calls.at(storageNode_), 3u);
        EXPECT_EQ(sampleCount, 2u);
        for (auto count : trace->legacy) EXPECT_EQ(count, 0u);
        std::set<Uuid> targets;
        for (const auto &a : *fixed->record.allocations) targets.insert(a.fragment.identity.allocation);
        constexpr uint16_t rights = uint16_t(storage::EcGrantRightV2::ReadBlock) |
                                    uint16_t(storage::EcGrantRightV2::Seal);
        for (const size_t method : {size_t{0}, size_t{5}}) {
          EXPECT_EQ(trace->receiverShards[method], kEcAllShards);
          EXPECT_EQ(trace->receiverRights[method], rights);
          EXPECT_EQ(trace->receiverAllocations[method], targets);
        }
        EXPECT_EQ(wallCalls->load(), 0u);
      }
      for (auto count : trace->unexpected) EXPECT_EQ(count, 0u);
      trace->refuse = StatusCode::kNotImplemented;
    }
    auto historical = prepare(*run);
    ASSERT_OK(historical);
    EXPECT_FALSE(historical->access);
    EXPECT_FALSE(historical->delegation);
    auto closed = (*client)->closeDebt(**journal, ctl(), true);
    ASSERT_FALSE(closed.failure);
    EXPECT_TRUE(closed.progress.outputDrained && closed.progress.sourceReleased);
    auto terminal = execution(intent);
    ASSERT_OK(terminal);
    EXPECT_EQ(terminal->record.issuanceSequence, published->record.issuanceSequence);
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
                serde::serialize((*fixed->record.allocations)[n].fragment));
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

TEST_F(TestEcFullReceiverNative, HealthySourceAuthorityAndFailedPublicationResumeKeepAllTwelveTargets) {
  for (const auto mode : {EcFileRepairMode::CentralSerial, EcFileRepairMode::ClientPipeline,
                          EcFileRepairMode::HelperChain, EcFileRepairMode::HelperChainDirect}) {
    SCOPED_TRACE(unsigned(mode));
    ASSERT_NO_FATAL_FAILURE(exercise(mode, false));
  }
}

TEST_F(TestEcFullReceiverNative, ExplicitLegacyFullModesKeepTwelveSourcesWithoutReceiverSampling) {
  metaConfig_.set_ec_v2_stage_legacy_timing(true);
  ASSERT_NO_FATAL_FAILURE(restartCoordinator());
  for (const auto mode : {EcFileRepairMode::CentralSerial, EcFileRepairMode::ClientPipeline,
                          EcFileRepairMode::HelperChain, EcFileRepairMode::HelperChainDirect}) {
    SCOPED_TRACE(unsigned(mode));
    ASSERT_NO_FATAL_FAILURE(exercise(mode, true));
  }
}
