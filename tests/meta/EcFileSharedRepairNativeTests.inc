TEST_F(TestEcFileNativeRepair, AdminRediscoversOnlyIssuedTargetsAfterSharedPrepareResponseIsLost) {
  using namespace hf3fs::client::ec;
  auto open = request<OpenEcFileSessionReq>();
  open.createNew = true;
  open.path = PathAt(parent_, "rediscover-shared-output");
  open.shardBytes = kShardBytes;
  open.session = Uuid::random();
  open.rights = 3;
  open.perm = Permission{0600};
  auto opened = blockingWait(metaClient_->openEcFileSession(open));
  ASSERT_OK(opened);
  AdvanceEcFilePwriteReq write;
  ASSERT_NO_FATAL_FAILURE(writePatch(*opened, 0, bytes(3 * kShardBytes + 17, 53), false, write));
  opened = blockingWait(metaClient_->openEcFileSession(open));
  ASSERT_OK(opened);
  for (const uint16_t mask : {1u, 2049u}) {
    SCOPED_TRACE(mask);
    auto run = prepareEcTreeRepair(opened->session, opened->root, "rediscover-shared", 0, mask,
                                   EcFileRepairMode::CentralSerial, {1, 2, 3, 4, 5, 6, 7, 8, 9, 10});
    ASSERT_OK(run);
    run->intent.version = kEcSharedFileRepairVersion;
    const auto &i = run->intent;
    auto begin = request<BeginEcFileRepairReq>();
    begin.intent = i;
    begin.uuid = i.request;
    EcFileOutputIdentity identity;
    identity.object = i.object;
    identity.owner = i.owner;
    identity.parent = i.operation;
    identity.child = i.child;
    identity.ownerKind = EcFileOutputOwner::Repair;
    auto auth = fileOutputRequest(identity);
    ASSERT_OK(auth);
    auto query = request<QueryEcSharedRepairOutputsReq>();
    query.user = auth->user;
    query.identity = identity;
    // The client has already journaled this identity, but Begin may never
    // have reached the server. No repair metadata is required to exist yet.
    ASSERT_ERROR(blockingWait(metaClient_->queryEcSharedRepairOutputs(query)), MetaCode::kNotFound);
    ASSERT_OK(blockingWait(metaClient_->beginEcFileRepair(begin)));
    ASSERT_ERROR(blockingWait(metaClient_->queryEcSharedRepairOutputs(query)), MetaCode::kNotFound);
    auto prepare = request<PrepareEcSharedFileRepairReq>();
    prepare.intent = i;
    prepare.uuid = run->prepareRequest;
    // Hold the genuine identities only in the test oracle. The administrative
    // request above is complete before Prepare and never receives these IDs.
    std::vector<storage::EcFragmentIdentity> expected;
    {
      auto prepared = blockingWait(metaClient_->prepareEcSharedFileRepair(prepare));
      ASSERT_OK(prepared);
      ASSERT_TRUE(prepared->access);
      const auto &p = prepared->access->plan;
      for (size_t n = 0; n != p.targetCount; ++n) expected.push_back(p.targets[n].identity);
    }
    ASSERT_EQ(expected.size(), static_cast<size_t>(std::popcount(mask)));
    auto ordinary = query;
    ordinary.user = user_;
    ASSERT_ERROR(blockingWait(metaClient_->queryEcSharedRepairOutputs(ordinary)), MetaCode::kNoPermission);
    auto wrong = query;
    wrong.identity.parent = Uuid::random();
    ASSERT_ERROR(blockingWait(metaClient_->queryEcSharedRepairOutputs(wrong)), StatusCode::kTokenMismatch);
    wrong = query;
    wrong.identity.owner.client = Uuid::random();
    EXPECT_FALSE(blockingWait(metaClient_->queryEcSharedRepairOutputs(wrong)));
    auto issued = blockingWait(metaClient_->queryEcSharedRepairOutputs(query));
    ASSERT_OK(issued);
    EXPECT_EQ(issued->observation.state, EcSharedRepairOutputState::Issued);
    auto close = request<CloseEcFileRepairDebtReq>();
    close.intent = i;
    close.uuid = run->closeRequest;
    close.outputRevocation = run->outputRevocation;
    close.sourceRevocation = run->sourceRevocation;
    ASSERT_OK(blockingWait(metaClient_->closeEcFileRepairDebt(close)));
    ASSERT_ERROR(blockingWait(metaClient_->queryEcFileOutput(*auth)), StatusCode::kTokenMismatch);
    auto recovered = blockingWait(metaClient_->queryEcSharedRepairOutputs(query));
    ASSERT_OK(recovered);
    const auto &observed = recovered->observation;
    ASSERT_OK(observed.valid());
    EXPECT_EQ(recovered->requestId, query.uuid);
    EXPECT_EQ(recovered->clientNamespace, metaClientId_.uuid);
    EXPECT_TRUE(serde::equals(observed.identity, identity));
    EXPECT_EQ(observed.state, EcSharedRepairOutputState::Aborted);
    EXPECT_EQ(observed.planDigest, issued->observation.planDigest);
    EXPECT_EQ(observed.issuanceSequence, issued->observation.issuanceSequence);
    EXPECT_EQ(observed.replacementMask, mask);
    EXPECT_TRUE(serde::equals(observed.first, expected.front()));
    ASSERT_EQ(observed.second.has_value(), expected.size() == 2);
    if (observed.second) EXPECT_TRUE(serde::equals(*observed.second, expected.back()));
    auto replay = blockingWait(metaClient_->queryEcSharedRepairOutputs(query));
    ASSERT_OK(replay);
    EXPECT_EQ(serde::serialize(observed), serde::serialize(replay->observation));
    if (mask == 1) {
      auto wrongChild = query;
      wrongChild.identity.child = Uuid::random();
      ASSERT_ERROR(blockingWait(metaClient_->queryEcSharedRepairOutputs(wrongChild)), StatusCode::kTokenMismatch);
      auto pwrite = query;
      pwrite.identity.parent = write.operation;
      pwrite.identity.child = write.child;
      ASSERT_ERROR(blockingWait(metaClient_->queryEcSharedRepairOutputs(pwrite)), StatusCode::kTokenMismatch);

      auto key = [&](kv::KeyPrefix prefix, const Uuid &uuid) {
        std::string value(kv::toStr(prefix));
        value.append(i.object.incarnation.asStringView());
        value.append(uuid.asStringView());
        return value;
      };
      const auto parentKey = key(kv::KeyPrefix::EcFileRepair, i.operation);
      const auto childKey = key(kv::KeyPrefix::EcFileRepairChild, i.child);
      auto snapshot = kv_->createReadWriteTransaction();
      auto parentBytes = blockingWait(snapshot->get(parentKey));
      auto childBytes = blockingWait(snapshot->get(childKey));
      ASSERT_OK(parentBytes);
      ASSERT_OK(childBytes);
      ASSERT_TRUE(*parentBytes && *childBytes);
      snapshot.reset();
      auto records = [&](bool parentPresent, bool childPresent) {
        auto tx = kv_->createReadWriteTransaction();
        if (parentPresent) {
          ASSERT_OK(blockingWait(tx->set(parentKey, **parentBytes)));
        } else {
          ASSERT_OK(blockingWait(tx->clear(parentKey)));
        }
        if (childPresent) {
          ASSERT_OK(blockingWait(tx->set(childKey, **childBytes)));
        } else {
          ASSERT_OK(blockingWait(tx->clear(childKey)));
        }
        ASSERT_OK(blockingWait(tx->commit()));
      };
      for (const auto &[parentPresent, childPresent] : {std::pair{true, false}, {false, true}, {false, false}}) {
        SCOPED_TRACE(::testing::Message() << "parent=" << parentPresent << " child=" << childPresent);
        ASSERT_NO_FATAL_FAILURE(records(parentPresent, childPresent));
        ASSERT_ERROR(blockingWait(metaClient_->queryEcSharedRepairOutputs(query)), StatusCode::kDataCorruption);
      }
      ASSERT_NO_FATAL_FAILURE(records(true, true));
      ASSERT_OK(blockingWait(metaClient_->queryEcSharedRepairOutputs(query)));
    }
  }
  auto full = prepareEcTreeRepair(opened->session, opened->root, "exclude-full-output", 0, 1,
                                  EcFileRepairMode::CentralSerial, {1, 2, 3, 4, 5, 6, 7, 8, 9, 10});
  ASSERT_OK(full);
  auto begin = request<BeginEcFileRepairReq>();
  begin.intent = full->intent;
  begin.uuid = full->intent.request;
  ASSERT_OK(blockingWait(metaClient_->beginEcFileRepair(begin)));
  auto prepare = request<AdvanceEcFileRepairReq>();
  prepare.intent = full->intent;
  prepare.uuid = full->prepareRequest;
  prepare.action = EcFileRepairAdvance::Prepare;
  ASSERT_OK(blockingWait(metaClient_->advanceEcFileRepair(prepare)));
  EcFileOutputIdentity legacy{full->intent.object, full->intent.owner, full->intent.operation,
                              full->intent.child, EcFileOutputOwner::Repair};
  auto admin = fileOutputRequest(legacy);
  ASSERT_OK(admin);
  auto sharedQuery = request<QueryEcSharedRepairOutputsReq>();
  sharedQuery.user = admin->user;
  sharedQuery.identity = legacy;
  ASSERT_ERROR(blockingWait(metaClient_->queryEcSharedRepairOutputs(sharedQuery)), StatusCode::kTokenMismatch);
  ASSERT_OK(blockingWait(metaClient_->queryEcFileOutput(*admin)));
  auto close = request<CloseEcFileRepairDebtReq>();
  close.intent = full->intent;
  close.uuid = full->closeRequest;
  close.outputRevocation = full->outputRevocation;
  close.sourceRevocation = full->sourceRevocation;
  ASSERT_OK(blockingWait(metaClient_->closeEcFileRepairDebt(close)));
  auto end = request<CloseEcFileSessionReq>();
  end.object = opened->session.intent.object;
  end.session = open.session;
  ASSERT_OK(blockingWait(metaClient_->closeEcFileSession(end)));
}

class TestEcSharedRevokeClock : public TestEcFileNativeRepair {
 protected:
  bool enableRmwClockFault() const override { return true; }
  bool legacyControlTiming() const override { return true; }

  auto issuedLayout(const EcFileRepairIntent &i) {
    auto raw = kv_->createReadWriteTransaction();
    EcFileTreeTxnBudget tx(*raw, EcFileTreeTxnBudget::Profile::Repair);
    return blockingWait(EcSharedRepairCatalog::get(tx, i.owner, i.object, i.child));
  }
};

TEST_F(TestEcSharedRevokeClock, SharedPublicationAndAbortPersistExactReplacementAcks) {
  using namespace hf3fs::client::ec;
  using Clock = detail::EcRmwClockFault;
  auto metadata = std::shared_ptr<meta::client::MetaClient>(metaClient_.get(), [](auto *) {});
  auto client = EcFileRepairClient::connect(metadata, storageClient_, mgmtd_, user_, metaClientId_.uuid);
  ASSERT_OK(client);
  auto key = storage::EcScopeControlKey::loadFile(controlKeyPath_.string());
  ASSERT_OK(key);
  enum class Scenario { PublishEarly, AbortEarly, AbortLostAck };
  for (auto scenario : {Scenario::PublishEarly, Scenario::AbortEarly, Scenario::AbortLostAck}) {
    const bool publish = scenario == Scenario::PublishEarly;
    const bool lost = scenario == Scenario::AbortLostAck;
    const auto label = publish ? "shared-clock-publish" : lost ? "shared-clock-lost-ack" : "shared-clock-abort";
    SCOPED_TRACE(label);
    auto open = request<OpenEcFileSessionReq>();
    open.createNew = true;
    open.path = PathAt(parent_, label);
    open.session = Uuid::random();
    open.shardBytes = kShardBytes;
    open.rights = 3;
    open.perm = Permission{0600};
    auto opened = blockingWait(metaClient_->openEcFileSession(open));
    ASSERT_OK(opened);
    AdvanceEcFilePwriteReq write;
    ASSERT_NO_FATAL_FAILURE(writePatch(*opened, 0, bytes(kShardBytes + 17, 53), false, write));
    opened = blockingWait(metaClient_->openEcFileSession(open));
    ASSERT_OK(opened);
    const uint16_t mask = scenario == Scenario::AbortEarly ? 1 : 2049;
    auto run = prepareEcTreeRepair(opened->session, opened->root, label, 0, mask,
                                   EcFileRepairMode::ClientPipeline, {1, 2, 3, 4, 5, 6, 7, 8, 9, 10});
    ASSERT_OK(run);
    run->intent.version = kEcSharedFileRepairVersion;
    const auto &intent = run->intent;
    auto begin = request<BeginEcFileRepairReq>();
    begin.intent = intent;
    begin.uuid = intent.request;
    ASSERT_OK(blockingWait(metaClient_->beginEcFileRepair(begin)));
    auto prepare = request<PrepareEcSharedFileRepairReq>();
    prepare.intent = intent;
    prepare.uuid = run->prepareRequest;
    auto issued = blockingWait(metaClient_->prepareEcSharedFileRepair(prepare));
    ASSERT_OK(issued);
    ASSERT_TRUE(issued->access);
    const auto &grants = *issued->access;
    const auto &first = grants.firstWrite.claims;
    ASSERT_EQ(first.scopeKind, storage::EcGrantScope::WriteOperation);
    ASSERT_EQ(first.scopeId, intent.child);
    ASSERT_EQ(grants.secondWrite.has_value(), mask == 2049);
    auto &probe = *controlFault_.rmwClock;
    {
      std::lock_guard lock(probe.mutex);
      probe.revokeScope = first.scopeId;
      probe.revokeTarget = first.targetId;
      probe.revokeMode = lost ? Clock::Mode::Normal : Clock::Mode::CatchUp;
      probe.revokeCalls.clear();
      probe.until = {};
    }
    auto deliveries = [&] {
      std::lock_guard lock(probe.mutex);
      return probe.revokeCalls;
    };
    auto close = request<CloseEcFileRepairDebtReq>();
    close.intent = intent;
    close.uuid = run->closeRequest;
    close.outputRevocation = run->outputRevocation;
    close.sourceRevocation = run->sourceRevocation;
    if (publish) {
      auto path = std::filesystem::path(traces_.path().string()) / label;
      auto journal = EcTreeRepairJournal::create(path, *run);
      ASSERT_OK(journal);
      auto completed = (*client)->repair(**journal, EcStripeControl{SteadyClock::now() + 120_s, {}});
      ASSERT_FALSE(completed.failure) << (completed.failure ? completed.failure->describe() : "");
      ASSERT_TRUE(completed.progress.record);
      ASSERT_EQ(completed.progress.record->state, EcFileRepairState::Published);
    } else if (lost) {
      {
        std::lock_guard lock(controlFault_.mutex);
        controlFault_.scope = first.scopeId;
        controlFault_.failureCode = StatusCode::kAuthenticationFail;
        controlFault_.fail = true;
      }
      ASSERT_ERROR(blockingWait(metaClient_->closeEcFileRepairDebt(close)), StatusCode::kAuthenticationFail);
      ASSERT_EQ(deliveries().size(), 1u);
      auto pending = issuedLayout(intent);
      ASSERT_OK(pending);
      ASSERT_TRUE(pending->drain);
      ASSERT_EQ(pending->state, EcSharedRepairState::Closing);
      ASSERT_EQ(pending->layout.activeNewAllocations, 2u);
      for (const auto &ack : pending->drain->observations) ASSERT_FALSE(ack);
      auto query = blockingWait(exchangeEcDrain(*storageClient_, *pending->drain, 0, **key, Clock::wall, control(),
                                                storage::EcScopeControlAction::Query, EcDrainAuthorization::LegacyTimed));
      ASSERT_OK(query);
      ASSERT_TRUE(query->ack.claims.durable);
      ASSERT_EQ(query->ack.claims.state, storage::EcScopeControlState::Drained);
      std::lock_guard lock(controlFault_.mutex);
      controlFault_.fail = false;
    }

    auto closed = blockingWait(metaClient_->closeEcFileRepairDebt(close));
    ASSERT_OK(closed);
    ASSERT_TRUE(closed->progress.outputDrained && closed->progress.sourceReleased);
    auto saved = issuedLayout(intent);
    ASSERT_OK(saved);
    ASSERT_EQ(saved->state, publish ? EcSharedRepairState::Published : EcSharedRepairState::Aborted);
    ASSERT_TRUE(saved->drain);
    ASSERT_EQ(saved->layout.activeNewAllocations, 0u);
    const auto &drain = *saved->drain;
    ASSERT_EQ(drain.identity.endpoints.count, std::popcount(mask));
    if (!publish) EXPECT_EQ(drain.identity.revocationId, close.outputRevocation);
    const auto calls = deliveries();
    ASSERT_EQ(calls.size(), 2u);
    storage::EcScopeControlRequest initial, last;
    ASSERT_OK(serde::deserialize(initial, calls.front().second));
    ASSERT_OK(serde::deserialize(last, calls.back().second));
    EXPECT_FALSE(initial.claims.nonce.is_nil());
    EXPECT_EQ(initial.claims.revocationId, last.claims.revocationId);
    if (lost) {
      EXPECT_NE(initial.claims.nonce, last.claims.nonce);
    } else {
      EXPECT_EQ(calls.front().second, calls.back().second);
      EXPECT_GE(calls.back().first - calls.front().first, std::chrono::seconds(1));
    }
    for (size_t n = 0; n < drain.observations.size(); ++n) {
      ASSERT_FALSE(drain.retirements[n]);
      if (n >= drain.identity.endpoints.count) {
        ASSERT_FALSE(drain.observations[n]);
        continue;
      }
      ASSERT_TRUE(drain.observations[n]);
      const auto &ack = *drain.observations[n];
      const auto &grant = n == 0 ? first : grants.secondWrite->claims;
      const auto &claims = ack.request.claims;
      EXPECT_EQ(claims.scopeId, grant.scopeId);
      EXPECT_EQ(claims.scopeKind, grant.scopeKind);
      EXPECT_EQ(claims.nodeId, grant.nodeId);
      EXPECT_EQ(claims.chainId, grant.chainId);
      EXPECT_EQ(claims.targetId, grant.targetId);
      EXPECT_EQ(claims.engineUuid, grant.engineUuid);
      EXPECT_EQ(claims.targetIncarnation, grant.targetIncarnation);
      EXPECT_EQ(claims.revocationId, drain.identity.revocationId);
      EXPECT_EQ(claims.action, storage::EcScopeControlAction::Revoke);
      ASSERT_OK(EcVerifiedDrainAck::verify(**key, drain, n, ack.request, ack.ack));
      EXPECT_TRUE(ack.ack.claims.durable);
      EXPECT_EQ(ack.ack.claims.state, storage::EcScopeControlState::Drained);
      EXPECT_EQ(ack.ack.claims.inflight, 0u);
      if (!n) EXPECT_EQ(serde::serialize(ack.request), calls.back().second);
    }
    if (publish) {
      auto repeat = request<AdvanceEcFileRepairReq>();
      repeat.intent = intent;
      repeat.uuid = run->publishRequest;
      repeat.action = EcFileRepairAdvance::Publish;
      ASSERT_OK(blockingWait(metaClient_->advanceEcFileRepair(repeat)));
    }
    ASSERT_OK(blockingWait(metaClient_->closeEcFileRepairDebt(close)));
    auto replay = issuedLayout(intent);
    ASSERT_OK(replay);
    ASSERT_TRUE(replay->drain);
    EXPECT_EQ(serde::serialize(*replay->drain), serde::serialize(drain));
    EXPECT_EQ(deliveries().size(), calls.size());
    auto end = request<CloseEcFileSessionReq>();
    end.object = intent.object;
    end.session = intent.session;
    ASSERT_OK(blockingWait(metaClient_->closeEcFileSession(end)));
  }
}

void TestEcFileNativeRepair::exerciseSharedFileRepairs(
    std::initializer_list<std::pair<uint16_t, EcFileRepairMode>> cases, std::optional<ReadbackFault> fault,
    bool writeFirst) {
  using namespace hf3fs::client::ec;
  using storage::client::EcRpcMethod;
  const auto ctl = [] { return EcStripeControl{SteadyClock::now() + std::chrono::seconds(120), {}}; };
  auto metadata = std::shared_ptr<meta::client::MetaClient>(metaClient_.get(), [](auto *) {});
  auto client = EcFileRepairClient::connect(metadata, storageClient_, mgmtd_, user_, metaClientId_.uuid);
  ASSERT_OK(client);
  const uint32_t blocks = fault ? fault->blocks : 2;
  const uint16_t window = fault ? fault->window : 2;
  ASSERT_GE(blocks, localReadback() ? 1u : 2u);
  ASSERT_LE(blocks, storage::kEcIntegrityMaxBlocks);
  const uint32_t shardBytes = (blocks - 1) * storage::kEcIntegrityBlockBytes + 4096;
  for (const auto &[mask, mode] : cases) {
    SCOPED_TRACE(mask);
    const bool returned = mode == EcFileRepairMode::HelperChain;
    const bool direct = mode == EcFileRepairMode::HelperChainDirect;
    const bool helper = returned || direct;
    if (helper) {
      storageClientConfig_.set_ec_helper_clock_handshake(true);
      storageConfig_.storage().set_require_ec_helper_clock_handshake(true);
      ASSERT_TRUE(storageClient_->useEcHelperClockHandshake());
    }
    auto open = request<OpenEcFileSessionReq>();
    open.createNew = true;
    open.path = PathAt(parent_, fmt::format("native-shared-{}", mask));
    open.shardBytes = shardBytes;
    open.session = Uuid::random();
    open.rights = 3;
    open.perm = Permission{0600};
    auto opened = blockingWait(metaClient_->openEcFileSession(open));
    ASSERT_OK(opened);
    const auto expected = bytes(3 * shardBytes - 137, 159);
    auto encoded = storage::EcCodec::encode(expected, shardBytes);
    ASSERT_OK(encoded);
    AdvanceEcFilePwriteReq written;
    ASSERT_NO_FATAL_FAILURE(writePatch(*opened, 0, expected, false, written));
    opened = blockingWait(metaClient_->openEcFileSession(open));
    ASSERT_OK(opened);
    const auto pin = [&] {
      auto req = request<AcquireEcTreeReadReq>();
      req.intent.session = open.session;
      req.intent.request = Uuid::random();
      req.intent.range = Uuid::random();
      req.intent.selection.object = opened->object.object;
      req.intent.selection.length = expected.size();
      req.intent.selection.pinCount = 1;
      req.intent.selection.pins[0].pin = Uuid::random();
      return req;
    };
    auto before = pin();
    ASSERT_OK(blockingWait(metaClient_->acquireEcTreeRead(before)));
    before.stripeIndex = 0;
    auto original = blockingWait(metaClient_->acquireEcTreeRead(before));
    ASSERT_OK(original);
    ASSERT_TRUE(original->read);
    std::array<uint8_t, 10> order{};
    size_t selected = 0;
    for (uint8_t n = 0; n < 12 && selected < order.size(); ++n)
      if (!(mask & (1u << n))) order[selected++] = n;
    auto run = prepareEcTreeRepair(opened->session, opened->root, "shared-native", 0, mask, mode, order, window);
    ASSERT_OK(run);
    // Preserve the explicit wire number so this table also compiles against the pre-v3 implementation.
    run->intent.version = helper ? uint16_t{3} : kEcSharedFileRepairVersion;
    auto path = std::filesystem::path(traces_.path().string()) / fmt::format("shared-{}", mask);
    auto journal = EcTreeRepairJournal::create(path, *run);
    ASSERT_OK(journal);

    auto denied = request<AdvanceEcFileRepairReq>();
    denied.uuid = run->prepareRequest;
    denied.intent = run->intent;
    denied.action = EcFileRepairAdvance::Prepare;
    ASSERT_ERROR(blockingWait(metaClient_->advanceEcFileRepair(denied)), StatusCode::kInvalidArg);
    const size_t count = std::popcount(mask);
    const bool busy = fault && fault->refuseOnce;
    auto installTrace = [&](LocalFault injection) {
      auto trace = std::make_shared<ReplacementReadbackTrace>();
      trace->child = run->intent.child;
      trace->fault = injection;
      trace->refuseOnce = busy;
      trace->faultShard = count == 1 ? 0 : 11;
      std::lock_guard lock(controlFault_.mutex);
      controlFault_.readback = trace;
      return trace;
    };
    const auto injection = fault ? fault->local : LocalFault::None;
    auto localTrace = !fault || localReadback() ? installTrace(injection) : nullptr;
    EcTreeRepairOutcome interrupted;
    std::shared_ptr<SharedReadTrace> retry;
    std::vector<uint8_t> targets;
    const bool inject = fault && !busy && (!localReadback() || injection != LocalFault::None);
    if (inject || (busy && !localReadback())) {
      targets.push_back(0);
      if (mask == 0x801) targets.push_back(11);
    }
    if (busy && !localReadback()) {
      ASSERT_EQ(mask, 0x801);
      ASSERT_TRUE(fault->expectBatch);
      retry = std::make_shared<SharedReadTrace>();
      retry->child = run->intent.child;
      retry->busyMask = 1;
      retry->busyBlock = 1;
      retry->refusalsLeft = 1;
      std::lock_guard lock(controlFault_.mutex);
      controlFault_.publicationChild = retry->child;
      controlFault_.sharedReads = retry;
    } else if (injection != LocalFault::None) {
      ASSERT_TRUE(localReadback());
      interrupted = (*client)->repair(**journal, ctl(), true);
      ASSERT_TRUE(interrupted.failure);
      const auto expectedError = [&]() -> status_code_t {
        switch (injection) {
          case LocalFault::Allocation: return StorageClientCode::kProtocolMismatch;
          case LocalFault::LostReply: return StorageClientCode::kTimeout;
          case LocalFault::SealReply: return StorageCode::kEcSealOutcomeUnknown;
          default: return StatusCode::kDataCorruption;
        }
      }();
      EXPECT_EQ(interrupted.failure->code(), expectedError) << interrupted.failure->describe();
      {
        std::lock_guard lock(controlFault_.mutex);
        EXPECT_EQ(localTrace->calls, count);
        EXPECT_EQ(localTrace->readMask, mask);
        EXPECT_EQ(localTrace->payloadReads, 0u);
        EXPECT_EQ(localTrace->seals.size(), injection == LocalFault::SealReply ? count : 0u);
      }
      localTrace = installTrace(LocalFault::None);
    } else if (inject) {
      ASSERT_TRUE(mask == 1 || mask == 0x801);
      ASSERT_TRUE(mode == EcFileRepairMode::ClientPipeline || direct);
      ASSERT_EQ(run->intent.mode, mode);
      const bool batch = fault->expectBatch;
      const size_t failedReads = batch ? 4 : 2;
      const size_t held = batch ? 0 : 2;
      SharedReadTrace::Masks failedBlocks{};
      failedBlocks[0] = failedBlocks[1] = batch ? mask : 1;
      auto trace = std::make_shared<SharedReadTrace>();
      trace->child = run->intent.child;
      for (size_t index = 0; index < trace->gates.size(); ++index)
        if (batch || index % 2 == 0) trace->gates[index] = std::make_shared<PublicationReadGate>();
      auto pending = trace->gates;
      {
        std::lock_guard lock(controlFault_.mutex);
        controlFault_.sharedReads = trace;
      }
      auto attempt = std::async(std::launch::async, [&] { return (*client)->repair(**journal, ctl(), true); });
      // Release before destroying the future even if an assertion fails.
      auto release = folly::makeGuard([&] {
        for (auto &gate : pending)
          if (gate) gate->release.post();
      });
      ASSERT_TRUE(pending[0]->waitForRead());
      if (batch) {
        // Hold shard 0, block 0 while the bad reply and both peers return.
        for (size_t index : {1u, 2u, 3u}) ASSERT_TRUE(pending[index]->waitForRead());
        for (size_t index : {2u, 1u, 3u}) {
          pending[index]->release.post();
          pending[index].reset();
        }
      } else {
        // Release the first read before waiting for the corrupt second one.
        // Even the other target must remain untouched on this failed attempt.
        {
          std::lock_guard lock(controlFault_.mutex);
          EXPECT_EQ(trace->reads, 1u);
          EXPECT_EQ(trace->returning, 0u);
          EXPECT_TRUE(trace->verifierSeals.empty());
        }
        pending[0]->release.post();
        pending[0].reset();
        ASSERT_TRUE(pending[2]->waitForRead());
      }
      {
        std::unique_lock lock(controlFault_.mutex);
        ASSERT_TRUE(trace->changed.wait_for(lock, std::chrono::seconds(5), [&] {
          return trace->returning >= failedReads - 1;
        }));
        EXPECT_EQ(trace->returning, failedReads - 1);
        EXPECT_EQ(trace->reads, failedReads);
        EXPECT_EQ(trace->blocks, failedBlocks);
        EXPECT_EQ(trace->peak, batch ? 4u : 1u);
        EXPECT_EQ(trace->workerSeals, targets.size());
        EXPECT_TRUE(trace->verifierSeals.empty());
      }
      // The verifier must still hold the inode's admission slot.
      auto duplicate = request<AdvanceEcFileRepairReq>();
      duplicate.intent = run->intent;
      duplicate.uuid = run->publishRequest;
      duplicate.action = EcFileRepairAdvance::Publish;
      ASSERT_ERROR(blockingWait(metaClient_->advanceEcFileRepair(duplicate)), StorageClientCode::kResourceBusy);
      ASSERT_EQ(attempt.wait_for(std::chrono::seconds(0)), std::future_status::timeout);
      pending[held]->release.post();
      release.dismiss();
      interrupted = attempt.get();
      ASSERT_TRUE(interrupted.failure);
      EXPECT_EQ(interrupted.failure->code(), StorageClientCode::kProtocolMismatch);
      retry = std::make_shared<SharedReadTrace>();
      retry->child = run->intent.child;
      {
        std::lock_guard lock(controlFault_.mutex);
        EXPECT_EQ(trace->returning, failedReads);
        EXPECT_EQ(trace->reads, failedReads);
        EXPECT_EQ(trace->blocks, failedBlocks);
        EXPECT_EQ(trace->workerSeals, targets.size());
        RecordProperty("failed_read_rpcs", static_cast<int>(trace->reads));
        RecordProperty("failed_peak_reads", static_cast<int>(trace->peak));
        RecordProperty("failed_verifier_seals", static_cast<int>(trace->verifierSeals.size()));
        EXPECT_TRUE(trace->verifierSeals.empty());
        controlFault_.sharedReads = retry;
      }
    }
    if (inject) {
      ASSERT_TRUE((*journal)->latest() && (*journal)->latest()->dataComplete);
      {
        auto raw = kv_->createReadWriteTransaction();
        EcFileTreeTxnBudget tx(*raw, EcFileTreeTxnBudget::Profile::Repair);
        const auto &i = run->intent;
        auto saved = blockingWait(EcSharedRepairCatalog::get(tx, i.owner, i.object, i.child));
        ASSERT_OK(saved);
        EXPECT_EQ(saved->state, EcSharedRepairState::Issued);
        EXPECT_FALSE(saved->drain);
        EXPECT_EQ(saved->layout.activeNewAllocations, targets.size());
        ASSERT_TRUE(saved->plan);
        EXPECT_EQ(saved->plan->input().maxBlocksInFlight, window);
        EXPECT_EQ(saved->plan->blockCount(), blocks);
        EXPECT_EQ(saved->plan->targets().size(), targets.size());
        EXPECT_EQ(saved->repair.state, EcFileRepairState::Planned);
      }
      auto unchanged = blockingWait(metaClient_->openEcFileSession(open));
      ASSERT_OK(unchanged);
      EXPECT_EQ(unchanged->root.sequence, opened->root.sequence);
      EXPECT_EQ(unchanged->root.root, opened->root.root);
      journal->reset();
      journal = EcTreeRepairJournal::resume(path);
      ASSERT_OK(journal);
      ASSERT_TRUE(serde::serialize((*journal)->record()) == serde::serialize(*run));
      ASSERT_TRUE((*journal)->latest() && (*journal)->latest()->dataComplete);
    }
    EcTreeRepairOutcome completed;
    if (writeFirst) {
      ASSERT_FALSE(fault);
      ASSERT_EQ(mode, EcFileRepairMode::ClientPipeline);
      ASSERT_EQ(count, 2u);
      auto invalid = (*client)->repair(**journal, ctl(), true, 1, EcClientSourceOrder::Plan, false,
                                       EcClientAppendPolicy::WriteFirst);
      ASSERT_TRUE(invalid.failure);
      EXPECT_EQ(invalid.failure->code(), StatusCode::kInvalidArg);
      ASSERT_TRUE(invalid.metrics.available);
      EXPECT_EQ(invalid.metrics.at(EcRepairPoint::Query).entered, 0u);
      EXPECT_EQ(invalid.metrics.at(EcRepairPoint::Begin).entered, 0u);
      ASSERT_FALSE((*journal)->latest());
      auto gate = std::make_shared<FirstAppendGate>();
      gate->child = run->intent.child;
      {
        std::lock_guard lock(controlFault_.mutex);
        controlFault_.firstAppends = gate;
      }
      auto attempt = std::async(std::launch::async, [&] {
        return (*client)->repair(**journal, ctl(), true, 1, EcClientSourceOrder::BlockFirst, false,
                                 EcClientAppendPolicy::WriteFirst);
      });
      {
        auto release = folly::makeGuard([&] { gate->release.post(); });
        std::unique_lock lock(controlFault_.mutex);
        EXPECT_TRUE(gate->changed.wait_for(lock, std::chrono::seconds(5), [&, expected = mask] {
          return gate->completed == expected;
        }));
        controlFault_.firstAppends.reset();
      }
      completed = attempt.get();
    } else {
      completed = (*client)->repair(**journal, ctl(), true);
    }
    ASSERT_FALSE(completed.failure) << (completed.failure ? completed.failure->describe() : "");
    ASSERT_TRUE(completed.revalidated);
    ASSERT_TRUE(completed.progress.record);
    ASSERT_EQ(completed.progress.record->state, EcFileRepairState::Published);
    EXPECT_TRUE(completed.progress.outputDrained);
    if (inject)
      for (const auto &m : completed.metrics.storageRpc.methods) EXPECT_EQ(m.entered, 0u);
    std::optional<storage::EcReadbackV2Req> observed;
    if (localTrace) {
      std::lock_guard lock(controlFault_.mutex);
      EXPECT_EQ(localTrace->payloadReads, localReadback() ? 0u : blocks * count);
      EXPECT_EQ(localTrace->payloadBytes, localReadback() ? 0u : shardBytes * count);
      EXPECT_EQ(localTrace->calls, localReadback() ? count + size_t(busy) : 0u);
      if (busy) {
        EXPECT_EQ(localTrace->attempts, count + 1);
        EXPECT_FALSE(localTrace->refusedGrant.is_nil());
        EXPECT_EQ(localTrace->resumedGrant, localTrace->refusedGrant);
      }
      EXPECT_EQ(localTrace->readyAtSeal, localReadback() ? mask : 0u);
      EXPECT_EQ(localTrace->seals, count == 1 ? std::vector<uint16_t>{0} : (std::vector<uint16_t>{0, 11}));
      if (localReadback()) {
        ASSERT_TRUE(localTrace->request);
        observed = localTrace->request;
        ASSERT_GT(localTrace->replyBytes, 0u);
        EXPECT_LT(localTrace->replyBytes, 1024 * count);
        RecordProperty("readback_reply_bytes", static_cast<int>(localTrace->replyBytes));
      }
      controlFault_.readback.reset();
    }
    if (observed) {
      auto expired = control();
      expired.deadline = SteadyClock::now();
      ASSERT_ERROR(blockingWait(storageClient_->readbackEcReplacementV2Controlled(*observed, expired)),
                   StorageClientCode::kTimeout);
      ASSERT_ERROR(blockingWait(storageClient_->readbackEcReplacementV2Controlled(*observed, control())),
                   StatusCode::kTokenStale);
    }
    if (retry) {
      const auto allReads = blocks * targets.size();
      SharedReadTrace::Masks allBlocks{};
      std::fill_n(allBlocks.begin(), blocks, mask);
      std::lock_guard lock(controlFault_.mutex);
      EXPECT_EQ(retry->reads, allReads + size_t(busy));
      if (busy) {
        ASSERT_EQ(retry->busy.size(), 1u);
        EXPECT_EQ(retry->busy[0].first, 0u);
        EXPECT_EQ(retry->busy[0].second, 1u);
        EXPECT_FALSE(retry->changedGrant);
        ASSERT_EQ(retry->returnedAtRead.size(), allReads + 1);
        ASSERT_EQ(retry->requests.size(), allReads + 1);
        EXPECT_EQ(retry->requests[4], retry->busy.front());
        for (size_t n = 4; n <= allReads; ++n) EXPECT_EQ(retry->returnedAtRead[n], n);
        controlFault_.publicationChild = Uuid::zero();
      }
      EXPECT_EQ(retry->returning, allReads);
      EXPECT_EQ(retry->blocks, allBlocks);
      EXPECT_EQ(retry->returningAtFirstSeal, allReads);
      EXPECT_EQ(retry->workerSeals, busy ? targets.size() : 0u);
      EXPECT_EQ(retry->verifierSeals, targets);
      EXPECT_LE(retry->peak, fault->expectBatch ? 4u : 1u);
      if (!fault->expectBatch) {
        // Serial replay finishes one allocation before starting the next.
        decltype(retry->requests) ordered;
        for (auto target : targets)
          for (uint32_t block = 0; block < blocks; ++block) ordered.emplace_back(target, block);
        EXPECT_EQ(retry->requests, ordered);
      }
      RecordProperty("repair_version", run->intent.version);
      RecordProperty("repair_window", window);
      RecordProperty("blocks_per_shard", static_cast<int>(blocks));
      RecordProperty("replacement_count", static_cast<int>(targets.size()));
      RecordProperty("retry_read_rpcs", static_cast<int>(retry->reads));
      RecordProperty("retry_returns_before_seal", static_cast<int>(retry->returningAtFirstSeal));
      RecordProperty("retry_verifier_seals", static_cast<int>(retry->verifierSeals.size()));
      controlFault_.sharedReads.reset();
    }
    const auto &transfer = inject ? interrupted.metrics : completed.metrics;
    EXPECT_EQ(transfer.configuredWindow, window);
    for (const auto &m : transfer.healthyCopyRpc.methods) EXPECT_EQ(m.entered, 0);
    const auto &rpc = transfer.selectedRepairRpc;
    EXPECT_EQ(rpc.at(EcRpcMethod::Read).entered, helper ? 0u : blocks * 10u);
    EXPECT_EQ(rpc.at(EcRpcMethod::Append).entered, direct ? 0u : blocks * std::popcount(mask));
    EXPECT_EQ(rpc.at(EcRpcMethod::Seal).entered, std::popcount(mask));
    EXPECT_EQ(rpc.at(EcRpcMethod::Helper).entered, returned ? blocks : 0u);
    EXPECT_EQ(rpc.at(EcRpcMethod::HelperDirect).entered, direct ? blocks : 0u);
    if (helper) EXPECT_GE(rpc.at(EcRpcMethod::HelperClockPrepare).entered, blocks);
    if (fault || helper) {
      RecordProperty("erasure_mask", mask);
      RecordProperty("client_block_reads", static_cast<int>(rpc.at(EcRpcMethod::Read).entered));
      RecordProperty("client_appends", static_cast<int>(rpc.at(EcRpcMethod::Append).entered));
      RecordProperty("helper_returns", static_cast<int>(rpc.at(EcRpcMethod::Helper).entered));
      RecordProperty("helper_directs", static_cast<int>(rpc.at(EcRpcMethod::HelperDirect).entered));
    }

    auto after = pin();
    ASSERT_OK(blockingWait(metaClient_->acquireEcTreeRead(after)));
    after.stripeIndex = 0;
    auto installed = blockingWait(metaClient_->acquireEcTreeRead(after));
    ASSERT_OK(installed);
    ASSERT_TRUE(installed->read);
    ASSERT_EQ(installed->read->manifest.generation, original->read->manifest.generation);
    ASSERT_EQ(installed->read->manifest.logicalLength, original->read->manifest.logicalLength);
    ASSERT_EQ(installed->read->manifest.revision, completed.progress.record->child.targetRevision);
    ASSERT_GT(installed->read->manifest.revision, original->read->manifest.revision);
    for (size_t n = 0; n < 12; ++n) {
      const auto &old = original->read->manifest.fragments[n];
      const auto &current = installed->read->manifest.fragments[n];
      ASSERT_TRUE(serde::equals(current.integrity, old.integrity));
      if (mask & (1u << n)) {
        EXPECT_NE(current.identity.allocation, old.identity.allocation);
        EXPECT_EQ(current.operation, run->intent.child);
      } else {
        EXPECT_TRUE(serde::equals(current, old));
      }
      ASSERT_TRUE(installed->read->readGrants[n]);
      EcV2AllocationBinding target;
      target.fragment = current;
      std::string actual;
      for (uint32_t block = 0; block < current.integrity.blockCount; ++block) {
        storage::EcReadBlockV2Req read;
        read.request = access(target);
        read.grant = *installed->read->readGrants[n];
        read.blockIndex = block;
        auto result = blockingWait(storageClient_->readEcBlockV2Controlled(read, control()));
        ASSERT_OK(result);
        actual += result->payload.data;
      }
      EXPECT_EQ(actual, (*encoded)[n]);
    }
    const auto verifyRenewed = [&](const auto &range, const EcManifest &expectedManifest) {
      auto renewed = blockingWait(metaClient_->acquireEcTreeRead(range));
      ASSERT_OK(renewed);
      ASSERT_TRUE(renewed->read);
      ASSERT_TRUE(serde::equals(renewed->read->manifest, expectedManifest));
      for (size_t n = 0; n < 12; ++n) {
        std::string actual;
        for (uint32_t b = 0; b < blocks; ++b) {
          auto value = readOne(*renewed->read, n, b);
          ASSERT_OK(value);
          actual += value->payload.data;
        }
        EXPECT_EQ(actual, (*encoded)[n]);
      }
    };
    const bool reopenWithReaders = (direct || mode == EcFileRepairMode::ClientPipeline) && !fault && count == 2;
    if (reopenWithReaders) {
      // The repair source, the old reader and the new reader have distinct
      // scopes even on the ten inherited physical allocations.
      auto end = request<CloseEcFileSessionReq>();
      end.object = run->intent.object;
      end.session = open.session;
      auto closing = blockingWait(metaClient_->closeEcFileSession(end));
      ASSERT_OK(closing);
      ASSERT_EQ(closing->session.state, EcFileSessionState::Closing);
      ASSERT_EQ(closing->session.activeReadRanges, 2u);
      auto debt = request<CloseEcFileRepairDebtReq>();
      debt.uuid = run->closeRequest;
      debt.intent = run->intent;
      debt.outputRevocation = run->outputRevocation;
      debt.sourceRevocation = run->sourceRevocation;
      // Discard a successful response before the client can journal it.
      ASSERT_OK(blockingWait(metaClient_->closeEcFileRepairDebt(debt)));
      journal->reset();
      ASSERT_NO_FATAL_FAILURE(reopenStorageKeepingMeta());
      journal = EcTreeRepairJournal::resume(path);
      ASSERT_OK(journal);
      ASSERT_TRUE((*journal)->latest());
      ASSERT_FALSE((*journal)->latest()->progress.sourceReleased);
      auto observed = (*client)->query(**journal, ctl(), true);
      ASSERT_FALSE(observed.failure);
      ASSERT_TRUE(observed.revalidated && observed.progress.sourceReleased);
      ASSERT_ERROR(blockingWait(metaClient_->acquireEcTreeRead(pin())), StatusCode::kTokenStale);
      ASSERT_NO_FATAL_FAILURE(verifyRenewed(before, original->read->manifest));
      RecordProperty("renewed_prior_blocks", static_cast<int>(12 * blocks));
    }
    for (const auto &range : {before, after}) {
      auto release = request<ReleaseEcTreeReadReq>();
      release.intent = range.intent;
      release.revocations[0] = Uuid::random();
      ASSERT_OK(blockingWait(metaClient_->releaseEcTreeRead(release)));
      if (reopenWithReaders) {
        const bool last = range.intent.range == after.intent.range;
        if (!last) {
          // The repair source and old reader are both gone. Check every
          // physical block of the installed version after Storage reopened.
          ASSERT_NO_FATAL_FAILURE(verifyRenewed(after, installed->read->manifest));
          RecordProperty("renewed_installed_blocks", static_cast<int>(12 * blocks));
        }
        auto raw = kv_->createReadWriteTransaction();
        EcFileTreeTxnBudget tx(*raw);
        auto session = blockingWait(EcFileSessionCatalog::get(tx, run->intent.object, open.session, run->intent.owner));
        ASSERT_OK(session);
        EXPECT_EQ(session->activeReadRanges, last ? 0u : 1u);
        EXPECT_EQ(session->state, last ? EcFileSessionState::Closed : EcFileSessionState::Closing);
      }
    }
    auto closed = (*client)->closeDebt(**journal, ctl(), true);
    ASSERT_FALSE(closed.failure) << (closed.failure ? closed.failure->describe() : "");
    EXPECT_TRUE(closed.progress.sourceReleased);
    if (helper) {
      journal->reset();
      auto reopened = EcTreeRepairJournal::resume(path);
      ASSERT_OK(reopened);
      auto replay = (*client)->repair(**reopened, ctl(), true);
      ASSERT_FALSE(replay.failure) << (replay.failure ? replay.failure->describe() : "");
      ASSERT_TRUE(replay.progress.record);
      EXPECT_EQ(replay.progress.record->state, EcFileRepairState::Published);
      EXPECT_TRUE(replay.progress.outputDrained && replay.progress.sourceReleased);
      for (const auto &m : replay.metrics.storageRpc.methods) EXPECT_EQ(m.entered, 0u);
      RecordProperty("verified_fragments", 12);
      RecordProperty("inherited_allocations", 12 - std::popcount(mask));
    }
  }
}

class TestEcSharedReadWindow : public TestEcFileNativeRepair {
 protected:
  // A four-request verifier bound must not be supplied by lower layers.
  uint32_t clientReadLimit() const override { return 8; }
  uint32_t ecAdmissionLimit() const override { return 8; }
};

TEST_F(TestEcSharedReadWindow, JoinsFailedBlockWindowBeforeSealAndRetriesSameRepair) {
  exerciseSharedFileRepairs({{0x801, EcFileRepairMode::ClientPipeline}}, ReadbackFault{8, 2, true});
}

TEST_F(TestEcSharedReadWindow, DirectJoinsFailedBlockWindowBeforeSealAndRetriesSameRepair) {
  exerciseSharedFileRepairs({{0x801, EcFileRepairMode::HelperChainDirect}}, ReadbackFault{8, 2, true});
}

TEST_F(TestEcSharedReadWindow, DirectMaximumBlocksJoinsFailedWindowAndReopens) {
  exerciseSharedFileRepairs({{0x801, EcFileRepairMode::HelperChainDirect}}, ReadbackFault{16, 2, true});
}

TEST_F(TestEcSharedReadWindow, ResumesOnlyTheRefusedReplacementBlock) {
  exerciseSharedFileRepairs({{0x801, EcFileRepairMode::ClientPipeline}}, ReadbackFault{8, 2, true, LocalFault::None, true});
}

TEST_F(TestEcSharedReadWindow, ShortPairStopsAtBadBlockAndReopens) {
  exerciseSharedFileRepairs({{0x801, EcFileRepairMode::ClientPipeline}}, ReadbackFault{3, 2, false});
}

TEST_F(TestEcSharedReadWindow, BelowThresholdPairStopsAtBadBlockAndReopens) {
  exerciseSharedFileRepairs({{0x801, EcFileRepairMode::ClientPipeline}}, ReadbackFault{7, 2, false});
}

TEST_F(TestEcSharedReadWindow, OneBlockWindowStopsAtBadBlockAndReopens) {
  exerciseSharedFileRepairs({{0x801, EcFileRepairMode::ClientPipeline}}, ReadbackFault{8, 1, false});
}

TEST_F(TestEcSharedReadWindow, SingleReplacementStopsAtBadBlockAndReopens) {
  exerciseSharedFileRepairs({{1, EcFileRepairMode::ClientPipeline}}, ReadbackFault{8, 2, false});
}

TEST_F(TestEcFileNativeRepair, SharedFileClientPublishesOnlyOneOrTwoNewAllocations) {
  exerciseSharedFileRepairs({{1, EcFileRepairMode::CentralSerial}, {2049, EcFileRepairMode::ClientPipeline}});
}

TEST_F(TestEcFileNativeRepair, SharedWriteFirstOverlapsTwoNativeAppendsBeforePublication) {
  exerciseSharedFileRepairs({{2049, EcFileRepairMode::ClientPipeline}}, std::nullopt, true);
}

TEST_F(TestEcFileNativeRepair, RejectsInconsistentLastHelperRouteAndResumesIssuedPlan) {
  using namespace hf3fs::client::ec;
  storageClientConfig_.set_ec_helper_clock_handshake(true);
  storageConfig_.storage().set_require_ec_helper_clock_handshake(true);
  auto open = request<OpenEcFileSessionReq>();
  open.createNew = true;
  open.path = PathAt(parent_, "repair-route-identity");
  open.session = Uuid::random();
  open.shardBytes = kShardBytes;
  open.rights = 3;
  open.perm = Permission{0600};
  auto opened = blockingWait(metaClient_->openEcFileSession(open));
  ASSERT_OK(opened);
  AdvanceEcFilePwriteReq write;
  ASSERT_NO_FATAL_FAILURE(writePatch(*opened, 0, bytes(3 * kShardBytes + 17, 101), false, write));
  opened = blockingWait(metaClient_->openEcFileSession(open));
  ASSERT_OK(opened);
  auto run = prepareEcTreeRepair(opened->session, opened->root, "repair-route", 0, 2049,
                                 EcFileRepairMode::HelperChain, {10, 9, 8, 7, 6, 5, 4, 3, 2, 1});
  ASSERT_OK(run);
  run->intent.version = kEcSharedHelperRepairVersion;
  const auto path = std::filesystem::path(traces_.path().string()) / "route-identity";
  auto journal = EcTreeRepairJournal::create(path, *run);
  ASSERT_OK(journal);
  EcTreeRepairState sent;
  sent.issued = true;
  ASSERT_OK((*journal)->append(sent));
  auto begin = request<BeginEcFileRepairReq>();
  begin.intent = run->intent;
  begin.uuid = run->intent.request;
  ASSERT_OK(blockingWait(metaClient_->beginEcFileRepair(begin)));
  auto prepare = request<PrepareEcSharedHelperRepairReq>();
  prepare.intent = run->intent;
  prepare.uuid = run->prepareRequest;
  auto issued = blockingWait(metaClient_->prepareEcSharedHelperRepair(prepare));
  ASSERT_OK(issued);
  ASSERT_TRUE(issued->access);

  // Only the repair facade sees this inconsistent record. The map key, chain
  // membership, owning node and all service-side routing snapshots stay intact.
  const auto &sources = issued->access->base.plan.sources;
  const auto last = sources.back().endpoint.targetId;
  ASSERT_NE(last, sources.front().endpoint.targetId);
  auto bad = std::make_shared<flat::RoutingInfo>(*routing_);
  ASSERT_EQ(bad->targets.at(last).targetId, last);
  bad->targets.at(last).targetId = sources.front().endpoint.targetId;
  auto view = std::make_shared<hf3fs::test::FakeMgmtdClient>(bad);
  auto local = std::shared_ptr<hf3fs::client::ICommonMgmtdClient>(view, view->asCommon());
  auto metadata = std::shared_ptr<meta::client::MetaClient>(metaClient_.get(), [](auto *) {});
  auto client = EcFileRepairClient::connect(metadata, storageClient_, local, user_, metaClientId_.uuid);
  ASSERT_OK(client);
  const auto ctl = [] { return EcStripeControl{SteadyClock::now() + std::chrono::seconds(120), {}}; };
  auto denied = (*client)->repair(**journal, ctl(), true);
  ASSERT_TRUE(denied.failure);
  EXPECT_EQ(denied.failure->code(), StorageClientCode::kRoutingError);
  ASSERT_TRUE(denied.progress.record);
  EXPECT_EQ(denied.progress.record->state, EcFileRepairState::Planned);
  ASSERT_TRUE(denied.metrics.available);
  EXPECT_EQ(denied.metrics.at(EcRepairPoint::Prepare).succeeded, 1u);
  EXPECT_EQ(denied.metrics.at(EcRepairPoint::SelectedRepair).entered, 0u);
  EXPECT_EQ(denied.metrics.at(EcRepairPoint::Publish).entered, 0u);
  for (const auto &method : denied.metrics.storageRpc.methods) EXPECT_EQ(method.entered, 0u);
  ASSERT_TRUE((*journal)->latest());
  EXPECT_FALSE((*journal)->latest()->dataComplete);

  journal->reset();
  view->setRoutingInfo(routing_);
  journal = EcTreeRepairJournal::resume(path);
  ASSERT_OK(journal);
  ASSERT_EQ(serde::serialize((*journal)->record()), serde::serialize(*run));
  auto resumed = (*client)->repair(**journal, ctl(), true);
  ASSERT_FALSE(resumed.failure) << (resumed.failure ? resumed.failure->describe() : "");
  ASSERT_TRUE(resumed.progress.record);
  EXPECT_EQ(resumed.progress.record->state, EcFileRepairState::Published);
  EXPECT_EQ(resumed.progress.record->intent.selection.sourceOrder, run->intent.selection.sourceOrder);
  EXPECT_EQ(resumed.progress.record->intent.selection.planId, run->intent.selection.planId);
  EXPECT_EQ(resumed.metrics.at(EcRepairPoint::SelectedRepair).succeeded, 1u);
  auto closed = (*client)->closeDebt(**journal, ctl(), true);
  ASSERT_FALSE(closed.failure);
  EXPECT_TRUE(closed.progress.sourceReleased);
}

TEST_F(TestEcFileNativeRepair, SharedHelperReturnPublishesOneReplacement) {
  exerciseSharedFileRepairs({{1, EcFileRepairMode::HelperChain}});
}

TEST_F(TestEcFileNativeRepair, SharedHelperReturnPublishesTwoReplacements) {
  exerciseSharedFileRepairs({{2049, EcFileRepairMode::HelperChain}});
}

TEST_F(TestEcFileNativeRepair, SharedHelperDirectPublishesOneReplacement) {
  exerciseSharedFileRepairs({{1, EcFileRepairMode::HelperChainDirect}});
}

TEST_F(TestEcFileNativeRepair, SharedHelperDirectPublishesTwoReplacements) {
  exerciseSharedFileRepairs({{2049, EcFileRepairMode::HelperChainDirect}});
}

class TestEcReplacementReadback : public TestEcFileNativeRepair {
 protected:
  bool localReadback() const override { return true; }
};

TEST_F(TestEcReplacementReadback, CentralReadsSingleShortBlock) {
  exerciseSharedFileRepairs({{1, EcFileRepairMode::CentralSerial}}, ReadbackFault{1, 1, false, LocalFault::None});
}
TEST_F(TestEcReplacementReadback, BothReplacementsWithOneSlot) {
  exerciseSharedFileRepairs({{2049, EcFileRepairMode::ClientPipeline}}, ReadbackFault{3, 1, false, LocalFault::None});
}
TEST_F(TestEcReplacementReadback, ResumesOnlyTheRefusedStorageReadback) {
  exerciseSharedFileRepairs({{0x801, EcFileRepairMode::ClientPipeline}}, ReadbackFault{8, 2, false, LocalFault::None, true});
}
TEST_F(TestEcReplacementReadback, PipelineRejectsWrongAllocationAndReopens) {
  exerciseSharedFileRepairs({{2049, EcFileRepairMode::ClientPipeline}}, ReadbackFault{2, 2, false, LocalFault::Allocation});
}
TEST_F(TestEcReplacementReadback, HelperRejectsNoncanonicalTailAndReopens) {
  exerciseSharedFileRepairs({{1, EcFileRepairMode::HelperChain}}, ReadbackFault{2, 2, false, LocalFault::Tail});
}
TEST_F(TestEcReplacementReadback, DirectRejectsLastDigestBeforeEitherSeal) {
  exerciseSharedFileRepairs({{2049, EcFileRepairMode::HelperChainDirect}}, ReadbackFault{16, 2, false, LocalFault::LastDigest});
}
TEST_F(TestEcReplacementReadback, DirectLosesFinalReadbackAndReopens) {
  exerciseSharedFileRepairs({{2049, EcFileRepairMode::HelperChainDirect}}, ReadbackFault{8, 2, false, LocalFault::LostReply});
}
TEST_F(TestEcReplacementReadback, PipelineRechecksBothReplacementsAfterAmbiguousSeal) {
  exerciseSharedFileRepairs({{2049, EcFileRepairMode::ClientPipeline}}, ReadbackFault{2, 2, false, LocalFault::SealReply});
}

#include "EcFileSharedHelperScopeTests.inc"

TEST_F(TestEcFileNativeRepair, SharedFragmentKeepsItsCreatorAcrossTwoRepairsAndRetirements) {
  using namespace hf3fs::client::ec;
  // Preserve the original durable-T0 regression: a still-live legacy bearer
  // must reach the restored scope gate, rather than fail a changed v3 runtime.
  metaConfig_.set_ec_v2_stage_legacy_timing(true);
  ASSERT_NO_FATAL_FAILURE(restartCoordinator());
  const auto ctl = [] { return EcStripeControl{SteadyClock::now() + std::chrono::seconds(120), {}}; };
  auto metadata = std::shared_ptr<meta::client::MetaClient>(metaClient_.get(), [](auto *) {});
  auto client = EcFileRepairClient::connect(metadata, storageClient_, mgmtd_, user_, metaClientId_.uuid);
  ASSERT_OK(client);
  auto open = request<OpenEcFileSessionReq>();
  open.createNew = true;
  open.path = PathAt(parent_, "shared-gc");
  open.session = Uuid::random();
  open.shardBytes = kShardBytes;
  open.rights = 3;
  open.perm = Permission{0600};
  auto opened = blockingWait(metaClient_->openEcFileSession(open));
  ASSERT_OK(opened);
  const auto object = opened->object.object;
  AdvanceEcFilePwriteReq first;
  ASSERT_NO_FATAL_FAILURE(writePatch(*opened, 0, bytes(3 * kShardBytes + 13, 17), false, first));
  std::array<EcManifest, 3> revisions;
  {
    auto raw = kv_->createReadWriteTransaction();
    EcFileTreeTxnBudget t(*raw);
    auto w = blockingWait(EcFileExecutionCatalog::get(t, {user_.uid, metaClientId_.uuid}, object, first.child));
    ASSERT_OK(w);
    ASSERT_TRUE(w->record.drain && w->record.drain->verifiedManifest);
    revisions[0] = *w->record.drain->verifiedManifest;
  }
  for (unsigned step = 0; step < 2; ++step) {
    SCOPED_TRACE(step);
    opened = blockingWait(metaClient_->openEcFileSession(open));
    ASSERT_OK(opened);
    std::array<uint8_t, 10> order{};
    for (uint8_t n = 0, count = 0; count < order.size(); ++n)
      if (n != step) order[count++] = n;
    auto run = prepareEcTreeRepair(opened->session, opened->root, fmt::format("shared-gc-{}", step), 0,
                                   1u << step, EcFileRepairMode::ClientPipeline, order, 1);
    ASSERT_OK(run);
    run->intent.version = kEcSharedFileRepairVersion;
    auto journal = EcTreeRepairJournal::create(std::filesystem::path(traces_.path().string()) /
                                              fmt::format("gc-repair-{}", step), *run);
    ASSERT_OK(journal);
    auto begin = request<BeginEcFileRepairReq>();
    begin.intent = run->intent;
    begin.uuid = run->intent.request;
    ASSERT_OK(blockingWait(metaClient_->beginEcFileRepair(begin)));
    auto prepare = request<PrepareEcSharedFileRepairReq>();
    prepare.uuid = run->prepareRequest;
    prepare.intent = run->intent;
    auto prepared = blockingWait(metaClient_->prepareEcSharedFileRepair(prepare));
    ASSERT_OK(prepared);
    ASSERT_TRUE(prepared->access);
    ASSERT_FALSE(prepared->access->secondWrite);
    auto result = (*client)->repair(**journal, ctl());
    ASSERT_FALSE(result.failure) << (result.failure ? result.failure->describe() : "");
    ASSERT_TRUE(result.progress.record && result.progress.record->state == EcFileRepairState::Published);
    auto repeat = request<AdvanceEcFileRepairReq>();
    repeat.intent = run->intent;
    repeat.uuid = run->publishRequest;
    repeat.action = EcFileRepairAdvance::Publish;
    ASSERT_OK(blockingWait(metaClient_->advanceEcFileRepair(repeat)));
    auto closed = (*client)->closeDebt(**journal, ctl());
    ASSERT_FALSE(closed.failure);
    ASSERT_TRUE(closed.progress.outputDrained && closed.progress.sourceReleased);
    auto raw = kv_->createReadWriteTransaction();
    auto manifest = blockingWait(EcCatalog::getManifest(*raw, object, 0, result.progress.record->child.targetRevision));
    ASSERT_OK(manifest);
    revisions[step + 1] = manifest->manifest;
    raw.reset();
    if (step == 0) {
      // Reopen the same physical targets and replay the actual original Meta
      // grant. All independent identity, clock and content bindings still hold.
      const auto &fragment = revisions[1].fragments[0];
      ASSERT_TRUE(serde::equals(prepared->access->plan.targets[0].identity, fragment.identity));
      EcV2AllocationBinding allocation;
      allocation.fragment = fragment;
      storage::EcBeginStageV2Req oldRequest;
      oldRequest.request = access(allocation);
      oldRequest.grant = prepared->access->firstWrite;
      ASSERT_NO_FATAL_FAILURE(reopenStorageKeepingMeta());
      const auto now = std::chrono::duration_cast<std::chrono::seconds>(
          std::chrono::system_clock::now().time_since_epoch()).count();
      ASSERT_LE(oldRequest.grant.claims.issuedAtSeconds, now);
      ASSERT_GT(oldRequest.grant.claims.expiresAtSeconds, now);
      ASSERT_ERROR(blockingWait(storageClient_->beginEcStageV2Controlled(oldRequest, control())), StatusCode::kTokenStale);
    }
  }
  const auto &inherited = revisions[0].fragments[2].identity;
  const auto &replacement = revisions[1].fragments[0].identity;
  EXPECT_FALSE(serde::equals(replacement, revisions[0].fragments[0].identity));
  EXPECT_TRUE(serde::equals(replacement, revisions[2].fragments[0].identity));
  const auto checkRefs = [&](const auto &id, uint64_t count) {
    auto raw = kv_->createReadWriteTransaction();
    auto r = blockingWait(EcCatalog::getFragmentRef(*raw, id));
    ASSERT_OK(r);
    EXPECT_EQ(r->references, count);
  };
  ASSERT_NO_FATAL_FAILURE(checkRefs(inherited, 3));
  ASSERT_NO_FATAL_FAILURE(checkRefs(replacement, 2));
  auto admin = fileOutputRequest({});
  ASSERT_OK(admin);
  auto collect = request<CollectEcFragmentV2Req>();
  collect.user = admin->user;
  collect.object = object;
  collect.identity = replacement;
  collect.claimId = Uuid::random();
  ASSERT_ERROR(blockingWait(metaClient_->collectEcFragmentV2(collect)), StatusCode::kTokenStale);
  opened = blockingWait(metaClient_->openEcFileSession(open));
  ASSERT_OK(opened);
  AdvanceEcFilePwriteReq overwritten;
  ASSERT_NO_FATAL_FAILURE(writePatch(*opened, 0, bytes(3 * kShardBytes + 13, 34), false, overwritten));
  metaConfig_.set_enable_ec_revision_retirement(true);
  auto work = request<AdvanceEcTreeReclaimReq>();
  work.user = admin->user;
  work.object = object;
  auto queue = blockingWait(metaClient_->advanceEcTreeReclaim(work));
  ASSERT_OK(queue);
  for (size_t n = 0; !queue->progress.next.is_nil() && n < 128; ++n) {
    work.node = queue->progress.next;
    work.uuid = Uuid::random();
    queue = blockingWait(metaClient_->advanceEcTreeReclaim(work));
    ASSERT_OK(queue);
  }
  ASSERT_TRUE(queue->progress.next.is_nil());
  for (size_t n = 0; n < revisions.size(); ++n) {
    SCOPED_TRACE(n);
    auto retire = request<RetireEcRevisionV2Req>();
    retire.user = admin->user;
    retire.object = object;
    retire.stripe = 0;
    retire.revision = revisions[n].revision;
    ASSERT_OK(blockingWait(metaClient_->retireEcRevisionV2(retire)));
    ASSERT_OK(blockingWait(metaClient_->retireEcRevisionV2(retire)));
    ASSERT_NO_FATAL_FAILURE(checkRefs(inherited, 2 - n));
    ASSERT_NO_FATAL_FAILURE(checkRefs(replacement, n == 0 ? 2 : 2 - n));
    if (n < 2) ASSERT_ERROR(blockingWait(metaClient_->collectEcFragmentV2(collect)), StatusCode::kTokenStale);
  }
  auto removed = blockingWait(metaClient_->collectEcFragmentV2(collect));
  ASSERT_OK(removed);
  auto key = storage::EcScopeControlKey::loadFile(std::filesystem::path(controlKeyPath_.string()));
  ASSERT_OK(key);
  auto raw = kv_->createReadWriteTransaction();
  auto origin = blockingWait(EcTreeGcCatalog::closureForClaim(*raw, object, replacement, collect.claimId, **key));
  ASSERT_OK(origin);
  EXPECT_EQ(origin->drain.identity.scopeId, revisions[1].fragments[0].operation);
  EXPECT_EQ(origin->drain.identity.endpoints.count, 1);
  auto query = request<QueryEcFragmentGcV2Req>();
  query.user = admin->user;
  query.object = object;
  query.identity = replacement;
  query.claimId = collect.claimId;
  auto replay = blockingWait(metaClient_->queryEcFragmentGcV2(query));
  ASSERT_OK(replay);
  EXPECT_EQ(removed->ledgerSha256, replay->ledgerSha256);
}

TEST_F(TestEcFileNativeRepair, SharedPublicationNeedsRealReplacementAndCurrentSource) {
  rejectMissingReplacement();
}

TEST_F(TestEcReplacementReadback, MissingTargetCannotSupplyAnExpectedDigest) {
  rejectMissingReplacement();
}

void TestEcFileNativeRepair::rejectMissingReplacement() {
  using namespace hf3fs::client::ec;
  auto open = request<OpenEcFileSessionReq>();
  open.createNew = true;
  open.path = PathAt(parent_, "shared-unwritten-output");
  open.session = Uuid::random();
  open.shardBytes = kShardBytes;
  open.rights = 3;
  open.perm = Permission{0600};
  auto opened = blockingWait(metaClient_->openEcFileSession(open));
  ASSERT_OK(opened);
  AdvanceEcFilePwriteReq first;
  ASSERT_NO_FATAL_FAILURE(writePatch(*opened, 0, bytes(kShardBytes + 3, 42), false, first));
  opened = blockingWait(metaClient_->openEcFileSession(open));
  ASSERT_OK(opened);
  const std::array<uint8_t, 10> order{1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
  auto run = prepareEcTreeRepair(opened->session, opened->root, "shared-unwritten", 0, 1,
                                 EcFileRepairMode::ClientPipeline, order, 1);
  ASSERT_OK(run);
  run->intent.version = kEcSharedFileRepairVersion;
  auto begin = request<BeginEcFileRepairReq>();
  begin.intent = run->intent;
  begin.uuid = run->intent.request;
  ASSERT_OK(blockingWait(metaClient_->beginEcFileRepair(begin)));
  auto prepare = request<PrepareEcSharedFileRepairReq>();
  prepare.intent = run->intent;
  prepare.uuid = run->prepareRequest;
  auto issued = blockingWait(metaClient_->prepareEcSharedFileRepair(prepare));
  ASSERT_OK(issued);
  ASSERT_TRUE(issued->access);
  // The legacy administrative report encodes twelve newly reserved outputs.
  // A known shared layout cannot be projected into that schema.
  auto legacy = observeFileOutput(run->intent.object, run->intent.operation, run->intent.child, EcFileOutputOwner::Repair);
  ASSERT_ERROR(legacy, StatusCode::kTokenMismatch);
  auto publish = request<AdvanceEcFileRepairReq>();
  publish.intent = run->intent;
  publish.uuid = run->publishRequest;
  publish.action = EcFileRepairAdvance::Publish;
  auto trace = std::make_shared<ReplacementReadbackTrace>();
  trace->child = run->intent.child;
  {
    std::lock_guard lock(controlFault_.mutex);
    controlFault_.readback = trace;
  }
  auto absent = blockingWait(metaClient_->advanceEcFileRepair(publish));
  ASSERT_FALSE(absent);
  {
    std::lock_guard lock(controlFault_.mutex);
    EXPECT_EQ(trace->attempts, localReadback() ? 1u : 0u);
    EXPECT_EQ(trace->calls, 0u);
    EXPECT_EQ(trace->replyBytes, 0u);
    EXPECT_TRUE(trace->seals.empty());
    controlFault_.readback.reset();
    RecordProperty("missing_readback_attempts", static_cast<int>(trace->attempts));
  }
  auto query = request<QueryEcFileRepairReq>();
  query.intent = run->intent;
  query.uuid = run->queryRequest;
  auto pending = blockingWait(metaClient_->queryEcFileRepair(query));
  ASSERT_OK(pending);
  ASSERT_TRUE(pending->progress.record);
  EXPECT_EQ(pending->progress.record->state, EcFileRepairState::Planned);
  EXPECT_FALSE(pending->progress.outputClosing);
  EXPECT_FALSE(pending->progress.outputDrained);
  auto unchanged = blockingWait(metaClient_->openEcFileSession(open));
  ASSERT_OK(unchanged);
  EXPECT_EQ(unchanged->root.root, opened->root.root);
  EXPECT_EQ(unchanged->root.sequence, opened->root.sequence);
  AdvanceEcFilePwriteReq second;
  ASSERT_NO_FATAL_FAILURE(writePatch(*unchanged, 0, bytes(kShardBytes + 3, 62), false, second));
  ASSERT_ERROR(blockingWait(metaClient_->prepareEcSharedFileRepair(prepare)), StatusCode::kTokenStale);
  ASSERT_ERROR(blockingWait(metaClient_->advanceEcFileRepair(publish)), StatusCode::kTokenStale);
  auto close = request<CloseEcFileRepairDebtReq>();
  close.intent = run->intent;
  close.outputRevocation = run->outputRevocation;
  close.sourceRevocation = run->sourceRevocation;
  auto stopped = blockingWait(metaClient_->closeEcFileRepairDebt(close));
  ASSERT_OK(stopped);
  ASSERT_TRUE(stopped->progress.record);
  EXPECT_EQ(stopped->progress.record->state, EcFileRepairState::Aborted);
  EXPECT_TRUE(stopped->progress.outputDrained);
  EXPECT_TRUE(stopped->progress.sourceReleased);
  ASSERT_OK(blockingWait(metaClient_->closeEcFileRepairDebt(close)));
}
