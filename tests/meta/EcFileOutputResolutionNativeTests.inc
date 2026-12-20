// Real private FDB, authenticated Meta73/74 and actual Storage control T2.
// No missing stage or candidate is converted into a physical reclamation ACK.
class TestEcFileOutputResolution : public TestEcFileNativeWrite {
 protected:
  void reserveWithoutIssuance(const AdvanceEcFilePwriteReq &req) {
    EcV2Coordinator coordinator(metaConfig_, mgmtd_, storageClient_);
    auto pool = coordinator.configuredPool();
    ASSERT_OK(pool);
    const EcOwner owner{user_.uid, metaClientId_.uuid};
    {
      auto raw = kv_->createReadWriteTransaction();
      EcFileTreeTxnBudget tx(*raw, EcFileTreeTxnBudget::Profile::Repair);
      ASSERT_OK(blockingWait(EcFileMutationCatalog::planChild(tx, owner, req.intent)));
      ASSERT_OK(blockingWait(tx.commit()));
    }
    {
      auto raw = kv_->createReadWriteTransaction();
      EcFileTreeTxnBudget tx(*raw, EcFileTreeTxnBudget::Profile::Repair);
      auto reserved = blockingWait(EcFileExecutionCatalog::reserveExecution(tx, owner, req.object, req.child, *pool, 0));
      ASSERT_OK(reserved);
      ASSERT_EQ(reserved->record.issuanceSequence, 0);
      ASSERT_FALSE(reserved->record.allocations);
      ASSERT_OK(blockingWait(tx.commit()));
    }
  }
  template <class Query, class Retry, class Close>
  void checkIssuedHistory(const EcObjectRef &object, const Uuid &child, Query query, Retry retry, Close close) {
    const auto key = ec_tree_detail::idKey(kv::KeyPrefix::EcFileExecution, object, child);
    auto raw = kv_->createReadWriteTransaction();
    auto saved = blockingWait(raw->get(key));
    ASSERT_OK(saved);
    ASSERT_TRUE(*saved);
    EcFileExecutionRecord execution;
    ASSERT_TRUE(serde::deserialize(execution, **saved));
    ASSERT_EQ(execution.child.source.kind, EcTreeSlotKind::Data);
    ASSERT_GT(execution.issuanceSequence, 0u);
    const auto pin = EcTreeSourcePinCatalog::forChild(execution.child);
    auto readPin = [&] {
      auto reader = kv_->createReadWriteTransaction();
      EcFileTreeTxnBudget tx(*reader, EcFileTreeTxnBudget::Profile::Rmw);
      return blockingWait(EcTreeSourcePinCatalog::query(tx, pin));
    };
    auto issued = readPin();
    ASSERT_OK(issued);
    ASSERT_EQ(issued->state, EcTreeSourcePinState::Active);
    ASSERT_EQ(issued->issuanceSequence, execution.issuanceSequence);
    ASSERT_OK(query());

    // Damage just the execution index after a real issuance commit. This
    // models inconsistent retained metadata, not a partial FDB commit.
    --execution.issuanceSequence;
    ASSERT_OK(blockingWait(raw->set(key, serde::serialize(execution))));
    ASSERT_OK(blockingWait(raw->commit()));
    auto mismatch = query();
    raw = kv_->createReadWriteTransaction();
    ASSERT_OK(blockingWait(raw->clear(key)));
    ASSERT_OK(blockingWait(raw->commit()));
    auto missing = query();
    auto replay = retry();
    auto cleanup = close();
    auto held = readPin();
    ASSERT_OK(held);
    ASSERT_EQ(serde::serialize(*held), serde::serialize(*issued));
    raw = kv_->createReadWriteTransaction();
    auto current = blockingWait(raw->get(key));
    ASSERT_OK(current);
    ASSERT_FALSE(*current);
    ASSERT_OK(blockingWait(raw->set(key, **saved)));
    ASSERT_OK(blockingWait(raw->commit()));
    ASSERT_ERROR(mismatch, StatusCode::kDataCorruption);
    ASSERT_ERROR(missing, StatusCode::kDataCorruption);
    ASSERT_ERROR(replay, StatusCode::kDataCorruption);
    ASSERT_ERROR(cleanup, StatusCode::kDataCorruption);
    ASSERT_OK(query());
  }

  void cleanupOutput(const AdvanceEcFilePwriteReq &req) {
    auto cleanup = req;
    cleanup.action = EcFileAdvanceAction::CleanupChild;
    cleanup.outputRevocation = Uuid::random();
    cleanup.sourceRevocation = Uuid::random();
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    auto cleaned = blockingWait(metaClient_->advanceEcFilePwrite(cleanup));
    while (!cleaned && cleaned.error().code() == StorageClientCode::kResourceBusy) {
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
      ASSERT_TRUE(std::chrono::steady_clock::now() < deadline);
      cleaned = blockingWait(metaClient_->advanceEcFilePwrite(cleanup));
    }
    ASSERT_OK(cleaned);
  }
  void closeOutputBeforeSource(const AdvanceEcFilePwriteReq &req) {
    EcV2Coordinator coordinator(metaConfig_, mgmtd_, storageClient_);
    ASSERT_OK(coordinator.checkEnabled());
    const EcOwner owner{user_.uid, metaClientId_.uuid};
    EcV2DrainRecord frozen;
    {
      auto raw = kv_->createReadWriteTransaction();
      EcFileTreeTxnBudget tx(*raw, EcFileTreeTxnBudget::Profile::Repair);
      auto started = blockingWait(EcFileExecutionCatalog::startCancelClosing(
          tx, owner, req.object, req.child, coordinator.authority(), Uuid::random()));
      ASSERT_OK(started);
      frozen = *started;
      ASSERT_OK(blockingWait(tx.commit()));
    }
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    for (size_t n = 0; n < frozen.identity.endpoints.count; ++n) {
      ASSERT_TRUE(std::chrono::steady_clock::now() < deadline);
      const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(
          std::chrono::system_clock::now().time_since_epoch()).count();
      auto request = EcV2DrainCatalog::makeRequest(frozen, n, storage::EcScopeControlAction::Revoke,
                                                   coordinator.controlKey(), seconds);
      ASSERT_OK(request);
      auto ack = blockingWait(storageClient_->revokeEcScope(*request));
      ASSERT_OK(ack);
      ASSERT_OK(storage::verifyEcScopeControlAck(coordinator.controlKey(), *ack, *request));
      while (ack->claims.state == storage::EcScopeControlState::Pending) {
        ASSERT_TRUE(ack->claims.durable);
        ASSERT_GT(ack->claims.inflight, 0);
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        ASSERT_TRUE(std::chrono::steady_clock::now() < deadline);
        const auto querySeconds = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        request = EcV2DrainCatalog::makeRequest(frozen, n, storage::EcScopeControlAction::Query,
                                               coordinator.controlKey(), querySeconds);
        ASSERT_OK(request);
        ack = blockingWait(storageClient_->queryEcScopeDrain(*request));
        ASSERT_OK(ack);
        ASSERT_OK(storage::verifyEcScopeControlAck(coordinator.controlKey(), *ack, *request));
      }
      ASSERT_EQ(ack->claims.state, storage::EcScopeControlState::Drained);
      ASSERT_TRUE(ack->claims.durable);
      ASSERT_EQ(ack->claims.inflight, 0);
      auto raw = kv_->createReadWriteTransaction();
      EcFileTreeTxnBudget tx(*raw, EcFileTreeTxnBudget::Profile::Repair);
      ASSERT_OK(blockingWait(EcFileExecutionCatalog::recordAck(
          tx, owner, req.object, req.child, n, coordinator.controlKey(), *request, *ack)));
      ASSERT_OK(blockingWait(tx.commit()));
    }
    auto raw = kv_->createReadWriteTransaction();
    EcFileTreeTxnBudget tx(*raw, EcFileTreeTxnBudget::Profile::Repair);
    auto done = blockingWait(EcFileExecutionCatalog::finishDrain(tx, owner, req.object, req.child,
                                                                coordinator.controlKey()));
    ASSERT_OK(done);
    ASSERT_EQ(done->record.state, EcFileExecutionState::Aborted);
    ASSERT_OK(blockingWait(tx.commit()));
  }
  Result<ConfirmEcFileOutputResolutionReq> confirmation(const AdvanceEcFilePwriteReq &accepted) {
    EcFileOutputIdentity i;
    i.object = accepted.object;
    i.owner = {user_.uid, metaClientId_.uuid};
    i.parent = accepted.operation;
    i.child = accepted.child;
    i.ownerKind = EcFileOutputOwner::Pwrite;
    CHECK_RESULT(observation, fileOutputRequest(i));
    ConfirmEcFileOutputResolutionReq req;
    static_cast<ReqBase &>(req) = static_cast<const ReqBase &>(observation);
    req.identity = i;
    req.resolutionId = Uuid::random();
    return req;
  }
  QueryEcFileOutputResolutionReq queryFor(const ConfirmEcFileOutputResolutionReq &req) {
    QueryEcFileOutputResolutionReq query;
    static_cast<ReqBase &>(query) = static_cast<const ReqBase &>(req);
    query.uuid = Uuid::random();
    query.identity = req.identity;
    query.resolutionId = req.resolutionId;
    return query;
  }
};

class TestEcRmwMaximumTtl : public TestEcFileOutputResolution {
 protected:
  bool enableRmwClockFault() const override { return true; }
  void SetUp() override {
    TestEcFileOutputResolution::SetUp();
    if (HasFatalFailure() || IsSkipped()) return;
    metaConfig_.set_ec_v2_stage_legacy_timing(true);
    ASSERT_NO_FATAL_FAILURE(restartCoordinator());
  }
};

TEST_F(TestEcRmwMaximumTtl, ExactExpirySurvivesAdjacentSecondAndFencesReplay) {
  using Probe = detail::EcRmwClockFault;
  auto &probe = *controlFault_.rmwClock;
  auto open = request<OpenEcFileSessionReq>();
  open.createNew = true;
  open.path = PathAt(parent_, "rmw-max-ttl");
  open.shardBytes = kShardBytes;
  open.session = Uuid::random();
  open.rights = kEcSessionWrite;
  open.perm = Permission{0600};
  auto opened = blockingWait(metaClient_->openEcFileSession(open));
  ASSERT_OK(opened);
  AdvanceEcFilePwriteReq accepted;
  ASSERT_NO_FATAL_FAILURE(acceptPatch(*opened, 0, bytes(257, 61), accepted));
  ASSERT_NO_FATAL_FAILURE(reserveWithoutIssuance(accepted));

  // Offset only the real issuer. Both clocks at Storage remain unmodified.
  auto data = storage::EcCapabilityKey::loadFile(keyPath_.string());
  ASSERT_OK(data);
  ASSERT_TRUE((*data)->fileIdentity());
  const std::array roles{*(*data)->fileIdentity()};
  auto rmw = storage::EcRmwKey::loadFile(rmwKeyPath_.string(), roles);
  ASSERT_OK(rmw);
  auto issuer = EcRmwPlanIssuer::create({authority_, 300, [] { return Probe::wall() + 1; }},
                                       kv_,
                                       std::shared_ptr<const storage::EcRmwKey>(std::move(*rmw)),
                                       std::shared_ptr<const storage::EcCapabilityKey>(std::move(*data)));
  ASSERT_OK(issuer);
  net::Client::Config config;
  smallClient(config);
  auto rpc = std::make_shared<storage::client::EcRmwTransport>(config);
  ASSERT_OK(rpc->start());
  auto stopped = folly::makeGuard([&] { rpc->stopAndJoin(); });

  // Leave most of the preceding second for FDB and the two native RPCs.
  // Check actual service receipt below rather than inferring it from launch.
  std::this_thread::sleep_for(std::chrono::milliseconds(1100 - Probe::wallMillis() % 1000));
  const EcOwner owner{user_.uid, metaClientId_.uuid};
  auto issued = blockingWait((*issuer)->issue(accepted.object, owner, accepted.child));
  ASSERT_OK(issued);
  storage::EcRmwInstallReq req;
  req.plan.input = issued->observed.plan->input();
  req.grant = issued->install;
  req.reads = issued->reads;
  const auto &claims = req.grant.claims;
  ASSERT_EQ(claims.expiresAtSeconds - claims.issuedAtSeconds, 300);
  req.deadlineUnixMillis = claims.expiresAtSeconds * 1000;
  const auto address = workerAddressFor(issued->observed.record.candidates[req.plan.input.workerIndex].endpoint);
  RecordProperty("ttl_issued_s", std::to_string(claims.issuedAtSeconds));
  RecordProperty("ttl_signed_expiry_ms", std::to_string(req.deadlineUnixMillis));
  auto receipt = [&](const storage::EcRmwInstallReq &sent, const std::string &prefix) {
    std::lock_guard lock(probe.mutex);
    RecordProperty(prefix + "_arrival_ms", std::to_string(probe.installArrivalMillis));
    RecordProperty(prefix + "_first_auth_s", std::to_string(probe.firstInstallWallSecond));
    ASSERT_EQ(probe.installMode, Probe::Mode::Normal);
    ASSERT_TRUE(probe.captured);
    ASSERT_TRUE(serde::serialize(*probe.captured) == serde::serialize(sent));
    ASSERT_EQ(probe.installArrivalMillis / 1000 + 1, claims.issuedAtSeconds);
    ASSERT_GT(sent.deadlineUnixMillis, probe.installArrivalMillis + 300000);
    ASSERT_LE(sent.deadlineUnixMillis, probe.installArrivalMillis + 301000);
  };

  auto mismatch = req;
  ++mismatch.deadlineUnixMillis;
  auto rejected = blockingWait(rpc->install(address, mismatch, control()));
  ASSERT_NO_FATAL_FAILURE(receipt(mismatch, "ttl_mismatch"));
  ASSERT_ERROR(rejected, StorageClientCode::kTimeout);
  storage::EcRmwActionReq query;
  query.planId = req.plan.input.planId;
  query.grant = req.grant;
  query.action = storage::EcRmwActionRequest::Query;
  ASSERT_ERROR(blockingWait(rpc->action(address, query, control())), StatusCode::kKVStoreNotFound);

  auto installed = blockingWait(rpc->install(address, req, control()));
  const auto reply = Probe::wallMillis();
  RecordProperty("ttl_exact_reply_ms", std::to_string(reply));
  ASSERT_NO_FATAL_FAILURE(receipt(req, "ttl_exact"));
  ASSERT_OK(installed);
  {
    std::lock_guard lock(probe.mutex);
    ASSERT_EQ(probe.firstInstallWallSecond + 1, claims.issuedAtSeconds);
  }
  ASSERT_GE(reply, claims.issuedAtSeconds * 1000);
  ASSERT_EQ(installed->state, static_cast<uint8_t>(storage::EcRmwLocalState::Receiving));
  ASSERT_EQ(installed->receivedBlocks, 0);

  // A Receiving job can still own the worker ticket. Keep the same durable
  // revocation through every Pending response until all endpoints are drained.
  auto cleanup = accepted;
  cleanup.action = EcFileAdvanceAction::CleanupChild;
  cleanup.outputRevocation = Uuid::random();
  cleanup.sourceRevocation = Uuid::random();
  const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(10);
  size_t busy = 0;
  auto done = blockingWait(metaClient_->advanceEcFilePwrite(cleanup));
  while (!done && done.error().code() == StorageClientCode::kResourceBusy) {
    ++busy;
    {
      std::lock_guard lock(probe.mutex);
      ASSERT_EQ(probe.pendingRevoke, cleanup.outputRevocation);
      ASSERT_GT(probe.pendingInflight, 0);
    }
    ASSERT_LT(std::chrono::steady_clock::now(), until);
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
    done = blockingWait(metaClient_->advanceEcFilePwrite(cleanup));
  }
  RecordProperty("ttl_cleanup_busy", std::to_string(busy));
  ASSERT_OK(done);
  ASSERT_TRUE(done->progress.outputDrained);
  ASSERT_TRUE(done->progress.parent && done->progress.child);
  ASSERT_EQ(done->progress.parent->confirmedPrefix, 0);
  ASSERT_EQ(done->progress.child->state, EcFileChildState::Fenced);
  auto output = observeFileOutput(accepted.object, accepted.operation, accepted.child, EcFileOutputOwner::Pwrite);
  ASSERT_OK(output);
  const auto &out = output->observation;
  ASSERT_EQ(out.state, EcFileOutputState::Aborted);
  ASSERT_TRUE(out.outputT2Confirmed && out.drain);
  ASSERT_FALSE(out.allocations);
  ASSERT_EQ(out.drain->identity.scopeId, accepted.child);
  ASSERT_EQ(out.drain->identity.revocationId, cleanup.outputRevocation);
  ASSERT_EQ(out.endpoints.count, 12);
  ASSERT_EQ(out.drain->ackMask, (uint32_t{1} << out.endpoints.count) - 1);
  RecordProperty("ttl_confirmed_ack_mask", std::to_string(out.drain->ackMask));
  ASSERT_LT(Probe::wallMillis(), req.deadlineUnixMillis);
  ASSERT_ERROR(blockingWait(rpc->install(address, req, control())), StatusCode::kTokenStale);
  {
    std::lock_guard lock(probe.mutex);
    ASSERT_EQ(probe.drainedRevoke, cleanup.outputRevocation);
    ASSERT_EQ(probe.installs, 3);
    ASSERT_EQ(probe.binds, 0);
    ASSERT_EQ(probe.begins, 0);
  }
}

TEST_F(TestEcFileOutputResolution, PublicationChecksLogicalBoundariesParityAndCanonicalPadding) {
  // This fixture signs intentionally inconsistent computed outputs with its
  // existing legacy test signer. It is not a receiver-worker execution proof.
  metaConfig_.set_ec_v2_stage_legacy_timing(true);
  ASSERT_NO_FATAL_FAILURE(restartCoordinator());
  // The fixture's worker signs its actual candidate. Every target is separately
  // bound, written and sealed, including the intentionally inconsistent cases.
  enum class Fault { None, Parity, Padding, Order };
  auto dataKey = storage::EcCapabilityKey::loadFile(keyPath_.string());
  ASSERT_OK(dataKey);
  ASSERT_TRUE((*dataKey)->fileIdentity());
  const std::array otherRoles{*(*dataKey)->fileIdentity()};
  auto rmw = storage::EcRmwKey::loadFile(rmwKeyPath_.string(), otherRoles);
  ASSERT_OK(rmw);
  auto key = std::shared_ptr<const storage::EcRmwKey>(std::move(*rmw));
  const auto now = [] {
    return uint64_t(std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
  };
  auto issuer = EcRmwPlanIssuer::create({authority_, metaConfig_.ec_rmw_grant_ttl_seconds(), now}, kv_, key,
                                        std::shared_ptr<const storage::EcCapabilityKey>(std::move(*dataKey)));
  ASSERT_OK(issuer);
  for (auto [length, fault] : std::array<std::pair<uint32_t, Fault>, 7>{{
           {kShardBytes - 1, Fault::None}, {kShardBytes, Fault::None}, {kShardBytes + 1, Fault::None},
           {10 * kShardBytes, Fault::None}, {kShardBytes, Fault::Parity}, {kShardBytes - 1, Fault::Padding},
           {10 * kShardBytes, Fault::Order}}}) {
    SCOPED_TRACE(fmt::format("length={} fault={}", length, int(fault)));
    auto open = request<OpenEcFileSessionReq>();
    open.createNew = true;
    open.path = PathAt(parent_, fmt::format("verified-{}-{}", length, int(fault)));
    open.shardBytes = kShardBytes;
    open.session = Uuid::random();
    open.rights = kEcSessionWrite;
    open.perm = Permission{0600};
    auto opened = blockingWait(metaClient_->openEcFileSession(open));
    ASSERT_OK(opened);
    auto logical = bytes(length, 173);
    // The fixture's generator repeats before a full 4 KiB shard. Distinguish
    // their first bytes so a permutation changes the independent commitment.
    for (size_t offset = 0; offset < length; offset += kShardBytes) logical[offset] = char(offset / kShardBytes);
    AdvanceEcFilePwriteReq accepted;
    ASSERT_NO_FATAL_FAILURE(acceptPatch(*opened, 0, logical, accepted));
    ASSERT_NO_FATAL_FAILURE(reserveWithoutIssuance(accepted));
    const EcOwner owner{user_.uid, metaClientId_.uuid};
    // The test supplies the computed bytes itself. Reserve the normal, durable
    // worker grant without installing a second live upload for the same child.
    auto planned = blockingWait((*issuer)->issue(accepted.object, owner, accepted.child));
    ASSERT_OK(planned);
    const auto observe = [&] {
      auto tx = kv_->createReadWriteTransaction();
      EcFileTreeTxnBudget budget(*tx, EcFileTreeTxnBudget::Profile::Rmw);
      return blockingWait(EcFileExecutionCatalog::get(budget, owner, accepted.object, accepted.child));
    };
    auto original = observe();
    ASSERT_OK(original);
    auto candidate = logical;
    if (fault == Fault::Padding) candidate.push_back('X');
    if (fault == Fault::Order)
      std::swap_ranges(candidate.begin(), candidate.begin() + kShardBytes, candidate.begin() + kShardBytes);
    auto encoded = storage::EcCodec::encode(candidate, kShardBytes);
    ASSERT_OK(encoded);
    if (fault == Fault::Parity) (*encoded)[10][0] ^= 1;
    storage::EcRmwOutputCommitment commitment;
    commitment.planDigest = original->plan->digest();
    auto hash = storage::ec_rmw_detail::sha256(logical);
    ASSERT_OK(hash);
    commitment.logicalSha256 = *hash;
    for (size_t i = 0; i < encoded->size(); ++i) {
      auto descriptor = storage::computeEcIntegrity(original->record.candidates[i].identity, (*encoded)[i]);
      ASSERT_OK(descriptor);
      commitment.descriptors[i] = *descriptor;
    }
    auto signedOutput = storage::ec_rmw_detail::AuthorizationTestAccess::computed(*key, *original->plan, commitment);
    ASSERT_OK(signedOutput);
    BindEcRmwOutputReq bind{accepted.object, owner, accepted.child, planned->client, *signedOutput};
    auto bound = blockingWait(meta_->bindEcRmwOutput(std::move(bind)));
    ASSERT_OK(bound);
    auto issued = observe();
    ASSERT_OK(issued);
    ASSERT_EQ(issued->record.state, EcFileExecutionState::Bound);
    ASSERT_TRUE(issued->record.allocations);
    Mutation outputs;
    outputs.begin.replacementMask = 0xfff;
    outputs.shards = std::move(*encoded);
    outputs.reservation.allocations = issued->record.allocations;
    for (size_t i = 0; i < 12; ++i) outputs.reservation.grants[i] = bound->writes[i];
    ASSERT_NO_FATAL_FAILURE(writeFragments(outputs));
    accepted.action = EcFileAdvanceAction::Publish;
    // Worker writes are complete. Corrupt only the verifier's real RPC replies.
    if (fault == Fault::None && length == kShardBytes) {
      auto verifyBound = [&] {
        auto state = observe();
        ASSERT_OK(state);
        EXPECT_EQ(state->record.state, EcFileExecutionState::Bound);
        EXPECT_FALSE(state->record.drain);
        auto query = request<QueryEcFilePwriteReq>();
        query.object = accepted.object;
        query.operation = accepted.operation;
        query.session = accepted.session;
        auto current = blockingWait(metaClient_->queryEcFilePwrite(query));
        ASSERT_OK(current);
        ASSERT_TRUE(current->progress.parent);
        EXPECT_EQ(current->progress.parent->confirmedPrefix, 0);
      };
      {
        std::lock_guard lock(controlFault_.mutex);
        controlFault_.publicationChild = accepted.child;
        controlFault_.damageReadReply = true;
      }
      auto badRead = blockingWait(metaClient_->advanceEcFilePwrite(accepted));
      ASSERT_ERROR(badRead, StorageClientCode::kProtocolMismatch);
      ASSERT_NO_FATAL_FAILURE(verifyBound());
      {
        std::lock_guard lock(controlFault_.mutex);
        EXPECT_EQ(controlFault_.completedReads, 0x00f);
        EXPECT_EQ(controlFault_.completedSeals, 0);
        controlFault_.damageReadReply = false;
        controlFault_.damageSealReplies = true;
        controlFault_.completedReads = 0;
      }
      auto uncertain = blockingWait(metaClient_->advanceEcFilePwrite(accepted));
      ASSERT_ERROR(uncertain, StorageCode::kEcSealOutcomeUnknown);
      ASSERT_NO_FATAL_FAILURE(verifyBound());
      {
        std::lock_guard lock(controlFault_.mutex);
        EXPECT_EQ(controlFault_.completedReads, 0xfff);
        EXPECT_EQ(controlFault_.completedSeals, 0x0ff);
        controlFault_.damageSealReplies = false;
        controlFault_.publicationChild = Uuid::zero();
      }
      // The failed attempt reached eight durable seals. Reopen all target engines
      // and replay the same child against persistent bytes and the original binding.
      ASSERT_NO_FATAL_FAILURE(reopenStorageKeepingMeta());
    }
    auto published = blockingWait(metaClient_->advanceEcFilePwrite(accepted));
    if (fault == Fault::None) {
      ASSERT_OK(published);
      ASSERT_TRUE(published->progress.parent);
      EXPECT_EQ(published->progress.parent->confirmedPrefix, length);
    } else {
      ASSERT_ERROR(published, StatusCode::kDataCorruption);
      auto rejected = observe();
      ASSERT_OK(rejected);
      EXPECT_EQ(rejected->record.state, EcFileExecutionState::Bound);
      EXPECT_FALSE(rejected->record.drain);
      EXPECT_EQ(rejected->record.contentSha256, *hash);
      auto query = request<QueryEcFilePwriteReq>();
      query.object = accepted.object;
      query.operation = accepted.operation;
      query.session = accepted.session;
      auto progress = blockingWait(metaClient_->queryEcFilePwrite(query));
      ASSERT_OK(progress);
      ASSERT_TRUE(progress->progress.parent);
      EXPECT_EQ(progress->progress.parent->confirmedPrefix, 0);
    }
  }
  RecordProperty("verified_boundaries", "S-1, S, S+1, 10*S; S=4096");
  RecordProperty("rejected_candidates", "wrong parity; parity-consistent nonzero padding; reordered data with valid parity");
}

TEST_F(TestEcFileOutputResolution, UnissuedZeroAndIssuedDataCloseBeforePermanentQualification) {
  std::optional<Uuid> originalResolution;
  for (bool data : {false, true}) {
    SCOPED_TRACE(data ? "Data source, installed RMW, never bound" : "Zero source, no issuance");
    auto open = request<OpenEcFileSessionReq>();
    open.createNew = true;
    open.path = PathAt(parent_, data ? "resolution-data" : "resolution-zero");
    open.shardBytes = kShardBytes;
    open.session = Uuid::random();
    open.rights = kEcSessionWrite;
    open.perm = Permission{0600};
    auto opened = blockingWait(metaClient_->openEcFileSession(open));
    ASSERT_OK(opened);
    if (data) {
      AdvanceEcFilePwriteReq initial;
      ASSERT_NO_FATAL_FAILURE(writePatch(*opened, 0, bytes(kShardBytes + 31, 201), false, initial));
    }
    AdvanceEcFilePwriteReq accepted;
    ASSERT_NO_FATAL_FAILURE(acceptPatch(*opened, 0, bytes(kShardBytes + 7, 202), accepted));
    if (data) {
      auto installed = blockingWait(metaClient_->advanceEcFilePwrite(accepted));
      ASSERT_OK(installed);
      ASSERT_TRUE(installed->progress.worker);
      ASSERT_TRUE(installed->progress.child);
      // WRITE-only public progress omits the source; inspect the exact committed child.
      auto raw = kv_->createReadWriteTransaction();
      EcFileTreeTxnBudget tx(*raw, EcFileTreeTxnBudget::Profile::Repair);
      auto child = blockingWait(EcFileMutationCatalog::queryChild(
          tx, accepted.object, accepted.child, EcOwner{user_.uid, metaClientId_.uuid}));
      ASSERT_OK(child);
      ASSERT_TRUE(*child);
      ASSERT_EQ((**child).source.kind, EcTreeSlotKind::Data);
    } else ASSERT_NO_FATAL_FAILURE(reserveWithoutIssuance(accepted));
    auto confirm = confirmation(accepted);
    ASSERT_OK(confirm);
    if (originalResolution) {
      auto reused = *confirm;
      reused.resolutionId = *originalResolution;
      ASSERT_ERROR(blockingWait(metaClient_->confirmEcFileOutputResolution(reused)), StatusCode::kTokenMismatch);
    }
    auto query = queryFor(*confirm);
    ASSERT_ERROR(blockingWait(metaClient_->queryEcFileOutputResolution(query)), MetaCode::kNotFound);
    ASSERT_ERROR(blockingWait(metaClient_->confirmEcFileOutputResolution(*confirm)), StatusCode::kTokenStale);
    if (data) {
      ASSERT_NO_FATAL_FAILURE(closeOutputBeforeSource(accepted));
      // Actual output T2 alone cannot retire the original active Data source debt.
      ASSERT_ERROR(blockingWait(metaClient_->confirmEcFileOutputResolution(*confirm)), StatusCode::kTokenStale);
    }
    ASSERT_NO_FATAL_FAILURE(cleanupOutput(accepted));
    auto closed = observeFileOutput(accepted.object, accepted.operation, accepted.child, EcFileOutputOwner::Pwrite);
    ASSERT_OK(closed);
    ASSERT_EQ(closed->observation.state, EcFileOutputState::Aborted);
    ASSERT_FALSE(closed->observation.allocations);
    ASSERT_TRUE(closed->observation.outputT2Confirmed);
    auto result = blockingWait(metaClient_->confirmEcFileOutputResolution(*confirm));
    ASSERT_OK(result);
    originalResolution = confirm->resolutionId;
    const auto frozen = result->resolution;
    ASSERT_OK(frozen.valid());
    EXPECT_EQ(frozen.kind, data ? EcFileOutputResolutionKind::NeverBoundAfterClose
                               : EcFileOutputResolutionKind::NoIssuanceAfterClose);
    EXPECT_EQ(frozen.issuanceSequence == 0, !data);
    EXPECT_EQ(frozen.sourceKind, data ? EcTreeSlotKind::Data : EcTreeSlotKind::Zero);
    EXPECT_EQ(frozen.sourceClosure.has_value(), data);
    EXPECT_EQ(frozen.sourcePin.is_nil(), !data);
    EXPECT_TRUE(frozen.candidateReservationsReleaseEligible);
    EXPECT_FALSE(frozen.collected);
    EXPECT_FALSE(frozen.physicalReclamationConfirmed);
    EXPECT_EQ(serde::serialize(frozen.candidates), serde::serialize(closed->observation.candidates));
    // An acknowledged record can be recovered after the first reply is ignored.
    // A fresh transport request UUID does not change the permanent resolution.
    confirm->uuid = Uuid::random();
    auto replay = blockingWait(metaClient_->confirmEcFileOutputResolution(*confirm));
    ASSERT_OK(replay);
    EXPECT_EQ(serde::serialize(replay->resolution), serde::serialize(frozen));
    {
      // MetaClient supplies its own namespace; changing ReqBase.client alone
      // would not exercise another administrative namespace over actual TCP.
      const ClientId otherIdentity(Uuid::random());
      auto factory = std::make_unique<meta::client::MetaClient::StubFactory>(
          [this](net::Address address) { return metaNet_->serdeCtx(address); });
      meta::client::MetaClient other(otherIdentity, metaClientConfig_, std::move(factory), mgmtd_, storageClient_, false);
      SCOPE_EXIT { other.stop(); };
      auto observer = blockingWait(other.queryEcFileOutputResolution(query));
      ASSERT_OK(observer);
      EXPECT_EQ(observer->clientNamespace, otherIdentity.uuid);
      EXPECT_EQ(serde::serialize(observer->resolution), serde::serialize(frozen));
      ASSERT_ERROR(blockingWait(other.confirmEcFileOutputResolution(*confirm)), StatusCode::kTokenMismatch);
    }
    auto changed = *confirm;
    changed.resolutionId = Uuid::random();
    ASSERT_ERROR(blockingWait(metaClient_->confirmEcFileOutputResolution(changed)), StatusCode::kTokenMismatch);
    changed = *confirm;
    changed.user = user_;
    ASSERT_ERROR(blockingWait(metaClient_->confirmEcFileOutputResolution(changed)), MetaCode::kNoPermission);
    query.user = user_;
    ASSERT_ERROR(blockingWait(metaClient_->queryEcFileOutputResolution(query)), MetaCode::kNoPermission);
    auto key = storage::EcScopeControlKey::loadFile(controlKeyPath_.string());
    ASSERT_OK(key);
    {
      auto raw = kv_->createReadWriteTransaction();
      EcFileTreeTxnBudget tx(*raw, EcFileTreeTxnBudget::Profile::Repair);
      auto read = blockingWait(EcFileOutputResolutionCatalog::query(tx, confirm->identity, confirm->resolutionId, **key));
      ASSERT_OK(read);
      EXPECT_EQ(tx.usage().mutationBytes, 0);
      EXPECT_LE(tx.usage().totalBytes(), tx.limits().bytes);
      EXPECT_LE(tx.usage().keyOperations, tx.limits().keyOperations);
      RecordProperty(data ? "data_resolution_query_bytes" : "zero_resolution_query_bytes",
                     std::to_string(tx.usage().totalBytes()));
    }
    auto close = request<CloseEcFileSessionReq>();
    close.object = accepted.object;
    close.session = open.session;
    ASSERT_OK(blockingWait(metaClient_->closeEcFileSession(close)));
    auto history = blockingWait(metaClient_->queryEcFileOutputResolution(queryFor(*confirm)));
    ASSERT_OK(history);
    EXPECT_EQ(serde::serialize(history->resolution), serde::serialize(frozen));
  }
  RecordProperty("scope", "Meta candidate reservation eligibility only; no physical collection or external debit");
}

TEST_F(TestEcFileOutputResolution, IssuedOverwriteKeepsItsSourceUntilTheOriginalExecutionReturns) {
  auto open = request<OpenEcFileSessionReq>();
  open.createNew = true;
  open.path = PathAt(parent_, "write-execution-history");
  open.shardBytes = kShardBytes;
  open.session = Uuid::random();
  open.rights = kEcSessionWrite;
  open.perm = Permission{0600};
  auto opened = blockingWait(metaClient_->openEcFileSession(open));
  ASSERT_OK(opened);
  AdvanceEcFilePwriteReq initial;
  ASSERT_NO_FATAL_FAILURE(writePatch(*opened, 0, bytes(kShardBytes + 31, 177), false, initial));
  AdvanceEcFilePwriteReq accepted;
  ASSERT_NO_FATAL_FAILURE(acceptPatch(*opened, 17, bytes(257, 131), accepted));
  auto installed = blockingWait(metaClient_->advanceEcFilePwrite(accepted));
  ASSERT_OK(installed);
  ASSERT_TRUE(installed->progress.worker);
  auto query = request<QueryEcFilePwriteReq>();
  query.object = accepted.object;
  query.operation = accepted.operation;
  query.session = accepted.session;
  query.child = accepted.child;
  auto close = accepted;
  close.action = EcFileAdvanceAction::CleanupChild;
  close.outputRevocation = Uuid::random();
  close.sourceRevocation = Uuid::random();
  auto observe = [&] { return blockingWait(metaClient_->queryEcFilePwrite(query)); };
  auto retry = [&] { return blockingWait(metaClient_->advanceEcFilePwrite(accepted)); };
  auto cleanup = [&] { return blockingWait(metaClient_->advanceEcFilePwrite(close)); };
  ASSERT_NO_FATAL_FAILURE(checkIssuedHistory(accepted.object, accepted.child, observe, retry, cleanup));
  // Restoring ECFE does not cancel an installed worker's admission. A
  // Pending reply must leave the exact source live and the output Closing.
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
  size_t busy = 0;
  auto closed = cleanup();
  while (!closed && closed.error().code() == StorageClientCode::kResourceBusy) {
    ++busy;
    ASSERT_LT(std::chrono::steady_clock::now(), deadline);
    {
      auto raw = kv_->createReadWriteTransaction();
      EcFileTreeTxnBudget tx(*raw, EcFileTreeTxnBudget::Profile::Rmw);
      auto current = blockingWait(EcFileExecutionCatalog::get(
          tx, EcOwner{user_.uid, metaClientId_.uuid}, accepted.object, accepted.child));
      ASSERT_OK(current);
      const auto &record = current->record;
      ASSERT_EQ(record.state, EcFileExecutionState::Closing);
      ASSERT_TRUE(record.drain);
      ASSERT_EQ(record.drain->identity.revocationId, close.outputRevocation);
      ASSERT_EQ(record.drain->identity.scopeId, close.child);
      ASSERT_FALSE(ecAllTerminal(*record.drain));
      auto pin = blockingWait(EcTreeSourcePinCatalog::query(tx, EcTreeSourcePinCatalog::forChild(record.child)));
      ASSERT_OK(pin);
      ASSERT_EQ(pin->state, EcTreeSourcePinState::Active);
      ASSERT_GT(pin->issuanceSequence, 0u);
      ASSERT_EQ(pin->issuanceSequence, record.issuanceSequence);
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
    closed = cleanup();
  }
  RecordProperty("restored_worker_pending", std::to_string(busy));
  ASSERT_OK(closed);
  EXPECT_TRUE(closed->progress.outputDrained);
  EXPECT_TRUE(closed->progress.sourceReleased);
  ASSERT_TRUE(closed->progress.child);
  EXPECT_EQ(closed->progress.child->state, EcFileChildState::Fenced);
  auto output = observeFileOutput(accepted.object, accepted.operation, accepted.child, EcFileOutputOwner::Pwrite);
  ASSERT_OK(output);
  const auto &final = output->observation;
  ASSERT_EQ(final.state, EcFileOutputState::Aborted);
  ASSERT_TRUE(final.outputT2Confirmed && final.drain);
  EXPECT_EQ(final.drain->identity.revocationId, close.outputRevocation);
  EXPECT_EQ(final.drain->identity.scopeId, accepted.child);
  ASSERT_EQ(final.endpoints.count, 12);
  EXPECT_EQ(final.drain->ackMask, (uint32_t{1} << final.endpoints.count) - 1);
}

TEST_F(TestEcFileOutputResolution, TruncateDistinguishesUnusedAndLostTailExecutions) {
  using namespace hf3fs::client::ec;
  for (bool issued : {false, true}) {
    SCOPED_TRACE(issued);
    auto open = request<OpenEcFileSessionReq>();
    open.createNew = true;
    open.path = PathAt(parent_, issued ? "issued-tail" : "unused-tail");
    open.shardBytes = kShardBytes;
    open.session = Uuid::random();
    open.rights = kEcSessionWrite;
    open.perm = Permission{0600};
    auto opened = blockingWait(metaClient_->openEcFileSession(open));
    ASSERT_OK(opened);
    AdvanceEcFilePwriteReq initial;
    ASSERT_NO_FATAL_FAILURE(writePatch(*opened, 0, bytes(2 * kShardBytes + 7, 94), false, initial));
    opened = blockingWait(metaClient_->openEcFileSession(open));
    ASSERT_OK(opened);
    auto run = prepareEcFileTruncate(opened->session, opened->root, "tail-history", kShardBytes + 7);
    ASSERT_OK(run);
    const auto &i = run->intent;
    auto begin = request<BeginEcFileTruncateReq>();
    begin.intent = i;
    begin.uuid = run->beginRequest;
    auto planned = blockingWait(metaClient_->beginEcFileTruncate(begin));
    ASSERT_OK(planned);
    ASSERT_TRUE(planned->progress.observed);
    ASSERT_TRUE(planned->progress.observed->tailRequired);
    auto close = request<CloseEcFileTruncateDebtReq>();
    close.intent = i;
    close.uuid = run->closeRequest;
    close.outputRevocation = run->outputRevocation;
    close.sourceRevocation = run->sourceRevocation;
    auto cleanup = [&] { return blockingWait(metaClient_->closeEcFileTruncateDebt(close)); };
    if (issued) {
      // Stop after the issuance commit, before a worker can race this test
      // by binding or publishing the tail. A committed grant may have escaped.
      EcV2Coordinator coordinator(metaConfig_, mgmtd_, storageClient_);
      auto pool = coordinator.configuredPool();
      ASSERT_OK(pool);
      const EcOwner owner{user_.uid, metaClientId_.uuid};
      {
        auto raw = kv_->createReadWriteTransaction();
        EcFileTreeTxnBudget tx(*raw, EcFileTreeTxnBudget::Profile::Rmw);
        ASSERT_OK(blockingWait(EcFileExecutionCatalog::reserveExecution(
            tx, owner, i.object, i.child, *pool, 0, EcFileExecutionOwner::TruncateTail)));
        ASSERT_OK(blockingWait(tx.commit()));
      }
      {
        auto raw = kv_->createReadWriteTransaction();
        EcFileTreeTxnBudget tx(*raw, EcFileTreeTxnBudget::Profile::Rmw);
        ASSERT_OK(blockingWait(EcFileExecutionCatalog::reserveIssuance(tx, owner, i.object, i.child)));
        ASSERT_OK(blockingWait(tx.commit()));
      }
      auto query = request<QueryEcFileTruncateReq>();
      query.intent = i;
      query.uuid = run->queryRequest;
      auto advance = request<AdvanceEcFileTruncateReq>();
      advance.intent = i;
      advance.uuid = run->advanceRequest;
      auto observe = [&] { return blockingWait(metaClient_->queryEcFileTruncate(query)); };
      auto retry = [&] { return blockingWait(metaClient_->advanceEcFileTruncate(advance)); };
      ASSERT_NO_FATAL_FAILURE(checkIssuedHistory(i.object, i.child, observe, retry, cleanup));
    }
    auto closed = cleanup();
    ASSERT_OK(closed);
    ASSERT_TRUE(closed->progress.observed);
    EXPECT_EQ(closed->progress.observed->state, EcFileTruncateState::Aborted);
    EXPECT_FALSE(closed->progress.observed->publishedRoot);
    EXPECT_TRUE(closed->progress.observed->outputDrained);
    EXPECT_TRUE(closed->progress.observed->sourceReleased);
  }
}

TEST_F(TestEcFileOutputResolution, BoundAndInconsistentPermanentEvidenceNeverQualify) {
  using namespace ec_tree_detail;
  for (bool bound : {true, false}) {
    auto open = request<OpenEcFileSessionReq>();
    open.createNew = true;
    open.path = PathAt(parent_, bound ? "resolution-bound" : "resolution-corruption");
    open.shardBytes = kShardBytes;
    open.session = Uuid::random();
    open.rights = kEcSessionWrite;
    open.perm = Permission{0600};
    auto opened = blockingWait(metaClient_->openEcFileSession(open));
    ASSERT_OK(opened);
    AdvanceEcFilePwriteReq accepted;
    if (bound) ASSERT_NO_FATAL_FAILURE(writePatch(*opened, 0, bytes(kShardBytes + 3, 203), false, accepted, true));
    else {
      ASSERT_NO_FATAL_FAILURE(acceptPatch(*opened, 0, bytes(kShardBytes + 3, 204), accepted));
      ASSERT_NO_FATAL_FAILURE(reserveWithoutIssuance(accepted));
    }
    ASSERT_NO_FATAL_FAILURE(cleanupOutput(accepted));
    auto confirm = confirmation(accepted);
    ASSERT_OK(confirm);
    if (bound) {
      ASSERT_ERROR(blockingWait(metaClient_->confirmEcFileOutputResolution(*confirm)), StatusCode::kTokenStale);
    } else {
      auto observation = observeFileOutput(accepted.object, accepted.operation, accepted.child, EcFileOutputOwner::Pwrite);
      ASSERT_OK(observation);
      // The last candidate must be checked even though ECFE.allocations is absent.
      auto residual = allocationKey(kv::KeyPrefix::EcV2Allocation, observation->observation.candidates[11].identity);
      ASSERT_OK(residual);
      auto raw = kv_->createReadWriteTransaction();
      ASSERT_OK(blockingWait(raw->set(*residual, "unexpected-permanent-binding")));
      ASSERT_OK(blockingWait(raw->commit()));
      auto rejected = blockingWait(metaClient_->confirmEcFileOutputResolution(*confirm));
      raw = kv_->createReadWriteTransaction();
      ASSERT_OK(blockingWait(raw->clear(*residual)));
      ASSERT_OK(blockingWait(raw->commit()));
      ASSERT_ERROR(rejected, StatusCode::kDataCorruption);
      ASSERT_ERROR(blockingWait(metaClient_->queryEcFileOutputResolution(queryFor(*confirm))), MetaCode::kNotFound);
      auto good = blockingWait(metaClient_->confirmEcFileOutputResolution(*confirm));
      ASSERT_OK(good);
      // Losing either permanent index cannot be repaired by another Confirm.
      std::string reverse(kv::toStr(kv::KeyPrefix::EcFileOutputResolutionRequest));
      reverse.append(confirm->client.uuid.asStringView());
      reverse.append(confirm->resolutionId.asStringView());
      const auto primary = idKey(kv::KeyPrefix::EcFileOutputResolution, accepted.object, accepted.child);
      for (const auto &key : {reverse, primary}) {
        raw = kv_->createReadWriteTransaction();
        auto saved = blockingWait(raw->get(key));
        ASSERT_OK(saved);
        ASSERT_TRUE(*saved);
        ASSERT_OK(blockingWait(raw->clear(key)));
        ASSERT_OK(blockingWait(raw->commit()));
        auto missing = blockingWait(metaClient_->confirmEcFileOutputResolution(*confirm));
        raw = kv_->createReadWriteTransaction();
        ASSERT_OK(blockingWait(raw->set(key, **saved)));
        ASSERT_OK(blockingWait(raw->commit()));
        ASSERT_ERROR(missing, StatusCode::kDataCorruption);
      }
      // Historical T2 remains mandatory on Query; it is not replaced by a bool.
      const auto executionKey = idKey(kv::KeyPrefix::EcFileExecution, accepted.object, accepted.child);
      raw = kv_->createReadWriteTransaction();
      auto saved = blockingWait(raw->get(executionKey));
      ASSERT_OK(saved);
      ASSERT_TRUE(*saved);
      EcFileExecutionRecord damaged;
      ASSERT_TRUE(serde::deserialize(damaged, **saved));
      ASSERT_TRUE(damaged.drain);
      damaged.drain->observations[0].reset();
      ASSERT_OK(blockingWait(raw->set(executionKey, serde::serialize(damaged))));
      ASSERT_OK(blockingWait(raw->commit()));
      auto missingAck = blockingWait(metaClient_->queryEcFileOutputResolution(queryFor(*confirm)));
      raw = kv_->createReadWriteTransaction();
      ASSERT_OK(blockingWait(raw->set(executionKey, **saved)));
      ASSERT_OK(blockingWait(raw->commit()));
      ASSERT_ERROR(missingAck, StatusCode::kDataCorruption);
      ASSERT_OK(blockingWait(metaClient_->queryEcFileOutputResolution(queryFor(*confirm))));
      auto altered = good->resolution;
      altered.candidates[11].identity.allocation = Uuid::random();
      EXPECT_FALSE(altered.valid());
      altered = good->resolution;
      altered.physicalReclamationConfirmed = true;
      EXPECT_FALSE(altered.valid());
      altered = good->resolution;
      altered.issuanceSequence = 1;
      EXPECT_FALSE(altered.valid());
    }
    auto close = request<CloseEcFileSessionReq>();
    close.object = accepted.object;
    close.session = open.session;
    ASSERT_OK(blockingWait(metaClient_->closeEcFileSession(close)));
  }
}

TEST_F(TestEcFileOutputResolution, OriginalFenceConflictsWithLateIssuanceAndCannotReopen) {
  auto open = request<OpenEcFileSessionReq>();
  open.createNew = true;
  open.path = PathAt(parent_, "resolution-late-issuance");
  open.shardBytes = kShardBytes;
  open.session = Uuid::random();
  open.rights = kEcSessionWrite;
  open.perm = Permission{0600};
  auto opened = blockingWait(metaClient_->openEcFileSession(open));
  ASSERT_OK(opened);
  AdvanceEcFilePwriteReq accepted;
  ASSERT_NO_FATAL_FAILURE(acceptPatch(*opened, 0, bytes(kShardBytes + 3, 205), accepted));
  ASSERT_NO_FATAL_FAILURE(reserveWithoutIssuance(accepted));
  const EcOwner owner{user_.uid, metaClientId_.uuid};
  auto lateRaw = kv_->createReadWriteTransaction();
  EcFileTreeTxnBudget late(*lateRaw, EcFileTreeTxnBudget::Profile::Repair);
  auto staged = blockingWait(EcFileExecutionCatalog::reserveIssuance(late, owner, accepted.object, accepted.child));
  ASSERT_OK(staged);
  EXPECT_EQ(staged->record.issuanceSequence, 1);
  // Real T0 commits between a stale issuer's reads/writes and commit.
  // The production issuer signs only after commit; this transaction cannot win.
  {
    auto raw = kv_->createReadWriteTransaction();
    EcFileTreeTxnBudget closing(*raw, EcFileTreeTxnBudget::Profile::Repair);
    ASSERT_OK(blockingWait(EcFileExecutionCatalog::startCancelClosing(
        closing, owner, accepted.object, accepted.child, authority_, Uuid::random())));
    ASSERT_OK(blockingWait(closing.commit()));
  }
  auto conflict = blockingWait(late.commit());
  ASSERT_ERROR(conflict, TransactionCode::kConflict);
  auto confirm = confirmation(accepted);
  ASSERT_OK(confirm);
  ASSERT_ERROR(blockingWait(metaClient_->confirmEcFileOutputResolution(*confirm)), StatusCode::kTokenStale);
  ASSERT_NO_FATAL_FAILURE(cleanupOutput(accepted));
  auto qualified = blockingWait(metaClient_->confirmEcFileOutputResolution(*confirm));
  ASSERT_OK(qualified);
  EXPECT_EQ(qualified->resolution.kind, EcFileOutputResolutionKind::NoIssuanceAfterClose);
  EXPECT_EQ(qualified->resolution.issuanceSequence, 0);
  auto raw = kv_->createReadWriteTransaction();
  EcFileTreeTxnBudget tx(*raw, EcFileTreeTxnBudget::Profile::Repair);
  ASSERT_ERROR(blockingWait(EcFileExecutionCatalog::reserveIssuance(tx, owner, accepted.object, accepted.child)),
               StatusCode::kTokenStale);
  ASSERT_ERROR(blockingWait(metaClient_->advanceEcFilePwrite(accepted)), StatusCode::kTokenStale);
  auto close = request<CloseEcFileSessionReq>();
  close.object = accepted.object;
  close.session = open.session;
  ASSERT_OK(blockingWait(metaClient_->closeEcFileSession(close)));
}
