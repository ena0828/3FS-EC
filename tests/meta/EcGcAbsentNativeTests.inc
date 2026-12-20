// Real Meta/FDB and TCP Storage/Rust Engine. All twelve allocations are bound
// by the existing repair issuer; only the selected subset is ever materialized.
class TestEcFileNativeAbsent : public TestEcFileNativeRepair {
 protected:
  const Uuid &gcAuthority() const override { return absentGcAuthority_; }
  const Uuid absentGcAuthority_ = Uuid::random();
  struct CandidateRun {
    OpenEcFileSessionRsp opened;
    hf3fs::client::ec::EcTreeRepairRun run;
    EcFileRepairAccess access;
    UserInfo root;
  };
  void prepareCandidates(CandidateRun &out, uint16_t materialized, std::string name) {
    ASSERT_FALSE(gcAuthority().is_nil());
    ASSERT_NE(gcAuthority(), authority_);
    ASSERT_EQ(metaConfig_.ec_gc_authority(), gcAuthority().toHexString());
    ASSERT_EQ(metaConfig_.ec_v2_control_authority(), authority_.toHexString());
    struct stat controlFile{}, gcFile{};
    ASSERT_EQ(::stat(controlKeyPath_.c_str(), &controlFile), 0);
    ASSERT_EQ(::stat(gcKeyPath_.c_str(), &gcFile), 0);
    ASSERT_TRUE(controlFile.st_dev != gcFile.st_dev || controlFile.st_ino != gcFile.st_ino);
    auto open = request<OpenEcFileSessionReq>();
    open.createNew = true;
    open.path = PathAt(parent_, name);
    open.shardBytes = kShardBytes;
    open.session = Uuid::random();
    open.rights = kEcSessionRead | kEcSessionWrite;
    open.perm = Permission{0600};
    auto opened = blockingWait(metaClient_->openEcFileSession(open));
    ASSERT_OK(opened);
    AdvanceEcFilePwriteReq written;
    ASSERT_NO_FATAL_FAILURE(writePatch(*opened, 0, bytes(2 * kShardBytes + 7, 151), false, written));
    opened = blockingWait(metaClient_->openEcFileSession(open));
    ASSERT_OK(opened);
    out.opened = *opened;
    const std::array<uint8_t, 10> selected{2, 3, 4, 5, 6, 7, 8, 9, 10, 11};
    auto run = hf3fs::client::ec::prepareEcTreeRepair(opened->session, opened->root, name, 0, 3,
                                                   EcFileRepairMode::CentralSerial, selected);
    ASSERT_OK(run);
    out.run = *run;
    auto begin = request<BeginEcFileRepairReq>();
    begin.uuid = run->intent.request;
    begin.intent = run->intent;
    ASSERT_OK(blockingWait(metaClient_->beginEcFileRepair(begin)));
    auto prepare = request<AdvanceEcFileRepairReq>();
    prepare.uuid = run->prepareRequest;
    prepare.intent = run->intent;
    prepare.action = EcFileRepairAdvance::Prepare;
    auto issued = blockingWait(metaClient_->advanceEcFileRepair(prepare));
    ASSERT_OK(issued);
    ASSERT_TRUE(issued->access);
    out.access = *issued->access;
    ASSERT_NO_FATAL_FAILURE(checkFullAccess(out.access, run->intent));
    std::optional<storage::EcCodec::Shards> recovered;
    if (materialized && !metaConfig_.ec_v2_stage_legacy_timing()) {
      // The two erased source slots have no authority. Materialize the exact
      // candidates from ten authenticated, actually read healthy fragments.
      std::array<std::string, 10> sourceBytes;
      std::array<storage::EcCodecShardView, 10> views;
      for (size_t n = 0; n != selected.size(); ++n) {
        const auto index = selected[n];
        storage::EcReadBlockV2Req read;
        read.request = access(out.access.sources[index]);
        read.grant = out.access.reads[index];
        auto payload = blockingWait(storageClient_->readEcBlockV2Controlled(read, control()));
        ASSERT_OK(payload);
        ASSERT_OK(storage::validateEcReadBlockV2(*payload, read));
        sourceBytes[n] = std::move(payload->payload.data);
        views[n] = {index, sourceBytes[n]};
      }
      auto decoded = storage::EcCodec::recover(views, out.access.plan.logicalLength, kShardBytes);
      ASSERT_OK(decoded);
      recovered.emplace(std::move(*decoded));
    }
    for (size_t n = 0; n < 12; ++n) {
      if (!(materialized & (uint16_t{1} << n))) continue;
      std::string bytes;
      if (recovered) {
        bytes = (*recovered)[n];
      } else {
        storage::EcReadBlockV2Req read;
        read.request = access(out.access.sources[n]);
        read.grant = out.access.reads[n];
        auto payload = blockingWait(storageClient_->readEcBlockV2Controlled(read, control()));
        ASSERT_OK(payload);
        ASSERT_OK(storage::validateEcReadBlockV2(*payload, read));
        bytes = std::move(payload->payload.data);
      }
      storage::EcBeginStageV2Req target;
      target.request = access(out.access.targets[n]);
      target.grant = out.access.writes[n];
      ASSERT_OK(blockingWait(storageClient_->beginEcStageV2Controlled(target, control())));
      storage::EcAppendStageV2Req append;
      append.request = target.request;
      append.grant = target.grant;
      append.payload.data = std::move(bytes);
      ASSERT_OK(storage::verifyEcIntegrityBlock(target.request.identity, target.request.integrity, 0, append.payload.data));
      ASSERT_OK(blockingWait(storageClient_->appendEcStageV2Controlled(append, control())));
      auto sealed = blockingWait(storageClient_->sealEcStageV2Controlled({target.request, target.grant}, control()));
      ASSERT_OK(sealed);
      ASSERT_OK(storage::validateEcReceiptV2(*sealed, target.request, target.grant.claims));
    }
    auto query = observeFileOutput(run->intent.object, run->intent.operation, run->intent.child,
                                  EcFileOutputOwner::Repair);
    ASSERT_OK(query);
    ASSERT_EQ(query->observation.state, EcFileOutputState::Bound);
    ASSERT_TRUE(query->observation.allocations);
    ASSERT_EQ(query->observation.allocations->size(), 12);
    auto admin = fileOutputRequest(query->observation.identity);
    ASSERT_OK(admin);
    out.root = admin->user;
  }
  void closeCandidates(const CandidateRun &run) {
    auto close = request<CloseEcFileRepairDebtReq>();
    close.intent = run.run.intent;
    close.outputRevocation = Uuid::random();
    close.sourceRevocation = Uuid::random();
    auto closed = blockingWait(metaClient_->closeEcFileRepairDebt(close));
    ASSERT_OK(closed);
    ASSERT_TRUE(closed->progress.record);
    ASSERT_EQ(closed->progress.record->state, EcFileRepairState::Aborted);
    ASSERT_TRUE(closed->progress.outputDrained);
    ASSERT_TRUE(closed->progress.sourceReleased);
  }
  template <class Req>
  Req adminRequest(const CandidateRun &run, size_t shard, const Uuid &claim) {
    auto req = request<Req>();
    req.user = run.root;
    req.object = run.run.intent.object;
    req.identity = run.access.targets[shard].fragment.identity;
    req.claimId = claim;
    return req;
  }
  void lateBeginIsClosed(const CandidateRun &run, size_t shard) {
    storage::EcBeginStageV2Req late;
    late.request = access(run.access.targets[shard]);
    late.grant = run.access.writes[shard];
    // A failure caused only by expiry would not exercise the permanent fence.
    if (late.grant.claims.version == storage::kEcReceiverGrantVersion) {
      const auto now = storage::ecHelperBootMicros();
      ASSERT_TRUE(now);
      ASSERT_GE(*now, late.grant.claims.receiver.issuedBootMicros);
      ASSERT_LT(*now, late.grant.claims.receiver.expiresBootMicros);
    } else {
      const auto now = uint64_t(std::chrono::duration_cast<std::chrono::seconds>(
          std::chrono::system_clock::now().time_since_epoch()).count());
      ASSERT_GT(late.grant.claims.expiresAtSeconds, now);
    }
    ASSERT_ERROR(blockingWait(storageClient_->beginEcStageV2Controlled(late, control())), StatusCode::kTokenStale);
  }
  void queryRejectsWrongAuthority(const QueryEcFragmentAbsentReq &query) {
    auto key = ec_tree_detail::allocationKey(kv::KeyPrefix::EcGcAbsentCompletion, query.identity);
    ASSERT_OK(key);
    // Rebuild only Meta with one wrong role identity at a time. The original
    // Storage instance, two key files, T2 witness and G2 claim remain fixed.
    for (bool wrongControl : {true, false}) {
      SCOPED_TRACE(wrongControl ? "wrong C authority" : "wrong G authority");
      metaConfig_.set_ec_v2_control_authority((wrongControl ? gcAuthority() : authority_).toHexString());
      metaConfig_.set_ec_rmw_authority((wrongControl ? gcAuthority() : authority_).toHexString());
      metaConfig_.set_ec_gc_authority((wrongControl ? gcAuthority() : authority_).toHexString());
      ASSERT_NO_FATAL_FAILURE(restartCoordinator());
      auto rejected = blockingWait(metaClient_->queryEcFragmentAbsent(query));
      ASSERT_ERROR(rejected, wrongControl ? StatusCode::kTokenMismatch : StatusCode::kAuthenticationFail);
      auto tx = kv_->createReadWriteTransaction();
      auto saved = blockingWait(tx->get(*key));
      ASSERT_OK(saved);
      ASSERT_FALSE(*saved); // A failed read-only Query cannot publish ECGB.
    }
    metaConfig_.set_ec_v2_control_authority(authority_.toHexString());
    metaConfig_.set_ec_rmw_authority(authority_.toHexString());
    metaConfig_.set_ec_gc_authority(gcAuthority().toHexString());
    ASSERT_NO_FATAL_FAILURE(restartCoordinator());
  }
};

// A fault only at the fresh, read-only transaction that read this exact full
// G2 claim. No write, erase or versionstamp is permitted through this wrapper.
// Conflict is an injected commit status; MaybeCommitted follows an actual
// successful read-only FDB commit and models loss of its acknowledgement.
class AbsentClosureReadCommitEngine final : public kv::IKVEngine {
 public:
  AbsentClosureReadCommitEngine(kv::IKVEngine &db, std::string key, std::string claim, status_code_t fault)
      : db_(db), claimKey_(std::move(key)), claimBytes_(std::move(claim)), fault_(fault) {}
  std::unique_ptr<kv::IReadOnlyTransaction> createReadonlyTransaction() override {
    return db_.createReadonlyTransaction();
  }
  std::unique_ptr<kv::IReadWriteTransaction> createReadWriteTransaction() override {
    auto raw = db_.createReadWriteTransaction();
    if (!raw) return raw;
    ++transactions;
    return std::make_unique<ReadTransaction>(*this, std::move(raw));
  }
  size_t transactions = 0, matchingReads = 0, commits = 0, actualCommits = 0, rejectedWrites = 0;

 private:
  class ReadTransaction final : public RangeCountingTransaction {
   public:
    ReadTransaction(AbsentClosureReadCommitEngine &parent, std::unique_ptr<kv::IReadWriteTransaction> raw)
        : RangeCountingTransaction(*raw), parent_(parent), raw_(std::move(raw)) {}
    CoTryTask<std::optional<String>> get(std::string_view key) override {
      auto value = co_await RangeCountingTransaction::get(key);
      CO_RETURN_ON_ERROR(value);
      if (key == parent_.claimKey_) {
        if (!*value || **value != parent_.claimBytes_) co_return makeError(StatusCode::kDataCorruption);
        claimRead_ = true;
        ++parent_.matchingReads;
      }
      co_return std::move(*value);
    }
    CoTryTask<void> set(std::string_view, std::string_view) override { return rejectWrite(); }
    CoTryTask<void> clear(std::string_view) override { return rejectWrite(); }
    CoTryTask<void> setVersionstampedKey(std::string_view, uint32_t, std::string_view) override {
      return rejectWrite();
    }
    CoTryTask<void> setVersionstampedValue(std::string_view, std::string_view, uint32_t) override {
      return rejectWrite();
    }
    CoTryTask<void> commit() override {
      if (!claimRead_ || parent_.transactions != 1 || parent_.rejectedWrites || ++parent_.commits != 1)
        co_return makeError(StatusCode::kDataCorruption, "fault did not select the exact fresh closure read");
      if (parent_.fault_ == TransactionCode::kConflict)
        co_return makeError(TransactionCode::kConflict, "injected read-only closure commit failure");
      if (parent_.fault_ != TransactionCode::kMaybeCommitted) co_return makeError(StatusCode::kInvalidArg);
      CO_RETURN_ON_ERROR(co_await RangeCountingTransaction::commit());
      ++parent_.actualCommits;
      co_return makeError(TransactionCode::kMaybeCommitted, "read-only closure commit reply lost");
    }

   private:
    CoTryTask<void> rejectWrite() {
      ++parent_.rejectedWrites;
      co_return makeError(StatusCode::kDataCorruption, "closure admission unexpectedly mutated metadata");
    }
    AbsentClosureReadCommitEngine &parent_;
    std::unique_ptr<kv::IReadWriteTransaction> raw_;
    bool claimRead_ = false;
  };
  kv::IKVEngine &db_;
  const std::string claimKey_, claimBytes_;
  const status_code_t fault_;
};

class CountingNativeAbsentTransport final : public EcGcAbsentTransport {
 public:
  explicit CountingNativeAbsentTransport(std::shared_ptr<NativeEcGcAbsentTransport> native)
      : native_(std::move(native)) {}
  CoTryTask<storage::EcGcAbsentAck> exchange(storage::EcGcAbsentRequest request,
                                           storage::client::EcRequestControl control) override {
    if (request.claims.action == storage::EcGcAbsentAction::ConfirmAbsent) ++confirms;
    else ++queries;
    co_return co_await native_->exchange(std::move(request), std::move(control));
  }
  size_t confirms = 0, queries = 0;

 private:
  std::shared_ptr<NativeEcGcAbsentTransport> native_;
};

TEST_F(TestEcFileNativeAbsent, UncommittedClaimAndFailedFreshClosureCommitNeverAuthorizeAbsence) {
  CandidateRun run;
  ASSERT_NO_FATAL_FAILURE(prepareCandidates(run, 0, "absence-admission-commit"));
  ASSERT_NO_FATAL_FAILURE(closeCandidates(run));
  auto data = storage::EcCapabilityKey::loadFile(std::filesystem::path(keyPath_.string()));
  auto loadedControl = storage::EcScopeControlKey::loadFile(std::filesystem::path(controlKeyPath_.string()));
  ASSERT_OK(data);
  ASSERT_OK(loadedControl);
  ASSERT_TRUE((*data)->fileIdentity());
  ASSERT_TRUE((*loadedControl)->fileIdentity());
  const auto &dataIdentity = *(*data)->fileIdentity();
  const auto &controlIdentity = *(*loadedControl)->fileIdentity();
  const std::array<storage::EcGcRoleFileIdentity, 2> roles{
      {{dataIdentity.device, dataIdentity.inode}, {controlIdentity.device, controlIdentity.inode}}};
  auto loadedGc = storage::EcGcKey::loadFile(std::filesystem::path(gcKeyPath_.string()), gcKeyId_, roles);
  ASSERT_OK(loadedGc);
  auto controlKey = std::shared_ptr<const storage::EcScopeControlKey>(std::move(*loadedControl));
  auto gcKey = std::shared_ptr<const storage::EcGcKey>(std::move(*loadedGc));
  auto native = NativeEcGcAbsentTransport::create(storageClient_, gcKey);
  ASSERT_OK(native);
  auto transport = std::make_shared<CountingNativeAbsentTransport>(*native);
  std::atomic<unsigned> clockCalls{0};
  EcGcAbsentCoordinator::Config config;
  config.authority = gcAuthority();
  config.controlAuthority = authority_;
  ASSERT_EQ(config.authorization, EcGcAuthorization::Certificate);
  config.nowSeconds = [&]() -> uint64_t {
    ++clockCalls;
    throw std::runtime_error("permanent absence issuer sampled wall clock");
  };
  // Discovery is the existing timed G protocol. Its preparation clock is
  // separate from the certificate issuer callback that must remain unused.
  const auto discoveryNow = [] {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
  };
  for (const auto &allocation : run.access.targets) {
    const auto expected = allocation.endpoint().controlEndpoint();
    storage::EcGcAbsentDiscoveryClaims claims;
    claims.keyId = gcKey->keyId();
    claims.authority = gcAuthority();
    claims.nodeId = expected.nodeId;
    claims.chainId = expected.chainId;
    claims.targetId = expected.targetId;
    claims.nonce = Uuid::random();
    claims.issuedAtSeconds = discoveryNow();
    ASSERT_LE(claims.issuedAtSeconds, std::numeric_limits<uint64_t>::max() - 30);
    claims.expiresAtSeconds = claims.issuedAtSeconds + 30;
    auto discovery = storage::signEcGcAbsentDiscovery(*gcKey, claims, claims.issuedAtSeconds);
    ASSERT_OK(discovery);
    auto observation = blockingWait(storageClient_->getEcGcAbsentCapabilityControlled(*discovery, gcKey, control()));
    ASSERT_OK(observation);
    ASSERT_OK(storage::verifyEcGcAbsentDiscoveryObservation(*gcKey, *observation, *discovery, discoveryNow()));
    const auto &actual = observation->claims;
    ASSERT_EQ(actual.endpoint.nodeId, expected.nodeId);
    ASSERT_EQ(actual.endpoint.chainId, expected.chainId);
    ASSERT_EQ(actual.endpoint.targetId, expected.targetId);
    ASSERT_EQ(actual.endpoint.engineUuid, expected.engineUuid);
    ASSERT_EQ(actual.endpoint.targetIncarnation, expected.targetIncarnation);
    ASSERT_EQ(actual.dataProtocol, 2u);
    ASSERT_EQ(actual.diskFormat, 3u);
    ASSERT_EQ(actual.gcProtocol, 2u);
    ASSERT_EQ(actual.capabilities, storage::kEcGcAbsentDiscoveryConfirmQuery);
    ASSERT_FALSE(actual.bootNonce.is_nil());
    config.targets.push_back({actual.endpoint, actual.dataProtocol, actual.diskFormat, actual.gcProtocol, true});
  }
  ASSERT_EQ(config.targets.size(), 12u);
  const auto object = run.run.intent.object;
  const auto identity = run.access.targets[0].fragment.identity;
  const auto claimId = Uuid::random();
  auto claimKey = ec_tree_detail::allocationKey(kv::KeyPrefix::EcGcClaim, identity);
  auto completionKey = ec_tree_detail::allocationKey(kv::KeyPrefix::EcGcAbsentCompletion, identity);
  ASSERT_OK(claimKey);
  ASSERT_OK(completionKey);
  auto original = EcGcAbsentCoordinator::create(config, kv_, controlKey, gcKey, transport);
  ASSERT_OK(original);
  auto pending = kv_->createReadWriteTransaction();
  ASSERT_TRUE(pending);
  auto claim = blockingWait(EcTreeGcCatalog::claim(*pending, object, identity, claimId, *controlKey));
  ASSERT_OK(claim);
  ASSERT_ERROR(blockingWait((*original)->confirm(object, identity, claimId, control())), StatusCode::kTokenStale);
  EXPECT_EQ(transport->confirms, 0u);
  EXPECT_EQ(transport->queries, 0u);
  EXPECT_EQ(clockCalls.load(), 0u);
  {
    std::lock_guard lock(controlFault_.mutex);
    EXPECT_EQ(controlFault_.actualAbsentConfirms, 0u);
    EXPECT_EQ(controlFault_.actualAbsentQueries, 0u);
  }
  ASSERT_OK(blockingWait(pending->commit()));
  pending.reset();
  original->reset();
  const auto originalClaimBytes = serde::serialize(*claim);
  for (const auto fault : {TransactionCode::kConflict, TransactionCode::kMaybeCommitted}) {
    for (const auto action : {storage::EcGcAbsentAction::ConfirmAbsent, storage::EcGcAbsentAction::QueryAbsent}) {
      SCOPED_TRACE(fault);
      SCOPED_TRACE(static_cast<unsigned>(action));
      auto faultEngine = std::make_shared<AbsentClosureReadCommitEngine>(*kv_, *claimKey, originalClaimBytes, fault);
      auto isolated = EcGcAbsentCoordinator::create(config, faultEngine, controlKey, gcKey, transport);
      ASSERT_OK(isolated);
      auto rejected = blockingWait(action == storage::EcGcAbsentAction::ConfirmAbsent
          ? (*isolated)->confirm(object, identity, claimId, control())
          : (*isolated)->query(object, identity, claimId, control()));
      ASSERT_ERROR(rejected, fault);
      EXPECT_EQ(faultEngine->transactions, 1u);
      EXPECT_GT(faultEngine->matchingReads, 0u);
      EXPECT_EQ(faultEngine->commits, 1u);
      EXPECT_EQ(faultEngine->actualCommits, fault == TransactionCode::kMaybeCommitted ? 1u : 0u);
      EXPECT_EQ(faultEngine->rejectedWrites, 0u);
      EXPECT_EQ(transport->confirms, 0u);
      EXPECT_EQ(transport->queries, 0u);
      EXPECT_EQ(clockCalls.load(), 0u);
      {
        std::lock_guard lock(controlFault_.mutex);
        EXPECT_EQ(controlFault_.actualAbsentConfirms, 0u);
        EXPECT_EQ(controlFault_.actualAbsentQueries, 0u);
      }
      auto tx = kv_->createReadWriteTransaction();
      auto saved = blockingWait(tx->get(*completionKey));
      auto unchanged = blockingWait(tx->get(*claimKey));
      ASSERT_OK(saved);
      ASSERT_FALSE(*saved);
      ASSERT_OK(unchanged);
      ASSERT_TRUE(*unchanged);
      EXPECT_EQ(**unchanged, originalClaimBytes);
    }
  }
  auto recovered = EcGcAbsentCoordinator::create(config, kv_, controlKey, gcKey, transport);
  ASSERT_OK(recovered);
  auto completed = blockingWait((*recovered)->confirm(object, identity, claimId, control()));
  ASSERT_OK(completed);
  ASSERT_EQ(completed->request.claims.version, storage::kEcGcAbsentCertificateVersion);
  ASSERT_EQ(completed->ack.claims.version, storage::kEcGcAbsentCertificateVersion);
  EXPECT_EQ(completed->request.claims.issuedAtSeconds, 0u);
  EXPECT_EQ(completed->request.claims.expiresAtSeconds, 0u);
  EXPECT_EQ(completed->ack.claims.observedAtSeconds, 0u);
  ASSERT_OK(storage::ec_gc_absent_detail::Codec::verifyAck(*gcKey, completed->ack, completed->request));
  auto tx = kv_->createReadWriteTransaction();
  auto saved = blockingWait(EcGcAbsentCompletionCatalog::get(
      *tx, object, identity, claimId, *controlKey, *gcKey, gcAuthority(), authority_));
  ASSERT_OK(saved);
  ASSERT_TRUE(*saved);
  EXPECT_EQ(serde::serialize(**saved), serde::serialize(*completed));
  EXPECT_EQ(transport->confirms, 1u);
  EXPECT_EQ(transport->queries, 0u);
  EXPECT_EQ(clockCalls.load(), 0u);
  {
    std::lock_guard lock(controlFault_.mutex);
    EXPECT_EQ(controlFault_.actualAbsentConfirms, 1u);
    EXPECT_EQ(controlFault_.actualAbsentQueries, 0u);
  }
  RecordProperty("admission_faults", "exact committed G2 claim read; read-only Conflict injected before commit; MaybeCommitted after actual FDB read-only commit; both Confirm and Query remain undispatched");
  RecordProperty("recovery", "new real coordinator confirms one absent fragment and commits its v2 zero-time receipt; independent G/C keys and 12 actual target instances");
  RecordProperty("inventory", "12 authenticated native TCP absence capability observations; timed discovery preparation is separate from the zero-call certificate issuer clock");
}

TEST_F(TestEcFileNativeAbsent, MixedBoundCandidatesRequireDistinctCollectedOrAbsentFacts) {
  constexpr uint16_t present = (1u << 0) | (1u << 3) | (1u << 7) | (1u << 11);
  CandidateRun run;
  ASSERT_NO_FATAL_FAILURE(prepareCandidates(run, present, "mixed-bound-absence"));
  const auto earlyId = Uuid::random();
  auto early = adminRequest<ConfirmEcFragmentAbsentReq>(run, 1, earlyId);
  // Bound alone is not a closure certificate, even for a never-Begun target.
  ASSERT_FALSE(blockingWait(metaClient_->confirmEcFragmentAbsent(early)));
  ASSERT_NO_FATAL_FAILURE(closeCandidates(run));
  ASSERT_NO_FATAL_FAILURE(lateBeginIsClosed(run, 1));
  size_t absent = 0, collected = 0;
  for (size_t n = 0; n < 12; ++n) {
    SCOPED_TRACE(n);
    const auto claim = n == 1 ? earlyId : Uuid::random();
    auto confirm = adminRequest<ConfirmEcFragmentAbsentReq>(run, n, claim);
    auto query = adminRequest<QueryEcFragmentAbsentReq>(run, n, claim);
    auto collect = adminRequest<CollectEcFragmentV2Req>(run, n, claim);
    if (present & (uint16_t{1} << n)) {
      ASSERT_FALSE(blockingWait(metaClient_->confirmEcFragmentAbsent(confirm)));
      auto done = blockingWait(metaClient_->collectEcFragmentV2(collect));
      ASSERT_OK(done);
      EXPECT_NE(done->ledgerSha256, storage::EcSha256{});
      ASSERT_ERROR(blockingWait(metaClient_->queryEcFragmentAbsent(query)), StatusCode::kTokenStale);
      ++collected;
    } else {
      // Query does not manufacture the claim or a Storage absence ledger.
      ASSERT_FALSE(blockingWait(metaClient_->queryEcFragmentAbsent(query)));
      // Original G2 still refuses Missing; no semantic upgrade to Collected.
      ASSERT_FALSE(blockingWait(metaClient_->collectEcFragmentV2(collect)));
      if (n == 1) ASSERT_NO_FATAL_FAILURE(queryRejectsWrongAuthority(query));
      auto done = blockingWait(metaClient_->confirmEcFragmentAbsent(confirm));
      ASSERT_OK(done);
      ASSERT_OK(done->valid());
      EXPECT_EQ(done->state, storage::EcGcAbsentState::AbsentAfterClose);
      EXPECT_TRUE(done->candidateReservationReleaseEligible);
      EXPECT_FALSE(done->collected);
      EXPECT_FALSE(done->physicalReclamationConfirmed);
      auto repeated = blockingWait(metaClient_->queryEcFragmentAbsent(query));
      ASSERT_OK(repeated);
      EXPECT_EQ(repeated->claimDigest, done->claimDigest);
      EXPECT_EQ(repeated->closureDigest, done->closureDigest);
      EXPECT_EQ(repeated->ledgerSha256, done->ledgerSha256);
      EXPECT_EQ(repeated->recordRevision, 1);
      ASSERT_ERROR(blockingWait(metaClient_->collectEcFragmentV2(collect)), StatusCode::kTokenStale);
      ++absent;
    }
    // Both persistent tables are read from actual FDB, not response flags.
    auto tx = kv_->createReadWriteTransaction();
    auto oldKey = ec_tree_detail::allocationKey(kv::KeyPrefix::EcGcCompletion, confirm.identity);
    auto newKey = ec_tree_detail::allocationKey(kv::KeyPrefix::EcGcAbsentCompletion, confirm.identity);
    ASSERT_OK(oldKey);
    ASSERT_OK(newKey);
    auto old = blockingWait(tx->get(*oldKey));
    auto fresh = blockingWait(tx->get(*newKey));
    ASSERT_OK(old);
    ASSERT_OK(fresh);
    EXPECT_NE(bool(*old), bool(*fresh));
    EXPECT_EQ(bool(*old), bool(present & (uint16_t{1} << n)));
    if (*old) {
      EcGcCompletion completion;
      ASSERT_TRUE(serde::deserialize(completion, **old));
      EXPECT_EQ(completion.request.claims.version, storage::kEcGcControlCertificateVersion);
      EXPECT_EQ(completion.ack.claims.version, storage::kEcGcControlCertificateVersion);
      EXPECT_EQ(completion.request.claims.issuedAtSeconds, 0);
      EXPECT_EQ(completion.request.claims.expiresAtSeconds, 0);
      EXPECT_EQ(completion.ack.claims.observedAtSeconds, 0);
    } else {
      EcGcAbsentCompletion completion;
      ASSERT_TRUE(serde::deserialize(completion, **fresh));
      EXPECT_EQ(completion.request.claims.version, storage::kEcGcAbsentCertificateVersion);
      EXPECT_EQ(completion.ack.claims.version, storage::kEcGcAbsentCertificateVersion);
      EXPECT_EQ(completion.request.claims.issuedAtSeconds, 0);
      EXPECT_EQ(completion.request.claims.expiresAtSeconds, 0);
      EXPECT_EQ(completion.ack.claims.observedAtSeconds, 0);
    }
  }
  EXPECT_EQ(absent, 8);
  EXPECT_EQ(collected, 4);
  RecordProperty("absence_scope", "12 bound candidates; 4 actual sealed fragments and 8 never-Begun allocations");
  RecordProperty("authorities", "distinct C/G authorities and key files; wrong-role Queries reject without ECGB; original claim then succeeds");
  RecordProperty("capacity", "AbsentAfterClose permits only candidate reservation classification; no reclaimed bytes claim");
}

TEST_F(TestEcFileNativeAbsent, ReceiverDiscoveryNeverFallsBackAndExplicitLegacyRemainsAvailable) {
  ASSERT_FALSE(metaConfig_.ec_gc_legacy_timing());
  CandidateRun run;
  ASSERT_NO_FATAL_FAILURE(prepareCandidates(run, uint16_t{(1u << 0) | (1u << 3)}, "receiver-gc-discovery"));
  ASSERT_NO_FATAL_FAILURE(closeCandidates(run));
  const auto gcClaim = Uuid::random(), absentClaim = Uuid::random();
  auto collect = adminRequest<CollectEcFragmentV2Req>(run, 0, gcClaim);
  auto confirm = adminRequest<ConfirmEcFragmentAbsentReq>(run, 1, absentClaim);
  {
    std::lock_guard lock(controlFault_.mutex);
    controlFault_.refuseGcProbeChallenge = StatusCode::kNotImplemented;
  }
  ASSERT_ERROR(blockingWait(metaClient_->collectEcFragmentV2(collect)), StatusCode::kNotImplemented);
  ASSERT_ERROR(blockingWait(metaClient_->confirmEcFragmentAbsent(confirm)), StatusCode::kNotImplemented);
  {
    std::lock_guard lock(controlFault_.mutex);
    EXPECT_EQ(controlFault_.gcProbeChallenges, (std::array<size_t, 2>{1, 1}));
    EXPECT_EQ(controlFault_.gcProbeObservations, (std::array<size_t, 2>{0, 0}));
    EXPECT_EQ(controlFault_.legacyGcDiscoveries, 0);
    EXPECT_EQ(controlFault_.legacyAbsentDiscoveries, 0);
    EXPECT_EQ(controlFault_.gcExchangeRequests, 0);
    EXPECT_EQ(controlFault_.absentExchangeRequests, 0);
    EXPECT_EQ(controlFault_.actualGcCollects, 0);
    EXPECT_EQ(controlFault_.actualAbsentConfirms, 0);
    controlFault_.refuseGcProbeChallenge.reset();
    controlFault_.refuseGcProbeObservation = StatusCode::kNotImplemented;
  }
  // Reuse the same durable claims. Refusal in phase two is not a reason to
  // dispatch an old discovery or to create replacement identities.
  ASSERT_ERROR(blockingWait(metaClient_->collectEcFragmentV2(collect)), StatusCode::kNotImplemented);
  ASSERT_ERROR(blockingWait(metaClient_->confirmEcFragmentAbsent(confirm)), StatusCode::kNotImplemented);
  {
    std::lock_guard lock(controlFault_.mutex);
    EXPECT_EQ(controlFault_.gcProbeChallenges, (std::array<size_t, 2>{2, 2}));
    EXPECT_EQ(controlFault_.gcProbeObservations, (std::array<size_t, 2>{1, 1}));
    EXPECT_EQ(controlFault_.legacyGcDiscoveries, 0);
    EXPECT_EQ(controlFault_.legacyAbsentDiscoveries, 0);
    EXPECT_EQ(controlFault_.gcExchangeRequests, 0);
    EXPECT_EQ(controlFault_.absentExchangeRequests, 0);
    EXPECT_EQ(controlFault_.actualGcCollects, 0);
    EXPECT_EQ(controlFault_.actualAbsentConfirms, 0);
    controlFault_.refuseGcProbeObservation.reset();
  }
  auto collected = blockingWait(metaClient_->collectEcFragmentV2(collect));
  ASSERT_OK(collected);
  auto absent = blockingWait(metaClient_->confirmEcFragmentAbsent(confirm));
  ASSERT_OK(absent);
  ASSERT_OK(absent->valid());
  EXPECT_EQ(collected->claimId, gcClaim);
  EXPECT_EQ(absent->claimId, absentClaim);
  EXPECT_EQ(absent->state, storage::EcGcAbsentState::AbsentAfterClose);
  EXPECT_FALSE(absent->physicalReclamationConfirmed);
  {
    std::lock_guard lock(controlFault_.mutex);
    EXPECT_EQ(controlFault_.gcProbeChallenges, (std::array<size_t, 2>{3, 3}));
    EXPECT_EQ(controlFault_.gcProbeObservations, (std::array<size_t, 2>{2, 2}));
    EXPECT_EQ(controlFault_.legacyGcDiscoveries, 0);
    EXPECT_EQ(controlFault_.legacyAbsentDiscoveries, 0);
    EXPECT_EQ(controlFault_.gcExchangeRequests, 1);
    EXPECT_EQ(controlFault_.absentExchangeRequests, 1);
    EXPECT_EQ(controlFault_.actualGcCollects, 1);
    EXPECT_EQ(controlFault_.actualAbsentConfirms, 1);
    EXPECT_EQ(controlFault_.actualGcQueries, 0);
    EXPECT_EQ(controlFault_.actualAbsentQueries, 0);
    ASSERT_TRUE(controlFault_.observedGcCollect);
    ASSERT_TRUE(controlFault_.observedAbsent);
    EXPECT_EQ(controlFault_.observedGcCollect->claims.claimId, gcClaim);
    EXPECT_EQ(controlFault_.observedAbsent->claims.claimId, absentClaim);
    EXPECT_EQ(controlFault_.observedGcCollect->claims.version, storage::kEcGcControlCertificateVersion);
    EXPECT_EQ(controlFault_.observedAbsent->claims.version, storage::kEcGcAbsentCertificateVersion);
    controlFault_.refuseGcProbeChallenge = StatusCode::kNotImplemented;
    controlFault_.refuseGcProbeObservation = StatusCode::kNotImplemented;
  }
  // Compatibility is a deliberate configuration choice, on fresh claims.
  // Both new phases still refuse, so success must use the old wire methods.
  metaConfig_.set_ec_gc_legacy_timing(true);
  ASSERT_NO_FATAL_FAILURE(restartCoordinator());
  auto legacyCollect = adminRequest<CollectEcFragmentV2Req>(run, 3, Uuid::random());
  auto legacyConfirm = adminRequest<ConfirmEcFragmentAbsentReq>(run, 2, Uuid::random());
  ASSERT_OK(blockingWait(metaClient_->collectEcFragmentV2(legacyCollect)));
  ASSERT_OK(blockingWait(metaClient_->confirmEcFragmentAbsent(legacyConfirm)));
  {
    std::lock_guard lock(controlFault_.mutex);
    EXPECT_EQ(controlFault_.gcProbeChallenges, (std::array<size_t, 2>{3, 3}));
    EXPECT_EQ(controlFault_.gcProbeObservations, (std::array<size_t, 2>{2, 2}));
    EXPECT_EQ(controlFault_.legacyGcDiscoveries, 1);
    EXPECT_EQ(controlFault_.legacyAbsentDiscoveries, 1);
    EXPECT_EQ(controlFault_.gcExchangeRequests, 2);
    EXPECT_EQ(controlFault_.absentExchangeRequests, 2);
    EXPECT_EQ(controlFault_.actualGcCollects, 2);
    EXPECT_EQ(controlFault_.actualAbsentConfirms, 2);
    EXPECT_EQ(controlFault_.actualGcQueries, 0);
    EXPECT_EQ(controlFault_.actualAbsentQueries, 0);
    ASSERT_TRUE(controlFault_.observedGcCollect);
    ASSERT_TRUE(controlFault_.observedAbsent);
    EXPECT_EQ(controlFault_.observedGcCollect->claims.claimId, legacyCollect.claimId);
    EXPECT_EQ(controlFault_.observedAbsent->claims.claimId, legacyConfirm.claimId);
    EXPECT_EQ(controlFault_.observedGcCollect->claims.version, storage::kEcGcControlVersion);
    EXPECT_EQ(controlFault_.observedAbsent->claims.version, storage::kEcGcAbsentProtocol);
  }
  RecordProperty("discovery", "real Meta/FDB and Storage TCP; both receiver phases; no fallback on either refusal");
  RecordProperty("action_admission",
                 "GC/Absent RPC entries 0 after either discovery refusal, 1 after same-claim recovery, "
                 "2 after explicit legacy success; successes counted separately");
}

TEST_F(TestEcFileNativeAbsent, LostAbsentReplyReopensAndQueryRecordsTheOriginalFact) {
  // Keep the original durable-close proof after Engine reopen. A v3 runtime
  // mismatch would reject earlier and would not test that persisted fence.
  metaConfig_.set_ec_v2_stage_legacy_timing(true);
  ASSERT_NO_FATAL_FAILURE(restartCoordinator());
  CandidateRun run;
  ASSERT_NO_FATAL_FAILURE(prepareCandidates(run, 0, "lost-absence-reply"));
  ASSERT_NO_FATAL_FAILURE(closeCandidates(run));
  metaConfig_.set_ec_gc_legacy_timing(true);
  ASSERT_NO_FATAL_FAILURE(restartCoordinator());
  const auto claim = Uuid::random();
  auto confirm = adminRequest<ConfirmEcFragmentAbsentReq>(run, 0, claim);
  auto query = adminRequest<QueryEcFragmentAbsentReq>(run, 0, claim);
  {
    std::lock_guard lock(controlFault_.mutex);
    controlFault_.dropGcAbsentReply = claim;
  }
  auto unknown = blockingWait(metaClient_->confirmEcFragmentAbsent(confirm));
  ASSERT_ERROR(unknown, StorageCode::kEcSealOutcomeUnknown);
  storage::EcGcAbsentAck acknowledged;
  {
    std::unique_lock lock(controlFault_.mutex);
    ASSERT_TRUE(controlFault_.absentShutdown.wait_for(lock, std::chrono::seconds(5), [&] {
      return controlFault_.absentShutdownFinished;
    }));
    ASSERT_EQ(controlFault_.absentShutdownResult, 0);
    ASSERT_EQ(controlFault_.actualAbsentConfirms, 1);
    EXPECT_EQ(controlFault_.legacyAbsentDiscoveries, 1);
    EXPECT_EQ(controlFault_.gcProbeChallenges, (std::array<size_t, 2>{0, 0}));
    EXPECT_EQ(controlFault_.gcProbeObservations, (std::array<size_t, 2>{0, 0}));
    ASSERT_TRUE(controlFault_.observedAbsent);
    acknowledged = *controlFault_.observedAbsent;
  }
  ASSERT_EQ(acknowledged.claims.version, storage::kEcGcAbsentProtocol);
  auto key = ec_tree_detail::allocationKey(kv::KeyPrefix::EcGcAbsentCompletion, confirm.identity);
  ASSERT_OK(key);
  {
    auto tx = kv_->createReadWriteTransaction();
    auto before = blockingWait(tx->get(*key));
    ASSERT_OK(before);
    ASSERT_FALSE(*before); // Storage committed, but Meta never received that reply.
  }
  ASSERT_NO_FATAL_FAILURE(reopenStorageKeepingMeta());
  ASSERT_NO_FATAL_FAILURE(lateBeginIsClosed(run, 0));
  metaConfig_.set_ec_gc_legacy_timing(false);
  ASSERT_NO_FATAL_FAILURE(restartCoordinator());
  auto recovered = blockingWait(metaClient_->queryEcFragmentAbsent(query));
  ASSERT_OK(recovered);
  ASSERT_OK(recovered->valid());
  EXPECT_EQ(recovered->ledgerSha256, acknowledged.claims.ledgerSha256);
  EXPECT_EQ(recovered->claimDigest, acknowledged.claims.claimDigest);
  EXPECT_EQ(recovered->closureDigest, acknowledged.claims.closureDigest);
  EXPECT_EQ(recovered->recordRevision, acknowledged.claims.recordRevision);
  {
    std::lock_guard lock(controlFault_.mutex);
    EXPECT_EQ(controlFault_.actualAbsentConfirms, 1);
    EXPECT_EQ(controlFault_.actualAbsentQueries, 1);
    EXPECT_EQ(controlFault_.legacyAbsentDiscoveries, 1);
    EXPECT_EQ(controlFault_.gcProbeChallenges, (std::array<size_t, 2>{0, 1}));
    EXPECT_EQ(controlFault_.gcProbeObservations, (std::array<size_t, 2>{0, 1}));
  }
  auto tx = kv_->createReadWriteTransaction();
  auto saved = blockingWait(ec_tree_detail::load<EcGcAbsentCompletion>(*tx, *key));
  ASSERT_OK(saved);
  ASSERT_TRUE(*saved);
  EXPECT_EQ((**saved).request.claims.version, storage::kEcGcAbsentCertificateVersion);
  EXPECT_EQ((**saved).ack.claims.version, storage::kEcGcAbsentCertificateVersion);
  EXPECT_EQ((**saved).request.claims.action, storage::EcGcAbsentAction::QueryAbsent);
  EXPECT_EQ((**saved).request.claims.authority, gcAuthority());
  ASSERT_TRUE((**saved).request.claims.closure.scopeRequest);
  EXPECT_EQ((**saved).request.claims.closure.scopeRequest->claims.clusterAuthority, authority_);
  EXPECT_EQ((**saved).ack.claims.ledgerSha256, acknowledged.claims.ledgerSha256);
  auto changed = query;
  changed.claimId = Uuid::random();
  ASSERT_ERROR(blockingWait(metaClient_->queryEcFragmentAbsent(changed)), StatusCode::kTokenMismatch);
  RecordProperty("recovery", "actual successful Rust absence WAL followed by TCP shutdown; Engine reopen; Query-only receipt recovery");
  RecordProperty("limits", "normal Engine close/reopen; no process-kill or power-loss claim");
}
