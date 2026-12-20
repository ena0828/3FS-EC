// Included in the existing real FDB / Meta TCP / Storage TCP fixture TU.
struct TargetRetirementReplyDrop {
  std::mutex mutex;
  Uuid armed = Uuid::zero();
  size_t calls = 0;
  size_t dropped = 0;
  std::optional<EcTargetRetirementRsp> accepted;
};
class DropTargetRetirementMetaService : public MetaSerdeService {
 public:
  DropTargetRetirementMetaService(MetaOperator &meta, TargetRetirementReplyDrop &fault)
      : MetaSerdeService(meta), fault_(fault) {}
  CoTryTask<EcTargetRetirementRsp> prepareEcTargetRetirement(serde::CallContext &ctx,
                                                            const PrepareEcTargetRetirementReq &req) {
    {
      std::lock_guard lock(fault_.mutex);
      ++fault_.calls;
    }
    auto result = co_await MetaSerdeService::prepareEcTargetRetirement(ctx, req);
    bool drop = false;
    if (result) {
      std::lock_guard lock(fault_.mutex);
      if (fault_.armed == req.uuid) {
        fault_.armed = Uuid::zero();
        fault_.accepted = *result;
        ++fault_.dropped;
        drop = true;
      }
    }
    // Real Meta intent commit and actual Storage control exchange finished.
    // Invalidate the transport before serializing the successful response.
    if (drop) ctx.transport()->invalidate(false);
    co_return result;
  }

 protected:
  friend struct ::hf3fs::refl::Helper;
  template <class U = DropTargetRetirementMetaService>
  static auto CollectField(::hf3fs::refl::Rank<>) -> refl::Helper::FieldInfoList<MetaSerde<U>>;

 private:
  TargetRetirementReplyDrop &fault_;
};

struct TargetRetirementDispatchCount {
  std::atomic<size_t> calls{0};
  std::atomic<size_t> succeeded{0};
};
class CountingTargetRetirementStorageService : public storage::StorageService {
 public:
  CountingTargetRetirementStorageService(storage::StorageOperator &op,
                                        std::shared_ptr<TargetRetirementDispatchCount> count)
      : StorageService(op), count_(std::move(count)) {}
  CoTryTask<storage::EcTargetRetirementRsp> prepareEcTargetRetirement(
      serde::CallContext &ctx, const storage::EcTargetRetirementRequest &req) {
    ++count_->calls;
    auto result = co_await StorageService::prepareEcTargetRetirement(ctx, req);
    if (result && result->result) ++count_->succeeded;
    co_return result;
  }

 protected:
  friend struct ::hf3fs::refl::Helper;
  template <class U = CountingTargetRetirementStorageService>
  static auto CollectField(::hf3fs::refl::Rank<>) -> refl::Helper::FieldInfoList<storage::StorageSerde<U>>;

 private:
  std::shared_ptr<TargetRetirementDispatchCount> count_;
};

// Only this direct coordinator uses the wrapper. Match the exact initial
// ETRI record and ETRQ index, including every intent byte, before cutting T0.
class TargetRetirementAcceptCommitEngine final : public kv::IKVEngine {
 public:
  enum class Cut { Discard, LoseReply };
  TargetRetirementAcceptCommitEngine(kv::IKVEngine &db, const EcTargetRetirementIntent &intent, Cut cut)
      : targetKey(Serializer::serRawArgs(kv::KeyPrefix::EcTargetRetirement,
                                        intent.endpoint.placement.node.toUnderType(),
                                        intent.endpoint.placement.chain.toUnderType(),
                                        intent.endpoint.placement.target.toUnderType(),
                                        intent.endpoint.engineUuid, intent.endpoint.targetIncarnation)),
        indexKey(Serializer::serRawArgs(kv::KeyPrefix::EcTargetRetirementRequest, intent.owner.client, intent.requestId)),
        indexBytes(serde::serialize(intent)), db_(db), cut_(cut) {
    EcTargetRetirementRecord record;
    record.intent = intent;
    targetBytes = serde::serialize(record);
  }
  std::unique_ptr<kv::IReadOnlyTransaction> createReadonlyTransaction() override {
    return db_.createReadonlyTransaction();
  }
  std::unique_ptr<kv::IReadWriteTransaction> createReadWriteTransaction() override {
    auto raw = db_.createReadWriteTransaction();
    if (!raw) return raw;
    return std::make_unique<Transaction>(*this, std::move(raw));
  }
  size_t attempts = 0, committed = 0, setupErrors = 0;
  const std::string targetKey, indexKey, indexBytes;
  std::string targetBytes;

 private:
  class Transaction final : public RangeCountingTransaction {
   public:
    Transaction(TargetRetirementAcceptCommitEngine &parent, std::unique_ptr<kv::IReadWriteTransaction> raw)
        : RangeCountingTransaction(*raw), parent_(parent), raw_(std::move(raw)) {}
    CoTryTask<void> set(std::string_view key, std::string_view value) override {
      const bool target = key == parent_.targetKey && value == parent_.targetBytes && sets == 0;
      const bool index = key == parent_.indexKey && value == parent_.indexBytes && sets == 1;
      if ((!target && !index) || clears || parent_.attempts) return unexpectedMutation();
      return RangeCountingTransaction::set(key, value);
    }
    CoTryTask<void> clear(std::string_view) override { return unexpectedMutation(); }
    CoTryTask<void> setVersionstampedKey(std::string_view, uint32_t, std::string_view) override {
      return unexpectedMutation();
    }
    CoTryTask<void> setVersionstampedValue(std::string_view, std::string_view, uint32_t) override {
      return unexpectedMutation();
    }
    CoTryTask<void> commit() override {
      if (sets != 2 || clears || ++parent_.attempts != 1) {
        ++parent_.setupErrors;
        co_return makeError(StatusCode::kDataCorruption);
      }
      if (parent_.cut_ == Cut::Discard) co_return makeError(TransactionCode::kMaybeCommitted);
      CO_RETURN_ON_ERROR(co_await RangeCountingTransaction::commit());
      ++parent_.committed;
      co_return makeError(TransactionCode::kMaybeCommitted);
    }

   private:
    CoTryTask<void> unexpectedMutation() {
      ++parent_.setupErrors;
      co_return makeError(StatusCode::kDataCorruption);
    }
    TargetRetirementAcceptCommitEngine &parent_;
    std::unique_ptr<kv::IReadWriteTransaction> raw_;
  };
  kv::IKVEngine &db_;
  const Cut cut_;
};

class TestEcTargetRetirementNative : public TestEcV2NativeLifecycle {
 protected:
  bool enableTargetRetirement() const override { return true; }
  Result<PrepareEcTargetRetirementReq> retirement(size_t slot = 0) {
    auto txn = kv_->createReadWriteTransaction();
    core::UserStore store;
    auto root = blockingWait(store.getUser(*txn, flat::Uid{0}));
    RETURN_ON_ERROR(root);
    if (!*root) return makeError(StatusCode::kAuthenticationFail);
    auto req = request<PrepareEcTargetRetirementReq>();
    req.user = UserInfo{(**root).uid, (**root).gid, (**root).token};
    const auto &cfg = metaConfig_.ec_targets(slot);
    auto engine = Uuid::fromHexString(cfg.engine_uuid());
    auto incarnation = Uuid::fromHexString(cfg.target_incarnation());
    RETURN_ON_ERROR(engine);
    RETURN_ON_ERROR(incarnation);
    req.endpoint = {cfg.placement(), *engine, *incarnation};
    req.retirementId = Uuid::random();
    return req;
  }
  QueryEcTargetRetirementReq query(const PrepareEcTargetRetirementReq &req) {
    QueryEcTargetRetirementReq q;
    static_cast<EcTargetRetirementReq &>(q) = req;
    return q;
  }
  EcTargetRetirementIntent intent(const PrepareEcTargetRetirementReq &req) {
    EcTargetRetirementIntent value;
    value.endpoint = req.endpoint;
    value.authority = authority_;
    value.retirementId = req.retirementId;
    value.owner = {req.user.uid, metaClientId_.uuid};
    value.requestId = req.uuid;
    return value;
  }
  Result<std::shared_ptr<const storage::EcScopeControlKey>> controlKey() {
    auto loaded = storage::EcScopeControlKey::loadFile(controlKeyPath_.string());
    RETURN_ON_ERROR(loaded);
    return std::shared_ptr<const storage::EcScopeControlKey>(std::move(*loaded));
  }
  void installDropService() {
    metaClient_->stop();
    metaClient_.reset();
    metaNet_->stopAndJoin();
    metaNet_.reset();
    metaServer_->stopAndJoin();
    metaServer_.reset();
    routing_ = std::make_shared<flat::RoutingInfo>(*routing_);
    ASSERT_NO_FATAL_FAILURE(startServer(metaServerConfig_,
                                        metaServer_,
                                        std::make_unique<DropTargetRetirementMetaService>(*meta_, fault),
                                        metaNode_, flat::NodeType::META, "MetaSerde"));
    routing_->routingInfoVersion = flat::RoutingInfoVersion(routing_->routingInfoVersion.toUnderType() + 1);
    fakeMgmtd_->setRoutingInfo(routing_);
    ASSERT_NO_FATAL_FAILURE(startMetaClient(metaClientId_));
  }
  void installCountingStorageService(const std::shared_ptr<TargetRetirementDispatchCount> &count) {
    storageServer_->stopAndJoin();
    storageServer_.reset();
    routing_ = std::make_shared<flat::RoutingInfo>(*routing_);
    ASSERT_NO_FATAL_FAILURE(startServer(storageServerConfig_, storageServer_,
                                        std::make_unique<CountingTargetRetirementStorageService>(
                                            components_->storageOperator, count),
                                        storageNode_, flat::NodeType::STORAGE, "StorageSerde"));
    routing_->routingInfoVersion = flat::RoutingInfoVersion(routing_->routingInfoVersion.toUnderType() + 1);
    fakeMgmtd_->setRoutingInfo(routing_);
  }
  TargetRetirementReplyDrop fault;
};

TEST_F(TestEcTargetRetirementNative, CertificatePrepareWaitsForUnambiguousAcceptanceCommit) {
  using Cut = TargetRetirementAcceptCommitEngine::Cut;
  auto count = std::make_shared<TargetRetirementDispatchCount>();
  ASSERT_NO_FATAL_FAILURE(installCountingStorageService(count));
  for (const auto cut : {Cut::Discard, Cut::LoseReply}) {
    const bool committed = cut == Cut::LoseReply;
    SCOPED_TRACE(committed ? "accepted-lost-reply" : "accepted-discarded");
    auto req = retirement(committed ? 1 : 0);
    ASSERT_OK(req);
    const auto expected = intent(*req);
    auto cutEngine = std::make_shared<TargetRetirementAcceptCommitEngine>(*kv_, expected, cut);
    EcV2Coordinator v2(metaConfig_, mgmtd_, storageClient_);
    ASSERT_OK(v2.checkEnabled());
    auto coordinator = std::make_unique<EcTargetRetirementCoordinator>(metaConfig_, cutEngine, storageClient_, v2);
    ASSERT_OK(coordinator->checkEnabled());
    const auto priorCalls = count->calls.load();
    const auto priorSucceeded = count->succeeded.load();
    ASSERT_ERROR(blockingWait(coordinator->prepare(*req)), TransactionCode::kMaybeCommitted);
    ASSERT_EQ(cutEngine->attempts, 1u);
    ASSERT_EQ(cutEngine->committed, committed ? 1u : 0u);
    ASSERT_EQ(cutEngine->setupErrors, 0u);
    EXPECT_EQ(count->calls.load(), priorCalls);
    EXPECT_EQ(count->succeeded.load(), priorSucceeded);
    auto txn = kv_->createReadWriteTransaction();
    auto targetBytes = blockingWait(txn->get(cutEngine->targetKey));
    auto indexBytes = blockingWait(txn->get(cutEngine->indexKey));
    ASSERT_OK(targetBytes);
    ASSERT_OK(indexBytes);
    ASSERT_EQ(targetBytes->has_value(), committed);
    ASSERT_EQ(indexBytes->has_value(), committed);
    if (committed) {
      EXPECT_EQ(**targetBytes, cutEngine->targetBytes);
      EXPECT_EQ(**indexBytes, cutEngine->indexBytes);
    }
    // No retirement was issued in either ambiguous outcome; data admission
    // is still open on the exact physical target.
    auto target = components_->targetMap.getByTargetId(req->endpoint.placement.target);
    ASSERT_OK(target);
    auto scope = (*target)->storageTarget->ecScopeState();
    ASSERT_OK(scope);
    storage::EcScopeBinding binding{};
    binding.target = scope->second;
    binding.kind = static_cast<uint8_t>(storage::EcGrantScope::ReadPin);
    binding.object.fill(17);
    binding.scope.fill(18);
    binding.owner_uid = user_.uid.toUnderType();
    binding.client_namespace.fill(19);
    ASSERT_OK(scope->first->prepare(binding));
    {
      auto live = scope->first->tryAdmit(binding);
      ASSERT_OK(live);
    }
    coordinator.reset();
    coordinator = std::make_unique<EcTargetRetirementCoordinator>(metaConfig_, kv_, storageClient_, v2);
    ASSERT_OK(coordinator->checkEnabled());
    // Query cannot turn the accepted-but-unsent stage into a Prepare.
    ASSERT_FALSE(blockingWait(coordinator->query(query(*req))));
    EXPECT_EQ(count->calls.load(), priorCalls);
    EXPECT_EQ(count->succeeded.load(), priorSucceeded);
    auto completed = blockingWait(coordinator->prepare(*req));
    ASSERT_OK(completed);
    ASSERT_EQ(completed->stage, EcTargetRetirementStage::Completed);
    EXPECT_EQ(count->calls.load(), priorCalls + 1u);
    EXPECT_EQ(count->succeeded.load(), priorSucceeded + 1u);
    txn = kv_->createReadWriteTransaction();
    auto retained = blockingWait(EcTargetRetirementCatalog::get(*txn, expected));
    ASSERT_OK(retained);
    ASSERT_TRUE(retained->completion);
    EXPECT_EQ(serde::serialize(retained->intent), serde::serialize(expected));
    EXPECT_EQ(retained->completion->request.claims.version, storage::kEcTargetRetirementCertificateVersion);
    EXPECT_EQ(retained->completion->observation.claims.version, storage::kEcTargetRetirementCertificateVersion);
    ASSERT_OK(storage::verifyEcTargetRetirementObservation(
        v2.controlKey(), retained->completion->observation, retained->completion->request));
    ASSERT_ERROR(scope->first->tryAdmit(binding), StatusCode::kTokenStale);
  }
}

TEST_F(TestEcTargetRetirementNative, LostPrepareReplySameIdQueryAndFirstCompletionSurviveRestart) {
  auto req = retirement();
  ASSERT_OK(req);
  auto key = controlKey();
  ASSERT_OK(key);
  metaNetConfig_.set_default_send_retry_times(3);
  ASSERT_NO_FATAL_FAILURE(installDropService());
  auto target = components_->targetMap.getByTargetId(req->endpoint.placement.target);
  ASSERT_OK(target);
  auto scope = (*target)->storageTarget->ecScopeState();
  ASSERT_OK(scope);
  storage::EcScopeBinding binding{};
  binding.target = scope->second;
  binding.kind = static_cast<uint8_t>(storage::EcGrantScope::ReadPin);
  binding.object.fill(7);
  binding.scope.fill(8);
  binding.owner_uid = user_.uid.toUnderType();
  std::copy(std::begin(metaClientId_.uuid.data), std::end(metaClientId_.uuid.data), binding.client_namespace.begin());
  ASSERT_OK(scope->first->prepare(binding));
  {
    auto held = scope->first->tryAdmit(binding);
    ASSERT_OK(held);
    {
      std::lock_guard lock(fault.mutex);
      fault.armed = req->uuid;
    }
    auto lost = blockingWait(metaClient_->prepareEcTargetRetirement(*req));
    ASSERT_TRUE(lost.hasError());
    {
      std::lock_guard lock(fault.mutex);
      ASSERT_EQ(fault.calls, 1);  // one-attempt client, no invisible Prepare retry
      ASSERT_EQ(fault.dropped, 1);
      ASSERT_TRUE(fault.accepted);
      ASSERT_EQ(fault.accepted->stage, EcTargetRetirementStage::Prepared);
    }
    ASSERT_ERROR(scope->first->tryAdmit(binding), StatusCode::kTokenStale);
    auto pending = blockingWait(metaClient_->queryEcTargetRetirement(query(*req)));
    ASSERT_OK(pending);
    ASSERT_EQ(pending->stage, EcTargetRetirementStage::Prepared);
    ASSERT_EQ(pending->completionDigest, storage::EcSha256{});
    auto txn = kv_->createReadWriteTransaction();
    auto absent = blockingWait(EcTargetRetirementCatalog::findCompleted(*txn, req->endpoint, authority_, **key));
    ASSERT_OK(absent);
    ASSERT_FALSE(*absent);
    ASSERT_ERROR(blockingWait(EcTargetRetirementCatalog::requireAssignable(*txn, req->endpoint)), StatusCode::kTokenStale);
  }
  auto completed = blockingWait(metaClient_->queryEcTargetRetirement(query(*req)));
  ASSERT_OK(completed);
  ASSERT_EQ(completed->stage, EcTargetRetirementStage::Completed);
  ASSERT_NE(completed->completionDigest, storage::EcSha256{});
  auto txn = kv_->createReadWriteTransaction();
  auto first = blockingWait(EcTargetRetirementCatalog::get(*txn, intent(*req)));
  ASSERT_OK(first);
  ASSERT_TRUE(first->completion);
  ASSERT_EQ(first->completion->request.claims.version, storage::kEcTargetRetirementCertificateVersion);
  ASSERT_EQ(first->completion->observation.claims.version, storage::kEcTargetRetirementCertificateVersion);
  ASSERT_EQ(first->completion->request.claims.issuedAtSeconds, 0u);
  ASSERT_EQ(first->completion->request.claims.expiresAtSeconds, 0u);
  ASSERT_EQ(first->completion->observation.claims.observedAtSeconds, 0u);
  ASSERT_TRUE(first->completion->observation.claims.durable);
  ASSERT_EQ(first->completion->observation.claims.inflight, 0);
  ASSERT_EQ(first->completion->observation.claims.state, storage::EcTargetRetirementState::LocalDataDrained);
  ASSERT_OK(storage::verifyEcTargetRetirementObservation(**key, first->completion->observation, first->completion->request));
  ASSERT_LT(serde::serialize(*first).size(), EcTargetRetirementCatalog::kMaximumRecordBytes);
  RecordProperty("target_retirement_record_bytes", std::to_string(serde::serialize(*first).size()));
  const EcTargetRetirementRef ref{req->retirementId, completed->completionDigest};
  ASSERT_OK(blockingWait(EcTargetRetirementCatalog::verifyReference(*txn, req->endpoint, authority_, ref, **key)));
  auto badRef = ref;
  badRef.completionDigest[0] ^= 1;
  ASSERT_ERROR(blockingWait(EcTargetRetirementCatalog::verifyReference(*txn, req->endpoint, authority_, badRef, **key)),
               StatusCode::kTokenMismatch);
  ASSERT_OK(blockingWait(EcTargetRetirementCatalog::verifyStoredReference(*txn, req->endpoint, authority_, ref)));
  // A later, independently signed real Query exchange cannot replace the first
  // immutable completion, even though its nonce and authenticated bytes differ.
  auto laterClaims = first->completion->request.claims;
  // Explicit legacy transport can observe the same permanent retirement but
  // cannot replace the certificate exchange already pinned in Meta.
  laterClaims.version = storage::kEcTargetRetirementVersion;
  laterClaims.action = storage::EcTargetRetirementAction::Query;
  laterClaims.nonce = Uuid::random();
  laterClaims.issuedAtSeconds = std::chrono::duration_cast<std::chrono::seconds>(
      std::chrono::system_clock::now().time_since_epoch()).count();
  laterClaims.expiresAtSeconds = laterClaims.issuedAtSeconds + 60;
  auto laterRequest = storage::signEcTargetRetirement(**key, laterClaims, laterClaims.issuedAtSeconds);
  ASSERT_OK(laterRequest);
  storage::client::EcRequestControl control;
  control.transport = storage::client::EcRequestControl::TransportPolicy::TcpOnly;
  control.deadline = SteadyClock::now() + 20_s;
  auto laterObservation = blockingWait(storageClient_->queryEcTargetRetirement(*laterRequest, *key, control));
  ASSERT_OK(laterObservation);
  txn = kv_->createReadWriteTransaction();
  auto retained = blockingWait(EcTargetRetirementCatalog::recordCompletion(
      *txn, intent(*req), *laterRequest, *laterObservation, **key));
  ASSERT_OK(retained);
  ASSERT_EQ(serde::serialize(*first), serde::serialize(*retained));
  ASSERT_OK(blockingWait(txn->commit()));
  const auto targetKey = Serializer::serRawArgs(kv::KeyPrefix::EcTargetRetirement,
                                               req->endpoint.placement.node.toUnderType(),
                                               req->endpoint.placement.chain.toUnderType(),
                                               req->endpoint.placement.target.toUnderType(),
                                               req->endpoint.engineUuid,
                                               req->endpoint.targetIncarnation);
  auto damaged = *first;
  damaged.completion->observation.claims.requestDigest[0] ^= 1;
  const auto damagedBytes = serde::serialize(damaged);
  txn = kv_->createReadWriteTransaction();
  ASSERT_OK(blockingWait(txn->set(targetKey, damagedBytes)));
  ASSERT_OK(blockingWait(txn->commit()));
  txn = kv_->createReadWriteTransaction();
  ASSERT_ERROR(blockingWait(EcTargetRetirementCatalog::verifyStoredReference(*txn, req->endpoint, authority_, ref)),
               StatusCode::kDataCorruption);
  ASSERT_TRUE(blockingWait(EcTargetRetirementCatalog::verifyReference(*txn, req->endpoint, authority_, ref, **key)).hasError());
  ASSERT_TRUE(blockingWait(metaClient_->queryEcTargetRetirement(query(*req))).hasError());
  const auto firstBytes = serde::serialize(*first);
  txn = kv_->createReadWriteTransaction();
  ASSERT_OK(blockingWait(txn->set(targetKey, firstBytes)));
  ASSERT_OK(blockingWait(txn->commit()));
  // Release every borrowed engine handle before the real Storage close/reopen.
  scope = makeError(StatusCode::kIOError);
  target = makeError(StatusCode::kIOError);
  ASSERT_NO_FATAL_FAILURE(reopenStorageKeepingMeta());
  ASSERT_NO_FATAL_FAILURE(restartCoordinator());
  metaConfig_.set_readonly(true);
  auto replay = blockingWait(metaClient_->queryEcTargetRetirement(query(*req)));
  ASSERT_OK(replay);
  ASSERT_TRUE(serde::equals(*completed, *replay));
  metaConfig_.set_readonly(false);
  auto preparedAgain = blockingWait(metaClient_->prepareEcTargetRetirement(*req));
  ASSERT_OK(preparedAgain);
  ASSERT_TRUE(serde::equals(*completed, *preparedAgain));
  txn = kv_->createReadWriteTransaction();
  auto after = blockingWait(EcTargetRetirementCatalog::get(*txn, intent(*req)));
  ASSERT_OK(after);
  ASSERT_EQ(serde::serialize(*first), serde::serialize(*after));
  auto changed = *req;
  changed.retirementId = Uuid::random();
  ASSERT_ERROR(blockingWait(metaClient_->prepareEcTargetRetirement(changed)), StatusCode::kTokenMismatch);
  ASSERT_ERROR(blockingWait(metaClient_->queryEcTargetRetirement(query(changed))), StatusCode::kTokenMismatch);
}

TEST_F(TestEcTargetRetirementNative, LegacyCompletionSurvivesCertificateDefaultAndCoordinatorRestart) {
  metaConfig_.set_ec_target_retirement_legacy_timing(true);
  auto req = retirement();
  auto key = controlKey();
  ASSERT_OK(req);
  ASSERT_OK(key);
  auto completed = blockingWait(metaClient_->prepareEcTargetRetirement(*req));
  ASSERT_OK(completed);
  ASSERT_EQ(completed->stage, EcTargetRetirementStage::Completed);
  auto txn = kv_->createReadWriteTransaction();
  auto first = blockingWait(EcTargetRetirementCatalog::get(*txn, intent(*req)));
  ASSERT_OK(first);
  ASSERT_TRUE(first->completion);
  EXPECT_EQ(first->completion->request.claims.version, storage::kEcTargetRetirementVersion);
  EXPECT_EQ(first->completion->observation.claims.version, storage::kEcTargetRetirementVersion);
  EXPECT_GT(first->completion->request.claims.expiresAtSeconds, first->completion->request.claims.issuedAtSeconds);
  const EcTargetRetirementRef ref{req->retirementId, completed->completionDigest};
  metaConfig_.set_ec_target_retirement_legacy_timing(false);
  ASSERT_NO_FATAL_FAILURE(restartCoordinator());
  auto replay = blockingWait(metaClient_->queryEcTargetRetirement(query(*req)));
  ASSERT_OK(replay);
  EXPECT_EQ(serde::serialize(*replay), serde::serialize(*completed));
  txn = kv_->createReadWriteTransaction();
  auto retained = blockingWait(EcTargetRetirementCatalog::get(*txn, intent(*req)));
  ASSERT_OK(retained);
  EXPECT_EQ(serde::serialize(*retained), serde::serialize(*first));
  ASSERT_OK(blockingWait(EcTargetRetirementCatalog::verifyStoredReference(*txn, req->endpoint, authority_, ref)));
  ASSERT_OK(blockingWait(EcTargetRetirementCatalog::verifyReference(*txn, req->endpoint, authority_, ref, **key)));
  auto fresh = retirement(1);
  ASSERT_OK(fresh);
  ASSERT_OK(blockingWait(metaClient_->prepareEcTargetRetirement(*fresh)));
  txn = kv_->createReadWriteTransaction();
  auto certificate = blockingWait(EcTargetRetirementCatalog::get(*txn, intent(*fresh)));
  ASSERT_OK(certificate);
  ASSERT_TRUE(certificate->completion);
  EXPECT_EQ(certificate->completion->request.claims.version, storage::kEcTargetRetirementCertificateVersion);
  EXPECT_EQ(certificate->completion->observation.claims.version, storage::kEcTargetRetirementCertificateVersion);
  EXPECT_EQ(certificate->completion->request.claims.issuedAtSeconds, 0u);
  EXPECT_EQ(certificate->completion->request.claims.expiresAtSeconds, 0u);
  EXPECT_EQ(certificate->completion->observation.claims.observedAtSeconds, 0u);
}

TEST_F(TestEcTargetRetirementNative, AcceptedButUnsentIntentQueryCannotPrepareAndRootAuthenticationIsMandatory) {
  auto req = retirement();
  ASSERT_OK(req);
  auto changed = *req;
  changed.user = user_;
  ASSERT_ERROR(blockingWait(metaClient_->prepareEcTargetRetirement(changed)), MetaCode::kNoPermission);
  changed = *req;
  changed.user.token = "invalid-root-token";
  ASSERT_TRUE(blockingWait(metaClient_->prepareEcTargetRetirement(changed)).hasError());
  metaConfig_.set_authenticate(false);
  ASSERT_ERROR(blockingWait(metaClient_->prepareEcTargetRetirement(*req)), StatusCode::kAuthenticationFail);
  metaConfig_.set_authenticate(true);
  metaConfig_.set_enable_ec_target_retirement(false);
  ASSERT_ERROR(blockingWait(metaClient_->prepareEcTargetRetirement(*req)), StatusCode::kNotImplemented);
  metaConfig_.set_enable_ec_target_retirement(true);
  auto txn = kv_->createReadWriteTransaction();
  ASSERT_OK(blockingWait(EcTargetRetirementCatalog::requireAssignable(*txn, req->endpoint)));
  ASSERT_ERROR(blockingWait(metaClient_->queryEcTargetRetirement(query(*req))), StatusCode::kTokenStale);
  // Model a real crash boundary: commit only the immutable acceptance, with no
  // Storage command issued. An active Query must not silently turn into Prepare.
  ASSERT_OK(blockingWait(EcTargetRetirementCatalog::prepare(*txn, intent(*req))));
  ASSERT_OK(blockingWait(txn->commit()));
  ASSERT_TRUE(blockingWait(metaClient_->queryEcTargetRetirement(query(*req))).hasError());
  auto target = components_->targetMap.getByTargetId(req->endpoint.placement.target);
  ASSERT_OK(target);
  auto scope = (*target)->storageTarget->ecScopeState();
  ASSERT_OK(scope);
  storage::EcScopeBinding binding{};
  binding.target = scope->second;
  binding.kind = static_cast<uint8_t>(storage::EcGrantScope::ReadPin);
  binding.object.fill(9);
  binding.scope.fill(10);
  binding.owner_uid = user_.uid.toUnderType();
  binding.client_namespace.fill(11);
  ASSERT_OK(scope->first->prepare(binding));
  {
    auto stillServing = scope->first->tryAdmit(binding);
    ASSERT_OK(stillServing);
  }
  // Explicit same-ID Prepare is the only action that resumes the unsent stage.
  auto completed = blockingWait(metaClient_->prepareEcTargetRetirement(*req));
  ASSERT_OK(completed);
  ASSERT_EQ(completed->stage, EcTargetRetirementStage::Completed);
  ASSERT_ERROR(scope->first->tryAdmit(binding), StatusCode::kTokenStale);
}

TEST_F(TestEcTargetRetirementNative, FlatRetirementAfterAllAcksConflictsWithFirstPublishOnly) {
  auto create = request<CreateEcFileV2Req>();
  create.path = PathAt(parent_, "retirement-after-drain");
  create.shardBytes = kShardBytes;
  auto created = blockingWait(metaClient_->createEcFileV2(create));
  ASSERT_OK(created);
  const auto object = created->object.object;
  Mutation original;
  ASSERT_NO_FATAL_FAILURE(prepare(original, object, 0, 611));
  ASSERT_NO_FATAL_FAILURE(writeFragments(original));
  auto published = blockingWait(metaClient_->publishEcMutationV2(original.publish));
  ASSERT_OK(published);
  ASSERT_EQ(published->record.state, EcOperationState::Published);

  Mutation next;
  ASSERT_NO_FATAL_FAILURE(prepare(next, object, published->record.candidate.revision, 613));
  ASSERT_NO_FATAL_FAILURE(writeFragments(next));
  const auto &op = next.begin.operation;
  const EcOwner owner{user_.uid, metaClientId_.uuid};
  EcV2Coordinator coordinator(metaConfig_, mgmtd_, storageClient_);
  ASSERT_OK(coordinator.checkEnabled());
  // Stop just before the final transaction. Obtain the same publication
  // evidence and real endpoint replies used by the public operation.
  auto clocks = blockingWait(coordinator.sampleStageClocks(next.reservation));
  ASSERT_OK(clocks);
  auto issuing = kv_->createReadWriteTransaction();
  ASSERT_OK(blockingWait(EcV2ReservationCatalog::checkIssuanceOpen(
      *issuing, object, storage::EcGrantScope::WriteOperation, op, owner)));
  ASSERT_OK(blockingWait(issuing->commit()));
  auto evidence = blockingWait(coordinator.verifyForPublish(next.reservation, *clocks));
  ASSERT_OK(evidence);
  auto closing = kv_->createReadWriteTransaction();
  auto drain = blockingWait(EcV2DrainCatalog::startPublish(*closing, **evidence, owner, authority_, Uuid::random()));
  ASSERT_OK(drain);
  ASSERT_OK(blockingWait(closing->commit()));
  ASSERT_EQ(drain->identity.endpoints.count, 12u);
  const auto until = SteadyClock::now() + 30_s;
  for (size_t i = 0; i < drain->identity.endpoints.count; ++i) {
    auto ack = blockingWait(coordinator.observeDrain(*drain, i, storage::EcScopeControlAction::Revoke, until));
    ASSERT_OK(ack);
    ASSERT_TRUE(*ack);
    auto recording = kv_->createReadWriteTransaction();
    drain = blockingWait(EcV2DrainCatalog::recordAck(*recording, **ack, coordinator.controlKey()));
    ASSERT_OK(drain);
    ASSERT_TRUE(drain->observations[i]);
    ASSERT_OK(blockingWait(recording->commit()));
  }

  auto retiring = retirement(11);
  ASSERT_OK(retiring);
  ASSERT_EQ(retiring->endpoint, next.reservation.allocations->back().endpoint());
  auto pending = kv_->createReadWriteTransaction();
  auto ready = blockingWait(EcV2DrainCatalog::finishPublish(*pending, object, op, owner, coordinator.controlKey()));
  ASSERT_OK(ready);
  ASSERT_EQ(ready->state, EcOperationState::Published);
  auto other = kv_->createReadWriteTransaction();
  ASSERT_OK(blockingWait(EcTargetRetirementCatalog::prepare(*other, intent(*retiring))));
  ASSERT_OK(blockingWait(other->commit()));
  ASSERT_ERROR(blockingWait(pending->commit()), TransactionCode::kConflict);
  ASSERT_ERROR(blockingWait(metaClient_->publishEcMutationV2(next.publish)), StatusCode::kTokenStale);
  auto cancel = request<CancelEcMutationV2Req>();
  cancel.object = object;
  cancel.operation = op;
  auto aborted = blockingWait(metaClient_->cancelEcMutationV2(cancel));
  ASSERT_OK(aborted);
  ASSERT_EQ(aborted->record.state, EcOperationState::Aborted);
  ASSERT_TRUE(aborted->drain);
  EXPECT_EQ(aborted->drain->acknowledgedEndpoints, 12);
  EXPECT_EQ(aborted->drain->retiredEndpoints, 0);
  auto replay = blockingWait(metaClient_->publishEcMutationV2(original.publish));
  ASSERT_OK(replay);
  EXPECT_TRUE(serde::equals(replay->record, published->record));

  // A fully recorded operation can still be replayed after an endpoint
  // retires. Verify both the drain and the content record without a rewrite.
  auto raw = kv_->createReadWriteTransaction();
  RangeCountingTransaction observed(*raw);
  auto previous = blockingWait(EcV2DrainCatalog::finishPublish(
      observed, object, original.begin.operation, owner, coordinator.controlKey()));
  ASSERT_OK(previous);
  ASSERT_TRUE(serde::equals(*previous, published->record));
  ASSERT_OK(blockingWait(EcV2PublishedCatalog::record(observed, object, original.begin.operation, owner)));
  ASSERT_OK(blockingWait(observed.commit()));
  RecordProperty("flat_replay_sets", observed.sets);
  RecordProperty("flat_replay_set_bytes", observed.setBytes);
  EXPECT_EQ(observed.sets, 0u);
  EXPECT_EQ(observed.clears, 0u);
}

TEST_F(TestEcTargetRetirementNative, FlatReadAndFencedAbortUseOneRetirementButNeverPublish) {
  auto create = request<CreateEcFileV2Req>();
  create.path = PathAt(parent_, "retirement-terminal-union");
  create.shardBytes = kShardBytes;
  auto created = blockingWait(metaClient_->createEcFileV2(create));
  ASSERT_OK(created);
  const auto object = created->object.object;
  Mutation original;
  ASSERT_NO_FATAL_FAILURE(prepare(original, object, 0, 291));
  ASSERT_NO_FATAL_FAILURE(writeFragments(original));
  auto published = blockingWait(metaClient_->publishEcMutationV2(original.publish));
  ASSERT_OK(published);
  ASSERT_TRUE(published->drain);
  ASSERT_EQ(published->drain->acknowledgedEndpoints, 12);
  ASSERT_EQ(published->drain->retiredEndpoints, 0);
  auto read = readRequest(object);
  auto pinned = blockingWait(metaClient_->acquireEcReadV2(read));
  ASSERT_OK(pinned);
  Mutation unfinished;
  ASSERT_NO_FATAL_FAILURE(prepare(unfinished, object, 1, 293));
  ASSERT_NO_FATAL_FAILURE(writeFragments(unfinished));
  auto req = retirement();
  ASSERT_OK(req);
  auto complete = blockingWait(metaClient_->prepareEcTargetRetirement(*req));
  ASSERT_OK(complete);
  ASSERT_EQ(complete->stage, EcTargetRetirementStage::Completed);
  // Every candidate payload was written, but retired admission cannot supply
  // the required fresh publication verification/Seal/scope-ACK proof.
  ASSERT_TRUE(blockingWait(metaClient_->publishEcMutationV2(unfinished.publish)).hasError());
  // The same normal ECVD conflict read used by PreparePublish/issuance is
  // taken before the real Cancel commits T0 and its retirement union. A writer
  // with that stale read version must not commit across the terminal fence.
  auto publishing = kv_->createReadWriteTransaction();
  ASSERT_OK(blockingWait(EcV2ReservationCatalog::checkIssuanceOpen(
      *publishing, object, storage::EcGrantScope::WriteOperation, unfinished.begin.operation,
      EcOwner{user_.uid, metaClientId_.uuid})));
  auto cancel = request<CancelEcMutationV2Req>();
  cancel.object = object;
  cancel.operation = unfinished.begin.operation;
  auto aborted = blockingWait(metaClient_->cancelEcMutationV2(cancel));
  ASSERT_OK(aborted);
  ASSERT_EQ(aborted->record.state, EcOperationState::Aborted);
  ASSERT_TRUE(aborted->drain);
  ASSERT_EQ(aborted->drain->expectedEndpoints, 12);
  ASSERT_EQ(aborted->drain->acknowledgedEndpoints, 11);
  ASSERT_EQ(aborted->drain->retiredEndpoints, 1);
  const auto staleMarker = Serializer::serRawArgs(kv::KeyPrefix::EcTargetRetirementRequest, Uuid::random());
  const std::string staleValue = "stale publication admission";
  ASSERT_OK(blockingWait(publishing->set(staleMarker, staleValue)));
  ASSERT_ERROR(blockingWait(publishing->commit()), TransactionCode::kConflict);
  auto checkStale = kv_->createReadWriteTransaction();
  auto absentMarker = blockingWait(checkStale->get(staleMarker));
  ASSERT_OK(absentMarker);
  ASSERT_FALSE(*absentMarker);
  ASSERT_TRUE(blockingWait(metaClient_->publishEcMutationV2(unfinished.publish)).hasError());
  auto release = request<ReleaseEcReadV2Req>();
  release.object = object;
  release.pin = read.pin;
  auto released = blockingWait(metaClient_->releaseEcReadV2(release));
  ASSERT_OK(released);
  ASSERT_EQ(released->drain.state, EcV2DrainState::ReadReleased);
  ASSERT_EQ(released->drain.expectedEndpoints, 12);
  ASSERT_EQ(released->drain.acknowledgedEndpoints, 11);
  ASSERT_EQ(released->drain.retiredEndpoints, 1);
  ASSERT_NO_FATAL_FAILURE(checkPin(object, read.pin, true));
  auto replay = blockingWait(metaClient_->releaseEcReadV2(release));
  ASSERT_OK(replay);
  ASSERT_TRUE(serde::equals(*released, *replay));
  auto key = controlKey();
  ASSERT_OK(key);
  auto txn = kv_->createReadWriteTransaction();
  const EcOwner owner{user_.uid, metaClientId_.uuid};
  auto drain = blockingWait(EcV2DrainCatalog::get(*txn, object, storage::EcGrantScope::ReadPin, read.pin, owner));
  ASSERT_OK(drain);
  ASSERT_TRUE(*drain);
  ASSERT_EQ((**drain).version, kEcV2RetirementDrainVersion);
  size_t acknowledgements = 0, retired = 0;
  for (size_t i = 0; i != (**drain).identity.endpoints.count; ++i) {
    if ((**drain).observations[i]) {
      ++acknowledgements;
      auto verified = EcVerifiedDrainAck::verify(**key, **drain, i,
                                                 (**drain).observations[i]->request,
                                                 (**drain).observations[i]->ack);
      ASSERT_OK(verified);
    }
    if ((**drain).retirements[i]) {
      ++retired;
      ASSERT_FALSE((**drain).observations[i]);
      ASSERT_EQ((**drain).identity.endpoints.endpoints[i], req->endpoint);
      ASSERT_OK(blockingWait(EcTargetRetirementCatalog::verifyReference(
          *txn, req->endpoint, authority_, *(**drain).retirements[i], **key)));
    }
  }
  ASSERT_EQ(acknowledgements, 11);
  ASSERT_EQ(retired, 1);
  auto history = blockingWait(EcV2GcCatalog::getAllocation(*txn, object, pinned->manifest.fragments[0].identity));
  ASSERT_OK(history);
  ASSERT_EQ(history->active, 0);
  ASSERT_EQ(history->registered, history->released);
}
