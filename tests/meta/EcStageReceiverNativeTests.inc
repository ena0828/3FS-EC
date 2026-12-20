// Included after TestEcV2NativeOwnedMutation. Every successful grant, fragment
// operation and publication below comes from the real Meta/FDB and Storage TCP
// path. Twelve targets share one Storage node in this single-host fixture.
class StageBindCommitEngine final : public kv::IKVEngine {
 public:
  enum class Cut { DiscardCommit, LoseCommitReply, PauseBeforeCommit };
  StageBindCommitEngine(kv::IKVEngine &db, const EcObjectRef &object, const Uuid &operation,
                        std::map<std::string, std::string> expected, Cut cut)
      : db_(db),
        issuance_(ec_v2_lifecycle::issuanceKey(object, storage::EcGrantScope::WriteOperation, operation)),
        drain_(ec_v2_lifecycle::drainKey(object, storage::EcGrantScope::WriteOperation, operation)),
        expected_(std::move(expected)),
        cut_(cut) {}
  std::unique_ptr<kv::IReadOnlyTransaction> createReadonlyTransaction() override {
    return db_.createReadonlyTransaction();
  }
  std::unique_ptr<kv::IReadWriteTransaction> createReadWriteTransaction() override {
    auto raw = db_.createReadWriteTransaction();
    if (!raw || !armed) return raw;
    return std::make_unique<Observer>(*this, std::move(raw));
  }
  const auto &expectedWrites() const { return expected_; }
  std::atomic_bool armed{false};
  std::atomic<size_t> attempts{0}, committed{0}, actualConflicts{0}, resets{0};
  PublicationReadGate paused;

 private:
  class Observer final : public RangeCountingTransaction {
   public:
    Observer(StageBindCommitEngine &engine, std::unique_ptr<kv::IReadWriteTransaction> raw)
        : RangeCountingTransaction(*raw), engine_(engine), raw_(std::move(raw)) {}
    void reset() override {
      RangeCountingTransaction::reset();
      ++engine_.resets;
      readIssuance_ = readDrain_ = false;
      writes_.clear();
      sets = clears = setBytes = maximumValue = 0;
    }
    CoTryTask<std::optional<String>> get(std::string_view key) override {
      readIssuance_ |= key == engine_.issuance_;
      readDrain_ |= key == engine_.drain_;
      co_return co_await RangeCountingTransaction::get(key);
    }
    CoTryTask<void> set(std::string_view key, std::string_view value) override {
      auto expected = engine_.expected_.find(std::string(key));
      if (expected == engine_.expected_.end() || expected->second != value ||
          !writes_.emplace(key).second)
        co_return makeError(StatusCode::kDataCorruption, "unexpected write in exact first Bind transaction");
      co_return co_await RangeCountingTransaction::set(key, value);
    }
    CoTryTask<void> clear(std::string_view) override { co_return makeError(StatusCode::kDataCorruption); }
    CoTryTask<void> setVersionstampedKey(std::string_view, uint32_t, std::string_view) override {
      co_return makeError(StatusCode::kDataCorruption);
    }
    CoTryTask<void> setVersionstampedValue(std::string_view, std::string_view, uint32_t) override {
      co_return makeError(StatusCode::kDataCorruption);
    }
    CoTryTask<void> commit() override {
      if (!sets) co_return co_await RangeCountingTransaction::commit();
      // Match the exact ECVI + ECVO + twelve ECVA keys AND bytes from the
      // original reservation/descriptors. Inspection and unrelated writes
      // cannot consume this fault. No broad prefix-based interception.
      if (!readIssuance_ || !readDrain_ || sets != 14 || writes_.size() != 14 ||
          engine_.expected_.size() != 14 || ++engine_.attempts != 1)
        co_return makeError(StatusCode::kDataCorruption);
      if (engine_.cut_ == Cut::DiscardCommit) co_return makeError(TransactionCode::kMaybeCommitted);
      if (engine_.cut_ == Cut::PauseBeforeCommit) {
        auto &gate = engine_.paused;
        {
          std::lock_guard lock(gate.mutex);
          gate.entered = true;
        }
        gate.changed.notify_one();
        co_await gate.release;
      }
      auto result = co_await RangeCountingTransaction::commit();
      if (!result) {
        if (result.error().code() == TransactionCode::kConflict) ++engine_.actualConflicts;
        co_return makeError(result.error());
      }
      ++engine_.committed;
      if (engine_.cut_ == Cut::LoseCommitReply) co_return makeError(TransactionCode::kMaybeCommitted);
      co_return result;
    }

   private:
    StageBindCommitEngine &engine_;
    std::unique_ptr<kv::IReadWriteTransaction> raw_;
    std::set<std::string> writes_;
    bool readIssuance_ = false, readDrain_ = false;
  };
  kv::IKVEngine &db_;
  const std::string issuance_, drain_;
  const std::map<std::string, std::string> expected_;
  const Cut cut_;
};

class TestEcStageReceiverNative : public TestEcV2NativeOwnedMutation {
 protected:
  std::shared_ptr<StageReceiverTrace> traceStage(const Uuid &operation = Uuid::zero()) {
    auto trace = std::make_shared<StageReceiverTrace>();
    trace->operation = operation;
    std::lock_guard lock(controlFault_.mutex);
    controlFault_.stageReceiver = trace;
    return trace;
  }

  void reserveUnbound(Mutation &mutation, const EcObjectRef &object) {
    ASSERT_NO_FATAL_FAILURE(makeBegin(mutation.begin, object));
    mutation.logical = bytes(kStripeBytes, 701);
    auto encoded = storage::EcCodec::encode(mutation.logical, kShardBytes);
    ASSERT_OK(encoded);
    mutation.shards = std::move(*encoded);
    auto begun = blockingWait(metaClient_->beginEcMutationV2(mutation.begin));
    ASSERT_OK(begun);
    ASSERT_TRUE(begun->reservation);
    ASSERT_FALSE(begun->allocations);
    mutation.reservation = *begun;
    mutation.bind = request<BindEcMutationV2Req>();
    mutation.bind.object = object;
    mutation.bind.operation = mutation.begin.operation;
    for (size_t i = 0; i < mutation.bind.descriptors.size(); ++i) {
      auto descriptor = storage::computeEcIntegrity(begun->record.candidate.fragments[i].identity,
                                                     mutation.shards[i]);
      ASSERT_OK(descriptor);
      mutation.bind.descriptors[i] = *descriptor;
    }
    mutation.publish = request<PublishEcMutationV2Req>();
    mutation.publish.object = object;
    mutation.publish.operation = mutation.begin.operation;
  }

  void checkUnbound(const Mutation &mutation) {
    auto current = blockingWait(metaClient_->getEcOperationV2(lookup(mutation.begin.object, mutation.begin.operation)));
    ASSERT_OK(current);
    EXPECT_FALSE(current->allocations);
    EXPECT_FALSE(current->drain);
    for (const auto &grant : current->grants) EXPECT_FALSE(grant);
    EXPECT_TRUE(ec_v2_lifecycle::same(current->record, mutation.reservation.record));
    EXPECT_TRUE(ec_v2_lifecycle::same(current->reservation, mutation.reservation.reservation));
    ASSERT_NO_FATAL_FAILURE(checkIssuance(mutation.begin.object, mutation.begin.operation, 0));
  }

  void checkGrants(const EcV2MutationRsp &bound, uint16_t version,
                   const std::optional<storage::EcDataWindow> &window = std::nullopt) {
    ASSERT_TRUE(bound.allocations);
    for (const auto &grant : bound.grants) {
      ASSERT_TRUE(grant);
      const auto &claims = grant->claims;
      EXPECT_EQ(claims.version, version);
      EXPECT_EQ(claims.nodeId, storageNode_);
      EXPECT_EQ(claims.scopeId, bound.record.intent.operation);
      if (version == storage::kEcReceiverGrantVersion) {
        ASSERT_TRUE(window);
        EXPECT_EQ(claims.issuedAtSeconds, 0u);
        EXPECT_EQ(claims.expiresAtSeconds, 0u);
        EXPECT_EQ(claims.receiver, *window);
        EXPECT_FALSE(claims.receiver.runtime.is_nil());
        EXPECT_GT(claims.receiver.expiresBootMicros, claims.receiver.issuedBootMicros);
      } else {
        EXPECT_EQ(claims.receiver, storage::EcDataWindow{});
        EXPECT_GT(claims.expiresAtSeconds, claims.issuedAtSeconds);
        EXPECT_GT(claims.issuedAtSeconds, 0u);
      }
    }
  }

  void bindEngine(std::shared_ptr<StageBindCommitEngine> &engine, const Mutation &mutation,
                  StageBindCommitEngine::Cut cut) {
    ASSERT_TRUE(mutation.reservation.reservation);
    const auto &record = mutation.reservation.record;
    const auto &reservation = *mutation.reservation.reservation;
    EcV2OperationBinding binding;
    binding.intent = record.intent;
    binding.owner = record.owner;
    binding.generation = record.candidate.generation;
    binding.revision = record.candidate.revision;
    binding.operationEndpoints = reservation.operationEndpoints;
    std::map<std::string, std::string> expected;
    for (size_t i = 0; i < binding.allocations.size(); ++i) {
      auto &allocation = binding.allocations[i];
      allocation.object = mutation.begin.object;
      allocation.fragment = record.candidate.fragments[i];
      allocation.fragment.integrity = mutation.bind.descriptors[i];
      allocation.engineUuid = reservation.candidates[i].endpoint.engineUuid;
      allocation.targetIncarnation = reservation.candidates[i].endpoint.targetIncarnation;
      allocation.writer = reservation.candidates[i].writer;
      auto chunk = allocation.fragment.identity.chunkId();
      ASSERT_OK(chunk);
      std::string key(kv::toStr(kv::KeyPrefix::EcV2Allocation));
      key.append(chunk->data());
      ASSERT_TRUE(expected.emplace(key, serde::serialize(allocation)).second);
    }
    ASSERT_TRUE(expected.emplace(idKey(kv::KeyPrefix::EcV2Operation, mutation.begin.object,
                                      mutation.begin.operation), serde::serialize(binding)).second);
    ec_v2_lifecycle::IssuanceSequence issuance;
    issuance.sequence = 1;
    ASSERT_TRUE(expected.emplace(ec_v2_lifecycle::issuanceKey(mutation.begin.object,
                                 storage::EcGrantScope::WriteOperation, mutation.begin.operation),
                                 serde::serialize(issuance)).second);
    ASSERT_EQ(expected.size(), 14u);
    engine = std::make_shared<StageBindCommitEngine>(*kv_, mutation.begin.object, mutation.begin.operation,
                                                    std::move(expected), cut);
  }

  void checkBindWrites(const StageBindCommitEngine &engine, bool committed) {
    auto tx = kv_->createReadWriteTransaction();
    ASSERT_TRUE(tx);
    for (const auto &[key, expected] : engine.expectedWrites()) {
      auto actual = blockingWait(tx->get(key));
      ASSERT_OK(actual);
      ASSERT_EQ(actual->has_value(), committed);
      if (committed) EXPECT_EQ(**actual, expected);
    }
  }

  void uncertainBind(StageBindCommitEngine::Cut cut);
};

TEST_F(TestEcStageReceiverNative, FlatWriteAndPublishSampleOncePerParticipatingNode) {
  ASSERT_FALSE(metaConfig_.ec_v2_stage_legacy_timing());
  EcObjectRef object;
  ASSERT_NO_FATAL_FAILURE(createFile(object, "receiver-stage-write"));
  auto trace = traceStage();
  Mutation mutation;
  ASSERT_NO_FATAL_FAILURE(prepare(mutation, object, 0, 907));
  {
    std::lock_guard lock(controlFault_.mutex);
    ASSERT_EQ(trace->calls, (std::map<storage::NodeId, size_t>{{storageNode_, 1}}));
    ASSERT_EQ(trace->samples.size(), 1u);
    ASSERT_NO_FATAL_FAILURE(checkGrants(mutation.reservation, storage::kEcReceiverGrantVersion,
                                        trace->samples.front().window));
    trace->operation = mutation.begin.operation;
  }
  ASSERT_NO_FATAL_FAILURE(writeFragments(mutation));
  {
    std::lock_guard lock(controlFault_.mutex);
    EXPECT_EQ(trace->receiver, (std::array<size_t, 6>{0, 12, 12, 0, 0, 12}));
    EXPECT_EQ(trace->legacy, (std::array<size_t, 6>{}));
    EXPECT_EQ(trace->unexpected, (std::array<size_t, 6>{}));
  }
  auto published = blockingWait(metaClient_->publishEcMutationV2(mutation.publish));
  ASSERT_OK(published);
  EXPECT_EQ(published->record.state, EcOperationState::Published);
  EXPECT_EQ(published->record.intent.operation, mutation.begin.operation);
  ASSERT_TRUE(published->drain);
  EXPECT_EQ(published->drain->acknowledgedEndpoints, 12u);
  {
    std::lock_guard lock(controlFault_.mutex);
    EXPECT_EQ(trace->calls, (std::map<storage::NodeId, size_t>{{storageNode_, 2}}));
    ASSERT_EQ(trace->samples.size(), 2u);
    EXPECT_NE(trace->samples.front().request.nonce, trace->samples.back().request.nonce);
    EXPECT_EQ(trace->samples.front().window.runtime, trace->samples.back().window.runtime);
    EXPECT_EQ(trace->receiver, (std::array<size_t, 6>{12, 12, 12, 0, 0, 24}));
    EXPECT_EQ(trace->legacy, (std::array<size_t, 6>{}));
    EXPECT_EQ(trace->unexpected, (std::array<size_t, 6>{}));
    controlFault_.stageReceiver.reset();
  }
  // Independent public ReadPin access after publication, including both parity
  // fragments. This does not substitute for the publication verifier's reads.
  auto pinRequest = readRequest(object);
  auto pinned = blockingWait(metaClient_->acquireEcReadV2(pinRequest));
  ASSERT_OK(pinned);
  EXPECT_EQ(pinned->contentSha256, mutation.begin.contentSha256);
  for (size_t i = 0; i < 12; ++i) {
    auto block = readOne(*pinned, i);
    ASSERT_OK(block);
    EXPECT_EQ(block->payload.data, mutation.shards[i]);
  }
  auto release = request<ReleaseEcReadV2Req>();
  release.object = object;
  release.pin = pinRequest.pin;
  ASSERT_OK(blockingWait(metaClient_->releaseEcReadV2(release)));
  RecordProperty("receiver_stage", "real flat Bind/write/Publish; 12 targets on one node; one sample per issuance");
}

TEST_F(TestEcStageReceiverNative, FailedSamplingDoesNotCommitBindOrFallBackAndSameOperationRecovers) {
  ASSERT_FALSE(metaConfig_.ec_v2_stage_legacy_timing());
  EcObjectRef object;
  ASSERT_NO_FATAL_FAILURE(createFile(object, "receiver-stage-refusal"));
  Mutation mutation;
  ASSERT_NO_FATAL_FAILURE(reserveUnbound(mutation, object));
  auto trace = traceStage(mutation.begin.operation);
  {
    std::lock_guard lock(controlFault_.mutex);
    trace->refuse = StatusCode::kNotImplemented;
  }
  ASSERT_ERROR(blockingWait(metaClient_->bindEcMutationV2(mutation.bind)), StatusCode::kNotImplemented);
  ASSERT_NO_FATAL_FAILURE(checkUnbound(mutation));
  {
    std::lock_guard lock(controlFault_.mutex);
    EXPECT_EQ(trace->calls, (std::map<storage::NodeId, size_t>{{storageNode_, 1}}));
    EXPECT_TRUE(trace->samples.empty());
    EXPECT_EQ(trace->receiver, (std::array<size_t, 6>{}));
    EXPECT_EQ(trace->legacy, (std::array<size_t, 6>{}));
    EXPECT_EQ(trace->unexpected, (std::array<size_t, 6>{}));
    trace->refuse.reset();
    trace->refuseResult = StatusCode::kIOError;
  }
  // A delivered RPC with an explicit failed sample is equally non-authorizing.
  // Never throw from the service hook: the real Serde dispatcher treats an
  // uncaught service exception as fatal, rather than an ordinary RPC error.
  ASSERT_ERROR(blockingWait(metaClient_->bindEcMutationV2(mutation.bind)), StatusCode::kIOError);
  ASSERT_NO_FATAL_FAILURE(checkUnbound(mutation));
  size_t failedCalls = 0;
  {
    std::lock_guard lock(controlFault_.mutex);
    ASSERT_EQ(trace->calls, (std::map<storage::NodeId, size_t>{{storageNode_, 2}}));
    failedCalls = trace->calls.at(storageNode_);
    EXPECT_TRUE(trace->samples.empty());
    EXPECT_EQ(trace->receiver, (std::array<size_t, 6>{}));
    EXPECT_EQ(trace->legacy, (std::array<size_t, 6>{}));
    EXPECT_EQ(trace->unexpected, (std::array<size_t, 6>{}));
    trace->refuseResult.reset();
  }
  // The failed issuance committed no Bind. Reuse the original request UUID,
  // operation, reserved allocation IDs and descriptor bytes.
  auto bound = blockingWait(metaClient_->bindEcMutationV2(mutation.bind));
  ASSERT_OK(bound);
  EXPECT_EQ(bound->record.intent.operation, mutation.begin.operation);
  ASSERT_TRUE(bound->reservation);
  ASSERT_TRUE(mutation.reservation.reservation);
  EXPECT_TRUE(ec_v2_lifecycle::same(bound->reservation->candidates, mutation.reservation.reservation->candidates));
  {
    std::lock_guard lock(controlFault_.mutex);
    EXPECT_EQ(trace->calls, (std::map<storage::NodeId, size_t>{{storageNode_, failedCalls + 1}}));
    ASSERT_EQ(trace->samples.size(), 1u);
    ASSERT_NO_FATAL_FAILURE(checkGrants(*bound, storage::kEcReceiverGrantVersion, trace->samples.front().window));
  }
  mutation.reservation = std::move(*bound);
  ASSERT_NO_FATAL_FAILURE(checkIssuance(object, mutation.begin.operation, 1));
  ASSERT_NO_FATAL_FAILURE(writeFragments(mutation));
  auto published = blockingWait(metaClient_->publishEcMutationV2(mutation.publish));
  ASSERT_OK(published);
  EXPECT_EQ(published->record.state, EcOperationState::Published);
  EXPECT_EQ(published->record.intent.operation, mutation.begin.operation);
  ASSERT_NO_FATAL_FAILURE(checkIssuance(object, mutation.begin.operation, 2));
  {
    std::lock_guard lock(controlFault_.mutex);
    EXPECT_EQ(trace->calls, (std::map<storage::NodeId, size_t>{{storageNode_, failedCalls + 2}}));
    EXPECT_EQ(trace->samples.size(), 2u);
    EXPECT_EQ(trace->receiver, (std::array<size_t, 6>{12, 12, 12, 0, 0, 24}));
    EXPECT_EQ(trace->legacy, (std::array<size_t, 6>{}));
    EXPECT_EQ(trace->unexpected, (std::array<size_t, 6>{}));
  }
}

TEST_F(TestEcStageReceiverNative, ExplicitLegacyWriteAndPublishDoNotRequestReceiverSamples) {
  metaConfig_.set_ec_v2_stage_legacy_timing(true);
  ASSERT_NO_FATAL_FAILURE(restartCoordinator());
  EcObjectRef object;
  ASSERT_NO_FATAL_FAILURE(createFile(object, "legacy-stage-explicit"));
  auto trace = traceStage();
  {
    std::lock_guard lock(controlFault_.mutex);
    trace->refuse = StatusCode::kNotImplemented;
  }
  Mutation mutation;
  ASSERT_NO_FATAL_FAILURE(prepare(mutation, object, 0, 911));
  ASSERT_NO_FATAL_FAILURE(checkGrants(mutation.reservation, storage::kEcGrantVersionV2));
  {
    std::lock_guard lock(controlFault_.mutex);
    EXPECT_TRUE(trace->calls.empty());
    EXPECT_TRUE(trace->samples.empty());
    trace->operation = mutation.begin.operation;
  }
  ASSERT_NO_FATAL_FAILURE(writeFragments(mutation));
  auto published = blockingWait(metaClient_->publishEcMutationV2(mutation.publish));
  ASSERT_OK(published);
  EXPECT_EQ(published->record.state, EcOperationState::Published);
  EXPECT_EQ(published->record.intent.operation, mutation.begin.operation);
  {
    std::lock_guard lock(controlFault_.mutex);
    EXPECT_TRUE(trace->calls.empty());
    EXPECT_TRUE(trace->samples.empty());
    EXPECT_EQ(trace->receiver, (std::array<size_t, 6>{}));
    EXPECT_EQ(trace->legacy, (std::array<size_t, 6>{12, 12, 12, 0, 0, 24}));
    EXPECT_EQ(trace->unexpected, (std::array<size_t, 6>{}));
  }
}

TEST_F(TestEcStageReceiverNative, SampledButUncommittedBindReturnsNoGrantAndSameOperationResamples) {
  uncertainBind(StageBindCommitEngine::Cut::DiscardCommit);
}

TEST_F(TestEcStageReceiverNative, CommittedBindWithLostReplyReturnsNoGrantAndSameOperationResamples) {
  uncertainBind(StageBindCommitEngine::Cut::LoseCommitReply);
}

void TestEcStageReceiverNative::uncertainBind(StageBindCommitEngine::Cut cut) {
  ASSERT_FALSE(metaConfig_.ec_v2_stage_legacy_timing());
  EcObjectRef object;
  ASSERT_NO_FATAL_FAILURE(createFile(object, "receiver-stage-uncertain-bind"));
  Mutation mutation;
  ASSERT_NO_FATAL_FAILURE(reserveUnbound(mutation, object));
  auto trace = traceStage(mutation.begin.operation);
  const auto retries = metaConfig_.retry_transaction().max_retry_count();
  metaConfig_.retry_transaction().set_max_retry_count(0);
  auto restore = folly::makeGuard([&] { metaConfig_.retry_transaction().set_max_retry_count(retries); });
  std::shared_ptr<StageBindCommitEngine> engine;
  ASSERT_NO_FATAL_FAILURE(bindEngine(engine, mutation, cut));
  auto peer = std::make_unique<MetaOperator>(metaConfig_, flat::NodeId{63}, engine, mgmtd_, storageClient_, nullptr);
  ASSERT_OK(blockingWait(peer->init(std::nullopt)));
  auto stop = folly::makeGuard([&] {
    engine->armed = false;
    peer->beforeStop();
    peer->afterStop();
  });
  engine->armed = true;
  // Suppress OperationDriver's normal MaybeCommitted retry for this explicit
  // failure observation. A failed Result contains no mutation/grant response.
  ASSERT_ERROR(blockingWait(peer->bindEcMutationV2(mutation.bind)), TransactionCode::kMaybeCommitted);
  engine->armed = false;
  const size_t committed = cut == StageBindCommitEngine::Cut::LoseCommitReply ? 1 : 0;
  EXPECT_EQ(engine->attempts, 1u);
  EXPECT_EQ(engine->committed, committed);
  EXPECT_EQ(engine->actualConflicts, 0u);
  EXPECT_EQ(engine->resets, 0u);
  ASSERT_NO_FATAL_FAILURE(checkBindWrites(*engine, committed != 0));
  ASSERT_NO_FATAL_FAILURE(checkIssuance(object, mutation.begin.operation, committed));
  auto after = blockingWait(metaClient_->getEcOperationV2(lookup(object, mutation.begin.operation)));
  ASSERT_OK(after);
  EXPECT_EQ(after->allocations.has_value(), committed != 0);
  EXPECT_FALSE(after->drain);
  EXPECT_TRUE(ec_v2_lifecycle::same(after->record, mutation.reservation.record));
  EXPECT_TRUE(ec_v2_lifecycle::same(after->reservation, mutation.reservation.reservation));
  for (const auto &grant : after->grants) EXPECT_FALSE(grant);
  {
    std::lock_guard lock(controlFault_.mutex);
    EXPECT_EQ(trace->calls, (std::map<storage::NodeId, size_t>{{storageNode_, 1}}));
    ASSERT_EQ(trace->samples.size(), 1u);
    EXPECT_EQ(trace->receiver, (std::array<size_t, 6>{}));
    EXPECT_EQ(trace->legacy, (std::array<size_t, 6>{}));
    EXPECT_EQ(trace->unexpected, (std::array<size_t, 6>{}));
  }
  // A fresh invocation uses the same request UUID, operation, candidates and
  // descriptors, but obtains a NEW node sample. A durable lost-reply issuance
  // is not rolled back or silently reused: the successful retry increments it.
  auto retry = blockingWait(metaClient_->bindEcMutationV2(mutation.bind));
  ASSERT_OK(retry);
  EXPECT_TRUE(ec_v2_lifecycle::same(retry->record, mutation.reservation.record));
  EXPECT_TRUE(ec_v2_lifecycle::same(retry->reservation, mutation.reservation.reservation));
  if (committed) EXPECT_TRUE(ec_v2_lifecycle::same(retry->allocations, after->allocations));
  ASSERT_NO_FATAL_FAILURE(checkIssuance(object, mutation.begin.operation, committed + 1));
  {
    std::lock_guard lock(controlFault_.mutex);
    EXPECT_EQ(trace->calls, (std::map<storage::NodeId, size_t>{{storageNode_, 2}}));
    ASSERT_EQ(trace->samples.size(), 2u);
    EXPECT_NE(trace->samples.front().request.nonce, trace->samples.back().request.nonce);
    EXPECT_EQ(trace->samples.front().window.runtime, trace->samples.back().window.runtime);
    ASSERT_NO_FATAL_FAILURE(checkGrants(*retry, storage::kEcReceiverGrantVersion, trace->samples.back().window));
  }
  mutation.reservation = std::move(*retry);
  ASSERT_NO_FATAL_FAILURE(writeFragments(mutation));
  auto published = blockingWait(metaClient_->publishEcMutationV2(mutation.publish));
  ASSERT_OK(published);
  EXPECT_EQ(published->record.state, EcOperationState::Published);
  EXPECT_EQ(published->record.intent.operation, mutation.begin.operation);
  ASSERT_NO_FATAL_FAILURE(checkIssuance(object, mutation.begin.operation, committed + 2));
  {
    std::lock_guard lock(controlFault_.mutex);
    EXPECT_EQ(trace->calls, (std::map<storage::NodeId, size_t>{{storageNode_, 3}}));
    EXPECT_EQ(trace->samples.size(), 3u);
    EXPECT_EQ(trace->receiver, (std::array<size_t, 6>{12, 12, 12, 0, 0, 24}));
    EXPECT_EQ(trace->legacy, (std::array<size_t, 6>{}));
    EXPECT_EQ(trace->unexpected, (std::array<size_t, 6>{}));
  }
  RecordProperty("bind_commit_cut", committed ? "real FDB commit then injected lost reply" :
                                                 "injected uncertain result without FDB commit");
}

TEST_F(TestEcStageReceiverNative, SampledBindConflictsWithActualClosingAndAutomaticRetryIssuesNoGrant) {
  ASSERT_FALSE(metaConfig_.ec_v2_stage_legacy_timing());
  EcObjectRef object;
  ASSERT_NO_FATAL_FAILURE(createFile(object, "receiver-stage-closing-bind"));
  Mutation mutation;
  ASSERT_NO_FATAL_FAILURE(reserveUnbound(mutation, object));
  auto trace = traceStage(mutation.begin.operation);
  const auto retries = metaConfig_.retry_transaction().max_retry_count();
  metaConfig_.retry_transaction().set_max_retry_count(2);
  auto restore = folly::makeGuard([&] { metaConfig_.retry_transaction().set_max_retry_count(retries); });
  std::shared_ptr<StageBindCommitEngine> engine;
  ASSERT_NO_FATAL_FAILURE(bindEngine(engine, mutation, StageBindCommitEngine::Cut::PauseBeforeCommit));
  auto peer = std::make_unique<MetaOperator>(metaConfig_, flat::NodeId{63}, engine, mgmtd_, storageClient_, nullptr);
  ASSERT_OK(blockingWait(peer->init(std::nullopt)));
  auto stop = folly::makeGuard([&] {
    engine->armed = false;
    peer->beforeStop();
    peer->afterStop();
  });
  engine->armed = true;
  auto pending = std::async(std::launch::async, [&] { return blockingWait(peer->bindEcMutationV2(mutation.bind)); });
  // Declared after future: even a fatal assertion releases the gate BEFORE
  // future destruction joins the real operation, then peer shutdown follows.
  auto unblock = folly::makeGuard([&] { engine->paused.release.post(); });
  ASSERT_TRUE(engine->paused.waitForRead());
  {
    std::lock_guard lock(controlFault_.mutex);
    EXPECT_EQ(trace->calls, (std::map<storage::NodeId, size_t>{{storageNode_, 1}}));
    ASSERT_EQ(trace->samples.size(), 1u);
  }
  ASSERT_NO_FATAL_FAILURE(checkBindWrites(*engine, false));
  const EcOwner owner{user_.uid, metaClientId_.uuid};
  {
    auto tx = kv_->createReadWriteTransaction();
    ASSERT_TRUE(tx);
    auto closing = blockingWait(EcV2DrainCatalog::startCancel(
        *tx, object, mutation.begin.operation, owner, authority_, Uuid::random()));
    ASSERT_OK(closing);
    EXPECT_EQ(closing->state, EcV2DrainState::Closing);
    ASSERT_OK(blockingWait(tx->commit()));
  }
  engine->paused.release.post();
  unblock.dismiss();
  ASSERT_EQ(pending.wait_for(std::chrono::seconds(10)), std::future_status::ready);
  // The actual FDB conflict is retried inside OperationDriver. Its next read
  // sees Closing and returns TokenStale before another issuance or commit.
  ASSERT_ERROR(pending.get(), StatusCode::kTokenStale);
  engine->armed = false;
  EXPECT_EQ(engine->attempts, 1u);
  EXPECT_EQ(engine->actualConflicts, 1u);
  EXPECT_EQ(engine->resets, 1u);
  EXPECT_EQ(engine->committed, 0u);
  ASSERT_NO_FATAL_FAILURE(checkBindWrites(*engine, false));
  ASSERT_NO_FATAL_FAILURE(checkIssuance(object, mutation.begin.operation, 0));
  auto after = blockingWait(metaClient_->getEcOperationV2(lookup(object, mutation.begin.operation)));
  ASSERT_OK(after);
  EXPECT_FALSE(after->allocations);
  ASSERT_TRUE(after->drain);
  EXPECT_EQ(after->drain->state, EcV2DrainState::Closing);
  EXPECT_TRUE(ec_v2_lifecycle::same(after->record, mutation.reservation.record));
  EXPECT_TRUE(ec_v2_lifecycle::same(after->reservation, mutation.reservation.reservation));
  for (const auto &grant : after->grants) EXPECT_FALSE(grant);
  // The already-observed T0 also prevents a separate invocation from sampling
  // or reviving this operation. Finish cancellation with the real coordinator.
  ASSERT_ERROR(blockingWait(metaClient_->bindEcMutationV2(mutation.bind)), StatusCode::kTokenStale);
  auto cancel = request<CancelEcMutationV2Req>();
  cancel.object = object;
  cancel.operation = mutation.begin.operation;
  auto terminal = blockingWait(metaClient_->cancelEcMutationV2(cancel));
  ASSERT_OK(terminal);
  EXPECT_EQ(terminal->record.state, EcOperationState::Aborted);
  EXPECT_EQ(terminal->record.intent.operation, mutation.begin.operation);
  EXPECT_FALSE(terminal->allocations);
  ASSERT_NO_FATAL_FAILURE(checkIssuance(object, mutation.begin.operation, 0));
  {
    std::lock_guard lock(controlFault_.mutex);
    EXPECT_EQ(trace->calls, (std::map<storage::NodeId, size_t>{{storageNode_, 1}}));
    EXPECT_EQ(trace->samples.size(), 1u);
    EXPECT_EQ(trace->receiver, (std::array<size_t, 6>{}));
    EXPECT_EQ(trace->legacy, (std::array<size_t, 6>{}));
    EXPECT_EQ(trace->unexpected, (std::array<size_t, 6>{}));
  }
  RecordProperty("bind_closing", "real FDB conflict; one automatic transaction reset; Closing rejects before grant");
}
