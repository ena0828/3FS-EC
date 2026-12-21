// Included after the real-FDB/real-TCP fixtures and RangeCountingTransaction.
// The fault engine delegates all reads, writes and conflicts to the private
// FDB. It changes only the reported outcome of one precisely identified commit.
Result<storage::EcReadReceiverChallenge> nativeReceiverChallenge(storage::client::StorageClient &client,
                                                                 const AcquireEcReadBoundV2Rsp &described,
                                                                 size_t index,
                                                                 storage::client::EcRequestControl control) {
  auto binding = ecReadPinBindingAt(described.descriptor, index);
  RETURN_ON_ERROR(binding);
  storage::EcReadPinChallengeReq req;
  req.binding = *binding;
  req.vChainId = {described.descriptor.manifest.fragments[index].placement.chain, storage::ChainVer{1}};
  req.requestedLifetimeMicros = described.maxLifetimeMicros;
  auto result = blockingWait(client.challengeEcReadPinControlled(req, control));
  RETURN_ON_ERROR(result);
  RETURN_ON_ERROR(storage::validateEcReadReceiverChallengeBinding(*result, *binding, described.maxLifetimeMicros));
  return *result;
}

void nativeReceiverSelect(auto &req,
                          const AcquireEcReadBoundV2Rsp &described,
                          size_t index,
                          const storage::EcReadReceiverChallenge &challenge) {
  ASSERT_LT(index, req.challenges.size());
  auto digest = digestEcReceiverReadDescriptor(described.descriptor);
  ASSERT_OK(digest);
  req.phase = EcReceiverReadPhase::Authorize;
  req.descriptorDigest = *digest;
  req.challenges = {};
  req.challenges[index] = challenge;
}

void nativeReceiverCheckSelection(const AcquireEcReadBoundV2Rsp &approved,
                                  const AcquireEcReadBoundV2Rsp &described,
                                  size_t index,
                                  const storage::EcReadReceiverChallenge &challenge) {
  EXPECT_EQ(serde::serialize(approved.descriptor), serde::serialize(described.descriptor));
  for (size_t i = 0; i < approved.grants.size(); ++i) EXPECT_EQ(approved.grants[i].has_value(), i == index);
  ASSERT_TRUE(approved.grants[index]);
  // Approval must return the original receiver's deadline and nonce, not mint
  // a new lifetime even when this is a retry after an uncertain Meta commit.
  EXPECT_EQ(storage::ec_receiver_read_detail::Codec::encode(approved.grants[index]->challenge),
            storage::ec_receiver_read_detail::Codec::encode(challenge));
}

Result<storage::EcReadBlockResultV2> nativeReceiverRead(storage::client::StorageClient &client,
                                                        const AcquireEcReadBoundV2Rsp &approved,
                                                        size_t index,
                                                        storage::client::EcRequestControl control) {
  if (index >= approved.grants.size() || !approved.grants[index]) return makeError(StatusCode::kInvalidArg);
  const auto &fragment = approved.descriptor.manifest.fragments[index];
  storage::EcReadBlockBoundV2Req req;
  req.request.identity = fragment.identity;
  req.request.operationId = fragment.operation;
  req.request.vChainId = {fragment.placement.chain, storage::ChainVer{1}};
  req.request.targetId = fragment.placement.target;
  req.request.integrity = fragment.integrity;
  req.grant = *approved.grants[index];
  auto result = blockingWait(client.readEcBlockBoundV2Controlled(req, control));
  RETURN_ON_ERROR(result);
  auto binding = ecReadPinBindingAt(approved.descriptor, index);
  RETURN_ON_ERROR(binding);
  RETURN_ON_ERROR(storage::validateEcReceiverReadBlock(*result, req.request, req.blockIndex, *binding));
  return *result;
}

class TestEcReceiverReadNative : public TestEcV2NativeLifecycle {
 protected:
  void published(Mutation &mutation, const char *name, uint32_t seed) {
    auto create = request<CreateEcFileV2Req>();
    create.path = PathAt(parent_, name);
    create.shardBytes = kShardBytes;
    auto created = blockingWait(metaClient_->createEcFileV2(create));
    ASSERT_OK(created);
    ASSERT_NO_FATAL_FAILURE(prepare(mutation, created->object.object, 0, seed));
    ASSERT_NO_FATAL_FAILURE(writeFragments(mutation));
    ASSERT_OK(blockingWait(metaClient_->publishEcMutationV2(mutation.publish)));
  }
  AcquireEcReadBoundV2Req describeRequest(const EcObjectRef &object) const {
    auto req = request<AcquireEcReadBoundV2Req>();
    req.object = object;
    req.pin = Uuid::random();
    return req;
  }
};

TEST_F(TestEcReceiverReadNative, RealSubsetApprovalRetainsHistoricalPinAndCannotCreateAnotherPin) {
  Mutation first;
  ASSERT_NO_FATAL_FAILURE(published(first, "receiver-flat-history", 101));
  auto acquire = describeRequest(first.begin.object);
  auto described = blockingWait(metaClient_->acquireEcReadBoundV2(acquire, control()));
  ASSERT_OK(described);
  EXPECT_EQ(described->descriptor.origin, storage::EcReadOrigin::FlatPin);
  EXPECT_EQ(described->descriptor.manifest.revision, 1u);
  for (const auto &grant : described->grants) EXPECT_FALSE(grant);
  auto challenge = nativeReceiverChallenge(*storageClient_, *described, 0, control());
  ASSERT_OK(challenge);
  ASSERT_NO_FATAL_FAILURE(nativeReceiverSelect(acquire, *described, 0, *challenge));
  auto approved = blockingWait(metaClient_->acquireEcReadBoundV2(acquire, control()));
  ASSERT_OK(approved);
  ASSERT_NO_FATAL_FAILURE(nativeReceiverCheckSelection(*approved, *described, 0, *challenge));
  auto read = nativeReceiverRead(*storageClient_, *approved, 0, control());
  ASSERT_OK(read);
  EXPECT_EQ(read->payload.data, first.shards[0]);

  Mutation second;
  ASSERT_NO_FATAL_FAILURE(prepare(second, first.begin.object, 1, 102));
  ASSERT_NO_FATAL_FAILURE(writeFragments(second));
  auto publishedSecond = blockingWait(metaClient_->publishEcMutationV2(second.publish));
  ASSERT_OK(publishedSecond);
  auto current = blockingWait(metaClient_->acquireEcReadBoundV2(describeRequest(first.begin.object), control()));
  ASSERT_OK(current);
  ASSERT_EQ(current->descriptor.manifest.revision, 2u);
  auto historical = blockingWait(metaClient_->acquireEcReadBoundV2(acquire, control()));
  ASSERT_OK(historical);
  ASSERT_NO_FATAL_FAILURE(nativeReceiverCheckSelection(*historical, *described, 0, *challenge));
  read = nativeReceiverRead(*storageClient_, *historical, 0, control());
  ASSERT_OK(read);
  EXPECT_EQ(read->payload.data, first.shards[0]);
  EXPECT_NE(read->payload.data, second.shards[0]);

  auto unknown = acquire;
  unknown.uuid = Uuid::random();
  unknown.pin = Uuid::random();
  ASSERT_ERROR(blockingWait(metaClient_->acquireEcReadBoundV2(unknown, control())), StatusCode::kKVStoreNotFound);
  auto tx = kv_->createReadWriteTransaction();
  ASSERT_TRUE(tx);
  ASSERT_ERROR(blockingWait(EcCatalog::getPin(*tx, unknown.object, unknown.pin)), StatusCode::kKVStoreNotFound);
  ASSERT_NO_FATAL_FAILURE(checkPin(acquire.object, acquire.pin, false));
}

TEST_F(TestEcReceiverReadNative, ApprovalRechecksFlatPermissionsAndReleaseRejectsRetainedAuthority) {
  meta_->start(loader_);
  Mutation first;
  ASSERT_NO_FATAL_FAILURE(published(first, "receiver-flat-permissions", 103));
  auto acquire = describeRequest(first.begin.object);
  auto described = blockingWait(metaClient_->acquireEcReadBoundV2(acquire, control()));
  ASSERT_OK(described);
  auto challenge = nativeReceiverChallenge(*storageClient_, *described, 1, control());
  ASSERT_OK(challenge);
  ASSERT_NO_FATAL_FAILURE(nativeReceiverSelect(acquire, *described, 1, *challenge));
  ASSERT_OK(blockingWait(
      metaClient_->setPermission(user_, acquire.object.inode, std::nullopt, false, {}, {}, Permission{0000})));
  ASSERT_ERROR(blockingWait(metaClient_->acquireEcReadBoundV2(acquire, control())), MetaCode::kNoPermission);
  ASSERT_NO_FATAL_FAILURE(checkPin(acquire.object, acquire.pin, false));
  ASSERT_OK(blockingWait(
      metaClient_->setPermission(user_, acquire.object.inode, std::nullopt, false, {}, {}, Permission{0600})));
  auto approved = blockingWait(metaClient_->acquireEcReadBoundV2(acquire, control()));
  ASSERT_OK(approved);
  ASSERT_NO_FATAL_FAILURE(nativeReceiverCheckSelection(*approved, *described, 1, *challenge));
  auto read = nativeReceiverRead(*storageClient_, *approved, 1, control());
  ASSERT_OK(read);
  EXPECT_EQ(read->payload.data, first.shards[1]);
  auto release = request<ReleaseEcReadV2Req>();
  release.object = acquire.object;
  release.stripe = acquire.stripe;
  release.pin = acquire.pin;
  ASSERT_OK(blockingWait(metaClient_->releaseEcReadV2(release)));
  ASSERT_NO_FATAL_FAILURE(checkPin(acquire.object, acquire.pin, true));
  ASSERT_ERROR(blockingWait(metaClient_->acquireEcReadBoundV2(acquire, control())), StatusCode::kTokenStale);
  ASSERT_ERROR(nativeReceiverRead(*storageClient_, *approved, 1, control()), StatusCode::kTokenStale);
}

class ReceiverReadCommitEngine final : public kv::IKVEngine {
 public:
  enum class Cut { DiscardCommit, LoseCommitReply, PauseBeforeCommit, RetryConflict };
  ReceiverReadCommitEngine(kv::IKVEngine &db, const EcTreeReadIntent &intent, Cut cut)
      : db_(db),
        pin_(ec_tree_detail::idKey(
            kv::KeyPrefix::EcTreeSourcePin, intent.selection.object, intent.selection.pins[0].pin)),
        range_(ec_tree_detail::idKey(kv::KeyPrefix::EcFileTreeReadRange, intent.selection.object, intent.range)),
        cut_(cut) {}
  std::unique_ptr<kv::IReadOnlyTransaction> createReadonlyTransaction() override {
    return db_.createReadonlyTransaction();
  }
  std::unique_ptr<kv::IReadWriteTransaction> createReadWriteTransaction() override {
    auto raw = db_.createReadWriteTransaction();
    if (!raw || !armed) return raw;
    return std::make_unique<Observer>(*this, std::move(raw));
  }
  std::atomic_bool armed{false};
  std::atomic<size_t> attempts{0}, committed{0}, actualConflicts{0};
  PublicationReadGate paused;

 private:
  class Observer final : public RangeCountingTransaction {
   public:
    Observer(ReceiverReadCommitEngine &engine, std::unique_ptr<kv::IReadWriteTransaction> raw)
        : RangeCountingTransaction(*raw), engine_(engine), raw_(std::move(raw)) {}
    void reset() override {
      RangeCountingTransaction::reset();
      readPin_ = readRange_ = wrotePin_ = false;
      sets = clears = setBytes = maximumValue = 0;
    }
    CoTryTask<std::optional<String>> get(std::string_view key) override {
      readPin_ |= key == engine_.pin_;
      readRange_ |= key == engine_.range_;
      co_return co_await RangeCountingTransaction::get(key);
    }
    CoTryTask<void> set(std::string_view key, std::string_view value) override {
      wrotePin_ |= key == engine_.pin_;
      co_return co_await RangeCountingTransaction::set(key, value);
    }
    CoTryTask<void> commit() override {
      if (!readPin_ && !readRange_ && !wrotePin_) co_return co_await RangeCountingTransaction::commit();
      // Authorize reserves exactly one issuance on the already accepted range.
      // Accidentally creating/replacing a range or returning without commit
      // cannot masquerade as the intended injected boundary.
      const auto attempt = ++engine_.attempts;
      const size_t maximum = engine_.cut_ == Cut::RetryConflict ? 2 : 1;
      if (!readPin_ || !readRange_ || !wrotePin_ || sets != 1 || clears || attempt > maximum)
        co_return makeError(StatusCode::kDataCorruption);
      if (engine_.cut_ == Cut::DiscardCommit) co_return makeError(TransactionCode::kMaybeCommitted);
      if (engine_.cut_ == Cut::PauseBeforeCommit || (engine_.cut_ == Cut::RetryConflict && attempt == 1)) {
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
    ReceiverReadCommitEngine &engine_;
    std::unique_ptr<kv::IReadWriteTransaction> raw_;
    bool readPin_ = false, readRange_ = false, wrotePin_ = false;
  };
  kv::IKVEngine &db_;
  const std::string pin_, range_;
  const Cut cut_;
};

class TestEcReceiverTreeReadNative : public TestEcFileNativeWrite {
 protected:
  struct Read {
    OpenEcFileSessionReq open;
    OpenEcFileSessionRsp opened;
    AcquireEcTreeReadBoundReq acquire;
    AcquireEcReadBoundV2Rsp described;
    std::string payload;
  };
  void SetUp() override {
    TestEcFileNativeWrite::SetUp();
    expectedWork_ = ExpectedWork::SessionReadWrite;
  }
  void prepareRead(Read &read, const char *name) {
    read.open = request<OpenEcFileSessionReq>();
    read.open.createNew = true;
    read.open.path = PathAt(parent_, name);
    read.open.session = Uuid::random();
    read.open.shardBytes = kShardBytes;
    read.open.rights = kEcSessionRead | kEcSessionWrite;
    read.open.perm = Permission{0600};
    auto opened = blockingWait(metaClient_->openEcFileSession(read.open));
    ASSERT_OK(opened);
    read.opened = *opened;
    read.payload = bytes(2 * kShardBytes + 31, 111);
    AdvanceEcFilePwriteReq written;
    ASSERT_NO_FATAL_FAILURE(writePatch(read.opened, 0, read.payload, false, written));
    read.acquire = request<AcquireEcTreeReadBoundReq>();
    auto &intent = read.acquire.intent;
    intent.owner = {user_.uid, metaClientId_.uuid};
    intent.session = read.open.session;
    intent.request = Uuid::random();
    intent.range = Uuid::random();
    intent.selection.object = read.opened.object.object;
    intent.selection.length = read.payload.size();
    intent.selection.pinCount = 1;
    intent.selection.pins[0].pin = Uuid::random();
    auto accepted = blockingWait(metaClient_->acquireEcTreeReadBound(read.acquire, control()));
    ASSERT_OK(accepted);
    ASSERT_FALSE(accepted->read);
    ASSERT_EQ(accepted->record.state, EcTreeReadState::Active);
    read.acquire.stripeIndex = 0;
    auto described = blockingWait(metaClient_->acquireEcTreeReadBound(read.acquire, control()));
    ASSERT_OK(described);
    ASSERT_TRUE(described->read);
    read.described = *described->read;
    ASSERT_EQ(read.described.descriptor.origin, storage::EcReadOrigin::TreeRange);
    for (const auto &grant : read.described.grants) EXPECT_FALSE(grant);
  }
  Result<EcTreeSourcePinRecord> source(const Read &read) {
    auto tx = kv_->createReadWriteTransaction();
    if (!tx) return makeError(StatusCode::kKVStoreNotFound);
    auto key = ec_tree_detail::idKey(kv::KeyPrefix::EcTreeSourcePin,
                                     read.acquire.intent.selection.object,
                                     read.acquire.intent.selection.pins[0].pin);
    return blockingWait(ec_tree_detail::require<EcTreeSourcePinRecord>(*tx, key));
  }
  ReleaseEcTreeReadReq releaseRequest(const Read &read) const {
    auto req = request<ReleaseEcTreeReadReq>();
    req.intent = read.acquire.intent;
    req.revocations[0] = Uuid::random();
    return req;
  }
  void closeWithReadHeld(const Read &read) {
    auto close = request<CloseEcFileSessionReq>();
    close.object = read.opened.object.object;
    close.session = read.open.session;
    auto closing = blockingWait(metaClient_->closeEcFileSession(close));
    ASSERT_OK(closing);
    ASSERT_EQ(closing->session.state, EcFileSessionState::Closing);
    ASSERT_EQ(closing->session.activeReadRanges, 1u);
  }
  void releaseAndCheck(const Read &read, const ReleaseEcTreeReadReq &release) {
    auto released = blockingWait(metaClient_->releaseEcTreeRead(release));
    ASSERT_OK(released);
    ASSERT_EQ(released->record.state, EcTreeReadState::Released);
    ASSERT_ERROR(blockingWait(metaClient_->acquireEcTreeReadBound(read.acquire, control())), StatusCode::kTokenStale);

    // Check the same committed snapshot before any second close could mask
    // a missed session transition in the final range release transaction.
    auto key = storage::EcScopeControlKey::loadFile(controlKeyPath_.string());
    ASSERT_OK(key);
    auto raw = kv_->createReadWriteTransaction();
    ASSERT_TRUE(raw);
    EcFileTreeReadCatalog::Tx tx(*raw, EcFileTreeReadCatalog::transactionProfile());
    const auto &intent = read.acquire.intent;
    auto range = blockingWait(EcFileTreeReadCatalog::observe(tx, intent, key->get()));
    ASSERT_OK(range);
    ASSERT_EQ(range->state, EcTreeReadState::Released);
    EXPECT_EQ(range->revocations, release.revocations);
    auto session = blockingWait(EcFileSessionCatalog::get(tx, intent.selection.object, intent.session, intent.owner));
    ASSERT_OK(session);
    EXPECT_EQ(session->state, EcFileSessionState::Closed);
    EXPECT_EQ(session->activeReadRanges, 0u);
    const auto &slot = range->stripes[0].slot;
    auto manifest = blockingWait(EcCatalog::getManifest(tx, intent.selection.object, slot.stripe, slot.revision));
    ASSERT_OK(manifest);
    EXPECT_EQ(manifest->pins, 0u);
  }
  void uncertainCommit(ReceiverReadCommitEngine::Cut cut);
};

TEST_F(TestEcReceiverTreeReadNative, AcceptedOpenSurvivesChmodUnlinkAndSessionClosingUntilRangeRelease) {
  meta_->start(loader_);
  Read read;
  ASSERT_NO_FATAL_FAILURE(prepareRead(read, "receiver-tree-open"));
  auto challenge = nativeReceiverChallenge(*storageClient_, read.described, 0, control());
  ASSERT_OK(challenge);
  ASSERT_NO_FATAL_FAILURE(nativeReceiverSelect(read.acquire, read.described, 0, *challenge));
  ASSERT_OK(blockingWait(metaClient_->setPermission(
      user_, read.opened.object.object.inode, std::nullopt, false, {}, {}, Permission{0000})));
  auto newOpen = request<OpenEcFileSessionReq>();
  newOpen.object = read.opened.object.object;
  newOpen.birth = read.opened.root.birth;
  newOpen.session = Uuid::random();
  newOpen.rights = kEcSessionRead;
  ASSERT_ERROR(blockingWait(metaClient_->openEcFileSession(newOpen)), MetaCode::kNoPermission);
  auto remove = request<RemoveReq>();
  remove.path = read.open.path;
  remove.inodeId = read.opened.object.object.inode;
  ASSERT_OK(blockingWait(metaClient_->unlinkWithIdentity(remove)));
  ASSERT_NO_FATAL_FAILURE(closeWithReadHeld(read));
  auto approved = blockingWait(metaClient_->acquireEcTreeReadBound(read.acquire, control()));
  ASSERT_OK(approved);
  ASSERT_TRUE(approved->read);
  ASSERT_NO_FATAL_FAILURE(nativeReceiverCheckSelection(*approved->read, read.described, 0, *challenge));
  auto block = nativeReceiverRead(*storageClient_, *approved->read, 0, control());
  ASSERT_OK(block);
  EXPECT_EQ(block->payload.data, read.payload.substr(0, kShardBytes));
  ASSERT_NO_FATAL_FAILURE(releaseAndCheck(read, releaseRequest(read)));
  ASSERT_ERROR(nativeReceiverRead(*storageClient_, *approved->read, 0, control()), StatusCode::kTokenStale);
}

TEST_F(TestEcReceiverTreeReadNative, TenConcurrentEndpointApprovalsRetainIndependentReceiverDeadlines) {
  Read read;
  ASSERT_NO_FATAL_FAILURE(prepareRead(read, "receiver-tree-subset"));
  std::array<storage::EcReadReceiverChallenge, 10> challenges;
  for (size_t i = 0; i < challenges.size(); ++i) {
    auto challenge = nativeReceiverChallenge(*storageClient_, read.described, i, control());
    ASSERT_OK(challenge);
    challenges[i] = *challenge;
  }
  auto before = source(read);
  ASSERT_OK(before);
  std::vector<std::future<Result<EcTreeReadBoundRsp>>> pending;
  for (size_t i = 0; i < challenges.size(); ++i) {
    auto req = read.acquire;
    req.uuid = Uuid::random();
    ASSERT_NO_FATAL_FAILURE(nativeReceiverSelect(req, read.described, i, challenges[i]));
    pending.push_back(std::async(
        std::launch::async, [this, req] { return blockingWait(metaClient_->acquireEcTreeReadBound(req, control())); }));
  }
  std::string decoded;
  for (size_t i = 0; i < pending.size(); ++i) {
    auto approved = pending[i].get();
    ASSERT_OK(approved);
    ASSERT_TRUE(approved->read);
    ASSERT_NO_FATAL_FAILURE(nativeReceiverCheckSelection(*approved->read, read.described, i, challenges[i]));
    auto block = nativeReceiverRead(*storageClient_, *approved->read, i, control());
    ASSERT_OK(block);
    decoded += block->payload.data;
  }
  ASSERT_GE(decoded.size(), read.payload.size());
  decoded.resize(read.payload.size());
  EXPECT_EQ(decoded, read.payload);
  auto after = source(read);
  ASSERT_OK(after);
  EXPECT_EQ(after->issuanceSequence, before->issuanceSequence + challenges.size());
  EXPECT_EQ(after->state, EcTreeSourcePinState::Active);
  ASSERT_NO_FATAL_FAILURE(closeWithReadHeld(read));
  ASSERT_NO_FATAL_FAILURE(releaseAndCheck(read, releaseRequest(read)));
  RecordProperty("receiver_subset", "ten independently approved systematic fragments; no challenge for slots 10 or 11");
}

TEST_F(TestEcReceiverTreeReadNative, UncommittedIssuanceReturnsNoCapabilityAndRetryKeepsTheOriginalDeadline) {
  uncertainCommit(ReceiverReadCommitEngine::Cut::DiscardCommit);
}

TEST_F(TestEcReceiverTreeReadNative, CommittedIssuanceWithLostReplyReturnsNoCapabilityAndRetryIsFreshlyChecked) {
  uncertainCommit(ReceiverReadCommitEngine::Cut::LoseCommitReply);
}

void TestEcReceiverTreeReadNative::uncertainCommit(ReceiverReadCommitEngine::Cut cut) {
  Read read;
  ASSERT_NO_FATAL_FAILURE(prepareRead(read, "receiver-tree-uncertain"));
  auto challenge = nativeReceiverChallenge(*storageClient_, read.described, 0, control());
  ASSERT_OK(challenge);
  ASSERT_NO_FATAL_FAILURE(nativeReceiverSelect(read.acquire, read.described, 0, *challenge));
  auto before = source(read);
  ASSERT_OK(before);
  const auto retries = metaConfig_.retry_transaction().max_retry_count();
  metaConfig_.retry_transaction().set_max_retry_count(0);
  auto restore = folly::makeGuard([&] { metaConfig_.retry_transaction().set_max_retry_count(retries); });
  auto engine = std::make_shared<ReceiverReadCommitEngine>(*kv_, read.acquire.intent, cut);
  auto peer = std::make_unique<MetaOperator>(metaConfig_, flat::NodeId{63}, engine, mgmtd_, storageClient_, nullptr);
  ASSERT_OK(blockingWait(peer->init(std::nullopt)));
  auto stop = folly::makeGuard([&] {
    engine->armed = false;
    peer->beforeStop();
    peer->afterStop();
  });
  engine->armed = true;
  // Direct peer invocation exposes the one server attempt; client retries
  // must not turn an uncertain commit into an apparently successful attempt.
  ASSERT_ERROR(blockingWait(peer->acquireEcTreeReadBound(read.acquire)), TransactionCode::kMaybeCommitted);
  engine->armed = false;
  ASSERT_EQ(engine->attempts, 1u);
  const size_t committed = cut == ReceiverReadCommitEngine::Cut::LoseCommitReply ? 1 : 0;
  ASSERT_EQ(engine->committed, committed);
  auto after = source(read);
  ASSERT_OK(after);
  EXPECT_EQ(after->issuanceSequence, before->issuanceSequence + committed);
  EXPECT_EQ(after->state, EcTreeSourcePinState::Active);
  auto retry = blockingWait(metaClient_->acquireEcTreeReadBound(read.acquire, control()));
  ASSERT_OK(retry);
  ASSERT_TRUE(retry->read);
  ASSERT_NO_FATAL_FAILURE(nativeReceiverCheckSelection(*retry->read, read.described, 0, *challenge));
  auto block = nativeReceiverRead(*storageClient_, *retry->read, 0, control());
  ASSERT_OK(block);
  EXPECT_EQ(block->payload.data, read.payload.substr(0, kShardBytes));
  auto final = source(read);
  ASSERT_OK(final);
  EXPECT_EQ(final->issuanceSequence, before->issuanceSequence + committed + 1);
  ASSERT_NO_FATAL_FAILURE(closeWithReadHeld(read));
  ASSERT_NO_FATAL_FAILURE(releaseAndCheck(read, releaseRequest(read)));
  ASSERT_ERROR(nativeReceiverRead(*storageClient_, *retry->read, 0, control()), StatusCode::kTokenStale);
}

TEST_F(TestEcReceiverTreeReadNative, ActualFdbConflictWithCommittedRangeClosingReturnsNoCapability) {
  Read read;
  ASSERT_NO_FATAL_FAILURE(prepareRead(read, "receiver-tree-conflict"));
  auto challenge = nativeReceiverChallenge(*storageClient_, read.described, 0, control());
  ASSERT_OK(challenge);
  ASSERT_NO_FATAL_FAILURE(nativeReceiverSelect(read.acquire, read.described, 0, *challenge));
  auto before = source(read);
  ASSERT_OK(before);
  const auto retries = metaConfig_.retry_transaction().max_retry_count();
  metaConfig_.retry_transaction().set_max_retry_count(0);
  auto restore = folly::makeGuard([&] { metaConfig_.retry_transaction().set_max_retry_count(retries); });
  auto engine = std::make_shared<ReceiverReadCommitEngine>(
      *kv_, read.acquire.intent, ReceiverReadCommitEngine::Cut::PauseBeforeCommit);
  auto peer = std::make_unique<MetaOperator>(metaConfig_, flat::NodeId{63}, engine, mgmtd_, storageClient_, nullptr);
  ASSERT_OK(blockingWait(peer->init(std::nullopt)));
  auto stop = folly::makeGuard([&] {
    engine->armed = false;
    peer->beforeStop();
    peer->afterStop();
  });
  engine->armed = true;
  auto pending =
      std::async(std::launch::async, [&] { return blockingWait(peer->acquireEcTreeReadBound(read.acquire)); });
  auto unblock = folly::makeGuard([&] { engine->paused.release.post(); });
  ASSERT_TRUE(engine->paused.waitForRead());
  // Commit the real T0 on an independent transaction. Resume immediately,
  // without twelve network drain exchanges aging the issuer's FDB read set.
  // The normal release RPC finishes T1/T2 after the rejected issuer has joined.
  auto release = releaseRequest(read);
  auto key = storage::EcScopeControlKey::loadFile(controlKeyPath_.string());
  ASSERT_OK(key);
  {
    auto raw = kv_->createReadWriteTransaction();
    ASSERT_TRUE(raw);
    EcFileTreeReadCatalog::Tx tx(*raw, EcFileTreeReadCatalog::transactionProfile());
    auto closing = blockingWait(
        EcFileTreeReadCatalog::startClosing(tx, read.acquire.intent, authority_, release.revocations, key->get()));
    ASSERT_OK(closing);
    ASSERT_EQ(closing->state, EcTreeReadState::Closing);
    ASSERT_OK(blockingWait(tx.commit()));
  }
  engine->paused.release.post();
  unblock.dismiss();
  ASSERT_EQ(pending.wait_for(std::chrono::seconds(10)), std::future_status::ready);
  ASSERT_ERROR(pending.get(), TransactionCode::kConflict);
  engine->armed = false;
  EXPECT_EQ(engine->attempts, 1u);
  EXPECT_EQ(engine->actualConflicts, 1u);
  EXPECT_EQ(engine->committed, 0u);
  auto after = source(read);
  ASSERT_OK(after);
  EXPECT_EQ(after->state, EcTreeSourcePinState::Closing);
  EXPECT_EQ(after->issuanceSequence, before->issuanceSequence);
  ASSERT_ERROR(blockingWait(metaClient_->acquireEcTreeReadBound(read.acquire, control())), StatusCode::kTokenStale);
  ASSERT_NO_FATAL_FAILURE(closeWithReadHeld(read));
  // Resume the independently committed T0 using its original revocations.
  ASSERT_NO_FATAL_FAILURE(releaseAndCheck(read, release));
}

TEST_F(TestEcReceiverTreeReadNative, ActualFdbConflictRetriesTheSameRangeAndReceiverChallengeBeforeApproval) {
  Read read;
  ASSERT_NO_FATAL_FAILURE(prepareRead(read, "receiver-tree-retry"));
  auto challenge = nativeReceiverChallenge(*storageClient_, read.described, 0, control());
  ASSERT_OK(challenge);
  ASSERT_NO_FATAL_FAILURE(nativeReceiverSelect(read.acquire, read.described, 0, *challenge));
  auto before = source(read);
  ASSERT_OK(before);
  const auto retries = metaConfig_.retry_transaction().max_retry_count();
  metaConfig_.retry_transaction().set_max_retry_count(2);
  auto restore = folly::makeGuard([&] { metaConfig_.retry_transaction().set_max_retry_count(retries); });
  auto engine = std::make_shared<ReceiverReadCommitEngine>(
      *kv_, read.acquire.intent, ReceiverReadCommitEngine::Cut::RetryConflict);
  auto peer = std::make_unique<MetaOperator>(metaConfig_, flat::NodeId{63}, engine, mgmtd_, storageClient_, nullptr);
  ASSERT_OK(blockingWait(peer->init(std::nullopt)));
  auto stop = folly::makeGuard([&] {
    engine->armed = false;
    peer->beforeStop();
    peer->afterStop();
  });
  engine->armed = true;
  auto pending =
      std::async(std::launch::async, [&] { return blockingWait(peer->acquireEcTreeReadBound(read.acquire)); });
  auto unblock = folly::makeGuard([&] { engine->paused.release.post(); });
  ASSERT_TRUE(engine->paused.waitForRead());
  // A normal, independently committed approval advances the same source row.
  // FDB, rather than the wrapper, must reject the paused transaction's read set.
  auto independent = blockingWait(metaClient_->acquireEcTreeReadBound(read.acquire, control()));
  ASSERT_OK(independent);
  ASSERT_TRUE(independent->read);
  ASSERT_NO_FATAL_FAILURE(nativeReceiverCheckSelection(*independent->read, read.described, 0, *challenge));
  engine->paused.release.post();
  unblock.dismiss();
  ASSERT_EQ(pending.wait_for(std::chrono::seconds(10)), std::future_status::ready);
  auto approved = pending.get();
  ASSERT_OK(approved);
  ASSERT_TRUE(approved->read);
  engine->armed = false;
  ASSERT_NO_FATAL_FAILURE(nativeReceiverCheckSelection(*approved->read, read.described, 0, *challenge));
  EXPECT_EQ(engine->attempts, 2u);
  EXPECT_EQ(engine->actualConflicts, 1u);
  EXPECT_EQ(engine->committed, 1u);
  auto after = source(read);
  ASSERT_OK(after);
  // One independent issuance plus one successful retried issuance; the failed
  // transaction contributes no durable increment and does not renew the token.
  EXPECT_EQ(after->issuanceSequence, before->issuanceSequence + 2);
  auto block = nativeReceiverRead(*storageClient_, *approved->read, 0, control());
  ASSERT_OK(block);
  EXPECT_EQ(block->payload.data, read.payload.substr(0, kShardBytes));
  ASSERT_NO_FATAL_FAILURE(closeWithReadHeld(read));
  ASSERT_NO_FATAL_FAILURE(releaseAndCheck(read, releaseRequest(read)));
  ASSERT_ERROR(nativeReceiverRead(*storageClient_, *approved->read, 0, control()), StatusCode::kTokenStale);
}

class TestEcReceiverFileClientNative : public file_client_native::TestEcFileClientNative {};

TEST_F(TestEcReceiverFileClientNative, RealTcpUnansweredChallengeDoesNotHoldARecoverableFileReadUntilItsDeadline) {
  using namespace hf3fs::client::ec;
  EcObjectRef object;
  ASSERT_NO_FATAL_FAILURE(createFile(object, "receiver-file-unanswered"));
  Mutation mutation;
  ASSERT_NO_FATAL_FAILURE(appendStripe(object, 0, mutation));
  ASSERT_NO_FATAL_FAILURE(openFileClient());
  std::shared_ptr<EcFileRunJournal> journal;
  ASSERT_NO_FATAL_FAILURE(newRead(object, 0, kStripeBytes, "receiver-unanswered-run", journal));
  auto trace = std::make_shared<ReceiverReadTrace>();
  trace->heldShard = 0;
  trace->gate = std::make_shared<PublicationReadGate>();
  {
    std::scoped_lock lock(replyDrop_.mutex, controlFault_.mutex);
    replyDrop_.receiverRead = trace;
    controlFault_.receiverRead = trace;
  }
  auto ctl = fileControl();
  ctl.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
  ctl.readQuorumFirst = true;
  ASSERT_TRUE(ctl.receiverRead);
  bool gateReleased = false;
  auto pending = std::async(std::launch::async, [&] { return blockingWait(fileClient_->read(journal, ctl)); });
  // On every exit unblock the real Storage coroutine before the fixture joins
  // clients and TCP servers. This hook neither fabricates a timeout nor sends
  // a failed challenge response: the caller's actual waiter must time out.
  auto unblock = folly::makeGuard([&] {
    if (!gateReleased) trace->gate->release.post();
    std::scoped_lock lock(replyDrop_.mutex, controlFault_.mutex);
    replyDrop_.receiverRead.reset();
    controlFault_.receiverRead.reset();
  });
  ASSERT_TRUE(trace->gate->waitForRead());
  ASSERT_EQ(pending.wait_until(ctl.deadline - std::chrono::seconds(1)), std::future_status::ready);
  auto read = pending.get();
  ASSERT_OK(read);
  EXPECT_LT(std::chrono::steady_clock::now(), ctl.deadline);
  const auto view = read->data.bytes();
  EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(view.data()), view.size()), mutation.logical);
  EXPECT_EQ(read->wholeStripesVerified, 1u);
  ASSERT_TRUE(journal->latest());
  EXPECT_TRUE(journal->latest()->dataReady);
  EXPECT_TRUE(journal->latest()->localComplete);
  EXPECT_FALSE(fileClient_->localJoinUnconfirmed());
  {
    std::lock_guard lock(trace->mutex);
    ASSERT_EQ(trace->challenges[trace->heldShard], 1u);
    EXPECT_EQ(trace->returns[trace->heldShard], 0u);
    EXPECT_EQ(trace->approvals[trace->heldShard], 0u);
    size_t approvedEndpoints = 0;
    for (size_t i = 0; i < trace->approvals.size(); ++i) approvedEndpoints += trace->approvals[i] != 0;
    EXPECT_GE(approvedEndpoints, 10u);
  }
  // Only now let Storage return the late challenge. No data authority was
  // approved for it while ten healthy fragments completed the whole file read.
  trace->gate->release.post();
  gateReleased = true;
  auto released = blockingWait(fileClient_->releaseRead(journal, fileControl()));
  ASSERT_FALSE(released.failure);
  ASSERT_TRUE(released.allReleased);
  ASSERT_NO_FATAL_FAILURE(verifyAllReleased(journal->record(), 1));
  closeFileClient();
  RecordProperty("unanswered_receiver_challenge",
                 "real TCP response held until file data and local join succeed; held slot has no Meta approval; "
                 "real pin T2 and fixture TCP shutdown follow release of the server gate");
}
