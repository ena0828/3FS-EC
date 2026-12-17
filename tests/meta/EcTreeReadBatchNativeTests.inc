// Keep every non-target operation on the real engine. Count transactions
// reading this pin after committed T0, even if the caller never commits them.
class TreeReadStartEngine final : public kv::IKVEngine {
 public:
  enum class Cut { DiscardFence, LoseFenceReply, LoseScanReply, Replay };
  TreeReadStartEngine(kv::IKVEngine &db, const EcTreeReadIntent &intent, Cut cut)
      : db_(db),
        pin_(ec_tree_detail::idKey(kv::KeyPrefix::EcTreeSourcePin, intent.selection.object,
                                    intent.selection.pins[0].pin)),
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
  std::atomic<size_t> fences{0}, committed{0}, pinTransactions{0}, scans{0};
  // Only the explicit Replay mode uses these cuts. Count every transaction
  // touching the range, including any extra read that omits commit().
  std::atomic<size_t> rangeTransactions{0}, receipts{0}, discarded{0};
  std::atomic_bool discardRelease{false}, loseScan{false}, pauseAfterFence{false};
  PublicationReadGate paused;

 private:
  class Observer final : public RangeCountingTransaction {
   public:
    Observer(TreeReadStartEngine &engine, std::unique_ptr<kv::IReadWriteTransaction> raw)
        : RangeCountingTransaction(*raw), engine_(engine), raw_(std::move(raw)) {}
    CoTryTask<std::optional<String>> get(std::string_view key) override {
      if (!readRange_ && key == engine_.range_ && engine_.cut_ == Cut::Replay) {
        readRange_ = true;
        ++engine_.rangeTransactions;
      }
      if (!observed_ && key == engine_.pin_ && (engine_.cut_ == Cut::Replay || engine_.committed.load())) {
        observed_ = true;
        ++engine_.pinTransactions;
      }
      co_return co_await RangeCountingTransaction::get(key);
    }
    CoTryTask<void> set(std::string_view key, std::string_view value) override {
      pin_ |= key == engine_.pin_;
      range_ |= key == engine_.range_;
      co_return co_await RangeCountingTransaction::set(key, value);
    }
    CoTryTask<void> commit() override {
      if (engine_.cut_ == Cut::Replay && (readRange_ || observed_ || pin_ || range_)) {
        if (!readRange_ || clears || (sets && !pin_)) co_return makeError(StatusCode::kDataCorruption);
        if (range_) {
          // T1 must already be durable. Drop the entire T2 transaction.
          if (!observed_ || !pin_ || sets <= 2 || !engine_.discardRelease.exchange(false))
            co_return makeError(StatusCode::kDataCorruption);
          ++engine_.discarded;
          co_return makeError(TransactionCode::kMaybeCommitted);
        }
        if (pin_ && (!observed_ || sets != 1)) co_return makeError(StatusCode::kDataCorruption);
        auto result = co_await RangeCountingTransaction::commit();
        CO_RETURN_ON_ERROR(result);
        if (pin_) {
          ++engine_.receipts;
        } else if (observed_) {
          ++engine_.scans;
          if (engine_.loseScan.exchange(false)) co_return makeError(TransactionCode::kMaybeCommitted);
        } else {
          ++engine_.fences;
          if (engine_.pauseAfterFence.exchange(false)) {
            auto &gate = engine_.paused;
            {
              std::lock_guard lock(gate.mutex);
              gate.entered = true;
            }
            gate.changed.notify_one();
            co_await gate.release;
          }
        }
        co_return result;
      }
      if (pin_ || range_) {
        if (!pin_ || !range_ || sets != 2 || clears || ++engine_.fences != 1)
          co_return makeError(StatusCode::kDataCorruption);
        if (engine_.cut_ == Cut::DiscardFence) co_return makeError(TransactionCode::kMaybeCommitted);
        auto result = co_await RangeCountingTransaction::commit();
        CO_RETURN_ON_ERROR(result);
        ++engine_.committed;
        if (engine_.cut_ == Cut::LoseFenceReply) co_return makeError(TransactionCode::kMaybeCommitted);
        co_return result;
      }
      if (observed_) {
        if (sets || clears || engine_.cut_ != Cut::LoseScanReply || ++engine_.scans != 1)
          co_return makeError(StatusCode::kDataCorruption);
        CO_RETURN_ON_ERROR(co_await RangeCountingTransaction::commit());
        co_return makeError(TransactionCode::kMaybeCommitted);
      }
      co_return co_await RangeCountingTransaction::commit();
    }

   private:
    TreeReadStartEngine &engine_;
    std::unique_ptr<kv::IReadWriteTransaction> raw_;
    bool pin_ = false, range_ = false, observed_ = false, readRange_ = false;
  };
  kv::IKVEngine &db_;
  const std::string pin_, range_;
  const Cut cut_;
};

// Use the native release service with no MetaClient retries at the two
// ambiguous commits. Storage, including repeated Revoke, still runs over TCP.
class TestEcTreeReadBatch : public TestEcFileNativeWrite {
 protected:
  void SetUp() override {
    metaConfig_.set_ec_tree_read_ack_batch(4);
    TestEcFileNativeWrite::SetUp();
    expectedWork_ = ExpectedWork::SessionReadWrite;
  }
  void releaseWithPeer(std::optional<status_code_t> endpointFault);
};

TEST_F(TestEcTreeReadBatch, ReplaysAmbiguousCommitsAndKeepsTheOtherReleasersReceipts) {
  releaseWithPeer(std::nullopt);
}

TEST_F(TestEcTreeReadBatch, UsesTheCommittedPeerReceiptAfterALostReply) {
  releaseWithPeer(StorageClientCode::kTimeout);
}

TEST_F(TestEcTreeReadBatch, UsesTheCommittedPeerReceiptAfterBusy) {
  releaseWithPeer(StorageClientCode::kResourceBusy);
}

TEST_F(TestEcTreeReadBatch, PeerReceiptDoesNotMaskCorruption) {
  releaseWithPeer(StatusCode::kDataCorruption);
}

void TestEcTreeReadBatch::releaseWithPeer(std::optional<status_code_t> endpointFault) {
  SCOPED_TRACE(endpointFault.value_or(0));
  using Catalog = EcFileTreeReadCatalog;
  using Fault = ReceiptCommitEngine::Fault;
  using Events = std::vector<std::pair<size_t, size_t>>;
  ASSERT_EQ(metaConfig_.ec_tree_read_ack_batch(), 4u);
  auto open = request<OpenEcFileSessionReq>();
  open.createNew = true;
  open.path = PathAt(parent_, "tree-read-batch");
  open.session = Uuid::random();
  open.shardBytes = kShardBytes;
  open.rights = kEcSessionRead | kEcSessionWrite;
  open.perm = Permission{0600};
  auto opened = blockingWait(metaClient_->openEcFileSession(open));
  ASSERT_OK(opened);
  AdvanceEcFilePwriteReq written;
  const auto payload = bytes(kShardBytes + 31, 86);
  ASSERT_NO_FATAL_FAILURE(writePatch(*opened, 0, payload, false, written));
  auto acquire = request<AcquireEcTreeReadReq>();
  auto &intent = acquire.intent;
  intent.owner = EcOwner{user_.uid, metaClientId_.uuid};
  intent.session = open.session;
  intent.request = Uuid::random();
  intent.range = Uuid::random();
  intent.selection.object = opened->object.object;
  intent.selection.length = payload.size();
  intent.selection.pinCount = 1;
  intent.selection.pins[0].pin = Uuid::random();
  ASSERT_OK(blockingWait(metaClient_->acquireEcTreeRead(acquire)));
  acquire.stripeIndex = 0;
  auto issued = blockingWait(metaClient_->acquireEcTreeRead(acquire));
  ASSERT_OK(issued);
  ASSERT_TRUE(issued->read);
  auto first = readOne(*issued->read, 0);
  ASSERT_OK(first);
  ASSERT_EQ(first->payload.data, payload.substr(0, kShardBytes));
  auto close = request<CloseEcFileSessionReq>();
  close.object = intent.selection.object;
  close.session = open.session;
  auto closing = blockingWait(metaClient_->closeEcFileSession(close));
  ASSERT_OK(closing);
  ASSERT_EQ(closing->session.state, EcFileSessionState::Closing);
  ASSERT_EQ(closing->session.activeReadRanges, 1u);

  auto release = request<ReleaseEcTreeReadReq>();
  release.intent = intent;
  release.revocations[0] = Uuid::random();
  auto key = storage::EcScopeControlKey::loadFile(controlKeyPath_.string());
  ASSERT_OK(key);
  if (!endpointFault || endpointFault == StorageClientCode::kResourceBusy) {
    using Cut = TreeReadStartEngine::Cut;
    auto revokes = [&] {
      std::lock_guard lock(controlFault_.mutex);
      return controlFault_.actualRevokes;
    };
    const auto prior = revokes();
    for (auto cut : {Cut::DiscardFence, endpointFault ? Cut::LoseScanReply : Cut::LoseFenceReply}) {
      SCOPED_TRACE(static_cast<int>(cut));
      auto engine = std::make_shared<TreeReadStartEngine>(*kv_, intent, cut);
      auto peer = std::make_unique<MetaOperator>(metaConfig_, flat::NodeId{63}, engine, mgmtd_, storageClient_, nullptr);
      ASSERT_OK(blockingWait(peer->init(std::nullopt)));
      auto stop = folly::makeGuard([&] {
        engine->armed = false;
        peer->beforeStop();
        peer->afterStop();
      });
      engine->armed = true;
      ASSERT_ERROR(blockingWait(peer->releaseEcTreeRead(release)), TransactionCode::kMaybeCommitted);
      engine->armed = false;
      ASSERT_EQ(engine->fences.load(), 1u);
      ASSERT_EQ(engine->committed.load(), cut == Cut::DiscardFence ? 0u : 1u);
      ASSERT_EQ(engine->pinTransactions.load(), cut == Cut::LoseScanReply ? 1u : 0u);
      ASSERT_EQ(engine->scans.load(), cut == Cut::LoseScanReply ? 1u : 0u);
      ASSERT_EQ(revokes(), prior);
      auto raw = kv_->createReadWriteTransaction();
      ASSERT_TRUE(raw);
      Catalog::Tx tx(*raw, Catalog::transactionProfile());
      auto observed = blockingWait(Catalog::observe(tx, intent, key->get()));
      ASSERT_OK(observed);
      ASSERT_EQ(observed->state, cut == Cut::DiscardFence ? EcTreeReadState::Active : EcTreeReadState::Closing);
      auto held = blockingWait(EcFileSessionCatalog::get(tx, close.object, open.session, intent.owner));
      ASSERT_OK(held);
      ASSERT_EQ(held->state, EcFileSessionState::Closing);
      ASSERT_EQ(held->activeReadRanges, 1u);
      if (cut == Cut::LoseScanReply)
        RecordProperty("first_scan_pin_transactions", std::to_string(engine->pinTransactions.load()));
    }
  }
  auto probe = std::make_shared<ControlFailure::SourceBatchProbe>();
  probe->db = kv_;
  probe->profile = Catalog::transactionProfile();
  {
    // Commit or replay T0 before arming the receipt-only fault engine.
    // Only receipts for this exact source may reach that engine.
    auto raw = kv_->createReadWriteTransaction();
    ASSERT_TRUE(raw);
    Catalog::Tx tx(*raw, Catalog::transactionProfile());
    ASSERT_OK(blockingWait(Catalog::startClosing(tx, intent, authority_, release.revocations, key->get())));
    ASSERT_OK(blockingWait(tx.commit()));
  }
  {
    auto raw = kv_->createReadWriteTransaction();
    ASSERT_TRUE(raw);
    auto id = ec_tree_detail::idKey(kv::KeyPrefix::EcTreeSourcePin, close.object, intent.selection.pins[0].pin);
    auto source = blockingWait(ec_tree_detail::require<EcTreeSourcePinRecord>(*raw, id));
    ASSERT_OK(source);
    probe->pin = source->intent;
    std::lock_guard lock(controlFault_.mutex);
    controlFault_.sourceBatch = probe;
  }
  auto takeEvents = [&] {
    std::lock_guard lock(controlFault_.mutex);
    return std::exchange(probe->beforeReply, Events{});
  };
  std::array<std::string, 12> saved;
  std::optional<EcV2DrainObservation> lostAtTen;
  auto check = [&](size_t count, bool awaitingRelease = false) {
    ASSERT_TRUE(!awaitingRelease || count == 12);
    const bool done = count == 12 && !awaitingRelease;
    auto raw = kv_->createReadWriteTransaction();
    ASSERT_TRUE(raw);
    Catalog::Tx tx(*raw, Catalog::transactionProfile());
    auto range = blockingWait(Catalog::observe(tx, intent, key->get()));
    ASSERT_OK(range);
    ASSERT_EQ(range->state, done ? EcTreeReadState::Released : EcTreeReadState::Closing);
    ASSERT_EQ(range->revocations, release.revocations);
    auto pin = blockingWait(EcTreeSourcePinCatalog::query(tx, probe->pin));
    ASSERT_OK(pin);
    ASSERT_EQ(pin->state, done ? EcTreeSourcePinState::Released : EcTreeSourcePinState::Closing);
    ASSERT_TRUE(pin->drain);
    const auto &d = *pin->drain;
    ASSERT_EQ(d.identity.revocationId, release.revocations[0]);
    ASSERT_EQ(d.identity.endpoints.count, saved.size());
    for (size_t n = 0; n < saved.size(); ++n) {
      ASSERT_FALSE(d.retirements[n]);
      const auto &ack = d.observations[n];
      ASSERT_EQ(ack.has_value(), n < count);
      if (!ack) continue;
      ASSERT_OK(EcVerifiedDrainAck::verify(**key, d, n, ack->request, ack->ack));
      if (saved[n].empty()) saved[n] = serde::serialize(*ack);
      EXPECT_EQ(saved[n], serde::serialize(*ack));
    }
    if (count == 10 || done) {
      std::lock_guard lock(controlFault_.mutex);
      ASSERT_TRUE(probe->withheld);
      if (!lostAtTen) lostAtTen = *probe->withheld;
      const auto &lost = *lostAtTen;
      ASSERT_OK(EcVerifiedDrainAck::verify(**key, d, 10, lost.request, lost.ack));
      if (done) EXPECT_NE(lost.request.claims.nonce, d.observations[10]->request.claims.nonce);
      if (done && endpointFault) {
        const auto &duplicate = *probe->withheld;
        ASSERT_OK(EcVerifiedDrainAck::verify(**key, d, 5, duplicate.request, duplicate.ack));
        EXPECT_NE(duplicate.request.claims.nonce, d.observations[5]->request.claims.nonce);
      }
    }
    auto session = blockingWait(EcFileSessionCatalog::get(tx, close.object, open.session, intent.owner));
    ASSERT_OK(session);
    EXPECT_EQ(session->activeReadRanges, done ? 0u : 1u);
    EXPECT_EQ(session->state, done ? EcFileSessionState::Closed : EcFileSessionState::Closing);
    auto manifest = blockingWait(EcCatalog::getManifest(tx, close.object, 0, pin->intent.slot.revision));
    ASSERT_OK(manifest);
    EXPECT_EQ(manifest->pins, done ? 0u : 1u);
    if (count < 12) {
      ASSERT_ERROR(blockingWait(Catalog::finishRelease(tx, intent, **key)), StatusCode::kTokenStale);
    } else if (endpointFault == StatusCode::kDataCorruption) {
      for (const auto &allocation : pin->allocations) {
        auto id = ec_tree_detail::allocationKey(kv::KeyPrefix::EcTreeSourceAllocation, allocation.fragment.identity);
        ASSERT_OK(id);
        auto hold = blockingWait(ec_tree_detail::require<EcTreeSourceAllocationRecord>(tx, *id));
        ASSERT_OK(hold);
        EXPECT_GT(hold->registered, 0u);
        EXPECT_EQ(hold->active, done ? 0u : 1u);
        EXPECT_EQ(hold->released + hold->active, hold->registered);
      }
    }
  };

  for (auto fault : {Fault::Discard, Fault::LoseReply}) {
    SCOPED_TRACE(fault == Fault::Discard ? "discard" : "commit without response");
    auto engine = std::make_shared<ReceiptCommitEngine>(*kv_, probe->pin, fault);
    engine->armed = false;  // Meta initialization may maintain its own GC directory.
    auto peer = std::make_unique<MetaOperator>(metaConfig_, flat::NodeId{63}, engine, mgmtd_, storageClient_, nullptr);
    ASSERT_OK(blockingWait(peer->init(std::nullopt)));
    auto stop = folly::makeGuard([&] {
      engine->armed = false;
      peer->beforeStop();
      peer->afterStop();
    });
    engine->armed = true;
    ASSERT_ERROR(blockingWait(peer->releaseEcTreeRead(release)), TransactionCode::kMaybeCommitted);
    ASSERT_EQ(engine->attempts, 1u);
    ASSERT_EQ(engine->committed, fault == Fault::Discard ? 0u : 1u);
    ASSERT_EQ(takeEvents(), (Events{{0, 0}, {1, 0}, {2, 0}, {3, 0}}));
    ASSERT_NO_FATAL_FAILURE(check(fault == Fault::Discard ? 0 : 4));
  }

  // Stall one releaser after the first real reply of its second batch.
  // Its peer commits 4..7 and then flushes 8..9 on a lost reply at 10.
  auto replayDb = std::make_shared<TreeReadStartEngine>(*kv_, intent, TreeReadStartEngine::Cut::Replay);
  auto peer = std::make_unique<MetaOperator>(metaConfig_, flat::NodeId{63}, replayDb, mgmtd_, storageClient_, nullptr);
  ASSERT_OK(blockingWait(peer->init(std::nullopt)));
  auto stop = folly::makeGuard([&] {
    replayDb->armed = false;
    peer->beforeStop();
    peer->afterStop();
  });
  auto gate = std::make_shared<PublicationReadGate>();
  {
    std::lock_guard lock(controlFault_.mutex);
    probe->delayNext = gate;
    probe->withhold = 10;
    probe->withheldError = StorageClientCode::kTimeout;
  }
  auto slow = std::async(std::launch::async, [&] { return blockingWait(meta_->releaseEcTreeRead(release)); });
  auto unblock = folly::makeGuard([&] { gate->release.post(); });
  ASSERT_TRUE(gate->waitForRead());
  ASSERT_EQ(takeEvents(), (Events{{4, 4}}));
  ASSERT_ERROR(blockingWait(peer->releaseEcTreeRead(release)), StorageClientCode::kTimeout);
  ASSERT_EQ(takeEvents(), (Events{{4, 4}, {5, 4}, {6, 4}, {7, 4}, {8, 8}, {9, 8}, {10, 8}}));
  ASSERT_NO_FATAL_FAILURE(check(10));
  {
    std::lock_guard lock(controlFault_.mutex);
    probe->withhold = endpointFault ? 5 : 12;
    probe->withheldError = endpointFault;
  }
  gate->release.post();
  unblock.dismiss();
  auto result = slow.get();
  if (endpointFault == StatusCode::kDataCorruption) {
    ASSERT_ERROR(result, StatusCode::kDataCorruption);
    ASSERT_EQ(takeEvents(), (Events{{5, 10}}));
    ASSERT_NO_FATAL_FAILURE(check(10));
    // Count (range transactions, pin transactions, range-only commits,
    // read-only commits with a pin, receipt commits, discarded releases).
    using Counts = std::array<size_t, 6>;
    auto trace = [&](const char *name) {
      Counts values{replayDb->rangeTransactions.exchange(0), replayDb->pinTransactions.exchange(0),
                    replayDb->fences.exchange(0), replayDb->scans.exchange(0),
                    replayDb->receipts.exchange(0), replayDb->discarded.exchange(0)};
      std::string observed;
      for (auto n : values) {
        if (!observed.empty()) observed += ',';
        observed += std::to_string(n);
      }
      RecordProperty(name, observed);
      return values;
    };
    replayDb->armed = true;
    replayDb->discardRelease = true;
    ASSERT_ERROR(blockingWait(peer->releaseEcTreeRead(release)), TransactionCode::kMaybeCommitted);
    ASSERT_EQ(trace("closing_partial_trace"), (Counts{4, 3, 1, 1, 1, 1}));
    ASSERT_NO_FATAL_FAILURE(check(12, true));
    {
      std::lock_guard lock(controlFault_.mutex);
      ASSERT_EQ(probe->beforeReply, (Events{{10, 10}, {11, 10}}));
    }

    // All twelve replies are durable but no hold has been released. Even
    // a read-only retirement scan must commit before acting on its result.
    replayDb->loseScan = true;
    ASSERT_ERROR(blockingWait(peer->releaseEcTreeRead(release)), TransactionCode::kMaybeCommitted);
    ASSERT_EQ(trace("closing_terminal_trace"), (Counts{2, 1, 1, 1, 0, 0}));
    ASSERT_NO_FATAL_FAILURE(check(12, true));

    // The paused caller observed Closing. Let the other operator complete
    // T2 before that caller starts its scan. It must re-read the Released
    // source and confirm its evidence, never release a second time.
    replayDb->pauseAfterFence = true;
    auto stale = std::async(std::launch::async, [&] { return blockingWait(peer->releaseEcTreeRead(release)); });
    auto resume = folly::makeGuard([&] { replayDb->paused.release.post(); });
    ASSERT_TRUE(replayDb->paused.waitForRead());
    result = blockingWait(meta_->releaseEcTreeRead(release));
    ASSERT_OK(result);
    ASSERT_NO_FATAL_FAILURE(check(12));
    replayDb->paused.release.post();
    resume.dismiss();
    auto completed = stale.get();
    ASSERT_OK(completed);
    ASSERT_TRUE(ec_tree_detail::same(completed->record, result->record));
    ASSERT_EQ(trace("closing_peer_trace"), (Counts{3, 2, 1, 2, 0, 0}));

    auto historical = blockingWait(peer->releaseEcTreeRead(release));
    ASSERT_OK(historical);
    ASSERT_TRUE(ec_tree_detail::same(historical->record, result->record));
    ASSERT_EQ(trace("released_history_trace"), (Counts{1, 1, 0, 1, 0, 0}));
    replayDb->armed = false;
  }
  ASSERT_OK(result);
  ASSERT_EQ(result->record.state, EcTreeReadState::Released);
  // The first flush sees the peer's 4..9. Even after a lost ACK at 5,
  // no reply for 10 is durable and a new exchange is still necessary.
  Events expected{{10, 10}, {11, 10}};
  if (!endpointFault) {
    expected.insert(expected.begin(), {{5, 10}, {6, 10}, {7, 10}});
  } else if (endpointFault != StatusCode::kDataCorruption) {
    expected.emplace(expected.begin(), 5, 10);
  }
  ASSERT_EQ(takeEvents(), expected);
  ASSERT_NO_FATAL_FAILURE(check(12));
  release.uuid = Uuid::random();
  auto replay = blockingWait(metaClient_->releaseEcTreeRead(release));
  ASSERT_OK(replay);
  ASSERT_TRUE(ec_tree_detail::same(replay->record, result->record));
  ASSERT_TRUE(takeEvents().empty());
  ASSERT_NO_FATAL_FAILURE(check(12));
  for (size_t n = 0; n < 12; ++n) {
    ASSERT_TRUE(issued->read->readGrants[n]);
    const auto &grant = issued->read->readGrants[n]->claims;
    ASSERT_ERROR(readOne(*issued->read, n), StatusCode::kTokenStale);
    const auto now = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    ASSERT_GE(now, grant.issuedAtSeconds);
    ASSERT_LT(now, grant.expiresAtSeconds);
  }
  RecordProperty("tree_read_receipts", "discard 0, lost commit 4, concurrent timeout 10, released 12");
  RecordProperty("tree_read_peer_status", static_cast<int>(endpointFault.value_or(0)));
}
