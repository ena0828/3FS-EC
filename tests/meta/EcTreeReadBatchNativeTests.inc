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
  auto probe = std::make_shared<ControlFailure::SourceBatchProbe>();
  probe->db = kv_;
  probe->profile = Catalog::transactionProfile();
  {
    // Commit the real T0 before the fault engine sees any writes. Only
    // receipt commits for this exact source may reach that engine.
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
  auto check = [&](size_t count) {
    const bool done = count == 12;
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
    if (!done) {
      ASSERT_ERROR(blockingWait(Catalog::finishRelease(tx, intent, **key)), StatusCode::kTokenStale);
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
  auto peer = std::make_unique<MetaOperator>(metaConfig_, flat::NodeId{63}, kv_, mgmtd_, storageClient_, nullptr);
  ASSERT_OK(blockingWait(peer->init(std::nullopt)));
  auto stop = folly::makeGuard([&] {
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
    result = blockingWait(meta_->releaseEcTreeRead(release));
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
