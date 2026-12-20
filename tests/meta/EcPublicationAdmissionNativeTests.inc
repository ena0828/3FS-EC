class TestEcPublicationAdmission : public TestEcFileNativeWrite {
 protected:
  void checkInterruptedExchange(std::optional<ReceiptCommitEngine::Fault> fault);
  void checkAdmission() {
    std::array<AdvanceEcFilePwriteReq, 5> publish;
    std::array<std::string, 5> payload;
    const auto slots = publicationSlots();
    ASSERT_GE(slots, 1u);
    ASSERT_LE(slots, 4u);
    // Holding a reply also holds one global and one per-server read permit.
    // The duplicate and the refused file must reach Meta while all slots are occupied.
    ASSERT_GE(storageClientConfig_.traffic_control().read().max_concurrent_requests(), slots);
    ASSERT_GE(storageClientConfig_.traffic_control().read().max_concurrent_requests_per_server(), slots);
    ASSERT_GT(metaClientConfig_.max_concurrent_requests(), slots);
    for (size_t i = 0; i <= slots; ++i) {
      auto open = request<OpenEcFileSessionReq>();
      open.createNew = true;
      open.path = PathAt(parent_, fmt::format("concurrent-publication-{}", i));
      open.shardBytes = kShardBytes;
      open.session = Uuid::random();
      open.rights = kEcSessionRead | kEcSessionWrite;
      open.perm = Permission{0600};
      auto created = blockingWait(metaClient_->openEcFileSession(open));
      ASSERT_OK(created);
      payload[i] = bytes(kShardBytes + 7, 37 + i);
      ASSERT_NO_FATAL_FAILURE(writePatch(*created, 0, payload[i], false, publish[i], true));
      publish[i].action = EcFileAdvanceAction::Publish;
    }
    std::array<std::shared_ptr<PublicationReadGate>, 4> gates;
    std::array<std::future<Result<EcFilePwriteRsp>>, 4> running;
    // Unblock the real Storage replies before unwinding any async future.
    auto release = folly::makeGuard([&] {
      for (const auto &gate : gates)
        if (gate) gate->release.post();
    });
    for (size_t i = 0; i < slots; ++i) {
      SCOPED_TRACE(i);
      gates[i] = std::make_shared<PublicationReadGate>();
      gates[i]->child = publish[i].child;
      {
        std::lock_guard lock(controlFault_.mutex);
        controlFault_.publicationGates[i] = gates[i];
      }
      running[i] = std::async(std::launch::async, [&, i] {
        return blockingWait(metaClient_->advanceEcFilePwrite(publish[i]));
      });
      ASSERT_TRUE(gates[i]->waitForRead());
      ASSERT_EQ(running[i].wait_for(std::chrono::seconds(0)), std::future_status::timeout);
      // A duplicate cannot start verification, including when a slot is free.
      ASSERT_ERROR(blockingWait(metaClient_->advanceEcFilePwrite(publish[i])), StorageClientCode::kResourceBusy);
    }
    ASSERT_ERROR(blockingWait(metaClient_->advanceEcFilePwrite(publish[slots])), StorageClientCode::kResourceBusy);
    for (size_t i = 0; i < slots; ++i) gates[i]->release.post();
    release.dismiss();
    for (size_t i = 0; i < slots; ++i) ASSERT_OK(running[i].get());
    // The previously refused file publishes with its original IDs. Replay
    // of every participant retains its confirmed prefix and child state.
    for (size_t i = 0; i <= slots; ++i) {
      auto result = blockingWait(metaClient_->advanceEcFilePwrite(publish[i]));
      ASSERT_OK(result);
      ASSERT_TRUE(result->progress.parent && result->progress.child);
      EXPECT_EQ(result->progress.parent->confirmedPrefix, payload[i].size());
      EXPECT_EQ(result->progress.child->state, EcFileChildState::Published);
      auto pin = request<AcquireEcTreeReadReq>();
      pin.intent.session = publish[i].session;
      pin.intent.request = Uuid::random();
      pin.intent.range = Uuid::random();
      pin.intent.selection.object = publish[i].object;
      pin.intent.selection.length = payload[i].size();
      pin.intent.selection.pinCount = 1;
      pin.intent.selection.pins[0].pin = Uuid::random();
      ASSERT_OK(blockingWait(metaClient_->acquireEcTreeRead(pin)));
      pin.stripeIndex = 0;
      auto installed = blockingWait(metaClient_->acquireEcTreeRead(pin));
      ASSERT_OK(installed);
      ASSERT_TRUE(installed->read);
      auto expected = storage::EcCodec::encode(payload[i], kShardBytes);
      ASSERT_OK(expected);
      for (size_t n = 0; n < expected->size(); ++n) {
        EcV2AllocationBinding a;
        a.fragment = installed->read->manifest.fragments[n];
        storage::EcReadBlockV2Req read;
        read.request = access(a);
        ASSERT_TRUE(installed->read->readGrants[n]);
        read.grant = *installed->read->readGrants[n];
        auto block = blockingWait(storageClient_->readEcBlockV2Controlled(read, control()));
        ASSERT_OK(block);
        EXPECT_EQ(block->payload.data, (*expected)[n]);
      }
      auto unpin = request<ReleaseEcTreeReadReq>();
      unpin.intent = pin.intent;
      unpin.revocations[0] = Uuid::random();
      ASSERT_OK(blockingWait(metaClient_->releaseEcTreeRead(unpin)));
      publish[i].action = EcFileAdvanceAction::CleanupChild;
      publish[i].outputRevocation = Uuid::random();
      publish[i].sourceRevocation = Uuid::random();
      ASSERT_OK(blockingWait(metaClient_->advanceEcFilePwrite(publish[i])));
      auto close = request<CloseEcFileSessionReq>();
      close.object = publish[i].object;
      close.session = publish[i].session;
      ASSERT_OK(blockingWait(metaClient_->closeEcFileSession(close)));
    }
  }
};

class TestEcTwoPublicationSlots : public TestEcPublicationAdmission {
 protected:
  uint32_t publicationSlots() const override { return 2; }
};

class TestEcFourPublicationSlots : public TestEcPublicationAdmission {
 protected:
  uint32_t publicationSlots() const override { return 4; }
  uint32_t ecAdmissionLimit() const override { return 16; }
  uint32_t clientReadLimit() const override { return publicationSlots(); }
  uint32_t metaRequestLimit() const override { return publicationSlots() + 1; }
};

TEST_F(TestEcFourPublicationSlots, FourFilesOverlapAndFifthKeepsIdentity) { checkAdmission(); }
TEST_F(TestEcPublicationAdmission, OneFileAtATimeByDefault) { checkAdmission(); }
TEST_F(TestEcTwoPublicationSlots, DifferentFilesOverlapWithBoundedAdmission) { checkAdmission(); }

TEST_F(TestEcPublicationAdmission, ResumesRefusedTailWithoutReplayingVerifiedBlocks) {
  constexpr uint32_t width = storage::kEcIntegrityBlockBytes + 4096;
  auto open = request<OpenEcFileSessionReq>();
  open.createNew = true;
  open.path = PathAt(parent_, "busy-publication");
  open.shardBytes = width;
  open.session = Uuid::random();
  open.rights = kEcSessionRead | kEcSessionWrite;
  open.perm = Permission{0600};
  auto created = blockingWait(metaClient_->openEcFileSession(open));
  ASSERT_OK(created);
  AdvanceEcFilePwriteReq publish;
  const auto payload = bytes(3 * width - 37, 154);
  ASSERT_NO_FATAL_FAILURE(writePatch(*created, 0, payload, false, publish, true));
  publish.action = EcFileAdvanceAction::Publish;
  const EcOwner owner{user_.uid, metaClientId_.uuid};
  auto observe = [&] {
    auto raw = kv_->createReadWriteTransaction();
    EcFileTreeTxnBudget tx(*raw, EcFileTreeTxnBudget::Profile::Rmw);
    return blockingWait(EcFileExecutionCatalog::get(tx, owner, publish.object, publish.child));
  };
  auto original = observe();
  ASSERT_OK(original);
  ASSERT_EQ(original->record.state, EcFileExecutionState::Bound);
  ASSERT_TRUE(original->record.allocations);
  const auto allocations = serde::serialize(*original->record.allocations);
  enum class Fault { AllBusy, Mixed, Repeated, Once };
  for (auto fault : {Fault::AllBusy, Fault::Mixed, Fault::Repeated, Fault::Once}) {
    SCOPED_TRACE(static_cast<int>(fault));
    const bool all = fault == Fault::AllBusy;
    const bool mixed = fault == Fault::Mixed;
    const bool ok = fault == Fault::Once;
    const size_t refusals = all ? 4 : fault == Fault::Repeated ? 2 : 1;
    auto trace = std::make_shared<SharedReadTrace>();
    trace->child = publish.child;
    trace->busyMask = all ? 0xf : 1;
    trace->busyBlock = all ? 0 : 1;
    trace->refusalsLeft = refusals;
    {
      std::lock_guard lock(controlFault_.mutex);
      controlFault_.sharedReads = trace;
      controlFault_.publicationChild = publish.child;
      controlFault_.damageReadReply = mixed;
    }
    // Invoke the actual operator once, without client retries. All Storage
    // reads, including the refused ones, have gone through TCP and the Engine.
    auto result = blockingWait(meta_->advanceEcFilePwrite(publish));
    {
      std::lock_guard lock(controlFault_.mutex);
      controlFault_.sharedReads.reset();
      controlFault_.publicationChild = Uuid::zero();
      controlFault_.damageReadReply = false;
      ASSERT_EQ(trace->busy.size(), refusals);
      ASSERT_FALSE(trace->changedGrant);
      const size_t total = all ? 4 : mixed ? 7 : ok ? 25 : 9;
      ASSERT_EQ(trace->requests.size(), total);
      ASSERT_EQ(trace->returnedAtRead.size(), total);
      EXPECT_EQ(trace->returning, total - refusals);
      if (total > 8) {
        EXPECT_EQ(trace->requests[8], trace->busy.front());
        for (size_t n = 8; n < total; ++n) EXPECT_EQ(trace->returnedAtRead[n], n);
      }
      if (ok) {
        EXPECT_EQ(trace->returningAtFirstSeal, 24u);
        EXPECT_EQ(trace->blocks[0], 0xfff);
        EXPECT_EQ(trace->blocks[1], 0xfff);
      }
      EXPECT_EQ(trace->workerSeals, ok ? 12u : 0u);
      EXPECT_TRUE(trace->verifierSeals.empty());
    }
    auto state = observe();
    ASSERT_OK(state);
    ASSERT_TRUE(state->record.allocations);
    EXPECT_EQ(serde::serialize(*state->record.allocations), allocations);
    if (!ok) {
      ASSERT_ERROR(result, mixed ? StorageClientCode::kProtocolMismatch : StorageClientCode::kResourceBusy);
      EXPECT_EQ(state->record.state, EcFileExecutionState::Bound);
      EXPECT_FALSE(state->record.drain);
    } else {
      ASSERT_OK(result);
      ASSERT_TRUE(result->progress.parent && result->progress.child);
      EXPECT_EQ(result->progress.parent->confirmedPrefix, payload.size());
      EXPECT_EQ(result->progress.child->state, EcFileChildState::Published);
      EXPECT_EQ(state->record.state, EcFileExecutionState::Published);
    }
  }
  auto replay = blockingWait(metaClient_->advanceEcFilePwrite(publish));
  ASSERT_OK(replay);
  ASSERT_TRUE(replay->progress.parent);
  EXPECT_EQ(replay->progress.parent->confirmedPrefix, payload.size());
  auto latest = blockingWait(metaClient_->openEcFileSession(open));
  ASSERT_OK(latest);
  EXPECT_EQ(latest->root.sequence, created->root.sequence + 1);
  publish.action = EcFileAdvanceAction::CleanupChild;
  publish.outputRevocation = Uuid::random();
  publish.sourceRevocation = Uuid::random();
  auto cleaned = blockingWait(metaClient_->advanceEcFilePwrite(publish));
  ASSERT_OK(cleaned);
  EXPECT_TRUE(cleaned->progress.outputDrained && cleaned->progress.sourceReleased);
  auto close = request<CloseEcFileSessionReq>();
  close.object = publish.object;
  close.session = publish.session;
  ASSERT_OK(blockingWait(metaClient_->closeEcFileSession(close)));
}

TEST_F(TestEcPublicationAdmission, ThrowingExchangeRetainsOnlyTheVerifiedDrainPrefix) {
  ASSERT_NO_FATAL_FAILURE(checkInterruptedExchange(std::nullopt));
  ASSERT_NO_FATAL_FAILURE(checkInterruptedExchange(ReceiptCommitEngine::Fault::Discard));
  ASSERT_NO_FATAL_FAILURE(checkInterruptedExchange(ReceiptCommitEngine::Fault::LoseReply));
}

void TestEcPublicationAdmission::checkInterruptedExchange(std::optional<ReceiptCommitEngine::Fault> fault) {
  using Fault = ReceiptCommitEngine::Fault;
  const bool retained = fault != Fault::Discard;
  const auto label = !fault ? "normal" : retained ? "committed" : "discarded";
  SCOPED_TRACE(label);
  auto open = request<OpenEcFileSessionReq>();
  open.createNew = true;
  open.path = PathAt(parent_, fmt::format("throw-during-drain-{}", label));
  open.shardBytes = kShardBytes;
  open.session = Uuid::random();
  open.rights = kEcSessionWrite;
  open.perm = Permission{0600};
  auto created = blockingWait(metaClient_->openEcFileSession(open));
  ASSERT_OK(created);
  AdvanceEcFilePwriteReq publish;
  ASSERT_NO_FATAL_FAILURE(writePatch(*created, 0, bytes(3 * kShardBytes + 19, 66), false, publish, true));
  publish.action = EcFileAdvanceAction::Publish;
  const EcOwner owner{user_.uid, metaClientId_.uuid};
  EcV2Coordinator coordinator(metaConfig_, mgmtd_, storageClient_);
  ASSERT_OK(coordinator.checkEnabled());
  auto identities = coordinator.loadedKeyFileIdentities();
  ASSERT_OK(identities);
  auto rmw = storage::EcRmwKey::loadFile(rmwKeyPath_.string(), *identities);
  ASSERT_OK(rmw);
  auto issuer = EcRmwPlanIssuer::create(
      {authority_, metaConfig_.ec_rmw_grant_ttl_seconds(), detail::EcRmwClockFault::wall}, kv_,
      std::shared_ptr<const storage::EcRmwKey>(std::move(*rmw)), coordinator.sharedDataKey());
  ASSERT_OK(issuer);
  auto probe = std::make_shared<ControlFailure::PublicationAckProbe>();
  probe->child = publish.child;
  {
    std::lock_guard lock(controlFault_.mutex);
    controlFault_.publicationAck = probe;
  }
  auto db = kv_;
  std::shared_ptr<ReceiptCommitEngine> uncertain;
  if (fault) {
    auto row = ec_tree_detail::idKey(kv::KeyPrefix::EcFileExecution, publish.object, publish.child);
    uncertain = std::make_shared<ReceiptCommitEngine>(*kv_, std::move(row), *fault);
    uncertain->armed = false;
    db = uncertain;
  }
  // Let endpoint 0 return its actual signed ACK. Interrupt the next
  // exchange before dispatch. No timeout or system clock adjustment.
  bool threw = false;
  auto tick = [&]() -> uint64_t {
    std::lock_guard lock(controlFault_.mutex);
    if (probe->calls == 1 && !threw) {
      threw = true;
      // Arm the exact output row only after Closing committed. Drop the
      // next receipt transaction either before or after its FDB commit.
      if (uncertain) uncertain->armed = true;
      throw std::runtime_error("interrupted publication exchange");
    }
    return detail::EcRmwClockFault::wall();
  };
  auto route = [&](const EcV2PhysicalEndpoint &ep) { return coordinator.route(ep); };
  // This legacy fault deliberately throws from the wall-clock callback.
  auto verifier = EcRmwPublicationVerifier::create(
      {authority_, tick, route, 1, false, 4, EcDrainAuthorization::LegacyTimed}, db, *issuer,
                                                    storageClient_, coordinator.sharedControlKey());
  ASSERT_OK(verifier);
  auto result = blockingWait((*verifier)->verify(publish.object, owner, publish.child, control()));
  ASSERT_ERROR(result, fault ? TransactionCode::kMaybeCommitted : StorageCode::kEcSealOutcomeUnknown);
  if (uncertain) {
    ASSERT_EQ(uncertain->attempts, 1u);
    ASSERT_EQ(uncertain->committed, retained ? 1u : 0u);
    ASSERT_EQ(uncertain->conflicts, 0u);
  }
  auto observe = [&] {
    auto raw = kv_->createReadWriteTransaction();
    EcFileTreeTxnBudget tx(*raw, EcFileTreeTxnBudget::Profile::Rmw);
    return blockingWait(EcFileExecutionCatalog::get(tx, owner, publish.object, publish.child));
  };
  auto stopped = observe();
  ASSERT_OK(stopped);
  ASSERT_EQ(stopped->record.state, EcFileExecutionState::Closing);
  ASSERT_TRUE(stopped->record.drain);
  const auto &d = *stopped->record.drain;
  ASSERT_EQ(d.identity.endpoints.count, 12u);
  {
    std::lock_guard lock(controlFault_.mutex);
    ASSERT_TRUE(threw);
    ASSERT_EQ(probe->calls, 1u);
    if (retained) probe->withhold = d.identity.endpoints.endpoints[0].placement.target;
  }
  ASSERT_EQ(d.observations[0].has_value(), retained);
  if (retained) {
    const auto &ack = *d.observations[0];
    ASSERT_OK(EcVerifiedDrainAck::verify(coordinator.controlKey(), d, 0, ack.request, ack.ack));
  }
  for (size_t n = 1; n < d.observations.size(); ++n) ASSERT_FALSE(d.observations[n]);
  auto unchanged = blockingWait(metaClient_->openEcFileSession(open));
  ASSERT_OK(unchanged);
  ASSERT_EQ(unchanged->root.sequence, created->root.sequence);
  ASSERT_EQ(unchanged->root.root, created->root.root);
  auto completed = blockingWait(metaClient_->advanceEcFilePwrite(publish));
  ASSERT_OK(completed);
  {
    std::lock_guard lock(controlFault_.mutex);
    EXPECT_EQ(probe->calls, retained ? 12u : 13u);
    EXPECT_EQ(probe->repeated, 0u);
    RecordProperty(fmt::format("interrupted_{}_revokes", label), static_cast<int>(probe->calls));
    controlFault_.publicationAck.reset();
  }
  auto published = observe();
  ASSERT_OK(published);
  ASSERT_EQ(published->record.state, EcFileExecutionState::Published);
  ASSERT_TRUE(published->record.drain);
  EXPECT_EQ(serde::serialize(published->record.drain->identity), serde::serialize(d.identity));
  ASSERT_TRUE(published->record.drain->observations[0]);
  const auto &first = *published->record.drain->observations[0];
  ASSERT_OK(EcVerifiedDrainAck::verify(coordinator.controlKey(), *published->record.drain, 0, first.request, first.ack));
  if (retained) EXPECT_EQ(serde::serialize(first), serde::serialize(*d.observations[0]));
  publish.action = EcFileAdvanceAction::CleanupChild;
  publish.outputRevocation = Uuid::random();
  publish.sourceRevocation = Uuid::random();
  auto closed = blockingWait(metaClient_->advanceEcFilePwrite(publish));
  ASSERT_OK(closed);
  EXPECT_TRUE(closed->progress.outputDrained && closed->progress.sourceReleased);
  auto end = request<CloseEcFileSessionReq>();
  end.object = publish.object;
  end.session = publish.session;
  ASSERT_OK(blockingWait(metaClient_->closeEcFileSession(end)));
}

// Only the verifier sees this wrapper. Its issuer retains the real engine,
// so issuance cannot consume the one exact Bound -> Closing commit cut.
class RmwClosingCommitEngine final : public kv::IKVEngine {
 public:
  enum class Cut { Discard, LoseReply };
  RmwClosingCommitEngine(kv::IKVEngine &db, EcFileExecutionRecord before, Cut cut)
      : db_(db), before_(std::move(before)), cut_(cut),
        key_(ec_tree_detail::idKey(kv::KeyPrefix::EcFileExecution,
                                  before_.child.intent.object, before_.child.intent.child)) {}
  std::unique_ptr<kv::IReadOnlyTransaction> createReadonlyTransaction() override {
    return db_.createReadonlyTransaction();
  }
  std::unique_ptr<kv::IReadWriteTransaction> createReadWriteTransaction() override {
    auto raw = db_.createReadWriteTransaction();
    if (!raw) return raw;
    return std::make_unique<Transaction>(*this, std::move(raw));
  }
  size_t attempts = 0, committed = 0, setupErrors = 0;
  std::optional<EcV2DrainRecord> closing;

 private:
  class Transaction final : public RangeCountingTransaction {
   public:
    Transaction(RmwClosingCommitEngine &parent, std::unique_ptr<kv::IReadWriteTransaction> raw)
        : RangeCountingTransaction(*raw), parent_(parent), raw_(std::move(raw)) {}
    CoTryTask<void> set(std::string_view key, std::string_view value) override {
      EcFileExecutionRecord record;
      const auto &before = parent_.before_;
      if (key != parent_.key_ || !serde::deserialize(record, value) ||
          before.state != EcFileExecutionState::Bound || before.drain ||
          record.version != kEcFileMutationVersion || record.state != EcFileExecutionState::Closing ||
          !record.drain || !record.drain->verifiedManifest ||
          !ec_v2_lifecycle::same(record.child, before.child) || record.ownerKind != before.ownerKind ||
          record.planDigest != before.planDigest || record.contentSha256 != before.contentSha256 ||
          !ec_v2_lifecycle::same(record.allocations, before.allocations) ||
          !ec_v2_lifecycle::same(record.candidates, before.candidates)) {
        ++parent_.setupErrors;
        co_return makeError(StatusCode::kDataCorruption);
      }
      const auto &drain = *record.drain;
      if (!ec_v2_lifecycle::drainValid(drain) || drain.state != EcV2DrainState::Closing ||
          drain.identity.object != before.child.intent.object || drain.identity.scopeId != before.child.intent.child ||
          drain.identity.kind != storage::EcGrantScope::WriteOperation ||
          !ec_v2_lifecycle::same(drain.identity.owner, before.child.owner) ||
          drain.identity.endpoints.count != 12 || drain.verifiedContentSha256 != before.contentSha256 ||
          std::any_of(drain.observations.begin(), drain.observations.end(), [](const auto &ack) { return bool(ack); }) ||
          std::any_of(drain.retirements.begin(), drain.retirements.end(), [](const auto &ref) { return bool(ref); })) {
        ++parent_.setupErrors;
        co_return makeError(StatusCode::kDataCorruption);
      }
      if (parent_.closing || sets || clears) {
        ++parent_.setupErrors;
        co_return makeError(StatusCode::kDataCorruption);
      }
      parent_.closing = drain;
      co_return co_await RangeCountingTransaction::set(key, value);
    }
    CoTryTask<void> clear(std::string_view) override { return unexpectedMutation(); }
    CoTryTask<void> setVersionstampedKey(std::string_view, uint32_t, std::string_view) override {
      return unexpectedMutation();
    }
    CoTryTask<void> setVersionstampedValue(std::string_view, std::string_view, uint32_t) override {
      return unexpectedMutation();
    }
    CoTryTask<void> commit() override {
      if (!sets && !clears) co_return co_await RangeCountingTransaction::commit();
      if (sets != 1 || clears || !parent_.closing || ++parent_.attempts != 1) {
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
    RmwClosingCommitEngine &parent_;
    std::unique_ptr<kv::IReadWriteTransaction> raw_;
  };
  kv::IKVEngine &db_;
  const EcFileExecutionRecord before_;
  const Cut cut_;
  const std::string key_;
};

TEST_F(TestEcPublicationAdmission, CertificatePublicationDoesNotRevokeAcrossAnUnknownClosingCommit) {
  using Cut = RmwClosingCommitEngine::Cut;
  for (const auto cut : {Cut::Discard, Cut::LoseReply}) {
    const bool committed = cut == Cut::LoseReply;
    SCOPED_TRACE(committed ? "committed-closing" : "discarded-closing");
    auto open = request<OpenEcFileSessionReq>();
    open.createNew = true;
    open.path = PathAt(parent_, committed ? "closing-lost-reply" : "closing-discarded");
    open.shardBytes = kShardBytes;
    open.session = Uuid::random();
    open.rights = kEcSessionWrite;
    open.perm = Permission{0600};
    auto created = blockingWait(metaClient_->openEcFileSession(open));
    ASSERT_OK(created);
    AdvanceEcFilePwriteReq publish;
    ASSERT_NO_FATAL_FAILURE(writePatch(*created, 0, bytes(3 * kShardBytes + 19, 79), false, publish, true));
    publish.action = EcFileAdvanceAction::Publish;
    const EcOwner owner{user_.uid, metaClientId_.uuid};
    auto observe = [&] {
      auto raw = kv_->createReadWriteTransaction();
      EcFileTreeTxnBudget tx(*raw, EcFileTreeTxnBudget::Profile::Rmw);
      return blockingWait(EcFileExecutionCatalog::get(tx, owner, publish.object, publish.child));
    };
    auto before = observe();
    ASSERT_OK(before);
    ASSERT_EQ(before->record.state, EcFileExecutionState::Bound);
    ASSERT_FALSE(before->record.drain);
    EcV2Coordinator coordinator(metaConfig_, mgmtd_, storageClient_);
    ASSERT_OK(coordinator.checkEnabled());
    auto identities = coordinator.loadedKeyFileIdentities();
    ASSERT_OK(identities);
    auto rmw = storage::EcRmwKey::loadFile(rmwKeyPath_.string(), *identities);
    ASSERT_OK(rmw);
    // The issuer's ordinary issuance transaction stays on the real engine.
    auto issuer = EcRmwPlanIssuer::create(
        {authority_, metaConfig_.ec_rmw_grant_ttl_seconds(), detail::EcRmwClockFault::wall}, kv_,
        std::shared_ptr<const storage::EcRmwKey>(std::move(*rmw)), coordinator.sharedDataKey());
    ASSERT_OK(issuer);
    auto cutEngine = std::make_shared<RmwClosingCommitEngine>(*kv_, before->record, cut);
    std::atomic<size_t> wallSamples{0};
    auto wall = [&] {
      return wallSamples.fetch_add(1) % 2 ? uint64_t{0} : std::numeric_limits<uint64_t>::max();
    };
    auto route = [&](const EcV2PhysicalEndpoint &endpoint) { return coordinator.route(endpoint); };
    const EcRmwPublicationVerifier::Config config{
        authority_, wall, route, 1, false, 4, EcDrainAuthorization::Certificate};
    auto verifier = EcRmwPublicationVerifier::create(config, cutEngine, *issuer,
                                                    storageClient_, coordinator.sharedControlKey());
    ASSERT_OK(verifier);
    auto revokes = [&] {
      std::lock_guard lock(controlFault_.mutex);
      return controlFault_.actualRevokes;
    };
    const auto prior = revokes();
    ASSERT_ERROR(blockingWait((*verifier)->verify(publish.object, owner, publish.child, control())),
                 TransactionCode::kMaybeCommitted);
    ASSERT_EQ(cutEngine->attempts, 1u);
    ASSERT_EQ(cutEngine->committed, committed ? 1u : 0u);
    ASSERT_EQ(cutEngine->setupErrors, 0u);
    ASSERT_TRUE(cutEngine->closing);
    ASSERT_EQ(revokes(), prior);
    ASSERT_EQ(wallSamples.load(), 0u);
    auto stopped = observe();
    ASSERT_OK(stopped);
    ASSERT_EQ(stopped->record.state, committed ? EcFileExecutionState::Closing : EcFileExecutionState::Bound);
    ASSERT_EQ(stopped->record.drain.has_value(), committed);
    if (committed) ASSERT_TRUE(ec_v2_lifecycle::same(*stopped->record.drain, *cutEngine->closing));
    auto unchanged = blockingWait(metaClient_->openEcFileSession(open));
    ASSERT_OK(unchanged);
    ASSERT_EQ(unchanged->root.sequence, created->root.sequence);
    ASSERT_EQ(unchanged->root.root, created->root.root);
    // Reconstruct the verifier on the real engine. Only its fresh committed
    // observation may resume an acknowledged or previously ambiguous T0.
    verifier->reset();
    auto recovered = EcRmwPublicationVerifier::create(config, kv_, *issuer,
                                                     storageClient_, coordinator.sharedControlKey());
    ASSERT_OK(recovered);
    ASSERT_OK(blockingWait((*recovered)->verify(publish.object, owner, publish.child, control())));
    ASSERT_EQ(wallSamples.load(), 0u);
    ASSERT_EQ(revokes(), prior + 12u);
    auto drained = observe();
    ASSERT_OK(drained);
    ASSERT_EQ(drained->record.state, EcFileExecutionState::Drained);
    ASSERT_TRUE(drained->record.drain);
    const auto &d = *drained->record.drain;
    if (committed) ASSERT_TRUE(ec_v2_lifecycle::same(d.identity, cutEngine->closing->identity));
    for (size_t i = 0; i != d.identity.endpoints.count; ++i) {
      ASSERT_TRUE(d.observations[i]);
      const auto &ack = *d.observations[i];
      ASSERT_EQ(ack.request.claims.version, storage::kEcScopeControlCertificateVersion);
      ASSERT_EQ(ack.ack.claims.version, storage::kEcScopeControlCertificateVersion);
      ASSERT_OK(EcVerifiedDrainAck::verify(coordinator.controlKey(), d, i, ack.request, ack.ack));
    }
    ASSERT_OK(blockingWait(metaClient_->advanceEcFilePwrite(publish)));
    ASSERT_EQ(revokes(), prior + 12u);
    auto published = observe();
    ASSERT_OK(published);
    ASSERT_EQ(published->record.state, EcFileExecutionState::Published);
    ASSERT_TRUE(published->record.drain);
    ASSERT_TRUE(ec_v2_lifecycle::same(published->record.drain->identity, d.identity));
    publish.action = EcFileAdvanceAction::CleanupChild;
    publish.outputRevocation = Uuid::random();
    publish.sourceRevocation = Uuid::random();
    auto cleaned = blockingWait(metaClient_->advanceEcFilePwrite(publish));
    ASSERT_OK(cleaned);
    EXPECT_TRUE(cleaned->progress.outputDrained && cleaned->progress.sourceReleased);
    auto end = request<CloseEcFileSessionReq>();
    end.object = publish.object;
    end.session = publish.session;
    ASSERT_OK(blockingWait(metaClient_->closeEcFileSession(end)));
  }
}
