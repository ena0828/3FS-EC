// Actual private FDB/Meta/TCP/Engine path. The mask is a controlled erasure
// selection, not an assertion that a physical machine has failed.
class TestEcFileNativeRepair : public TestEcFileNativeWrite {
 protected:
  bool enableHelperIssuance() const override { return true; }
  void checkFullAccess(const EcFileRepairAccess &a, const EcFileRepairIntent &intent) {
    const bool legacy = metaConfig_.ec_v2_stage_legacy_timing();
    const auto expected = legacy ? kEcAllShards : uint16_t(kEcAllShards & ~intent.replacementMask);
    auto present = a.reads.presentMask();
    ASSERT_OK(present);
    ASSERT_EQ(*present, expected);
    const auto check = [&](const storage::EcCapabilityV2 &grant, const EcV2AllocationBinding &allocation,
                           storage::EcGrantScope scope, const Uuid &id, uint16_t rights) {
      const auto &c = grant.claims;
      EXPECT_EQ(c.version, legacy ? storage::kEcGrantVersionV2 : storage::kEcReceiverGrantVersion);
      EXPECT_EQ(c.scopeKind, scope);
      EXPECT_EQ(c.scopeId, id);
      EXPECT_EQ(c.scopeObject, intent.object.incarnation);
      EXPECT_EQ(c.ownerUid, intent.owner.uid);
      EXPECT_EQ(c.clientNamespace, intent.owner.client);
      EXPECT_EQ(c.rights, rights);
      EXPECT_TRUE(serde::equals(c.identity, allocation.fragment.identity));
      EXPECT_EQ(c.fragmentOperationId, allocation.fragment.operation);
      EXPECT_EQ(c.nodeId, allocation.fragment.placement.node);
      EXPECT_EQ(c.chainId, allocation.fragment.placement.chain);
      EXPECT_EQ(c.targetId, allocation.fragment.placement.target);
      EXPECT_EQ(c.engineUuid, allocation.engineUuid);
      EXPECT_EQ(c.targetIncarnation, allocation.targetIncarnation);
      auto digest = storage::digestEcIntegrityV2(allocation.fragment.identity, allocation.fragment.integrity);
      ASSERT_OK(digest);
      EXPECT_EQ(c.integrityDigest, *digest);
      EXPECT_EQ(c.expectedLength, allocation.fragment.integrity.wholeLength);
      EXPECT_EQ(c.expectedCrc32c, allocation.fragment.integrity.wholeCrc32c);
      if (legacy) {
        EXPECT_EQ(c.receiver, storage::EcDataWindow{});
        EXPECT_GT(c.expiresAtSeconds, c.issuedAtSeconds);
      } else {
        EXPECT_EQ(c.issuedAtSeconds, 0u);
        EXPECT_EQ(c.expiresAtSeconds, 0u);
        EXPECT_FALSE(c.receiver.runtime.is_nil());
        EXPECT_GT(c.receiver.expiresBootMicros, c.receiver.issuedBootMicros);
      }
    };
    for (size_t n = 0; n != 12; ++n) {
      if (expected & (1u << n)) {
        ASSERT_NO_FATAL_FAILURE(check(a.reads[n], a.sources[n], storage::EcGrantScope::ReadPin,
                                      intent.sourcePin, uint16_t(storage::EcGrantRightV2::ReadBlock)));
      } else {
        EXPECT_EQ(serde::serialize(a.reads[n]), serde::serialize(storage::EcCapabilityV2{}));
      }
      ASSERT_NO_FATAL_FAILURE(check(a.writes[n], a.targets[n], storage::EcGrantScope::WriteOperation,
                                    intent.child, storage::kEcGrantAllRightsV2));
    }
    for (size_t n = 0; n != 10; ++n)
      ASSERT_NO_FATAL_FAILURE(check(a.pipelineReads[n], a.sources[intent.selection.sourceOrder[n]],
          storage::EcGrantScope::WriteOperation, intent.child, uint16_t(storage::EcGrantRightV2::ReadBlock)));
    const bool helper = intent.mode == EcFileRepairMode::HelperChain || intent.mode == EcFileRepairMode::HelperChainDirect;
    ASSERT_EQ(a.helpers.has_value(), helper);
    if (helper) {
      auto plan = storage::EcRepairPlan::create(a.plan);
      auto key = storage::EcHelperKey::loadFile(helperKeyPath_.string());
      ASSERT_OK(plan);
      ASSERT_OK(key);
      for (uint8_t n = 0; n != 10; ++n) {
        const auto &h = (*a.helpers)[n];
        EXPECT_EQ(h.claims.version, legacy ? storage::kEcHelperVersion : storage::kEcReceiverHelperVersion);
        const auto at = legacy ? storage::EcGrantTime(h.claims.issuedAtSeconds)
            : storage::EcGrantTime::receiver(h.claims.receiver.runtime, h.claims.receiver.issuedBootMicros);
        ASSERT_OK(storage::verifyEcHelperGrant(**key, h, **plan, a.plan.sources[n].endpoint, n, 0, at));
      }
    }
  }
  void checkRepairReceipt(const EcFileRepairIntent &i, const EcV2DrainRecord &drain) {
    auto owner = request<QueryEcFileRepairReq>();
    owner.intent = i;
    auto admin = fileOutputRequest({i.object, i.owner, i.operation, i.child, EcFileOutputOwner::Repair});
    ASSERT_OK(admin);
    auto shared = request<QueryEcSharedRepairOutputsReq>();
    shared.user = admin->user;
    shared.identity = admin->identity;
    checkProgressReceipt(drain, [&](status_code_t expected) {
      EXPECT_EQ(replyCode(blockingWait(metaClient_->queryEcFileRepair(owner))), expected);
      if (isEcSharedRepairVersion(i.version)) {
        EXPECT_EQ(replyCode(blockingWait(metaClient_->queryEcSharedRepairOutputs(shared))), expected);
      } else {
        EXPECT_EQ(replyCode(blockingWait(metaClient_->queryEcFileOutput(*admin))), expected);
      }
    });
  }
  using LocalFault = ReplacementReadbackTrace::Fault;
  struct ReadbackFault {
    uint32_t blocks;
    uint16_t window;
    bool expectBatch;
    LocalFault local = LocalFault::None;
    bool refuseOnce = false;
  };
  void exerciseSharedFileRepairs(std::initializer_list<std::pair<uint16_t, EcFileRepairMode>> cases,
                                 std::optional<ReadbackFault> fault = std::nullopt, bool writeFirst = false);
  void rejectMissingReplacement();
  enum class PeerRepair { Full, Shared, SharedDirect };
  enum class PeerFault { NextBatch, Timeout, Busy, Damaged, DifferentEndpoint };
  void publishWithPeerReceipt(PeerRepair layout, PeerFault fault = PeerFault::NextBatch);
  enum class StopAfter { PendingWrite, WriteFirstPending, LostCopyBegin, LastCopySeal, LastCopySealWithLegacyBegin };
  void recoverInterruptedTransfer(EcFileRepairMode mode, uint16_t mask, size_t shard, bool reusePrefix = false,
                                  StopAfter stop = StopAfter::PendingWrite);
};
class TestEcMutationSourceBatch : public TestEcFileNativeRepair {
 protected:
  uint32_t mutationSourceBatch() const override { return 4; }
  void exerciseSourcePrefixes(bool legacy);
};

void TestEcMutationSourceBatch::exerciseSourcePrefixes(bool legacy) {
  using namespace hf3fs::client::ec;
  if (legacy) {
    metaConfig_.set_ec_v2_stage_legacy_timing(true);
    ASSERT_NO_FATAL_FAILURE(restartCoordinator());
  }
  ASSERT_EQ(metaConfig_.ec_mutation_source_ack_batch(), 4u);
  ASSERT_EQ(metaConfig_.ec_publication_ack_batch(), 1u);
  ASSERT_EQ(metaConfig_.ec_tree_read_ack_batch(), 1u);
  auto open = request<OpenEcFileSessionReq>();
  open.createNew = true;
  open.path = PathAt(parent_, "source-prefix");
  open.session = Uuid::random();
  open.shardBytes = kShardBytes;
  open.rights = 3;
  open.perm = Permission{0600};
  auto opened = blockingWait(metaClient_->openEcFileSession(open));
  ASSERT_OK(opened);
  AdvanceEcFilePwriteReq write;
  ASSERT_NO_FATAL_FAILURE(writePatch(*opened, 0, bytes(3 * kShardBytes + 17, 51), false, write));
  opened = blockingWait(metaClient_->openEcFileSession(open));
  ASSERT_OK(opened);

  const auto ctl = [] { return EcStripeControl{SteadyClock::now() + std::chrono::seconds(120), {}}; };
  auto metadata = std::shared_ptr<meta::client::MetaClient>(metaClient_.get(), [](auto *) {});
  auto client = EcFileRepairClient::connect(metadata, storageClient_, mgmtd_, user_, metaClientId_.uuid);
  ASSERT_OK(client);
  auto run = prepareEcTreeRepair(opened->session, opened->root, "source-prefix", 0, 1,
                                 EcFileRepairMode::ClientPipeline, {1, 2, 3, 4, 5, 6, 7, 8, 9, 10}, 1,
                                 hf3fs::client::ec::EcFileRepairLayout::Shared);
  ASSERT_OK(run);
  auto journal = EcTreeRepairJournal::create(std::filesystem::path(traces_.path().string()) / "prefix", *run);
  ASSERT_OK(journal);
  auto begin = request<BeginEcFileRepairReq>();
  begin.intent = run->intent;
  begin.uuid = run->intent.request;
  ASSERT_OK(blockingWait(metaClient_->beginEcFileRepair(begin)));
  auto prepare = request<PrepareEcSharedFileRepairReq>();
  prepare.uuid = run->prepareRequest;
  prepare.intent = run->intent;
  auto issued = blockingWait(metaClient_->prepareEcSharedFileRepair(prepare));
  ASSERT_OK(issued);
  ASSERT_TRUE(issued->access);
  auto published = (*client)->repair(**journal, ctl());
  ASSERT_FALSE(published.failure);
  ASSERT_TRUE(published.progress.record && published.progress.record->state == EcFileRepairState::Published);
  ASSERT_TRUE(published.progress.outputDrained);
  ASSERT_FALSE(published.progress.sourceReleased);
  auto scopeKey = storage::EcScopeControlKey::loadFile(controlKeyPath_.string());
  ASSERT_OK(scopeKey);
  const auto pin = EcFileRepairCatalog::sourceIntent(*published.progress.record);
  const auto observe = [&] {
    auto raw = kv_->createReadWriteTransaction();
    EcFileTreeTxnBudget tx(*raw, EcFileTreeTxnBudget::Profile::Repair);
    return blockingWait(EcTreeSourcePinCatalog::query(tx, pin));
  };
  auto source = observe();
  ASSERT_OK(source);
  ASSERT_EQ(source->state, EcTreeSourcePinState::Active);
  ASSERT_EQ(source->endpoints.count, 12);
  auto close = request<CloseEcFileRepairDebtReq>();
  close.intent = run->intent;
  close.uuid = run->closeRequest;
  close.outputRevocation = run->outputRevocation;
  close.sourceRevocation = run->sourceRevocation;
  auto probe = std::make_shared<ControlFailure::SourceBatchProbe>();
  probe->pin = pin;
  probe->db = kv_;
  {
    std::lock_guard lock(controlFault_.mutex);
    controlFault_.sourceBatch = probe;
  }
  std::array<std::string, 12> durable{};
  auto checkpoint = [&](size_t first, size_t stop, bool released) {
    auto saved = observe();
    ASSERT_OK(saved);
    ASSERT_TRUE(saved->drain);
    ASSERT_EQ(saved->state, released ? EcTreeSourcePinState::Released : EcTreeSourcePinState::Closing);
    const auto &drain = *saved->drain;
    EXPECT_EQ(drain.identity.scopeId, pin.pin);
    EXPECT_EQ(drain.identity.revocationId, close.sourceRevocation);
    EXPECT_EQ(drain.identity.endpoints.digest, source->endpoints.digest);
    for (size_t n = 0; n < 12; ++n) {
      ASSERT_FALSE(drain.retirements[n]);
      const auto &observation = drain.observations[n];
      ASSERT_EQ(observation.has_value(), n < stop);
      if (!observation) continue;
      ASSERT_OK(EcVerifiedDrainAck::verify(**scopeKey, drain, n, observation->request, observation->ack));
      if (n < first) EXPECT_EQ(serde::serialize(*observation), durable[n]);
      else durable[n] = serde::serialize(*observation);
    }
    std::lock_guard lock(controlFault_.mutex);
    auto &events = probe->beforeReply;
    const auto count = stop - first + (released ? 0 : 1);
    ASSERT_GE(events.size(), count);
    for (size_t i = 0; i < count; ++i) {
      EXPECT_EQ(events[i].first, first + i);
      EXPECT_EQ(events[i].second, first + (i / 4) * 4);
    }
    // A retry may only contact the endpoint whose reply was unavailable.
    for (size_t i = count; i < events.size(); ++i) {
      ASSERT_FALSE(released);
      EXPECT_EQ(events[i].first, stop);
      const auto beforeFlush = first + ((stop - first) / 4) * 4;
      EXPECT_TRUE(events[i].second == stop || events[i].second == beforeFlush);
    }
    events.clear();
  };

  // Hold an actual admission on the sixth source. The V2 child is already
  // terminal, but it has not revoked these independent ReadPin grants.
  const auto &reads = issued->access->sourceReads;
  auto held = std::find_if(reads.begin(), reads.end(), [&](const auto &g) {
    return g.claims.targetId == source->endpoints.endpoints[5].placement.target;
  });
  ASSERT_NE(held, reads.end());
  ASSERT_EQ(held->claims.scopeKind, storage::EcGrantScope::ReadPin);
  ASSERT_EQ(held->claims.scopeId, pin.pin);
  storage::EcReadBlockV2Req oldRead;
  oldRead.request = access(source->allocations[held->claims.identity.shard]);
  oldRead.grant = *held;
  oldRead.blockIndex = 0;
  ASSERT_OK(blockingWait(storageClient_->readEcBlockV2Controlled(oldRead, control())));
  {
    auto target = components_->targetMap.getByTargetId(held->claims.targetId);
    ASSERT_OK(target);
    auto state = (*target)->storageTarget->ecScopeState();
    ASSERT_OK(state);
    storage::EcScopeBinding ticketKey{};
    ticketKey.target = state->second;
    ticketKey.kind = static_cast<uint8_t>(held->claims.scopeKind);
    ticketKey.owner_uid = pin.owner.uid.toUnderType();
    std::copy(std::begin(pin.object.incarnation.data), std::end(pin.object.incarnation.data), ticketKey.object.begin());
    std::copy(std::begin(pin.pin.data), std::end(pin.pin.data), ticketKey.scope.begin());
    std::copy(std::begin(pin.owner.client.data), std::end(pin.owner.client.data), ticketKey.client_namespace.begin());
    auto ticket = state->first->tryAdmit(ticketKey);
    ASSERT_OK(ticket);
    ASSERT_ERROR(blockingWait(metaClient_->closeEcFileRepairDebt(close)), StorageClientCode::kResourceBusy);
    ASSERT_NO_FATAL_FAILURE(checkpoint(0, 5, false));
  }
  {
    std::lock_guard lock(controlFault_.mutex);
    probe->withhold = 10;
  }
  auto interrupted = blockingWait(metaClient_->closeEcFileRepairDebt(close));
  ASSERT_FALSE(interrupted);
  ASSERT_NO_FATAL_FAILURE(checkpoint(5, 10, false));
  auto afterLoss = observe();
  ASSERT_OK(afterLoss);
  ASSERT_TRUE(afterLoss->drain);
  {
    std::lock_guard lock(controlFault_.mutex);
    ASSERT_TRUE(probe->withheld);
    const auto &proof = *probe->withheld;
    ASSERT_OK(EcVerifiedDrainAck::verify(**scopeKey, *afterLoss->drain, 10, proof.request, proof.ack));
    probe->withhold = 12;
  }
  ASSERT_NO_FATAL_FAILURE(checkRepairReceipt(run->intent, *afterLoss->drain));
  auto unchanged = (*client)->query(**journal, ctl());
  ASSERT_FALSE(unchanged.failure);
  ASSERT_TRUE(unchanged.progress.record);
  EXPECT_EQ(unchanged.progress.record->state, EcFileRepairState::Published);
  EXPECT_TRUE(unchanged.progress.outputDrained);
  EXPECT_FALSE(unchanged.progress.sourceReleased);
  if (!legacy) {
    // Endpoint five has a persisted T0 while this receiver runtime is still
    // live. Its rejection therefore proves scope closure, not a stale boot.
    ASSERT_EQ(held->claims.version, storage::kEcReceiverGrantVersion);
    const auto now = storage::ecHelperBootMicros();
    ASSERT_TRUE(now);
    ASSERT_GE(*now, held->claims.receiver.issuedBootMicros);
    ASSERT_LT(*now, held->claims.receiver.expiresBootMicros);
    ASSERT_ERROR(blockingWait(storageClient_->readEcBlockV2Controlled(oldRead, control())), StatusCode::kTokenStale);
  }
  ASSERT_NO_FATAL_FAILURE(reopenStorageKeepingMeta());
  auto done = (*client)->closeDebt(**journal, ctl());
  ASSERT_FALSE(done.failure);
  ASSERT_TRUE(done.progress.outputDrained && done.progress.sourceReleased);
  ASSERT_NO_FATAL_FAILURE(checkpoint(10, 12, true));
  auto replayed = blockingWait(metaClient_->closeEcFileRepairDebt(close));
  ASSERT_OK(replayed);
  ASSERT_TRUE(replayed->progress.sourceReleased);
  ASSERT_NO_FATAL_FAILURE(checkpoint(12, 12, true));
  if (legacy) {
    // The unchanged legacy bearer reaches the restored twelve-endpoint T0;
    // unlike D3 it is not rejected first by a changed receiver runtime.
    const auto now = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    ASSERT_GE(now, held->claims.issuedAtSeconds);
    ASSERT_LT(now, held->claims.expiresAtSeconds);
    ASSERT_ERROR(blockingWait(storageClient_->readEcBlockV2Controlled(oldRead, control())), StatusCode::kTokenStale);
  } else {
    ASSERT_ERROR(blockingWait(storageClient_->readEcBlockV2Controlled(oldRead, control())), StatusCode::kAuthenticationFail);
  }
  auto end = request<CloseEcFileSessionReq>();
  end.object = run->intent.object;
  end.session = open.session;
  ASSERT_OK(blockingWait(metaClient_->closeEcFileSession(end)));
  RecordProperty("source_receipt_prefixes", "batch 4: pending at 5, lost ACK at 10, reopened to 12, replay 12");
}

TEST_F(TestEcMutationSourceBatch, CommitsOnlyDrainedPrefixesAndReplaysTheSameSource) {
  ASSERT_NO_FATAL_FAILURE(exerciseSourcePrefixes(false));
}

TEST_F(TestEcMutationSourceBatch, LegacyBearerReachesPersistedSourcePrefixesAfterReopen) {
  ASSERT_NO_FATAL_FAILURE(exerciseSourcePrefixes(true));
}

// Hold the reply for endpoint 0. A peer records the first endpoint of
// the following batch. Its subsequent replies will not be delivered.
void TestEcFileNativeRepair::publishWithPeerReceipt(PeerRepair layout, PeerFault fault) {
  using namespace hf3fs::client::ec;
  using Tx = EcFileTreeTxnBudget;
  using LayoutKind = hf3fs::client::ec::EcFileRepairLayout;
  const bool shared = layout != PeerRepair::Full;
  const bool direct = layout == PeerRepair::SharedDirect;
  const bool sameBatch = fault != PeerFault::NextBatch;
  const size_t batch = direct ? 4 : 1;
  ASSERT_EQ(metaConfig_.ec_publication_ack_batch(), batch);
  // Endpoint 0 is still paused. A batch of four learns the peer's receipt
  // at index 2 only when a withheld response forces a partial flush.
  const size_t peerIndex = sameBatch ? 2 : batch;
  const size_t withheld = fault == PeerFault::DifferentEndpoint ? 1 : peerIndex;
  const bool mustStop = fault == PeerFault::Damaged || fault == PeerFault::DifferentEndpoint;
  auto open = request<OpenEcFileSessionReq>();
  open.createNew = true;
  open.path = PathAt(parent_, "peer-receipt");
  open.shardBytes = kShardBytes;
  open.session = Uuid::random();
  open.rights = 3;
  open.perm = Permission{0600};
  auto opened = blockingWait(metaClient_->openEcFileSession(open));
  ASSERT_OK(opened);
  AdvanceEcFilePwriteReq write;
  ASSERT_NO_FATAL_FAILURE(writePatch(*opened, 0, bytes(3 * kShardBytes + 17, 79), false, write));
  opened = blockingWait(metaClient_->openEcFileSession(open));
  ASSERT_OK(opened);
  const auto mode = direct ? EcFileRepairMode::HelperChainDirect : EcFileRepairMode::ClientPipeline;
  auto run = prepareEcTreeRepair(opened->session, opened->root, "peer-receipt", 0, 3, mode,
                                 {2, 3, 4, 5, 6, 7, 8, 9, 10, 11}, 2,
                                 shared ? LayoutKind::Shared : LayoutKind::Full);
  ASSERT_OK(run);
  const auto &i = run->intent;
  auto journal = EcTreeRepairJournal::create(std::filesystem::path(traces_.path().string()) / "publication", *run);
  ASSERT_OK(journal);
  auto metadata = std::shared_ptr<meta::client::MetaClient>(metaClient_.get(), [](auto *) {});
  auto client = EcFileRepairClient::connect(metadata, storageClient_, mgmtd_, user_, metaClientId_.uuid);
  ASSERT_OK(client);
  auto key = storage::EcScopeControlKey::loadFile(controlKeyPath_.string());
  ASSERT_OK(key);
  const auto profile = shared ? Tx::Profile::Repair : Tx::Profile::Rmw;
  auto load = [&](EcV2DrainRecord &d) {
    auto raw = kv_->createReadWriteTransaction();
    ASSERT_TRUE(raw);
    Tx tx(*raw, profile);
    if (shared) {
      auto o = blockingWait(EcSharedRepairCatalog::get(tx, i.owner, i.object, i.child));
      ASSERT_OK(o);
      ASSERT_TRUE(o->drain);
      d = *o->drain;
    } else {
      auto o = blockingWait(EcFileExecutionCatalog::get(tx, i.owner, i.object, i.child));
      ASSERT_OK(o);
      ASSERT_TRUE(o->record.drain);
      d = *o->record.drain;
    }
  };
  auto gate = std::make_shared<PublicationReadGate>();
  auto probe = std::make_shared<ControlFailure::PublicationAckProbe>();
  probe->child = i.child;
  probe->first = gate;
  {
    std::lock_guard lock(controlFault_.mutex);
    controlFault_.publicationAck = probe;
  }
  const auto ctl = [] { return EcStripeControl{SteadyClock::now() + 120_s, {}}; };
  auto slow = std::async(std::launch::async, [&] { return (*client)->repair(**journal, ctl()); });
  auto unblock = folly::makeGuard([&] { gate->release.post(); });
  {
    std::unique_lock lock(gate->mutex);
    ASSERT_TRUE(gate->changed.wait_for(lock, std::chrono::seconds(60), [&] { return gate->entered; }));
  }
  EcV2DrainRecord d;
  ASSERT_NO_FATAL_FAILURE(load(d));
  ASSERT_EQ(d.state, EcV2DrainState::Closing);
  ASSERT_EQ(d.identity.scopeId, i.child);
  const size_t count = d.identity.endpoints.count;
  if (shared) {
    ASSERT_EQ(count, direct ? 12u : 2u);
  } else {
    ASSERT_GE(count, 12u);
  }
  ASSERT_LE(count, d.observations.size());
  for (const auto &ack : d.observations) ASSERT_FALSE(ack);
  auto peer = blockingWait(exchangeEcDrain(*storageClient_, d, peerIndex, **key, detail::EcRmwClockFault::wall, control()));
  ASSERT_OK(peer);
  ASSERT_OK(EcVerifiedDrainAck::verify(**key, d, peerIndex, peer->request, peer->ack));
  {
    auto raw = kv_->createReadWriteTransaction();
    ASSERT_TRUE(raw);
    Tx tx(*raw, profile);
    auto saved = shared ? blockingWait(EcSharedRepairCatalog::recordAck(
                              tx, i.owner, i.object, i.child, peerIndex, **key, peer->request, peer->ack))
                        : blockingWait(EcFileExecutionCatalog::recordAck(
                              tx, i.owner, i.object, i.child, peerIndex, **key, peer->request, peer->ack));
    ASSERT_OK(saved);
    ASSERT_TRUE(saved->observations[peerIndex]);
    ASSERT_FALSE(saved->observations[0]);
    ASSERT_OK(blockingWait(tx.commit()));
  }
  {
    std::lock_guard lock(controlFault_.mutex);
    ASSERT_EQ(probe->calls, 2u);
    probe->withhold = d.identity.endpoints.endpoints[withheld].placement.target;
    if (sameBatch) {
      probe->withheldError = fault == PeerFault::Damaged   ? StatusCode::kDataCorruption
                           : fault == PeerFault::Timeout ? StorageClientCode::kTimeout
                                                          : StorageClientCode::kResourceBusy;
    }
  }
  gate->release.post();
  unblock.dismiss();
  auto completed = slow.get();
  {
    std::lock_guard lock(controlFault_.mutex);
    EXPECT_EQ(probe->repeated, sameBatch ? 1u : 0u);
    EXPECT_EQ(probe->calls, mustStop ? withheld + 2 : count + size_t(sameBatch));
    controlFault_.publicationAck.reset();
  }
  if (mustStop) {
    ASSERT_TRUE(completed.failure);
    ASSERT_TRUE(probe->withheldError);
    EXPECT_EQ(completed.failure->code(), *probe->withheldError);
    EcV2DrainRecord interrupted;
    ASSERT_NO_FATAL_FAILURE(load(interrupted));
    ASSERT_EQ(interrupted.state, EcV2DrainState::Closing);
    EXPECT_EQ(serde::serialize(interrupted.identity), serde::serialize(d.identity));
    for (size_t n = 0; n < count; ++n)
      EXPECT_EQ(interrupted.observations[n].has_value(), n < withheld || n == peerIndex);
    completed = (*client)->repair(**journal, ctl());
  }
  ASSERT_FALSE(completed.failure) << (completed.failure ? completed.failure->describe() : "");
  ASSERT_TRUE(completed.progress.record);
  ASSERT_EQ(completed.progress.record->state, EcFileRepairState::Published);
  ASSERT_TRUE(completed.progress.outputDrained);
  const auto identity = serde::serialize(d.identity);
  ASSERT_NO_FATAL_FAILURE(load(d));
  ASSERT_EQ(d.state, EcV2DrainState::Published);
  ASSERT_EQ(serde::serialize(d.identity), identity);
  for (size_t n = 0; n < count; ++n) {
    ASSERT_TRUE(d.observations[n]);
    const auto &ack = *d.observations[n];
    ASSERT_OK(EcVerifiedDrainAck::verify(**key, d, n, ack.request, ack.ack));
  }
  EXPECT_EQ(serde::serialize(*d.observations[peerIndex]), serde::serialize(*peer));
  if (fault == PeerFault::NextBatch) {
    ASSERT_NO_FATAL_FAILURE(checkRepairReceipt(i, d));
  }
  auto closed = (*client)->closeDebt(**journal, ctl());
  ASSERT_FALSE(closed.failure);
  ASSERT_TRUE(closed.progress.sourceReleased);
  auto end = request<CloseEcFileSessionReq>();
  end.object = i.object;
  end.session = open.session;
  ASSERT_OK(blockingWait(metaClient_->closeEcFileSession(end)));
}

TEST_F(TestEcFileNativeRepair, FullPublicationSkipsThePeersCommittedReceipt) {
  publishWithPeerReceipt(PeerRepair::Full);
}

TEST_F(TestEcFileNativeRepair, SharedPublicationSkipsThePeersCommittedReceipt) {
  publishWithPeerReceipt(PeerRepair::Shared);
}

class TestEcPublicationAckBatch : public TestEcFileNativeRepair {
 protected:
  void SetUp() override {
    metaConfig_.set_ec_publication_ack_batch(4);
    TestEcFileNativeRepair::SetUp();
  }
};

TEST_F(TestEcPublicationAckBatch, SharedDirectSkipsAnAlreadyCommittedSourceInTheNextBatch) {
  publishWithPeerReceipt(PeerRepair::SharedDirect);
}

TEST_F(TestEcPublicationAckBatch, UsesCommittedEvidenceForTheTimedOutEndpoint) {
  publishWithPeerReceipt(PeerRepair::SharedDirect, PeerFault::Timeout);
}

TEST_F(TestEcPublicationAckBatch, UsesCommittedEvidenceForTheBusyEndpoint) {
  publishWithPeerReceipt(PeerRepair::SharedDirect, PeerFault::Busy);
}

TEST_F(TestEcPublicationAckBatch, StopsOnProtocolFailureEvenWithACommittedPeerReceipt) {
  publishWithPeerReceipt(PeerRepair::SharedDirect, PeerFault::Damaged);
}

TEST_F(TestEcPublicationAckBatch, MissingReceiptStillStopsAtTheBusyEndpoint) {
  publishWithPeerReceipt(PeerRepair::SharedDirect, PeerFault::DifferentEndpoint);
}

TEST_F(TestEcFileNativeRepair, FullLegacyRepairJournalRecoversCommittedBeginAndClose) {
  using namespace hf3fs::client::ec;
  auto open = request<OpenEcFileSessionReq>();
  open.createNew = true;
  open.path = PathAt(parent_, "saturated-repair-journal");
  open.shardBytes = kShardBytes;
  open.session = Uuid::random();
  open.rights = 3;
  open.perm = Permission{0600};
  auto opened = blockingWait(metaClient_->openEcFileSession(open));
  ASSERT_OK(opened);
  AdvanceEcFilePwriteReq write;
  ASSERT_NO_FATAL_FAILURE(writePatch(*opened, 0, bytes(kShardBytes + 17, 86), false, write));
  opened = blockingWait(metaClient_->openEcFileSession(open));
  ASSERT_OK(opened);
  auto run = prepareEcTreeRepair(opened->session, opened->root, "saturated-repair", 0, 3,
                                 EcFileRepairMode::CentralSerial, {2, 3, 4, 5, 6, 7, 8, 9, 10, 11});
  ASSERT_OK(run);
  const auto path = std::filesystem::path(traces_.path().string()) / "full";
  auto created = EcTreeRepairJournal::create(path, *run);
  ASSERT_OK(created);
  created->reset();
  EcTreeRepairState issued;
  issued.issued = true;
  ASSERT_NO_FATAL_FAILURE(hf3fs::test::fillLegacyRepairJournal(path, issued));
  auto begin = request<BeginEcFileRepairReq>();
  begin.intent = run->intent;
  begin.uuid = run->intent.request;
  ASSERT_OK(blockingWait(metaClient_->beginEcFileRepair(begin)));
  auto prepare = request<AdvanceEcFileRepairReq>();
  prepare.intent = run->intent;
  prepare.uuid = run->prepareRequest;
  prepare.action = EcFileRepairAdvance::Prepare;
  auto reserved = blockingWait(metaClient_->advanceEcFileRepair(prepare));
  ASSERT_OK(reserved);
  ASSERT_TRUE(reserved->access);
  // Neither genuine response was journaled. Resume uses the original IDs.
  const auto ctl = [] { return EcStripeControl{SteadyClock::now() + std::chrono::seconds(120), {}}; };
  auto borrowed = std::shared_ptr<meta::client::MetaClient>(metaClient_.get(), [](auto *) {});
  auto client = EcFileRepairClient::connect(borrowed, storageClient_, mgmtd_, user_, metaClientId_.uuid);
  ASSERT_OK(client);
  auto writer = EcTreeRepairJournal::resume(path);
  ASSERT_OK(writer);
  ASSERT_EQ((*writer)->latest()->sequence, 4095);
  const auto observed = (*client)->query(**writer, ctl());
  ASSERT_FALSE(observed.failure);
  ASSERT_TRUE(observed.progress.record);
  ASSERT_EQ(observed.progress.record->state, EcFileRepairState::Planned);
  ASSERT_EQ((*writer)->latest()->sequence, 4096);
  writer->reset();
  // Commit the actual output and source drains and discard the response.
  auto close = request<CloseEcFileRepairDebtReq>();
  close.intent = run->intent;
  close.uuid = run->closeRequest;
  close.outputRevocation = run->outputRevocation;
  close.sourceRevocation = run->sourceRevocation;
  ASSERT_OK(blockingWait(metaClient_->closeEcFileRepairDebt(close)));
  auto recovered = EcTreeRepairJournal::resume(path);
  ASSERT_OK(recovered);
  ASSERT_EQ((*recovered)->latest()->sequence, 4096);
  ASSERT_FALSE((*recovered)->latest()->progress.sourceReleased);
  const auto replay = (*client)->closeDebt(**recovered, ctl(), true);
  ASSERT_FALSE(replay.failure);
  ASSERT_TRUE(replay.revalidated);
  ASSERT_TRUE(replay.progress.record);
  EXPECT_EQ(replay.progress.record->state, EcFileRepairState::Aborted);
  EXPECT_TRUE(replay.progress.outputDrained);
  EXPECT_TRUE(replay.progress.sourceReleased);
  EXPECT_EQ(replay.metrics.at(EcRepairPoint::CloseDebt).succeeded, 1);
  EXPECT_EQ((*recovered)->latest()->sequence, 4097);
  recovered->reset();
  auto inspected = EcTreeRepairJournal::inspectExisting(path);
  ASSERT_OK(inspected);
  EXPECT_EQ(serde::serialize((*inspected)->record()), serde::serialize(*run));
  EXPECT_EQ(serde::serialize((*inspected)->latest()->progress), serde::serialize(replay.progress));
  const auto denied = (*client)->closeDebt(**inspected, ctl(), true);
  ASSERT_TRUE(denied.failure);
  EXPECT_EQ(denied.failure->code(), StatusCode::kInvalidArg);
  EXPECT_EQ(denied.metrics.at(EcRepairPoint::Query).entered, 0);
  EXPECT_EQ(denied.metrics.at(EcRepairPoint::CloseDebt).entered, 0);
  EXPECT_EQ((*inspected)->latest()->sequence, 4097);
  auto end = request<CloseEcFileSessionReq>();
  end.object = run->intent.object;
  end.session = open.session;
  ASSERT_OK(blockingWait(metaClient_->closeEcFileSession(end)));
}
TEST_F(TestEcFileNativeRepair, StopsBeforeNewMutationsAfterCancellation) {
  using namespace hf3fs::client::ec;
  auto open = request<OpenEcFileSessionReq>();
  open.createNew = true;
  open.path = PathAt(parent_, "repair-stop");
  open.shardBytes = kShardBytes;
  open.session = Uuid::random();
  open.rights = 3;
  open.perm = Permission{0600};
  auto opened = blockingWait(metaClient_->openEcFileSession(open));
  ASSERT_OK(opened);
  AdvanceEcFilePwriteReq write;
  ASSERT_NO_FATAL_FAILURE(writePatch(*opened, 0, bytes(kShardBytes + 17, 53), false, write));
  opened = blockingWait(metaClient_->openEcFileSession(open));
  ASSERT_OK(opened);
  auto run = prepareEcTreeRepair(opened->session, opened->root, "repair-stop", 0, 1,
                                 EcFileRepairMode::ClientPipeline, {1, 2, 3, 4, 5, 6, 7, 8, 9, 10}, 2,
                                 hf3fs::client::ec::EcFileRepairLayout::Shared);
  ASSERT_OK(run);
  auto borrowed = std::shared_ptr<meta::client::MetaClient>(metaClient_.get(), [](auto *) {});
  auto client = EcFileRepairClient::connect(borrowed, storageClient_, mgmtd_, user_, metaClientId_.uuid);
  ASSERT_OK(client);
  const auto path = std::filesystem::path(traces_.path().string()) / "repair-stop";
  auto journal = EcTreeRepairJournal::create(path, *run);
  ASSERT_OK(journal);
  const auto ctl = [] { return EcStripeControl{SteadyClock::now() + std::chrono::seconds(120), {}}; };
  const auto &i = run->intent;
  auto admin = fileOutputRequest({i.object, i.owner, i.operation, i.child, EcFileOutputOwner::Repair});
  ASSERT_OK(admin);
  auto outputs = request<QueryEcSharedRepairOutputsReq>();
  outputs.user = admin->user;
  outputs.identity = admin->identity;
  enum class Stop { BeforeBegin, ExpireBeforeBegin, AfterBegin, BeforePrepare, BeforeClose };
  for (auto stop : {Stop::BeforeBegin, Stop::ExpireBeforeBegin, Stop::AfterBegin, Stop::BeforePrepare, Stop::BeforeClose}) {
    SCOPED_TRACE(int(stop));
    const bool expired = stop == Stop::ExpireBeforeBegin;
    const bool begin = stop == Stop::AfterBegin;
    const bool planned = begin || stop == Stop::BeforePrepare || stop == Stop::BeforeClose;
    auto control = ctl();
    {
      std::lock_guard lock(replyDrop_.mutex);
      replyDrop_.stopRepairReply = begin ? run->intent.request : run->queryRequest;
      if (expired) {
        control.deadline = SteadyClock::now() + std::chrono::milliseconds(500);
        replyDrop_.repairDeadline = control.deadline;
      } else {
        replyDrop_.repairCancellation = std::make_shared<CancellationSource>();
        control.cancellation = replyDrop_.repairCancellation->getToken();
      }
    }
    const auto result = stop == Stop::BeforeClose ? (*client)->closeDebt(**journal, control, true)
                                                  : (*client)->repair(**journal, control, true);
    ASSERT_TRUE(result.failure);
    EXPECT_EQ(result.failure->code(), expired ? StorageClientCode::kTimeout : StorageClientCode::kRequestCanceled);
    EXPECT_TRUE(result.revalidated);
    EXPECT_EQ(result.metrics.cancellationRequested, !expired);
    EXPECT_EQ(result.metrics.deadlineExpired, expired);
    EXPECT_EQ(result.metrics.at(EcRepairPoint::Query).succeeded, 1u);
    EXPECT_EQ(result.metrics.at(EcRepairPoint::Begin).succeeded, begin ? 1u : 0u);
    for (auto point : {EcRepairPoint::Prepare, EcRepairPoint::CloseDebt, EcRepairPoint::Publish})
      EXPECT_EQ(result.metrics.at(point).entered, 0u);
    for (const auto &method : result.metrics.storageRpc.methods) EXPECT_EQ(method.entered, 0u);

    // Reopen after every stop. Even cancellation during Begin must preserve
    // its committed identity. A cancelled close must leave it publishable.
    journal->reset();
    journal = EcTreeRepairJournal::resume(path);
    ASSERT_OK(journal);
    const auto &saved = (*journal)->latest();
    ASSERT_TRUE(saved);
    EXPECT_EQ(saved->issued, planned);
    ASSERT_EQ(saved->progress.record.has_value(), planned);
    if (planned) EXPECT_EQ(saved->progress.record->state, EcFileRepairState::Planned);
    EXPECT_EQ(serde::serialize(saved->progress), serde::serialize(result.progress));
    auto query = request<QueryEcFileRepairReq>();
    query.intent = run->intent;
    const auto remote = blockingWait(metaClient_->queryEcFileRepair(query));
    ASSERT_OK(remote);
    EXPECT_EQ(serde::serialize(remote->progress), serde::serialize(saved->progress));
    // Planned alone does not distinguish a prior issuance from a bare Begin.
    ASSERT_ERROR(blockingWait(metaClient_->queryEcSharedRepairOutputs(outputs)), MetaCode::kNotFound);
  }
  auto cancelOnReply = [&](Uuid requestId) {
    auto control = ctl();
    std::lock_guard lock(replyDrop_.mutex);
    replyDrop_.stopRepairReply = requestId;
    replyDrop_.repairCancellation = std::make_shared<CancellationSource>();
    control.cancellation = replyDrop_.repairCancellation->getToken();
    return control;
  };
  // Prepare has already reserved physical output. Persist the response
  // without starting the transfer, then reopen and repair that same target.
  const auto prepared = (*client)->repair(**journal, cancelOnReply(run->prepareRequest), true);
  ASSERT_TRUE(prepared.failure);
  EXPECT_EQ(prepared.failure->code(), StorageClientCode::kRequestCanceled);
  EXPECT_TRUE(prepared.metrics.cancellationRequested);
  EXPECT_TRUE(prepared.revalidated);
  EXPECT_EQ(prepared.metrics.at(EcRepairPoint::Prepare).succeeded, 1u);
  EXPECT_EQ(prepared.metrics.at(EcRepairPoint::SelectedRepair).entered, 0u);
  EXPECT_EQ(prepared.metrics.at(EcRepairPoint::Publish).entered, 0u);
  for (const auto &method : prepared.metrics.storageRpc.methods) EXPECT_EQ(method.entered, 0u);
  auto reserved = blockingWait(metaClient_->queryEcSharedRepairOutputs(outputs));
  ASSERT_OK(reserved);
  EXPECT_EQ(reserved->observation.state, EcSharedRepairOutputState::Issued);
  journal->reset();
  journal = EcTreeRepairJournal::resume(path);
  ASSERT_OK(journal);
  ASSERT_TRUE((*journal)->latest());
  EXPECT_FALSE((*journal)->latest()->dataComplete);
  EXPECT_EQ(serde::serialize((*journal)->latest()->progress), serde::serialize(prepared.progress));

  // Once Publish returns its commit, a simultaneous cancellation must still
  // produce durable Published evidence. Replay must only query this repair.
  const auto published = (*client)->repair(**journal, cancelOnReply(run->publishRequest), true);
  ASSERT_FALSE(published.failure);
  EXPECT_TRUE(published.metrics.cancellationRequested);
  EXPECT_EQ(published.metrics.at(EcRepairPoint::Begin).entered, 0u);
  EXPECT_EQ(published.metrics.at(EcRepairPoint::Publish).succeeded, 1u);
  ASSERT_TRUE(published.progress.record);
  EXPECT_EQ(published.progress.record->state, EcFileRepairState::Published);
  auto committed = blockingWait(metaClient_->queryEcSharedRepairOutputs(outputs));
  ASSERT_OK(committed);
  EXPECT_EQ(committed->observation.state, EcSharedRepairOutputState::Published);
  EXPECT_EQ(serde::serialize(committed->observation.first), serde::serialize(reserved->observation.first));
  journal->reset();
  journal = EcTreeRepairJournal::resume(path);
  ASSERT_OK(journal);
  ASSERT_TRUE((*journal)->latest());
  EXPECT_TRUE((*journal)->latest()->dataComplete);
  EXPECT_EQ(serde::serialize((*journal)->latest()->progress), serde::serialize(published.progress));
  const auto replay = (*client)->repair(**journal, ctl(), true);
  ASSERT_FALSE(replay.failure);
  EXPECT_EQ(serde::serialize(replay.progress), serde::serialize(published.progress));
  EXPECT_EQ(replay.metrics.at(EcRepairPoint::Query).succeeded, 1u);
  for (auto point : {EcRepairPoint::Begin, EcRepairPoint::Prepare, EcRepairPoint::Publish})
    EXPECT_EQ(replay.metrics.at(point).entered, 0u);
  for (const auto &method : replay.metrics.storageRpc.methods) EXPECT_EQ(method.entered, 0u);
  const auto closed = (*client)->closeDebt(**journal, ctl());
  ASSERT_FALSE(closed.failure);
  EXPECT_TRUE(closed.progress.outputDrained);
  EXPECT_TRUE(closed.progress.sourceReleased);
  auto end = request<CloseEcFileSessionReq>();
  end.object = run->intent.object;
  end.session = open.session;
  ASSERT_OK(blockingWait(metaClient_->closeEcFileSession(end)));
}

TEST_F(TestEcFileNativeRepair, ThreeStrategiesPublishFreshTwelveAndKeepSourceDebtExplicit) {
  using namespace hf3fs::client::ec;
  const auto directory = std::filesystem::path(traces_.path().string());
  auto borrowed = std::shared_ptr<meta::client::MetaClient>(metaClient_.get(), [](auto *) {});
  auto connected = EcFileRepairClient::connect(borrowed, storageClient_, mgmtd_, user_, metaClientId_.uuid);
  ASSERT_OK(connected);
  auto client = std::move(*connected);
  const auto ctl = [] { return EcStripeControl{SteadyClock::now() + std::chrono::seconds(120), {}}; };
  for (auto mode : {EcFileRepairMode::CentralSerial, EcFileRepairMode::ClientPipeline, EcFileRepairMode::HelperChain}) {
    auto open = request<OpenEcFileSessionReq>();
    open.createNew = true;
    open.path = PathAt(parent_, fmt::format("native-repair-{}", uint8_t(mode)));
    open.shardBytes = kShardBytes;
    open.session = Uuid::random();
    open.rights = 3;
    open.perm = Permission{0600};
    auto opened = blockingWait(metaClient_->openEcFileSession(open));
    ASSERT_OK(opened);
    const auto expected = bytes(2 * kShardBytes + 7, 127 + uint8_t(mode));
    AdvanceEcFilePwriteReq written;
    ASSERT_NO_FATAL_FAILURE(writePatch(*opened, 0, expected, false, written));
    opened = blockingWait(metaClient_->openEcFileSession(open));
    ASSERT_OK(opened);
    const std::array<uint8_t, 10> selected{2, 3, 4, 5, 6, 7, 8, 9, 10, 11};
    auto run = prepareEcTreeRepair(opened->session, opened->root, "native-mode4-repair", 0, 3, mode, selected);
    ASSERT_OK(run);
    if (mode == EcFileRepairMode::CentralSerial) {
      auto wo = request<OpenEcFileSessionReq>();
      wo.object = opened->object.object;
      wo.birth = opened->root.birth;
      wo.session = Uuid::random();
      wo.rights = kEcSessionWrite;
      auto writeOnly = blockingWait(metaClient_->openEcFileSession(wo));
      ASSERT_OK(writeOnly);
      auto denied = request<BeginEcFileRepairReq>();
      denied.intent = run->intent;
      denied.intent.session = wo.session;
      denied.uuid = run->intent.request;
      ASSERT_ERROR(blockingWait(metaClient_->beginEcFileRepair(denied)), MetaCode::kNoPermission);
      auto close = request<CloseEcFileSessionReq>();
      close.object = opened->object.object;
      close.session = wo.session;
      ASSERT_OK(blockingWait(metaClient_->closeEcFileSession(close)));
    }
    auto path = directory / fmt::format("repair-{}", uint8_t(mode));
    auto made = EcTreeRepairJournal::create(path, *run);
    ASSERT_OK(made);
    auto journal = std::move(*made);
    EcTreeRepairState issued;
    issued.issued = true;
    ASSERT_OK(journal->append(issued));
    auto begin = request<BeginEcFileRepairReq>();
    begin.uuid = run->intent.request;
    begin.intent = run->intent;
    {
      auto accepted = blockingWait(metaClient_->beginEcFileRepair(begin));
      ASSERT_OK(accepted);
      ASSERT_TRUE(accepted->progress.record);
    }
    // Discard a genuinely committed acceptance, reopen the identical journal.
    journal.reset();
    auto resumed = EcTreeRepairJournal::resume(path);
    ASSERT_OK(resumed);
    journal = std::move(*resumed);
    auto changed = begin;
    changed.intent.mode =
        mode == EcFileRepairMode::CentralSerial ? EcFileRepairMode::ClientPipeline : EcFileRepairMode::CentralSerial;
    ASSERT_ERROR(blockingWait(metaClient_->beginEcFileRepair(changed)), StatusCode::kTokenMismatch);
    auto prepared = request<AdvanceEcFileRepairReq>();
    prepared.uuid = run->prepareRequest;
    prepared.intent = run->intent;
    prepared.action = EcFileRepairAdvance::Prepare;
    auto access = blockingWait(metaClient_->advanceEcFileRepair(prepared));
    ASSERT_OK(access);
    ASSERT_TRUE(access->access);
    ASSERT_NO_FATAL_FAILURE(checkFullAccess(*access->access, run->intent));
    std::set<Uuid> oldIds;
    for (const auto &a : access->access->sources) oldIds.insert(a.fragment.identity.allocation);
    ASSERT_EQ(oldIds.size(), 12);
    for (size_t n = 0; n < 12; ++n) {
      const auto &a = access->access->targets[n];
      EXPECT_FALSE(oldIds.contains(a.fragment.identity.allocation));
      EXPECT_EQ(a.fragment.identity.generation, access->access->sources[n].fragment.identity.generation);
    }
    // checkFullAccess verifies exactly the healthy source slots and strict
    // emptiness at erasures; no bearer is fabricated for a missing source.
    for (const auto &g : access->access->pipelineReads) {
      EXPECT_EQ(g.claims.scopeKind, storage::EcGrantScope::WriteOperation);
      EXPECT_EQ(g.claims.scopeId, run->intent.child);
    }
    // An explicit cancelled call records no new RPC and leaves the old journal
    // sequence unchanged. The next call uses the same original operation IDs.
    const auto priorSequence = journal->latest()->sequence;
    CancellationSource cancelled;
    cancelled.requestCancellation();
    auto cancelledControl = ctl();
    cancelledControl.cancellation = cancelled.getToken();
    auto stopped = client->repair(*journal, cancelledControl, true);
    ASSERT_TRUE(stopped.failure);
    EXPECT_EQ(stopped.failure->code(), StorageClientCode::kRequestCanceled);
    EXPECT_TRUE(stopped.metrics.available);
    EXPECT_TRUE(stopped.metrics.journalStateObserved);
    EXPECT_TRUE(stopped.metrics.cancellationRequested);
    EXPECT_EQ(stopped.metrics.priorJournalSequence, priorSequence);
    EXPECT_EQ(journal->latest()->sequence, priorSequence);
    for (const auto &point : stopped.metrics.points) EXPECT_EQ(point.entered, 0);
    for (const auto &method : stopped.metrics.storageRpc.methods) EXPECT_EQ(method.entered, 0);
    for (const auto &method : stopped.metrics.selectedRepairRpc.methods) EXPECT_EQ(method.entered, 0);
    for (const auto &method : stopped.metrics.healthyCopyRpc.methods) EXPECT_EQ(method.entered, 0);
    auto completed = client->repair(*journal, ctl(), true);
    ASSERT_FALSE(completed.failure);
    ASSERT_TRUE(completed.revalidated);
    ASSERT_TRUE(completed.progress.record);
    EXPECT_EQ(completed.progress.record->state, EcFileRepairState::Published);
    EXPECT_TRUE(completed.progress.outputDrained);
    EXPECT_FALSE(completed.progress.sourceReleased);
    auto output = observeFileOutput(run->intent.object, run->intent.operation, run->intent.child,
                                    EcFileOutputOwner::Repair);
    ASSERT_OK(output);
    EXPECT_EQ(output->observation.state, EcFileOutputState::Published);
    EXPECT_TRUE(output->observation.outputT2Confirmed);
    EXPECT_FALSE(output->observation.physicalReclamationConfirmed);
    ASSERT_TRUE(output->observation.allocations);
    EXPECT_EQ(output->observation.allocations->size(), 12);
    EXPECT_EQ(output->observation.identity.ownerKind, EcFileOutputOwner::Repair);
    const auto &metrics = completed.metrics;
    ASSERT_TRUE(metrics.available);
    EXPECT_FALSE(metrics.overflow);
    EXPECT_FALSE(metrics.clockAnomaly);
    EXPECT_EQ(metrics.action, 1);
    EXPECT_EQ(metrics.at(EcRepairPoint::Query).succeeded, 1);
    EXPECT_EQ(metrics.at(EcRepairPoint::Prepare).succeeded, 1);
    EXPECT_EQ(metrics.at(EcRepairPoint::Publish).succeeded, 1);
    EXPECT_EQ(metrics.at(EcRepairPoint::SelectedRepair).succeeded, 1);
    EXPECT_EQ(metrics.at(EcRepairPoint::HealthyCopy).succeeded, 10);
    EXPECT_EQ(metrics.at(EcRepairPoint::CopyRead).validatedReturnedPayloadBytes, 10ULL * kShardBytes);
    EXPECT_EQ(metrics.at(EcRepairPoint::CopyAppend).submittedPayloadBytes, 10ULL * kShardBytes);
    EXPECT_EQ(metrics.at(EcRepairPoint::NativeAppend).submittedPayloadBytes, 2ULL * kShardBytes);
    EXPECT_EQ(metrics.at(EcRepairPoint::NativeSeal).succeeded, 2);
    EXPECT_EQ(metrics.blockActorsApplicable, mode != EcFileRepairMode::CentralSerial);
    EXPECT_LE(metrics.at(EcRepairPoint::BlockActor).peakActive, run->intent.selection.maxBlocksInFlight);
    EXPECT_EQ(metrics.at(EcRepairPoint::CentralCodecRecover).entered,
              mode == EcFileRepairMode::CentralSerial ? 1 : 0);
    EXPECT_EQ(metrics.at(EcRepairPoint::ClientBlockAdvance).entered,
              mode == EcFileRepairMode::ClientPipeline ? 10 : 0);
    if (mode == EcFileRepairMode::HelperChain) {
      EXPECT_EQ(metrics.at(EcRepairPoint::NativeRead).apiInvocations, 0);
      EXPECT_EQ(metrics.at(EcRepairPoint::NativeHelper).validatedReturnedPayloadBytes, 2ULL * kShardBytes);
    } else {
      EXPECT_EQ(metrics.at(EcRepairPoint::NativeRead).validatedReturnedPayloadBytes, 10ULL * kShardBytes);
      EXPECT_EQ(metrics.at(EcRepairPoint::NativeHelper).apiInvocations, 0);
    }
    for (const auto &point : metrics.points) {
      EXPECT_EQ(point.active, 0);
      EXPECT_EQ(point.entered, point.finished);
    }
    using storage::client::EcRpcMethod;
    const auto &rpc = metrics.storageRpc;
    EXPECT_FALSE(rpc.overflow);
    EXPECT_FALSE(rpc.clockAnomaly);
    // Real TCP first-hop samples, including healthy-copy and the selected
    // repair's NativeEcBlockTransport adapter. No downstream Helper claims.
    EXPECT_EQ(rpc.at(EcRpcMethod::Read).entered, mode == EcFileRepairMode::HelperChain ? 10 : 20);
    EXPECT_EQ(rpc.at(EcRpcMethod::Begin).entered, 12);
    EXPECT_EQ(rpc.at(EcRpcMethod::Append).entered, 12);
    EXPECT_EQ(rpc.at(EcRpcMethod::Seal).entered, 12);
    EXPECT_EQ(rpc.at(EcRpcMethod::Helper).entered, mode == EcFileRepairMode::HelperChain ? 1 : 0);
    const auto &repairRpc = metrics.selectedRepairRpc;
    const auto &copyRpc = metrics.healthyCopyRpc;
    EXPECT_FALSE(repairRpc.overflow);
    EXPECT_FALSE(copyRpc.overflow);
    EXPECT_FALSE(repairRpc.clockAnomaly);
    EXPECT_FALSE(copyRpc.clockAnomaly);
    // One block per fragment, two reconstructed outputs and ten copied outputs.
    // All ten healthy copies start at a confirmed, empty reservation.
    EXPECT_EQ(metrics.at(EcRepairPoint::CopyReconcile).entered, 0);
    const bool usesHelper = mode == EcFileRepairMode::HelperChain;
    const auto repairCalls = ExpectedRepairRpcs{.read = usesHelper ? 0ULL : 10ULL,
                                               .begin = 2,
                                               .append = 2,
                                               .seal = 2,
                                               .helper = usesHelper ? 1ULL : 0ULL}.byMethod();
    const auto copyCalls =
        ExpectedRepairRpcs{.read = 10, .begin = 10, .append = 10, .reconcile = 0, .seal = 10}.byMethod();
    for (size_t i = 0; i != rpc.methods.size(); ++i) {
      const auto &method = rpc.methods[i];
      const auto &repairMethod = repairRpc.methods[i];
      const auto &copyMethod = copyRpc.methods[i];
      EXPECT_EQ(repairMethod.entered, repairCalls[i]);
      EXPECT_EQ(copyMethod.entered, copyCalls[i]);
      EXPECT_EQ(repairMethod.active, 0);
      EXPECT_EQ(copyMethod.active, 0);
      // All local children have joined. These successful samples do not
      // overflow; additive fields partition the original total exactly.
      using storage::client::EcRpcMethodSample;
      for (auto field : {&EcRpcMethodSample::entered, &EcRpcMethodSample::finished, &EcRpcMethodSample::active,
                         &EcRpcMethodSample::outerOk, &EcRpcMethodSample::outerError,
                         &EcRpcMethodSample::withoutResult, &EcRpcMethodSample::messengerInvocations,
                         &EcRpcMethodSample::withoutMessenger, &EcRpcMethodSample::observedEncodedRequestFrames,
                         &EcRpcMethodSample::missingEncodedRequestFrames, &EcRpcMethodSample::requestFrameBytes,
                         &EcRpcMethodSample::compressedRequestFrames, &EcRpcMethodSample::observedEncodedResponseFrames,
                         &EcRpcMethodSample::missingEncodedResponseFrames, &EcRpcMethodSample::responseFrameBytes,
                         &EcRpcMethodSample::compressedResponseFrames})
        EXPECT_EQ(method.*field, repairMethod.*field + copyMethod.*field);
      for (size_t l = 0; l != method.limiters.size(); ++l) {
        using storage::client::EcRpcLimiterSample;
        for (auto field : {&EcRpcLimiterSample::entered, &EcRpcLimiterSample::acquired, &EcRpcLimiterSample::finished,
                           &EcRpcLimiterSample::withoutPermit, &EcRpcLimiterSample::active,
                           &EcRpcLimiterSample::acquiredWaitNs, &EcRpcLimiterSample::unacquiredSpanNs,
                           &EcRpcLimiterSample::heldNs})
          EXPECT_EQ(method.limiters[l].*field, repairMethod.limiters[l].*field + copyMethod.limiters[l].*field);
        // peakActive is an observed aggregate, not an additive counter.
        EXPECT_GE(method.limiters[l].peakActive, repairMethod.limiters[l].peakActive);
        EXPECT_GE(method.limiters[l].peakActive, copyMethod.limiters[l].peakActive);
      }
      for (auto clock : {&EcRpcMethodSample::client, &EcRpcMethodSample::server}) {
        using storage::client::EcRpcClockSample;
        for (auto field : {&EcRpcClockSample::valid, &EcRpcClockSample::missing,
                           &EcRpcClockSample::reversed, &EcRpcClockSample::outOfRange})
          EXPECT_EQ((method.*clock).*field, (repairMethod.*clock).*field + (copyMethod.*clock).*field);
        for (size_t n = 0; n != 3; ++n)
          EXPECT_EQ((method.*clock).spanNs[n], (repairMethod.*clock).spanNs[n] + (copyMethod.*clock).spanNs[n]);
      }
      EXPECT_EQ(method.active, 0);
      EXPECT_EQ(method.finished, method.entered);
      EXPECT_EQ(method.outerOk, method.entered);
      EXPECT_EQ(method.outerError, 0);
      EXPECT_EQ(method.withoutResult, 0);
      EXPECT_EQ(method.messengerInvocations, method.entered);
      EXPECT_EQ(method.withoutMessenger, 0);
      EXPECT_EQ(method.observedEncodedRequestFrames, method.entered);
      EXPECT_EQ(method.observedEncodedResponseFrames, method.entered);
      EXPECT_EQ(method.missingEncodedRequestFrames, 0);
      EXPECT_EQ(method.missingEncodedResponseFrames, 0);
      // These actual TCP frames include framing, independently of payload bytes.
      EXPECT_GE(method.requestFrameBytes, method.entered * uint64_t{8});
      EXPECT_GE(method.responseFrameBytes, method.entered * uint64_t{8});
      EXPECT_LE(method.compressedRequestFrames, method.observedEncodedRequestFrames);
      EXPECT_LE(method.compressedResponseFrames, method.observedEncodedResponseFrames);
      if (method.entered == 0) {
        EXPECT_EQ(method.requestFrameBytes, 0);
        EXPECT_EQ(method.responseFrameBytes, 0);
      }
      const auto kind = static_cast<EcRpcMethod>(i);
      const bool helperRpc = kind == EcRpcMethod::Helper || kind == EcRpcMethod::HelperDirect ||
                             kind == EcRpcMethod::HelperClockPrepare;
      const auto expected = helperRpc ? 0 : method.entered;
      for (const auto &limiter : method.limiters) {
        EXPECT_EQ(limiter.entered, expected);
        EXPECT_EQ(limiter.acquired, expected);
        EXPECT_EQ(limiter.finished, expected);
        EXPECT_EQ(limiter.withoutPermit, 0);
        EXPECT_EQ(limiter.active, 0);
        EXPECT_LE(limiter.peakActive, expected);
      }
      EXPECT_EQ(method.client.valid, method.entered);
      EXPECT_EQ(method.server.valid, method.entered);
      EXPECT_EQ(method.client.missing + method.client.reversed + method.client.outOfRange, 0);
      EXPECT_EQ(method.server.missing + method.server.reversed + method.server.outOfRange, 0);
      RecordProperty(fmt::format("repair_rpc_{}_{}", uint8_t(mode), storage::client::kEcRpcMethodNames[i]),
                     fmt::format("frames={},client_valid={},server_valid={},active={},request_frames={},"
                                 "request_frame_bytes={},response_frames={},response_frame_bytes={}", method.entered,
                                 method.client.valid, method.server.valid, method.active,
                                 method.observedEncodedRequestFrames, method.requestFrameBytes,
                                 method.observedEncodedResponseFrames, method.responseFrameBytes));
      RecordProperty(fmt::format("repair_rpc_phases_{}_{}", uint8_t(mode), storage::client::kEcRpcMethodNames[i]),
                     fmt::format("selected_frames={},copy_frames={},selected_request_bytes={},copy_request_bytes={},"
                                 "selected_response_bytes={},copy_response_bytes={}", repairMethod.entered,
                                 copyMethod.entered, repairMethod.requestFrameBytes, copyMethod.requestFrameBytes,
                                 repairMethod.responseFrameBytes, copyMethod.responseFrameBytes));
    }
    const auto &child = completed.progress.record->child;
    EXPECT_EQ(child.targetGeneration, child.source.generation);
    EXPECT_GT(child.targetRevision, child.source.revision);
    auto replay = client->repair(*journal, ctl(), true);
    ASSERT_FALSE(replay.failure);
    EXPECT_TRUE(replay.metrics.available);
    EXPECT_EQ(replay.metrics.at(EcRepairPoint::Query).succeeded, 1);
    EXPECT_EQ(replay.metrics.at(EcRepairPoint::Prepare).entered, 0);
    EXPECT_EQ(replay.metrics.at(EcRepairPoint::SelectedRepair).entered, 0);
    EXPECT_EQ(replay.metrics.at(EcRepairPoint::NativeAppend).apiInvocations, 0);
    for (const auto &method : replay.metrics.storageRpc.methods) {
      EXPECT_EQ(method.entered, 0);
      EXPECT_EQ(method.observedEncodedRequestFrames, 0);
      EXPECT_EQ(method.observedEncodedResponseFrames, 0);
      EXPECT_EQ(method.requestFrameBytes, 0);
      EXPECT_EQ(method.responseFrameBytes, 0);
    }
    for (const auto *group : {&replay.metrics.selectedRepairRpc, &replay.metrics.healthyCopyRpc}) {
      EXPECT_FALSE(group->overflow);
      EXPECT_FALSE(group->clockAnomaly);
      for (const auto &method : group->methods) {
        EXPECT_EQ(method.entered, 0);
        EXPECT_EQ(method.requestFrameBytes, 0);
        EXPECT_EQ(method.responseFrameBytes, 0);
      }
    }
    EXPECT_EQ(serde::serialize(replay.progress.record->child.publishedRoot), serde::serialize(child.publishedRoot));
    auto acquire = request<AcquireEcTreeReadReq>();
    acquire.intent.session = open.session;
    acquire.intent.request = Uuid::random();
    acquire.intent.range = Uuid::random();
    acquire.intent.selection.object = opened->object.object;
    acquire.intent.selection.length = expected.size();
    acquire.intent.selection.pinCount = 1;
    acquire.intent.selection.pins[0].pin = Uuid::random();
    auto pinned = blockingWait(metaClient_->acquireEcTreeRead(acquire));
    ASSERT_OK(pinned);
    acquire.stripeIndex = 0;
    auto readable = blockingWait(metaClient_->acquireEcTreeRead(acquire));
    ASSERT_OK(readable);
    ASSERT_TRUE(readable->read);
    EXPECT_EQ(readable->read->manifest.revision, child.targetRevision);
    storage::EcCodec::Shards shards;
    std::array<storage::EcCodecShardView, 12> views;
    for (size_t n = 0; n < 12; ++n) {
      auto value = readOne(*readable->read, n);
      ASSERT_OK(value);
      shards[n] = std::move(value->payload.data);
      views[n] = {uint16_t(n), shards[n]};
      EXPECT_EQ(readable->read->manifest.fragments[n].identity.allocation,
                access->access->targets[n].fragment.identity.allocation);
    }
    ASSERT_OK(storage::EcCodec::verify(views, expected.size(), kShardBytes));
    std::string actual;
    for (size_t n = 0; n < 10 && actual.size() < expected.size(); ++n)
      actual.append(shards[n].data(), std::min(shards[n].size(), expected.size() - actual.size()));
    EXPECT_EQ(actual, expected);
    auto release = request<ReleaseEcTreeReadReq>();
    release.intent = acquire.intent;
    release.revocations[0] = Uuid::random();
    ASSERT_OK(blockingWait(metaClient_->releaseEcTreeRead(release)));
    auto closed = client->closeDebt(*journal, ctl(), true);
    ASSERT_FALSE(closed.failure);
    EXPECT_TRUE(closed.progress.outputDrained);
    EXPECT_TRUE(closed.progress.sourceReleased);
    EXPECT_TRUE(closed.metrics.available);
    EXPECT_EQ(closed.metrics.action, 2);
    EXPECT_EQ(closed.metrics.at(EcRepairPoint::CloseDebt).succeeded, 1);
    EXPECT_EQ(closed.metrics.at(EcRepairPoint::SelectedRepair).entered, 0);
    for (const auto &method : closed.metrics.storageRpc.methods) EXPECT_EQ(method.entered, 0);
    for (const auto &method : closed.metrics.selectedRepairRpc.methods) EXPECT_EQ(method.entered, 0);
    for (const auto &method : closed.metrics.healthyCopyRpc.methods) EXPECT_EQ(method.entered, 0);
    auto historical = client->query(*journal, ctl());
    ASSERT_FALSE(historical.failure);
    EXPECT_FALSE(historical.metrics.available); // Default remains opt-out, including replay.
    EXPECT_TRUE(historical.progress.sourceReleased);
    auto end = request<CloseEcFileSessionReq>();
    end.object = opened->object.object;
    end.session = open.session;
    auto ended = blockingWait(metaClient_->closeEcFileSession(end));
    ASSERT_OK(ended);
    EXPECT_EQ(ended->session.state, EcFileSessionState::Closed);
  }
  RecordProperty(
      "scope",
      "three real repair strategies; one process TCP fixture; controlled mask, not a machine-loss experiment");
}

TEST_F(TestEcFileNativeRepair, IssuedRepairRequiresItsOriginalExecutionBeforeRetryOrRelease) {
  using namespace hf3fs::client::ec;
  auto open = request<OpenEcFileSessionReq>();
  open.createNew = true;
  open.path = PathAt(parent_, "repair-execution-history");
  open.shardBytes = kShardBytes;
  open.session = Uuid::random();
  open.rights = 3;
  open.perm = Permission{0600};
  auto opened = blockingWait(metaClient_->openEcFileSession(open));
  ASSERT_OK(opened);
  AdvanceEcFilePwriteReq write;
  ASSERT_NO_FATAL_FAILURE(writePatch(*opened, 0, bytes(kShardBytes + 7, 83), false, write));

  for (uint16_t version : {uint16_t{1}, kEcSharedFileRepairVersion, kEcSharedHelperRepairVersion}) {
    SCOPED_TRACE(version);
    opened = blockingWait(metaClient_->openEcFileSession(open));
    ASSERT_OK(opened);
    const auto mode = version == kEcSharedHelperRepairVersion ? EcFileRepairMode::HelperChain
                                                             : EcFileRepairMode::CentralSerial;
    auto run = prepareEcTreeRepair(opened->session, opened->root, "issued-repair", 0, 3, mode,
                                   {2, 3, 4, 5, 6, 7, 8, 9, 10, 11});
    ASSERT_OK(run);
    run->intent.version = version;
    const auto &i = run->intent;
    auto begin = request<BeginEcFileRepairReq>();
    begin.intent = i;
    begin.uuid = i.request;
    auto started = blockingWait(metaClient_->beginEcFileRepair(begin));
    ASSERT_OK(started);
    ASSERT_TRUE(started->progress.record);
    const auto pin = EcFileRepairCatalog::sourceIntent(*started->progress.record);
    const auto key = ec_tree_detail::idKey(kv::KeyPrefix::EcFileExecution, i.object, i.child);
    auto prepare = [&]() -> Result<Void> {
      auto issue = [&](auto req, auto fn) -> Result<Void> {
        req.intent = i;
        req.uuid = run->prepareRequest;
        auto response = blockingWait((metaClient_.get()->*fn)(req));
        RETURN_ON_ERROR(response);
        if (!response->access) return makeError(StatusCode::kInvalidArg);
        return Void{};
      };
      using Client = hf3fs::meta::client::MetaClient;
      if (version == kEcSharedHelperRepairVersion)
        return issue(request<PrepareEcSharedHelperRepairReq>(), &Client::prepareEcSharedHelperRepair);
      if (version == kEcSharedFileRepairVersion)
        return issue(request<PrepareEcSharedFileRepairReq>(), &Client::prepareEcSharedFileRepair);
      auto req = request<AdvanceEcFileRepairReq>();
      req.action = EcFileRepairAdvance::Prepare;
      return issue(req, &Client::advanceEcFileRepair);
    };
    ASSERT_OK(prepare());
    auto readPin = [&]() {
      auto raw = kv_->createReadWriteTransaction();
      EcFileTreeTxnBudget tx(*raw, EcFileTreeTxnBudget::Profile::Repair);
      return blockingWait(EcTreeSourcePinCatalog::query(tx, pin));
    };
    auto issued = readPin();
    ASSERT_OK(issued);
    ASSERT_GT(issued->issuanceSequence, 0u);
    auto query = request<QueryEcFileRepairReq>();
    query.intent = i;
    query.uuid = run->queryRequest;
    if (isEcSharedRepairVersion(version)) {
      // No preceding response may stand in for the next transaction's
      // source pin and the last of its twelve physical protection accounts.
      auto observed = blockingWait(metaClient_->queryEcFileRepair(query));
      ASSERT_OK(observed);
      ASSERT_FALSE(observed->progress.sourceReleased);
      auto account = ec_tree_detail::allocationKey(kv::KeyPrefix::EcTreeSourceAllocation,
                                                   issued->allocations.back().fragment.identity);
      ASSERT_OK(account);
      auto edit = kv_->createReadWriteTransaction();
      auto original = blockingWait(edit->get(*account));
      ASSERT_OK(original);
      ASSERT_TRUE(*original);
      ASSERT_OK(blockingWait(edit->clear(*account)));
      ASSERT_OK(blockingWait(edit->commit()));
      ASSERT_ERROR(blockingWait(metaClient_->queryEcFileRepair(query)), StatusCode::kDataCorruption);
      ASSERT_ERROR(prepare(), StatusCode::kDataCorruption);
      edit = kv_->createReadWriteTransaction();
      ASSERT_OK(blockingWait(edit->set(*account, **original)));
      ASSERT_OK(blockingWait(edit->commit()));
      auto intact = readPin();
      ASSERT_OK(intact);
      ASSERT_EQ(serde::serialize(*intact), serde::serialize(*issued));
      auto recovered = blockingWait(metaClient_->queryEcFileRepair(query));
      ASSERT_OK(recovered);
      ASSERT_EQ(serde::serialize(recovered->progress), serde::serialize(observed->progress));
    }
    // Independently damage just the output index. This is not a partial
    // FDB commit: issuance normally stores both records atomically.
    auto raw = kv_->createReadWriteTransaction();
    auto saved = blockingWait(raw->get(key));
    ASSERT_OK(saved);
    ASSERT_TRUE(*saved);
    ASSERT_OK(blockingWait(raw->clear(key)));
    ASSERT_OK(blockingWait(raw->commit()));
    ASSERT_ERROR(blockingWait(metaClient_->queryEcFileRepair(query)), StatusCode::kDataCorruption);
    ASSERT_ERROR(prepare(), StatusCode::kDataCorruption);
    auto close = request<CloseEcFileRepairDebtReq>();
    close.intent = i;
    close.outputRevocation = run->outputRevocation;
    close.sourceRevocation = run->sourceRevocation;
    ASSERT_ERROR(blockingWait(metaClient_->closeEcFileRepairDebt(close)), StatusCode::kDataCorruption);
    ASSERT_ERROR(blockingWait(metaClient_->queryEcFileRepair(query)), StatusCode::kDataCorruption);
    auto held = readPin();
    ASSERT_OK(held);
    ASSERT_EQ(serde::serialize(*held), serde::serialize(*issued));
    raw = kv_->createReadWriteTransaction();
    auto missing = blockingWait(raw->get(key));
    ASSERT_OK(missing);
    ASSERT_FALSE(*missing);
    ASSERT_OK(blockingWait(raw->set(key, **saved)));
    ASSERT_OK(blockingWait(raw->commit()));
    auto restored = blockingWait(metaClient_->queryEcFileRepair(query));
    ASSERT_OK(restored);
    ASSERT_TRUE(restored->progress.record);
    EXPECT_EQ(restored->progress.record->state, EcFileRepairState::Aborted);
    EXPECT_FALSE(restored->progress.outputDrained);
    EXPECT_FALSE(restored->progress.sourceReleased);
    ASSERT_ERROR(prepare(), StatusCode::kTokenStale);
    auto closed = blockingWait(metaClient_->closeEcFileRepairDebt(close));
    ASSERT_OK(closed);
    EXPECT_TRUE(closed->progress.outputDrained);
    EXPECT_TRUE(closed->progress.sourceReleased);
    auto again = blockingWait(metaClient_->queryEcFileRepair(query));
    ASSERT_OK(again);
    EXPECT_EQ(serde::serialize(again->progress), serde::serialize(closed->progress));
  }
}

TEST_F(TestEcFileNativeRepair, UnreservedRepairRequiresAbortedParentReleasedSourceAndMissingExecution) {
  using namespace hf3fs::client::ec;
  auto open = request<OpenEcFileSessionReq>();
  open.createNew = true;
  open.path = PathAt(parent_, "unreserved-repair");
  open.shardBytes = kShardBytes;
  open.session = Uuid::random();
  open.rights = 3;
  open.perm = Permission{0600};
  auto opened = blockingWait(metaClient_->openEcFileSession(open));
  ASSERT_OK(opened);
  AdvanceEcFilePwriteReq write;
  ASSERT_NO_FATAL_FAILURE(writePatch(*opened, 0, bytes(kShardBytes + 7, 92), false, write));

  std::optional<EcUnreservedRepair> original;
  QueryEcUnreservedRepairReq historical;
  for (bool reserved : {false, true}) {
    SCOPED_TRACE(reserved ? "bound output" : "never reserved");
    opened = blockingWait(metaClient_->openEcFileSession(open));
    ASSERT_OK(opened);
    const std::array<uint8_t, 10> sources{2, 3, 4, 5, 6, 7, 8, 9, 10, 11};
    auto run = prepareEcTreeRepair(opened->session, opened->root, "unreserved-repair", 0, 3,
                                   EcFileRepairMode::CentralSerial, sources);
    ASSERT_OK(run);
    const auto &i = run->intent;
    auto begin = request<BeginEcFileRepairReq>();
    begin.intent = i;
    begin.uuid = i.request;
    ASSERT_OK(blockingWait(metaClient_->beginEcFileRepair(begin)));

    EcFileOutputIdentity identity;
    identity.object = i.object;
    identity.owner = i.owner;
    identity.parent = i.operation;
    identity.child = i.child;
    identity.ownerKind = EcFileOutputOwner::Repair;
    auto observer = fileOutputRequest(identity);
    ASSERT_OK(observer);
    ConfirmEcUnreservedRepairReq confirm;
    static_cast<ReqBase &>(confirm) = static_cast<const ReqBase &>(*observer);
    confirm.identity = identity;
    confirm.resolutionId = Uuid::random();
    auto query = request<QueryEcUnreservedRepairReq>();
    query.user = confirm.user;
    query.identity = identity;
    query.resolutionId = confirm.resolutionId;
    ASSERT_ERROR(blockingWait(metaClient_->queryEcUnreservedRepair(query)), MetaCode::kNotFound);
    ASSERT_ERROR(blockingWait(metaClient_->confirmEcUnreservedRepair(confirm)), StatusCode::kTokenStale);

    auto prepare = request<AdvanceEcFileRepairReq>();
    prepare.intent = i;
    prepare.uuid = run->prepareRequest;
    prepare.action = EcFileRepairAdvance::Prepare;
    if (reserved) {
      auto prepared = blockingWait(metaClient_->advanceEcFileRepair(prepare));
      ASSERT_OK(prepared);
      ASSERT_TRUE(prepared->access);
    } else {
      // Interrupt closing at the real parent-fence transaction. The accepted
      // child is terminal, but its source pin still needs authenticated release.
      auto raw = kv_->createReadWriteTransaction();
      EcFileTreeTxnBudget tx(*raw, EcFileTreeTxnBudget::Profile::Repair);
      ASSERT_OK(blockingWait(EcFileRepairCatalog::abort(tx, i.owner, i.object, i.operation)));
      ASSERT_OK(blockingWait(tx.commit()));
      ASSERT_ERROR(blockingWait(metaClient_->confirmEcUnreservedRepair(confirm)), StatusCode::kTokenStale);
      ASSERT_ERROR(blockingWait(metaClient_->advanceEcFileRepair(prepare)), StatusCode::kTokenStale);
    }
    auto close = request<CloseEcFileRepairDebtReq>();
    close.intent = i;
    close.outputRevocation = run->outputRevocation;
    close.sourceRevocation = run->sourceRevocation;
    auto closed = blockingWait(metaClient_->closeEcFileRepairDebt(close));
    ASSERT_OK(closed);
    ASSERT_TRUE(closed->progress.sourceReleased);
    ASSERT_TRUE(closed->progress.outputDrained);
    if (reserved) {
      ASSERT_ERROR(blockingWait(metaClient_->confirmEcUnreservedRepair(confirm)), StatusCode::kTokenStale);
      auto reused = confirm;
      reused.resolutionId = original->resolutionId;
      ASSERT_ERROR(blockingWait(metaClient_->confirmEcUnreservedRepair(reused)), StatusCode::kTokenMismatch);
      ASSERT_ERROR(blockingWait(metaClient_->queryEcUnreservedRepair(query)), MetaCode::kNotFound);
      continue;
    }
    auto mismatch = confirm;
    mismatch.identity.parent = Uuid::random();
    ASSERT_ERROR(blockingWait(metaClient_->confirmEcUnreservedRepair(mismatch)), StatusCode::kTokenMismatch);
    mismatch = confirm;
    mismatch.identity.owner.client = Uuid::random();
    ASSERT_ERROR(blockingWait(metaClient_->confirmEcUnreservedRepair(mismatch)), MetaCode::kNoPermission);
    mismatch = confirm;
    mismatch.user = user_;
    ASSERT_ERROR(blockingWait(metaClient_->confirmEcUnreservedRepair(mismatch)), MetaCode::kNoPermission);

    auto result = blockingWait(metaClient_->confirmEcUnreservedRepair(confirm));
    ASSERT_OK(result);
    original = result->resolution;
    ASSERT_OK(original->valid());
    EXPECT_EQ(serde::serialize(original->identity), serde::serialize(identity));
    EXPECT_EQ(original->confirmingClientNamespace, metaClientId_.uuid);
    EXPECT_EQ(original->resolutionId, confirm.resolutionId);
    EXPECT_EQ(original->sourcePin, i.sourcePin);
    auto replay = blockingWait(metaClient_->confirmEcUnreservedRepair(confirm));
    ASSERT_OK(replay);
    EXPECT_EQ(serde::serialize(replay->resolution), serde::serialize(*original));
    ASSERT_ERROR(blockingWait(metaClient_->queryEcFileOutput(*observer)), MetaCode::kNotFound);
    ASSERT_ERROR(blockingWait(metaClient_->advanceEcFileRepair(prepare)), StatusCode::kTokenStale);
    {
      const ClientId otherId(Uuid::random());
      auto factory = std::make_unique<meta::client::MetaClient::StubFactory>(
          [this](net::Address address) { return metaNet_->serdeCtx(address); });
      meta::client::MetaClient other(otherId, metaClientConfig_, std::move(factory), mgmtd_, storageClient_, false);
      SCOPE_EXIT { other.stop(); };
      ASSERT_ERROR(blockingWait(other.confirmEcUnreservedRepair(confirm)), StatusCode::kTokenMismatch);
      auto read = blockingWait(other.queryEcUnreservedRepair(query));
      ASSERT_OK(read);
      EXPECT_EQ(read->clientNamespace, otherId.uuid);
      EXPECT_EQ(serde::serialize(read->resolution), serde::serialize(*original));
    }
    historical = query;
  }
  auto close = request<CloseEcFileSessionReq>();
  close.object = opened->object.object;
  close.session = open.session;
  ASSERT_OK(blockingWait(metaClient_->closeEcFileSession(close)));
  ASSERT_NO_FATAL_FAILURE(restartCoordinator());
  auto past = blockingWait(metaClient_->queryEcUnreservedRepair(historical));
  ASSERT_OK(past);
  EXPECT_EQ(serde::serialize(past->resolution), serde::serialize(*original));
}
