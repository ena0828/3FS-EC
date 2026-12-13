// Both accepted operations use the same Data leaf. Pause a real Storage
// response in the first verifier, leaving three slots free for other inodes.
class TestEcCompetingPublication : public TestEcFileNativeRepair {
 protected:
  uint32_t publicationSlots() const override { return 4; }
  uint32_t ecAdmissionLimit() const override { return 16; }

  void reclaim(const UserInfo &admin, const EcObjectRef &object) {
    auto work = request<AdvanceEcTreeReclaimReq>();
    work.user = admin;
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
  }

  void checkReferences(const EcManifest &before, const EcManifest &after, bool retired) {
    auto tx = kv_->createReadWriteTransaction();
    for (size_t n = 0; n < 12; ++n) {
      SCOPED_TRACE(n);
      const auto &previous = before.fragments[n].identity;
      const auto &current = after.fragments[n].identity;
      const bool shared = serde::equals(previous, current);
      auto old = blockingWait(EcCatalog::getFragmentRef(*tx, previous));
      ASSERT_OK(old);
      EXPECT_EQ(old->references, unsigned(!retired) + unsigned(shared));
      auto installed = blockingWait(EcCatalog::getFragmentRef(*tx, current));
      ASSERT_OK(installed);
      EXPECT_EQ(installed->references, 1u + unsigned(shared && !retired));
    }
  }

  using Order = detail::EcRootCommitOrder;
  enum class Pause { Verification, Commit };

  // The loser has drained its writers but still owns a live execution hold.
  // Only newly staged allocations belong to it, never the ten inherited shards.
  void checkUnpublished(const UserInfo &admin, const EcObjectRef &object, const Uuid &child,
                        bool write, std::vector<CollectEcFragmentV2Req> &outputs) {
    const EcOwner owner{user_.uid, metaClientId_.uuid};
    {
      auto raw = kv_->createReadWriteTransaction();
      ASSERT_TRUE(raw);
      using Tx = EcFileTreeTxnBudget;
      Tx tx(*raw, write ? Tx::Profile::Rmw : Tx::Profile::Repair);
      EcManifest manifest;
      if (write) {
        auto execution = blockingWait(EcFileExecutionCatalog::get(tx, owner, object, child));
        ASSERT_OK(execution);
        ASSERT_EQ(execution->record.state, EcFileExecutionState::Drained);
        ASSERT_TRUE(execution->record.drain && execution->record.drain->verifiedManifest);
        manifest = *execution->record.drain->verifiedManifest;
      } else {
        auto execution = blockingWait(EcSharedRepairCatalog::get(tx, owner, object, child));
        ASSERT_OK(execution);
        ASSERT_EQ(execution->state, EcSharedRepairState::Drained);
        ASSERT_TRUE(execution->drain && execution->drain->verifiedManifest);
        manifest = *execution->drain->verifiedManifest;
      }
      for (size_t i = 0; i < manifest.fragments.size(); ++i) {
        const auto &fragment = manifest.fragments[i];
        ASSERT_EQ(fragment.operation == child, write || i == 0 || i == 11);
        if (fragment.operation != child) continue;
        auto gc = request<CollectEcFragmentV2Req>();
        gc.user = admin;
        gc.object = object;
        gc.identity = fragment.identity;
        gc.claimId = Uuid::random();
        outputs.push_back(std::move(gc));
      }
    }
    ASSERT_EQ(outputs.size(), write ? 12u : 2u);
    for (auto &gc : outputs) {
      SCOPED_TRACE(gc.identity.shard);
      ASSERT_ERROR(blockingWait(metaClient_->collectEcFragmentV2(gc)), StatusCode::kTokenStale);
      gc.uuid = Uuid::random();
    }
  }

  void checkCommittedKeys(const EcTreeRoot &old,
                          std::array<Uuid, 2> children,
                          std::array<Uuid, 2> roots,
                          size_t winner) {
    using kv::KeyPrefix;
    const auto [count, results] = txnObservation_->rootOrder.results();
    ASSERT_EQ(count, 2u);
    ASSERT_NE(results[0].rawId, results[1].rawId);
    ASSERT_NE(results[0].revision, results[1].revision);
    auto tx = kv_->createReadWriteTransaction();
    ASSERT_TRUE(tx);
    auto root = blockingWait(ec_tree_detail::require<EcTreeRoot>(
        *tx, ec_tree_detail::objectKey(KeyPrefix::EcTreeRoot, old.object)));
    ASSERT_OK(root);
    ASSERT_EQ(root->root, roots[winner]);
    ASSERT_EQ(root->sequence, old.sequence + 1);
    for (size_t i = 0; i < 2; ++i) {
      SCOPED_TRACE(i);
      const auto &r = results[i];
      RecordProperty("raw_" + std::to_string(i), std::to_string(r.rawId));
      RecordProperty("writes_" + std::to_string(i), std::to_string(r.families));
      RecordProperty("status_" + std::to_string(i), std::to_string(r.status));
      ASSERT_TRUE(r.matched);
      ASSERT_TRUE(r.finished);
      // EcManifest, EcTreeEdit and EcTreeRoot are bits 1, 2 and 3.
      ASSERT_EQ(r.families & 14u, 14u);
      ASSERT_EQ(r.status, i == winner ? StatusCode::kOK : TransactionCode::kConflict);
      ASSERT_NE(r.revision, 0u);
      auto edit = blockingWait(ec_tree_detail::load<EcTreeEditResult>(
          *tx, ec_tree_detail::idKey(KeyPrefix::EcTreeEdit, old.object, children[i])));
      ASSERT_OK(edit);
      ASSERT_EQ(edit->has_value(), i == winner);
      if (*edit) {
        EXPECT_TRUE(ec_tree_detail::same((**edit).root, *root));
        EXPECT_EQ((**edit).intent.replacement.revision, r.revision);
      }
      for (auto prefix : {KeyPrefix::EcManifest, KeyPrefix::EcTreeManifest}) {
        auto key = ec_tree_detail::manifestKey(prefix, old.object, 0, r.revision);
        auto value = blockingWait(tx->get(key));
        ASSERT_OK(value);
        EXPECT_EQ(value->has_value(), i == winner);
      }
    }
  }

  void race(bool repairFirst, Pause point = Pause::Verification) {
    using namespace hf3fs::client::ec;
    auto create = request<OpenEcFileSessionReq>();
    create.createNew = true;
    create.path = PathAt(parent_, "repair-and-pwrite");
    create.session = Uuid::random();
    create.shardBytes = kShardBytes;
    create.rights = kEcSessionRead | kEcSessionWrite;
    create.perm = Permission{0600};
    auto writer = blockingWait(metaClient_->openEcFileSession(create));
    ASSERT_OK(writer);
    const auto original = bytes(3 * kShardBytes - 41, 13);
    AdvanceEcFilePwriteReq initial;
    ASSERT_NO_FATAL_FAILURE(writePatch(*writer, 0, original, false, initial));

    auto open = request<OpenEcFileSessionReq>();
    open.object = writer->object.object;
    open.birth = writer->root.birth;
    open.session = Uuid::random();
    open.rights = create.rights;
    auto repairer = blockingWait(metaClient_->openEcFileSession(open));
    ASSERT_OK(repairer);
    auto pin = [&] {
      auto r = request<AcquireEcTreeReadReq>();
      r.intent.session = open.session;
      r.intent.request = Uuid::random();
      r.intent.range = Uuid::random();
      r.intent.selection.object = open.object;
      r.intent.selection.length = original.size();
      r.intent.selection.pinCount = 1;
      r.intent.selection.pins[0].pin = Uuid::random();
      return r;
    };
    auto before = pin();
    ASSERT_OK(blockingWait(metaClient_->acquireEcTreeRead(before)));
    before.stripeIndex = 0;
    auto old = blockingWait(metaClient_->acquireEcTreeRead(before));
    ASSERT_OK(old);
    ASSERT_TRUE(old->read);

    // Change two data shards while the repair replaces one of them and parity shard 11.
    const auto patch = bytes(137, 91);
    constexpr uint64_t offset = kShardBytes - 37;
    AdvanceEcFilePwriteReq write;
    ASSERT_NO_FATAL_FAILURE(writePatch(*writer, offset, patch, false, write, true));
    write.action = EcFileAdvanceAction::Publish;
    constexpr uint16_t mask = 0x801;
    const std::array<uint8_t, 10> sources{1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
    auto run = prepareEcTreeRepair(repairer->session, repairer->root, "competing-repair", 0, mask,
                                   EcFileRepairMode::ClientPipeline, sources, 1);
    ASSERT_OK(run);
    run->intent.version = kEcSharedFileRepairVersion;
    auto path = std::filesystem::path(traces_.path().string()) / "competing-repair";
    auto journal = EcTreeRepairJournal::create(path, *run);
    ASSERT_OK(journal);
    auto metadata = std::shared_ptr<meta::client::MetaClient>(metaClient_.get(), [](auto *) {});
    auto client = EcFileRepairClient::connect(metadata, storageClient_, mgmtd_, user_, metaClientId_.uuid);
    ASSERT_OK(client);
    const auto ctl = [] { return EcStripeControl{SteadyClock::now() + std::chrono::seconds(120), {}}; };
    auto repair = [&] { return (*client)->repair(**journal, ctl(), true); };
    auto advanceWrite = [&] { return blockingWait(metaClient_->advanceEcFilePwrite(write)); };

    metaConfig_.set_enable_ec_revision_retirement(true);
    auto admin = fileOutputRequest({});
    ASSERT_OK(admin);
    const auto &previous = old->read->manifest;
    auto retire = request<RetireEcRevisionV2Req>();
    retire.user = admin->user;
    retire.object = open.object;
    retire.stripe = 0;
    retire.revision = previous.revision;
    auto collect = request<CollectEcFragmentV2Req>();
    collect.user = admin->user;
    collect.object = open.object;
    collect.identity = previous.fragments[0].identity;
    collect.claimId = Uuid::random();
    std::vector<CollectEcFragmentV2Req> unpublished;
    auto protectedByReader = [&] {
      ASSERT_ERROR(blockingWait(metaClient_->retireEcRevisionV2(retire)), StatusCode::kTokenStale);
      ASSERT_ERROR(blockingWait(metaClient_->collectEcFragmentV2(collect)), StatusCode::kTokenStale);
    };
    auto gate = std::make_shared<PublicationReadGate>();
    const bool holdRepair = point == Pause::Verification && repairFirst;
    gate->child = holdRepair ? run->intent.child : write.child;
    {
      std::lock_guard lock(controlFault_.mutex);
      controlFault_.publicationGates[0] = gate;
    }
    if (holdRepair) {
      auto pending = std::async(std::launch::async, repair);
      auto release = folly::makeGuard([&] { gate->release.post(); });
      ASSERT_TRUE(gate->waitForRead());
      ASSERT_ERROR(advanceWrite(), StorageClientCode::kResourceBusy);
      ASSERT_NO_FATAL_FAILURE(protectedByReader());
      gate->release.post();
      release.dismiss();
      auto result = pending.get();
      ASSERT_FALSE(result.failure) << (result.failure ? result.failure->describe() : "");
      ASSERT_TRUE(result.progress.record);
      ASSERT_EQ(result.progress.record->state, EcFileRepairState::Published);
      ASSERT_ERROR(advanceWrite(), StatusCode::kTokenStale);
    } else {
      ASSERT_TRUE(txnObservation_);
      auto &order = txnObservation_->rootOrder;
      auto pending = std::async(std::launch::async, advanceWrite);
      std::future<decltype(repair())> competing;
      // Unblock both services before either future joins on an assertion failure.
      auto release = folly::makeGuard([&] { gate->release.post(); });
      auto resume = folly::makeGuard([&] { order.stop(); });
      ASSERT_TRUE(gate->waitForRead());
      // begin() increments EcObject.nextRevision. If it runs after the
      // pwrite's final read, that write already conflicts before either
      // publication commits. Stage repair while the verifier is held.
      auto busy = repair();
      ASSERT_TRUE(busy.failure);
      ASSERT_EQ(busy.failure->code(), StorageClientCode::kResourceBusy);
      ASSERT_TRUE((*journal)->latest() && (*journal)->latest()->dataComplete);
      ASSERT_NO_FATAL_FAILURE(protectedByReader());
      const std::array children{write.child, run->intent.child};
      const std::array roots{write.intent.nodeIds.back(), run->intent.nodeIds.back()};
      if (point == Pause::Commit) {
        ASSERT_NE(children[0], children[1]);
        ASSERT_NE(roots[0], roots[1]);
        order.arm(repairer->root, children, roots);
      }
      gate->release.post();
      release.dismiss();
      if (point == Pause::Commit) {
        ASSERT_TRUE(order.wait(Order::kWrite));
        ASSERT_EQ(pending.wait_for(std::chrono::seconds(0)), std::future_status::timeout);
        competing = std::async(std::launch::async, repair);
        ASSERT_TRUE(order.wait(Order::kRepair));
        ASSERT_EQ(competing.wait_for(std::chrono::seconds(0)), std::future_status::timeout);
        const size_t winner = repairFirst ? Order::kRepair : Order::kWrite;
        order.release[winner].post();
        ASSERT_TRUE(order.wait(winner, true));
        order.release[1 - winner].post();
        auto written = pending.get();
        auto repaired = competing.get();
        order.stop();
        resume.dismiss();
        ASSERT_NO_FATAL_FAILURE(checkCommittedKeys(repairer->root, children, roots, winner));
        ASSERT_NO_FATAL_FAILURE(
            checkUnpublished(admin->user, open.object, children[1 - winner], winner == Order::kRepair, unpublished));
        ASSERT_NO_FATAL_FAILURE(protectedByReader());
        if (repairFirst) {
          ASSERT_FALSE(repaired.failure) << (repaired.failure ? repaired.failure->describe() : "");
          ASSERT_TRUE(repaired.progress.record);
          ASSERT_EQ(repaired.progress.record->state, EcFileRepairState::Published);
          ASSERT_ERROR(written, TransactionCode::kConflict);
          ASSERT_ERROR(advanceWrite(), StatusCode::kTokenStale);
        } else {
          ASSERT_OK(written);
          ASSERT_TRUE(repaired.failure);
          ASSERT_EQ(repaired.failure->code(), TransactionCode::kConflict);
          ASSERT_TRUE((*journal)->latest() && (*journal)->latest()->dataComplete);
        }
      } else {
        ASSERT_OK(pending.get());
      }
      if (!repairFirst) {
        journal->reset();
        journal = EcTreeRepairJournal::resume(path);
        ASSERT_OK(journal);
        auto stale = repair();
        ASSERT_TRUE(stale.failure);
        ASSERT_EQ(stale.failure->code(), StatusCode::kTokenStale);
      }
    }

    write.action = EcFileAdvanceAction::CleanupChild;
    write.outputRevocation = Uuid::random();
    write.sourceRevocation = Uuid::random();
    for (int attempt = 0; attempt < 2; ++attempt) {
      auto cleaned = advanceWrite();
      ASSERT_OK(cleaned);
      ASSERT_TRUE(cleaned->progress.parent && cleaned->progress.child);
      EXPECT_EQ(cleaned->progress.parent->state, EcFileMutationState::ClosedLogical);
      EXPECT_EQ(cleaned->progress.parent->confirmedPrefix, repairFirst ? 0 : patch.size());
      EXPECT_EQ(cleaned->progress.child->state, repairFirst ? EcFileChildState::Fenced : EcFileChildState::Published);
      EXPECT_TRUE(cleaned->progress.outputDrained && cleaned->progress.sourceReleased);
      auto closed = (*client)->closeDebt(**journal, ctl(), true);
      ASSERT_FALSE(closed.failure) << (closed.failure ? closed.failure->describe() : "");
      ASSERT_TRUE(closed.progress.record);
      EXPECT_EQ(closed.progress.record->state, repairFirst ? EcFileRepairState::Published : EcFileRepairState::Aborted);
      EXPECT_TRUE(closed.progress.outputDrained && closed.progress.sourceReleased);
    }

    std::vector<EcGcAdminRsp> receipts;
    for (const auto &gc : unpublished) {
      SCOPED_TRACE(gc.identity.shard);
      auto receipt = blockingWait(metaClient_->collectEcFragmentV2(gc));
      ASSERT_OK(receipt);
      EXPECT_TRUE(serde::equals(receipt->identity, gc.identity));
      EXPECT_EQ(receipt->claimId, gc.claimId);
      receipts.push_back(*receipt);
    }

    auto current = blockingWait(metaClient_->openEcFileSession(open));
    ASSERT_OK(current);
    EXPECT_EQ(current->root.sequence, repairer->root.sequence + 1);
    auto after = pin();
    ASSERT_OK(blockingWait(metaClient_->acquireEcTreeRead(after)));
    after.stripeIndex = 0;
    auto installed = blockingWait(metaClient_->acquireEcTreeRead(after));
    ASSERT_OK(installed);
    ASSERT_TRUE(installed->read);
    auto expected = original;
    if (!repairFirst) expected.replace(offset, patch.size(), patch);
    auto verify = [&](const auto &snapshot, const std::string &payload) {
      auto encoded = storage::EcCodec::encode(payload, kShardBytes);
      ASSERT_OK(encoded);
      for (size_t n = 0; n < encoded->size(); ++n) {
        SCOPED_TRACE(n);
        EcV2AllocationBinding target;
        target.fragment = snapshot.manifest.fragments[n];
        storage::EcReadBlockV2Req req;
        req.request = access(target);
        ASSERT_TRUE(snapshot.readGrants[n]);
        req.grant = *snapshot.readGrants[n];
        auto block = blockingWait(storageClient_->readEcBlockV2Controlled(req, control()));
        ASSERT_OK(block);
        EXPECT_EQ(block->payload.data, (*encoded)[n]);
      }
    };
    ASSERT_NO_FATAL_FAILURE(verify(*old->read, original));
    ASSERT_NO_FATAL_FAILURE(verify(*installed->read, expected));
    for (size_t n = 0; n < 12; ++n) {
      const auto &prior = old->read->manifest.fragments[n];
      const auto &next = installed->read->manifest.fragments[n];
      if (repairFirst && !(mask & (1u << n))) {
        EXPECT_TRUE(serde::equals(prior, next));
      } else {
        EXPECT_NE(prior.identity.allocation, next.identity.allocation);
        EXPECT_EQ(next.operation, repairFirst ? run->intent.child : write.child);
      }
    }
    auto release = [&](const AcquireEcTreeReadReq &held) {
      auto r = request<ReleaseEcTreeReadReq>();
      r.intent = held.intent;
      r.revocations[0] = Uuid::random();
      ASSERT_OK(blockingWait(metaClient_->releaseEcTreeRead(r)));
    };
    // First remove every available tree hold. A live read still protects
    // the old allocation, even if both mutations have finished cleanup.
    const auto &live = installed->read->manifest;
    ASSERT_NO_FATAL_FAILURE(reclaim(admin->user, open.object));
    ASSERT_NO_FATAL_FAILURE(protectedByReader());
    ASSERT_NO_FATAL_FAILURE(checkReferences(previous, live, false));
    ASSERT_NO_FATAL_FAILURE(verify(*old->read, original));
    ASSERT_NO_FATAL_FAILURE(release(before));
    ASSERT_NO_FATAL_FAILURE(reclaim(admin->user, open.object));
    ASSERT_OK(blockingWait(metaClient_->retireEcRevisionV2(retire)));
    ASSERT_OK(blockingWait(metaClient_->retireEcRevisionV2(retire)));
    ASSERT_NO_FATAL_FAILURE(checkReferences(previous, live, true));
    auto retained = collect;
    retained.uuid = Uuid::random();
    retained.claimId = Uuid::random();
    retained.identity = live.fragments[5].identity;
    ASSERT_ERROR(blockingWait(metaClient_->collectEcFragmentV2(retained)), StatusCode::kTokenStale);

    auto removed = blockingWait(metaClient_->collectEcFragmentV2(collect));
    ASSERT_OK(removed);
    ASSERT_NO_FATAL_FAILURE(reopenStorageKeepingMeta());
    auto query = request<QueryEcFragmentGcV2Req>();
    query.user = admin->user;
    query.object = open.object;
    query.identity = collect.identity;
    query.claimId = collect.claimId;
    auto replay = blockingWait(metaClient_->queryEcFragmentGcV2(query));
    ASSERT_OK(replay);
    EXPECT_EQ(replay->ledgerSha256, removed->ledgerSha256);
    for (const auto &receipt : receipts) {
      SCOPED_TRACE(receipt.identity.shard);
      query.uuid = Uuid::random();
      query.identity = receipt.identity;
      query.claimId = receipt.claimId;
      auto confirmed = blockingWait(metaClient_->queryEcFragmentGcV2(query));
      ASSERT_OK(confirmed);
      EXPECT_EQ(confirmed->ledgerSha256, receipt.ledgerSha256);
      EXPECT_EQ(confirmed->terminalRevision, receipt.terminalRevision);
      EXPECT_EQ(confirmed->claimDigest, receipt.claimDigest);
    }
    ASSERT_ERROR(blockingWait(metaClient_->collectEcFragmentV2(retained)), StatusCode::kTokenStale);

    // A still-live shared allocation cannot revive the old reader's grant.
    if (repairFirst) {
      EcV2AllocationBinding inherited;
      inherited.fragment = previous.fragments[5];
      storage::EcReadBlockV2Req delayed;
      delayed.request = access(inherited);
      delayed.grant = *old->read->readGrants[5];
      ASSERT_ERROR(blockingWait(storageClient_->readEcBlockV2Controlled(delayed, control())), StatusCode::kTokenStale);
    }
    ASSERT_NO_FATAL_FAILURE(verify(*installed->read, expected));
    ASSERT_NO_FATAL_FAILURE(release(after));
    for (const auto &session : {open.session, create.session}) {
      auto close = request<CloseEcFileSessionReq>();
      close.object = open.object;
      close.session = session;
      auto closed = blockingWait(metaClient_->closeEcFileSession(close));
      ASSERT_OK(closed);
      EXPECT_EQ(closed->session.state, EcFileSessionState::Closed);
    }
  }
};

TEST_F(TestEcCompetingPublication, SharedRepairFencesStagedPwrite) { race(true); }
TEST_F(TestEcCompetingPublication, PwriteFencesSealedRepairAfterJournalReopen) { race(false); }
TEST_F(TestEcCompetingPublication, RepairCommitsBeforeWrite) { race(true, Pause::Commit); }
TEST_F(TestEcCompetingPublication, WriteCommitsBeforeRepair) { race(false, Pause::Commit); }
