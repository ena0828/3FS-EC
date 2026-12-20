class TestEcSharedHelperScope : public TestEcFileNativeRepair {
 protected:
  void cancelWithActiveTicket(bool holdSource, bool legacy = false) {
    using namespace hf3fs::client::ec;
    if (legacy) {
      metaConfig_.set_ec_v2_stage_legacy_timing(true);
      ASSERT_NO_FATAL_FAILURE(restartCoordinator());
    }
    const bool direct = !holdSource;
    const auto wall = [] {
      return uint64_t(std::chrono::duration_cast<std::chrono::seconds>(
          std::chrono::system_clock::now().time_since_epoch()).count());
    };
    auto open = request<OpenEcFileSessionReq>();
    open.createNew = true;
    open.path = PathAt(parent_, holdSource ? "shared-source-ticket" : "shared-output-ticket");
    open.session = Uuid::random();
    open.shardBytes = kShardBytes;
    open.rights = 3;
    open.perm = Permission{0600};
    auto opened = blockingWait(metaClient_->openEcFileSession(open));
    ASSERT_OK(opened);
    AdvanceEcFilePwriteReq write;
    ASSERT_NO_FATAL_FAILURE(writePatch(*opened, 0, bytes(3 * kShardBytes + 17, 101), false, write));
    opened = blockingWait(metaClient_->openEcFileSession(open));
    ASSERT_OK(opened);
    auto run = prepareEcTreeRepair(opened->session, opened->root, "shared-scope", 0, 2049,
                                   direct ? EcFileRepairMode::HelperChainDirect : EcFileRepairMode::HelperChain,
                                   {1, 2, 3, 4, 5, 6, 7, 8, 9, 10});
    ASSERT_OK(run);
    run->intent.version = kEcSharedHelperRepairVersion;
    auto begin = request<BeginEcFileRepairReq>();
    begin.intent = run->intent;
    begin.uuid = run->intent.request;
    ASSERT_OK(blockingWait(metaClient_->beginEcFileRepair(begin)));
    auto prepare = request<PrepareEcSharedHelperRepairReq>();
    prepare.intent = run->intent;
    prepare.uuid = run->prepareRequest;
    auto issued = blockingWait(metaClient_->prepareEcSharedHelperRepair(prepare));
    ASSERT_OK(issued);
    ASSERT_TRUE(issued->access && issued->progress.record);
    const auto &intent = run->intent;
    const auto &a = *issued->access;
    const auto &plan = a.base.plan;
    ASSERT_EQ(plan.targetCount, 2);
    ASSERT_TRUE(a.base.secondWrite);
    ASSERT_EQ(a.delegation.has_value(), direct);
    auto scopeKey = storage::EcScopeControlKey::loadFile(controlKeyPath_.string());
    ASSERT_OK(scopeKey);
    const auto sourceIntent = EcFileRepairCatalog::sourceIntent(*issued->progress.record);
    EXPECT_EQ(sourceIntent.pin, intent.sourcePin);
    const auto layout = [&] {
      auto raw = kv_->createReadWriteTransaction();
      EcFileTreeTxnBudget tx(*raw, EcFileTreeTxnBudget::Profile::Repair);
      return blockingWait(EcSharedRepairCatalog::get(tx, intent.owner, intent.object, intent.child));
    };
    const auto source = [&] {
      auto raw = kv_->createReadWriteTransaction();
      EcFileTreeTxnBudget tx(*raw, EcFileTreeTxnBudget::Profile::Repair);
      return blockingWait(EcTreeSourcePinCatalog::query(tx, sourceIntent));
    };
    auto saved = layout();
    ASSERT_OK(saved);
    ASSERT_EQ(saved->layout.activeNewAllocations, 2);
    std::vector<storage::EcScopeEndpoint> participants;
    for (size_t n = 0; n < plan.sources.size(); ++n) {
      const auto &g = a.base.sourceReads[n].claims;
      EXPECT_EQ(g.version, legacy ? storage::kEcGrantVersionV2 : storage::kEcReceiverGrantVersion);
      EXPECT_EQ(g.rights, static_cast<uint16_t>(storage::EcGrantRightV2::ReadBlock));
      EXPECT_EQ(g.scopeKind, storage::EcGrantScope::WriteOperation);
      EXPECT_EQ(g.scopeId, intent.child);
      EXPECT_TRUE(serde::equals(g.identity, plan.sources[n].identity));
      participants.push_back(plan.sources[n].endpoint);
    }
    for (size_t n = 0; n < plan.targetCount; ++n) {
      const auto &g = (n ? *a.base.secondWrite : a.base.firstWrite).claims;
      EXPECT_EQ(g.version, legacy ? storage::kEcGrantVersionV2 : storage::kEcReceiverGrantVersion);
      EXPECT_EQ(g.scopeKind, storage::EcGrantScope::WriteOperation);
      EXPECT_EQ(g.scopeId, intent.child);
      EXPECT_TRUE(serde::equals(g.identity, plan.targets[n].identity));
      if (direct) {
        EXPECT_EQ(a.delegation->appendGrants[n].claims.rights, uint16_t(storage::EcGrantRightV2::Append));
        EXPECT_EQ(a.delegation->queryGrants[n].claims.rights, uint16_t(storage::EcGrantRightV2::Query));
      }
      participants.push_back(plan.targets[n].endpoint);
    }
    auto digest = storage::computeEcScopeEndpointDigest(participants);
    ASSERT_OK(digest);
    EXPECT_EQ(saved->endpoints.digest, *digest);
    EXPECT_EQ(saved->endpoints.count, participants.size());

    storage::EcReadBlockV2Req read;
    read.request = access(saved->sources[plan.sources.front().identity.shard]);
    read.grant = a.base.sourceReads.front();
    read.blockIndex = 0;
    ASSERT_OK(blockingWait(storageClient_->readEcBlockV2Controlled(read, control())));
    storage::EcBeginStageV2Req stage;
    stage.request = access(saved->layout.allocations[plan.targets.front().identity.shard]);
    stage.grant = a.base.firstWrite;
    ASSERT_OK(blockingWait(storageClient_->beginEcStageV2Controlled(stage, control())));
    auto close = request<CloseEcFileRepairDebtReq>();
    close.intent = intent;
    close.uuid = run->closeRequest;
    close.outputRevocation = run->outputRevocation;
    close.sourceRevocation = run->sourceRevocation;
    const auto &held = holdSource ? read.grant.claims : stage.grant.claims;
    {
      auto target = components_->targetMap.getByTargetId(held.targetId);
      ASSERT_OK(target);
      auto state = (*target)->storageTarget->ecScopeState();
      ASSERT_OK(state);
      storage::EcScopeBinding binding{};
      binding.target = state->second;
      binding.kind = static_cast<uint8_t>(held.scopeKind);
      binding.owner_uid = intent.owner.uid.toUnderType();
      std::copy(std::begin(intent.object.incarnation.data), std::end(intent.object.incarnation.data), binding.object.begin());
      std::copy(std::begin(intent.child.data), std::end(intent.child.data), binding.scope.begin());
      std::copy(std::begin(intent.owner.client.data), std::end(intent.owner.client.data), binding.client_namespace.begin());
      auto ticket = state->first->tryAdmit(binding);
      ASSERT_OK(ticket);
      ASSERT_ERROR(blockingWait(metaClient_->closeEcFileRepairDebt(close)), StorageClientCode::kResourceBusy);
      auto pending = layout();
      ASSERT_OK(pending);
      ASSERT_TRUE(pending->drain);
      EXPECT_EQ(pending->state, EcSharedRepairState::Closing);
      EXPECT_EQ(pending->layout.activeNewAllocations, 2);
      const auto &frozen = *pending->drain;
      EXPECT_EQ(frozen.identity.endpoints.digest, *digest);
      size_t index = 0;
      while (index < frozen.identity.endpoints.count &&
             frozen.identity.endpoints.endpoints[index].placement.target != held.targetId) ++index;
      ASSERT_LT(index, frozen.identity.endpoints.count);
      auto query = blockingWait(exchangeEcDrain(*storageClient_, frozen, index, **scopeKey, wall, control(),
                                                storage::EcScopeControlAction::Query));
      ASSERT_OK(query);
      ASSERT_TRUE(query->ack.claims.durable);
      EXPECT_EQ(query->ack.claims.state, storage::EcScopeControlState::Pending);
      EXPECT_EQ(query->ack.claims.inflight, 1u);
      auto retained = source();
      ASSERT_OK(retained);
      EXPECT_EQ(retained->state, EcTreeSourcePinState::Active);
      EXPECT_FALSE(retained->drain);
      RecordProperty("held_ticket_count", static_cast<int>(query->ack.claims.inflight));
    }

    auto closed = blockingWait(metaClient_->closeEcFileRepairDebt(close));
    ASSERT_OK(closed);
    ASSERT_TRUE(closed->progress.record);
    EXPECT_EQ(closed->progress.record->state, EcFileRepairState::Aborted);
    EXPECT_TRUE(closed->progress.outputDrained && closed->progress.sourceReleased);
    auto terminal = layout();
    auto released = source();
    ASSERT_OK(terminal);
    ASSERT_OK(released);
    ASSERT_TRUE(terminal->drain && released->drain);
    EXPECT_EQ(terminal->state, EcSharedRepairState::Aborted);
    EXPECT_EQ(terminal->layout.activeNewAllocations, 0);
    EXPECT_EQ(released->state, EcTreeSourcePinState::Released);
    EXPECT_EQ(terminal->drain->identity.scopeId, intent.child);
    EXPECT_EQ(released->drain->identity.scopeId, intent.sourcePin);
    EXPECT_EQ(terminal->drain->identity.endpoints.digest, *digest);
    for (const auto *drain : {&*terminal->drain, &*released->drain}) {
      ASSERT_EQ(drain->identity.endpoints.count, 12);
      for (size_t n = 0; n < drain->identity.endpoints.count; ++n) {
        ASSERT_TRUE(drain->observations[n]);
        const auto &ack = *drain->observations[n];
        ASSERT_OK(EcVerifiedDrainAck::verify(**scopeKey, *drain, n, ack.request, ack.ack));
        EXPECT_TRUE(ack.ack.claims.durable);
        EXPECT_EQ(ack.ack.claims.state, storage::EcScopeControlState::Drained);
        EXPECT_EQ(ack.ack.claims.inflight, 0);
      }
    }
    // With the live runtime, the persistent close gate itself rejects both
    // otherwise current authorities. Reopening also changes the v3 runtime.
    ASSERT_ERROR(blockingWait(storageClient_->readEcBlockV2Controlled(read, control())), StatusCode::kTokenStale);
    ASSERT_ERROR(blockingWait(storageClient_->beginEcStageV2Controlled(stage, control())), StatusCode::kTokenStale);
    ASSERT_NO_FATAL_FAILURE(reopenStorageKeepingMeta());
    if (legacy) {
      ASSERT_GE(wall(), std::max(read.grant.claims.issuedAtSeconds, stage.grant.claims.issuedAtSeconds));
      ASSERT_LT(wall(), std::min(read.grant.claims.expiresAtSeconds, stage.grant.claims.expiresAtSeconds));
      ASSERT_ERROR(blockingWait(storageClient_->readEcBlockV2Controlled(read, control())), StatusCode::kTokenStale);
      ASSERT_ERROR(blockingWait(storageClient_->beginEcStageV2Controlled(stage, control())), StatusCode::kTokenStale);
    } else {
      ASSERT_ERROR(blockingWait(storageClient_->readEcBlockV2Controlled(read, control())), StatusCode::kAuthenticationFail);
      ASSERT_ERROR(blockingWait(storageClient_->beginEcStageV2Controlled(stage, control())), StatusCode::kAuthenticationFail);
    }
    ASSERT_OK(blockingWait(metaClient_->closeEcFileRepairDebt(close)));
    ASSERT_NO_FATAL_FAILURE(checkRepairReceipt(intent, *terminal->drain));
    ASSERT_NO_FATAL_FAILURE(checkRepairReceipt(intent, *released->drain));
    RecordProperty("child_durable_acks", terminal->drain->identity.endpoints.count);
    RecordProperty("source_durable_acks", released->drain->identity.endpoints.count);
  }
};

TEST_F(TestEcSharedHelperScope, SourceAdmissionBlocksCloseUntilTicketLeaves) {
  cancelWithActiveTicket(true);
}

TEST_F(TestEcSharedHelperScope, ReplacementAdmissionBlocksCloseUntilTicketLeaves) {
  cancelWithActiveTicket(false);
}

TEST_F(TestEcSharedHelperScope, LegacySourceCloseSurvivesReopenWithAnUnexpiredGrant) {
  cancelWithActiveTicket(true, true);
}

TEST_F(TestEcSharedHelperScope, LegacyReplacementCloseSurvivesReopenWithAnUnexpiredGrant) {
  cancelWithActiveTicket(false, true);
}

TEST_F(TestEcSharedHelperScope, AdminRediscoversTheOriginalOneOrTwoPublishedReplacements) {
  using namespace hf3fs::client::ec;
  auto metadata = std::shared_ptr<meta::client::MetaClient>(metaClient_.get(), [](auto *) {});
  auto client = EcFileRepairClient::connect(metadata, storageClient_, mgmtd_, user_, metaClientId_.uuid);
  ASSERT_OK(client);
  storageClientConfig_.set_ec_helper_clock_handshake(true);
  storageConfig_.storage().set_require_ec_helper_clock_handshake(true);
  for (const uint16_t mask : {1u, 2049u}) {
    SCOPED_TRACE(mask);
    auto open = request<OpenEcFileSessionReq>();
    open.createNew = true;
    open.path = PathAt(parent_, fmt::format("shared-helper-admin-{}", mask));
    open.session = Uuid::random();
    open.shardBytes = kShardBytes;
    open.rights = 3;
    open.perm = Permission{0600};
    auto opened = blockingWait(metaClient_->openEcFileSession(open));
    ASSERT_OK(opened);
    AdvanceEcFilePwriteReq write;
    ASSERT_NO_FATAL_FAILURE(writePatch(*opened, 0, bytes(3 * kShardBytes + 17, 101), false, write));
    opened = blockingWait(metaClient_->openEcFileSession(open));
    ASSERT_OK(opened);
    auto run = prepareEcTreeRepair(opened->session, opened->root, "shared-admin", 0, mask,
                                   mask == 1 ? EcFileRepairMode::HelperChain : EcFileRepairMode::HelperChainDirect,
                                   {1, 2, 3, 4, 5, 6, 7, 8, 9, 10});
    ASSERT_OK(run);
    run->intent.version = kEcSharedHelperRepairVersion;
    const auto &intent = run->intent;
    const auto path = std::filesystem::path(traces_.path().string()) / fmt::format("shared-admin-{}", mask);
    auto journal = EcTreeRepairJournal::create(path, *run);
    ASSERT_OK(journal);
    auto begin = request<BeginEcFileRepairReq>();
    begin.intent = intent;
    begin.uuid = intent.request;
    ASSERT_OK(blockingWait(metaClient_->beginEcFileRepair(begin)));
    auto prepare = request<PrepareEcSharedHelperRepairReq>();
    prepare.intent = intent;
    prepare.uuid = run->prepareRequest;
    auto issued = blockingWait(metaClient_->prepareEcSharedHelperRepair(prepare));
    ASSERT_OK(issued);
    ASSERT_TRUE(issued->access);
    const auto plan = storage::EcRepairPlan::create(issued->access->base.plan);
    ASSERT_OK(plan);
    ASSERT_EQ(issued->access->delegation.has_value(), intent.mode == EcFileRepairMode::HelperChainDirect);
    if (issued->access->delegation) {
      auto key = storage::EcHelperKey::loadFile(helperKeyPath_.string());
      ASSERT_OK(key);
      ASSERT_NO_FATAL_FAILURE(checkFileDirectActivation(
          **key, **plan, issued->access->helpers, issued->access->base.sourceReads, *issued->access->delegation));
    }
    EcFileOutputIdentity identity{intent.object, intent.owner, intent.operation, intent.child,
                                  EcFileOutputOwner::Repair};
    auto auth = fileOutputRequest(identity);
    ASSERT_OK(auth);
    auto query = request<QueryEcSharedRepairOutputsReq>();
    query.user = auth->user;
    query.identity = identity;
    auto check = [&](EcSharedRepairOutputState expected) {
      auto observed = blockingWait(metaClient_->queryEcSharedRepairOutputs(query));
      ASSERT_OK(observed);
      const auto &o = observed->observation;
      ASSERT_OK(o.valid());
      EXPECT_TRUE(serde::equals(o.identity, identity));
      EXPECT_EQ(o.plan, intent.selection.planId);
      EXPECT_EQ(o.planDigest, (*plan)->digest());
      EXPECT_EQ(o.state, expected);
      EXPECT_EQ(o.replacementMask, mask);
      EXPECT_TRUE(serde::equals(o.first, (*plan)->input().targets.front().identity));
      ASSERT_EQ(o.second.has_value(), mask == 2049);
      if (o.second) EXPECT_TRUE(serde::equals(*o.second, (*plan)->input().targets[1].identity));
    };
    ASSERT_NO_FATAL_FAILURE(check(EcSharedRepairOutputState::Issued));
    auto ctl = [] { return EcStripeControl{SteadyClock::now() + 120_s, {}}; };
    auto completed = (*client)->repair(**journal, ctl());
    ASSERT_FALSE(completed.failure) << (completed.failure ? completed.failure->describe() : "");
    ASSERT_TRUE(completed.progress.record);
    ASSERT_EQ(completed.progress.record->state, EcFileRepairState::Published);
    ASSERT_NO_FATAL_FAILURE(check(EcSharedRepairOutputState::Published));
    auto closed = (*client)->closeDebt(**journal, ctl());
    ASSERT_FALSE(closed.failure);
    EXPECT_TRUE(closed.progress.outputDrained && closed.progress.sourceReleased);
  }
}
