// Inspect the actual Storage Install and Meta52 requests captured by the TCP
// services. This is not a signer or an alternate worker implementation.
void checkReceiverRmwTraffic(detail::EcRmwClockFault &probe, const Uuid &child,
                              storage::EcRmwSourceKind sourceKind) {
  std::vector<storage::EcRmwInstallReq> installs;
  std::vector<detail::EcRmwClockFault::Binding> bindings;
  {
    std::lock_guard lock(probe.mutex);
    for (const auto &request : probe.installations)
      if (request.plan.input.operationId == child) installs.push_back(request);
    bindings = probe.bindings;
  }
  ASSERT_FALSE(installs.empty());
  for (const auto &request : installs) {
    const auto &p = request.plan.input;
    const auto &c = request.grant.claims;
    EXPECT_EQ(c.version, storage::kEcRmwReceiverVersion);
    EXPECT_EQ(c.rights, storage::kEcRmwAllRights);
    EXPECT_EQ(c.issuedAtSeconds, 0u);
    EXPECT_EQ(c.expiresAtSeconds, 0u);
    EXPECT_EQ(request.deadlineUnixMillis, 0u);
    EXPECT_FALSE(c.receiver.runtime.is_nil());
    EXPECT_LT(c.receiver.issuedBootMicros, c.receiver.expiresBootMicros);
    ASSERT_LT(p.workerIndex, p.targets.size());
    EXPECT_TRUE(storage::ec_rmw_detail::sameEndpoint(c.worker, p.targets[p.workerIndex].endpoint));
    EXPECT_EQ(p.sourceKind, sourceKind);
    ASSERT_EQ(request.reads.has_value(), sourceKind == storage::EcRmwSourceKind::Data);
    if (!request.reads) continue;
    const auto mask = request.reads->presentMask();
    ASSERT_OK(mask);
    ASSERT_EQ(*mask, storage::EcReadSources::kAll);  // These cases have twelve reachable sources.
    for (size_t n = 0; n != 12; ++n) {
      const auto &g = (*request.reads)[n].claims;
      const auto &s = p.sources[n];
      EXPECT_EQ(g.version, storage::kEcReceiverGrantVersion);
      EXPECT_EQ(g.scopeKind, storage::EcGrantScope::ReadPin);
      EXPECT_EQ(g.scopeId, p.sourcePin);
      EXPECT_EQ(g.scopeObject, p.object);
      EXPECT_EQ(g.ownerUid, p.ownerUid);
      EXPECT_EQ(g.clientNamespace, p.clientNamespace);
      EXPECT_EQ(g.rights, uint16_t(storage::EcGrantRightV2::ReadBlock));
      EXPECT_TRUE(serde::equals(g.identity, s.identity));
      EXPECT_EQ(g.fragmentOperationId, s.operationId);
      EXPECT_EQ(g.nodeId, s.endpoint.nodeId);
      EXPECT_EQ(g.chainId, s.endpoint.chainId);
      EXPECT_EQ(g.targetId, s.endpoint.targetId);
      EXPECT_EQ(g.engineUuid, s.endpoint.engineUuid);
      EXPECT_EQ(g.targetIncarnation, s.endpoint.targetIncarnation);
      const auto digest = storage::digestEcIntegrityV2(s.identity, s.integrity);
      ASSERT_OK(digest);
      EXPECT_EQ(g.integrityDigest, *digest);
      EXPECT_EQ(g.expectedLength, s.integrity.wholeLength);
      EXPECT_EQ(g.expectedCrc32c, s.integrity.wholeCrc32c);
      EXPECT_EQ(g.issuedAtSeconds, 0u);
      EXPECT_EQ(g.expiresAtSeconds, 0u);
      if (g.nodeId == c.worker.nodeId) EXPECT_EQ(g.receiver, c.receiver);
    }
  }
  size_t observedBindings = 0;
  for (const auto &bound : bindings) {
    auto installed = std::find_if(installs.begin(), installs.end(), [&](const auto &request) {
      return request.grant.claims.grantId == bound.execution.claims.grantId;
    });
    if (installed == installs.end()) continue;
    ++observedBindings;
    EXPECT_EQ(serde::serialize(bound.execution), serde::serialize(installed->grant));
    EXPECT_EQ(bound.computed.version, storage::kEcRmwReceiverVersion);
    EXPECT_EQ(bound.computed.executionGrantId, installed->grant.claims.grantId);
    EXPECT_EQ(bound.computed.output.planDigest, installed->grant.claims.planDigest);
    EXPECT_TRUE(storage::ec_rmw_detail::sameEndpoint(bound.computed.worker, installed->grant.claims.worker));
    ASSERT_EQ(bound.writes.has_value(), bound.status == StatusCode::kOK);
    if (!bound.writes) continue;
    const auto &p = installed->plan.input;
    for (size_t n = 0; n != 12; ++n) {
      const auto &g = (*bound.writes)[n].claims;
      const auto &t = p.targets[n];
      EXPECT_EQ(g.version, storage::kEcReceiverGrantVersion);
      EXPECT_EQ(g.scopeKind, storage::EcGrantScope::WriteOperation);
      EXPECT_EQ(g.scopeId, child);
      EXPECT_EQ(g.scopeObject, p.object);
      EXPECT_EQ(g.ownerUid, p.ownerUid);
      EXPECT_EQ(g.clientNamespace, p.clientNamespace);
      EXPECT_EQ(g.rights, storage::kEcGrantAllRightsV2);
      EXPECT_TRUE(serde::equals(g.identity, t.identity));
      EXPECT_EQ(g.fragmentOperationId, child);
      EXPECT_EQ(g.nodeId, t.endpoint.nodeId);
      EXPECT_EQ(g.chainId, t.endpoint.chainId);
      EXPECT_EQ(g.targetId, t.endpoint.targetId);
      EXPECT_EQ(g.engineUuid, t.endpoint.engineUuid);
      EXPECT_EQ(g.targetIncarnation, t.endpoint.targetIncarnation);
      EXPECT_EQ(g.issuedAtSeconds, 0u);
      EXPECT_EQ(g.expiresAtSeconds, 0u);
      EXPECT_FALSE(g.receiver.runtime.is_nil());
      EXPECT_LT(g.receiver.issuedBootMicros, g.receiver.expiresBootMicros);
      if (g.nodeId == installed->grant.claims.worker.nodeId)
        EXPECT_EQ(g.receiver.runtime, installed->grant.claims.receiver.runtime);
      const auto digest = storage::digestEcIntegrityV2(t.identity, bound.computed.output.descriptors[n]);
      ASSERT_OK(digest);
      EXPECT_EQ(g.integrityDigest, *digest);
    }
  }
  ASSERT_GT(observedBindings, 0u);
}

class TestEcRmwReceiverNative : public TestEcFileNativeWrite {
 protected:
  bool enableRmwClockFault() const override { return true; }
  Result<OpenEcFileSessionRsp> openFile() {
    auto open = request<OpenEcFileSessionReq>();
    open.createNew = true;
    open.path = PathAt(parent_, "receiver-rmw");
    open.shardBytes = kShardBytes;
    open.session = Uuid::random();
    open.rights = kEcSessionWrite;
    open.perm = Permission{0600};
    return blockingWait(metaClient_->openEcFileSession(open));
  }
  void forbidWall() {
    std::lock_guard lock(controlFault_.rmwClock->mutex);
    controlFault_.rmwClock->wallSamples = 0;
    controlFault_.rmwClock->rejectWall = true;
  }
  void wallUnused() {
    std::lock_guard lock(controlFault_.rmwClock->mutex);
    EXPECT_EQ(controlFault_.rmwClock->wallSamples, 0u);
  }
  auto execution(const AdvanceEcFilePwriteReq &accepted) {
    auto raw = kv_->createReadWriteTransaction();
    EcFileTreeTxnBudget tx(*raw, EcFileTreeTxnBudget::Profile::Rmw);
    return blockingWait(EcFileExecutionCatalog::get(
        tx, EcOwner{user_.uid, metaClientId_.uuid}, accepted.object, accepted.child));
  }
  void checkBytes(const AdvanceEcFilePwriteReq &accepted, std::string_view logical) {
    auto expected = storage::EcCodec::encode(logical, kShardBytes);
    ASSERT_OK(expected);
    auto output = observeFileOutput(accepted.object, accepted.operation, accepted.child, EcFileOutputOwner::Pwrite);
    ASSERT_OK(output);
    ASSERT_EQ(output->observation.state, EcFileOutputState::Published);
    ASSERT_TRUE(output->observation.allocations);
    for (const auto &a : *output->observation.allocations) {
      auto block = observeStage(a, storage::EcStageOperation::ReadBlock);
      ASSERT_OK(block);
      EXPECT_EQ(block->data, (*expected)[a.fragment.identity.shard]);
    }
  }
};

TEST_F(TestEcRmwReceiverNative, ZeroAndDataUseReceiverAuthorityAndRecoverPublishedReply) {
  auto opened = openFile();
  ASSERT_OK(opened);
  forbidWall();
  AdvanceEcFilePwriteReq zero, data;
  auto logical = bytes(8199, 159);
  const auto patch = bytes(257, 163);
  ASSERT_NO_FATAL_FAILURE(writePatch(*opened, 0, logical, false, zero));
  ASSERT_NO_FATAL_FAILURE(checkReceiverRmwTraffic(*controlFault_.rmwClock, zero.child, storage::EcRmwSourceKind::Zero));
  // runAcceptedPatch verifies one actual lost committed Publish response,
  // then Query/replay and cleanup of the same parent/child identities.
  ASSERT_NO_FATAL_FAILURE(writePatch(*opened, 17, patch, true, data));
  ASSERT_NO_FATAL_FAILURE(checkReceiverRmwTraffic(*controlFault_.rmwClock, data.child, storage::EcRmwSourceKind::Data));
  logical.replace(17, patch.size(), patch);
  ASSERT_NO_FATAL_FAILURE(checkBytes(data, logical));
  ASSERT_NO_FATAL_FAILURE(wallUnused());
}

TEST_F(TestEcRmwReceiverNative, RefusedWorkerSampleIssuesNothingAndSameChildRecovers) {
  auto opened = openFile();
  ASSERT_OK(opened);
  AdvanceEcFilePwriteReq initial, accepted;
  auto logical = bytes(kShardBytes + 31, 167);
  const auto patch = bytes(37, 173);
  ASSERT_NO_FATAL_FAILURE(writePatch(*opened, 0, logical, false, initial));
  ASSERT_NO_FATAL_FAILURE(acceptPatch(*opened, 3, patch, accepted));
  forbidWall();
  auto trace = std::make_shared<StageReceiverTrace>();
  trace->operation = accepted.child;
  trace->refuse = StatusCode::kNotImplemented;
  {
    std::lock_guard lock(controlFault_.mutex);
    controlFault_.stageReceiver = trace;
  }
  auto clear = folly::makeGuard([&] {
    std::lock_guard lock(controlFault_.mutex);
    controlFault_.stageReceiver.reset();
  });
  ASSERT_ERROR(blockingWait(metaClient_->advanceEcFilePwrite(accepted)), StatusCode::kNotImplemented);
  auto before = execution(accepted);
  ASSERT_OK(before);
  EXPECT_EQ(before->record.state, EcFileExecutionState::Reserved);
  EXPECT_EQ(before->record.issuanceSequence, 0u);
  EXPECT_FALSE(before->record.allocations);
  {
    auto raw = kv_->createReadWriteTransaction();
    EcFileTreeTxnBudget tx(*raw, EcFileTreeTxnBudget::Profile::Rmw);
    const auto pin = blockingWait(EcTreeSourcePinCatalog::query(tx, sourceIntentFor(before->record.child)));
    ASSERT_OK(pin);
    EXPECT_EQ(pin->issuanceSequence, 0u);
  }
  {
    std::lock_guard lock(controlFault_.rmwClock->mutex);
    for (const auto &request : controlFault_.rmwClock->installations)
      EXPECT_NE(request.plan.input.operationId, accepted.child);
  }
  {
    std::lock_guard lock(controlFault_.mutex);
    ASSERT_EQ(trace->calls.size(), 1u);
    EXPECT_EQ(trace->calls.at(storageNode_), 1u);
    EXPECT_TRUE(trace->samples.empty());
    for (auto count : trace->receiver) EXPECT_EQ(count, 0u);
    for (auto count : trace->legacy) EXPECT_EQ(count, 0u);
    trace->refuse.reset();
  }
  ASSERT_NO_FATAL_FAILURE(runAcceptedPatch(patch, false, accepted, false, false, StatusCode::kOK));
  auto after = execution(accepted);
  ASSERT_OK(after);
  EXPECT_EQ(after->record.state, EcFileExecutionState::Published);
  EXPECT_EQ(serde::serialize(after->record.candidates), serde::serialize(before->record.candidates));
  EXPECT_EQ(after->record.planDigest, before->record.planDigest);
  ASSERT_NO_FATAL_FAILURE(checkReceiverRmwTraffic(*controlFault_.rmwClock, accepted.child, storage::EcRmwSourceKind::Data));
  logical.replace(3, patch.size(), patch);
  ASSERT_NO_FATAL_FAILURE(checkBytes(accepted, logical));
  ASSERT_NO_FATAL_FAILURE(wallUnused());
}

TEST_F(TestEcRmwReceiverNative, StorageReopenRejectsOldInstallAndRenewsTheOriginalPlan) {
  auto opened = openFile();
  ASSERT_OK(opened);
  const auto payload = bytes(257, 179);
  AdvanceEcFilePwriteReq accepted;
  ASSERT_NO_FATAL_FAILURE(acceptPatch(*opened, 0, payload, accepted));
  forbidWall();
  auto installed = blockingWait(metaClient_->advanceEcFilePwrite(accepted));
  ASSERT_OK(installed);
  ASSERT_TRUE(installed->progress.worker);
  auto before = execution(accepted);
  ASSERT_OK(before);
  storage::EcRmwInstallReq original;
  {
    std::lock_guard lock(controlFault_.rmwClock->mutex);
    ASSERT_TRUE(controlFault_.rmwClock->captured);
    original = *controlFault_.rmwClock->captured;
  }
  ASSERT_EQ(original.grant.claims.version, storage::kEcRmwReceiverVersion);
  ASSERT_NO_FATAL_FAILURE(reopenStorageKeepingMeta());
  net::Client::Config config;
  smallClient(config);
  auto rpc = std::make_shared<storage::client::EcRmwTransport>(config);
  ASSERT_OK(rpc->start());
  auto stopped = folly::makeGuard([&] { rpc->stopAndJoin(); });
  const auto boot = storage::ecHelperBootMicros();
  ASSERT_TRUE(boot);
  ASSERT_GE(*boot, original.grant.claims.receiver.issuedBootMicros);
  ASSERT_LT(*boot, original.grant.claims.receiver.expiresBootMicros);
  ASSERT_ERROR(blockingWait(rpc->install(workerAddressFor(installed->progress.worker->worker), original, control())),
               StatusCode::kAuthenticationFail);
  auto unchanged = execution(accepted);
  ASSERT_OK(unchanged);
  EXPECT_EQ(unchanged->record.issuanceSequence, before->record.issuanceSequence);
  EXPECT_EQ(serde::serialize(unchanged->record.candidates), serde::serialize(before->record.candidates));
  ASSERT_NO_FATAL_FAILURE(runAcceptedPatch(payload, false, accepted, false, false, StatusCode::kOK));
  {
    std::lock_guard lock(controlFault_.rmwClock->mutex);
    ASSERT_TRUE(controlFault_.rmwClock->captured);
    EXPECT_NE(controlFault_.rmwClock->captured->grant.claims.receiver.runtime, original.grant.claims.receiver.runtime);
  }
  auto after = execution(accepted);
  ASSERT_OK(after);
  EXPECT_EQ(after->record.planDigest, before->record.planDigest);
  EXPECT_EQ(serde::serialize(after->record.candidates), serde::serialize(before->record.candidates));
  ASSERT_NO_FATAL_FAILURE(checkReceiverRmwTraffic(*controlFault_.rmwClock, accepted.child, storage::EcRmwSourceKind::Zero));
  ASSERT_NO_FATAL_FAILURE(checkBytes(accepted, payload));
  ASSERT_NO_FATAL_FAILURE(wallUnused());
}

TEST_F(TestEcRmwReceiverNative, TruncateLostReplyRecoveryUsesReceiverWorkerAndTwelveBoundOutputs) {
  ASSERT_NO_FATAL_FAILURE(exerciseTruncateRecovery(true));
}
