// Metadata-only tests: real catalog transactions over MemKV and authentic
// role-separated MACs. The clock adapter supplies observations, not Storage
// admission or a successful data path; native tests cover that boundary.
class WorkerIssuanceClockClient final : public storage::client::StorageClientInMem {
 public:
  using StorageClientInMem::StorageClientInMem;
  struct Node {
    storage::NodeId id;
    Uuid runtime;
    uint64_t now;
    std::optional<status_code_t> failure;
    bool corrupt = false;
    size_t calls = 0;
    storage::client::EcRequestControl control;
  };
  std::shared_ptr<const storage::EcCapabilityKey> key;
  std::vector<std::unique_ptr<Node>> nodes;
  storage::NodeId hookNode{};
  std::function<CoTryTask<Void>()> afterSample;
  Node &node(storage::NodeId id) {
    for (auto &value : nodes) if (value->id == id) return *value;
    auto value = std::make_unique<Node>();
    value->id = id;
    value->runtime = Uuid::from(159, id.toUnderType());
    value->now = (uint64_t(id.toUnderType()) + 1) * 1'000'000'000;
    nodes.push_back(std::move(value));
    return *nodes.back();
  }
  size_t calls() const {
    size_t result = 0;
    for (const auto &value : nodes) result += value->calls;
    return result;
  }
  void resetCalls() { for (auto &value : nodes) value->calls = 0; }
  CoTryTask<storage::EcStageClockSample> sampleEcStageClockControlled(
      const storage::EcStageClockReq &request, storage::client::EcRequestControl control) override {
    auto &state = node(request.nodeId);
    ++state.calls;
    state.control = control;
    if (state.failure) co_return makeError(*state.failure);
    auto sample = storage::signEcStageClockSample(*key, request,
        {state.runtime, state.now, state.now + request.lifetimeMicros});
    CO_RETURN_ON_ERROR(sample);
    if (state.corrupt) ++sample->window.issuedBootMicros;  // Same shape, wrong authenticated bytes.
    if (request.nodeId == hookNode) {
      auto hook = std::exchange(afterSample, {});
      if (hook) CO_RETURN_ON_ERROR(co_await hook());
    }
    co_return sample;
  }
};

struct WorkerClockFixture {
  folly::test::TemporaryDirectory keys;
  std::shared_ptr<const storage::EcCapabilityKey> dataKey;
  std::shared_ptr<const storage::EcRmwKey> rmwKey;
  std::shared_ptr<hf3fs::tests::FakeMgmtdClient> mgmtd;
  storage::client::StorageClient::Config clientConfig;
  std::shared_ptr<WorkerIssuanceClockClient> clock;
  void initializeClocks() {
    const auto dataPath = keys.path() / "worker-data.key", rmwPath = keys.path() / "worker-rmw.key";
    for (const auto &[path, byte] : std::array{std::pair{dataPath, 'd'}, std::pair{rmwPath, 'r'}}) {
      std::ofstream file(path.string(), std::ios::binary);
      file << std::string(32, byte);
      file.close();
      ASSERT_TRUE(file.good());
      ASSERT_EQ(::chmod(path.c_str(), 0600), 0);
    }
    auto data = storage::EcCapabilityKey::loadFile(dataPath.string());
    ASSERT_OK(data);
    const std::array roles{*(*data)->fileIdentity()};
    auto rmw = storage::EcRmwKey::loadFile(rmwPath.string(), roles);
    ASSERT_OK(rmw);
    dataKey = std::shared_ptr<const storage::EcCapabilityKey>(std::move(*data));
    rmwKey = std::shared_ptr<const storage::EcRmwKey>(std::move(*rmw));
    mgmtd = hf3fs::tests::FakeMgmtdClient::create({}, 1, 0);
    clock = std::make_shared<WorkerIssuanceClockClient>(ClientId::random(), clientConfig, *mgmtd);
    clock->key = dataKey;
  }
  storage::client::EcRequestControl control(CancellationToken cancellation = {}) const {
    return {std::chrono::steady_clock::now() + std::chrono::seconds(30), std::move(cancellation),
            storage::client::EcRequestControl::TransportPolicy::TcpOnly};
  }
};

TEST_F(TestEcFileTree, WorkerClockCollectionCountsFragmentsAndKeepsIndependentBootOrigins) {
  WorkerClockFixture f;
  ASSERT_NO_FATAL_FAILURE(f.initializeClocks());
  const storage::NodeId worker{900};
  EcReceiverClocks::SourceNodes sources;
  for (size_t i = 0; i != sources.size(); ++i) sources[i] = storage::NodeId(100 + i);
  for (size_t missing = 0; missing != 4; ++missing) {
    SCOPED_TRACE(missing);
    f.clock->resetCalls();
    for (size_t i = 0; i != sources.size(); ++i)
      f.clock->node(sources[i]).failure = i < missing ? std::optional<status_code_t>{StorageClientCode::kCommError}
                                                    : std::nullopt;
    auto control = f.control();
    auto result = blockingWait(EcReceiverClocks::collectWorker(*f.clock, *f.dataKey, worker, sources, 60, control));
    EXPECT_EQ(f.clock->calls(), 13u);
    EXPECT_EQ(f.clock->node(worker).calls, 1u);
    EXPECT_EQ(f.clock->node(worker).control.deadline, control.deadline);
    if (missing == 3) {
      ASSERT_ERROR(result, StorageClientCode::kCommError);
      continue;
    }
    ASSERT_OK(result);
    ASSERT_OK(result->check());
    ASSERT_NE(result->find(worker), nullptr);
    for (size_t i = 0; i != sources.size(); ++i) {
      const auto *sample = result->find(sources[i]);
      EXPECT_EQ(sample != nullptr, i >= missing);
      if (!sample) continue;
      EXPECT_EQ(sample->window().runtime, f.clock->node(sources[i]).runtime);
      EXPECT_EQ(sample->window().issuedBootMicros, f.clock->node(sources[i]).now);
      EXPECT_LE(f.clock->node(sources[i]).control.deadline, control.deadline);
      EXPECT_LT(sample->window().expiresBootMicros, result->find(worker)->window().issuedBootMicros);
    }
  }
  // One unreachable process can erase two or three shards. Deduplication of
  // RPCs must not turn the fragment quorum into a count of healthy nodes.
  for (unsigned group : {2u, 3u}) {
    f.clock->resetCalls();
    for (auto &node : f.clock->nodes) node->failure.reset();
    for (size_t i = 0; i != sources.size(); ++i) sources[i] = storage::NodeId(100 + i / group);
    f.clock->node(storage::NodeId(100)).failure = StorageClientCode::kNotAvailable;
    auto result = blockingWait(EcReceiverClocks::collectWorker(*f.clock, *f.dataKey, worker, sources, 60, f.control()));
    EXPECT_EQ(f.clock->calls(), 12u / group + 1);
    if (group == 2) ASSERT_OK(result);
    else ASSERT_ERROR(result, StorageClientCode::kNotAvailable);
  }
}

TEST_F(TestEcFileTree, WorkerClockCollectionNeverTreatsWorkerAuthenticationOrCancellationAsErasure) {
  WorkerClockFixture f;
  ASSERT_NO_FATAL_FAILURE(f.initializeClocks());
  const storage::NodeId worker{900};
  EcReceiverClocks::SourceNodes sources;
  sources.fill(worker);
  auto colocated = blockingWait(EcReceiverClocks::collectWorker(*f.clock, *f.dataKey, worker, sources, 60, f.control()));
  ASSERT_OK(colocated);
  EXPECT_EQ(f.clock->calls(), 1u);
  f.clock->node(worker).failure = StorageClientCode::kCommError;
  ASSERT_ERROR(blockingWait(EcReceiverClocks::collectWorker(
      *f.clock, *f.dataKey, worker, sources, 60, f.control())), StorageClientCode::kCommError);
  f.clock->node(worker).failure.reset();
  for (size_t i = 0; i != sources.size(); ++i) sources[i] = storage::NodeId(100 + i);
  for (auto code : {RPCCode::kConnectFailed, RPCCode::kSendFailed, RPCCode::kSocketClosed, RPCCode::kSocketError}) {
    SCOPED_TRACE(code);
    f.clock->node(sources[0]).failure = code;
    auto tolerated = blockingWait(EcReceiverClocks::collectWorker(
        *f.clock, *f.dataKey, worker, sources, 60, f.control()));
    ASSERT_OK(tolerated);
    EXPECT_EQ(tolerated->find(sources[0]), nullptr);
    EXPECT_NE(tolerated->find(worker), nullptr);
    f.clock->node(sources[0]).failure.reset();
    f.clock->node(worker).failure = code;
    ASSERT_ERROR(blockingWait(EcReceiverClocks::collectWorker(
        *f.clock, *f.dataKey, worker, sources, 60, f.control())), code);
    f.clock->node(worker).failure.reset();
  }
  for (auto code : {RPCCode::kRequestRefused, RPCCode::kVerifyRequestFailed}) {
    f.clock->node(sources[0]).failure = code;
    ASSERT_ERROR(blockingWait(EcReceiverClocks::collectWorker(
        *f.clock, *f.dataKey, worker, sources, 60, f.control())), code);
    f.clock->node(sources[0]).failure.reset();
  }
  for (bool corruptMac : {false, true}) {
    auto &old = f.clock->node(sources[0]);
    old.corrupt = corruptMac;
    old.failure = corruptMac ? std::nullopt : std::optional<status_code_t>{StatusCode::kAuthenticationFail};
    ASSERT_ERROR(blockingWait(EcReceiverClocks::collectWorker(
        *f.clock, *f.dataKey, worker, sources, 60, f.control())), StatusCode::kAuthenticationFail);
    old.corrupt = false;
    old.failure.reset();
  }
  CancellationSource cancellation;
  f.clock->hookNode = worker;
  f.clock->afterSample = [&]() -> CoTryTask<Void> {
    cancellation.requestCancellation();
    co_return Void{};
  };
  ASSERT_ERROR(blockingWait(EcReceiverClocks::collectWorker(
      *f.clock, *f.dataKey, worker, sources, 60, f.control(cancellation.getToken()))),
      StorageClientCode::kRequestCanceled);
}

TEST_F(TestEcFileTree, WorkerClockLimitRequiresOriginalRuntimeAndWindowWithoutChangingRemoteSamples) {
  WorkerClockFixture f;
  ASSERT_NO_FATAL_FAILURE(f.initializeClocks());
  const storage::NodeId worker{900};
  auto clocks = blockingWait(EcReceiverClocks::collect(*f.clock, *f.dataKey,
      {storage::NodeId(100), worker}, 60, f.control()));
  ASSERT_OK(clocks);
  const auto original = clocks->find(worker)->window();
  auto issued = original;
  issued.issuedBootMicros -= 100;
  issued.expiresBootMicros -= 100;
  auto time = clocks->limitToWorker(worker, issued);
  ASSERT_OK(time);
  EXPECT_TRUE(time->isReceiver);
  EXPECT_EQ(time->runtime, original.runtime);
  EXPECT_EQ(time->now, original.issuedBootMicros);
  ASSERT_OK(clocks->check());
  EXPECT_EQ(clocks->find(worker)->window(), original);
  EXPECT_EQ(clocks->find(storage::NodeId(100))->window().issuedBootMicros,
            f.clock->node(storage::NodeId(100)).now);
  for (unsigned fault = 0; fault != 5; ++fault) {
    auto changed = issued;
    auto target = worker;
    if (fault == 0) changed.runtime = Uuid::random();
    if (fault == 1) changed.issuedBootMicros = original.issuedBootMicros + 1;
    if (fault == 2) changed.expiresBootMicros = original.issuedBootMicros;
    if (fault == 3) changed.expiresBootMicros = original.issuedBootMicros + 1;
    if (fault == 4) target = storage::NodeId(999);
    ASSERT_ERROR(clocks->limitToWorker(target, changed), StatusCode::kAuthenticationFail);
  }
  CancellationSource cancellation;
  clocks = blockingWait(EcReceiverClocks::collect(*f.clock, *f.dataKey, {worker}, 60,
                                                f.control(cancellation.getToken())));
  ASSERT_OK(clocks);
  cancellation.requestCancellation();
  ASSERT_ERROR(clocks->limitToWorker(worker, issued), StorageClientCode::kRequestCanceled);
}

struct WorkerIssuanceFixture : WorkerClockFixture {
  Fixture f;
  EcFileChildRecord child;
  EcFileExecutionObservation prior;
  Uuid authority = Uuid::random();
  size_t wallSamples = 0;
  void initialize(bool colocated = false) {
    ASSERT_NO_FATAL_FAILURE(initializeClocks());
    ASSERT_OK(f.initialize());
    auto metadata = f.metadata();
    ASSERT_OK(metadata);
    for (size_t i = 0; i != 12; ++i) {
      metadata->manifest.fragments[i].placement.node = storage::NodeId(colocated ? 900 : 100 + i);
      metadata->allocations[i].fragment = metadata->manifest.fragments[i];
    }
    auto slot = f.run([&](Tx &t) { return detail::EcFileTreeTestAccess::assemble(t, f.birth, *metadata); });
    ASSERT_OK(slot);
    auto root = f.root();
    ASSERT_OK(root);
    auto edit = f.edit(*root);
    edit.replacement = *slot;
    edit.visibleLength = slot->logicalLength;
    ASSERT_OK(f.apply(edit, true));
    EcFileOpenIntent opening;
    opening.object = f.birth.object;
    opening.birth = f.birth.createRequest;
    opening.owner = f.birth.creator;
    opening.session = Uuid::random();
    opening.openRequest = Uuid::random();
    opening.rights = kEcSessionWrite;
    flat::UserInfo user(opening.owner.uid, flat::Gid(103));
    ASSERT_OK(f.run([&](Tx &t) -> CoTryTask<Void> {
      EcManifestLayoutV1 ec;
      ec.incarnation = f.birth.object.incarnation;
      ec.shardBytes = f.birth.shardBytes;
      Layout layout{ChainTableId(0), ChainTableVersion(0), 0, 0, ec};
      auto inode = Inode::newFile(f.birth.object.inode, Acl(user.uid, user.gid, Permission(0200)), layout,
                                 UtcClock::now());
      inode.asFile().length = slot->logicalLength;
      CO_RETURN_ON_ERROR(co_await inode.store(t));
      auto object = co_await EcCatalog::getObject(t, f.birth.object);
      CO_RETURN_ON_ERROR(object);
      object->nextGeneration = object->nextRevision = 2;
      CO_RETURN_ON_ERROR(co_await store(t, objectKey(kv::KeyPrefix::EcObject, f.birth.object), *object));
      auto opened = co_await EcFileSessionCatalog::open(t, user, opening);
      CO_RETURN_ON_ERROR(opened);
      co_return Void{};
    }));
    EcFilePwriteIntent write;
    write.object = f.birth.object;
    write.owner = f.birth.creator;
    write.session = opening.session;
    write.request = Uuid::random();
    write.offset = 5;
    write.length = 3;
    auto patch = storage::ec_rmw_detail::sha256("xyz");
    ASSERT_OK(patch);
    write.inputSha256 = *patch;
    ASSERT_OK(f.run([&](Tx &t) { return EcFileMutationCatalog::begin(t, write); }));
    EcFileChildIntent intent;
    intent.object = write.object;
    intent.parent = write.request;
    intent.child = Uuid::random();
    intent.plan = Uuid::random();
    intent.sourcePin = Uuid::random();
    intent.patchSha256 = *patch;
    for (auto &id : intent.nodeIds) id = Uuid::random();
    auto planned = f.runProfile([&](Tx &t) { return EcFileMutationCatalog::planChild(t, write.owner, intent); },
                                Tx::Profile::Rmw);
    ASSERT_OK(planned);
    child = *planned;
    EcFileExecutionCatalog::TrustedPool targets;
    for (size_t i = 0; i != targets.size(); ++i)
      targets[i] = {{storage::ChainId(300 + i), storage::TargetId(400 + i), storage::NodeId(colocated ? 900 : 900 + i)},
                    Uuid::random(), Uuid::random()};
    auto reserved = f.runProfile([&](Tx &t) {
      return EcFileExecutionCatalog::reserveExecution(t, write.owner, write.object, intent.child, targets, 0);
    }, Tx::Profile::Rmw);
    ASSERT_OK(reserved);
    prior = std::move(*reserved);
  }
  Result<std::shared_ptr<EcRmwPlanIssuer>> issuer() {
    auto db = std::shared_ptr<kv::IKVEngine>(f.engine.get(), [](kv::IKVEngine *) {});
    return EcRmwPlanIssuer::create({authority, 60, [this] { ++wallSamples; return uint64_t{1700000000}; }, clock},
                                   std::move(db), rmwKey, dataKey);
  }
  auto query() {
    return f.runProfile([&](Tx &t) {
      return EcFileExecutionCatalog::get(t, child.owner, child.intent.object, child.intent.child);
    }, Tx::Profile::Rmw);
  }
  void expectState(uint64_t sequence, bool bound = false) {
    auto output = query();
    ASSERT_OK(output);
    EXPECT_EQ(output->record.issuanceSequence, sequence);
    EXPECT_EQ(output->record.allocations.has_value(), bound);
    const auto pin = SourcePins::forChild(child);
    auto source = f.runProfile([&](Tx &t) { return SourcePins::query(t, pin); }, Tx::Profile::Rmw);
    ASSERT_OK(source);
    EXPECT_EQ(source->issuanceSequence, sequence);
    for (const auto &candidate : prior.record.candidates) {
      auto key = allocationKey(kv::KeyPrefix::EcV2Allocation, candidate.identity);
      ASSERT_OK(key);
      auto value = f.run([&](Tx &t) { return t.get(*key); });
      ASSERT_OK(value);
      EXPECT_EQ(value->has_value(), bound);
    }
    EXPECT_EQ(wallSamples, 0u);
  }
  Result<storage::EcRmwComputedCommitment> computed(const Uuid &execution) const {
    std::string logical(37, 'k');
    logical.replace(5, 3, "xyz");
    CHECK_RESULT(shards, storage::EcCodec::encode(logical, f.birth.shardBytes));
    std::array<std::string_view, 10> views;
    for (size_t i = 0; i != views.size(); ++i) views[i] = shards[i];
    storage::EcRmwOutputCommitment output;
    output.planDigest = prior.plan->digest();
    CHECK_RESULT(sha, computeEcLogicalSha256(views, logical.size()));
    output.logicalSha256 = sha;
    for (size_t i = 0; i != shards.size(); ++i) {
      CHECK_RESULT(descriptor, storage::computeEcIntegrity(prior.plan->input().targets[i].identity, shards[i]));
      output.descriptors[i] = std::move(descriptor);
    }
    return storage::ec_rmw_detail::AuthorizationTestAccess::computed(*rmwKey, *prior.plan, output, execution);
  }
  CoTryTask<Void> close() {
    auto raw = f.engine->createReadWriteTransaction();
    Tx t(*raw, Tx::Profile::Rmw);
    auto closed = co_await EcFileExecutionCatalog::startCancelClosing(
        t, child.owner, child.intent.object, child.intent.child, authority, Uuid::random());
    CO_RETURN_ON_ERROR(closed);
    co_return co_await t.commit();
  }
};

TEST_F(TestEcFileTree, WorkerIssuanceOmitsOnlyUnavailableSourcesAndCommitsBothSequences) {
  for (size_t missing = 0; missing != 4; ++missing) {
    WorkerIssuanceFixture f;
    ASSERT_NO_FATAL_FAILURE(f.initialize());
    for (size_t i = 0; i != missing; ++i)
      f.clock->node(storage::NodeId(100 + i)).failure = StorageClientCode::kCommError;
    auto issuer = f.issuer();
    ASSERT_OK(issuer);
    auto issued = blockingWait((*issuer)->issueWorker(f.prior, f.child.intent.object, f.child.owner,
                                                     f.child.intent.child, f.control()));
    if (missing == 3) {
      ASSERT_ERROR(issued, StorageClientCode::kCommError);
      ASSERT_NO_FATAL_FAILURE(f.expectState(0));
      continue;
    }
    ASSERT_OK(issued);
    ASSERT_NO_FATAL_FAILURE(f.expectState(1));
    ASSERT_TRUE(issued->reads);
    EXPECT_FALSE(issued->writes);
    EXPECT_EQ(issued->install.claims.version, storage::kEcRmwReceiverVersion);
    EXPECT_EQ(issued->client.claims.version, storage::kEcRmwReceiverVersion);
    EXPECT_EQ(issued->install.claims.rights, storage::kEcRmwAllRights);
    EXPECT_EQ(issued->client.claims.rights, uint16_t(storage::EcRmwRight::Upload) |
                                              uint16_t(storage::EcRmwRight::Execute) |
                                              uint16_t(storage::EcRmwRight::Observe));
    EXPECT_NE(issued->install.claims.grantId, issued->client.claims.grantId);
    EXPECT_EQ(issued->install.claims.receiver.runtime, f.clock->node(f.prior.plan->worker().nodeId).runtime);
    const auto &window = issued->install.claims.receiver;
    const auto instant = storage::EcGrantTime::receiver(window.runtime, window.issuedBootMicros);
    ASSERT_OK(storage::EcRmwAuthorization::verify(*f.rmwKey, issued->install, f.prior.plan,
        f.prior.plan->worker(), f.authority, storage::EcRmwRight::Execute, instant));
    ASSERT_OK(storage::EcRmwAuthorization::verify(*f.rmwKey, issued->client, f.prior.plan,
        f.prior.plan->worker(), f.authority, storage::EcRmwRight::Upload, instant));
    ASSERT_ERROR(storage::EcRmwAuthorization::verify(*f.rmwKey, issued->client, f.prior.plan,
        f.prior.plan->worker(), f.authority, storage::EcRmwRight::Install, instant), StatusCode::kAuthenticationFail);
    for (size_t i = 0; i != 12; ++i) {
      const auto &read = (*issued->reads)[i];
      if (i < missing) {
        EXPECT_EQ(serde::serialize(read), serde::serialize(storage::EcCapabilityV2{}));
        continue;
      }
      const auto &c = read.claims;
      EXPECT_EQ(c.version, storage::kEcReceiverGrantVersion);
      EXPECT_EQ(c.rights, uint16_t(storage::EcGrantRightV2::ReadBlock));
      EXPECT_EQ(c.scopeKind, storage::EcGrantScope::ReadPin);
      EXPECT_EQ(c.scopeId, f.child.intent.sourcePin);
      EXPECT_EQ(c.identity.allocation, f.prior.plan->input().sources[i].identity.allocation);
      EXPECT_EQ(c.nodeId, f.prior.plan->input().sources[i].endpoint.nodeId);
      EXPECT_EQ(c.receiver.issuedBootMicros, f.clock->node(c.nodeId).now);
      ASSERT_OK(storage::verifyEcGrantV2(*f.dataKey, read, c, storage::EcGrantRightV2::ReadBlock,
          storage::EcGrantTime::receiver(c.receiver.runtime, c.receiver.issuedBootMicros)));
    }
  }
  WorkerIssuanceFixture colocated;
  ASSERT_NO_FATAL_FAILURE(colocated.initialize(true));
  auto issuer = colocated.issuer();
  ASSERT_OK(issuer);
  ASSERT_OK(blockingWait((*issuer)->issueWorker(colocated.prior, colocated.child.intent.object, colocated.child.owner,
                                              colocated.child.intent.child, colocated.control())));
  EXPECT_EQ(colocated.clock->calls(), 1u);
  ASSERT_NO_FATAL_FAILURE(colocated.expectState(1));
}

TEST_F(TestEcFileTree, WorkerIssuanceSamplingFailureAndClosingReturnNoNewAuthority) {
  for (unsigned fault = 0; fault != 5; ++fault) {
    SCOPED_TRACE(fault);
    WorkerIssuanceFixture f;
    ASSERT_NO_FATAL_FAILURE(f.initialize());
    auto issuer = f.issuer();
    ASSERT_OK(issuer);
    const auto worker = f.prior.plan->worker().nodeId;
    CancellationSource cancellation;
    auto expected = StatusCode::kAuthenticationFail;
    if (fault == 0) { f.clock->node(worker).failure = StorageClientCode::kCommError; expected = StorageClientCode::kCommError; }
    if (fault == 1) f.clock->node(storage::NodeId(100)).corrupt = true;
    if (fault == 2) {
      f.clock->hookNode = worker;
      f.clock->afterSample = [&]() -> CoTryTask<Void> { cancellation.requestCancellation(); co_return Void{}; };
      expected = StorageClientCode::kRequestCanceled;
    }
    if (fault == 3) {
      f.clock->hookNode = worker;
      f.clock->afterSample = [&] { return f.close(); };
      expected = StatusCode::kTokenStale;
    }
    auto prior = f.prior;
    if (fault == 4) {
      auto changed = prior.plan->input();
      changed.workerIndex = 1;
      auto plan = storage::EcRmwPlan::create(std::move(changed));
      ASSERT_OK(plan);
      prior.plan = std::move(*plan);
      expected = StatusCode::kTokenMismatch;
    }
    ASSERT_ERROR(blockingWait((*issuer)->issueWorker(prior, f.child.intent.object, f.child.owner,
        f.child.intent.child, f.control(cancellation.getToken()))), expected);
    ASSERT_NO_FATAL_FAILURE(f.expectState(0));
  }
}

TEST_F(TestEcFileTree, WorkerBindingChecksExecutionIdBeforeSamplingAndSignsOnlyCommittedTargets) {
  WorkerIssuanceFixture f;
  ASSERT_NO_FATAL_FAILURE(f.initialize());
  auto issuer = f.issuer();
  ASSERT_OK(issuer);
  auto issued = blockingWait((*issuer)->issueWorker(f.prior, f.child.intent.object, f.child.owner,
                                                   f.child.intent.child, f.control()));
  ASSERT_OK(issued);
  auto wrong = f.computed(issued->client.claims.grantId);
  ASSERT_OK(wrong);
  f.clock->resetCalls();
  ASSERT_ERROR(blockingWait((*issuer)->bind(f.child.intent.object, f.child.owner, f.child.intent.child,
      issued->install, *wrong, f.control())), StatusCode::kAuthenticationFail);
  EXPECT_EQ(f.clock->calls(), 0u);
  ASSERT_NO_FATAL_FAILURE(f.expectState(1));
  auto computed = f.computed(issued->install.claims.grantId);
  ASSERT_OK(computed);
  for (size_t i = 0; i != 12; ++i)
    f.clock->node(storage::NodeId(100 + i)).failure = StorageClientCode::kCommError;
  // Make fresh worker time later within its original execution interval.
  f.clock->node(f.prior.plan->worker().nodeId).now += 100;
  auto bound = blockingWait((*issuer)->bind(f.child.intent.object, f.child.owner, f.child.intent.child,
                                           issued->install, *computed, f.control()));
  ASSERT_OK(bound);
  ASSERT_NO_FATAL_FAILURE(f.expectState(2, true));
  EXPECT_EQ(f.clock->calls(), 12u);
  for (size_t i = 0; i != 12; ++i) EXPECT_EQ(f.clock->node(storage::NodeId(100 + i)).calls, 0u);
  EXPECT_FALSE(bound->reads);
  EXPECT_EQ(bound->install.claims.rights, 0u);
  EXPECT_EQ(bound->client.claims.rights, 0u);
  ASSERT_TRUE(bound->writes);
  for (const auto &write : *bound->writes) {
    const auto &c = write.claims;
    EXPECT_EQ(c.version, storage::kEcReceiverGrantVersion);
    EXPECT_EQ(c.rights, storage::kEcGrantAllRightsV2);
    EXPECT_EQ(c.scopeId, f.child.intent.child);
    EXPECT_EQ(c.receiver.issuedBootMicros, f.clock->node(c.nodeId).now);
    ASSERT_OK(storage::verifyEcGrantV2(*f.dataKey, write, c, storage::EcGrantRightV2::Begin,
        storage::EcGrantTime::receiver(c.receiver.runtime, c.receiver.issuedBootMicros)));
  }
}

TEST_F(TestEcFileTree, WorkerBindingRejectsRestartExpiryAndClosingAfterFreshSamples) {
  for (unsigned fault = 0; fault != 5; ++fault) {
    SCOPED_TRACE(fault);
    WorkerIssuanceFixture f;
    ASSERT_NO_FATAL_FAILURE(f.initialize());
    auto issuer = f.issuer();
    ASSERT_OK(issuer);
    auto issued = blockingWait((*issuer)->issueWorker(f.prior, f.child.intent.object, f.child.owner,
                                                     f.child.intent.child, f.control()));
    ASSERT_OK(issued);
    auto computed = f.computed(issued->install.claims.grantId);
    ASSERT_OK(computed);
    const auto worker = f.prior.plan->worker().nodeId;
    auto expected = StatusCode::kAuthenticationFail;
    if (fault == 0) f.clock->node(worker).runtime = Uuid::random();
    if (fault == 1) f.clock->node(worker).now = issued->install.claims.receiver.expiresBootMicros;
    if (fault == 2) {
      f.clock->hookNode = storage::NodeId(911);
      f.clock->afterSample = [&] { return f.close(); };
      expected = StatusCode::kTokenStale;
    }
    CancellationSource cancellation;
    if (fault == 3) {
      f.clock->hookNode = storage::NodeId(911);
      f.clock->afterSample = [&]() -> CoTryTask<Void> { cancellation.requestCancellation(); co_return Void{}; };
      expected = StorageClientCode::kRequestCanceled;
    }
    if (fault == 4) {
      f.clock->node(storage::NodeId(911)).failure = StorageClientCode::kCommError;
      expected = StorageClientCode::kCommError;
    }
    ASSERT_ERROR(blockingWait((*issuer)->bind(f.child.intent.object, f.child.owner, f.child.intent.child,
        issued->install, *computed, f.control(cancellation.getToken()))), expected);
    ASSERT_NO_FATAL_FAILURE(f.expectState(1));
  }
}
