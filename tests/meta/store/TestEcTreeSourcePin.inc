// Reuses W0's explicitly metadata-only seam. Real FDB and local persistent
// target scope controls below do not claim a production mode4 Data publication.
using SourcePins = EcTreeSourcePinCatalog;
static_assert(!std::is_default_constructible_v<EcTreeSourcePinEvidence>);
static_assert(!std::is_constructible_v<EcTreeSourcePinEvidence, EcTreeSourcePinRecord>);
EcTreeSourcePinIntent sourceIntent(const Fixture &f, const EcTreeRoot &root, const EcTreeSlot &slot) {
  EcTreeSourcePinIntent i;
  i.object = f.birth.object;
  i.owner = f.birth.creator;
  i.session = Uuid::random();
  i.parent = Uuid::random();
  i.child = Uuid::random();
  i.pin = Uuid::random();
  i.root = root.root;
  i.sequence = root.sequence;
  i.epoch = root.epoch;
  i.lengthAtPlan = root.visibleLength;
  i.slot = slot;
  return i;
}
TEST_F(TestEcFileTree, MutationAndRepairRecoverTheIdenticalSourceIntent) {
  Fixture f;
  EcTreeRoot root;
  root.root = Uuid::random();
  root.sequence = 29;
  root.epoch = 7;
  root.visibleLength = 37 * 640 + 117;
  EcTreeSlot source;
  source.kind = EcTreeSlotKind::Data;
  source.stripe = 37;
  source.revision = 71;
  source.generation = 43;
  source.logicalLength = 117;
  source.contentSha256[0] = 23;
  source.contentSha256[31] = 97;

  // Construct the historical representation independently of the child.
  auto expected = sourceIntent(f, root, source);
  EcFileRepairRecord repair;
  auto &c = repair.child;
  c.intent.object = expected.object;
  c.owner = expected.owner;
  c.session = expected.session;
  c.intent.parent = expected.parent;
  c.intent.child = expected.child;
  c.intent.sourcePin = expected.pin;
  c.sourceRoot = root.root;
  c.sourceSequence = root.sequence;
  c.epoch = root.epoch;
  c.lengthAtPlan = root.visibleLength;
  c.source = source;
  c.stripe = source.stripe;
  c.targetRevision = 72;
  c.targetGeneration = 45;
  const auto canonical = serde::serialize(expected);
  EXPECT_EQ(serde::serialize(SourcePins::forChild(c)), canonical);
  EXPECT_EQ(serde::serialize(EcFileRepairCatalog::sourceIntent(repair)), canonical);
  repair.intent.version = kEcSharedFileRepairVersion;
  EXPECT_EQ(serde::serialize(EcFileRepairCatalog::sourceIntent(repair)), canonical);
  repair.intent.version = kEcSharedHelperRepairVersion;
  expected.version = kEcSharedHelperSourcePinVersion;
  EXPECT_EQ(serde::serialize(EcFileRepairCatalog::sourceIntent(repair)), serde::serialize(expected));
  // Advancing the candidate does not change the source snapshot.
  c.state = EcFileChildState::Fenced;
  EXPECT_EQ(serde::serialize(SourcePins::forChild(c)), canonical);
  ++c.sourceSequence;
  EXPECT_NE(serde::serialize(SourcePins::forChild(c)), canonical);
}
TEST_F(TestEcFileTree, RealFdbSourcePinKeepsExactHistoryAndConflictsWithClosing) {
  if (!std::getenv("EC_CATALOG_TEST_CLUSTER")) GTEST_SKIP() << "private FDB is required";
  Fixture f;
  ASSERT_OK(f.initialize(true));
  auto metadata = f.metadata();
  ASSERT_OK(metadata);
  auto slot = f.run([&](Tx &t) { return detail::EcFileTreeTestAccess::assemble(t, f.birth, *metadata); });
  ASSERT_OK(slot);
  auto root = f.root();
  ASSERT_OK(root);
  auto edit = f.edit(*root);
  edit.replacement = *slot;
  edit.visibleLength = slot->logicalLength;
  ASSERT_OK(f.apply(edit, true));
  root = f.root();
  ASSERT_OK(root);
  const auto intent = sourceIntent(f, *root, *slot);
  auto first = f.engine->createReadWriteTransaction();
  auto second = f.engine->createReadWriteTransaction();
  Tx firstRegistration(*first), concurrentRegistration(*second);
  ASSERT_OK(blockingWait(SourcePins::pinExactSource(firstRegistration, intent)));
  ASSERT_OK(blockingWait(SourcePins::pinExactSource(concurrentRegistration, intent)));
  ASSERT_OK(blockingWait(firstRegistration.commit()));
  ASSERT_ERROR(blockingWait(concurrentRegistration.commit()), TransactionCode::kConflict);
  ASSERT_ERROR(f.run([&](Tx &t) { return SourcePins::pinExactSource(t, intent); }), StatusCode::kTokenDuplicated);
  ASSERT_OK(f.run([&](Tx &t) { return SourcePins::query(t, intent); }));
  auto historical = f.run([&](Tx &t) { return EcCatalog::getManifest(t, f.birth.object, 0, slot->revision); });
  ASSERT_OK(historical);
  EXPECT_EQ(historical->pins, 1);
  auto changed = intent;
  changed.owner.client = Uuid::random();
  ASSERT_ERROR(f.run([&](Tx &t) { return SourcePins::query(t, changed); }), MetaCode::kNoPermission);
  changed = intent;
  changed.child = Uuid::random();
  ASSERT_ERROR(f.run([&](Tx &t) { return SourcePins::pinExactSource(t, changed); }), StatusCode::kTokenMismatch);
  auto zero = f.edit(*root);
  ASSERT_OK(f.apply(zero));
  for (int level = 15; level >= 0; --level) ASSERT_OK(f.reclaim(edit.nodeIds[level]));
  ASSERT_OK(f.run([&](Tx &t) { return SourcePins::query(t, intent); }));
  const auto identity = metadata->manifest.fragments[0].identity;
  ASSERT_ERROR(f.run([&](Tx &t) { return EcFileTreeGcGuard::requireUnheld(t, f.birth.object, identity); }),
               StatusCode::kTokenStale);
  auto ia = f.engine->createReadWriteTransaction(), ib = f.engine->createReadWriteTransaction();
  Tx issue(*ia), close(*ib);
  ASSERT_OK(blockingWait(SourcePins::reserveIssuance(issue, intent)));
  const auto authority = Uuid::random(), revocation = Uuid::random();
  ASSERT_OK(blockingWait(SourcePins::startClosing(close, intent, authority, revocation)));
  ASSERT_OK(blockingWait(close.commit()));
  ASSERT_ERROR(blockingWait(issue.commit()), TransactionCode::kConflict);
  ASSERT_ERROR(f.run([&](Tx &t) { return SourcePins::reserveIssuance(t, intent); }), StatusCode::kTokenStale);
  ASSERT_ERROR(f.run([&](Tx &t) { return SourcePins::pinExactSource(t, intent); }), StatusCode::kTokenStale);
  // Cleanup observation remains available after the object becomes deleting.
  ASSERT_OK(f.run([&](Tx &t) -> CoTryTask<Void> {
    auto object = co_await EcCatalog::getObject(t, f.birth.object);
    CO_RETURN_ON_ERROR(object);
    object->deleting = true;
    co_return co_await store(t, objectKey(kv::KeyPrefix::EcObject, f.birth.object), *object);
  }));
  auto closed = f.run([&](Tx &t) { return SourcePins::query(t, intent); });
  ASSERT_OK(closed);
  EXPECT_EQ(closed->state, EcTreeSourcePinState::Closing);
  EXPECT_EQ(closed->issuanceSequence, 0);
}

struct SourcePinTargetFixture {
  folly::test::TemporaryDirectory disk, keys;
  storage::StorageTargets::Config config;
  storage::AtomicallyTargetMap map;
  CPUExecutorGroup cpu{1, "TreeSourcePinTest"};
  std::unique_ptr<storage::StorageTargets> targets;
  std::array<std::shared_ptr<storage::StorageTarget>, 12> physical;
  std::shared_ptr<const storage::EcScopeControlKey> key;
  std::unique_ptr<storage::EcScopeControlExecutor> control;
  Uuid authority = Uuid::random();
  ~SourcePinTargetFixture() {
    control.reset();
    for (auto &p : physical) p.reset();
    map.release().reset();
    targets.reset();
  }
  void initialize(detail::EcTreeTestMetadata &metadata) {
    const auto path = keys.path() / "control.key";
    std::ofstream file(path.string(), std::ios::binary);
    const std::string raw(32, 'k');
    file.write(raw.data(), raw.size());
    file.close();
    ASSERT_TRUE(file.good());
    ASSERT_EQ(::chmod(path.c_str(), 0600), 0);
    auto loaded = storage::EcScopeControlKey::loadFile(std::filesystem::path(path.string()));
    ASSERT_OK(loaded);
    key = std::shared_ptr<const storage::EcScopeControlKey>(std::move(*loaded));
    config.set_target_paths({disk.path()});
    config.set_allow_disk_without_uuid(true);
    config.set_ec_only(true);
    config.set_ec_staging_v2(true);
    targets = std::make_unique<storage::StorageTargets>(config, map);
    ASSERT_OK(targets->load(cpu));
    for (size_t i = 0; i < 12; ++i) {
      storage::CreateTargetReq request;
      request.chainId = storage::ChainId(100 + i);
      request.targetId = storage::TargetId(200 + i);
      request.onlyChunkEngine = true;
      ASSERT_OK(targets->create(request, true));
      auto found = map.getByTargetId(request.targetId);
      ASSERT_OK(found);
      physical[i] = (*found)->storageTarget;
      auto state = physical[i]->ecScopeState();
      ASSERT_OK(state);
      std::copy(state->second.engine.begin(),
                state->second.engine.end(),
                std::begin(metadata.allocations[i].engineUuid.data));
      std::copy(state->second.incarnation.begin(),
                state->second.incarnation.end(),
                std::begin(metadata.allocations[i].targetIncarnation.data));
    }
    auto executor =
        storage::EcScopeControlExecutor::create(key, authority, flat::NodeId(9), [] { return uint64_t{1700000001}; });
    ASSERT_OK(executor);
    control = std::move(*executor);
  }
};
TEST_F(TestEcFileTree, UnissuedSharedHelperSourceClosesOnlyAfterFence) {
  if (!std::getenv("EC_CATALOG_TEST_CLUSTER")) GTEST_SKIP() << "private FDB is required";
  Fixture f;
  detail::EcTreeTestMetadata original;
  EcFileRepairIntent i;
  ASSERT_NO_FATAL_FAILURE(prepareRepairFixture(f, 1, i, original));
  i.version = kEcSharedHelperRepairVersion;
  i.mode = EcFileRepairMode::HelperChain;
  const auto authority = Uuid::random(), revocation = Uuid::random();
  auto run = [&](auto fn) { return f.runProfile(fn, Tx::Profile::Repair); };
  auto registered = run([&](Tx &t) { return EcFileRepairCatalog::begin(t, i); });
  ASSERT_OK(registered);
  const auto pin = EcFileRepairCatalog::sourceIntent(*registered);
  ASSERT_EQ(pin.version, kEcSharedHelperSourcePinVersion);
  auto legacy = pin;
  legacy.version = kEcFileTreeVersion;
  ASSERT_ERROR(run([&](Tx &t) { return SourcePins::query(t, legacy); }), StatusCode::kTokenMismatch);
  ASSERT_ERROR(run([&](Tx &t) { return SourcePins::pinExactSource(t, pin); }), StatusCode::kTokenMismatch);
  ASSERT_ERROR(run([&](Tx &t) { return SourcePins::reserveIssuance(t, pin); }), StatusCode::kTokenMismatch);
  auto close = [&](Tx &t) { return SourcePins::startClosing(t, pin, authority, revocation); };
  ASSERT_ERROR(run(close), StatusCode::kTokenStale);
  ASSERT_OK(run([&](Tx &t) { return EcFileRepairCatalog::abort(t, i.owner, i.object, i.operation); }));
  ASSERT_OK(run(close));
  auto source = run([&](Tx &t) { return SourcePins::query(t, pin); });
  ASSERT_OK(source);
  EXPECT_EQ(source->issuanceSequence, 0u);
  EXPECT_EQ(source->state, EcTreeSourcePinState::Closing);
}

TEST_F(TestEcFileTree, SharedHelperSourceReleaseRequiresEveryChildParticipant) {
  if (!std::getenv("EC_CATALOG_TEST_CLUSTER")) GTEST_SKIP() << "private FDB is required";
  using namespace storage;
  Fixture f;
  SourcePinTargetFixture phys;
  detail::EcTreeTestMetadata original;
  EcFileRepairIntent i;
  ASSERT_NO_FATAL_FAILURE(prepareRepairFixture(f, 1, i, original, [&](auto &m) { phys.initialize(m); }));
  i.version = kEcSharedHelperRepairVersion;
  i.mode = EcFileRepairMode::HelperChainDirect;
  auto run = [&](auto fn) { return f.runProfile(fn, Tx::Profile::Repair); };
  auto registered = run([&](Tx &t) { return EcFileRepairCatalog::begin(t, i); });
  ASSERT_OK(registered);
  const auto pin = EcFileRepairCatalog::sourceIntent(*registered);
  std::array<EcRepairLayoutProposal, 2> proposals{};
  // A new allocation on the former target lets this case run real controls at
  // every endpoint, including both scopes on the same persistent engine.
  proposals[0].allocation = Uuid::random();
  proposals[0].endpoint = original.allocations[0].endpoint();
  auto issued = run([&](Tx &t) {
    return EcSharedRepairCatalog::reserveIssuance(t, i.owner, i.object, i.child, phys.authority, proposals);
  });
  ASSERT_OK(issued);
  ASSERT_EQ(issued->endpoints.count, 11);
  ASSERT_EQ(issued->layout.activeNewAllocations, 1);
  for (size_t n = 0; n < i.selection.sourceOrder.size(); ++n) {
    const auto &a = original.allocations[i.selection.sourceOrder[n]];
    EXPECT_EQ(issued->endpoints.endpoints[n], a.endpoint());
    ASSERT_OK(run([&](Tx &t) { return EcFileExecutionCatalog::requireUnheld(t, i.object, a.fragment.identity); }));
    ASSERT_ERROR(run([&](Tx &t) { return SourcePins::requireUnheld(t, i.object, a.fragment.identity); }),
                 StatusCode::kTokenStale);
  }
  ASSERT_EQ(issued->endpoints.endpoints[10], proposals[0].endpoint);
  const auto childRevoke = Uuid::random(), sourceRevoke = Uuid::random();
  auto close = [&](Tx &t) { return SourcePins::startClosing(t, pin, phys.authority, sourceRevoke); };
  auto finish = [&](Tx &t) { return SourcePins::finishRelease(t, pin, *phys.key); };
  auto child = run([&](Tx &t) {
    return EcSharedRepairCatalog::startCancelClosing(t, i.owner, i.object, i.child, phys.authority, childRevoke);
  });
  ASSERT_OK(child);
  auto ackAt = [&](const EcV2DrainRecord &d, size_t n, bool forChild) {
    auto request = EcV2DrainCatalog::makeRequest(d, n, EcScopeControlAction::Revoke, *phys.key, 1700000000);
    ASSERT_OK(request);
    auto target = phys.map.getByTargetId(d.identity.endpoints.endpoints[n].placement.target);
    ASSERT_OK(target);
    auto ack = blockingWait(phys.control->execute(EcScopeControlAction::Revoke, *request, (*target)->storageTarget));
    ASSERT_OK(ack);
    if (forChild) {
      ASSERT_OK(run([&](Tx &t) {
        return EcSharedRepairCatalog::recordAck(t, i.owner, i.object, i.child, n, *phys.key, *request, *ack);
      }));
    } else {
      ASSERT_OK(run([&](Tx &t) { return SourcePins::recordAck(t, pin, n, *phys.key, *request, *ack); }));
    }
  };
  auto drain = [&](Tx &t) { return EcSharedRepairCatalog::finishDrain(t, i.owner, i.object, i.child, *phys.key); };
  // A real replacement ACK plus nine helper ACKs is still one helper short.
  for (size_t n = 1; n < child->identity.endpoints.count; ++n) ASSERT_NO_FATAL_FAILURE(ackAt(*child, n, true));
  ASSERT_ERROR(run(drain), StatusCode::kTokenStale);
  ASSERT_ERROR(run(close), StatusCode::kTokenStale);
  ASSERT_NO_FATAL_FAILURE(ackAt(*child, 0, true));
  ASSERT_OK(run(drain));
  auto source = run(close);
  ASSERT_OK(source);
  ASSERT_EQ(source->identity.endpoints.count, 12);
  for (size_t n = 0; n < 12; ++n) ASSERT_NO_FATAL_FAILURE(ackAt(*source, n, false));
  // Simulate a missing child record inside an uncommitted transaction. Full
  // ReadPin ACKs must not release an issued helper source without its child proof.
  ASSERT_ERROR(run([&](Tx &t) -> CoTryTask<EcTreeSourcePinRecord> {
    CO_RETURN_ON_ERROR(co_await t.clear(idKey(kv::KeyPrefix::EcFileExecution, i.object, i.child)));
    co_return co_await finish(t);
  }), StatusCode::kDataCorruption);
  auto done = run(finish);
  ASSERT_OK(done);
  EXPECT_EQ(done->state, EcTreeSourcePinState::Released);
  EXPECT_EQ(done->issuanceSequence, 1);
  ASSERT_OK(run(finish));
  EXPECT_EQ(f.lastUsage.mutationBytes, 0u);
}

// Read the genuine inner selection from the persisted execution envelope.
struct SharedRepairTestEnvelope {
  SERDE_STRUCT_FIELD(version, uint16_t{});
  SERDE_STRUCT_FIELD(selection, std::string{});
  SERDE_STRUCT_FIELD(authority, Uuid::zero());
  SERDE_STRUCT_FIELD(issuance, uint64_t{});
  SERDE_STRUCT_FIELD(state, EcSharedRepairState::Issued);
  SERDE_STRUCT_FIELD(drain, (std::optional<EcV2DrainRecord>{}));
};
TEST_F(TestEcFileTree, IssuedSharedRepairRejectsPlanningChoiceAsItsOuterRecord) {
  if (!std::getenv("EC_CATALOG_TEST_CLUSTER")) GTEST_SKIP() << "private FDB is required";
  for (const auto version : {kEcSharedFileRepairVersion, kEcSharedHelperRepairVersion}) {
    SCOPED_TRACE(version);
    Fixture f;
    detail::EcTreeTestMetadata original;
    EcFileRepairIntent i;
    ASSERT_NO_FATAL_FAILURE(prepareRepairFixture(f, 1, i, original));
    i.version = version;
    i.mode = version == kEcSharedHelperRepairVersion ? EcFileRepairMode::HelperChain : EcFileRepairMode::ClientPipeline;
    auto run = [&](auto fn) { return f.runProfile(fn, Tx::Profile::Repair); };
    ASSERT_OK(run([&](Tx &t) { return EcFileRepairCatalog::begin(t, i); }));
    std::array<EcRepairLayoutProposal, 2> proposals{};
    proposals[0].allocation = Uuid::random();
    proposals[0].endpoint = original.allocations[0].endpoint();
    const auto authority = Uuid::random();
    auto issued = run([&](Tx &t) {
      return EcSharedRepairCatalog::reserveIssuance(t, i.owner, i.object, i.child, authority, proposals);
    });
    ASSERT_OK(issued);
    const auto key = idKey(kv::KeyPrefix::EcFileExecution, i.object, i.child);
    auto raw = run([&](Tx &t) { return t.get(key); });
    ASSERT_OK(raw);
    ASSERT_TRUE(*raw);
    const auto tag = fmt::format("3FS-EC-SHARED-REPAIR-v{}:", version);
    ASSERT_TRUE(std::string_view(**raw).starts_with(tag));
    SharedRepairTestEnvelope envelope;
    ASSERT_OK(serde::deserialize(envelope, std::string_view(**raw).substr(tag.size())));
    ASSERT_EQ(envelope.version, version);
    ASSERT_TRUE(EcFileRepairCatalog::hasSharedLayoutTag(envelope.selection));
    ASSERT_OK(run([&](Tx &t) { return t.set(key, envelope.selection); }));
    ASSERT_ERROR(run([&](Tx &t) { return EcFileRepairCatalog::getSharedLayout(t, i.owner, i.object, i.child); }),
                 StatusCode::kDataCorruption);
    ASSERT_ERROR(run([&](Tx &t) { return EcFileRepairCatalog::abort(t, i.owner, i.object, i.operation); }),
                 StatusCode::kDataCorruption);
    auto parent = run([&](Tx &t) { return EcFileRepairCatalog::byChild(t, i.owner, i.object, i.child); });
    ASSERT_OK(parent);
    EXPECT_EQ(parent->state, EcFileRepairState::Planned);
    ASSERT_ERROR(run([&](Tx &t) {
      return EcFileExecutionCatalog::requireUnheld(t, i.object, issued->layout.allocations[0].fragment.identity);
    }), StatusCode::kTokenStale);
  }
}

TEST_F(TestEcFileTree, AbortedSharedRepairRetainsItsChoiceAfterTwelveStorageRevocations) {
  if (!std::getenv("EC_CATALOG_TEST_CLUSTER")) GTEST_SKIP() << "private FDB is required";
  Fixture f;
  SourcePinTargetFixture physical;
  detail::EcTreeTestMetadata original;
  EcFileRepairIntent i;
  ASSERT_NO_FATAL_FAILURE(prepareRepairFixture(f, 1, i, original, [&](auto &m) { physical.initialize(m); }));
  auto run = [&](auto fn) { return f.runProfile(fn, Tx::Profile::Repair); };
  ASSERT_OK(run([&](Tx &t) { return EcFileRepairCatalog::begin(t, i); }));
  std::array<EcRepairLayoutProposal, 2> proposals{};
  proposals[0].allocation = Uuid::random();
  proposals[0].endpoint = {
      {storage::ChainId(300), storage::TargetId(400), flat::NodeId(19)}, Uuid::random(), Uuid::random()};
  auto selected =
      run([&](Tx &t) { return EcFileRepairCatalog::chooseSharedLayout(t, i.owner, i.object, i.child, proposals); });
  ASSERT_OK(selected);
  auto abort = [&](Tx &t) { return EcFileRepairCatalog::abort(t, i.owner, i.object, i.operation); };
  ASSERT_OK(run(abort));
  auto source = run([&](Tx &t) {
    return require<EcTreeSourcePinRecord>(t, idKey(kv::KeyPrefix::EcTreeSourcePin, i.object, i.sourcePin));
  });
  ASSERT_OK(source);
  ASSERT_EQ(source->state, EcTreeSourcePinState::Active);
  const auto &intent = source->intent;
  const auto revocation = Uuid::random();
  auto closing =
      run([&](Tx &t) { return SourcePins::startClosing(t, intent, physical.authority, revocation); });
  ASSERT_OK(closing);
  auto finish = [&](Tx &t) { return SourcePins::finishRelease(t, intent, *physical.key); };
  for (size_t s = 0; s < physical.physical.size(); ++s) {
    auto req =
        EcV2DrainCatalog::makeRequest(*closing, s, storage::EcScopeControlAction::Revoke, *physical.key, 1700000000);
    ASSERT_OK(req);
    auto ack = blockingWait(physical.control->execute(storage::EcScopeControlAction::Revoke, *req, physical.physical[s]));
    ASSERT_OK(ack);
    if (s == 11) ASSERT_ERROR(run(finish), StatusCode::kTokenStale);
    ASSERT_OK(run([&](Tx &t) { return SourcePins::recordAck(t, intent, s, *physical.key, *req, *ack); }));
  }
  auto released = run(finish);
  ASSERT_OK(released);
  EXPECT_EQ(released->state, EcTreeSourcePinState::Released);
  ASSERT_ERROR(run([&](Tx &t) { return SourcePins::reserveIssuance(t, intent); }), StatusCode::kTokenStale);
  auto recovered = run([&](Tx &t) { return EcFileRepairCatalog::getSharedLayout(t, i.owner, i.object, i.child); });
  ASSERT_OK(recovered);
  EXPECT_EQ(recovered->digest, selected->digest);
  EXPECT_EQ(recovered->activeNewAllocations, 0);
  ASSERT_OK(run(abort));
  EXPECT_EQ(f.lastUsage.mutationBytes, 0u);
}

TEST_F(TestEcFileTree, IssuedSharedRepairFencesActualOutputTicketsBeforeReleasingNewAllocations) {
  if (!std::getenv("EC_CATALOG_TEST_CLUSTER")) GTEST_SKIP() << "private FDB is required";
  using namespace storage;
  Fixture f;
  SourcePinTargetFixture phys;
  detail::EcTreeTestMetadata original;
  EcFileRepairIntent i;
  ASSERT_NO_FATAL_FAILURE(prepareRepairFixture(f, 3, i, original, [&](auto &m) { phys.initialize(m); }));
  i.version = kEcSharedFileRepairVersion;
  i.mode = EcFileRepairMode::ClientPipeline;
  auto run = [&](auto fn) { return f.runProfile(fn, Tx::Profile::Repair); };
  ASSERT_OK(run([&](Tx &t) { return EcFileRepairCatalog::begin(t, i); }));
  const auto dataPath = phys.keys.path() / "data.key";
  const auto rmwPath = phys.keys.path() / "rmw.key";
  for (auto &[path, c] : std::array{std::pair{dataPath, 'd'}, std::pair{rmwPath, 'r'}}) {
    std::ofstream out(path.string(), std::ios::binary);
    out << std::string(32, c);
    out.close();
    ASSERT_TRUE(out.good());
    ASSERT_EQ(::chmod(path.c_str(), 0600), 0);
  }
  auto dk = EcCapabilityKey::loadFile(dataPath.string());
  ASSERT_OK(dk);
  const std::array roles{*(*dk)->fileIdentity()};
  auto rk = EcRmwKey::loadFile(rmwPath.string(), roles);
  ASSERT_OK(rk);
  auto key = std::shared_ptr<const EcCapabilityKey>(std::move(*dk));
  std::shared_ptr<kv::IKVEngine> engine(f.engine.get(), [](kv::IKVEngine *) {});
  auto issuer = EcRmwPlanIssuer::create({phys.authority, 60, [] { return uint64_t{1700000000}; }},
                                        engine, std::shared_ptr<const EcRmwKey>(std::move(*rk)), key);
  ASSERT_OK(issuer);
  std::array<EcRepairLayoutProposal, 2> proposals;
  std::array<std::shared_ptr<StorageTarget>, 2> outputs;
  for (size_t n = 0; n < 2; ++n) {
    storage::CreateTargetReq request;
    request.chainId = storage::ChainId(300 + n);
    request.targetId = storage::TargetId(400 + n);
    request.onlyChunkEngine = true;
    ASSERT_OK(phys.targets->create(request, true));
    auto found = phys.map.getByTargetId(request.targetId);
    ASSERT_OK(found);
    outputs[n] = (*found)->storageTarget;
    auto state = outputs[n]->ecScopeState();
    ASSERT_OK(state);
    auto &ep = proposals[n].endpoint;
    ep.placement = {request.chainId, request.targetId, flat::NodeId(9)};
    std::copy(state->second.engine.begin(), state->second.engine.end(), std::begin(ep.engineUuid.data));
    std::copy(state->second.incarnation.begin(), state->second.incarnation.end(), std::begin(ep.targetIncarnation.data));
    proposals[n].allocation = Uuid::random();
  }
  EcFileExecutionCatalog::TrustedPool pool{};
  ASSERT_ERROR(run([&](Tx &t) {
    return EcFileExecutionCatalog::reserveExecution(t, i.owner, i.object, i.child, pool, 0, EcFileExecutionOwner::Repair);
  }), StatusCode::kTokenMismatch);
  ASSERT_ERROR(run([&](Tx &t) { return EcFileRepairCatalog::chooseSharedLayout(t, i.owner, i.object, i.child, proposals); }),
               StatusCode::kTokenMismatch);
  auto issue = [&] { return blockingWait((*issuer)->issueSharedRepair(i.object, i.owner, i.child, proposals)); };
  auto grants = issue();
  ASSERT_OK(grants);
  EXPECT_EQ(grants->observed.issuanceSequence, 1);
  EXPECT_EQ(grants->observed.endpoints.count, 2);
  EXPECT_EQ(grants->observed.plan->input().operationEndpointCount, 12);
  ASSERT_EQ(grants->writes.size(), 2);
  proposals[0].allocation = Uuid::random();
  auto retry = issue();
  ASSERT_OK(retry);
  EXPECT_EQ(retry->observed.issuanceSequence, 2);
  EXPECT_EQ(retry->observed.layout.digest, grants->observed.layout.digest);
  for (size_t n = 0; n < 10; ++n) {
    auto &g = grants->reads[n];
    EXPECT_TRUE(same(g.claims.identity, original.allocations[i.selection.sourceOrder[n]].fragment.identity));
    EXPECT_EQ(g.claims.scopeKind, EcGrantScope::ReadPin);
    EXPECT_EQ(g.claims.scopeId, i.sourcePin);
    ASSERT_OK(verifyEcGrantV2(*key, g, g.claims, EcGrantRightV2::ReadBlock, 1700000001));
    ASSERT_ERROR(verifyEcGrantV2(*key, g, g.claims, EcGrantRightV2::Begin, 1700000001), StatusCode::kAuthenticationFail);
  }
  std::array<EcScopeBinding, 2> bindings;
  std::array<std::optional<EcScopeTicket>, 2> tickets;
  for (size_t n = 0; n < outputs.size(); ++n) {
    const auto &g = grants->writes[n];
    const auto &a = grants->observed.layout.allocations[n];
    EXPECT_TRUE(same(g.claims.identity, a.fragment.identity));
    EXPECT_EQ(g.claims.scopeKind, EcGrantScope::WriteOperation);
    EXPECT_EQ(g.claims.scopeId, i.child);
    ASSERT_OK(verifyEcGrantV2(*key, g, g.claims, EcGrantRightV2::Begin, 1700000001));
    ASSERT_ERROR(verifyEcGrantV2(*key, g, g.claims, EcGrantRightV2::ReadBlock, 1700000001), StatusCode::kAuthenticationFail);
    auto state = outputs[n]->ecScopeState();
    ASSERT_OK(state);
    auto &b = bindings[n];
    b.target = state->second;
    b.kind = 2;
    b.owner_uid = g.claims.ownerUid;
    std::copy(std::begin(g.claims.scopeObject.data), std::end(g.claims.scopeObject.data), b.object.begin());
    std::copy(std::begin(g.claims.scopeId.data), std::end(g.claims.scopeId.data), b.scope.begin());
    std::copy(std::begin(g.claims.clientNamespace.data), std::end(g.claims.clientNamespace.data), b.client_namespace.begin());
    ASSERT_OK(state->first->prepare(b));
    auto ticket = state->first->tryAdmit(b);
    ASSERT_OK(ticket);
    tickets[n].emplace(std::move(*ticket));
    EcStageRequest begin;
    begin.operation = EcStageOperation::Begin;
    begin.identity = a.fragment.identity;
    begin.operationId = i.child;
    begin.targetId = a.fragment.placement.target;
    begin.vChainId = {a.fragment.placement.chain, ChainVer(1)};
    begin.writerNamespace = i.owner.client;
    begin.integrity = a.fragment.integrity;
    ASSERT_OK(outputs[n]->executeEcStage(begin));
  }
  const auto revoke = Uuid::random();
  auto rawIssue = f.engine->createReadWriteTransaction(), rawClose = f.engine->createReadWriteTransaction();
  Tx concurrentIssue(*rawIssue, Tx::Profile::Repair), concurrentClose(*rawClose, Tx::Profile::Repair);
  ASSERT_OK(blockingWait(EcSharedRepairCatalog::reserveIssuance(concurrentIssue, i.owner, i.object, i.child, phys.authority, proposals)));
  auto closing = blockingWait(EcSharedRepairCatalog::startCancelClosing(concurrentClose, i.owner, i.object, i.child, phys.authority, revoke));
  ASSERT_OK(closing);
  ASSERT_OK(blockingWait(concurrentClose.commit()));
  ASSERT_ERROR(blockingWait(concurrentIssue.commit()), TransactionCode::kConflict);
  ASSERT_ERROR(issue(), StatusCode::kTokenStale);
  auto finish = [&](Tx &t) { return EcSharedRepairCatalog::finishDrain(t, i.owner, i.object, i.child, *phys.key); };
  for (size_t n = 0; n < outputs.size(); ++n) {
    auto request = EcV2DrainCatalog::makeRequest(*closing, n, EcScopeControlAction::Revoke, *phys.key, 1700000000);
    ASSERT_OK(request);
    auto ack = blockingWait(phys.control->execute(EcScopeControlAction::Revoke, *request, outputs[n]));
    ASSERT_OK(ack);
    EXPECT_EQ(ack->claims.inflight, 1);
    auto observe = [&](Tx &t) { return EcSharedRepairCatalog::recordAck(t,i.owner,i.object,i.child,n,*phys.key,*request,*ack); };
    ASSERT_ERROR(run(observe), StatusCode::kTokenStale);
    auto state = outputs[n]->ecScopeState();
    ASSERT_OK(state);
    ASSERT_ERROR(state->first->tryAdmit(bindings[n]), StatusCode::kTokenStale);
    tickets[n].reset();
    ack = blockingWait(phys.control->execute(EcScopeControlAction::Revoke, *request, outputs[n]));
    ASSERT_OK(ack);
    if (!n) {
      const auto enrollment = ec_tree_detail::objectKey(kv::KeyPrefix::EcGcEnrollment, i.object);
      auto accounting = ec_tree_detail::allocationKey(kv::KeyPrefix::EcTreeSourceAllocation,
                                                     original.allocations.back().fragment.identity);
      ASSERT_OK(accounting);
      auto first = ec_tree_detail::allocationKey(kv::KeyPrefix::EcTreeSourceAllocation,
                                                 original.allocations.front().fragment.identity);
      ASSERT_OK(first);
      // A retained generation can have many retired allocations for one shard.
      // The first source is in the 24-row span; the last requires a point read.
      auto populate = f.engine->createReadWriteTransaction();
      std::string neighbor;
      for (size_t j = 0; j < 32; ++j) {
        EcTreeSourceAllocationRecord old;
        old.object = i.object;
        old.identity = original.allocations[1].fragment.identity;
        old.identity.allocation = Uuid::random();
        old.registered = old.released = 1;
        auto key = ec_tree_detail::allocationKey(kv::KeyPrefix::EcTreeSourceAllocation, old.identity);
        ASSERT_OK(key);
        ASSERT_LT(*first, *key);
        ASSERT_LT(*key, *accounting);
        ASSERT_OK(blockingWait(populate->set(*key, serde::serialize(old))));
        if (neighbor.empty() || *key < neighbor) neighbor = *key;
      }
      ASSERT_OK(blockingWait(populate->commit()));
      for (const auto &key : {enrollment, *first, *accounting}) {
        auto candidate = f.engine->createReadWriteTransaction();
        Tx observed(*candidate, Tx::Profile::Repair, Tx::SourceAccountReads::BoundedSpan);
        ASSERT_OK(blockingWait(observe(observed)));

        auto writer = f.engine->createReadWriteTransaction();
        auto before = blockingWait(writer->get(key));
        ASSERT_OK(before);
        ASSERT_EQ(before->has_value(), key != enrollment);
        ASSERT_OK(blockingWait(writer->set(key, "invalid")));
        ASSERT_OK(blockingWait(writer->commit()));
        ASSERT_ERROR(blockingWait(observed.commit()), TransactionCode::kConflict);
        ASSERT_ERROR(run(observe), StatusCode::kDataCorruption);
        auto check = f.engine->createReadWriteTransaction();
        Tx bounded(*check, Tx::Profile::Repair, Tx::SourceAccountReads::BoundedSpan);
        ASSERT_ERROR(blockingWait(observe(bounded)), StatusCode::kDataCorruption);

        auto restore = f.engine->createReadWriteTransaction();
        if (*before) {
          ASSERT_OK(blockingWait(restore->set(key, **before)));
        } else {
          ASSERT_OK(blockingWait(restore->clear(key)));
        }
        ASSERT_OK(blockingWait(restore->commit()));
      }
      auto unchanged = run([&](Tx &t) { return EcSharedRepairCatalog::get(t, i.owner, i.object, i.child); });
      ASSERT_OK(unchanged);
      ASSERT_TRUE(unchanged->drain);
      EXPECT_FALSE(unchanged->drain->observations[n]);
      auto readOwnWrite = f.engine->createReadWriteTransaction();
      Tx own(*readOwnWrite, Tx::Profile::Repair, Tx::SourceAccountReads::BoundedSpan);
      ASSERT_OK(blockingWait(own.clear(*first)));
      ASSERT_ERROR(blockingWait(observe(own)), StatusCode::kDataCorruption);

      auto candidate = f.engine->createReadWriteTransaction();
      Tx exact(*candidate, Tx::Profile::Repair, Tx::SourceAccountReads::BoundedSpan);
      ASSERT_OK(blockingWait(observe(exact)));
      auto prune = f.engine->createReadWriteTransaction();
      ASSERT_OK(blockingWait(prune->clear(neighbor)));
      ASSERT_OK(blockingWait(prune->commit()));
      ASSERT_OK(blockingWait(exact.commit()));
    }
    ASSERT_OK(run(observe));
    if (!n) {
      ASSERT_ERROR(run(finish), StatusCode::kTokenStale);
      auto held = run([&](Tx &t) { return EcFileExecutionCatalog::requireUnheld(t,i.object,grants->writes[0].claims.identity); });
      ASSERT_ERROR(held, StatusCode::kTokenStale);
    }
  }
  auto done = run(finish);
  ASSERT_OK(done);
  ASSERT_EQ(done->state, EcSharedRepairState::Aborted);
  EXPECT_EQ(done->layout.activeNewAllocations, 0);
  ASSERT_OK(run(finish));
  EXPECT_EQ(f.lastUsage.mutationBytes,0);
  for (const auto &write : grants->writes)
    ASSERT_OK(run([&](Tx &t) { return EcFileExecutionCatalog::requireUnheld(t, i.object, write.claims.identity); }));
  auto pinRecord = run([&](Tx &t) {
    return require<EcTreeSourcePinRecord>(t, idKey(kv::KeyPrefix::EcTreeSourcePin, i.object, i.sourcePin));
  });
  ASSERT_OK(pinRecord);
  EXPECT_EQ(pinRecord->state, EcTreeSourcePinState::Active);
  const auto sourceRevocation = Uuid::random();
  const auto &pinIntent = pinRecord->intent;
  auto closingSource = run([&](Tx &t) { return SourcePins::startClosing(t, pinIntent, phys.authority, sourceRevocation); });
  ASSERT_OK(closingSource);
  for (size_t n = 0; n < 12; ++n) {
    auto request = EcV2DrainCatalog::makeRequest(*closingSource, n, EcScopeControlAction::Revoke, *phys.key, 1700000000);
    ASSERT_OK(request);
    auto ack = blockingWait(phys.control->execute(EcScopeControlAction::Revoke, *request, phys.physical[n]));
    ASSERT_OK(ack);
    ASSERT_OK(run([&](Tx &t) { return SourcePins::recordAck(t, pinIntent, n, *phys.key, *request, *ack); }));
  }
  ASSERT_OK(run([&](Tx &t) { return SourcePins::finishRelease(t, pinIntent, *phys.key); }));
  auto retained = run([&](Tx &t) { return EcSharedRepairCatalog::get(t,i.owner,i.object,i.child); });
  ASSERT_OK(retained);
  EXPECT_TRUE(same(retained->drain, done->drain));
  EXPECT_EQ(retained->layout.digest, done->layout.digest);
  // Reopen the same persistent target directories. Even with time fixed
  // inside the original grant lifetime the old output scope cannot re-enter.
  for (auto &p : outputs) p.reset();
  for (auto &p : phys.physical) p.reset();
  phys.map.release().reset();
  phys.targets.reset();
  storage::AtomicallyTargetMap reopenedMap;
  StorageTargets reopenedTargets(phys.config, reopenedMap);
  ASSERT_OK(reopenedTargets.load(phys.cpu));
  for (size_t n = 0; n < outputs.size(); ++n) {
    auto found = reopenedMap.getByTargetId(storage::TargetId(400+n));
    ASSERT_OK(found);
    auto state = (*found)->storageTarget->ecScopeState();
    ASSERT_OK(state);
    ASSERT_OK(verifyEcGrantV2(*key, grants->writes[n], grants->writes[n].claims, EcGrantRightV2::Begin, 1700000001));
    ASSERT_ERROR(state->first->prepare(bindings[n]), StatusCode::kTokenStale);
    ASSERT_ERROR(state->first->tryAdmit(bindings[n]), StatusCode::kTokenStale);
  }
  reopenedMap.release().reset();
}
void prepareSourceRelease(Fixture &f, SourcePinTargetFixture &targetFixture,
                          EcTreeSourcePinIntent &intent, EcV2AllocationBindings &allocations) {
  ASSERT_OK(f.initialize(true));
  auto metadata = f.metadata();
  ASSERT_OK(metadata);
  ASSERT_NO_FATAL_FAILURE(targetFixture.initialize(*metadata));
  auto slot = f.run([&](Tx &t) { return detail::EcFileTreeTestAccess::assemble(t, f.birth, *metadata); });
  ASSERT_OK(slot);
  auto root = f.root();
  ASSERT_OK(root);
  auto edit = f.edit(*root);
  edit.replacement = *slot;
  edit.visibleLength = slot->logicalLength;
  ASSERT_OK(f.apply(edit, true));
  root = f.root();
  ASSERT_OK(root);
  intent = sourceIntent(f, *root, *slot);
  allocations = std::move(metadata->allocations);
}
void closeSourceWithAcks(Fixture &f, SourcePinTargetFixture &targetFixture, const EcTreeSourcePinIntent &intent) {
  ASSERT_OK(f.run([&](Tx &t) { return SourcePins::pinExactSource(t, intent); }));
  const auto revocation = Uuid::random();
  auto closing = f.run([&](Tx &t) { return SourcePins::startClosing(t, intent, targetFixture.authority, revocation); });
  ASSERT_OK(closing);
  for (size_t i = 0; i < 12; ++i) {
    if (i == 11)
      ASSERT_ERROR(f.run([&](Tx &t) { return SourcePins::finishRelease(t, intent, *targetFixture.key); }),
                   StatusCode::kTokenStale);
    auto request = EcV2DrainCatalog::makeRequest(*closing,
                                                 i,
                                                 storage::EcScopeControlAction::Revoke,
                                                 *targetFixture.key,
                                                 1700000000);
    ASSERT_OK(request);
    auto ack = blockingWait(
        targetFixture.control->execute(storage::EcScopeControlAction::Revoke, *request, targetFixture.physical[i]));
    ASSERT_OK(ack);
    ASSERT_OK(f.run([&](Tx &t) { return SourcePins::recordAck(t, intent, i, *targetFixture.key, *request, *ack); }));
  }
}
TEST_F(TestEcFileTree, RealFdbSourcePinT2RequiresTwelveRealLocalAcksAndReplaysOnce) {
  if (!std::getenv("EC_CATALOG_TEST_CLUSTER")) GTEST_SKIP() << "private FDB is required";
  Fixture f;
  SourcePinTargetFixture targetFixture;
  EcTreeSourcePinIntent intent;
  EcV2AllocationBindings allocations;
  ASSERT_NO_FATAL_FAILURE(prepareSourceRelease(f, targetFixture, intent, allocations));
  ASSERT_NO_FATAL_FAILURE(closeSourceWithAcks(f, targetFixture, intent));
  auto inner = f.engine->createReadWriteTransaction();
  Tx txn(*inner);
  auto terminal = blockingWait(SourcePins::finishRelease(txn, intent, *targetFixture.key));
  ASSERT_OK(terminal);
  auto lost = [&]() -> CoTryTask<Void> {
    CO_RETURN_ON_ERROR(co_await txn.commit());
    co_return makeError(TransactionCode::kMaybeCommitted, "discard actual source T2 acknowledgement");
  };
  ASSERT_ERROR(blockingWait(lost()), TransactionCode::kMaybeCommitted);
  auto repeated = f.run([&](Tx &t) { return SourcePins::finishRelease(t, intent, *targetFixture.key); });
  ASSERT_OK(repeated);
  EXPECT_TRUE(same(*terminal, *repeated));
  EXPECT_EQ(repeated->state, EcTreeSourcePinState::Released);
  ASSERT_ERROR(f.run([&](Tx &t) { return SourcePins::reserveIssuance(t, intent); }), StatusCode::kTokenStale);
  auto m = f.run([&](Tx &t) { return EcCatalog::getManifest(t, f.birth.object, 0, intent.slot.revision); });
  ASSERT_OK(m);
  EXPECT_EQ(m->pins, 0);
  EXPECT_FALSE(m->referencesReleased);
  for (const auto &a : allocations) {
    auto key = allocationKey(kv::KeyPrefix::EcTreeSourceAllocation, a.fragment.identity);
    ASSERT_OK(key);
    auto count = f.run([&](Tx &t) { return require<EcTreeSourceAllocationRecord>(t, *key); });
    ASSERT_OK(count);
    EXPECT_EQ(count->registered, 1);
    EXPECT_EQ(count->released, 1);
    EXPECT_EQ(count->active, 0);
    ASSERT_OK(f.run([&](Tx &t) { return SourcePins::requireUnheld(t, f.birth.object, a.fragment.identity); }));
    // Live Data leaf still retains its independent tree hold after source T2.
    ASSERT_ERROR(f.run([&](Tx &t) { return EcFileTreeGcGuard::requireUnheld(t, f.birth.object, a.fragment.identity); }),
                 StatusCode::kTokenStale);
  }
}
TEST_F(TestEcFileTree, RealFdbSourceReleaseReusesOnlyValidatedHolds) {
  if (!std::getenv("EC_CATALOG_TEST_CLUSTER")) GTEST_SKIP() << "private FDB is required";
  Fixture f;
  SourcePinTargetFixture targets;
  EcTreeSourcePinIntent first;
  EcV2AllocationBindings allocations;
  ASSERT_NO_FATAL_FAILURE(prepareSourceRelease(f, targets, first, allocations));
  auto second = first;
  second.parent = Uuid::random();
  second.child = Uuid::random();
  second.pin = Uuid::random();
  ASSERT_NO_FATAL_FAILURE(closeSourceWithAcks(f, targets, first));
  ASSERT_NO_FATAL_FAILURE(closeSourceWithAcks(f, targets, second));

  const auto manifest = manifestKey(kv::KeyPrefix::EcManifest, first.object, first.slot.stripe, first.slot.revision);
  Tx::AllocationKeys accounts;
  for (size_t n = 0; n < accounts.size(); ++n) {
    auto key = allocationKey(kv::KeyPrefix::EcTreeSourceAllocation, allocations[n].fragment.identity);
    ASSERT_OK(key);
    accounts[n] = std::move(*key);
  }
  // Shards 0..10 and 13 older allocations of shard 1 fill the 24-row
  // probe in any UUID order. Shard 11 needs an ordinary conflict read.
  auto populate = f.engine->createReadWriteTransaction();
  std::string neighbor;
  for (size_t n = 0; n < 13; ++n) {
    EcTreeSourceAllocationRecord old;
    old.object = first.object;
    old.identity = allocations[1].fragment.identity;
    old.identity.allocation = Uuid::random();
    old.registered = old.released = 1;
    auto key = allocationKey(kv::KeyPrefix::EcTreeSourceAllocation, old.identity);
    ASSERT_OK(key);
    ASSERT_OK(blockingWait(store(*populate, *key, old)));
    if (neighbor.empty() || *key < neighbor) neighbor = *key;
  }
  ASSERT_OK(blockingWait(populate->commit()));

  for (auto mode : {Tx::SourceAccountReads::Points, Tx::SourceAccountReads::BoundedSpan}) {
    const bool span = mode == Tx::SourceAccountReads::BoundedSpan;
    const auto &pin = span ? second : first;
    const std::string prefix = span ? "release_span_" : "release_points_";
    SCOPED_TRACE(prefix);
    auto inner = f.engine->createReadWriteTransaction();
    Tx txn(*inner, Tx::Profile::Repair, mode);
    auto finish = [&] { return SourcePins::finishRelease(txn, pin, *targets.key); };
    // Both prefetch and fallback must see earlier writes in this attempt.
    for (const auto &key : {accounts.front(), accounts.back()}) {
      ASSERT_OK(blockingWait(txn.clear(key)));
      const auto mutations = txn.usage().mutationBytes;
      ASSERT_ERROR(blockingWait(finish()), StatusCode::kDataCorruption);
      EXPECT_EQ(txn.usage().mutationBytes, mutations);
      txn.reset();
    }
    for (const auto &key : {accounts.front(), accounts.back(), manifest}) {
      ASSERT_OK(blockingWait(finish()));
      auto writer = f.engine->createReadWriteTransaction();
      auto before = blockingWait(writer->get(key));
      ASSERT_OK(before);
      ASSERT_TRUE(*before);
      if (key == manifest) {
        auto m = blockingWait(EcCatalog::getManifest(*writer, pin.object, pin.slot.stripe, pin.slot.revision));
        ASSERT_OK(m);
        m->pins = 0;
        ASSERT_OK(blockingWait(store(*writer, key, *m)));
      } else {
        // Wrong identity in the first row, balanced but inactive last row.
        auto row = blockingWait(require<EcTreeSourceAllocationRecord>(*writer, accounts.back()));
        ASSERT_OK(row);
        if (key == accounts.back()) {
          row->active = 0;
          row->released = row->registered;
        }
        ASSERT_OK(blockingWait(store(*writer, key, *row)));
      }
      ASSERT_OK(blockingWait(writer->commit()));
      ASSERT_ERROR(blockingWait(txn.commit()), TransactionCode::kConflict);
      txn.reset();
      ASSERT_ERROR(blockingWait(finish()), StatusCode::kDataCorruption);
      EXPECT_EQ(txn.usage().mutationBytes, 0);
      ASSERT_OK(f.run([&](Tx &t) { return t.set(key, **before); }));
      txn.reset();
    }
    ASSERT_OK(blockingWait(SourcePins::query(txn, pin)));
    const auto query = txn.usage();
    if (span) {
      EXPECT_GT(query.keyOperations, 18);
    } else {
      EXPECT_EQ(query.keyOperations, 18);
    }
    txn.reset();
    auto released = blockingWait(finish());
    ASSERT_OK(released);
    ASSERT_EQ(released->state, EcTreeSourcePinState::Released);
    recordRepairBudget(prefix + "query_", query);
    recordRepairBudget(prefix, txn.usage());
    const auto pinKey = idKey(kv::KeyPrefix::EcTreeSourcePin, pin.object, pin.pin);
    const auto writeKeys = accounts.size() * accounts.front().size() + manifest.size() + pinKey.size();
    EXPECT_EQ(txn.usage().keyOperations, query.keyOperations + accounts.size() + 2);
    EXPECT_EQ(txn.usage().readBytes, query.readBytes);
    EXPECT_EQ(txn.usage().conflictBytes, query.conflictBytes + writeKeys);
    if (span) ASSERT_OK(f.run([&](Tx &t) { return t.clear(neighbor); }));
    ASSERT_OK(blockingWait(txn.commit()));
    txn.reset();
    auto replay = blockingWait(finish());
    ASSERT_OK(replay);
    EXPECT_TRUE(same(*replay, *released));
    EXPECT_EQ(txn.usage().mutationBytes, 0);
    auto m = blockingWait(EcCatalog::getManifest(txn, pin.object, pin.slot.stripe, pin.slot.revision));
    ASSERT_OK(m);
    EXPECT_EQ(m->pins, span ? 0 : 1);
    for (size_t n = 0; n < accounts.size(); ++n) {
      auto row = blockingWait(require<EcTreeSourceAllocationRecord>(txn, accounts[n]));
      ASSERT_OK(row);
      EXPECT_TRUE(same(row->identity, allocations[n].fragment.identity));
      EXPECT_EQ(row->registered, 2);
      EXPECT_EQ(row->released, span ? 2 : 1);
      EXPECT_EQ(row->active, m->pins);
    }
  }
}

// Only the clock transport is replaced here. Catalog reads, conflicting
// writes and commits use the private FDB. This seam does not execute Storage
// data RPCs or claim that the metadata-only source has been published by W1.
class SharedIssuanceClockClient final : public storage::client::StorageClientInMem {
 public:
  using StorageClientInMem::StorageClientInMem;
  std::shared_ptr<const storage::EcCapabilityKey> key;
  std::function<CoTryTask<Void>()> afterSample;
  size_t calls = 0;
  const Uuid runtime = Uuid::random();
  storage::client::EcRequestControl lastControl;
  CoTryTask<storage::EcStageClockSample> sampleEcStageClockControlled(
      const storage::EcStageClockReq &request, storage::client::EcRequestControl control) override {
    ++calls;
    lastControl = control;
    if (request.nodeId != flat::NodeId(9)) co_return makeError(StatusCode::kTokenMismatch);
    const storage::EcDataWindow window{runtime, 2'000'000, 2'000'000 + request.lifetimeMicros};
    auto sample = storage::signEcStageClockSample(*key, request, window);
    CO_RETURN_ON_ERROR(sample);
    auto action = std::exchange(afterSample, {});
    if (action) CO_RETURN_ON_ERROR(co_await action());
    co_return sample;
  }
};

struct SharedReceiverIssuanceFixture {
  Fixture f;
  folly::test::TemporaryDirectory keys;
  EcFileRepairIntent intent;
  EcTreeSourcePinIntent pin;
  detail::EcTreeTestMetadata original;
  std::array<EcRepairLayoutProposal, 2> proposals{};
  Uuid authority = Uuid::random();
  std::shared_ptr<hf3fs::tests::FakeMgmtdClient> mgmtd;
  storage::client::StorageClient::Config clientConfig;
  std::shared_ptr<SharedIssuanceClockClient> clock;
  std::shared_ptr<const storage::EcCapabilityKey> dataKey;
  std::shared_ptr<const storage::EcRmwKey> rmwKey;
  size_t wallSamples = 0;

  void initialize(bool helper = false) {
    ASSERT_NO_FATAL_FAILURE(prepareRepairFixture(f, 3, intent, original));
    intent.version = helper ? kEcSharedHelperRepairVersion : kEcSharedFileRepairVersion;
    intent.mode = helper ? EcFileRepairMode::HelperChainDirect : EcFileRepairMode::ClientPipeline;
    auto accepted = f.runProfile([&](Tx &t) { return EcFileRepairCatalog::begin(t, intent); }, Tx::Profile::Repair);
    ASSERT_OK(accepted);
    pin = EcFileRepairCatalog::sourceIntent(*accepted);
    for (size_t n = 0; n != proposals.size(); ++n) {
      proposals[n].allocation = Uuid::random();
      proposals[n].endpoint = {{storage::ChainId(300 + n), storage::TargetId(400 + n), flat::NodeId(9)},
                                Uuid::random(), Uuid::random()};
    }
    const auto dataPath = keys.path() / "data.key", rmwPath = keys.path() / "rmw.key";
    for (const auto &[path, value] : std::array{std::pair{dataPath, 'd'}, std::pair{rmwPath, 'r'}}) {
      std::ofstream file(path.string(), std::ios::binary);
      file << std::string(32, value);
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
    clock = std::make_shared<SharedIssuanceClockClient>(ClientId::random(), clientConfig, *mgmtd);
    clock->key = dataKey;
  }
  Result<std::shared_ptr<EcRmwPlanIssuer>> issuer(std::shared_ptr<kv::IKVEngine> engine = {}) {
    if (!engine) engine = std::shared_ptr<kv::IKVEngine>(f.engine.get(), [](kv::IKVEngine *) {});
    return EcRmwPlanIssuer::create({authority, 60, [this] { ++wallSamples; return uint64_t{1700000000}; }, clock},
                                    std::move(engine), rmwKey, dataKey);
  }
  storage::client::EcRequestControl control() const {
    storage::client::EcRequestControl c;
    c.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    c.transport = storage::client::EcRequestControl::TransportPolicy::TcpOnly;
    return c;
  }
  void expectSequence(uint64_t sequence) {
    auto source = f.runProfile([&](Tx &t) { return SourcePins::query(t, pin); }, Tx::Profile::Repair);
    ASSERT_OK(source);
    EXPECT_EQ(source->issuanceSequence, sequence);
    auto output = f.runProfile([&](Tx &t) {
      return EcSharedRepairCatalog::get(t, intent.owner, intent.object, intent.child);
    }, Tx::Profile::Repair);
    if (!sequence) {
      ASSERT_ERROR(output, MetaCode::kNotFound);
    } else {
      ASSERT_OK(output);
      EXPECT_EQ(output->issuanceSequence, sequence);
    }
  }
  void expectAllocation(const EcRepairLayoutProposal &proposal, size_t shard, bool present) {
    auto identity = original.allocations[shard].fragment.identity;
    identity.allocation = proposal.allocation;
    for (auto prefix : {kv::KeyPrefix::EcFileExecutionAllocation, kv::KeyPrefix::EcV2Allocation}) {
      auto key = allocationKey(prefix, identity);
      ASSERT_OK(key);
      auto stored = f.runProfile([&](Tx &t) { return t.get(*key); }, Tx::Profile::Repair);
      ASSERT_OK(stored);
      EXPECT_EQ(stored->has_value(), present);
    }
  }
  void expectReceiverGrants(const EcSharedRepairAccess &issued) {
    ASSERT_TRUE(issued.clocks);
    EXPECT_EQ(wallSamples, 0u);
    for (const auto &read : issued.reads) {
      const auto &g = read.claims;
      const bool helper = intent.version == kEcSharedHelperRepairVersion;
      EXPECT_EQ(g.version, storage::kEcReceiverGrantVersion);
      EXPECT_EQ(g.scopeKind, helper ? storage::EcGrantScope::WriteOperation : storage::EcGrantScope::ReadPin);
      EXPECT_EQ(g.scopeId, helper ? intent.child : intent.sourcePin);
      EXPECT_EQ(g.receiver.runtime, clock->runtime);
      ASSERT_OK(storage::verifyEcGrantV2(*dataKey, read, g, storage::EcGrantRightV2::ReadBlock,
          storage::EcGrantTime::receiver(g.receiver.runtime, g.receiver.issuedBootMicros + 1)));
    }
    ASSERT_EQ(issued.writes.size(), 2u);
    for (const auto &write : issued.writes) {
      const auto &g = write.claims;
      EXPECT_EQ(g.version, storage::kEcReceiverGrantVersion);
      EXPECT_EQ(g.scopeKind, storage::EcGrantScope::WriteOperation);
      EXPECT_EQ(g.scopeId, intent.child);
      ASSERT_OK(storage::verifyEcGrantV2(*dataKey, write, g, storage::EcGrantRightV2::Begin,
          storage::EcGrantTime::receiver(g.receiver.runtime, g.receiver.issuedBootMicros + 1)));
    }
  }
};

// Intercepts only the exact first shared issuance write set. All FDB reads
// retain their real conflict ranges; the Conflict cut commits another real
// transaction rather than returning a fabricated conflict status.
class SharedIssuanceCommitEngine final : public kv::IKVEngine {
 public:
  enum class Cut { Discard, LoseReply, Conflict };
  SharedIssuanceCommitEngine(kv::IKVEngine &db, std::string execution, std::string source,
                            std::set<std::string> expected, Cut cut)
      : db_(db), execution_(std::move(execution)), source_(std::move(source)),
        expected_(std::move(expected)), cut_(cut) {}
  std::unique_ptr<kv::IReadOnlyTransaction> createReadonlyTransaction() override {
    return db_.createReadonlyTransaction();
  }
  std::unique_ptr<kv::IReadWriteTransaction> createReadWriteTransaction() override {
    auto raw = db_.createReadWriteTransaction();
    if (!raw) return raw;
    return std::make_unique<Transaction>(*this, std::move(raw));
  }
  size_t attempts = 0, committed = 0, conflicts = 0;

 private:
  class Transaction final : public kv::IReadWriteTransaction {
   public:
    Transaction(SharedIssuanceCommitEngine &owner, std::unique_ptr<kv::IReadWriteTransaction> raw)
        : owner_(owner), raw_(std::move(raw)) {}
    void setReadVersion(int64_t v) override { raw_->setReadVersion(v); }
    CoTryTask<std::optional<String>> snapshotGet(std::string_view k) override {
      co_return co_await raw_->snapshotGet(k);
    }
    CoTryTask<std::optional<String>> get(std::string_view k) override {
      readExecution_ |= k == owner_.execution_;
      readSource_ |= k == owner_.source_;
      co_return co_await raw_->get(k);
    }
    CoTryTask<GetRangeResult> snapshotGetRange(const KeySelector &a, const KeySelector &b, int32_t n) override {
      co_return co_await raw_->snapshotGetRange(a, b, n);
    }
    CoTryTask<GetRangeResult> getRange(const KeySelector &a, const KeySelector &b, int32_t n) override {
      co_return co_await raw_->getRange(a, b, n);
    }
    CoTryTask<void> cancel() override { co_return co_await raw_->cancel(); }
    void reset() override {
      raw_->reset();
      writes_.clear();
      readExecution_ = readSource_ = false;
    }
    CoTryTask<void> addReadConflict(std::string_view k) override { co_return co_await raw_->addReadConflict(k); }
    CoTryTask<void> addReadConflictRange(std::string_view a, std::string_view b) override {
      co_return co_await raw_->addReadConflictRange(a, b);
    }
    CoTryTask<void> set(std::string_view k, std::string_view v) override {
      if (!owner_.expected_.contains(std::string(k)) || !writes_.emplace(k).second)
        co_return makeError(StatusCode::kDataCorruption);
      co_return co_await raw_->set(k, v);
    }
    CoTryTask<void> clear(std::string_view) override { co_return makeError(StatusCode::kDataCorruption); }
    CoTryTask<void> setVersionstampedKey(std::string_view, uint32_t, std::string_view) override {
      co_return makeError(StatusCode::kDataCorruption);
    }
    CoTryTask<void> setVersionstampedValue(std::string_view, std::string_view, uint32_t) override {
      co_return makeError(StatusCode::kDataCorruption);
    }
    CoTryTask<void> commit() override {
      if (writes_.empty()) co_return co_await raw_->commit();
      if (!readExecution_ || !readSource_ || writes_ != owner_.expected_ || ++owner_.attempts != 1)
        co_return makeError(StatusCode::kDataCorruption);
      if (owner_.cut_ == Cut::Discard) co_return makeError(TransactionCode::kMaybeCommitted);
      if (owner_.cut_ == Cut::Conflict) {
        auto other = owner_.db_.createReadWriteTransaction();
        if (!other) co_return makeError(StatusCode::kKVStoreNotFound);
        auto before = co_await other->get(owner_.source_);
        CO_RETURN_ON_ERROR(before);
        if (!*before) co_return makeError(StatusCode::kDataCorruption);
        CO_RETURN_ON_ERROR(co_await other->set(owner_.source_, **before));
        CO_RETURN_ON_ERROR(co_await other->commit());
      }
      auto result = co_await raw_->commit();
      if (!result) {
        if (result.error().code() == TransactionCode::kConflict) ++owner_.conflicts;
        co_return makeError(result.error());
      }
      ++owner_.committed;
      if (owner_.cut_ == Cut::LoseReply) co_return makeError(TransactionCode::kMaybeCommitted);
      co_return result;
    }
    int64_t getCommittedVersion() override { return raw_->getCommittedVersion(); }

   private:
    SharedIssuanceCommitEngine &owner_;
    std::unique_ptr<kv::IReadWriteTransaction> raw_;
    std::set<std::string> writes_;
    bool readExecution_ = false, readSource_ = false;
  };
  kv::IKVEngine &db_;
  const std::string execution_, source_;
  const std::set<std::string> expected_;
  const Cut cut_;
};

TEST_F(TestEcFileTree, SharedReceiverSamplingRechecksWinningLayoutBeforeIssuing) {
  if (!std::getenv("EC_CATALOG_TEST_CLUSTER")) GTEST_SKIP() << "private FDB is required";
  SharedReceiverIssuanceFixture f;
  ASSERT_NO_FATAL_FAILURE(f.initialize());
  auto issuer = f.issuer();
  ASSERT_OK(issuer);
  auto winner = f.proposals;
  for (auto &p : winner) p.allocation = Uuid::random();
  std::optional<EcSharedRepairObservation> committed;
  f.clock->afterSample = [&]() -> CoTryTask<Void> {
    auto raw = f.f.engine->createReadWriteTransaction();
    Tx t(*raw, Tx::Profile::Repair);
    auto chosen = co_await EcSharedRepairCatalog::reserveIssuance(
        t, f.intent.owner, f.intent.object, f.intent.child, f.authority, winner);
    CO_RETURN_ON_ERROR(chosen);
    if (chosen->issuanceSequence != 1) co_return makeError(StatusCode::kDataCorruption);
    CO_RETURN_ON_ERROR(co_await t.commit());
    committed = std::move(*chosen);
    co_return Void{};
  };
  const auto control = f.control();
  auto rejected = blockingWait((*issuer)->issueSharedRepair(
      f.intent.object, f.intent.owner, f.intent.child, f.proposals, control));
  ASSERT_ERROR(rejected, StatusCode::kTokenMismatch);
  ASSERT_TRUE(committed);
  EXPECT_EQ(f.clock->calls, 1u);
  EXPECT_EQ(f.clock->lastControl.deadline, control.deadline);
  EXPECT_EQ(f.wallSamples, 0u);
  ASSERT_NO_FATAL_FAILURE(f.expectSequence(1));
  for (size_t n = 0; n != winner.size(); ++n) {
    ASSERT_NO_FATAL_FAILURE(f.expectAllocation(f.proposals[n], n, false));
    ASSERT_NO_FATAL_FAILURE(f.expectAllocation(winner[n], n, true));
  }
  // A new issuer reads the committed choice, ignoring the losing proposal.
  issuer = f.issuer();
  ASSERT_OK(issuer);
  auto resumed = blockingWait((*issuer)->issueSharedRepair(
      f.intent.object, f.intent.owner, f.intent.child, f.proposals, f.control()));
  ASSERT_OK(resumed);
  ASSERT_NO_FATAL_FAILURE(f.expectSequence(2));
  ASSERT_NO_FATAL_FAILURE(f.expectReceiverGrants(*resumed));
  EXPECT_EQ(resumed->observed.layout.digest, committed->layout.digest);
  EXPECT_EQ(resumed->observed.plan->digest(), committed->plan->digest());
  for (size_t n = 0; n != winner.size(); ++n)
    EXPECT_EQ(resumed->writes[n].claims.identity.allocation, winner[n].allocation);
  EXPECT_EQ(f.clock->calls, 2u);
}

TEST_F(TestEcFileTree, SharedReceiverSamplingCannotIssuePastCommittedClosing) {
  if (!std::getenv("EC_CATALOG_TEST_CLUSTER")) GTEST_SKIP() << "private FDB is required";
  SharedReceiverIssuanceFixture f;
  ASSERT_NO_FATAL_FAILURE(f.initialize(true));
  auto issuer = f.issuer();
  ASSERT_OK(issuer);
  auto initial = blockingWait((*issuer)->issueSharedRepair(
      f.intent.object, f.intent.owner, f.intent.child, f.proposals, f.control()));
  ASSERT_OK(initial);
  ASSERT_NO_FATAL_FAILURE(f.expectReceiverGrants(*initial));
  ASSERT_TRUE(initial->direct);
  const auto revocation = Uuid::random();
  f.clock->afterSample = [&]() -> CoTryTask<Void> {
    auto raw = f.f.engine->createReadWriteTransaction();
    Tx t(*raw, Tx::Profile::Repair);
    auto closed = co_await EcSharedRepairCatalog::startCancelClosing(
        t, f.intent.owner, f.intent.object, f.intent.child, f.authority, revocation);
    CO_RETURN_ON_ERROR(closed);
    co_return co_await t.commit();
  };
  auto rejected = blockingWait((*issuer)->issueSharedRepair(
      f.intent.object, f.intent.owner, f.intent.child, f.proposals, f.control()));
  ASSERT_ERROR(rejected, StatusCode::kTokenStale);
  ASSERT_NO_FATAL_FAILURE(f.expectSequence(1));
  auto closed = f.f.runProfile([&](Tx &t) {
    return EcSharedRepairCatalog::get(t, f.intent.owner, f.intent.object, f.intent.child);
  }, Tx::Profile::Repair);
  ASSERT_OK(closed);
  ASSERT_TRUE(closed->drain);
  EXPECT_EQ(closed->drain->identity.revocationId, revocation);
  EXPECT_EQ(closed->layout.digest, initial->observed.layout.digest);
  EXPECT_EQ(f.clock->calls, 2u);
  // The source stays held until every child participant drains. Reopening
  // must not sample or issue simply because its source pin remains Active.
  auto source = f.f.runProfile([&](Tx &t) { return SourcePins::query(t, f.pin); }, Tx::Profile::Repair);
  ASSERT_OK(source);
  EXPECT_EQ(source->state, EcTreeSourcePinState::Active);
  issuer = f.issuer();
  ASSERT_OK(issuer);
  ASSERT_ERROR(blockingWait((*issuer)->issueSharedRepair(
      f.intent.object, f.intent.owner, f.intent.child, f.proposals, f.control())), StatusCode::kTokenStale);
  EXPECT_EQ(f.clock->calls, 2u);
  EXPECT_EQ(f.wallSamples, 0u);
}

TEST_F(TestEcFileTree, SharedReceiverCommitFailuresReturnNoAuthorityAndRecoverExactSequence) {
  if (!std::getenv("EC_CATALOG_TEST_CLUSTER")) GTEST_SKIP() << "private FDB is required";
  using Cut = SharedIssuanceCommitEngine::Cut;
  for (auto cut : {Cut::Discard, Cut::LoseReply, Cut::Conflict}) {
    SCOPED_TRACE(static_cast<int>(cut));
    SharedReceiverIssuanceFixture f;
    ASSERT_NO_FATAL_FAILURE(f.initialize());
    const auto execution = idKey(kv::KeyPrefix::EcFileExecution, f.intent.object, f.intent.child);
    const auto source = idKey(kv::KeyPrefix::EcTreeSourcePin, f.intent.object, f.intent.sourcePin);
    std::set<std::string> expected{execution, source};
    for (size_t n = 0; n != f.proposals.size(); ++n) {
      auto identity = f.original.allocations[n].fragment.identity;
      identity.allocation = f.proposals[n].allocation;
      auto hold = allocationKey(kv::KeyPrefix::EcFileExecutionAllocation, identity);
      auto binding = allocationKey(kv::KeyPrefix::EcV2Allocation, identity);
      ASSERT_OK(hold);
      ASSERT_OK(binding);
      expected.insert(*hold);
      expected.insert(*binding);
    }
    ASSERT_EQ(expected.size(), 6u);
    auto faults = std::make_shared<SharedIssuanceCommitEngine>(*f.f.engine, execution, source, expected, cut);
    auto issuer = f.issuer(faults);
    ASSERT_OK(issuer);
    auto rejected = blockingWait((*issuer)->issueSharedRepair(
        f.intent.object, f.intent.owner, f.intent.child, f.proposals, f.control()));
    const auto error = cut == Cut::Conflict ? TransactionCode::kConflict : TransactionCode::kMaybeCommitted;
    ASSERT_ERROR(rejected, error);
    EXPECT_EQ(faults->attempts, 1u);
    EXPECT_EQ(faults->committed, cut == Cut::LoseReply ? 1u : 0u);
    EXPECT_EQ(faults->conflicts, cut == Cut::Conflict ? 1u : 0u);
    EXPECT_EQ(f.clock->calls, 1u);
    EXPECT_EQ(f.wallSamples, 0u);
    const uint64_t sequence = cut == Cut::LoseReply ? 1 : 0;
    ASSERT_NO_FATAL_FAILURE(f.expectSequence(sequence));
    for (size_t n = 0; n != f.proposals.size(); ++n)
      ASSERT_NO_FATAL_FAILURE(f.expectAllocation(f.proposals[n], n, sequence != 0));
    const auto original = f.proposals;
    for (auto &p : f.proposals) p.allocation = Uuid::random();
    issuer = f.issuer();
    ASSERT_OK(issuer);
    auto recovered = blockingWait((*issuer)->issueSharedRepair(
        f.intent.object, f.intent.owner, f.intent.child, f.proposals, f.control()));
    ASSERT_OK(recovered);
    ASSERT_NO_FATAL_FAILURE(f.expectSequence(sequence + 1));
    ASSERT_NO_FATAL_FAILURE(f.expectReceiverGrants(*recovered));
    const auto &fixed = cut == Cut::LoseReply ? original : f.proposals;
    for (size_t n = 0; n != fixed.size(); ++n)
      EXPECT_EQ(recovered->writes[n].claims.identity.allocation, fixed[n].allocation);
    EXPECT_EQ(f.clock->calls, 2u);
  }
}

#include "EcWorkerIssuanceTests.inc"
