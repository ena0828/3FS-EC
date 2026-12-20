// Included by TestEcStripeClient.cc inside its anonymous namespace. These
// tests execute repairOwned and the actual MetaClient through its stub seam.
// They stop at Begin; native lifecycle tests cover the subsequent data repair.
struct RepairDescriptionScript {
  meta::AcquireEcReadBoundV2Rsp response;
  std::optional<Status> failure;
  std::function<void()> onDescribe;
  std::vector<meta::AcquireEcReadBoundV2Req> described;
  std::vector<meta::AcquireEcReadV2Req> legacy;
  std::vector<meta::BeginEcMutationV2Req> begun;
  net::UserRequestOptions options;
};

class RepairDescriptionStub final : public meta::DummyMetaServiceStub {
 public:
  explicit RepairDescriptionStub(std::shared_ptr<RepairDescriptionScript> script) : script_(std::move(script)) {}

  CoTryTask<meta::EcV2MutationRsp> getEcOperationV2(const meta::GetEcOperationV2Req &) override {
    co_return makeError(MetaCode::kNotFound);
  }
  using meta::DummyMetaServiceStub::acquireEcReadBoundV2;
  CoTryTask<meta::AcquireEcReadBoundV2Rsp> acquireEcReadBoundV2(const meta::AcquireEcReadBoundV2Req &req,
      const net::UserRequestOptions &options, serde::Timestamp *) override {
    script_->described.push_back(req);
    script_->options = options;
    if (script_->onDescribe) script_->onDescribe();
    if (script_->failure) co_return makeError(*script_->failure);
    co_return script_->response;
  }
  CoTryTask<meta::AcquireEcReadV2Rsp> acquireEcReadV2(const meta::AcquireEcReadV2Req &req) override {
    script_->legacy.push_back(req);
    meta::AcquireEcReadV2Rsp response;
    response.manifest = script_->response.descriptor.manifest;
    response.snapshot = script_->response.descriptor.snapshot;
    response.contentSha256 = script_->response.descriptor.contentSha256;
    co_return response;
  }
  CoTryTask<meta::EcV2MutationRsp> beginEcMutationV2(const meta::BeginEcMutationV2Req &req) override {
    script_->begun.push_back(req);
    co_return makeError(MetaCode::kNoPermission, "test stops at the mutation boundary");
  }

 private:
  std::shared_ptr<RepairDescriptionScript> script_;
};

class TestEcStripeRepairDescription : public ::testing::Test {
 protected:
  void SetUp() override {
    routing_ = hf3fs::tests::FakeMgmtdClient::create({}, 1, 0);
    metaConfig_.retry_default().set_retry_init_wait(0_ms);
    auto holder = std::make_shared<meta::MockMetaStubHolder>();
    holder->setStub(std::make_unique<RepairDescriptionStub>(script_));
    meta::client::MetaClient::StubFactory::MockContext context{holder};
    const auto client = ClientId::random();
    metadata_ = std::make_shared<meta::client::MetaClient>(
        client, metaConfig_, std::make_unique<meta::client::MetaClient::StubFactory>(context), routing_, nullptr, false);
    flat::UserInfo user;
    user.uid = flat::Uid(123);
    EcStripeClient::Limits limits;
    limits.recoveryAttempts = 1;
    core_ = std::make_shared<Core>(metadata_, nullptr, routing_, user, client.uuid, pool_, limits);
    input_.object.object = {meta::InodeId(16201), Uuid::random()};
    input_.object.shardBytes = 19;
    input_.expectedRevision = 7;
    input_.ids = {Uuid::random(), Uuid::random(), Uuid::random(),
                  Uuid::random(), Uuid::random(), Uuid::random()};
    input_.baseRead = {input_.object.object, 2, Uuid::random(), Uuid::random(), Uuid::random()};
    input_.planId = Uuid::random();
    input_.replacementMask = 1;
    input_.collectMetrics = true;
    for (uint16_t i = 0; i != input_.sources.size(); ++i) input_.sources[i] = i + 1;

    std::string logical(173, '\0');
    for (size_t i = 0; i != logical.size(); ++i) logical[i] = static_cast<char>(i * 17 + 3);
    auto shards = storage::EcCodec::encode(logical, input_.object.shardBytes);
    ASSERT_OK(shards);
    auto &fixed = script_->response.descriptor;
    auto &manifest = fixed.manifest;
    manifest.object = input_.object.object;
    manifest.stripe = input_.baseRead.stripe;
    manifest.generation = 3;
    manifest.revision = input_.expectedRevision;
    manifest.logicalLength = logical.size();
    auto &snapshot = fixed.snapshot;
    snapshot.object = manifest.object;
    snapshot.pin = input_.baseRead.pin;
    snapshot.stripe = manifest.stripe;
    snapshot.generation = manifest.generation;
    snapshot.revision = manifest.revision;
    snapshot.owner = core_->owner;
    std::array<storage::EcScopeEndpoint, 12> endpoints;
    std::array<std::string_view, 10> data;
    for (uint16_t i = 0; i != 12; ++i) {
      auto &fragment = manifest.fragments[i];
      fragment.identity.object = manifest.object.incarnation;
      fragment.identity.stripe = manifest.stripe;
      fragment.identity.generation = manifest.generation;
      fragment.identity.shard = i;
      fragment.identity.allocation = Uuid::random();
      fragment.operation = Uuid::random();
      fragment.placement = {flat::ChainId(100 + i), flat::TargetId(200 + i), flat::NodeId(300 + i)};
      auto integrity = storage::computeEcIntegrity(fragment.identity, (*shards)[i]);
      ASSERT_OK(integrity);
      fragment.integrity = *integrity;
      auto &mapping = snapshot.endpoints[i];
      mapping.identity = fragment.identity;
      mapping.operation = fragment.operation;
      mapping.endpoint = {fragment.placement, Uuid::random(), Uuid::random()};
      endpoints[i] = mapping.endpoint.controlEndpoint();
      if (i < data.size()) data[i] = (*shards)[i];
    }
    auto digest = storage::computeEcScopeEndpointDigest(endpoints);
    ASSERT_OK(digest);
    snapshot.endpointSetDigest = *digest;
    auto content = meta::computeEcLogicalSha256(data, logical.size());
    ASSERT_OK(content);
    fixed.contentSha256 = *content;
    script_->response.maxLifetimeMicros = 1000000;
    ASSERT_OK(meta::validateEcReceiverReadDescriptor(fixed));
  }
  void TearDown() override {
    if (core_) blockingWait(Core::close(core_));
    if (metadata_) metadata_->stop();
  }
  EcStripeControl control() const {
    return {std::chrono::steady_clock::now() + std::chrono::seconds(5), {}};
  }
  void checkDescribe(const meta::AcquireEcReadBoundV2Req &req) const {
    EXPECT_EQ(req.uuid, input_.baseRead.acquireRequest);
    EXPECT_EQ(req.client.uuid, core_->owner.client);
    EXPECT_EQ(req.user.uid, core_->owner.uid);
    EXPECT_EQ(req.object, input_.baseRead.object);
    EXPECT_EQ(req.stripe, input_.baseRead.stripe);
    EXPECT_EQ(req.pin, input_.baseRead.pin);
    EXPECT_EQ(req.phase, meta::EcReceiverReadPhase::Describe);
    EXPECT_EQ(req.descriptorDigest, storage::EcSha256{});
    for (const auto &challenge : req.challenges) EXPECT_FALSE(challenge);
  }
  void checkBegin(const meta::BeginEcMutationV2Req &req) const {
    const auto &fixed = script_->response.descriptor;
    EXPECT_EQ(req.uuid, input_.ids.beginRequest);
    EXPECT_EQ(req.object, input_.object.object);
    EXPECT_EQ(req.operation, input_.ids.operation);
    EXPECT_EQ(req.stripe, input_.baseRead.stripe);
    EXPECT_EQ(req.expectedEpoch, input_.object.epoch);
    EXPECT_EQ(req.expectedRevision, input_.expectedRevision);
    EXPECT_EQ(req.logicalLength, fixed.manifest.logicalLength);
    EXPECT_EQ(req.kind, meta::EcMutationKind::Repair);
    EXPECT_EQ(req.replacementMask, input_.replacementMask);
    EXPECT_EQ(req.contentSha256, fixed.contentSha256);
    for (size_t i = 0; i != 12; ++i)
      EXPECT_EQ(req.fragmentCrc32c[i], fixed.manifest.fragments[i].integrity.wholeCrc32c);
  }
  folly::CPUThreadPoolExecutor pool_{2};
  meta::client::MetaClient::Config metaConfig_;
  std::shared_ptr<hf3fs::tests::FakeMgmtdClient> routing_;
  std::shared_ptr<meta::client::MetaClient> metadata_;
  std::shared_ptr<Core> core_;
  std::shared_ptr<RepairDescriptionScript> script_ = std::make_shared<RepairDescriptionScript>();
  EcStripeRepair input_;
};

TEST_F(TestEcStripeRepairDescription, DefaultUsesUnsignedDescribeAndPreservesMutationIntent) {
  const auto selected = control();
  ASSERT_TRUE(selected.receiverRead);
  const auto result = blockingWait(core_->repairOwned(input_, selected));
  ASSERT_TRUE(result.failure);
  EXPECT_EQ(result.failure->code(), MetaCode::kNoPermission);
  EXPECT_EQ(result.phase, EcStripePhase::Begin);
  EXPECT_FALSE(result.repairDataPhaseEntered);
  ASSERT_EQ(script_->described.size(), 1);
  EXPECT_TRUE(script_->legacy.empty());
  checkDescribe(script_->described.front());
  ASSERT_EQ(script_->begun.size(), 1);
  checkBegin(script_->begun.front());
  EXPECT_EQ(result.repairMetrics.at(EcRepairPoint::Prepare).succeeded, 1);
  ASSERT_TRUE(script_->options.timeout);
  EXPECT_LE(*script_->options.timeout, Duration(std::chrono::seconds(5)));
  ASSERT_TRUE(script_->options.sendRetryTimes);
  EXPECT_EQ(*script_->options.sendRetryTimes, 0);
  ASSERT_TRUE(script_->options.firstWrite);
  ASSERT_OK(script_->options.firstWrite->remaining());
}

TEST_F(TestEcStripeRepairDescription, DescribeFailureNeverFallsBackOrBeginsMutation) {
  for (const auto code : {StatusCode::kNotImplemented, StatusCode::kAuthenticationFail,
                          MetaCode::kNoPermission, TransactionCode::kMaybeCommitted}) {
    SCOPED_TRACE(code);
    script_->failure = Status(code);
    const auto previous = script_->described.size();
    const auto result = blockingWait(core_->repairOwned(input_, control()));
    ASSERT_TRUE(result.failure);
    EXPECT_EQ(result.failure->code(), code);
    EXPECT_FALSE(result.repairDataPhaseEntered);
    EXPECT_EQ(script_->described.size(), previous + 1);
    EXPECT_TRUE(script_->legacy.empty());
    EXPECT_TRUE(script_->begun.empty());
    EXPECT_EQ(result.repairMetrics.at(EcRepairPoint::Prepare).entered, 1);
    EXPECT_EQ(result.repairMetrics.at(EcRepairPoint::Prepare).succeeded, 0);
  }
}

TEST_F(TestEcStripeRepairDescription, RejectsAuthorityAndForgedFixedDescriptionBeforeBegin) {
  using Response = meta::AcquireEcReadBoundV2Rsp;
  const auto original = script_->response;
  const std::vector<std::pair<const char *, std::function<void(Response &)>>> changes{
      {"descriptor version", [](auto &r) { ++r.descriptor.version; }},
      {"manifest version", [](auto &r) { ++r.descriptor.manifest.version; }},
      {"snapshot version", [](auto &r) { ++r.descriptor.snapshot.version; }},
      {"range origin", [](auto &r) {
         r.descriptor.origin = storage::EcReadOrigin::TreeRange;
         r.descriptor.contextDigest[0] = 1;
       }},
      {"zero policy", [](auto &r) { r.maxLifetimeMicros = 0; }},
      {"overlong policy", [](auto &r) { r.maxLifetimeMicros = storage::kEcReceiverReadMaxLifetimeMicros + 1; }},
      {"unexpected authority", [](auto &r) { r.grants[11].emplace(); }},
      {"owner uid", [](auto &r) { r.descriptor.snapshot.owner.uid = flat::Uid(124); }},
      {"owner namespace", [](auto &r) { r.descriptor.snapshot.owner.client = Uuid::random(); }},
      {"pin", [](auto &r) { r.descriptor.snapshot.pin = Uuid::random(); }},
      {"object", [](auto &r) {
         r.descriptor.manifest.object.inode = meta::InodeId(16202);
         r.descriptor.snapshot.object = r.descriptor.manifest.object;
       }},
      {"new head instead of pinned revision", [](auto &r) {
         ++r.descriptor.manifest.revision;
         ++r.descriptor.snapshot.revision;
       }},
      {"inconsistent generation", [](auto &r) { ++r.descriptor.snapshot.generation; }},
      {"missing allocation", [](auto &r) { r.descriptor.manifest.fragments[11].identity.allocation = Uuid::zero(); }},
      {"changed endpoint", [](auto &r) { r.descriptor.snapshot.endpoints[11].endpoint.engineUuid = Uuid::random(); }},
      {"different operation", [](auto &r) { r.descriptor.snapshot.endpoints[11].operation = Uuid::random(); }},
      {"whole checksum", [](auto &r) { r.descriptor.manifest.fragments[11].integrity.wholeCrc32c ^= 1; }},
  };
  for (const auto &[name, change] : changes) {
    SCOPED_TRACE(name);
    script_->response = original;
    change(script_->response);
    const auto result = blockingWait(core_->repairOwned(input_, control()));
    ASSERT_TRUE(result.failure);
    EXPECT_FALSE(result.repairDataPhaseEntered);
    EXPECT_TRUE(script_->begun.empty());
    EXPECT_TRUE(script_->legacy.empty());
  }
  script_->response = original;
  ++input_.object.shardBytes;
  const auto wrongSize = blockingWait(core_->repairOwned(input_, control()));
  ASSERT_TRUE(wrongSize.failure);
  EXPECT_EQ(wrongSize.failure->code(), StatusCode::kTokenMismatch);
  EXPECT_TRUE(script_->begun.empty());
  EXPECT_TRUE(script_->legacy.empty());
}

TEST_F(TestEcStripeRepairDescription, LostDescribeReplyRetriesOriginalPinAndOperation) {
  // The service seam retains the accepted fixed description while the first
  // response is lost. Retrying must use the original acquisition and operation
  // UUIDs, and must neither release nor silently replace that pin.
  script_->failure = Status(TransactionCode::kMaybeCommitted);
  const auto first = blockingWait(core_->repairOwned(input_, control()));
  ASSERT_TRUE(first.failure);
  EXPECT_EQ(first.failure->code(), TransactionCode::kMaybeCommitted);
  EXPECT_TRUE(script_->begun.empty());
  script_->failure.reset();
  const auto resumed = blockingWait(core_->repairOwned(input_, control()));
  ASSERT_TRUE(resumed.failure);
  EXPECT_EQ(resumed.failure->code(), MetaCode::kNoPermission);
  EXPECT_EQ(resumed.phase, EcStripePhase::Begin);
  ASSERT_EQ(script_->described.size(), 2);
  for (const auto &req : script_->described) checkDescribe(req);
  EXPECT_TRUE(script_->legacy.empty());
  ASSERT_EQ(script_->begun.size(), 1);
  checkBegin(script_->begun.front());
  EXPECT_EQ(first.object, resumed.object);
  EXPECT_EQ(first.operation, resumed.operation);
}

TEST_F(TestEcStripeRepairDescription, ExplicitLegacySelectionKeepsOriginalAcquireOnly) {
  auto selected = control();
  selected.receiverRead = false;
  const auto result = blockingWait(core_->repairOwned(input_, selected));
  ASSERT_TRUE(result.failure);
  EXPECT_EQ(result.failure->code(), MetaCode::kNoPermission);
  EXPECT_EQ(result.phase, EcStripePhase::Begin);
  EXPECT_TRUE(script_->described.empty());
  ASSERT_EQ(script_->legacy.size(), 1);
  EXPECT_EQ(script_->legacy.front().uuid, input_.baseRead.acquireRequest);
  EXPECT_EQ(script_->legacy.front().pin, input_.baseRead.pin);
  ASSERT_EQ(script_->begun.size(), 1);
  checkBegin(script_->begun.front());
}

TEST_F(TestEcStripeRepairDescription, CancellationAtDescribeReplyCannotStartMutation) {
  CancellationSource caller;
  auto selected = control();
  selected.cancellation = caller.getToken();
  script_->onDescribe = [&] { caller.requestCancellation(); };
  const auto result = blockingWait(core_->repairOwned(input_, selected));
  ASSERT_TRUE(result.failure);
  EXPECT_EQ(result.failure->code(), StorageClientCode::kRequestCanceled);
  ASSERT_EQ(script_->described.size(), 1);
  EXPECT_TRUE(script_->legacy.empty());
  EXPECT_TRUE(script_->begun.empty());
  EXPECT_FALSE(result.repairDataPhaseEntered);
  ASSERT_TRUE(script_->options.firstWrite);
  ASSERT_ERROR(script_->options.firstWrite->remaining(), StorageClientCode::kRequestCanceled);
}
