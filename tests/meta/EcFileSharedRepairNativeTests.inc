TEST_F(TestEcFileNativeRepair, SharedFileClientPublishesOnlyOneOrTwoNewAllocations) {
  using namespace hf3fs::client::ec;
  using storage::client::EcRpcMethod;
  const auto ctl = [] { return EcStripeControl{SteadyClock::now() + std::chrono::seconds(120), {}}; };
  auto metadata = std::shared_ptr<meta::client::MetaClient>(metaClient_.get(), [](auto *) {});
  auto client = EcFileRepairClient::connect(metadata, storageClient_, mgmtd_, user_, metaClientId_.uuid);
  ASSERT_OK(client);
  constexpr uint32_t shardBytes = storage::kEcIntegrityBlockBytes + 4096;
  for (const uint16_t mask : {1u, 2049u}) {
    SCOPED_TRACE(mask);
    auto open = request<OpenEcFileSessionReq>();
    open.createNew = true;
    open.path = PathAt(parent_, fmt::format("native-shared-{}", mask));
    open.shardBytes = shardBytes;
    open.session = Uuid::random();
    open.rights = 3;
    open.perm = Permission{0600};
    auto opened = blockingWait(metaClient_->openEcFileSession(open));
    ASSERT_OK(opened);
    const auto expected = bytes(3 * shardBytes - 137, 159);
    auto encoded = storage::EcCodec::encode(expected, shardBytes);
    ASSERT_OK(encoded);
    AdvanceEcFilePwriteReq written;
    ASSERT_NO_FATAL_FAILURE(writePatch(*opened, 0, expected, false, written));
    opened = blockingWait(metaClient_->openEcFileSession(open));
    ASSERT_OK(opened);
    const auto pin = [&] {
      auto req = request<AcquireEcTreeReadReq>();
      req.intent.session = open.session;
      req.intent.request = Uuid::random();
      req.intent.range = Uuid::random();
      req.intent.selection.object = opened->object.object;
      req.intent.selection.length = expected.size();
      req.intent.selection.pinCount = 1;
      req.intent.selection.pins[0].pin = Uuid::random();
      return req;
    };
    auto before = pin();
    ASSERT_OK(blockingWait(metaClient_->acquireEcTreeRead(before)));
    before.stripeIndex = 0;
    auto original = blockingWait(metaClient_->acquireEcTreeRead(before));
    ASSERT_OK(original);
    ASSERT_TRUE(original->read);
    std::array<uint8_t, 10> order{};
    size_t selected = 0;
    for (uint8_t n = 0; n < 12 && selected < order.size(); ++n)
      if (!(mask & (1u << n))) order[selected++] = n;
    const auto mode = mask == 1 ? EcFileRepairMode::CentralSerial : EcFileRepairMode::ClientPipeline;
    auto run = prepareEcTreeRepair(opened->session, opened->root, "shared-native", 0, mask, mode, order, 2);
    ASSERT_OK(run);
    run->intent.version = kEcSharedFileRepairVersion;
    auto path = std::filesystem::path(traces_.path().string()) / fmt::format("shared-{}", mask);
    auto journal = EcTreeRepairJournal::create(path, *run);
    ASSERT_OK(journal);

    auto denied = request<AdvanceEcFileRepairReq>();
    denied.uuid = run->prepareRequest;
    denied.intent = run->intent;
    denied.action = EcFileRepairAdvance::Prepare;
    ASSERT_ERROR(blockingWait(metaClient_->advanceEcFileRepair(denied)), StatusCode::kInvalidArg);
    auto completed = (*client)->repair(**journal, ctl(), true);
    ASSERT_FALSE(completed.failure) << (completed.failure ? completed.failure->describe() : "");
    ASSERT_TRUE(completed.revalidated);
    ASSERT_TRUE(completed.progress.record);
    ASSERT_EQ(completed.progress.record->state, EcFileRepairState::Published);
    EXPECT_TRUE(completed.progress.outputDrained);
    for (const auto &m : completed.metrics.healthyCopyRpc.methods) EXPECT_EQ(m.entered, 0);
    EXPECT_EQ(completed.metrics.selectedRepairRpc.at(EcRpcMethod::Read).entered, 20);
    EXPECT_EQ(completed.metrics.selectedRepairRpc.at(EcRpcMethod::Append).entered, 2u * std::popcount(mask));
    EXPECT_EQ(completed.metrics.selectedRepairRpc.at(EcRpcMethod::Seal).entered, std::popcount(mask));

    auto after = pin();
    ASSERT_OK(blockingWait(metaClient_->acquireEcTreeRead(after)));
    after.stripeIndex = 0;
    auto installed = blockingWait(metaClient_->acquireEcTreeRead(after));
    ASSERT_OK(installed);
    ASSERT_TRUE(installed->read);
    for (size_t n = 0; n < 12; ++n) {
      const auto &old = original->read->manifest.fragments[n];
      const auto &current = installed->read->manifest.fragments[n];
      if (mask & (1u << n)) {
        EXPECT_NE(current.identity.allocation, old.identity.allocation);
        EXPECT_EQ(current.operation, run->intent.child);
      } else {
        EXPECT_TRUE(serde::equals(current, old));
      }
      ASSERT_TRUE(installed->read->readGrants[n]);
      EcV2AllocationBinding target;
      target.fragment = current;
      std::string actual;
      for (uint32_t block = 0; block < current.integrity.blockCount; ++block) {
        storage::EcReadBlockV2Req read;
        read.request = access(target);
        read.grant = *installed->read->readGrants[n];
        read.blockIndex = block;
        auto result = blockingWait(storageClient_->readEcBlockV2Controlled(read, control()));
        ASSERT_OK(result);
        actual += result->payload.data;
      }
      EXPECT_EQ(actual, (*encoded)[n]);
    }
    for (const auto &range : {before, after}) {
      auto release = request<ReleaseEcTreeReadReq>();
      release.intent = range.intent;
      release.revocations[0] = Uuid::random();
      ASSERT_OK(blockingWait(metaClient_->releaseEcTreeRead(release)));
    }
    auto closed = (*client)->closeDebt(**journal, ctl(), true);
    ASSERT_FALSE(closed.failure) << (closed.failure ? closed.failure->describe() : "");
    EXPECT_TRUE(closed.progress.sourceReleased);
  }
}
