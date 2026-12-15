class TestEcResumeInteraction : public TestEcDefaultRepairClock {
 protected:
  uint32_t fragmentAdmissionLimit() const override { return 8; }

  void exercise(bool direct, bool extraLogicalZero) {
    using namespace hf3fs::client::ec;
    using client::EcRpcMethod;
    namespace fault = hf3fs::test::ec_pending;
    SCOPE_EXIT { fault::reset(); };
    constexpr uint32_t B = kEcIntegrityBlockBytes;
    constexpr uint32_t S = 2 * B + 37;
    constexpr auto tcp = EcStorageTransportPolicy::TcpOnly;
    const uint32_t logical = direct ? 2 * S : B + uint32_t(extraLogicalZero);
    std::string payload;
    if (!direct) {
      payload.assign(logical, '\0');
      payload.front() = 'x';
    }
    auto value = prepare({0, 1}, S, direct ? 2 : 4, logical, payload);
    ASSERT_OK(value);
    const auto &p = value->plan->input();
    ASSERT_EQ(value->plan->blockCount(), 3);
    ASSERT_EQ(p.sources[0].identity.shard, 11);
    ASSERT_EQ(p.sources[1].identity.shard, 10);
    if (!direct) {
      const auto otherLength = extraLogicalZero ? B : B + 1;
      auto otherPayload = payload;
      otherPayload.resize(otherLength, '\0');
      const auto other = repair_test::makeData(S, {0, 1}, 4, otherLength, otherPayload);
      ASSERT_NE(value->data.logical, other.logical);
      ASSERT_EQ(value->data.shards, other.shards);
    }
    const auto pin = Uuid::random();
    auto bindings = value->bindings;
    if (!direct) {
      for (size_t i = 0; i != p.sources.size(); ++i) {
        auto read = token(p.sources[i], p, uint16_t(EcGrantRightV2::ReadBlock), pin, EcGrantScope::ReadPin);
        ASSERT_OK(read);
        bindings.sources[i].grant = *read;
      }
      for (size_t i = 0; i != p.targetCount; ++i) {
        auto write = token(p.targets[i], p, kEcSharedRepairTargetRights, p.operationId);
        ASSERT_OK(write);
        bindings.targets[i].grant = *write;
      }
    }
    const auto directory = std::filesystem::canonical(directory_.path().string()) / "engine-ec-v2" / "256KiB";
    std::array<uint64_t, 2> before{};
    for (size_t i = 0; i != 2; ++i) {
      auto used = committedBytes(p.targets[i]);
      ASSERT_OK(used);
      before[i] = *used;
      const auto &fixed = bindings.targets[i];
      ASSERT_OK(blockingWait(client_->beginEcStageV2Controlled({fixed.request, fixed.grant}, control())));
      for (uint32_t b = 0; b != (i ? 1u : 2u); ++b) {
        EcAppendStageV2Req append{fixed.request, b, {}, fixed.grant};
        append.payload.data = repair_test::blockBytes(value->data, p.targets[i], b);
        if (i == 1) fault::captureNext(directory, append.payload.data);
        auto written = blockingWait(client_->appendEcStageV2Controlled(std::move(append), control()));
        ASSERT_OK(written);
        ASSERT_EQ(written->prefixBytes, (b + 1) * B);
        ASSERT_FALSE(written->needsReconcile);
        ASSERT_FALSE(written->pendingBlock);
      }
    }
    const auto first = fault::observation();
    ASSERT_EQ(first.captures, 1u);
    ASSERT_EQ(first.failures, 0u);
    ASSERT_EQ(first.interceptionErrors, 0u);
    const auto &second = bindings.targets[1];
    const auto nextBytes = repair_test::blockBytes(value->data, p.targets[1], 1);
    fault::failNext(first, B, nextBytes);
    EcAppendStageV2Req pending{second.request, 1, {}, second.grant};
    pending.payload.data = nextBytes;
    ASSERT_ERROR(blockingWait(client_->appendEcStageV2Controlled(std::move(pending), control())),
                 StorageCode::kEcSealOutcomeUnknown);
    const auto refused = fault::observation();
    ASSERT_EQ(refused.captures, 1u);
    ASSERT_EQ(refused.failures, 1u);
    ASSERT_EQ(refused.interceptionErrors, 0u);
    ASSERT_EQ(refused.device, first.device);
    ASSERT_EQ(refused.inode, first.inode);
    ASSERT_EQ(refused.offset, first.offset + B);
    fault::reset();
    // Reopen without an intervening Reconcile. The new transport needs
    // evidence from the original allocation.
    const auto checkReopened = [&](bool lostSeal) {
      ASSERT_NO_FATAL_FAILURE(reopenStorage());
      for (size_t i = 0; i != 2; ++i) {
        const auto &fixed = bindings.targets[i];
        auto state = blockingWait(client_->queryEcStageV2Controlled({fixed.request, fixed.grant}, control()));
        ASSERT_OK(state);
        ASSERT_OK(validateEcStageStateV2(*state, fixed.request, fixed.grant.claims));
        const bool sealed = lostSeal && i == 0;
        ASSERT_EQ(state->state, sealed ? 2 : 1);
        ASSERT_TRUE(state->needsReconcile);
        ASSERT_EQ(state->prefixBytes, lostSeal ? S : (i ? B : 2 * B));
        ASSERT_EQ(state->revision, lostSeal ? (i ? 7u : 8u) : (i ? 4u : 5u));
        ASSERT_EQ(state->pendingBlock, !lostSeal && i == 1);
        auto used = committedBytes(p.targets[i]);
        ASSERT_OK(used);
        ASSERT_EQ(*used, before[i] + (sealed ? std::bit_ceil(S) : 0u));
      }
    };
    folly::CPUThreadPoolExecutor executor(4);
    const auto resume = [&](EcRepairObservation &obs) -> Result<EcRepairSealed> {
      const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(60);
      if (direct) {
        CHECK_RESULT(wire, directRequest(*value));
        CHECK_RESULT(t, NativeEcRepairTransport::create(value->plan, client_, bindings, value->helpers,
                                                        &obs, wire.delegation, tcp, true));
        return blockingWait(EcRepairPipeline::run(value->plan, t, EcRepairMode::HelperChain,
                                                   {end, {}}, executor, &obs, EcRepairDelivery::HelperDirect));
      }
      CHECK_RESULT(t, NativeEcRepairTransport::createPinned(value->plan, client_, bindings, pin, &obs,
                                                            tcp, true, true));
      return blockingWait(EcRepairPipeline::run(value->plan, t, EcRepairMode::ClientPipeline,
                                                 {end, {}}, executor, &obs, EcRepairDelivery::ClientAppend,
                                                 EcClientSourceOrder::BlockFirst));
    };
    ASSERT_NO_FATAL_FAILURE(checkReopened(false));
    // Trace the real Append calls by operation ID,
    // including when they came from the client rather than a helper.
    armDirect(*value);
    replyDrop_.arm(bindings.targets[0].request);
    fault::captureNext(directory, nextBytes);
    const auto calls = clockDirects_.load();
    EcRepairObservation rerun;
    ASSERT_ERROR(resume(rerun), StorageCode::kEcSealOutcomeUnknown);
    const auto replayed = fault::observation();
    ASSERT_EQ(replayed.captures, 1u);
    ASSERT_EQ(replayed.failures, 0u);
    ASSERT_EQ(replayed.interceptionErrors, 0u);
    EXPECT_EQ(replayed.device, refused.device);
    EXPECT_EQ(replayed.inode, refused.inode);
    EXPECT_EQ(replayed.offset, refused.offset);
    fault::reset();
    const auto lost = replyDrop_.snapshot();
    ASSERT_TRUE(lost.droppedReceipt);
    EXPECT_TRUE(serde::equals(*lost.droppedReceipt, repair_test::receipt(p.targets[0])));
    EXPECT_EQ(lost.sealCalls, 1u);
    EXPECT_EQ(lost.appendCalls, 3u);
    auto trace = directTrace();
    std::vector<std::pair<TargetId, uint32_t>> expected{
        {p.targets[1].endpoint.targetId, 1}, {p.targets[0].endpoint.targetId, 2}, {p.targets[1].endpoint.targetId, 2}};
    std::sort(expected.begin(), expected.end());
    std::sort(trace.appendAttempts.begin(), trace.appendAttempts.end());
    std::sort(trace.appends.begin(), trace.appends.end());
    EXPECT_EQ(trace.appendAttempts, expected);
    EXPECT_EQ(trace.appends, expected);
    const auto partial = rerun.snapshot();
    for (const auto &point : partial.points) EXPECT_EQ(point.entered, point.finished);
    const auto reads = !direct && extraLogicalZero ? 2u : 0u;
    EXPECT_EQ(partial.at(EcRepairPoint::NativeRead).succeeded, direct ? 0u : 20u);
    EXPECT_EQ(partial.at(EcRepairPoint::NativeRead).apiInvocations, reads);
    EXPECT_EQ(partial.at(EcRepairPoint::NativeRead).validatedReturnedPayloadBytes, reads * B);
    EXPECT_EQ(partial.storageRpc.at(EcRpcMethod::Read).entered, reads);
    EXPECT_EQ(partial.storageRpc.at(EcRpcMethod::Append).entered, direct ? 0u : 3u);
    EXPECT_EQ(partial.storageRpc.at(EcRpcMethod::HelperDirect).entered, direct ? 2u : 0u);
    EXPECT_EQ(partial.storageRpc.at(EcRpcMethod::Query).entered, 2u);
    EXPECT_EQ(partial.storageRpc.at(EcRpcMethod::Reconcile).entered, 2u);
    EXPECT_EQ(partial.storageRpc.at(EcRpcMethod::Seal).entered, 1u);
    EXPECT_EQ(partial.storageRpc.at(EcRpcMethod::Seal).missingEncodedResponseFrames, 1u);
    EXPECT_EQ(clockDirects_.load() - calls, direct ? 20u : 0u);
    ASSERT_NO_FATAL_FAILURE(checkReopened(true));
    armDirect(*value);
    EcRepairObservation finish;
    auto result = resume(finish);
    ASSERT_OK(result);
    EXPECT_EQ(result->blocks, 3u);
    const auto final = finish.snapshot();
    for (const auto &point : final.points) EXPECT_EQ(point.entered, point.finished);
    EXPECT_EQ(final.at(EcRepairPoint::NativeRead).entered, 0u);
    EXPECT_EQ(final.storageRpc.at(EcRpcMethod::Read).entered, 0u);
    EXPECT_EQ(final.storageRpc.at(EcRpcMethod::Append).entered, 0u);
    EXPECT_EQ(final.storageRpc.at(EcRpcMethod::HelperDirect).entered, 0u);
    EXPECT_EQ(final.storageRpc.at(EcRpcMethod::Query).entered, 2u);
    EXPECT_EQ(final.storageRpc.at(EcRpcMethod::Reconcile).entered, 2u);
    EXPECT_EQ(final.storageRpc.at(EcRpcMethod::Seal).entered, 2u);
    EXPECT_TRUE(directTrace().appendAttempts.empty());
    EXPECT_EQ(clockDirects_.load() - calls, direct ? 20u : 0u);
    ASSERT_NO_FATAL_FAILURE(expectRecovered(*value, *result, before, S));
    RecordProperty("resumed_remote_client_reads", std::to_string(partial.storageRpc.at(EcRpcMethod::Read).entered));
    RecordProperty("resumed_clocked_direct_hops", std::to_string(clockDirects_.load() - calls));
    RecordProperty("resumed_service_appends", std::to_string(trace.appends.size()));
  }
};

TEST_F(TestEcResumeInteraction, PendingAndLostSealAtTheLogicalEnd) {
  exercise(false, false);
}
TEST_F(TestEcResumeInteraction, PendingAndLostSealBesideOneValidZero) {
  exercise(false, true);
}
TEST_F(TestEcResumeInteraction, DirectPendingAndLostSealWithUnevenProgress) {
  exercise(true, false);
}
