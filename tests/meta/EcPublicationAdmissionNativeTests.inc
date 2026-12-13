class TestEcPublicationAdmission : public TestEcFileNativeWrite {
 protected:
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
