// Real Intent WAL write followed by a single test-executable-only data pwrite
// refusal. No synthetic success, metadata edit, or production hook.
TEST_F(TestEcFileNativeRepair, HealthyCopyPendingIntentResumesSameJournalAfterEngineReopen) {
  recoverInterruptedTransfer(EcFileRepairMode::ClientPipeline, 3, 2);
}
TEST_F(TestEcFileNativeRepair, ProbesPreservePartialWritesAndReconcileUncertainReservations) {
  recoverInterruptedTransfer(EcFileRepairMode::ClientPipeline, 3, 2, true);
}
TEST_F(TestEcFileNativeRepair, LostCopyBeginRemainsUnknownUntilTheWriterIsConfirmed) {
  recoverInterruptedTransfer(EcFileRepairMode::ClientPipeline, 3, 2, true, StopAfter::LostCopyBegin);
}
TEST_F(TestEcFileNativeRepair, RecoverLostHealthySealWithoutRereadingFailedSource) {
  recoverInterruptedTransfer(EcFileRepairMode::ClientPipeline, 3, 11, true, StopAfter::LastCopySeal);
}
TEST_F(TestEcFileNativeRepair, RebindsTheWriterAfterALaggingUnconfirmedBegin) {
  recoverInterruptedTransfer(EcFileRepairMode::ClientPipeline, 3, 11, true, StopAfter::LastCopySealWithLegacyBegin);
}
TEST_F(TestEcFileNativeRepair, CentralPendingTargetResumesAfterEngineReopen) {
  recoverInterruptedTransfer(EcFileRepairMode::CentralSerial, 1, 0);
}
TEST_F(TestEcFileNativeRepair, PipelinePendingTargetResumesAfterEngineReopen) {
  recoverInterruptedTransfer(EcFileRepairMode::ClientPipeline, 3, 1);
}
TEST_F(TestEcFileNativeRepair, WriteFirstReopensThePendingSecondTargetAndReusesConfirmedPrefixes) {
  recoverInterruptedTransfer(EcFileRepairMode::ClientPipeline, 3, 1, true, StopAfter::WriteFirstPending);
}
TEST_F(TestEcFileNativeRepair, PipelineReadsOnlyThePendingTailOnExplicitResume) {
  recoverInterruptedTransfer(EcFileRepairMode::ClientPipeline, 1, 0, true);
}
TEST_F(TestEcFileNativeRepair, HelperReturnPendingTargetResumesAfterEngineReopen) {
  recoverInterruptedTransfer(EcFileRepairMode::HelperChain, 1, 0);
}
TEST_F(TestEcFileNativeRepair, HelperDirectPendingTargetResumesAfterEngineReopen) {
  recoverInterruptedTransfer(EcFileRepairMode::HelperChainDirect, 3, 1);
}

void TestEcFileNativeRepair::recoverInterruptedTransfer(EcFileRepairMode mode, uint16_t mask, size_t shard,
                                                        bool reusePrefix, StopAfter stop) {
  using namespace hf3fs::client::ec;
  namespace fault = hf3fs::test::ec_pending;
  constexpr uint32_t blockBytes = storage::kEcIntegrityBlockBytes;
  constexpr uint32_t shardBytes = 2 * blockBytes;
  const bool copy = !(mask & (1u << shard));
  const bool direct = mode == EcFileRepairMode::HelperChainDirect;
  using storage::client::EcRpcMethod;
  const bool writeFirst = stop == StopAfter::WriteFirstPending;
  if (writeFirst) {
    ASSERT_TRUE(reusePrefix && mode == EcFileRepairMode::ClientPipeline);
    ASSERT_EQ(mask, 3u);
    ASSERT_EQ(shard, 1u);
  }
  const bool laggingBegin = stop == StopAfter::LastCopySealWithLegacyBegin;
  const bool loseSeal = stop == StopAfter::LastCopySeal || laggingBegin;
  if (loseSeal) {
    ASSERT_TRUE(copy && reusePrefix && mode == EcFileRepairMode::ClientPipeline);
    ASSERT_EQ(mask, 3);
    ASSERT_EQ(shard, 11u);
  }
  const auto label = fmt::format("pending-{}-{}-{}", uint8_t(mode), mask, shard);
  SCOPED_TRACE(label);
  const auto ctl = [] { return EcStripeControl{SteadyClock::now() + std::chrono::seconds(120), {}}; };
  const auto classDirectory = std::filesystem::canonical(data_.path().string()) / "engine-ec-v2" / "128KiB";
  static_assert(shardBytes == 128 * 1024);
  SCOPE_EXIT { fault::reset(); };

  auto open = request<OpenEcFileSessionReq>();
  open.createNew = true;
  open.path = PathAt(parent_, label);
  open.shardBytes = shardBytes;
  open.session = Uuid::random();
  open.rights = 3;
  open.perm = Permission{0600};
  auto opened = blockingWait(metaClient_->openEcFileSession(open));
  ASSERT_OK(opened);
  // Avoid the small fixture generator's periodic blocks: every tested block
  // must identify these exact bytes independently of another shard's writes.
  std::string expected(3 * shardBytes - 37, '\0');
  uint32_t random = 0x739a42d1;
  for (auto &byte : expected) {
    random ^= random << 13;
    random ^= random >> 17;
    random ^= random << 5;
    byte = static_cast<char>(random & 255);
  }
  auto encoded = storage::EcCodec::encode(expected, shardBytes);
  ASSERT_OK(encoded);
  const auto firstBytes = (*encoded)[shard].substr(0, blockBytes);
  const auto pendingBytes = (*encoded)[shard].substr(blockBytes, blockBytes);
  for (size_t n = 0; n < 12; ++n)
    for (size_t b = 0; b < 2; ++b)
      if (n != shard || b != 1)
        ASSERT_NE((*encoded)[n].substr(b * blockBytes, blockBytes), pendingBytes);
  AdvanceEcFilePwriteReq written;
  ASSERT_NO_FATAL_FAILURE(writePatch(*opened, 0, expected, false, written));
  opened = blockingWait(metaClient_->openEcFileSession(open));
  ASSERT_OK(opened);
  ASSERT_EQ(opened->object.shardBytes, shardBytes);

  const std::array<uint8_t, 10> selected{2, 3, 4, 5, 6, 7, 8, 9, 10, 11};
  // W=1 forces a replay from zero to encounter the earlier completed
  // block before a second worker could clear the pending intent.
  const uint16_t window = writeFirst || (copy && !loseSeal) ? 2 : 1;
  auto run = prepareEcTreeRepair(opened->session, opened->root, label, 0, mask, mode, selected, window);
  ASSERT_OK(run);
  const auto journalPath = std::filesystem::path(traces_.path().string()) / label;
  auto made = EcTreeRepairJournal::create(journalPath, *run);
  ASSERT_OK(made);
  auto journal = std::move(*made);
  const auto runBytes = serde::serialize(journal->record());
  EcTreeRepairState issued;
  issued.issued = true;
  ASSERT_OK(journal->append(issued));
  auto begin = request<BeginEcFileRepairReq>();
  begin.uuid = run->intent.request;
  begin.intent = run->intent;
  ASSERT_OK(blockingWait(metaClient_->beginEcFileRepair(begin)));
  auto prepare = [&](EcFileRepairAccess &result) {
    if (direct) {
      auto req = request<PrepareEcFileRepairDirectReq>();
      req.uuid = run->prepareRequest;
      req.intent = run->intent;
      auto issued = blockingWait(metaClient_->prepareEcFileRepairDirect(req));
      ASSERT_OK(issued);
      ASSERT_TRUE(issued->access);
      result = std::move(issued->access->base);
    } else {
      auto req = request<AdvanceEcFileRepairReq>();
      req.uuid = run->prepareRequest;
      req.intent = run->intent;
      req.action = EcFileRepairAdvance::Prepare;
      auto issued = blockingWait(metaClient_->advanceEcFileRepair(req));
      ASSERT_OK(issued);
      ASSERT_TRUE(issued->access);
      result = std::move(*issued->access);
    }
    ASSERT_NO_FATAL_FAILURE(checkFullAccess(result, run->intent));
  };
  EcFileRepairAccess fixed;
  ASSERT_NO_FATAL_FAILURE(prepare(fixed));
  const auto targetsBytes = serde::serialize(fixed.targets);
  const auto target = access(fixed.targets[shard]);
  const auto &write = fixed.writes[shard];
  ASSERT_EQ(target.integrity.wholeLength, shardBytes);
  ASSERT_EQ(target.integrity.blockCount, 2);
  const auto accounting = [&]() -> Result<uint64_t> {
    CHECK_RESULT(found, components_->targetMap.getByTargetId(target.targetId));
    return found->storageTarget->usedSize();
  };
  auto initialUsed = accounting();
  ASSERT_OK(initialUsed);

  if (loseSeal) {
    // With one healthy copy at a time, slot 11 is the last of the twelve fixed outputs.
    std::lock_guard lock(controlFault_.mutex);
    auto &loss = controlFault_.healthySealLoss.emplace(ControlFailure::HealthySealLoss{});
    loss.source = fixed.sources[shard].fragment.identity.allocation;
    loss.target = target.identity.allocation;
    ASSERT_NE(loss.source, loss.target);
  } else {
    // First observe one actual, successful write to this very allocation. The
    // wrapper only records its call-site dev/ino/offset; the real Append response
    // below, not the wrapper, proves the completed prefix before arming EIO.
    ASSERT_OK(blockingWait(storageClient_->beginEcStageV2Controlled({target, write}, control())));
    fault::captureNext(classDirectory, firstBytes);
    storage::EcAppendStageV2Req append{target, 0, {}, write};
    append.payload.data = firstBytes;
    auto prefix = blockingWait(storageClient_->appendEcStageV2Controlled(std::move(append), control()));
    ASSERT_OK(prefix);
    ASSERT_OK(storage::validateEcStageStateV2(*prefix, target, write.claims));
    ASSERT_EQ(prefix->prefixBytes, blockBytes);
    ASSERT_FALSE(prefix->pendingBlock);
    ASSERT_FALSE(prefix->needsReconcile);
  }
  const auto captured = fault::observation();
  if (!loseSeal) {
    ASSERT_EQ(captured.captures, 1);
    ASSERT_EQ(captured.failures, 0);
    ASSERT_EQ(captured.interceptionErrors, 0);
    fault::failNext(captured, blockBytes, pendingBytes);
  }

  auto borrowed = std::shared_ptr<meta::client::MetaClient>(metaClient_.get(), [](auto *) {});
  auto connected = EcFileRepairClient::connect(borrowed, storageClient_, mgmtd_, user_, metaClientId_.uuid);
  ASSERT_OK(connected);
  auto client = std::move(*connected);
  auto attempt = [&](bool resume) {
    if (writeFirst)
      return client->repair(*journal, ctl(), true, 1, EcClientSourceOrder::BlockFirst, resume,
                            EcClientAppendPolicy::WriteFirst);
    if (resume ? reusePrefix : loseSeal)
      return client->repair(*journal, ctl(), true, 1, EcClientSourceOrder::BlockFirst, resume);
    return client->repair(*journal, ctl(), resume);
  };
  auto interrupted = attempt(false);
  ASSERT_TRUE(interrupted.failure);
  const auto refused = fault::observation();
  if (loseSeal) {
    ASSERT_EQ(interrupted.failure->code(), StorageCode::kEcSealOutcomeUnknown);
    const auto &rpc = interrupted.metrics.healthyCopyRpc.at(EcRpcMethod::Seal);
    EXPECT_EQ(rpc.messengerInvocations, 10u);
    EXPECT_EQ(rpc.missingEncodedResponseFrames, 1u);
    EXPECT_EQ(interrupted.metrics.at(EcRepairPoint::Publish).entered, 0u);
    std::lock_guard lock(controlFault_.mutex);
    const auto &loss = *controlFault_.healthySealLoss;
    ASSERT_TRUE(loss.dropped);
    ASSERT_OK(storage::validateEcReceiptV2(*loss.dropped, target, write.claims));
  } else {
    ASSERT_EQ(refused.captures, 1);
    ASSERT_EQ(refused.failures, 1);  // No hit, wrong symbol, or other failure is not coverage.
    ASSERT_EQ(refused.interceptionErrors, 0);
    ASSERT_EQ(refused.device, captured.device);
    ASSERT_EQ(refused.inode, captured.inode);
    ASSERT_EQ(refused.offset, captured.offset + blockBytes);
  }
  auto pending = blockingWait(storageClient_->queryEcStageV2Controlled({target, write}, control()));
  ASSERT_OK(pending);
  ASSERT_OK(storage::validateEcStageStateV2(*pending, target, write.claims));
  if (loseSeal) {
    ASSERT_EQ(pending->state, 2);
    ASSERT_EQ(pending->prefixBytes, shardBytes);
    ASSERT_FALSE(pending->pendingBlock);
    ASSERT_EQ(pending->revision, 6u);  // Reservation, two intent/completion pairs and Seal.
  } else {
    ASSERT_EQ(pending->state, 1);
    ASSERT_EQ(pending->prefixBytes, blockBytes);
    ASSERT_TRUE(pending->pendingBlock);
    ASSERT_TRUE(pending->needsReconcile);
    auto confirmed = blockingWait(storageClient_->reconcileEcStageV2Controlled({target, write}, control()));
    ASSERT_OK(confirmed);
    ASSERT_FALSE(confirmed->needsReconcile);
    ASSERT_TRUE(confirmed->pendingBlock);  // Reconcile must not invent completed bytes.
    ASSERT_EQ(confirmed->prefixBytes, blockBytes);
    ASSERT_EQ(confirmed->revision, pending->revision);
  }
  uint32_t peerBlocks = 0;
  if (writeFirst) {
    // The other append may have completed before EIO or stopped after the first
    // column. Take the durable prefix as the oracle, never the dispatch order.
    const auto peer = access(fixed.targets[0]);
    const auto &grant = fixed.writes[0];
    auto state = blockingWait(storageClient_->queryEcStageV2Controlled({peer, grant}, control()));
    ASSERT_OK(state);
    ASSERT_OK(storage::validateEcStageStateV2(*state, peer, grant.claims));
    ASSERT_EQ(state->state, 1);
    ASSERT_FALSE(state->pendingBlock);
    ASSERT_TRUE(state->prefixBytes == blockBytes || state->prefixBytes == shardBytes);
    peerBlocks = state->prefixBytes / blockBytes;
    ASSERT_TRUE(interrupted.metrics.available);
    EXPECT_EQ(interrupted.metrics.at(EcRepairPoint::NativeSeal).entered, 0u);
    EXPECT_EQ(interrupted.metrics.at(EcRepairPoint::HealthyCopy).entered, 0u);
    EXPECT_EQ(interrupted.metrics.at(EcRepairPoint::Publish).entered, 0u);
  }
  auto observed = client->query(*journal, ctl());
  ASSERT_FALSE(observed.failure);
  ASSERT_TRUE(observed.progress.record);
  EXPECT_EQ(observed.progress.record->state, EcFileRepairState::Planned);
  EXPECT_FALSE(observed.progress.outputDrained);
  EXPECT_FALSE(observed.progress.sourceReleased);
  ASSERT_TRUE(journal->latest());
  EXPECT_FALSE(journal->latest()->dataComplete);
  const auto sequence = journal->latest()->sequence;
  auto pendingUsed = accounting();
  ASSERT_OK(pendingUsed);
  EXPECT_EQ(*pendingUsed, *initialUsed + (loseSeal ? shardBytes : 0u));

  // No client coroutine or Engine/fd lease survives this boundary. The fixture
  // stops/joins the real service and StorageOperator, closes the real Engine,
  // and reloads all twelve identical instance identities with the same Meta/FDB.
  fault::reset();
  client.reset();
  journal.reset();
  ASSERT_NO_FATAL_FAILURE(reopenStorageKeepingMeta());
  ASSERT_EQ(write.claims.version, storage::kEcReceiverGrantVersion);
  ASSERT_ERROR(blockingWait(storageClient_->queryEcStageV2Controlled({target, write}, control())),
               StatusCode::kAuthenticationFail);
  auto resumed = EcTreeRepairJournal::resume(journalPath);
  ASSERT_OK(resumed);
  journal = std::move(*resumed);
  EXPECT_EQ(serde::serialize(journal->record()), runBytes);
  ASSERT_TRUE(journal->latest());
  EXPECT_EQ(journal->latest()->sequence, sequence);
  EcFileRepairAccess renewed;
  ASSERT_NO_FATAL_FAILURE(prepare(renewed));
  EXPECT_EQ(serde::serialize(renewed.targets), targetsBytes);
  EXPECT_EQ(serde::serialize(renewed.sources), serde::serialize(fixed.sources));
  EXPECT_EQ(serde::serialize(renewed.plan), serde::serialize(fixed.plan));
  EXPECT_NE(renewed.writes[shard].claims.receiver.runtime, write.claims.receiver.runtime);
  const auto &recoveredWrite = renewed.writes[shard];
  auto reopened = blockingWait(storageClient_->queryEcStageV2Controlled({target, recoveredWrite}, control()));
  ASSERT_OK(reopened);
  ASSERT_OK(storage::validateEcStageStateV2(*reopened, target, recoveredWrite.claims));
  ASSERT_EQ(reopened->state, loseSeal ? 2 : 1);
  ASSERT_EQ(reopened->pendingBlock, !loseSeal);
  ASSERT_TRUE(reopened->needsReconcile);
  ASSERT_EQ(reopened->prefixBytes, loseSeal ? shardBytes : blockBytes);
  ASSERT_EQ(reopened->revision, pending->revision);

  if (loseSeal) {
    std::lock_guard lock(controlFault_.mutex);
    controlFault_.healthySealLoss->denyRead = true;
  } else {
    // Observe the successful replay's physical location as well: logical UUID
    // equality alone would not prove the retained allocation position is reused.
    fault::captureNext(classDirectory, pendingBytes);
  }
  connected = EcFileRepairClient::connect(borrowed, storageClient_, mgmtd_, user_, metaClientId_.uuid);
  ASSERT_OK(connected);
  client = std::move(*connected);
  auto checkPending = [&] {
    if (stop == StopAfter::LostCopyBegin) {
      // The four additional repair attempts need not fit one access grant.
      ASSERT_NO_FATAL_FAILURE(prepare(renewed));
      ASSERT_EQ(serde::serialize(renewed.targets), targetsBytes);
    }
    auto unchanged = blockingWait(storageClient_->queryEcStageV2Controlled({target, recoveredWrite}, control()));
    ASSERT_OK(unchanged);
    ASSERT_OK(storage::validateEcStageStateV2(*unchanged, target, recoveredWrite.claims));
    EXPECT_EQ(unchanged->revision, reopened->revision);
    EXPECT_EQ(unchanged->prefixBytes, blockBytes);
    EXPECT_TRUE(unchanged->pendingBlock);
  };
  if (stop == StopAfter::LostCopyBegin) {
    // All four calls address the same interrupted allocation. Only an
    // accepted Begin has its reply withheld. A refusal after a confirmed
    // writer must no longer be classified as an unknown reservation.
    ASSERT_TRUE(copy && reusePrefix && shard == 2);
    using Refusal = ControlFailure::CopyRefusal;
    for (auto point : {Refusal::Begin, Refusal::Reconcile, Refusal::Rebind, Refusal::Append}) {
      SCOPED_TRACE(static_cast<int>(point));
      {
        std::lock_guard lock(controlFault_.mutex);
        controlFault_.obscureCopyBegin = target.identity.allocation;
        controlFault_.confirmedCopyBegins = 0;
        controlFault_.refuseCopy = point;
      }
      auto stopped = attempt(true);
      const bool unknown = point == Refusal::Reconcile || point == Refusal::Rebind;
      const bool reconciled = point == Refusal::Rebind || point == Refusal::Append;
      ASSERT_TRUE(stopped.failure);
      EXPECT_EQ(stopped.failure->code(), unknown ? StorageCode::kEcSealOutcomeUnknown : StorageClientCode::kResourceBusy);
      EXPECT_EQ(stopped.failure->message(), unknown ? "test withheld durable Begin result" : "test copy admission refused");
      ASSERT_TRUE(stopped.progress.record);
      EXPECT_EQ(stopped.progress.record->state, EcFileRepairState::Planned);
      EXPECT_FALSE(stopped.progress.outputDrained);
      EXPECT_FALSE(stopped.progress.sourceReleased);
      ASSERT_TRUE(journal->latest());
      EXPECT_FALSE(journal->latest()->dataComplete);
      const auto &metrics = stopped.metrics;
      ASSERT_TRUE(metrics.available);
      EXPECT_FALSE(metrics.overflow);
      EXPECT_EQ(metrics.at(EcRepairPoint::CopyBegin).apiInvocations, reconciled ? 2u : 1u);
      EXPECT_EQ(metrics.at(EcRepairPoint::CopyReconcile).apiInvocations, point == Refusal::Begin ? 0u : 1u);
      EXPECT_EQ(metrics.at(EcRepairPoint::CopyReconcile).succeeded, reconciled ? 1u : 0u);
      EXPECT_EQ(metrics.at(EcRepairPoint::CopyAppend).apiInvocations, point == Refusal::Append ? 1u : 0u);
      EXPECT_EQ(metrics.at(EcRepairPoint::CopyAppend).succeeded, 0u);
      EXPECT_EQ(metrics.at(EcRepairPoint::CopySeal).entered, 0u);
      EXPECT_EQ(metrics.at(EcRepairPoint::Publish).entered, 0u);
      ASSERT_NO_FATAL_FAILURE(checkPending());
      std::lock_guard lock(controlFault_.mutex);
      ASSERT_EQ(controlFault_.refuseCopy, Refusal::None);
      EXPECT_EQ(controlFault_.confirmedCopyBegins, point == Refusal::Begin ? 0u : point == Refusal::Append ? 2u : 1u);
      controlFault_.obscureCopyBegin = Uuid::zero();
      controlFault_.confirmedCopyBegins = 0;
    }
  }
  if (copy && reusePrefix && !loseSeal) {
    // The same target still holds one completed block and an intent for block 1.
    // When reuse is disabled even block 0 must be read. With it enabled a
    // missing block 1 must still stop the copy before touching the target.
    auto reject = [&](uint32_t block, bool reuse) {
      {
        std::lock_guard lock(controlFault_.mutex);
        auto &error = controlFault_.copyReadError.emplace(ControlFailure::CopyReadError{});
        error.source = fixed.sources[shard].fragment.identity.allocation;
        error.blocked = block;
      }
      auto denied = client->repair(*journal, ctl(), true, 1, EcClientSourceOrder::BlockFirst, reuse);
      ASSERT_TRUE(denied.failure);
      EXPECT_EQ(denied.failure->code(), StatusCode::kIOError);
      ASSERT_TRUE(denied.progress.record);
      EXPECT_EQ(denied.progress.record->state, EcFileRepairState::Planned);
      EXPECT_FALSE(denied.progress.outputDrained);
      EXPECT_FALSE(denied.progress.sourceReleased);
      ASSERT_TRUE(journal->latest());
      EXPECT_FALSE(journal->latest()->dataComplete);
      const auto &attempt = denied.metrics;
      ASSERT_TRUE(attempt.available);
      EXPECT_FALSE(attempt.overflow);
      EXPECT_EQ(attempt.at(EcRepairPoint::SelectedRepair).succeeded, 1u);
      EXPECT_EQ(attempt.at(EcRepairPoint::CopyRead).apiInvocations, 1u);
      EXPECT_EQ(attempt.at(EcRepairPoint::CopyRead).succeeded, 0u);
      EXPECT_EQ(attempt.at(EcRepairPoint::CopyBegin).entered, 0u);
      EXPECT_EQ(attempt.at(EcRepairPoint::CopyReconcile).entered, 0u);
      EXPECT_EQ(attempt.at(EcRepairPoint::CopyAppend).entered, 0u);
      EXPECT_EQ(attempt.at(EcRepairPoint::CopySeal).entered, 0u);
      EXPECT_EQ(attempt.at(EcRepairPoint::Publish).entered, 0u);
      ASSERT_NO_FATAL_FAILURE(checkPending());
      std::lock_guard lock(controlFault_.mutex);
      ASSERT_TRUE(controlFault_.copyReadError);
      EXPECT_EQ(controlFault_.copyReadError->attempts, std::vector<uint32_t>{block});
    };
    ASSERT_NO_FATAL_FAILURE(reject(0, false));
    ASSERT_NO_FATAL_FAILURE(reject(1, true));
    // Leave block 0 unavailable on the old allocation. The new allocation
    // must verify it on disk and consume the original intent for block 1.
    std::lock_guard lock(controlFault_.mutex);
    controlFault_.copyReadError->attempts.clear();
    controlFault_.copyReadError->blocked = 0;
  }
  if (loseSeal) {
    // Same plan and read order. With reuse disabled the selected repairs must
    // finish before the old source refuses the final copy's ReadPin request.
    auto blocked = client->repair(*journal, ctl(), true, 1, EcClientSourceOrder::BlockFirst, false);
    ASSERT_TRUE(blocked.failure);
    EXPECT_EQ(blocked.failure->code(), StatusCode::kIOError);
    ASSERT_TRUE(blocked.progress.record);
    EXPECT_EQ(blocked.progress.record->state, EcFileRepairState::Planned);
    EXPECT_EQ(blocked.metrics.at(EcRepairPoint::SelectedRepair).succeeded, 1u);
    EXPECT_EQ(blocked.metrics.at(EcRepairPoint::HealthyCopy).succeeded, 9u);
    EXPECT_EQ(blocked.metrics.at(EcRepairPoint::Publish).entered, 0u);
    ASSERT_TRUE(journal->latest());
    EXPECT_FALSE(journal->latest()->dataComplete);
    std::lock_guard lock(controlFault_.mutex);
    ASSERT_EQ(controlFault_.healthySealLoss->denied, 1u);
    controlFault_.healthySealLoss->laggingBegin = laggingBegin;
  } else if (copy) {
    std::lock_guard lock(controlFault_.mutex);
    controlFault_.obscureCopyBegin = fixed.targets[shard + 1].fragment.identity.allocation;
  }
  auto completed = attempt(true);
  ASSERT_FALSE(completed.failure) << completed.failure->describe();
  if (loseSeal) {
    const auto &metrics = completed.metrics;
    ASSERT_TRUE(metrics.available);
    EXPECT_FALSE(metrics.overflow);
    EXPECT_EQ(metrics.at(EcRepairPoint::HealthyCopy).succeeded, 10u);
    EXPECT_EQ(metrics.at(EcRepairPoint::Publish).succeeded, 1u);
    EXPECT_EQ(metrics.storageRpc.at(EcRpcMethod::Read).entered, 0u);
    EXPECT_EQ(metrics.storageRpc.at(EcRpcMethod::Append).entered, 0u);
    EXPECT_EQ(metrics.selectedRepairRpc.at(EcRpcMethod::Seal).messengerInvocations, 2u);
    const auto expectedCalls =
        ExpectedRepairRpcs{.begin = laggingBegin ? 11u : 10u, .query = 10, .reconcile = 10, .seal = 10}.byMethod();
    for (size_t i = 0; i != expectedCalls.size(); ++i) {
      const auto &method = metrics.healthyCopyRpc.methods[i];
      EXPECT_EQ(method.entered, expectedCalls[i]);
      EXPECT_EQ(method.finished, expectedCalls[i]);
      EXPECT_EQ(method.messengerInvocations, expectedCalls[i]);
      EXPECT_EQ(method.observedEncodedRequestFrames, expectedCalls[i]);
      EXPECT_EQ(method.observedEncodedResponseFrames, expectedCalls[i]);
      EXPECT_EQ(method.outerOk, expectedCalls[i]);
    }
    std::lock_guard lock(controlFault_.mutex);
    EXPECT_EQ(controlFault_.healthySealLoss->denied, 1u);
    EXPECT_EQ(controlFault_.healthySealLoss->priorSlots, laggingBegin ? 1u : 0u);
    EXPECT_EQ(controlFault_.healthySealLoss->rebound, laggingBegin ? 1u : 0u);
  } else if (copy) {
    std::lock_guard lock(controlFault_.mutex);
    EXPECT_EQ(controlFault_.confirmedCopyBegins, 2u);
    EXPECT_EQ(controlFault_.unknownCopyProbes, reusePrefix ? 1u : 0u);
    EXPECT_EQ(completed.metrics.healthyCopyRpc.at(EcRpcMethod::Query).messengerInvocations, reusePrefix ? 10u : 0u);
    EXPECT_EQ(completed.metrics.at(EcRepairPoint::CopyRead).succeeded, reusePrefix ? 19u : 20u);
    EXPECT_EQ(completed.metrics.healthyCopyRpc.at(EcRpcMethod::Read).messengerInvocations, reusePrefix ? 19u : 20u);
    if (reusePrefix) {
      ASSERT_TRUE(controlFault_.copyReadError);
      EXPECT_EQ(controlFault_.copyReadError->attempts, std::vector<uint32_t>{1});
      controlFault_.copyReadError.reset();
    }
    // One reopened pending slot, one lost Begin, and eight fresh reservations.
    EXPECT_EQ(completed.metrics.at(EcRepairPoint::CopyBegin).apiInvocations, 11u);
    EXPECT_EQ(completed.metrics.at(EcRepairPoint::CopyReconcile).succeeded, 2u);
    EXPECT_EQ(completed.metrics.at(EcRepairPoint::CopyAppend).succeeded, 19u);
  } else {
    const auto targets = mask == 1 ? 1u : 2u;
    EXPECT_EQ(completed.metrics.at(EcRepairPoint::NativeSeal).succeeded, targets);
    EXPECT_EQ(completed.metrics.at(EcRepairPoint::NativeAppend).apiInvocations, direct ? 0u : 2 * targets - 1 - peerBlocks);
    if (mode == EcFileRepairMode::ClientPipeline)
      EXPECT_EQ(completed.metrics.at(EcRepairPoint::NativeRead).apiInvocations, reusePrefix ? 10u : 20u);
    EXPECT_EQ(completed.metrics.at(EcRepairPoint::CopyAppend).succeeded, 2 * (12 - targets));
  }
  if (!loseSeal) {
    const auto replayed = fault::observation();
    ASSERT_EQ(replayed.captures, 1);
    ASSERT_EQ(replayed.failures, 0);
    ASSERT_EQ(replayed.interceptionErrors, 0);
    EXPECT_EQ(replayed.device, refused.device);
    EXPECT_EQ(replayed.inode, refused.inode);
    EXPECT_EQ(replayed.offset, refused.offset);
  }
  fault::reset();
  ASSERT_TRUE(completed.progress.record);
  EXPECT_EQ(completed.progress.record->state, EcFileRepairState::Published);
  EXPECT_TRUE(completed.progress.outputDrained);
  EXPECT_FALSE(completed.progress.sourceReleased);
  auto finalUsed = accounting();
  ASSERT_OK(finalUsed);
  EXPECT_EQ(*finalUsed, *initialUsed + shardBytes);  // Exactly one 128 KiB allocation class.

  auto acquire = request<AcquireEcTreeReadReq>();
  acquire.intent.session = open.session;
  acquire.intent.request = Uuid::random();
  acquire.intent.range = Uuid::random();
  acquire.intent.selection.object = opened->object.object;
  acquire.intent.selection.length = expected.size();
  acquire.intent.selection.pinCount = 1;
  acquire.intent.selection.pins[0].pin = Uuid::random();
  ASSERT_OK(blockingWait(metaClient_->acquireEcTreeRead(acquire)));
  acquire.stripeIndex = 0;
  auto readable = blockingWait(metaClient_->acquireEcTreeRead(acquire));
  ASSERT_OK(readable);
  ASSERT_TRUE(readable->read);
  storage::EcCodec::Shards actual;
  std::array<storage::EcCodecShardView, 12> views;
  for (size_t n = 0; n < 12; ++n) {
    ASSERT_TRUE(readable->read->readGrants[n]);
    EXPECT_EQ(readable->read->manifest.fragments[n].identity.allocation,
              fixed.targets[n].fragment.identity.allocation);
    for (uint32_t b = 0; b < 2; ++b) {
      storage::EcReadBlockV2Req read;
      read.request = access(fixed.targets[n]);
      read.blockIndex = b;
      read.grant = *readable->read->readGrants[n];
      auto block = blockingWait(storageClient_->readEcBlockV2Controlled(read, control()));
      ASSERT_OK(block);
      ASSERT_OK(storage::validateEcReadBlockV2(*block, read));
      actual[n] += block->payload.data;
    }
    EXPECT_EQ(actual[n], (*encoded)[n]);
    views[n] = {uint16_t(n), actual[n]};
  }
  ASSERT_OK(storage::EcCodec::verify(views, expected.size(), shardBytes));
  std::string logical;
  for (size_t n = 0; n < 10 && logical.size() < expected.size(); ++n)
    logical.append(actual[n], 0, std::min(actual[n].size(), expected.size() - logical.size()));
  EXPECT_EQ(logical, expected);
  auto release = request<ReleaseEcTreeReadReq>();
  release.intent = acquire.intent;
  release.revocations[0] = Uuid::random();
  ASSERT_OK(blockingWait(metaClient_->releaseEcTreeRead(release)));
  auto closed = client->closeDebt(*journal, ctl());
  ASSERT_FALSE(closed.failure);
  EXPECT_TRUE(closed.progress.outputDrained);
  EXPECT_TRUE(closed.progress.sourceReleased);
  auto replay = client->repair(*journal, ctl());
  ASSERT_FALSE(replay.failure);
  EXPECT_EQ(serde::serialize(replay.progress.record), serde::serialize(closed.progress.record));
  auto replayUsed = accounting();
  ASSERT_OK(replayUsed);
  EXPECT_EQ(*replayUsed, *finalUsed);
  auto end = request<CloseEcFileSessionReq>();
  end.object = opened->object.object;
  end.session = open.session;
  ASSERT_OK(blockingWait(metaClient_->closeEcFileSession(end)));
  if (loseSeal) {
    RecordProperty("healthy_seal_recovery",
                   "lost final Seal reply, one original source refused, no retry reads or appends, all outputs verified");
  } else {
    RecordProperty("pending_fault", "one exact-inode/offset/payload pwrite EIO after actual Intent WAL; not power loss");
    RecordProperty("pending_recovery",
                   "same journal, allocation UUID, inode/offset and Engine identity; 12 shards, 24 block reads");
  }
}
