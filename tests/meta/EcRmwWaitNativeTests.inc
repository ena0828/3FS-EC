// Exercise the synchronous mount client through actual worker RPCs. A local
// Complete reply is never equivalent to publication of the parent operation.
class TestEcRmwCompletion : public TestEcMountedTruncateRecovery {
 protected:
  using Mode = RmwActionTrace::Mode;

  void exercise(Mode mode) {
    waitRmwCompletion_ = true;
    ASSERT_NO_FATAL_FAILURE(startMount());
    const auto original = bytes(kShardBytes + 29, 61);
    const auto change = bytes(4096, 143);
    auto write = [&](uint64_t offset, const std::string &data) {
      return blockingWait(mount_->write(handle_, user_, offset,
                                        {reinterpret_cast<const uint8_t *>(data.data()), data.size()}));
    };
    auto arm = [&](Mode next) {
      std::lock_guard lock(controlFault_.mutex);
      controlFault_.rmwActions = RmwActionTrace{next};
    };
    auto trace = [&] {
      std::lock_guard lock(controlFault_.mutex);
      return *controlFault_.rmwActions;
    };
    arm(Mode::Observe);
    auto written = write(0, original);
    ASSERT_OK(written);
    ASSERT_EQ(*written, original.size());
    const auto first = trace();
    EXPECT_EQ(first.queried, 1);
    EXPECT_EQ(first.submitted, 1);
    EXPECT_GE(first.waited, 1);
    EXPECT_EQ(first.completed, 1);
    EXPECT_EQ(first.injected, 0);
    ASSERT_NO_FATAL_FAILURE(checkBytes(original));

    arm(mode);
    auto result = write(31, change);
    const auto second = trace();
    EXPECT_EQ(second.submitted, 1);
    EXPECT_GE(second.waited, 1);
    EXPECT_EQ(second.injected, 1);
    std::string expected = original;
    if (mode == Mode::BusyOnce) {
      ASSERT_OK(result);
      ASSERT_EQ(*result, change.size());
      EXPECT_EQ(second.queried, 2);
      expected.replace(31, change.size(), change);
    } else {
      EXPECT_EQ(second.queried, 1);
      EXPECT_EQ(second.completed, 1);
      // The mount fences the same parent. No byte of the new patch can
      // be returned or become visible, even after another session opens.
      ASSERT_ERROR(result, StatusCode::kIOError);
    }
    ASSERT_OK(blockingWait(mount_->release(handle_, user_)));
    auto read = kv_->createReadWriteTransaction();
    auto inode = blockingWait(Inode::load(*read, handle_.object.inode));
    ASSERT_OK(inode);
    ASSERT_TRUE(*inode);
    auto reopened = blockingWait(mount_->open(**inode, user_, O_RDONLY));
    ASSERT_OK(reopened);
    handle_ = reopened->handle;
    ASSERT_NO_FATAL_FAILURE(checkBytes(expected));
    ASSERT_OK(blockingWait(mount_->release(handle_, user_)));
    ASSERT_OK(mount_->stop());
    EXPECT_TRUE(mount_->remoteCleanupComplete());
    mount_.reset();
  }
};

TEST_F(TestEcRmwCompletion, BusyObserverFallsBackToReadOnlyQuery) { exercise(Mode::BusyOnce); }
TEST_F(TestEcRmwCompletion, LostCompletionCannotPublishData) { exercise(Mode::LoseCompletion); }
TEST_F(TestEcRmwCompletion, DifferentPlanCannotPublishData) { exercise(Mode::WrongCompletion); }
TEST_F(TestEcRmwCompletion, ReceivingAfterSubmitCannotRestartAnUpload) { exercise(Mode::RegressedCompletion); }
TEST_F(TestEcRmwCompletion, MissingPatchBlocksCannotPublishData) { exercise(Mode::WrongCoverage); }

class TestEcTruncateCompletion : public TestEcMountedTruncateRecovery {
 protected:
  using Mode = RmwActionTrace::Mode;

  static bool targetsCompletion(Mode mode) {
    return mode == Mode::LoseCompletion || mode == Mode::WrongCompletion || mode == Mode::WrongCoverage;
  }

  void arm(Mode mode) {
    std::lock_guard lock(controlFault_.mutex);
    controlFault_.rmwActions = RmwActionTrace{mode};
    controlFault_.rmwActions->delaySubmitReply = targetsCompletion(mode);
  }

  RmwActionTrace actions() {
    std::lock_guard lock(controlFault_.mutex);
    return *controlFault_.rmwActions;
  }

  void exercise(Mode mode, bool conflict = false) {
    metaConfig_.set_ec_truncate_completion_wait(true);
    ASSERT_NO_FATAL_FAILURE(startMount());
    const auto original = bytes(2 * kShardBytes + 7, 173);
    auto written = blockingWait(mount_->write(handle_, user_, 0,
        {reinterpret_cast<const uint8_t *>(original.data()), original.size()}));
    ASSERT_OK(written);
    ASSERT_EQ(*written, original.size());
    if (conflict) replyDrop_.mountedTruncate->arm(handle_.object, EcFileTruncateState::Published, 1);
    arm(mode);
    auto result = blockingWait(mount_->truncate(handle_, user_, kShardBytes + 7));
    const auto trace = actions();
    EXPECT_EQ(trace.queried, 0u);
    EXPECT_GE(trace.submitted, 1u);
    EXPECT_GE(trace.waited, 1u);
    EXPECT_LE(trace.waited, trace.submitted);
    EXPECT_EQ(trace.injected, mode == Mode::Observe ? 0u : 1u);
    const bool targeted = targetsCompletion(mode);
    EXPECT_EQ(trace.delayed, targeted ? 1u : 0u);
    if (targeted) {
      EXPECT_EQ(trace.submitted, 1u);
      EXPECT_EQ(trace.waited, 1u);
    }
    auto saved = journal();
    ASSERT_OK(saved);
    if (mode == Mode::Observe || mode == Mode::BusyOnce) {
      ASSERT_OK(result);
      EXPECT_EQ(*result, kShardBytes + 7);
      if (conflict) {
        const auto rpc = replyDrop_.mountedTruncate->snapshot();
        ASSERT_NO_FATAL_FAILURE(checkTrace(rpc, **saved));
        EXPECT_EQ(rpc.conflicts, 1u);
      }
      ASSERT_NO_FATAL_FAILURE(checkPublished(**saved, true));
      ASSERT_NO_FATAL_FAILURE(checkBytes(std::string_view(original).substr(0, kShardBytes + 7)));
      return;
    }
    ASSERT_ERROR(result, StorageCode::kEcSealOutcomeUnknown);
    EXPECT_EQ(trace.completed, 1u);
    const auto record = (*saved)->record();
    saved->reset();
    ASSERT_NO_FATAL_FAILURE(checkDebt());
    auto checkCatalog = [&](EcFileTruncateState expected) {
      auto raw = kv_->createReadWriteTransaction();
      EcFileTreeTxnBudget tx(*raw, EcFileTreeTxnBudget::Profile::Rmw);
      auto plan = blockingWait(EcFileTruncateCatalog::query(tx, record.intent.owner, handle_.object,
                                                           record.intent.operation));
      ASSERT_OK(plan);
      ASSERT_TRUE(*plan);
      EXPECT_EQ((**plan).state, expected);
      EXPECT_FALSE((**plan).publishedRoot);
    };
    ASSERT_NO_FATAL_FAILURE(checkCatalog(EcFileTruncateState::Planned));
    ASSERT_OK(blockingWait(mount_->release(handle_, user_)));
    ASSERT_NO_FATAL_FAILURE(checkCatalog(EcFileTruncateState::Aborted));
    auto query = request<QueryEcFileTruncateReq>();
    query.uuid = record.queryRequest;
    query.intent = record.intent;
    auto response = blockingWait(metaClient_->queryEcFileTruncate(query));
    ASSERT_OK(response);
    ASSERT_TRUE(response->progress.observed);
    EXPECT_TRUE(response->progress.observed->outputDrained);
    EXPECT_TRUE(response->progress.observed->sourceReleased);
    auto late = request<AdvanceEcFileTruncateReq>();
    late.uuid = record.advanceRequest;
    late.intent = record.intent;
    ASSERT_ERROR(blockingWait(metaClient_->advanceEcFileTruncate(late)), StatusCode::kTokenStale);
    auto read = kv_->createReadWriteTransaction();
    auto inode = blockingWait(Inode::load(*read, handle_.object.inode));
    ASSERT_OK(inode);
    ASSERT_TRUE(*inode);
    auto reopened = blockingWait(mount_->open(**inode, user_, O_RDONLY));
    ASSERT_OK(reopened);
    handle_ = reopened->handle;
    ASSERT_NO_FATAL_FAILURE(checkBytes(original));
  }
};

TEST_F(TestEcTruncateCompletion, PublishedConflictKeepsTheOriginalTail) { exercise(Mode::Observe, true); }
TEST_F(TestEcTruncateCompletion, BusyObserverKeepsTheOriginalTail) { exercise(Mode::BusyOnce); }
TEST_F(TestEcTruncateCompletion, LostCompletionFencesTheTail) { exercise(Mode::LoseCompletion); }
TEST_F(TestEcTruncateCompletion, DifferentPlanFencesTheTail) { exercise(Mode::WrongCompletion); }
TEST_F(TestEcTruncateCompletion, PatchBlocksCannotPublishATruncation) { exercise(Mode::WrongCoverage); }

TEST_F(TestEcTruncateCompletion, ExtendingAHoleDoesNotStartAWorker) {
  metaConfig_.set_ec_truncate_completion_wait(true);
  ASSERT_NO_FATAL_FAILURE(startMount());
  arm(Mode::Observe);
  auto result = blockingWait(mount_->truncate(handle_, user_, 257));
  ASSERT_OK(result);
  ASSERT_EQ(*result, 257u);
  const auto trace = actions();
  EXPECT_EQ(trace.queried + trace.submitted + trace.waited, 0u);
  auto saved = journal();
  ASSERT_OK(saved);
  ASSERT_NO_FATAL_FAILURE(checkPublished(**saved, false));
  ASSERT_NO_FATAL_FAILURE(checkBytes(std::string(257, '\0')));
}
