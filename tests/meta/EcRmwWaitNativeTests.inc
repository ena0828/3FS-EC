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
