// Actual Mount-core -> Meta TCP -> private FDB/Storage integration. This does
// not mount a kernel FUSE filesystem; the hosted POSIX probe remains separate.
class TestEcMountedTruncateRecovery : public TestEcFileNativeWrite {
 protected:
  using Fault = detail::EcMountedTruncateFault;
  using Method = Fault::Method;
  bool enableMountedTruncateFault() const override { return true; }
  void verifyFailedTailRetirement(Fault::Schedule schedule);

  void TearDown() override {
    // All assertions use pre-cleanup snapshots. Ordinary stop may attempt the
    // original debt recovery; it must not be mistaken for the tested syscall.
    if (mount_) {
      const auto stopped = mount_->stop();
      EXPECT_TRUE(stopped) << (stopped ? "" : stopped.error().describe());
      mount_.reset();
    }
    if (rmw_) rmw_->stopAndJoin();
    rmw_.reset();
    state_.reset();
    TestEcFileNativeWrite::TearDown();
  }
  void startMount(std::chrono::seconds limit = std::chrono::seconds(120)) {
    ASSERT_EQ(::chmod(traces_.path().c_str(), 0700), 0);
    smallClient(rmwConfig_);
    rmw_ = std::make_shared<storage::client::EcRmwTransport>(rmwConfig_);
    ASSERT_OK(rmw_->start());
    ASSERT_NO_FATAL_FAILURE(attachState(true, limit));
    auto opened = blockingWait(mount_->create(PathAt(parent_, "mounted-file"), user_, O_RDWR, 0600, kShardBytes));
    ASSERT_OK(opened);
    handle_ = opened->handle;
    ASSERT_NE(replyDrop_.mountedTruncate, nullptr);
  }
  void attachState(bool create, std::chrono::seconds limit = std::chrono::seconds(120)) {
    auto state = hf3fs::fuse::EcFileMountState::open(
        {std::filesystem::path(traces_.path().string()) / "mount", "mounted-truncate", create, 8, metaClientId_.uuid});
    ASSERT_OK(state);
    state_ = *state;
    hf3fs::fuse::EcFileMount::Dependencies dependencies;
    dependencies.meta = std::shared_ptr<meta::client::MetaClient>(metaClient_.get(), [](auto *) {});
    dependencies.storage = storageClient_;
    dependencies.mgmtd = mgmtd_;
    dependencies.rmw = rmw_;
    auto mount = hf3fs::fuse::EcFileMount::start(state_, std::move(dependencies), user_.token, limit,
                                                storage::client::EcRequestControl::TransportPolicy::TcpOnly,
                                                false, waitRmwCompletion_, false, readWindow_);
    ASSERT_OK(mount);
    mount_ = *mount;
  }
  Result<std::unique_ptr<hf3fs::client::ec::EcTruncateJournal>> journal() {
    CHECK_RESULT(dirs, state_->sessions());
    std::optional<std::filesystem::path> found;
    for (const auto &dir : dirs) {
      for (const auto &entry : std::filesystem::directory_iterator(dir)) {
        if (!entry.path().filename().string().starts_with("truncate-")) continue;
        if (found) return makeError(StatusCode::kTokenDuplicated, "more than one truncate identity");
        found = entry.path();
      }
    }
    if (!found) return makeError(MetaCode::kNotFound);
    return hf3fs::client::ec::EcTruncateJournal::resume(*found);
  }
  void checkTrace(const Fault::Snapshot &trace, const hf3fs::client::ec::EcTruncateJournal &j) {
    ASSERT_TRUE(trace.intent);
    ASSERT_FALSE(trace.changed);
    ASSERT_FALSE(trace.overflow);
    ASSERT_EQ(trace.setupErrors, 0u);
    EXPECT_EQ(trace.injections, trace.competingCommits);
    EXPECT_EQ(trace.injections, trace.originalCommits);
    EXPECT_EQ(trace.injections, trace.conflicts);
    EXPECT_EQ(serde::serialize(*trace.intent), serde::serialize(j.record().intent));
    const std::array requests{j.record().queryRequest, j.record().beginRequest,
                              j.record().advanceRequest, j.record().closeRequest};
    for (size_t m = 0; m < requests.size(); ++m)
      if (!trace.requests[m].is_nil()) EXPECT_EQ(trace.requests[m], requests[m]);
    ASSERT_GT(trace.count, 0u);
    EXPECT_EQ(trace.events[0].method, Method::Query);
    for (size_t n = 0; n < trace.count; ++n) {
      EXPECT_TRUE(trace.events[n].finished);
      // Each retry must issue its real Query before any further mutation.
      if (trace.events[n].status == TransactionCode::kConflict && n + 1 < trace.count)
        EXPECT_EQ(trace.events[n + 1].method, Method::Query);
    }
    EXPECT_FALSE(j.poisoned());
    EXPECT_GE(j.remainingStates(), 8u);
    RecordProperty("injected_real_fdb_conflicts", std::to_string(trace.conflicts));
    RecordProperty("truncate_rpc_frames", std::to_string(trace.count));
    RecordProperty("remaining_journal_states", std::to_string(j.remainingStates()));
  }
  static size_t calls(const Fault::Snapshot &trace, Method method) {
    size_t count = 0;
    for (size_t n = 0; n < trace.count; ++n) count += trace.events[n].method == method;
    return count;
  }
  void checkDebt() {
    auto dirs = state_->sessions();
    ASSERT_OK(dirs);
    ASSERT_EQ(dirs->size(), 1u);
    auto operations = state_->operations(dirs->front());
    ASSERT_OK(operations);
    ASSERT_EQ(operations->size(), 1u);
    EXPECT_TRUE(operations->front().name.starts_with("truncate-"));
    const std::array<uint8_t, 1> byte{17};
    auto blocked = blockingWait(mount_->write(handle_, user_, 0, byte));
    ASSERT_ERROR(blocked, StorageClientCode::kResourceBusy);
  }
  void checkPublished(const hf3fs::client::ec::EcTruncateJournal &j, bool tail) {
    ASSERT_TRUE(j.latest());
    ASSERT_TRUE(j.latest()->progress);
    ASSERT_TRUE(j.latest()->progress->observed);
    const auto &observed = *j.latest()->progress->observed;
    EXPECT_EQ(observed.state, EcFileTruncateState::Published);
    EXPECT_TRUE(observed.outputDrained);
    EXPECT_TRUE(observed.sourceReleased);
    auto raw = kv_->createReadWriteTransaction();
    EcFileTreeTxnBudget tx(*raw, EcFileTreeTxnBudget::Profile::Rmw);
    auto actual = blockingWait(EcFileTruncateCatalog::query(tx, j.record().intent.owner,
                                                          j.record().intent.object, j.record().intent.operation));
    ASSERT_OK(actual);
    ASSERT_TRUE(*actual);
    EXPECT_EQ(serde::serialize((**actual).intent), serde::serialize(j.record().intent));
    EXPECT_EQ((**actual).state, EcFileTruncateState::Published);
    ASSERT_TRUE((**actual).publishedRoot);
    EXPECT_EQ((**actual).publishedRoot->sequence, (**actual).fencedRoot.sequence + 1);
    EXPECT_EQ((**actual).tail.has_value(), tail);
    if (tail) {
      auto execution = blockingWait(EcFileExecutionCatalog::get(tx, j.record().intent.owner,
                                                               j.record().intent.object, j.record().intent.child));
      ASSERT_OK(execution);
      EXPECT_EQ(execution->record.state, EcFileExecutionState::Published);
      ASSERT_TRUE(execution->record.allocations);
      EXPECT_EQ(execution->record.allocations->size(), 12u);
      ASSERT_TRUE(execution->record.drain);
      for (size_t n = 0; n < execution->record.drain->identity.endpoints.count; ++n)
        EXPECT_TRUE(ecTerminalAt(*execution->record.drain, n));
    }
  }
  void checkBytes(std::string_view expected) {
    auto read = blockingWait(mount_->read(handle_, user_, 0, expected.size(), false));
    ASSERT_OK(read);
    EXPECT_EQ(read->length, expected.size());
    EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(read->data.bytes().data()), read->data.size()), expected);
  }
  bool waitRmwCompletion_ = false;
  unsigned readWindow_ = 1;
  net::Client::Config rmwConfig_;
  std::shared_ptr<storage::client::EcRmwTransport> rmw_;
  std::shared_ptr<hf3fs::fuse::EcFileMountState> state_;
  std::shared_ptr<hf3fs::fuse::EcFileMount> mount_;
  hf3fs::fuse::EcMountHandle handle_;
};

class TestEcMountedTruncateScheduling : public TestEcMountedTruncateRecovery {
 protected:
  using Mode = hf3fs::fuse::EcFileMount::AdmissionMode;
  using Handle = hf3fs::fuse::EcMountHandle;

  void twoFiles() {
    ASSERT_NO_FATAL_FAILURE(startMount());
    auto peer = blockingWait(mount_->create(PathAt(parent_, "other-file"), user_, O_RDWR, 0600, kShardBytes));
    ASSERT_OK(peer);
    other_ = peer->handle;
    ASSERT_NE(other_.object.inode, handle_.object.inode);
    ASSERT_NE(other_.session, handle_.session);
    const auto fill = [&](const Handle &file, const std::string &payload) {
      auto written = blockingWait(mount_->write(
          file, user_, 0, std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(payload.data()), payload.size())));
      ASSERT_OK(written);
      ASSERT_EQ(*written, payload.size());
    };
    ASSERT_NO_FATAL_FAILURE(fill(handle_, firstBytes_));
    ASSERT_NO_FATAL_FAILURE(fill(other_, otherBytes_));
  }

  void verifyOriginalsAfterStop() {
    ASSERT_TRUE(mount_->remoteCleanupComplete());
    auto live = state_->sessions();
    ASSERT_OK(live);
    ASSERT_TRUE(live->empty());
    mount_.reset();
    state_.reset();
    ASSERT_NO_FATAL_FAILURE(attachState(false));
    ASSERT_OK(blockingWait(mount_->recoverState()));
    const auto verify = [&](const Handle &old, const std::string &payload) {
      auto txn = kv_->createReadWriteTransaction();
      auto inode = blockingWait(Inode::load(*txn, old.object.inode));
      ASSERT_OK(inode);
      ASSERT_TRUE(*inode);
      auto opened = blockingWait(mount_->open(**inode, user_, O_RDONLY));
      ASSERT_OK(opened);
      ASSERT_EQ(opened->handle.object, old.object);
      ASSERT_NE(opened->handle.session, old.session);
      {
        auto read = blockingWait(mount_->read(opened->handle, user_, 0, payload.size() + 1, false));
        ASSERT_OK(read);
        ASSERT_EQ(read->length, payload.size());
        EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(read->data.bytes().data()), read->data.size()),
                  payload);
      }
      ASSERT_OK(blockingWait(mount_->release(opened->handle, user_)));
    };
    ASSERT_NO_FATAL_FAILURE(verify(handle_, firstBytes_));
    ASSERT_NO_FATAL_FAILURE(verify(other_, otherBytes_));
  }

  void stopAtConflict(EcFileTruncateState fault) {
    using namespace std::chrono_literals;
    ASSERT_NO_FATAL_FAILURE(twoFiles());
    auto trace = replyDrop_.mountedTruncate;
    trace->arm(handle_.object, fault, 1);
    auto gate = trace->holdNextConflict();
    auto blocked = gate->competingCommitted.get_future();
    std::future<status_code_t> reader;
    // Release the service before joining the waiting reader on failure.
    auto releaseGate = folly::makeGuard([&] { gate->proceed.post(); });
    auto accepted = mount_->truncate(handle_, user_, 0);
    ASSERT_EQ(blocked.wait_for(10s), std::future_status::ready);
    auto selected = trace->snapshot();
    ASSERT_EQ(selected.competingCommits, 1u);
    ASSERT_EQ(selected.originalCommits, 0u);
    ASSERT_TRUE(selected.intent);
    ASSERT_EQ(selected.intent->session, handle_.session);
    ASSERT_EQ(selected.intent->object, handle_.object);
    ASSERT_ERROR(blockingWait(mount_->read(other_, user_, 0, 1, false)), StorageClientCode::kResourceBusy);

    // The waiter can observe Busy only when the mount stops accepting
    // work. The fixture's admission timeout is 120 s, the gate stays shut.
    reader = std::async(std::launch::async, [&]() -> status_code_t {
      auto read = blockingWait(mount_->read(other_, user_, 0, 1, false, Mode::Wait));
      return read ? StatusCode::kOK : read.error().code();
    });
    ASSERT_TRUE(hf3fs::fuse::EcTruncateShutdownTestAccess::beginWithReader(*mount_));
    ASSERT_EQ(reader.wait_for(2s), std::future_status::ready);
    ASSERT_EQ(reader.get(), StorageClientCode::kResourceBusy);
    ASSERT_TRUE(hf3fs::fuse::EcTruncateShutdownTestAccess::retainsJob(*mount_));
    ASSERT_EQ(trace->snapshot().originalCommits, 0u);
    releaseGate.dismiss();
    gate->proceed.post();
    auto result = blockingWait(std::move(accepted));
    ASSERT_OK(mount_->stop());
    const auto done = trace->snapshot();
    ASSERT_FALSE(done.changed || done.overflow);
    ASSERT_TRUE(done.intent);
    ASSERT_EQ(done.setupErrors, 0u);
    ASSERT_EQ(done.injections, 1u);
    ASSERT_EQ(done.originalCommits, 1u);
    ASSERT_EQ(done.conflicts, 1u);
    for (size_t i = 0; i != done.count; ++i) ASSERT_TRUE(done.events[i].finished);
    const bool planned = fault == EcFileTruncateState::Published;
    ASSERT_GE(done.count, planned ? 3u : 2u);
    EXPECT_EQ(done.events[0].method, Method::Query);
    EXPECT_EQ(done.events[1].method, Method::Begin);
    EXPECT_EQ(done.events[planned ? 2 : 1].method, planned ? Method::Advance : Method::Begin);
    EXPECT_EQ(done.events[planned ? 2 : 1].status, TransactionCode::kConflict);
    // Retirement must query the original journal and close any accepted
    // plan. It must never begin a new attempt or advance the plan again.
    EXPECT_GE(calls(done, Method::Query), 2u);
    EXPECT_EQ(calls(done, Method::Begin), 1u);
    EXPECT_EQ(calls(done, Method::Advance), planned ? 1u : 0u);
    EXPECT_EQ(calls(done, Method::Close), planned ? 1u : 0u);
    EXPECT_FALSE(result);
    if (!result) EXPECT_EQ(result.error().code(), TransactionCode::kConflict);
    if (planned) {
      auto late = request<AdvanceEcFileTruncateReq>();
      late.intent = *done.intent;
      late.uuid = done.requests[static_cast<size_t>(Method::Advance)];
      ASSERT_ERROR(blockingWait(metaClient_->advanceEcFileTruncate(late)), StatusCode::kTokenStale);
      auto query = request<QueryEcFileTruncateReq>();
      query.intent = *done.intent;
      query.uuid = done.requests[static_cast<size_t>(Method::Query)];
      auto latest = blockingWait(metaClient_->queryEcFileTruncate(query));
      ASSERT_OK(latest);
      ASSERT_TRUE(latest->progress.observed);
      EXPECT_EQ(latest->progress.observed->state, EcFileTruncateState::Aborted);
      EXPECT_TRUE(latest->progress.observed->outputDrained && latest->progress.observed->sourceReleased);
    } else {
      auto late = request<BeginEcFileTruncateReq>();
      late.intent = *done.intent;
      late.uuid = done.requests[static_cast<size_t>(Method::Begin)];
      ASSERT_ERROR(blockingWait(metaClient_->beginEcFileTruncate(late)), StatusCode::kTokenStale);
    }
    ASSERT_NO_FATAL_FAILURE(verifyOriginalsAfterStop());
  }

  Handle other_;
  std::string firstBytes_ = bytes(257, 113);
  std::string otherBytes_ = bytes(513, 127);
};

TEST_F(TestEcMountedTruncateScheduling, ShutdownJoinsButNeverRetriesConflictingBegin) {
  ASSERT_NO_FATAL_FAILURE(stopAtConflict(EcFileTruncateState::Planned));
}

TEST_F(TestEcMountedTruncateScheduling, ShutdownRetiresAcceptedPlanAfterConflictingPublish) {
  ASSERT_NO_FATAL_FAILURE(stopAtConflict(EcFileTruncateState::Published));
}

TEST_F(TestEcMountedTruncateRecovery, BeginConflictReplaysOriginalIntent) {
  ASSERT_NO_FATAL_FAILURE(startMount());
  replyDrop_.mountedTruncate->arm(handle_.object, EcFileTruncateState::Planned, 1);
  auto result = blockingWait(mount_->truncate(handle_, user_, 257));
  ASSERT_OK(result);
  EXPECT_EQ(*result, 257u);
  const auto trace = replyDrop_.mountedTruncate->snapshot();
  auto saved = journal();
  ASSERT_OK(saved);
  ASSERT_NO_FATAL_FAILURE(checkTrace(trace, **saved));
  EXPECT_EQ(trace.conflicts, 1u);
  EXPECT_EQ(calls(trace, Method::Begin), 2u);
  ASSERT_GE(trace.count, 4u);
  EXPECT_EQ(trace.events[1].method, Method::Begin);
  EXPECT_EQ(trace.events[1].status, TransactionCode::kConflict);
  EXPECT_EQ(trace.events[2].method, Method::Query);
  EXPECT_EQ(trace.events[3].method, Method::Begin);
  ASSERT_NO_FATAL_FAILURE(checkPublished(**saved, false));
  ASSERT_NO_FATAL_FAILURE(checkBytes(std::string(257, '\0')));
}

TEST_F(TestEcMountedTruncateRecovery, PublishedConflictAfterDataTailReplaysOriginalIntent) {
  ASSERT_NO_FATAL_FAILURE(startMount());
  const auto original = bytes(2 * kShardBytes + 7, 109);
  auto written = blockingWait(mount_->write(handle_, user_, 0,
      std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(original.data()), original.size())));
  ASSERT_OK(written);
  ASSERT_EQ(*written, original.size());
  replyDrop_.mountedTruncate->arm(handle_.object, EcFileTruncateState::Published, 1);
  auto result = blockingWait(mount_->truncate(handle_, user_, kShardBytes + 7));
  ASSERT_OK(result);
  const auto trace = replyDrop_.mountedTruncate->snapshot();
  auto saved = journal();
  ASSERT_OK(saved);
  ASSERT_NO_FATAL_FAILURE(checkTrace(trace, **saved));
  EXPECT_EQ(trace.conflicts, 1u);
  EXPECT_GE(calls(trace, Method::Advance), 2u);
  // The selected Published set is reached only after the real worker has
  // computed/written/sealed all twelve targets and the verifier has read them.
  ASSERT_NO_FATAL_FAILURE(checkPublished(**saved, true));
  ASSERT_NO_FATAL_FAILURE(checkBytes(std::string_view(original).substr(0, kShardBytes + 7)));
}

TEST_F(TestEcMountedTruncateRecovery, DrainedTailCannotPublishDuringFailedTruncateRetirement) {
  ASSERT_NO_FATAL_FAILURE(verifyFailedTailRetirement(Fault::Schedule::SelectedState));
}

TEST_F(TestEcMountedTruncateRecovery, IssuanceAndPublicationConflictsShareTheRetirementBudget) {
  ASSERT_NO_FATAL_FAILURE(verifyFailedTailRetirement(Fault::Schedule::IssuanceThenPublication));
}

void TestEcMountedTruncateRecovery::verifyFailedTailRetirement(Fault::Schedule schedule) {
  ASSERT_NO_FATAL_FAILURE(startMount());
  const auto original = bytes(2 * kShardBytes + 7, 113);
  auto written = blockingWait(mount_->write(handle_, user_, 0,
      std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(original.data()), original.size())));
  ASSERT_OK(written);
  ASSERT_EQ(*written, original.size());
  {
    // A new Advance can race the worker's Bind on the issuance records.
    // Return the real Queued reply after completion so this race cannot
    // consume one of the eight selected conflicts.
    std::lock_guard lock(controlFault_.mutex);
    controlFault_.rmwActions = RmwActionTrace{RmwActionTrace::Mode::Observe};
    controlFault_.rmwActions->delaySubmitReply = true;
  }
  replyDrop_.mountedTruncate->arm(handle_.object, EcFileTruncateState::Published, 8,
                                  std::chrono::milliseconds{0}, schedule);
  auto result = blockingWait(mount_->truncate(handle_, user_, kShardBytes + 7));
  ASSERT_ERROR(result, TransactionCode::kConflict);
  const auto trace = replyDrop_.mountedTruncate->snapshot();
  auto saved = journal();
  ASSERT_OK(saved);
  ASSERT_NO_FATAL_FAILURE(checkTrace(trace, **saved));
  ASSERT_EQ(trace.conflicts, 8u);
  {
    std::lock_guard lock(controlFault_.mutex);
    ASSERT_TRUE(controlFault_.rmwActions);
    EXPECT_EQ(controlFault_.rmwActions->delayed, 1u);
    EXPECT_EQ(controlFault_.rmwActions->injected, 0u);
  }
  size_t conflicts = 0;
  for (size_t i = 0; i < trace.count; ++i) {
    if (trace.events[i].status != TransactionCode::kConflict) continue;
    EXPECT_EQ(trace.events[i].method, Method::Advance);
    ++conflicts;
  }
  EXPECT_EQ(conflicts, 8u);
  ASSERT_GE(trace.count, 3u);
  EXPECT_EQ(trace.events[2].method, Method::Advance);
  const bool issuanceFirst = schedule == Fault::Schedule::IssuanceThenPublication;
  EXPECT_EQ(trace.events[2].status, issuanceFirst ? TransactionCode::kConflict : StatusCode::kOK);
  EXPECT_EQ(trace.events[trace.count - 1].status, TransactionCode::kConflict);
  // Every attempt still polls before advancing. The persistent log has
  // two boundaries per attempt, four states for the initial missing
  // Query, Begin intent, accepted plan and first Advance intent, and at
  // most two additional changes (outputDrained and sourceReleased).
  ASSERT_TRUE((*saved)->latest());
  const auto &last = *(*saved)->latest();
  ASSERT_TRUE(last.progress && last.progress->observed);
  ASSERT_TRUE(last.progress->observed->tailRequired);
  ASSERT_EQ(last.progress->observed->state, EcFileTruncateState::Planned);
  ASSERT_TRUE(last.localComplete);
  ASSERT_EQ(last.errorCode, TransactionCode::kConflict);
  const uint64_t attempts = last.attempt + 1;
  ASSERT_GE(attempts, 8u);
  EXPECT_EQ(calls(trace, Method::Query), attempts);
  EXPECT_EQ(calls(trace, Method::Begin), 1u);
  EXPECT_EQ(calls(trace, Method::Advance), attempts);
  EXPECT_EQ(calls(trace, Method::Close), 0u);
  EXPECT_GE(last.sequence + 1, 2 * attempts + 4);
  EXPECT_LE(last.sequence + 1, 2 * attempts + 6);
  RecordProperty("truncate_attempts", std::to_string(attempts));
  RecordProperty("truncate_persisted_states", std::to_string(last.sequence + 1));
  const auto record = (*saved)->record();
  saved->reset();
  auto verify = [&](EcFileTruncateState state, EcFileExecutionState executionState) {
    auto raw = kv_->createReadWriteTransaction();
    EcFileTreeTxnBudget tx(*raw, EcFileTreeTxnBudget::Profile::Rmw);
    auto plan = blockingWait(EcFileTruncateCatalog::query(tx, record.intent.owner, handle_.object,
                                                         record.intent.operation));
    ASSERT_OK(plan);
    ASSERT_TRUE(*plan);
    EXPECT_EQ((**plan).state, state);
    EXPECT_FALSE((**plan).publishedRoot);
    auto exec = blockingWait(EcFileExecutionCatalog::get(tx, record.intent.owner, handle_.object, record.intent.child));
    ASSERT_OK(exec);
    EXPECT_EQ(exec->record.state, executionState);
    ASSERT_TRUE(exec->record.allocations);
    EXPECT_EQ(exec->record.allocations->size(), 12u);
    ASSERT_TRUE(exec->record.drain);
    for (size_t n = 0; n < exec->record.drain->identity.endpoints.count; ++n)
      EXPECT_TRUE(ecTerminalAt(*exec->record.drain, n));
  };
  ASSERT_NO_FATAL_FAILURE(verify(EcFileTruncateState::Planned, EcFileExecutionState::Drained));
  ASSERT_OK(blockingWait(mount_->release(handle_, user_)));
  auto final = replyDrop_.mountedTruncate->snapshot();
  EXPECT_EQ(calls(final, Method::Begin), calls(trace, Method::Begin));
  EXPECT_EQ(calls(final, Method::Advance), calls(trace, Method::Advance));
  EXPECT_EQ(calls(final, Method::Close), 1u);
  EXPECT_FALSE(final.changed);
  EXPECT_FALSE(final.overflow);
  ASSERT_NO_FATAL_FAILURE(verify(EcFileTruncateState::Aborted, EcFileExecutionState::Aborted));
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

TEST_F(TestEcMountedTruncateRecovery, EightConflictsKeepDebtAndRecoveryCapacity) {
  ASSERT_NO_FATAL_FAILURE(startMount());
  replyDrop_.mountedTruncate->arm(handle_.object, EcFileTruncateState::Planned, 8);
  auto result = blockingWait(mount_->truncate(handle_, user_, 257));
  ASSERT_ERROR(result, TransactionCode::kConflict);
  const auto trace = replyDrop_.mountedTruncate->snapshot();
  auto saved = journal();
  ASSERT_OK(saved);
  ASSERT_NO_FATAL_FAILURE(checkTrace(trace, **saved));
  EXPECT_EQ(trace.conflicts, 8u);
  EXPECT_EQ(calls(trace, Method::Query), 8u);
  EXPECT_EQ(calls(trace, Method::Begin), 8u);
  EXPECT_EQ(calls(trace, Method::Advance), 0u);
  EXPECT_EQ(calls(trace, Method::Close), 0u);
  ASSERT_TRUE((*saved)->latest());
  EXPECT_EQ((*saved)->latest()->sequence + 1, 32u);  // Four actual appends per failed Begin attempt.
  saved->reset();
  ASSERT_NO_FATAL_FAILURE(checkDebt());
  EXPECT_EQ(replyDrop_.mountedTruncate->snapshot().count, trace.count);
  for (unsigned i = 0; i < 8; ++i) {
    ASSERT_ERROR(blockingWait(mount_->flush(handle_, user_)), StorageClientCode::kResourceBusy);
    auto retained = journal();
    ASSERT_OK(retained);
    ASSERT_TRUE((*retained)->latest());
    EXPECT_FALSE((*retained)->latest()->localComplete);
    EXPECT_EQ((*retained)->latest()->sequence + 1, 33u);
  }
  auto retries = replyDrop_.mountedTruncate->snapshot();
  ASSERT_FALSE(retries.overflow);
  EXPECT_FALSE(retries.changed);
  EXPECT_EQ(calls(retries, Method::Query), 16u);
  EXPECT_EQ(calls(retries, Method::Begin), 8u);
  EXPECT_EQ(calls(retries, Method::Advance), 0u);
  EXPECT_EQ(calls(retries, Method::Close), 0u);
  ASSERT_OK(blockingWait(mount_->release(handle_, user_)));
  auto active = state_->sessions();
  ASSERT_OK(active);
  EXPECT_TRUE(active->empty());
}

TEST_F(TestEcMountedTruncateRecovery, FixedDeadlineStopsConflictRecovery) {
  ASSERT_NO_FATAL_FAILURE(startMount(std::chrono::seconds(1)));
  // Delay a selected real committing transaction beyond the original Mount
  // deadline. This wait tests time, not a probabilistic scheduling race.
  replyDrop_.mountedTruncate->arm(handle_.object, EcFileTruncateState::Planned, 1, std::chrono::milliseconds(1500));
  auto result = blockingWait(mount_->truncate(handle_, user_, 257));
  ASSERT_ERROR(result, StorageClientCode::kTimeout);
  const auto trace = replyDrop_.mountedTruncate->snapshot();
  auto saved = journal();
  ASSERT_OK(saved);
  ASSERT_NO_FATAL_FAILURE(checkTrace(trace, **saved));
  EXPECT_EQ(trace.conflicts, 1u);
  EXPECT_EQ(calls(trace, Method::Query), 1u);
  EXPECT_EQ(calls(trace, Method::Begin), 1u);
  EXPECT_EQ(calls(trace, Method::Advance), 0u);
  saved->reset();
  ASSERT_NO_FATAL_FAILURE(checkDebt());
}

TEST_F(TestEcMountedTruncateRecovery, FailedTruncatingOpenFencesLateBeginWithoutChangingBytes) {
  ASSERT_NO_FATAL_FAILURE(startMount());
  const auto original = bytes(2 * kShardBytes + 7, 71);
  auto written = blockingWait(mount_->write(handle_, user_, 0,
      std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(original.data()), original.size())));
  ASSERT_OK(written);
  ASSERT_EQ(*written, original.size());
  auto txn = kv_->createReadWriteTransaction();
  auto inode = blockingWait(Inode::load(*txn, handle_.object.inode));
  ASSERT_OK(inode);
  ASSERT_TRUE(*inode);
  auto before = state_->sessions();
  ASSERT_OK(before);
  ASSERT_EQ(before->size(), 1u);
  replyDrop_.mountedTruncate->arm(handle_.object, EcFileTruncateState::Planned, 8);
  auto failed = blockingWait(mount_->open(**inode, user_, O_WRONLY | O_TRUNC));
  ASSERT_ERROR(failed, TransactionCode::kConflict);
  const auto trace = replyDrop_.mountedTruncate->snapshot();
  ASSERT_TRUE(trace.intent);
  EXPECT_FALSE(trace.changed);
  EXPECT_FALSE(trace.overflow);
  EXPECT_EQ(trace.conflicts, 8u);
  EXPECT_EQ(calls(trace, Method::Begin), 8u);
  EXPECT_EQ(calls(trace, Method::Advance), 0u);
  EXPECT_EQ(calls(trace, Method::Close), 0u);
  EXPECT_EQ(trace.intent->length, 0u);
  EXPECT_NE(trace.intent->session, handle_.session);
  auto after = state_->sessions();
  ASSERT_OK(after);
  ASSERT_EQ(*before, *after);
  auto late = request<BeginEcFileTruncateReq>();
  late.intent = *trace.intent;
  late.uuid = trace.requests[static_cast<size_t>(Method::Begin)];
  ASSERT_ERROR(blockingWait(metaClient_->beginEcFileTruncate(late)), StatusCode::kTokenStale);
  ASSERT_NO_FATAL_FAILURE(checkBytes(original));
  ASSERT_OK(blockingWait(mount_->release(handle_, user_)));
  ASSERT_OK(mount_->stop());
  ASSERT_TRUE(mount_->remoteCleanupComplete());
  mount_.reset();
  state_.reset();
  ASSERT_NO_FATAL_FAILURE(attachState(false));
  ASSERT_OK(blockingWait(mount_->recoverState()));
  auto reopened = blockingWait(mount_->open(**inode, user_, O_RDONLY));
  ASSERT_OK(reopened);
  handle_ = reopened->handle;
  ASSERT_NO_FATAL_FAILURE(checkBytes(original));
}

TEST_F(TestEcMountedTruncateRecovery, LostCommittedBeginReplyIsNotRetried) {
  ASSERT_NO_FATAL_FAILURE(startMount());
  const auto original = bytes(2 * kShardBytes + 7, 107);
  auto written = blockingWait(mount_->write(handle_, user_, 0,
      std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(original.data()), original.size())));
  ASSERT_OK(written);
  ASSERT_EQ(*written, original.size());
  replyDrop_.mountedTruncate->arm(handle_.object, EcFileTruncateState::Planned, 0);
  {
    std::lock_guard lock(replyDrop_.mutex);
    replyDrop_.mountedDropBegin = true;
  }
  auto result = blockingWait(mount_->truncate(handle_, user_, 257));
  ASSERT_FALSE(result);
  EXPECT_NE(result.error().code(), TransactionCode::kConflict);
  const auto trace = replyDrop_.mountedTruncate->snapshot();
  auto saved = journal();
  ASSERT_OK(saved);
  ASSERT_NO_FATAL_FAILURE(checkTrace(trace, **saved));
  EXPECT_EQ(trace.conflicts, 0u);
  EXPECT_EQ(calls(trace, Method::Query), 1u);
  EXPECT_EQ(calls(trace, Method::Begin), 1u);
  EXPECT_EQ(calls(trace, Method::Advance), 0u);
  EXPECT_EQ(calls(trace, Method::Close), 0u);
  {
    std::unique_lock lock(replyDrop_.mutex);
    ASSERT_TRUE(replyDrop_.mountedChanged.wait_for(lock, std::chrono::seconds(5),
                                                  [&] { return replyDrop_.mountedShutdownFinished; }));
    EXPECT_EQ(replyDrop_.mountedBeginDrops, 1u);
    EXPECT_EQ(replyDrop_.mountedShutdownResult, 0);
  }
  auto raw = kv_->createReadWriteTransaction();
  EcFileTreeTxnBudget tx(*raw, EcFileTreeTxnBudget::Profile::Rmw);
  auto persisted = blockingWait(EcFileTruncateCatalog::query(tx, (*saved)->record().intent.owner,
                                                           handle_.object, (*saved)->record().intent.operation));
  ASSERT_OK(persisted);
  ASSERT_TRUE(*persisted);
  EXPECT_EQ((**persisted).state, EcFileTruncateState::Planned);
  EXPECT_EQ(serde::serialize((**persisted).intent), serde::serialize((*saved)->record().intent));
  const auto record = (*saved)->record();
  saved->reset();
  ASSERT_NO_FATAL_FAILURE(checkDebt());
  ASSERT_OK(blockingWait(mount_->release(handle_, user_)));
  const auto retired = replyDrop_.mountedTruncate->snapshot();
  EXPECT_FALSE(retired.changed);
  EXPECT_FALSE(retired.overflow);
  EXPECT_EQ(calls(retired, Method::Begin), 1u);
  EXPECT_EQ(calls(retired, Method::Advance), 0u);
  EXPECT_EQ(calls(retired, Method::Close), 1u);
  auto delayed = request<AdvanceEcFileTruncateReq>();
  delayed.intent = record.intent;
  delayed.uuid = record.advanceRequest;
  ASSERT_ERROR(blockingWait(metaClient_->advanceEcFileTruncate(delayed)), StatusCode::kTokenStale);
  auto query = request<QueryEcFileTruncateReq>();
  query.intent = record.intent;
  query.uuid = record.queryRequest;
  auto final = blockingWait(metaClient_->queryEcFileTruncate(query));
  ASSERT_OK(final);
  ASSERT_TRUE(final->progress.observed);
  EXPECT_EQ(final->progress.observed->state, EcFileTruncateState::Aborted);
  EXPECT_TRUE(final->progress.observed->outputDrained);
  EXPECT_TRUE(final->progress.observed->sourceReleased);
  auto fresh = kv_->createReadWriteTransaction();
  auto inode = blockingWait(Inode::load(*fresh, handle_.object.inode));
  ASSERT_OK(inode);
  ASSERT_TRUE(*inode);
  auto reopened = blockingWait(mount_->open(**inode, user_, O_RDONLY));
  ASSERT_OK(reopened);
  handle_ = reopened->handle;
  ASSERT_NO_FATAL_FAILURE(checkBytes(original));
}
