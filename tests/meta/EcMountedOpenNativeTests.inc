// Reuse the real mount worker, Meta TCP and FDB fixture. The second test
// prepares two precise pre-restart journal states without simulating a reply.
class TestEcMountedOpenRecovery : public TestEcMountedTruncateRecovery {};

TEST_F(TestEcMountedOpenRecovery, RejectedCreatesReleaseQuotaBeforePermissionsReturn) {
  expectedWork_ = ExpectedWork::Session;
  ASSERT_NO_FATAL_FAILURE(startMount());
  ASSERT_OK(blockingWait(mount_->release(handle_, user_)));
  auto invalid = blockingWait(mount_->create(PathAt(parent_, "invalid"), user_, O_WRONLY, 0600, 0));
  ASSERT_ERROR(invalid, StatusCode::kInvalidArg);
  auto unused = state_->sessions();
  ASSERT_OK(unused);
  ASSERT_TRUE(unused->empty());
  const EcObjectRef directory{parent_, Uuid::zero()};
  ASSERT_NO_FATAL_FAILURE(alterInode(directory, [](Inode &d) { d.acl.perm = Permission{0555}; }));
  const auto path = PathAt(parent_, "never-created");
  // The fixture only has eight active slots. Denials must not consume them.
  for (unsigned i = 0; i < 12; ++i) {
    ASSERT_ERROR(blockingWait(mount_->create(path, user_, O_WRONLY, 0600, kShardBytes)), MetaCode::kNoPermission);
    auto active = state_->sessions();
    ASSERT_OK(active);
    ASSERT_TRUE(active->empty());
  }
  ASSERT_OK(mount_->stop());
  EXPECT_TRUE(mount_->remoteCleanupComplete());
  mount_.reset();
  state_.reset();
  ASSERT_NO_FATAL_FAILURE(alterInode(directory, [](Inode &d) { d.acl.perm = Permission{0777}; }));
  ASSERT_NO_FATAL_FAILURE(attachState(false));
  ASSERT_OK(blockingWait(mount_->recoverState()));
  auto tx = kv_->createReadWriteTransaction();
  auto entry = blockingWait(DirEntry::load(*tx, parent_, "never-created"));
  ASSERT_OK(entry);
  ASSERT_FALSE(*entry);
  auto fresh = blockingWait(mount_->create(path, user_, O_WRONLY, 0600, kShardBytes));
  ASSERT_OK(fresh);
  ASSERT_OK(blockingWait(mount_->release(fresh->handle, user_)));
}

TEST_F(TestEcMountedOpenRecovery, RestartResolvesBothSidesOfTheOpenCommitBoundary) {
  expectedWork_ = ExpectedWork::Session;
  ASSERT_NO_FATAL_FAILURE(startMount());
  ASSERT_OK(blockingWait(mount_->release(handle_, user_)));
  ASSERT_OK(mount_->stop());
  mount_.reset();
  auto makeRequest = [&](const char *name) {
    auto req = request<OpenEcFileSessionReq>();
    req.createNew = true;
    req.path = PathAt(parent_, name);
    req.shardBytes = kShardBytes;
    req.session = Uuid::random();
    req.rights = kEcSessionWrite;
    return req;
  };
  auto persist = [&](const OpenEcFileSessionReq &req) {
    hf3fs::fuse::EcMountOpenRecord r;
    r.flags = O_WRONLY;
    r.request = req;
    r.request.user.token.clear();
    return state_->reserveSession(std::string_view(serde::serialize(r)));
  };
  auto unissued = makeRequest("unissued");
  auto first = persist(unissued);
  ASSERT_OK(first);
  auto committed = makeRequest("committed");
  auto second = persist(committed);
  ASSERT_OK(second);
  auto accepted = blockingWait(metaClient_->openEcFileSession(committed));
  ASSERT_OK(accepted);
  ASSERT_EQ(accepted->session.state, EcFileSessionState::Open);
  // Only the immutable intent exists locally for each request.
  ASSERT_FALSE(std::filesystem::exists(*first / "accepted"));
  ASSERT_FALSE(std::filesystem::exists(*second / "accepted"));
  state_.reset();
  ASSERT_NO_FATAL_FAILURE(attachState(false));
  {
    std::lock_guard lock(replyDrop_.mutex);
    replyDrop_.withholdResolution = unissued.uuid;
  }
  // Meta commits the negative decision. Withhold the result once, then
  // retry recovery on the same worker and require the original identity.
  ASSERT_ERROR(blockingWait(mount_->recoverState()), StatusCode::kIOError);
  {
    std::lock_guard lock(replyDrop_.mutex);
    ASSERT_TRUE(replyDrop_.canceledBeforeError);
  }
  auto retained = state_->sessions();
  ASSERT_OK(retained);
  EXPECT_NE(std::find(retained->begin(), retained->end(), *first), retained->end());
  EXPECT_FALSE(std::filesystem::exists(*first / "terminal-session"));
  ASSERT_OK(blockingWait(mount_->recoverState()));
  auto remaining = state_->sessions();
  ASSERT_OK(remaining);
  EXPECT_TRUE(remaining->empty());
  EXPECT_TRUE(std::filesystem::exists(*first / "terminal-session"));
  EXPECT_FALSE(std::filesystem::exists(*first / "accepted"));
  EXPECT_FALSE(std::filesystem::exists(*first / "closed"));
  EXPECT_TRUE(std::filesystem::exists(*second / "closed"));
  EXPECT_TRUE(std::filesystem::exists(*second / "terminal-session"));
  ASSERT_ERROR(blockingWait(metaClient_->openEcFileSession(unissued)), StatusCode::kTokenStale);
  ResolveEcFileOpenReq query;
  static_cast<OpenEcFileSessionReq &>(query) = committed;
  query.requireAccepted = true;
  auto historical = blockingWait(metaClient_->resolveEcFileOpen(query));
  ASSERT_OK(historical);
  ASSERT_TRUE(historical->accepted);
  EXPECT_EQ(historical->accepted->session.intent.session, committed.session);
  EXPECT_EQ(historical->accepted->session.state, EcFileSessionState::Closed);
  auto tx = kv_->createReadWriteTransaction();
  auto entry = blockingWait(DirEntry::load(*tx, parent_, "unissued"));
  ASSERT_OK(entry);
  EXPECT_FALSE(*entry);
  ASSERT_OK(blockingWait(mount_->recoverState()));
}

TEST_F(TestEcMountedOpenRecovery, RestartPublishesOnlyCompleteAcceptanceJournals) {
  expectedWork_ = ExpectedWork::Session;
  using namespace hf3fs::client::ec;
  ASSERT_NO_FATAL_FAILURE(startMount());
  ASSERT_OK(blockingWait(mount_->release(handle_, user_)));
  ASSERT_OK(mount_->stop());
  mount_.reset();
  std::array<std::filesystem::path, 2> dirs;
  const auto savedClose = Uuid::random();
  for (size_t n = 0; n < dirs.size(); ++n) {
    hf3fs::fuse::EcMountOpenRecord original;
    original.flags = O_RDONLY;
    auto req = request<OpenEcFileSessionReq>();
    req.session = Uuid::random();
    req.resolveBirth = true;
    req.object = handle_.object;
    original.request = req;
    original.request.user.token.clear();
    auto path = state_->reserveSession(std::string_view(serde::serialize(original)));
    ASSERT_OK(path);
    dirs[n] = *path;
    auto opened = blockingWait(metaClient_->openEcFileSession(req));
    ASSERT_OK(opened);
    if (!n) {
      // Interrupted immediately after mkdir, before the journal record.
      ASSERT_EQ(::mkdir((*path / "accepted.pending").c_str(), 0700), 0);
      continue;
    }
    // Interrupted after publication, before appending the first progress.
    EcPwriteRunRecord record;
    record.cluster = state_->cluster();
    record.owner = opened->session.intent.owner;
    record.object = handle_.object;
    record.birth = opened->session.intent.birth;
    record.shardBytes = opened->object.shardBytes;
    record.session = req.session;
    record.openRequest = req.uuid;
    record.closeRequest = savedClose;
    record.rights = req.rights;
    auto journal = EcFilePwriteJournal::create(*path / "accepted", record);
    ASSERT_OK(journal);
    ASSERT_FALSE((*journal)->latest());
  }
  state_.reset();
  ASSERT_NO_FATAL_FAILURE(attachState(false));
  ASSERT_OK(blockingWait(mount_->recoverState()));
  auto remaining = state_->sessions();
  ASSERT_OK(remaining);
  ASSERT_TRUE(remaining->empty());
  EXPECT_TRUE(std::filesystem::is_empty(dirs.front() / "accepted.pending"));
  for (const auto &dir : dirs) {
    auto journal = EcFilePwriteJournal::resume(dir / "accepted");
    ASSERT_OK(journal);
    ASSERT_TRUE((*journal)->latest());
    ASSERT_TRUE((*journal)->latest()->session);
    EXPECT_EQ((*journal)->latest()->session->state, EcFileSessionState::Closed);
    if (dir == dirs.back()) EXPECT_EQ((*journal)->record().closeRequest, savedClose);
    EXPECT_TRUE(std::filesystem::exists(dir / "closed"));
    EXPECT_TRUE(std::filesystem::exists(dir / "terminal-session"));
  }
}

TEST_F(TestEcMountedOpenRecovery, ContendedRingCloseRetiresOnlyItsOwnSession) {
  expectedWork_ = ExpectedWork::SessionReadWrite;
  using hf3fs::fuse::EcMountReadResult;
  ASSERT_NO_FATAL_FAILURE(startMount());
  const std::array<uint8_t, 3> expected{31, 0, 255};
  auto written = blockingWait(mount_->write(handle_, user_, 0, expected));
  ASSERT_OK(written);
  ASSERT_EQ(*written, expected.size());
  auto raw = kv_->createReadWriteTransaction();
  auto inode = blockingWait(Inode::load(*raw, handle_.object.inode));
  ASSERT_OK(inode);
  ASSERT_TRUE(*inode);
  auto initial = state_->sessions();
  ASSERT_OK(initial);
  ASSERT_EQ(initial->size(), 1u);
  std::optional<CoTryTask<EcMountReadResult>> competing;
  std::array<uint8_t, 3> buffer{};
  unsigned maintenance = 0;
  auto observe = [&](std::optional<uint64_t> length) {
    EXPECT_EQ(length, expected.size());
    // Acquire the slot after copy-out and before the SQE releases its handle.
    // Hold the other read's result without blocking the ring executor.
    competing.emplace(mount_->read(handle_, user_, 0, expected.size(), true));
  };
  auto count = blockingWait(hf3fs::fuse::runEcRingSqe(
      *mount_, **inode, user_, true, 0, buffer, false, observe, [&] { ++maintenance; }));
  ASSERT_EQ(count, ssize_t(expected.size()));
  EXPECT_EQ(buffer, expected);
  ASSERT_TRUE(competing);
  auto output = blockingWait(std::move(*competing));
  ASSERT_OK(output);
  ASSERT_TRUE(output->allReleased);
  ASSERT_EQ(output->data.size(), expected.size());
  EXPECT_TRUE(std::equal(expected.begin(), expected.end(), output->data.bytes().begin()));
  EXPECT_EQ(maintenance, 1u);
  auto active = state_->sessions();
  ASSERT_OK(active);
  ASSERT_EQ(active->size(), 2u);
  const auto ring = active->front() == initial->front() ? active->back() : active->front();
  const auto marker = state_->directory() / "active-sessions" / ring.filename();
  auto sessionCount = [&]() -> Result<uint64_t> {
    auto read = kv_->createReadWriteTransaction();
    EcFileTreeTxnBudget tx(*read);
    CHECK_RESULT(index, blockingWait(ec_tree_detail::require<EcFileSessionIndex>(
                            tx, ec_tree_detail::objectKey(kv::KeyPrefix::EcFileSessionIndex, handle_.object))));
    return index.openCount;
  };
  auto before = sessionCount();
  ASSERT_OK(before);
  ASSERT_EQ(*before, 2u);
  *output = EcMountReadResult{};
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(8);
  while (std::filesystem::exists(marker) && std::chrono::steady_clock::now() < deadline)
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  ASSERT_FALSE(std::filesystem::exists(marker));
  EXPECT_TRUE(std::filesystem::exists(ring / "closed"));
  EXPECT_TRUE(std::filesystem::exists(ring / "terminal-session"));
  auto after = sessionCount();
  ASSERT_OK(after);
  EXPECT_EQ(*after, 1u);
  ASSERT_OK(blockingWait(mount_->release(handle_, user_, hf3fs::fuse::EcFileMount::AdmissionMode::Wait)));
  auto remaining = sessionCount();
  ASSERT_OK(remaining);
  EXPECT_EQ(*remaining, 0u);
}

TEST_F(TestEcMountedOpenRecovery, FailedZeroSourcePublicationReleasesAllDrainedAllocations) {
  ASSERT_NO_FATAL_FAILURE(startMount());
  replyDrop_.mountedTruncate->armWritePublication(handle_.object);
  const std::array<uint8_t, 5> payload{1, 2, 3, 4, 5};
  auto failed = blockingWait(mount_->write(handle_, user_, 0, payload));
  ASSERT_FALSE(failed);
  auto trace = replyDrop_.mountedTruncate->snapshot();
  ASSERT_FALSE(trace.writeChild.is_nil());
  ASSERT_FALSE(trace.changed);
  ASSERT_EQ(trace.setupErrors, 0u);
  ASSERT_EQ(trace.injections, 1u);
  ASSERT_EQ(trace.competingCommits, 1u);
  ASSERT_EQ(trace.originalCommits, 1u);
  ASSERT_EQ(trace.conflicts, 1u);
  auto raw = kv_->createReadWriteTransaction();
  EcFileTreeTxnBudget tx(*raw, EcFileTreeTxnBudget::Profile::Rmw);
  auto execution = blockingWait(EcFileExecutionCatalog::get(tx, handle_.owner, handle_.object, trace.writeChild));
  ASSERT_OK(execution);
  const auto &record = execution->record;
  ASSERT_EQ(record.child.source.kind, EcTreeSlotKind::Zero);
  ASSERT_EQ(record.state, EcFileExecutionState::Aborted);
  ASSERT_TRUE(record.drain);
  ASSERT_TRUE(record.drain->verifiedManifest);
  ASSERT_TRUE(record.allocations);
  ASSERT_EQ(record.allocations->size(), 12u);
  for (const auto &candidate : record.candidates) {
    ASSERT_OK(blockingWait(EcFileExecutionCatalog::requireUnheld(*raw, handle_.object, candidate.identity)));
  }
  auto parent = blockingWait(EcFileMutationCatalog::query(tx, handle_.object, record.child.intent.parent,
                                                         handle_.owner));
  ASSERT_OK(parent);
  ASSERT_TRUE(*parent);
  EXPECT_EQ((**parent).state, EcFileMutationState::ClosedLogical);
  EXPECT_EQ((**parent).fencedChild, trace.writeChild);
  EXPECT_EQ((**parent).confirmedPrefix, 0u);
  auto read = blockingWait(mount_->read(handle_, user_, 0, payload.size(), true));
  ASSERT_OK(read);
  EXPECT_EQ(read->length, 0u);
  EXPECT_EQ(read->data.size(), 0u);
  EXPECT_TRUE(read->allReleased);
}

TEST_F(TestEcMountedOpenRecovery, RetiringFailedWritesNeverUploadsTheSavedPayload) {
  using Fault = PublishReplyDrop::WriteFault;
  ASSERT_NO_FATAL_FAILURE(startMount());
  const std::array<uint8_t, 5> original{1, 2, 3, 4, 5};
  const std::array<uint8_t, 3> replacement{13, 17, 19};
  auto stored = blockingWait(mount_->write(handle_, user_, 0, original));
  ASSERT_OK(stored);
  ASSERT_EQ(*stored, original.size());
  auto raw = kv_->createReadWriteTransaction();
  auto inode = blockingWait(Inode::load(*raw, handle_.object.inode));
  ASSERT_OK(inode);
  ASSERT_TRUE(*inode);
  for (const auto mode : {Fault::BeforeBegin, Fault::AfterBegin}) {
    auto opened = blockingWait(mount_->open(**inode, user_, O_WRONLY));
    ASSERT_OK(opened);
    {
      std::lock_guard lock(replyDrop_.mutex);
      replyDrop_.interruptedWrite.reset();
      replyDrop_.writeParentCommitted = false;
      replyDrop_.writeFault = mode;
    }
    auto failed = blockingWait(mount_->write(opened->handle, user_, 1, replacement));
    ASSERT_FALSE(failed);
    BeginEcFilePwriteReq delayed;
    {
      std::lock_guard lock(replyDrop_.mutex);
      ASSERT_TRUE(replyDrop_.interruptedWrite);
      delayed = *replyDrop_.interruptedWrite;
      EXPECT_EQ(replyDrop_.writeParentCommitted, mode == Fault::AfterBegin);
      EXPECT_FALSE(replyDrop_.failNextSeal);
    }
    ASSERT_EQ(delayed.session, opened->handle.session);
    if (mode == Fault::BeforeBegin) {
      ASSERT_ERROR(blockingWait(mount_->flush(opened->handle, user_)), StorageClientCode::kResourceBusy);
    }
    ASSERT_OK(blockingWait(mount_->release(opened->handle, user_)));
    auto late = blockingWait(metaClient_->beginEcFilePwrite(delayed));
    if (mode == Fault::BeforeBegin) {
      ASSERT_ERROR(late, StatusCode::kTokenStale);
    } else {
      ASSERT_OK(late);
      ASSERT_TRUE(late->progress.parent);
      EXPECT_EQ(late->progress.parent->state, EcFileMutationState::ClosedLogical);
      EXPECT_EQ(late->progress.parent->confirmedPrefix, 0u);
    }
    auto active = state_->sessions();
    ASSERT_OK(active);
    EXPECT_EQ(active->size(), 1u);
    ASSERT_NO_FATAL_FAILURE(checkBytes(std::string_view(reinterpret_cast<const char *>(original.data()),
                                                       original.size())));
  }
}

TEST_F(TestEcMountedOpenRecovery, MissingReadCannotRetireUntilTheSessionExcludesLateAcquire) {
  expectedWork_ = ExpectedWork::Session;
  ASSERT_NO_FATAL_FAILURE(startMount());
  auto dirs = state_->sessions();
  ASSERT_OK(dirs);
  ASSERT_EQ(dirs->size(), 1u);
  {
    std::lock_guard lock(replyDrop_.mutex);
    replyDrop_.rejectNextAcquire = true;
  }
  auto failed = blockingWait(mount_->read(handle_, user_, 0, 1, true));
  ASSERT_ERROR(failed, StatusCode::kIOError);
  AcquireEcTreeReadReq delayed;
  {
    std::lock_guard lock(replyDrop_.mutex);
    ASSERT_TRUE(replyDrop_.interruptedAcquire);
    delayed = *replyDrop_.interruptedAcquire;
  }
  EXPECT_EQ(delayed.intent.session, handle_.session);
  ASSERT_ERROR(blockingWait(mount_->flush(handle_, user_)), StorageClientCode::kResourceBusy);
  auto debt = state_->operations(dirs->front());
  ASSERT_OK(debt);
  ASSERT_EQ(debt->size(), 1u);
  ASSERT_OK(blockingWait(mount_->release(handle_, user_)));
  ASSERT_ERROR(blockingWait(metaClient_->acquireEcTreeRead(delayed)), StatusCode::kTokenStale);
  auto active = state_->sessions();
  ASSERT_OK(active);
  EXPECT_TRUE(active->empty());
  EXPECT_TRUE(std::filesystem::exists(dirs->front() / ("terminal-" + debt->front().name)));
  EXPECT_TRUE(std::filesystem::exists(dirs->front() / "closed"));
  ASSERT_OK(mount_->stop());
  EXPECT_TRUE(mount_->remoteCleanupComplete());
  mount_.reset();
  state_.reset();
  ASSERT_NO_FATAL_FAILURE(attachState(false));
  ASSERT_OK(blockingWait(mount_->recoverState()));
}

TEST_F(TestEcMountedOpenRecovery, TimedOutReleaseClosesOnlyAfterTheLastReadLease) {
  expectedWork_ = ExpectedWork::SessionRead;
  using hf3fs::fuse::EcFileMount;
  ASSERT_NO_FATAL_FAILURE(startMount(std::chrono::seconds(3)));
  auto dirs = state_->sessions();
  ASSERT_OK(dirs);
  ASSERT_EQ(dirs->size(), 1u);
  const auto dir = dirs->front();
  auto read = blockingWait(mount_->read(handle_, user_, 0, 1, true));
  ASSERT_OK(read);
  ASSERT_TRUE(read->allReleased);
  ASSERT_TRUE(read->admission);
  ASSERT_ERROR(blockingWait(mount_->release(handle_, user_, EcFileMount::AdmissionMode::Wait)),
               StorageClientCode::kResourceBusy);
  ASSERT_FALSE(std::filesystem::exists(dir / "closed"));
  auto sessionCount = [&]() -> Result<uint64_t> {
    auto raw = kv_->createReadWriteTransaction();
    EcFileTreeTxnBudget tx(*raw);
    CHECK_RESULT(index, blockingWait(ec_tree_detail::require<EcFileSessionIndex>(
                            tx, ec_tree_detail::objectKey(kv::KeyPrefix::EcFileSessionIndex, handle_.object))));
    return index.openCount;
  };
  auto before = sessionCount();
  ASSERT_OK(before);
  ASSERT_EQ(*before, 1u);
  *read = hf3fs::fuse::EcMountReadResult{};
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(8);
  const auto marker = state_->directory() / "active-sessions" / dir.filename();
  while (std::filesystem::exists(marker) && std::chrono::steady_clock::now() < deadline)
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  // No second release, new request or shutdown triggered the cleanup.
  ASSERT_FALSE(std::filesystem::exists(marker));
  ASSERT_TRUE(std::filesystem::exists(dir / "terminal-session"));
  ASSERT_TRUE(std::filesystem::exists(dir / "closed"));
  auto after = sessionCount();
  ASSERT_OK(after);
  EXPECT_EQ(*after, 0u);
}
