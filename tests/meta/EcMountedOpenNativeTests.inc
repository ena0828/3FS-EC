// Reuse the real mount worker, Meta TCP and FDB fixture. The second test
// prepares two precise pre-restart journal states without simulating a reply.
class TestEcMountedOpenRecovery : public TestEcMountedTruncateRecovery {};

TEST_F(TestEcMountedOpenRecovery, RejectedCreatesReleaseQuotaBeforePermissionsReturn) {
  ASSERT_NO_FATAL_FAILURE(startMount());
  ASSERT_OK(blockingWait(mount_->release(handle_, user_)));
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
