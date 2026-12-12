// A real TCP client and Meta service share the fixture's private FDB database.
// Do not call Open46 to observe a missing session: that would create it.
TEST_F(TestEcFileNativeWrite, DeniedOpenAndCreateCannotBeResurrectedAfterResolution) {
  expectedWork_ = ExpectedWork::Session;
  auto resolve = [&](const OpenEcFileSessionReq &original) {
    ResolveEcFileOpenReq req;
    static_cast<OpenEcFileSessionReq &>(req) = original;
    return blockingWait(metaClient_->resolveEcFileOpen(std::move(req)));
  };
  auto close = [&](const OpenEcFileSessionRsp &opened) {
    auto req = request<CloseEcFileSessionReq>();
    req.object = opened.object.object;
    req.session = opened.session.intent.session;
    auto result = blockingWait(metaClient_->closeEcFileSession(req));
    ASSERT_OK(result);
    EXPECT_EQ(result->session.state, EcFileSessionState::Closed);
  };
  const EcObjectRef directory{parent_, Uuid::zero()};
  auto create = request<OpenEcFileSessionReq>();
  create.createNew = true;
  create.path = PathAt(parent_, "denied-file");
  create.shardBytes = kShardBytes;
  create.session = Uuid::random();
  create.rights = kEcSessionWrite;
  ASSERT_NO_FATAL_FAILURE(alterInode(directory, [](Inode &d) { d.acl.perm = Permission{0555}; }));
  ASSERT_ERROR(blockingWait(metaClient_->openEcFileSession(create)), MetaCode::kNoPermission);
  ResolveEcFileOpenReq positiveOnly;
  static_cast<OpenEcFileSessionReq &>(positiveOnly) = create;
  positiveOnly.requireAccepted = true;
  ASSERT_ERROR(blockingWait(metaClient_->resolveEcFileOpen(positiveOnly)), StatusCode::kDataCorruption);
  auto denied = resolve(create);
  ASSERT_OK(denied);
  EXPECT_TRUE(denied->canceled);
  ASSERT_ERROR(blockingWait(metaClient_->resolveEcFileOpen(positiveOnly)), StatusCode::kDataCorruption);
  EXPECT_FALSE(denied->accepted);
  EXPECT_TRUE(denied->request.user.token.empty());
  EXPECT_TRUE(denied->request.user.groups.empty());
  EXPECT_TRUE(denied->request.client.hostname.empty());
  ASSERT_NO_FATAL_FAILURE(alterInode(directory, [](Inode &d) { d.acl.perm = Permission{0777}; }));
  ASSERT_ERROR(blockingWait(metaClient_->openEcFileSession(create)), StatusCode::kTokenStale);
  auto replay = resolve(create);
  ASSERT_OK(replay);
  EXPECT_EQ(serde::serialize(*replay), serde::serialize(*denied));
  auto altered = create;
  altered.path = PathAt(parent_, "renamed");
  ASSERT_ERROR(resolve(altered), StatusCode::kTokenMismatch);
  altered = create;
  altered.session = Uuid::random();
  ASSERT_ERROR(resolve(altered), StatusCode::kTokenMismatch);
  {
    auto tx = kv_->createReadWriteTransaction();
    auto entry = blockingWait(DirEntry::load(*tx, parent_, "denied-file"));
    ASSERT_OK(entry);
    EXPECT_FALSE(*entry);
  }
  auto fresh = create;
  fresh.uuid = Uuid::random();
  fresh.session = Uuid::random();
  auto created = blockingWait(metaClient_->openEcFileSession(fresh));
  ASSERT_OK(created);
  auto duplicate = resolve(fresh);
  ASSERT_OK(duplicate);
  ASSERT_TRUE(duplicate->accepted);
  EXPECT_FALSE(duplicate->canceled);
  EXPECT_EQ(duplicate->accepted->session.intent.session, fresh.session);
  const auto object = created->object.object;
  ASSERT_NO_FATAL_FAILURE(close(*created));
  auto closed = resolve(fresh);
  ASSERT_OK(closed);
  ASSERT_TRUE(closed->accepted);
  EXPECT_EQ(closed->accepted->session.state, EcFileSessionState::Closed);
  // The old path now belongs to another request. Its creation record wins.
  ASSERT_ERROR(blockingWait(metaClient_->openEcFileSession(create)), StatusCode::kTokenStale);

  auto open = request<OpenEcFileSessionReq>();
  open.resolveBirth = true;
  open.object = object;
  open.session = Uuid::random();
  open.rights = kEcSessionWrite;
  ASSERT_NO_FATAL_FAILURE(alterInode(object, [](Inode &f) { f.acl.perm = Permission{0400}; }));
  ASSERT_ERROR(blockingWait(metaClient_->openEcFileSession(open)), MetaCode::kNoPermission);
  auto canceled = resolve(open);
  ASSERT_OK(canceled);
  ASSERT_TRUE(canceled->canceled);
  ASSERT_FALSE(canceled->accepted);
  altered = open;
  altered.rights = kEcSessionRead;
  ASSERT_ERROR(resolve(altered), StatusCode::kTokenMismatch);
  ASSERT_NO_FATAL_FAILURE(alterInode(object, [](Inode &f) { f.acl.perm = Permission{0600}; }));
  ASSERT_ERROR(blockingWait(metaClient_->openEcFileSession(open)), StatusCode::kTokenStale);
  // Invalid credentials cannot cancel a still-usable request.
  open.uuid = Uuid::random();
  open.session = Uuid::random();
  altered = open;
  altered.user.token.clear();
  ASSERT_FALSE(resolve(altered));
  altered = open;
  altered.user.uid = flat::Uid{0};
  ASSERT_FALSE(resolve(altered));
  altered = open;
  altered.client.uuid = Uuid::zero();
  ASSERT_FALSE(resolve(altered));
  altered = open;
  altered.uuid = Uuid::zero();
  ASSERT_FALSE(resolve(altered));
  altered = open;
  altered.session = Uuid::zero();
  ASSERT_FALSE(resolve(altered));
  auto opened = blockingWait(metaClient_->openEcFileSession(open));
  ASSERT_OK(opened);
  ASSERT_NO_FATAL_FAILURE(alterInode(object, [](Inode &f) { f.acl.perm = Permission{0000}; }));
  auto historical = resolve(open);
  ASSERT_OK(historical);
  ASSERT_TRUE(historical->accepted);
  EXPECT_EQ(historical->accepted->session.intent.session, open.session);
  EXPECT_EQ(historical->accepted->session.state, EcFileSessionState::Open);
  ASSERT_NO_FATAL_FAILURE(close(*opened));
  historical = resolve(open);
  ASSERT_OK(historical);
  ASSERT_TRUE(historical->accepted);
  EXPECT_EQ(historical->accepted->session.state, EcFileSessionState::Closed);
  auto raw = kv_->createReadWriteTransaction();
  EcFileTreeTxnBudget tx(*raw);
  auto count = blockingWait(ec_tree_detail::require<EcFileSessionIndex>(
      tx, ec_tree_detail::objectKey(kv::KeyPrefix::EcFileSessionIndex, object)));
  ASSERT_OK(count);
  EXPECT_EQ(count->openCount, 0);
}

TEST_F(TestEcFileNativeWrite, OpenAndCancellationConflictOnTheOriginalKey) {
  expectedWork_ = ExpectedWork::Session;
  auto create = request<OpenEcFileSessionReq>();
  create.createNew = true;
  create.path = PathAt(parent_, "open-race");
  create.shardBytes = kShardBytes;
  create.session = Uuid::random();
  // Pause after reading absence and staging a cancellation. A real Open46
  // commits first. FDB must reject the stale negative decision.
  auto raw = kv_->createReadWriteTransaction();
  EcFileTreeTxnBudget negative(*raw);
  auto staged = blockingWait(EcFileSessionCatalog::resolveOpen(negative, user_, create));
  ASSERT_OK(staged);
  ASSERT_FALSE(*staged);
  auto created = blockingWait(metaClient_->openEcFileSession(create));
  ASSERT_OK(created);
  ASSERT_ERROR(blockingWait(negative.commit()), TransactionCode::kConflict);
  ResolveEcFileOpenReq req;
  static_cast<OpenEcFileSessionReq &>(req) = create;
  auto accepted = blockingWait(metaClient_->resolveEcFileOpen(req));
  ASSERT_OK(accepted);
  ASSERT_TRUE(accepted->accepted);
  EXPECT_EQ(accepted->accepted->session.intent.session, create.session);

  auto open = request<OpenEcFileSessionReq>();
  open.object = created->object.object;
  open.resolveBirth = true;
  open.session = Uuid::random();
  // Reverse the order. OpenExisting read absence first and staged a count
  // increment. It must lose to a committed cancellation on the same key.
  auto pendingRaw = kv_->createReadWriteTransaction();
  EcFileTreeTxnBudget pending(*pendingRaw);
  ASSERT_OK(blockingWait(EcFileSessionCatalog::openExisting(pending, user_, open)));
  static_cast<OpenEcFileSessionReq &>(req) = open;
  auto canceled = blockingWait(metaClient_->resolveEcFileOpen(req));
  ASSERT_OK(canceled);
  EXPECT_TRUE(canceled->canceled);
  EXPECT_FALSE(canceled->accepted);
  ASSERT_ERROR(blockingWait(pending.commit()), TransactionCode::kConflict);
  ASSERT_ERROR(blockingWait(metaClient_->openEcFileSession(open)), StatusCode::kTokenStale);
  auto end = request<CloseEcFileSessionReq>();
  end.object = open.object;
  end.session = create.session;
  auto closed = blockingWait(metaClient_->closeEcFileSession(end));
  ASSERT_OK(closed);
  EXPECT_EQ(closed->session.state, EcFileSessionState::Closed);
  auto checkRaw = kv_->createReadWriteTransaction();
  EcFileTreeTxnBudget check(*checkRaw);
  auto count = blockingWait(ec_tree_detail::require<EcFileSessionIndex>(
      check, ec_tree_detail::objectKey(kv::KeyPrefix::EcFileSessionIndex, open.object)));
  ASSERT_OK(count);
  EXPECT_EQ(count->openCount, 0);
}
