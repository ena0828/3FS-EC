// Included inside the native publication fixture's namespace. These cases use
// its real FDB, TCP services and Rust Engine. RPC61 refusal replies and a
// post-sample FDB permission change are controlled interleavings. No sampled
// window, grant, fragment receipt or commit is fabricated.

TEST_F(TestEcNativePublication, ReceiverSamplingFailureResumesSameOperationAndLeavesNoReadPin) {
  auto create = request<CreateEcFileReq>();
  create.path = PathAt(parent_, fmt::format("ec-receiver-retry-{}", Uuid::random()));
  create.shardBytes = kShardBytes;
  auto created = blockingWait(metaClient_->createEcFile(create));
  ASSERT_OK(created);
  const auto object = created->object.object;
  Mutation mutation;
  ASSERT_NO_FATAL_FAILURE(prepareInput(mutation, object, 0, 101));
  std::optional<EcOperationRecord> saved;
  for (status_code_t denied : {StatusCode::kNotImplemented, StatusCode::kAuthenticationFail}) {
    SCOPED_TRACE(fmt::format("Begin sample rejection {}", denied));
    receiverTrace_.reset(denied);
    ASSERT_ERROR(blockingWait(metaClient_->beginEcMutation(mutation.begin)), denied);
    auto get = request<GetEcOperationReq>();
    get.object = object;
    get.operation = mutation.begin.operation;
    auto preparing = blockingWait(metaClient_->getEcOperation(get));
    ASSERT_OK(preparing);
    ASSERT_EQ(preparing->record.state, EcOperationState::Preparing);
    for (const auto &grant : preparing->createGrants) EXPECT_FALSE(grant.has_value());
    if (saved) EXPECT_TRUE(serde::equals(*saved, preparing->record));
    else saved = preparing->record;
    const auto trace = receiverTrace_.snapshot();
    EXPECT_EQ(trace.samples, 1u);
    EXPECT_EQ(trace.acceptedSamples, 0u);
    EXPECT_EQ(trace.calls, (std::array<size_t, 3>{}));
  }
  receiverTrace_.reset();
  auto reserved = blockingWait(metaClient_->beginEcMutation(mutation.begin));
  ASSERT_OK(reserved);
  ASSERT_TRUE(saved.has_value());
  ASSERT_TRUE(serde::equals(*saved, reserved->record));
  ASSERT_NO_FATAL_FAILURE(finishPreparation(mutation, std::move(*reserved)));
  ASSERT_NO_FATAL_FAILURE(writeFragments(mutation));
  {
    const auto trace = receiverTrace_.snapshot();
    EXPECT_EQ(trace.samples, 1u);  // Twelve targets share this one actual node.
    EXPECT_EQ(trace.acceptedSamples, 1u);
    EXPECT_EQ(trace.calls[FragmentReceiverTrace::Create], 12u);
    EXPECT_EQ(trace.masks[FragmentReceiverTrace::Create], kEcAllShards);
    EXPECT_EQ(trace.versions[FragmentReceiverTrace::Create], storage::kEcFragmentReceiverGrantVersion);
    ASSERT_TRUE(trace.sample && trace.windows[FragmentReceiverTrace::Create]);
    EXPECT_EQ(*trace.windows[FragmentReceiverTrace::Create], *trace.sample);
    EXPECT_FALSE(trace.mixed);
  }
  for (status_code_t denied : {StatusCode::kNotImplemented, StatusCode::kAuthenticationFail}) {
    SCOPED_TRACE(fmt::format("Publish sample rejection {}", denied));
    receiverTrace_.reset(denied);
    ASSERT_ERROR(blockingWait(metaClient_->publishEcMutation(mutation.publish)), denied);
    auto txn = kv_->createReadWriteTransaction();
    auto operation = blockingWait(EcCatalog::getOperation(*txn, object, mutation.begin.operation));
    ASSERT_OK(operation);
    EXPECT_EQ(operation->state, EcOperationState::Preparing);
    ASSERT_ERROR(blockingWait(EcCatalog::getManifest(*txn, object, 0, operation->candidate.revision)),
                 StatusCode::kKVStoreNotFound);
    const auto trace = receiverTrace_.snapshot();
    EXPECT_EQ(trace.samples, 1u);
    EXPECT_EQ(trace.acceptedSamples, 0u);
    EXPECT_EQ(trace.calls, (std::array<size_t, 3>{}));
  }
  receiverTrace_.reset();
  auto published = blockingWait(metaClient_->publishEcMutation(mutation.publish));
  ASSERT_OK(published);
  ASSERT_EQ(published->record.state, EcOperationState::Published);
  {
    const auto trace = receiverTrace_.snapshot();
    EXPECT_EQ(trace.samples, 1u);
    EXPECT_EQ(trace.acceptedSamples, 1u);
    ASSERT_TRUE(trace.sample);
    for (auto method : {FragmentReceiverTrace::Read, FragmentReceiverTrace::Reconcile}) {
      EXPECT_EQ(trace.calls[method], 12u);
      EXPECT_EQ(trace.masks[method], kEcAllShards);
      EXPECT_EQ(trace.versions[method], storage::kEcFragmentReceiverGrantVersion);
      ASSERT_TRUE(trace.windows[method]);
      EXPECT_EQ(*trace.windows[method], *trace.sample);
    }
    EXPECT_FALSE(trace.mixed);
  }
  const auto acquire = readRequest(object);
  for (status_code_t denied : {StatusCode::kNotImplemented, StatusCode::kAuthenticationFail}) {
    SCOPED_TRACE(fmt::format("Read sample rejection {}", denied));
    receiverTrace_.reset(denied);
    ASSERT_ERROR(blockingWait(metaClient_->acquireEcRead(acquire)), denied);
    auto txn = kv_->createReadWriteTransaction();
    ASSERT_ERROR(blockingWait(EcCatalog::getPin(*txn, object, acquire.pin)), StatusCode::kKVStoreNotFound);
    auto manifest = blockingWait(EcCatalog::getManifest(*txn, object, 0, published->record.candidate.revision));
    ASSERT_OK(manifest);
    EXPECT_EQ(manifest->pins, 0u);
    const auto trace = receiverTrace_.snapshot();
    EXPECT_EQ(trace.samples, 1u);
    EXPECT_EQ(trace.acceptedSamples, 0u);
    EXPECT_EQ(trace.calls, (std::array<size_t, 3>{}));
  }
  receiverTrace_.reset();
  auto read = blockingWait(metaClient_->acquireEcRead(acquire));
  ASSERT_OK(read);
  ASSERT_NO_FATAL_FAILURE(verifyRead(*read, mutation));
  {
    const auto trace = receiverTrace_.snapshot();
    EXPECT_EQ(trace.samples, 1u);
    EXPECT_EQ(trace.acceptedSamples, 1u);
    EXPECT_EQ(trace.calls[FragmentReceiverTrace::Read], 12u);
    ASSERT_TRUE(trace.sample && trace.windows[FragmentReceiverTrace::Read]);
    EXPECT_EQ(*trace.windows[FragmentReceiverTrace::Read], *trace.sample);
    EXPECT_FALSE(trace.mixed);
  }
  auto repeated = blockingWait(metaClient_->acquireEcRead(acquire));
  ASSERT_OK(repeated);
  EXPECT_TRUE(serde::equals(read->manifest, repeated->manifest));
  auto release = request<ReleaseEcReadReq>();
  static_cast<AcquireEcReadReq &>(release) = acquire;
  ASSERT_ERROR(blockingWait(metaClient_->releaseEcRead(release)), StatusCode::kNotImplemented);
  {
    auto txn = kv_->createReadWriteTransaction();
    auto pin = blockingWait(EcCatalog::getPin(*txn, object, acquire.pin));
    ASSERT_OK(pin);
    EXPECT_FALSE(pin->released);
    auto manifest = blockingWait(EcCatalog::getManifest(*txn, object, 0, read->manifest.revision));
    ASSERT_OK(manifest);
    EXPECT_EQ(manifest->pins, 1u);
    EXPECT_FALSE(manifest->referencesReleased);
  }
  ASSERT_NO_FATAL_FAILURE(expectReferences(read->manifest, 1));
  RecordProperty("receiver_faults", "RPC61 inner NotImplemented and AuthenticationFail; no automatic legacy fallback");
  RecordProperty("receiver_read_commit", "failed sampling leaves no FDB pin; same-pin replay counts once");
}

class TestEcNativeLegacyPublication : public TestEcNativePublication {
 protected:
  bool legacyFragmentTiming() const override { return true; }
};

TEST_F(TestEcNativeLegacyPublication, ExplicitLegacyCompletesWithoutReceiverSampling) {
  receiverTrace_.reset(StatusCode::kNotImplemented);
  auto create = request<CreateEcFileReq>();
  create.path = PathAt(parent_, fmt::format("ec-legacy-{}", Uuid::random()));
  create.shardBytes = kShardBytes;
  auto created = blockingWait(metaClient_->createEcFile(create));
  ASSERT_OK(created);
  const auto object = created->object.object;
  Mutation mutation;
  ASSERT_NO_FATAL_FAILURE(prepare(mutation, object, 0, 103));
  ASSERT_NO_FATAL_FAILURE(writeFragments(mutation));
  auto published = blockingWait(metaClient_->publishEcMutation(mutation.publish));
  ASSERT_OK(published);
  const auto acquire = readRequest(object);
  auto pinned = blockingWait(metaClient_->acquireEcRead(acquire));
  ASSERT_OK(pinned);
  ASSERT_NO_FATAL_FAILURE(verifyRead(*pinned, mutation));
  const auto trace = receiverTrace_.snapshot();
  EXPECT_EQ(trace.samples, 0u);
  EXPECT_EQ(trace.acceptedSamples, 0u);
  EXPECT_EQ(trace.calls[FragmentReceiverTrace::Create], 12u);
  EXPECT_EQ(trace.calls[FragmentReceiverTrace::Read], 24u);
  EXPECT_EQ(trace.calls[FragmentReceiverTrace::Reconcile], 12u);
  for (auto method : {FragmentReceiverTrace::Create, FragmentReceiverTrace::Read, FragmentReceiverTrace::Reconcile}) {
    EXPECT_EQ(trace.masks[method], kEcAllShards);
    EXPECT_EQ(trace.versions[method], storage::kEcGrantVersion);
    ASSERT_TRUE(trace.windows[method]);
    EXPECT_EQ(*trace.windows[method], storage::EcDataWindow{});
  }
  EXPECT_FALSE(trace.mixed);
  auto release = request<ReleaseEcReadReq>();
  static_cast<AcquireEcReadReq &>(release) = acquire;
  ASSERT_ERROR(blockingWait(metaClient_->releaseEcRead(release)), StatusCode::kNotImplemented);
  ASSERT_NO_FATAL_FAILURE(expectReferences(pinned->manifest, 1));
}

TEST_F(TestEcNativePublication, StorageReopenRejectsOldRuntimeAndRenewsTheSameHistoricalPin) {
  auto create = request<CreateEcFileReq>();
  create.path = PathAt(parent_, fmt::format("ec-receiver-reopen-{}", Uuid::random()));
  create.shardBytes = kShardBytes;
  auto created = blockingWait(metaClient_->createEcFile(create));
  ASSERT_OK(created);
  const auto object = created->object.object;
  Mutation original;
  ASSERT_NO_FATAL_FAILURE(prepare(original, object, 0, 107));
  ASSERT_NO_FATAL_FAILURE(writeFragments(original));
  ASSERT_OK(blockingWait(metaClient_->publishEcMutation(original.publish)));
  const auto acquire = readRequest(object);
  auto oldPin = blockingWait(metaClient_->acquireEcRead(acquire));
  ASSERT_OK(oldPin);
  ASSERT_NO_FATAL_FAILURE(verifyRead(*oldPin, original));
  const auto oldRuntime = oldPin->readGrants[0]->claims.receiver.runtime;
  Mutation next;
  ASSERT_NO_FATAL_FAILURE(prepare(next, object, oldPin->manifest.revision, 109));
  ASSERT_NO_FATAL_FAILURE(writeFragments(next));
  auto current = blockingWait(metaClient_->publishEcMutation(next.publish));
  ASSERT_OK(current);
  ASSERT_NE(current->record.candidate.revision, oldPin->manifest.revision);
  ASSERT_NO_FATAL_FAILURE(reopenStorageKeepingMeta());
  receiverTrace_.reset();
  {
    const auto &fragment = oldPin->manifest.fragments[0];
    storage::EcAuthorizedReadReq stale;
    stale.request.identity = fragment.identity;
    stale.request.operationId = fragment.operation;
    stale.request.vChainId = {fragment.placement.chain, storage::ChainVer{1}};
    stale.request.targetId = fragment.placement.target;
    stale.request.expectedLength = fragment.integrity.wholeLength;
    stale.request.checksum = {storage::ChecksumType::CRC32C, ~fragment.integrity.wholeCrc32c};
    stale.grant = *oldPin->readGrants[0];
    ASSERT_ERROR(blockingWait(storageClient_->authorizedReadEcFragment(stale)), StatusCode::kAuthenticationFail);
    EXPECT_EQ(receiverTrace_.snapshot().calls[FragmentReceiverTrace::Read], 1u);
  }
  receiverTrace_.reset();
  auto renewed = blockingWait(metaClient_->acquireEcRead(acquire));
  ASSERT_OK(renewed);
  ASSERT_TRUE(serde::equals(renewed->manifest, oldPin->manifest));
  ASSERT_TRUE(renewed->readGrants[0]);
  EXPECT_NE(renewed->readGrants[0]->claims.receiver.runtime, oldRuntime);
  ASSERT_NO_FATAL_FAILURE(verifyRead(*renewed, original));
  EXPECT_EQ(receiverTrace_.snapshot().samples, 1u);
  auto latest = blockingWait(metaClient_->acquireEcRead(readRequest(object)));
  ASSERT_OK(latest);
  ASSERT_EQ(latest->manifest.revision, current->record.candidate.revision);
  ASSERT_NO_FATAL_FAILURE(verifyRead(*latest, next));
  auto release = request<ReleaseEcReadReq>();
  static_cast<AcquireEcReadReq &>(release) = acquire;
  ASSERT_ERROR(blockingWait(metaClient_->releaseEcRead(release)), StatusCode::kNotImplemented);
  {
    auto txn = kv_->createReadWriteTransaction();
    auto pin = blockingWait(EcCatalog::getPin(*txn, object, acquire.pin));
    ASSERT_OK(pin);
    EXPECT_EQ(pin->revision, oldPin->manifest.revision);
    EXPECT_FALSE(pin->released);
    auto manifest = blockingWait(EcCatalog::getManifest(*txn, object, 0, oldPin->manifest.revision));
    ASSERT_OK(manifest);
    EXPECT_EQ(manifest->pins, 1u);
    EXPECT_FALSE(manifest->referencesReleased);
  }
  ASSERT_NO_FATAL_FAILURE(expectReferences(oldPin->manifest, 1));
  ASSERT_NO_FATAL_FAILURE(expectReferences(latest->manifest, 1));
}

TEST_F(TestEcNativePublication, PermissionRevokedAfterActualSamplePreventsMutationAndReadIssuance) {
  auto create = request<CreateEcFileReq>();
  create.path = PathAt(parent_, fmt::format("ec-receiver-acl-{}", Uuid::random()));
  create.shardBytes = kShardBytes;
  auto created = blockingWait(metaClient_->createEcFile(create));
  ASSERT_OK(created);
  const auto object = created->object.object;
  auto revokeAfterSample = [&] {
    receiverTrace_.reset();
    // This is a non-coroutine callable: changePermission owns its value
    // arguments in its own frame. The service retains this callable until join.
    receiverTrace_.afterNextSample([this, inode = object.inode] {
      return changePermission(inode, Permission{0000});
    });
  };
  auto expectRevokedWithoutData = [&] {
    const auto trace = receiverTrace_.snapshot();
    EXPECT_EQ(trace.samples, 1u);
    EXPECT_EQ(trace.acceptedSamples, 1u);
    EXPECT_EQ(trace.completedHooks, 1u);
    EXPECT_EQ(trace.hookError, 0u);
    EXPECT_EQ(trace.calls, (std::array<size_t, 3>{}));
    auto txn = kv_->createReadWriteTransaction();
    auto inode = blockingWait(Inode::load(*txn, object.inode));
    ASSERT_OK(inode);
    ASSERT_TRUE(inode->has_value());
    EXPECT_EQ((**inode).acl.perm, Permission{0000});
  };

  Mutation mutation;
  ASSERT_NO_FATAL_FAILURE(prepareInput(mutation, object, 0, 113));
  revokeAfterSample();
  ASSERT_ERROR(blockingWait(metaClient_->beginEcMutation(mutation.begin)), MetaCode::kNoPermission);
  ASSERT_NO_FATAL_FAILURE(expectRevokedWithoutData());
  EcOperationRecord preparing;
  {
    auto txn = kv_->createReadWriteTransaction();
    auto saved = blockingWait(EcCatalog::getOperation(*txn, object, mutation.begin.operation));
    ASSERT_OK(saved);
    ASSERT_EQ(saved->state, EcOperationState::Preparing);
    preparing = *saved;
    ASSERT_ERROR(blockingWait(EcCatalog::getManifest(*txn, object, 0, saved->candidate.revision)),
                 StatusCode::kKVStoreNotFound);
  }
  ASSERT_OK(blockingWait(changePermission(object.inode, Permission{0600})));
  receiverTrace_.reset();
  auto recovered = blockingWait(metaClient_->beginEcMutation(mutation.begin));
  ASSERT_OK(recovered);
  ASSERT_TRUE(serde::equals(preparing, recovered->record));
  ASSERT_NO_FATAL_FAILURE(finishPreparation(mutation, std::move(*recovered)));
  ASSERT_NO_FATAL_FAILURE(writeFragments(mutation));

  revokeAfterSample();
  ASSERT_ERROR(blockingWait(metaClient_->publishEcMutation(mutation.publish)), MetaCode::kNoPermission);
  ASSERT_NO_FATAL_FAILURE(expectRevokedWithoutData());
  {
    auto txn = kv_->createReadWriteTransaction();
    auto saved = blockingWait(EcCatalog::getOperation(*txn, object, mutation.begin.operation));
    ASSERT_OK(saved);
    ASSERT_TRUE(serde::equals(preparing, *saved));
    ASSERT_ERROR(blockingWait(EcCatalog::getManifest(*txn, object, 0, saved->candidate.revision)),
                 StatusCode::kKVStoreNotFound);
  }
  ASSERT_OK(blockingWait(changePermission(object.inode, Permission{0600})));
  receiverTrace_.reset();
  auto published = blockingWait(metaClient_->publishEcMutation(mutation.publish));
  ASSERT_OK(published);
  ASSERT_EQ(published->record.state, EcOperationState::Published);
  const auto acquire = readRequest(object);
  revokeAfterSample();
  ASSERT_ERROR(blockingWait(metaClient_->acquireEcRead(acquire)), MetaCode::kNoPermission);
  ASSERT_NO_FATAL_FAILURE(expectRevokedWithoutData());
  {
    auto txn = kv_->createReadWriteTransaction();
    ASSERT_ERROR(blockingWait(EcCatalog::getPin(*txn, object, acquire.pin)), StatusCode::kKVStoreNotFound);
    auto manifest = blockingWait(EcCatalog::getManifest(*txn, object, 0, published->record.candidate.revision));
    ASSERT_OK(manifest);
    EXPECT_EQ(manifest->pins, 0u);
  }
  ASSERT_OK(blockingWait(changePermission(object.inode, Permission{0600})));
  receiverTrace_.reset();
  auto pinned = blockingWait(metaClient_->acquireEcRead(acquire));
  ASSERT_OK(pinned);
  ASSERT_NO_FATAL_FAILURE(verifyRead(*pinned, mutation));
  auto replay = blockingWait(metaClient_->acquireEcRead(acquire));
  ASSERT_OK(replay);
  EXPECT_TRUE(serde::equals(pinned->manifest, replay->manifest));
  {
    auto txn = kv_->createReadWriteTransaction();
    auto manifest = blockingWait(EcCatalog::getManifest(*txn, object, 0, pinned->manifest.revision));
    ASSERT_OK(manifest);
    EXPECT_EQ(manifest->pins, 1u);
  }
  ASSERT_NO_FATAL_FAILURE(expectReferences(pinned->manifest, 1));
  RecordProperty("receiver_acl_interleaving", "real RPC61 sample -> committed FDB ACL removal -> Meta rejection");
}
