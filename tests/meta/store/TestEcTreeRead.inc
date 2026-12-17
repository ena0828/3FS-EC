// Real FDB transaction tests. Data fixtures assemble metadata through W0's
// existing private seam; they are not a production Data publication test.
using TreeReads = EcFileTreeReadCatalog;

// Match the production outer transaction: one Range ledger from the first
// catalog read through commit. Fixture::run remains W0 for tree-only work.
auto runTreeRead(Fixture &f, auto fn) {
  auto inner = f.engine->createReadWriteTransaction();
  Tx txn(*inner, TreeReads::transactionProfile());
  auto result = blockingWait(fn(txn));
  f.lastUsage = txn.usage();
  if (result) {
    auto committed = blockingWait(txn.commit());
    if (!committed) return decltype(result)(makeError(std::move(committed.error())));
  }
  return result;
}

void uniqueTreeReadInode(Fixture &f) {
  uint64_t number = 0;
  for (size_t n = 0; n < 8; ++n) number = (number << 8) | f.birth.object.incarnation.data[n];
  f.birth.object.inode = InodeId((number & InodeId::normalMax().u64()) | 0x101);
}

Result<EcFileOpenIntent> openTreeRead(Fixture &f, uint8_t rights = kEcSessionRead) {
  EcFileOpenIntent opening;
  opening.object = f.birth.object;
  opening.birth = f.birth.createRequest;
  opening.owner = f.birth.creator;
  opening.session = Uuid::random();
  opening.openRequest = Uuid::random();
  opening.rights = rights;
  auto saved = f.run([&](Tx &txn) -> CoTryTask<Void> {
    auto prior = co_await Inode::load(txn, f.birth.object.inode);
    CO_RETURN_ON_ERROR(prior);
    if (!*prior) {
      auto ctx = co_await Tree::open(txn, f.birth.object);
      CO_RETURN_ON_ERROR(ctx);
      auto root = co_await Tree::getRoot(*ctx);
      CO_RETURN_ON_ERROR(root);
      EcManifestLayoutV1 ec;
      ec.incarnation = f.birth.object.incarnation;
      ec.shardBytes = f.birth.shardBytes;
      Layout layout{ChainTableId(0), ChainTableVersion(0), ec.shardBytes, 10, ec};
      auto inode = Inode::newFile(f.birth.object.inode,
                                  Acl(f.birth.creator.uid, flat::Gid(103), Permission(0600)),
                                  layout,
                                  UtcClock::now());
      inode.asFile().length = root->visibleLength;
      CO_RETURN_ON_ERROR(co_await inode.store(txn));
    } else if (!(**prior).isFile() || !(**prior).asFile().layout.ecLayout() ||
               (**prior).asFile().layout.ecLayout()->incarnation != f.birth.object.incarnation) {
      co_return makeError(StatusCode::kTokenDuplicated, "private test inode collided");
    }
    flat::UserInfo user(f.birth.creator.uid, flat::Gid(103));
    auto session = co_await EcFileSessionCatalog::open(txn, user, opening);
    CO_RETURN_ON_ERROR(session);
    co_return Void{};
  });
  RETURN_ON_ERROR(saved);
  return opening;
}

EcTreeReadIntent treeReadIntent(const Fixture &f, const EcFileOpenIntent &opening, uint64_t offset, uint64_t length) {
  EcTreeReadIntent i;
  i.owner = opening.owner;
  i.session = opening.session;
  i.request = Uuid::random();
  i.range = Uuid::random();
  i.selection.object = f.birth.object;
  i.selection.offset = offset;
  i.selection.length = length;
  const uint64_t stripeBytes = uint64_t(f.birth.shardBytes) * 10;
  i.selection.pinCount = length ? (offset + length - 1) / stripeBytes - offset / stripeBytes + 1 : 0;
  for (size_t n = 0; n < i.selection.pinCount; ++n)
    i.selection.pins[n] = EcRangePin{offset / stripeBytes + n, Uuid::random()};
  return i;
}

TEST_F(TestEcFileTree, RealFdbTreeReadRetainsZeroSnapshotAndSessionAfterLostAcquireReply) {
  Fixture f;
  uniqueTreeReadInode(f);
  ASSERT_OK(f.initialize(true));
  auto root = f.root();
  ASSERT_OK(root);
  auto edit = f.edit(*root, 2);
  edit.visibleLength = 1287;
  ASSERT_OK(f.apply(edit));
  auto opening = openTreeRead(f);
  ASSERT_OK(opening);
  const auto intent = treeReadIntent(f, *opening, 639, 700);
  auto inner = f.engine->createReadWriteTransaction();
  Tx txn(*inner, TreeReads::transactionProfile());
  auto acquired = blockingWait(TreeReads::acquire(txn, intent));
  ASSERT_OK(acquired);
  ASSERT_OK(blockingWait(txn.commit()));  // The test deliberately discards the application acknowledgement.
  EXPECT_EQ(acquired->readableLength, 648u);
  ASSERT_EQ(acquired->stripeCount, 3u);
  for (size_t n = 0; n < 3; ++n) {
    EXPECT_EQ(acquired->stripes[n].slot.kind, EcTreeSlotKind::Zero);
    EXPECT_EQ(acquired->stripes[n].slot.stripe, n);
    EXPECT_FALSE(acquired->stripes[n].snapshot);
  }
  for (size_t n : {0u, 3u}) {
    ASSERT_ERROR(runTreeRead(f, [&](Tx &t) { return TreeReads::reserveRangeRead(t, intent, n); }),
                 StatusCode::kInvalidArg);
    EXPECT_EQ(f.lastUsage.mutationBytes, 0u);
  }
  auto replay = runTreeRead(f, [&](Tx &t) { return TreeReads::acquire(t, intent); });
  ASSERT_OK(replay);
  EXPECT_TRUE(same(*acquired, *replay));
  auto changed = intent;
  ++changed.selection.length;
  ASSERT_ERROR(runTreeRead(f, [&](Tx &t) { return TreeReads::acquire(t, changed); }), StatusCode::kTokenMismatch);
  auto writer = openTreeRead(f, kEcSessionWrite);
  ASSERT_OK(writer);
  auto forbidden = treeReadIntent(f, *writer, 0, 1);
  ASSERT_ERROR(runTreeRead(f, [&](Tx &t) { return TreeReads::acquire(t, forbidden); }), MetaCode::kNoPermission);
  auto closed =
      f.run([&](Tx &t) { return EcFileSessionCatalog::close(t, f.birth.object, opening->session, opening->owner); });
  ASSERT_OK(closed);
  EXPECT_EQ(closed->state, EcFileSessionState::Closing);
  EXPECT_EQ(closed->activeReadRanges, 1u);
  auto next = treeReadIntent(f, *opening, 0, 1);
  ASSERT_ERROR(runTreeRead(f, [&](Tx &t) { return TreeReads::acquire(t, next); }), StatusCode::kTokenStale);
  ASSERT_OK(runTreeRead(f, [&](Tx &t) { return TreeReads::query(t, intent); }));
  folly::test::TemporaryDirectory keys;
  const auto path = keys.path() / "control.key";
  {
    std::ofstream file(path.string(), std::ios::binary);
    file << std::string(32, 'r');
    ASSERT_TRUE(file.good());
  }
  ASSERT_EQ(::chmod(path.c_str(), 0600), 0);
  auto key = storage::EcScopeControlKey::loadFile(std::filesystem::path(path.string()));
  ASSERT_OK(key);
  const auto authority = Uuid::random();
  const std::array<Uuid, 8> revocations{};
  ASSERT_OK(runTreeRead(f, [&](Tx &t) { return TreeReads::startClosing(t, intent, authority, revocations); }));
  ASSERT_OK(runTreeRead(f, [&](Tx &t) { return TreeReads::finishRelease(t, intent, **key); }));
  ASSERT_OK(runTreeRead(f, [&](Tx &t) { return TreeReads::finishRelease(t, intent, **key); }));
  // A Zero-only range has no Storage receipt and needs no observation key.
  ASSERT_OK(runTreeRead(f, [&](Tx &t) { return TreeReads::observe(t, intent, makeError(StatusCode::kInvalidConfig)); }));
  EXPECT_EQ(f.lastUsage.mutationBytes, 0u);
  closed = f.run([&](Tx &t) { return EcFileSessionCatalog::get(t, f.birth.object, opening->session, opening->owner); });
  ASSERT_OK(closed);
  EXPECT_EQ(closed->state, EcFileSessionState::Closed);
  EXPECT_EQ(closed->activeReadRanges, 0u);

  // The prior two-commit implementation could stop with a durable Closing
  // record and one live session hold even when the range contained no Data.
  auto oldSession = openTreeRead(f);
  ASSERT_OK(oldSession);
  const auto legacy = treeReadIntent(f, *oldSession, 639, 700);
  auto held = runTreeRead(f, [&](Tx &t) { return TreeReads::acquire(t, legacy); });
  ASSERT_OK(held);
  ASSERT_EQ(held->state, EcTreeReadState::Active);
  ASSERT_EQ(held->stripeCount, 3u);
  for (const auto &entry : held->stripes) ASSERT_FALSE(entry.snapshot);
  held->state = EcTreeReadState::Closing;
  held->closeAuthority = authority;
  ASSERT_OK(runTreeRead(f, [&](Tx &t) {
    return store(t, idKey(kv::KeyPrefix::EcFileTreeReadRange, f.birth.object, legacy.range), *held);
  }));
  auto pending = f.run([&](Tx &t) {
    return EcFileSessionCatalog::close(t, f.birth.object, oldSession->session, oldSession->owner);
  });
  ASSERT_OK(pending);
  ASSERT_EQ(pending->state, EcFileSessionState::Closing);
  ASSERT_EQ(pending->activeReadRanges, 1u);
  auto recover = runTreeRead(f, [&](Tx &t) { return TreeReads::startClosing(t, legacy, authority, revocations); });
  ASSERT_OK(recover);
  ASSERT_TRUE(same(*recover, *held));
  ASSERT_EQ(f.lastUsage.mutationBytes, 0u);
  auto finish = [&](Tx &t) { return TreeReads::finishRelease(t, legacy, **key); };
  auto released = runTreeRead(f, finish);
  ASSERT_OK(released);
  ASSERT_EQ(released->state, EcTreeReadState::Released);
  EXPECT_GT(f.lastUsage.mutationBytes, 0u);
  auto repeated = runTreeRead(f, finish);
  ASSERT_OK(repeated);
  EXPECT_TRUE(same(*repeated, *released));
  EXPECT_EQ(f.lastUsage.mutationBytes, 0u);
  auto complete = f.run([&](Tx &t) {
    return EcFileSessionCatalog::get(t, f.birth.object, oldSession->session, oldSession->owner);
  });
  ASSERT_OK(complete);
  EXPECT_EQ(complete->state, EcFileSessionState::Closed);
  EXPECT_EQ(complete->activeReadRanges, 0u);
}

TEST_F(TestEcFileTree, RealFdbEmptyAndZeroRangesReleaseOnceAcrossSessionCloseConflict) {
  Fixture f;
  uniqueTreeReadInode(f);
  ASSERT_OK(f.initialize(true));
  auto root = f.root();
  ASSERT_OK(root);
  auto edit = f.edit(*root, 2);
  edit.visibleLength = 1287;
  ASSERT_OK(f.apply(edit));
  auto opening = openTreeRead(f);
  ASSERT_OK(opening);
  const std::array intents{treeReadIntent(f, *opening, 639, 700),
                           treeReadIntent(f, *opening, 1287, 1),
                           treeReadIntent(f, *opening, 1, 0)};
  for (const auto &intent : intents) {
    auto active = runTreeRead(f, [&](Tx &t) { return TreeReads::acquire(t, intent); });
    ASSERT_OK(active);
    ASSERT_EQ(active->state, EcTreeReadState::Active);
    ASSERT_EQ(active->stripeCount, intent.selection.offset == 639 ? 3u : 0u);
    for (const auto &slot : active->stripes) ASSERT_FALSE(slot.snapshot);
  }

  const auto authority = Uuid::random();
  const std::array<Uuid, 8> revocations{};
  auto invalid = revocations;
  invalid[0] = Uuid::random();
  ASSERT_ERROR(runTreeRead(f, [&](Tx &t) { return TreeReads::startClosing(t, intents[0], authority, invalid); }),
               StatusCode::kDataCorruption);
  EXPECT_EQ(f.lastUsage.mutationBytes, 0u);
  // Session closure wins. The uncommitted terminal decision must not
  // escape or consume the first hold.
  auto inner = f.engine->createReadWriteTransaction();
  Tx interrupted(*inner, TreeReads::transactionProfile());
  auto pending = blockingWait(TreeReads::startClosing(interrupted, intents[0], authority, revocations));
  ASSERT_OK(pending);
  ASSERT_EQ(pending->state, EcTreeReadState::Released);
  auto session =
      f.run([&](Tx &t) { return EcFileSessionCatalog::close(t, f.birth.object, opening->session, opening->owner); });
  ASSERT_OK(session);
  ASSERT_EQ(session->state, EcFileSessionState::Closing);
  ASSERT_EQ(session->activeReadRanges, intents.size());
  ASSERT_ERROR(blockingWait(interrupted.commit()), TransactionCode::kConflict);

  for (size_t i = 0; i < intents.size(); ++i) {
    SCOPED_TRACE(i);
    const auto &intent = intents[i];
    auto active = runTreeRead(f, [&](Tx &t) { return TreeReads::query(t, intent); });
    ASSERT_OK(active);
    ASSERT_EQ(active->state, EcTreeReadState::Active);
    auto release = [&](Tx &t) { return TreeReads::startClosing(t, intent, authority, revocations); };
    ASSERT_OK(runTreeRead(f, release));  // Discard this committed reply.
    EXPECT_GT(f.lastUsage.mutationBytes, 0u);
    auto replay = runTreeRead(f, release);
    ASSERT_OK(replay);
    EXPECT_EQ(f.lastUsage.mutationBytes, 0u);
    ASSERT_EQ(replay->state, EcTreeReadState::Released);
    EXPECT_EQ(replay->closeAuthority, authority);
    EXPECT_EQ(replay->revocations, revocations);
    auto wrong = Uuid::random();
    ASSERT_ERROR(runTreeRead(f, [&](Tx &t) { return TreeReads::startClosing(t, intent, wrong, revocations); }),
                 StatusCode::kTokenMismatch);
    EXPECT_EQ(f.lastUsage.mutationBytes, 0u);
    auto seen = runTreeRead(f, [&](Tx &t) { return TreeReads::acquire(t, intent); });
    ASSERT_OK(seen);
    EXPECT_TRUE(same(*seen, *replay));
    EXPECT_EQ(f.lastUsage.mutationBytes, 0u);
    session = f.run([&](Tx &t) { return EcFileSessionCatalog::get(t, f.birth.object, opening->session, opening->owner); });
    ASSERT_OK(session);
    const auto remaining = intents.size() - i - 1;
    EXPECT_EQ(session->activeReadRanges, remaining);
    EXPECT_EQ(session->state, remaining ? EcFileSessionState::Closing : EcFileSessionState::Closed);
  }
}

TEST_F(TestEcFileTree, RealFdbTreeRangeClosingFencesIssuanceAndWaitsForAllActualStorageAcks) {
  Fixture f;
  uniqueTreeReadInode(f);
  ASSERT_OK(f.initialize(true));
  auto metadata = f.metadata();
  ASSERT_OK(metadata);
  SourcePinTargetFixture target;
  ASSERT_NO_FATAL_FAILURE(target.initialize(*metadata));
  auto slot = f.run([&](Tx &t) { return detail::EcFileTreeTestAccess::assemble(t, f.birth, *metadata); });
  ASSERT_OK(slot);
  auto root = f.root();
  ASSERT_OK(root);
  auto edit = f.edit(*root);
  edit.replacement = *slot;
  edit.visibleLength = 641;
  ASSERT_OK(f.apply(edit, true));
  auto opening = openTreeRead(f);
  ASSERT_OK(opening);
  auto intent = treeReadIntent(f, *opening, 0, 641);
  auto original = runTreeRead(f, [&](Tx &t) { return TreeReads::acquire(t, intent); });
  ASSERT_OK(original);
  auto current = f.root();
  ASSERT_OK(current);
  ASSERT_OK(f.apply(f.edit(*current)));
  for (int level = 15; level >= 0; --level) ASSERT_OK(f.reclaim(edit.nodeIds[level]));
  auto held = f.run([&](Tx &t) {
    return require<EcTreeManifestHolds>(t, manifestKey(kv::KeyPrefix::EcTreeManifest, f.birth.object, 0, slot->revision));
  });
  ASSERT_OK(held);
  ASSERT_EQ(held->treeHolds, 0u);
  // The prior acquire committed. A repeated business request must recover its
  // stored snapshot even after the old leaf has been reclaimed.
  auto recovered = runTreeRead(f, [&](Tx &t) { return TreeReads::acquire(t, intent); });
  ASSERT_OK(recovered);
  EXPECT_TRUE(same(*original, *recovered));
  EXPECT_EQ(f.lastUsage.mutationBytes, 0u);
  ASSERT_TRUE(recovered->stripes[0].snapshot);
  auto withoutKey = [&](Tx &t) { return TreeReads::observe(t, intent, makeError(StatusCode::kInvalidConfig)); };
  ASSERT_OK(runTreeRead(f, withoutKey));
  EXPECT_EQ(recovered->stripes[0].snapshot->pin, intent.selection.pins[0].pin);
  auto retained = f.run([&](Tx &t) { return EcCatalog::getManifest(t, f.birth.object, 0, slot->revision); });
  ASSERT_OK(retained);
  EXPECT_EQ(retained->pins, 1u);
  auto session =
      f.run([&](Tx &t) { return EcFileSessionCatalog::close(t, f.birth.object, opening->session, opening->owner); });
  ASSERT_OK(session);
  EXPECT_EQ(session->state, EcFileSessionState::Closing);
  EXPECT_EQ(session->activeReadRanges, 1u);
  auto inner = f.engine->createReadWriteTransaction();
  Tx issuing(*inner, TreeReads::transactionProfile());
  auto reservation = blockingWait(TreeReads::reserveRangeRead(issuing, intent, 0));
  ASSERT_OK(reservation);
  EXPECT_TRUE(same(reservation->range, *recovered));
  EXPECT_EQ(reservation->source.record().issuanceSequence, 1u);
  std::array<Uuid, 8> revocations{};
  revocations[0] = Uuid::random();
  auto closing = runTreeRead(f, [&](Tx &t) { return TreeReads::startClosing(t, intent, target.authority, revocations); });
  ASSERT_OK(closing);
  ASSERT_EQ(closing->stripeCount, 2u);
  EXPECT_EQ(closing->stripes[1].slot.kind, EcTreeSlotKind::Zero);
  EXPECT_EQ(closing->state, EcTreeReadState::Closing);
  ASSERT_ERROR(blockingWait(issuing.commit()), TransactionCode::kConflict);
  ASSERT_ERROR(runTreeRead(f, [&](Tx &t) { return TreeReads::reserveRangeRead(t, intent, 0); }),
               StatusCode::kTokenStale);
  EXPECT_EQ(f.lastUsage.mutationBytes, 0u);
  auto drain = runTreeRead(f, [&](Tx &t) { return TreeReads::closingSource(t, intent, 0); });
  ASSERT_OK(drain);
  ASSERT_OK(runTreeRead(f, withoutKey));
  for (size_t n = 0; n < 12; ++n) {
    if (n == 11)
      ASSERT_ERROR(runTreeRead(f, [&](Tx &t) { return TreeReads::finishRelease(t, intent, *target.key); }),
                   StatusCode::kTokenStale);
    auto request =
        EcV2DrainCatalog::makeRequest(*drain, n, storage::EcScopeControlAction::Revoke, *target.key, 1700000000);
    ASSERT_OK(request);
    auto ack =
        blockingWait(target.control->execute(storage::EcScopeControlAction::Revoke, *request, target.physical[n]));
    ASSERT_OK(ack);
    auto evidence = EcVerifiedDrainAck::verify(*target.key, *drain, n, *request, *ack);
    ASSERT_OK(evidence);
    if (n == 0) {
      // A valid endpoint receipt cannot certify a different metadata snapshot.
      auto differentRevision = *drain;
      ++differentRevision.identity.revision;
      auto other = EcVerifiedDrainAck::verify(*target.key, differentRevision, n, *request, *ack);
      ASSERT_OK(other);
      ASSERT_ERROR(runTreeRead(f, [&](Tx &t) { return TreeReads::recordVerifiedAck(t, intent, 0, *target.key, *other); }),
                   StatusCode::kTokenMismatch);
      auto wrongBinding = runTreeRead(f, [&](Tx &t) -> CoTryTask<EcV2DrainRecord> {
        auto id = idKey(kv::KeyPrefix::EcFileTreeReadRange, intent.selection.object, intent.range);
        auto range = co_await require<EcTreeReadRecord>(t, id);
        CO_RETURN_ON_ERROR(range);
        range->revocations[0] = Uuid::random();
        CO_RETURN_ON_ERROR(co_await store(t, std::move(id), *range));
        co_return co_await TreeReads::recordVerifiedAck(t, intent, 0, *target.key, *evidence);
      });
      ASSERT_ERROR(wrongBinding, StatusCode::kDataCorruption);

      // Updating even the final protection account invalidates an in-flight
      // receipt transaction. The same signed ACK must be admissible on retry.
      auto attempt = f.engine->createReadWriteTransaction();
      Tx pending(*attempt, TreeReads::transactionProfile());
      ASSERT_OK(blockingWait(TreeReads::recordVerifiedAck(pending, intent, 0, *target.key, *evidence)));
      auto account = allocationKey(kv::KeyPrefix::EcTreeSourceAllocation, metadata->allocations.back().fragment.identity);
      ASSERT_OK(account);
      ASSERT_OK(runTreeRead(f, [&](Tx &t) -> CoTryTask<Void> {
        auto count = co_await require<EcTreeSourceAllocationRecord>(t, *account);
        CO_RETURN_ON_ERROR(count);
        ++count->registered;
        ++count->released;
        co_return co_await store(t, *account, *count);
      }));
      ASSERT_ERROR(blockingWait(pending.commit()), TransactionCode::kConflict);
      auto unchanged = runTreeRead(f, [&](Tx &t) { return TreeReads::closingSource(t, intent, 0); });
      ASSERT_OK(unchanged);
      EXPECT_FALSE(unchanged->observations[n]);
    }
    ASSERT_OK(
        runTreeRead(f, [&](Tx &t) { return TreeReads::recordVerifiedAck(t, intent, 0, *target.key, *evidence); }));
  }
  auto finish = [&](Tx &t) { return TreeReads::finishRelease(t, intent, *target.key); };
  auto observe = [&](Tx &t) { return TreeReads::observe(t, intent, target.key.get()); };
  auto competing = f.engine->createReadWriteTransaction();
  Tx losing(*competing, TreeReads::transactionProfile());
  ASSERT_OK(blockingWait(finish(losing)));
  auto released = runTreeRead(f, finish);
  ASSERT_OK(released);
  EXPECT_EQ(released->state, EcTreeReadState::Released);
  ASSERT_ERROR(blockingWait(losing.commit()), TransactionCode::kConflict);
  ASSERT_ERROR(runTreeRead(f, withoutKey), StatusCode::kInvalidConfig);
  EXPECT_EQ(f.lastUsage.mutationBytes, 0u);
  {
    // A different key cannot authenticate this historical ACK. The failed
    // observation must leave the committed range and its counters untouched.
    const auto path = target.keys.path() / "other.key";
    {
      std::ofstream file(path.string(), std::ios::binary);
      file << std::string(32, 'r');
      ASSERT_TRUE(file.good());
    }
    ASSERT_EQ(::chmod(path.c_str(), 0600), 0);
    auto other = storage::EcScopeControlKey::loadFile(std::filesystem::path(path.string()));
    ASSERT_OK(other);
    ASSERT_ERROR(runTreeRead(f, [&](Tx &t) { return TreeReads::observe(t, intent, other->get()); }),
                 StatusCode::kAuthenticationFail);
    EXPECT_EQ(f.lastUsage.mutationBytes, 0u);
  }
  {
    auto raw = f.engine->createReadWriteTransaction();
    Tx txn(*raw, TreeReads::transactionProfile());
    const auto id = idKey(kv::KeyPrefix::EcTreeSourcePin, f.birth.object, intent.selection.pins[0].pin);
    auto source = blockingWait(require<EcTreeSourcePinRecord>(txn, id));
    ASSERT_OK(source);
    ASSERT_TRUE(source->drain && source->drain->observations[11]);
    const auto reject = [&](status_code_t expected) {
      const auto before = txn.usage().mutationBytes;
      ASSERT_ERROR(blockingWait(observe(txn)), expected);
      ASSERT_ERROR(blockingWait(finish(txn)), expected);
      EXPECT_EQ(txn.usage().mutationBytes, before);
    };
    // Each change is confined to this uncommitted transaction. A damaged
    // boot nonce is still well formed and must fail authentication.
    auto changed = *source;
    changed.drain->observations[11]->ack.claims.bootNonce = Uuid::random();
    ASSERT_OK(blockingWait(store(txn, id, changed)));
    ASSERT_NO_FATAL_FAILURE(reject(StatusCode::kAuthenticationFail));
    changed = *source;
    changed.drain->identity.revocationId = Uuid::random();
    ASSERT_OK(blockingWait(store(txn, id, changed)));
    ASSERT_NO_FATAL_FAILURE(reject(StatusCode::kDataCorruption));
    changed = *source;
    changed.drain->observations[11].reset();
    ASSERT_OK(blockingWait(store(txn, id, changed)));
    ASSERT_NO_FATAL_FAILURE(reject(StatusCode::kDataCorruption));
    ASSERT_OK(blockingWait(txn.clear(id)));
    ASSERT_NO_FATAL_FAILURE(reject(StatusCode::kDataCorruption));
  }
  auto replay = runTreeRead(f, finish);
  ASSERT_OK(replay);
  EXPECT_TRUE(same(*replay, *released));
  EXPECT_EQ(f.lastUsage.mutationBytes, 0u);
  auto observed = runTreeRead(f, observe);
  ASSERT_OK(observed);
  EXPECT_TRUE(same(*observed, *released));
  EXPECT_EQ(f.lastUsage.mutationBytes, 0u);
  const auto lookup = f.lastUsage;
  auto repeat = [&](Tx &t) { return TreeReads::acquire(t, intent, target.key.get()); };
  auto closeAgain = [&](Tx &t) {
    return TreeReads::startClosing(t, intent, target.authority, revocations, target.key.get());
  };
  ASSERT_OK(runTreeRead(f, repeat));
  EXPECT_EQ(f.lastUsage.keyOperations, lookup.keyOperations);
  EXPECT_EQ(f.lastUsage.mutationBytes, 0u);
  ASSERT_OK(runTreeRead(f, closeAgain));
  EXPECT_EQ(f.lastUsage.keyOperations, lookup.keyOperations);
  EXPECT_EQ(f.lastUsage.mutationBytes, 0u);
  ASSERT_ERROR(runTreeRead(f, [&](Tx &t) { return TreeReads::acquire(t, intent); }), StatusCode::kInvalidConfig);
  ASSERT_ERROR(runTreeRead(f, [&](Tx &t) { return TreeReads::startClosing(t, intent, target.authority, revocations); }),
               StatusCode::kInvalidConfig);
  session =
      f.run([&](Tx &t) { return EcFileSessionCatalog::get(t, f.birth.object, opening->session, opening->owner); });
  ASSERT_OK(session);
  EXPECT_EQ(session->state, EcFileSessionState::Closed);
  EXPECT_EQ(session->activeReadRanges, 0u);
  auto history = f.run([&](Tx &t) { return EcCatalog::getManifest(t, f.birth.object, 0, slot->revision); });
  ASSERT_OK(history);
  EXPECT_EQ(history->pins, 0u);
}

TEST_F(TestEcFileTree, RealFdbLiveDataSlotRequiresTreeHoldEvenWithAnExistingReader) {
  Fixture f;
  uniqueTreeReadInode(f);
  ASSERT_OK(f.initialize(true));
  auto metadata = f.metadata();
  ASSERT_OK(metadata);
  auto slot = f.run([&](Tx &t) { return detail::EcFileTreeTestAccess::assemble(t, f.birth, *metadata); });
  ASSERT_OK(slot);
  const auto key = manifestKey(kv::KeyPrefix::EcTreeManifest, f.birth.object, 0, slot->revision);
  auto fresh = f.run([&](Tx &t) { return require<EcTreeManifestHolds>(t, key); });
  ASSERT_OK(fresh);
  ASSERT_EQ(fresh->treeHolds, 0u);
  auto root = f.root();
  ASSERT_OK(root);
  auto edit = f.edit(*root);
  edit.replacement = *slot;
  edit.visibleLength = slot->logicalLength;
  ASSERT_OK(f.apply(edit, true));
  auto opening = openTreeRead(f);
  ASSERT_OK(opening);
  const auto first = treeReadIntent(f, *opening, 0, 1);
  const auto second = treeReadIntent(f, *opening, 0, 1);
  auto raw = f.engine->createReadWriteTransaction();
  Tx txn(*raw, TreeReads::transactionProfile());
  auto retained = blockingWait(TreeReads::acquire(txn, first));
  ASSERT_OK(retained);
  ASSERT_TRUE(retained->stripes[0].snapshot);
  auto live = blockingWait(require<EcTreeManifestHolds>(txn, key));
  ASSERT_OK(live);
  ASSERT_EQ(live->treeHolds, 1u);
  // Model a lost leaf reference without changing the descriptor, allocation
  // bindings, fragment references, or the read pin. Discard the transaction.
  live->treeHolds = 0;
  ASSERT_OK(blockingWait(store(txn, key, *live)));
  auto replay = blockingWait(TreeReads::acquire(txn, first));
  ASSERT_OK(replay);
  EXPECT_TRUE(same(*retained, *replay));
  ASSERT_ERROR(blockingWait(TreeReads::acquire(txn, second)), StatusCode::kDataCorruption);
}

void recordTreeAck(Fixture &f, SourcePinTargetFixture &target, const EcTreeReadIntent &intent,
                   const EcV2DrainRecord &drain, size_t stripe, size_t endpoint) {
  auto request = EcV2DrainCatalog::makeRequest(drain, endpoint, storage::EcScopeControlAction::Revoke,
                                               *target.key, 1700000000);
  ASSERT_OK(request);
  auto ack = blockingWait(
      target.control->execute(storage::EcScopeControlAction::Revoke, *request, target.physical[endpoint]));
  ASSERT_OK(ack);
  auto evidence = EcVerifiedDrainAck::verify(*target.key, drain, endpoint, *request, *ack);
  ASSERT_OK(evidence);
  ASSERT_OK(runTreeRead(f, [&](Tx &t) { return TreeReads::recordVerifiedAck(t, intent, stripe, *target.key, *evidence); }));
}

TEST_F(TestEcFileTree, RealFdbTreeReadAckBatchPreservesRevisionConflictsAndRecovery) {
  Fixture f;
  uniqueTreeReadInode(f);
  ASSERT_OK(f.initialize(true));
  auto metadata = f.metadata();
  ASSERT_OK(metadata);
  SourcePinTargetFixture target;
  ASSERT_NO_FATAL_FAILURE(target.initialize(*metadata));
  auto slot = f.run([&](Tx &t) { return detail::EcFileTreeTestAccess::assemble(t, f.birth, *metadata); });
  ASSERT_OK(slot);
  auto root = f.root();
  ASSERT_OK(root);
  auto edit = f.edit(*root);
  edit.replacement = *slot;
  edit.visibleLength = slot->logicalLength;
  ASSERT_OK(f.apply(edit, true));
  auto opening = openTreeRead(f);
  ASSERT_OK(opening);
  auto intent = treeReadIntent(f, *opening, 0, 1);
  ASSERT_OK(runTreeRead(f, [&](Tx &t) { return TreeReads::acquire(t, intent); }));
  ASSERT_OK(runTreeRead(f, [&](Tx &t) { return TreeReads::reserveRangeRead(t, intent, 0); }));
  std::array<Uuid, 8> revocations{};
  revocations[0] = Uuid::random();
  auto close = [&](Tx &t) { return TreeReads::startClosing(t, intent, target.authority, revocations); };
  ASSERT_OK(runTreeRead(f, close));
  const auto reload = [&] {
    return runTreeRead(f, [&](Tx &t) { return TreeReads::closingSource(t, intent, 0); });
  };
  auto drain = reload();
  ASSERT_OK(drain);
  ASSERT_EQ(drain->identity.endpoints.count, 12);
  std::vector<EcVerifiedDrainAck> evidence;
  for (size_t n = 0; n < 12; ++n) {
    auto request = EcV2DrainCatalog::makeRequest(*drain, n, storage::EcScopeControlAction::Revoke,
                                                *target.key, 1700000000);
    ASSERT_OK(request);
    auto ack = blockingWait(
        target.control->execute(storage::EcScopeControlAction::Revoke, *request, target.physical[n]));
    ASSERT_OK(ack);
    auto verified = EcVerifiedDrainAck::verify(*target.key, *drain, n, *request, *ack);
    ASSERT_OK(verified);
    evidence.push_back(*verified);
    if (n == 7) {
      auto other = *drain;
      ++other.identity.revision;
      auto changed = EcVerifiedDrainAck::verify(*target.key, other, n, *request, *ack);
      ASSERT_OK(changed);
      evidence.back() = *changed;
      ASSERT_ERROR(runTreeRead(f, [&](Tx &t) {
        return TreeReads::recordVerifiedAcks(t, intent, 0, *target.key, evidence);
      }), StatusCode::kTokenMismatch);
      EXPECT_EQ(f.lastUsage.mutationBytes, 0u);
      evidence.back() = *verified;
    }
  }
  const auto all = std::span<const EcVerifiedDrainAck>(evidence);
  const auto first = [&](Tx &t) { return TreeReads::recordVerifiedAcks(t, intent, 0, *target.key, all.first(8)); };
  const auto end = [&](Tx &t) { return TreeReads::recordVerifiedAcks(t, intent, 0, *target.key, all.last(4)); };
  const auto finish = [&](Tx &t) { return TreeReads::finishRelease(t, intent, *target.key); };
  // A change to the final source account must invalidate the entire group
  // even though none of the first eight ACKs came from this endpoint.
  auto key = allocationKey(kv::KeyPrefix::EcTreeSourceAllocation, metadata->allocations.back().fragment.identity);
  ASSERT_OK(key);
  auto original = runTreeRead(f, [&](Tx &t) { return require<EcTreeSourceAllocationRecord>(t, *key); });
  ASSERT_OK(original);
  for (auto mode : {Tx::SourceAccountReads::Points, Tx::SourceAccountReads::BoundedSpan}) {
    auto raw = f.engine->createReadWriteTransaction();
    Tx tx(*raw, TreeReads::transactionProfile(), mode);
    ASSERT_OK(blockingWait(first(tx)));
    ASSERT_OK(runTreeRead(f, [&](Tx &t) { return store(t, *key, *original); }));
    ASSERT_ERROR(blockingWait(tx.commit()), TransactionCode::kConflict);
    auto unchanged = reload();
    ASSERT_OK(unchanged);
    EXPECT_TRUE(same(*drain, *unchanged));
  }
  ASSERT_OK(runTreeRead(f, first));
  EXPECT_GT(f.lastUsage.mutationBytes, 0u);
  ASSERT_OK(runTreeRead(f, close));
  auto resumed = reload();
  ASSERT_OK(resumed);
  for (size_t n = 0; n < 12; ++n) EXPECT_EQ(bool(resumed->observations[n]), n < 8);
  ASSERT_OK(runTreeRead(f, first));
  EXPECT_EQ(f.lastUsage.mutationBytes, 0u);
  ASSERT_ERROR(runTreeRead(f, finish), StatusCode::kTokenStale);
  ASSERT_OK(runTreeRead(f, end));
  auto released = runTreeRead(f, finish);
  ASSERT_OK(released);
  EXPECT_EQ(released->state, EcTreeReadState::Released);
  ASSERT_OK(runTreeRead(f, end));
  EXPECT_EQ(f.lastUsage.mutationBytes, 0u);
  auto closed =
      f.run([&](Tx &t) { return EcFileSessionCatalog::close(t, f.birth.object, opening->session, opening->owner); });
  ASSERT_OK(closed);
  EXPECT_EQ(closed->activeReadRanges, 0u);
  EXPECT_EQ(closed->state, EcFileSessionState::Closed);
}

TEST_F(TestEcFileTree, RealFdbTreeReadFreshAcquireKeepsLastFragmentConflict) {
  Fixture f;
  uniqueTreeReadInode(f);
  ASSERT_OK(f.initialize(true));
  const uint64_t stripeBytes = uint64_t(f.birth.shardBytes) * 10;
  SourcePinTargetFixture target;
  // Adjacent Data slots on opposite sides of a leaf boundary.
  for (uint64_t stripe : {15u, 16u}) {
    auto metadata = f.metadata(stripe);
    ASSERT_OK(metadata);
    if (stripe == 15) {
      ASSERT_NO_FATAL_FAILURE(target.initialize(*metadata));
    }
    auto slot = f.run([&](Tx &t) { return detail::EcFileTreeTestAccess::assemble(t, f.birth, *metadata); });
    ASSERT_OK(slot);
    auto root = f.root();
    ASSERT_OK(root);
    auto edit = f.edit(*root, stripe);
    edit.replacement = *slot;
    edit.visibleLength = stripe * stripeBytes + slot->logicalLength;
    ASSERT_OK(f.apply(edit, true));
  }
  auto opening = openTreeRead(f);
  ASSERT_OK(opening);
  size_t oneSlotKeys = 0;
  {
    auto raw = f.engine->createReadWriteTransaction();
    Tx single(*raw, TreeReads::transactionProfile());
    auto first = treeReadIntent(f, *opening, 15 * stripeBytes, 1);
    auto range = blockingWait(TreeReads::acquire(single, first));
    ASSERT_OK(range);
    ASSERT_EQ(range->stripeCount, 1u);
    ASSERT_TRUE(range->stripes[0].snapshot);
    oneSlotKeys = single.usage().keyOperations;
  }
  const auto intent = treeReadIntent(f, *opening, 15 * stripeBytes, stripeBytes + 1);
  auto raw = f.engine->createReadWriteTransaction();
  Tx pending(*raw, TreeReads::transactionProfile());
  auto range = blockingWait(TreeReads::acquire(pending, intent));
  ASSERT_OK(range);
  ASSERT_EQ(range->stripeCount, 2u);
  ASSERT_TRUE(range->stripes[0].snapshot);
  ASSERT_TRUE(range->stripes[1].snapshot);
  const auto twoSlotKeys = pending.usage().keyOperations;
  const auto pinKey = idKey(kv::KeyPrefix::EcTreeSourcePin, f.birth.object, intent.selection.pins[1].pin);
  auto source = blockingWait(require<EcTreeSourcePinRecord>(pending, pinKey));
  ASSERT_OK(source);
  ASSERT_EQ(source->intent.slot.stripe, 16u);
  const auto &last = source->manifest.fragments.back().identity;
  auto refKey = allocationKey(kv::KeyPrefix::EcFragmentRef, last);
  ASSERT_OK(refKey);
  // Never read this reference through pending in the test. Only the real
  // acquisition can add its read conflict. Rewrite identical bytes separately.
  auto saved = f.run([&](Tx &t) { return EcCatalog::getFragmentRef(t, last); });
  ASSERT_OK(saved);
  ASSERT_OK(f.run([&](Tx &t) { return store(t, *refKey, *saved); }));
  ASSERT_ERROR(blockingWait(pending.commit()), TransactionCode::kConflict);
  {
    // Replay a lookup followed by independent exact pinning. The extra tree
    // walk is absent from the range path. Neither path rereads the permanent
    // manifest or the twelve bindings after the lookup has validated them.
    auto inner = f.engine->createReadWriteTransaction();
    Tx reference(*inner, TreeReads::transactionProfile());
    auto context = blockingWait(Tree::open(reference, f.birth.object));
    ASSERT_OK(context);
    ASSERT_OK(blockingWait(Tree::getRoot(*context)));
    const auto sharedKeys = reference.usage().keyOperations;
    auto slot = blockingWait(Tree::lookup(*context, 16));
    ASSERT_OK(slot);
    ASSERT_TRUE(same(*slot, source->intent.slot));
    const auto duplicateKeys = reference.usage().keyOperations;
    EXPECT_EQ(duplicateKeys, 83u);
    ASSERT_OK(blockingWait(EcTreeSourcePinCatalog::pinExactSource(reference, source->intent)));
    const auto separate = reference.usage().keyOperations - sharedKeys;
    EXPECT_EQ(twoSlotKeys + duplicateKeys, oneSlotKeys + separate);
    // 65 conflict reads in the walk, 6 scope lookups, 12 * 4 physical
    // accounting operations, and 2 writes for the manifest and pin.
    EXPECT_EQ(twoSlotKeys, oneSlotKeys + 121u);
    RecordProperty("first_stripe_ops", std::to_string(oneSlotKeys));
    RecordProperty("two_stripes_ops", std::to_string(twoSlotKeys));
  }
  {
    // A corrupt final reference in this attempt must still prevent acquisition.
    // No damage, session retention or earlier pin is committed.
    auto inner = f.engine->createReadWriteTransaction();
    Tx corrupt(*inner, TreeReads::transactionProfile());
    auto damaged = *saved;
    damaged.references = 0;
    ASSERT_OK(blockingWait(store(corrupt, *refKey, damaged)));
    ASSERT_ERROR(blockingWait(TreeReads::acquire(corrupt, intent)), StatusCode::kDataCorruption);
    auto pin = blockingWait(corrupt.get(pinKey));
    ASSERT_OK(pin);
    EXPECT_FALSE(*pin);
  }
  auto session =
      f.run([&](Tx &t) { return EcFileSessionCatalog::get(t, f.birth.object, opening->session, opening->owner); });
  ASSERT_OK(session);
  ASSERT_EQ(session->activeReadRanges, 0u);
  // Neither failed transaction committed. The first successful retry must
  // resolve the current root and must not revive the removed second slot.
  auto now = f.root();
  ASSERT_OK(now);
  ASSERT_OK(f.apply(f.edit(*now, 16)));
  auto retry = runTreeRead(f, [&](Tx &t) { return TreeReads::acquire(t, intent); });
  ASSERT_OK(retry);
  ASSERT_EQ(retry->stripeCount, 2u);
  ASSERT_TRUE(retry->stripes[0].snapshot);
  EXPECT_EQ(retry->stripes[1].slot.kind, EcTreeSlotKind::Zero);
  EXPECT_EQ(retry->stripes[1].slot.stripe, 16u);
  EXPECT_FALSE(retry->stripes[1].snapshot);
  ASSERT_OK(runTreeRead(f, [&](Tx &t) -> CoTryTask<Void> {
    auto unused = co_await t.get(pinKey);
    CO_RETURN_ON_ERROR(unused);
    if (*unused) co_return makeError(StatusCode::kDataCorruption);
    for (const auto &fragment : source->manifest.fragments) {
      auto key = allocationKey(kv::KeyPrefix::EcTreeSourceAllocation, fragment.identity);
      CO_RETURN_ON_ERROR(key);
      auto account = co_await t.get(*key);
      CO_RETURN_ON_ERROR(account);
      if (*account) co_return makeError(StatusCode::kDataCorruption);
    }
    co_return Void{};
  }));
  auto pinned = f.run([&](Tx &t) { return EcCatalog::getManifest(t, f.birth.object, 15, 1); });
  ASSERT_OK(pinned);
  EXPECT_EQ(pinned->pins, 1u);
  session = f.run([&](Tx &t) { return EcFileSessionCatalog::get(t, f.birth.object, opening->session, opening->owner); });
  ASSERT_OK(session);
  EXPECT_EQ(session->activeReadRanges, 1u);
  std::array<Uuid, 8> revocations{};
  revocations[0] = Uuid::random();
  ASSERT_OK(runTreeRead(f, [&](Tx &t) { return TreeReads::startClosing(t, intent, target.authority, revocations); }));
  auto drain = runTreeRead(f, [&](Tx &t) { return TreeReads::closingSource(t, intent, 0); });
  ASSERT_OK(drain);
  for (size_t i = 0; i < 12; ++i) ASSERT_NO_FATAL_FAILURE(recordTreeAck(f, target, intent, *drain, 0, i));
  ASSERT_OK(runTreeRead(f, [&](Tx &t) { return TreeReads::finishRelease(t, intent, *target.key); }));
  auto closed =
      f.run([&](Tx &t) { return EcFileSessionCatalog::close(t, f.birth.object, opening->session, opening->owner); });
  ASSERT_OK(closed);
  EXPECT_EQ(closed->activeReadRanges, 0u);
  EXPECT_EQ(closed->state, EcFileSessionState::Closed);
}

void checkConcurrentRangeReceipts(Fixture &f,
                                  SourcePinTargetFixture &target,
                                  const EcTreeReadIntent &intent,
                                  const std::array<Uuid, 8> &revocations,
                                  size_t last) {
  using Action = storage::EcScopeControlAction;
  using Key = storage::EcScopeControlKey;
  ASSERT_GT(last, 0u);
  auto load = [&](size_t n) { return runTreeRead(f, [&](Tx &t) { return TreeReads::closingSource(t, intent, n); }); };
  auto firstPin = load(0);
  auto lastPin = load(last);
  ASSERT_OK(firstPin);
  ASSERT_OK(lastPin);
  const auto path = target.keys.path() / "other.key";
  std::ofstream(path.string(), std::ios::binary) << std::string(32, 'L');
  ASSERT_EQ(::chmod(path.c_str(), 0600), 0);
  auto loaded = Key::loadFile(path.string());
  ASSERT_OK(loaded);
  const std::shared_ptr<const Key> other(std::move(*loaded));
  auto second = storage::EcScopeControlExecutor::create(other, target.authority,
      lastPin->identity.endpoints.endpoints[0].placement.node, [] { return uint64_t{1700000001}; });
  ASSERT_OK(second);
  auto request = EcV2DrainCatalog::makeRequest(*lastPin, 0, Action::Revoke, *other, 1700000000);
  ASSERT_OK(request);
  auto reply = blockingWait((*second)->execute(Action::Revoke, *request, target.physical[0]));
  ASSERT_OK(reply);
  auto ack = EcVerifiedDrainAck::verify(*other, *lastPin, 0, *request, *reply);
  ASSERT_OK(ack);
  ASSERT_ERROR(EcVerifiedDrainAck::verify(*target.key, *lastPin, 0, *request, *reply),
               StatusCode::kAuthenticationFail);
  auto append = [&](Tx &t) { return TreeReads::recordVerifiedAck(t, intent, last, *other, *ack); };
  auto restart = [&](const Key &key) {
    return runTreeRead(f, [&](Tx &t) { return TreeReads::startClosing(t, intent, target.authority, revocations, &key); });
  };

  // Each transaction sees an empty range. They write different pin keys.
  auto raw = f.engine->createReadWriteTransaction();
  ASSERT_TRUE(raw);
  Tx pending(*raw, TreeReads::transactionProfile(), Tx::SourceAccountReads::BoundedSpan);
  ASSERT_OK(blockingWait(append(pending)));
  ASSERT_GT(pending.usage().mutationBytes, 0u);
  ASSERT_NO_FATAL_FAILURE(recordTreeAck(f, target, intent, *firstPin, 0, 0));
  auto commit = blockingWait(pending.commit());
  if (commit) {
    auto left = load(0);
    auto right = load(last);
    ASSERT_OK(left);
    ASSERT_OK(right);
    ASSERT_TRUE(left->observations[0]);
    ASSERT_TRUE(right->observations[0]);
    ASSERT_TRUE(same(right->observations[0]->ack, *reply));
    FAIL() << "two independent first receipts committed incompatible range evidence";
  }
  ASSERT_ERROR(commit, TransactionCode::kConflict);
  ASSERT_ERROR(runTreeRead(f, append), StatusCode::kAuthenticationFail);
  ASSERT_EQ(f.lastUsage.mutationBytes, 0u);
  ASSERT_ERROR(restart(*other), StatusCode::kAuthenticationFail);
  ASSERT_EQ(f.lastUsage.mutationBytes, 0u);
  auto untouched = load(last);
  ASSERT_OK(untouched);
  ASSERT_TRUE(same(*untouched, *lastPin));
  ASSERT_OK(restart(*target.key));
  ASSERT_EQ(f.lastUsage.mutationBytes, 0u);
  // The caller now completes every pin, including the real target already
  // closed for the losing transaction, and checks each allocation count.
}

TEST_F(TestEcFileTree, RealFdbEightDataRangeFitsExplicitMeasuredTransactionBudget) {
  struct Shape {
    uint32_t shardBytes;
    uint16_t stripes;
    uint64_t offset;
    uint64_t length;
  };
  // Eight fixed descriptor tables are the maximum record count. At 1 MiB
  // shards, a legal 32 MiB window can intersect at most five Data stripes.
  const std::array<Shape, 2> shapes{{
      {384u << 10, 8, 0, uint64_t(384u << 10) * 10 * 8},
      {1u << 20, 5, 9u << 20, 32u << 20},
  }};
  for (const auto &shape : shapes) {
    SCOPED_TRACE(fmt::format("shardBytes={} stripes={}", shape.shardBytes, shape.stripes));
    Fixture f;
    uniqueTreeReadInode(f);
    f.birth.shardBytes = shape.shardBytes;
    ASSERT_OK(f.initialize(true));
    SourcePinTargetFixture target;
    EcV2AllocationBindings physical;
    for (size_t n = 0; n < shape.stripes; ++n) {
      auto metadata = f.metadata(n);
      ASSERT_OK(metadata);
      ASSERT_EQ(metadata->manifest.fragments[0].integrity.blockCount,
                shape.shardBytes / storage::kEcIntegrityBlockBytes);
      if (!n) {
        ASSERT_NO_FATAL_FAILURE(target.initialize(*metadata));
        physical = metadata->allocations;
      } else {
        for (size_t shard = 0; shard < 12; ++shard) {
          metadata->allocations[shard].engineUuid = physical[shard].engineUuid;
          metadata->allocations[shard].targetIncarnation = physical[shard].targetIncarnation;
        }
      }
      auto slot = f.run([&](Tx &t) { return detail::EcFileTreeTestAccess::assemble(t, f.birth, *metadata); });
      ASSERT_OK(slot);
      auto root = f.root();
      ASSERT_OK(root);
      auto edit = f.edit(*root, n);
      edit.replacement = *slot;
      edit.visibleLength = uint64_t(n) * f.birth.shardBytes * 10 + slot->logicalLength;
      ASSERT_OK(f.apply(edit, true));
    }
    auto opening = openTreeRead(f);
    ASSERT_OK(opening);
    auto intent = treeReadIntent(f, *opening, shape.offset, shape.length);
    size_t maximumBytes = 0, maximumKeys = 0, maximumMutationAndConflictBytes = 0;
    auto remember = [&] {
      maximumBytes = std::max(maximumBytes, f.lastUsage.totalBytes());
      maximumKeys = std::max(maximumKeys, f.lastUsage.keyOperations);
      maximumMutationAndConflictBytes =
          std::max(maximumMutationAndConflictBytes, f.lastUsage.mutationAndConflictBytes());
      EXPECT_LE(f.lastUsage.totalBytes(), 2u << 20);
      EXPECT_LE(f.lastUsage.keyOperations, 8192u);
    };

    if (shape.stripes == 8) {
      // Real reads spend the ledger before Acquire; no hidden smaller profile
      // or counter reset. Failure occurs after actual pin mutations were staged.
      const auto paddingKey = std::string("EC-TREE-READ-BUDGET-TEST/") + Uuid::random().toHexString();
      const std::string padding(64u << 10, 'b');
      ASSERT_OK(f.run([&](Tx &t) { return t.set(paddingKey, padding); }));
      {
        auto inner = f.engine->createReadWriteTransaction();
        Tx txn(*inner, TreeReads::transactionProfile());
        for (size_t n = 0; n < 29; ++n) ASSERT_OK(blockingWait(txn.get(paddingKey)));
        auto exhausted = blockingWait(TreeReads::acquire(txn, intent));
        ASSERT_ERROR(exhausted, StatusCode::kInvalidArg);
        EXPECT_TRUE(txn.poisoned());
        EXPECT_GT(txn.usage().mutationBytes, 0u);
        // Test-only raw read inspects uncommitted RYW after the ledger is
        // poisoned. It never commits or bypasses a production budget gate.
        const auto firstPin = idKey(kv::KeyPrefix::EcTreeSourcePin, f.birth.object, intent.selection.pins[0].pin);
        auto staged = blockingWait(inner->get(firstPin));
        ASSERT_OK(staged);
        ASSERT_TRUE(*staged);
        ASSERT_ERROR(blockingWait(txn.commit()), StatusCode::kInvalidArg);
      }
      ASSERT_OK(f.run([&](Tx &t) -> CoTryTask<Void> {
        auto range = co_await t.get(idKey(kv::KeyPrefix::EcFileTreeReadRange, f.birth.object, intent.range));
        CO_RETURN_ON_ERROR(range);
        auto request = co_await t.get(idKey(kv::KeyPrefix::EcFileTreeReadRequest, f.birth.object, intent.request));
        CO_RETURN_ON_ERROR(request);
        if (*range || *request) co_return makeError(StatusCode::kDataCorruption);
        for (size_t n = 0; n < intent.selection.pinCount; ++n) {
          auto source =
              co_await t.get(idKey(kv::KeyPrefix::EcTreeSourcePin, f.birth.object, intent.selection.pins[n].pin));
          CO_RETURN_ON_ERROR(source);
          if (*source) co_return makeError(StatusCode::kDataCorruption);
          auto m = co_await EcCatalog::getManifest(t, f.birth.object, n, 1);
          CO_RETURN_ON_ERROR(m);
          if (m->pins) co_return makeError(StatusCode::kDataCorruption);
          for (const auto &fragment : m->manifest.fragments) {
            auto key = allocationKey(kv::KeyPrefix::EcTreeSourceAllocation, fragment.identity);
            CO_RETURN_ON_ERROR(key);
            auto allocation = co_await t.get(*key);
            CO_RETURN_ON_ERROR(allocation);
            if (*allocation) co_return makeError(StatusCode::kDataCorruption);
          }
        }
        auto session = co_await EcFileSessionCatalog::get(t, f.birth.object, opening->session, opening->owner);
        CO_RETURN_ON_ERROR(session);
        if (session->activeReadRanges) co_return makeError(StatusCode::kDataCorruption);
        co_return Void{};
      }));
    }

    auto acquired = runTreeRead(f, [&](Tx &t) { return TreeReads::acquire(t, intent); });
    ASSERT_OK(acquired);
    ASSERT_EQ(acquired->stripeCount, shape.stripes);
    remember();
    EXPECT_GT(f.lastUsage.totalBytes(), 256u << 10);
    const auto acquirePrefix = "tree_read_" + std::to_string(shape.stripes) + "_acquire_";
    RecordProperty(acquirePrefix + "keys", std::to_string(f.lastUsage.keyOperations));
    RecordProperty(acquirePrefix + "read_bytes", std::to_string(f.lastUsage.readBytes));
    RecordProperty(acquirePrefix + "mutation_bytes", std::to_string(f.lastUsage.mutationBytes));
    RecordProperty(acquirePrefix + "conflict_bytes", std::to_string(f.lastUsage.conflictBytes));
    RecordProperty(acquirePrefix + "total_bytes", std::to_string(f.lastUsage.totalBytes()));
    auto replay = runTreeRead(f, [&](Tx &t) { return TreeReads::acquire(t, intent); });
    ASSERT_OK(replay);
    EXPECT_TRUE(same(*acquired, *replay));
    remember();
    ASSERT_OK(runTreeRead(f, [&](Tx &t) { return TreeReads::query(t, intent); }));
    remember();
    const auto queryUsage = f.lastUsage;
    const size_t last = shape.stripes - 1;
    const auto firstPin = idKey(kv::KeyPrefix::EcTreeSourcePin, f.birth.object, intent.selection.pins[0].pin);
    {
      // Even the last account of an unselected stripe participates in
      // issuance. A concurrent change must invalidate the pending grant.
      auto raw = f.engine->createReadWriteTransaction();
      Tx pending(*raw, TreeReads::transactionProfile());
      ASSERT_OK(blockingWait(TreeReads::reserveRangeRead(pending, intent, 0)));
      ASSERT_TRUE(acquired->stripes[last].snapshot);
      const auto &endpoint = acquired->stripes[last].snapshot->endpoints.back();
      auto account = allocationKey(kv::KeyPrefix::EcTreeSourceAllocation, endpoint.identity);
      ASSERT_OK(account);
      auto saved = f.run([&](Tx &t) { return require<EcTreeSourceAllocationRecord>(t, *account); });
      ASSERT_OK(saved);
      auto damaged = *saved;
      damaged.active = 0;
      damaged.released = damaged.registered;
      ASSERT_OK(f.run([&](Tx &t) { return store(t, *account, damaged); }));
      ASSERT_ERROR(blockingWait(pending.commit()), TransactionCode::kConflict);
      ASSERT_ERROR(runTreeRead(f, [&](Tx &t) { return TreeReads::reserveRangeRead(t, intent, 0); }),
                   StatusCode::kDataCorruption);
      EXPECT_EQ(f.lastUsage.mutationBytes, 0u);
      ASSERT_OK(f.run([&](Tx &t) { return store(t, *account, *saved); }));
    }
    {
      auto raw = f.engine->createReadWriteTransaction();
      Tx txn(*raw, TreeReads::transactionProfile());
      auto pin = blockingWait(require<EcTreeSourcePinRecord>(txn, firstPin));
      ASSERT_OK(pin);
      EXPECT_EQ(pin->issuanceSequence, 0u);
      pin->issuanceSequence = std::numeric_limits<uint64_t>::max();
      ASSERT_OK(blockingWait(store(txn, firstPin, *pin)));
      const auto before = txn.usage().mutationBytes;
      ASSERT_ERROR(blockingWait(TreeReads::reserveRangeRead(txn, intent, 0)), StatusCode::kDataCorruption);
      EXPECT_EQ(txn.usage().mutationBytes, before);
    }
    // RPC53 must charge the full query exactly once, plus the single
    // durable increment for the requested pin, before signing any bearer.
    for (size_t n : {size_t{0}, last}) {
      auto issued = runTreeRead(f, [&](Tx &t) { return TreeReads::reserveRangeRead(t, intent, n); });
      ASSERT_OK(issued);
      EXPECT_TRUE(same(*acquired, issued->range));
      EXPECT_EQ(issued->source.record().intent.pin, intent.selection.pins[n].pin);
      EXPECT_EQ(issued->source.record().issuanceSequence, 1u);
      EXPECT_EQ(f.lastUsage.keyOperations, queryUsage.keyOperations + 1);
      EXPECT_EQ(f.lastUsage.readBytes, queryUsage.readBytes);
      EXPECT_GT(f.lastUsage.mutationBytes, 0u);
      remember();
    }
    const auto prefix = "tree_read_" + std::to_string(shape.stripes) + "_issue_";
    RecordProperty(prefix + "keys", std::to_string(f.lastUsage.keyOperations));
    RecordProperty(prefix + "read_bytes", std::to_string(f.lastUsage.readBytes));
    RecordProperty(prefix + "mutation_bytes", std::to_string(f.lastUsage.mutationBytes));
    std::array<Uuid, 8> revocations{};
    for (size_t n = 0; n < shape.stripes; ++n) revocations[n] = Uuid::random();
    ASSERT_ERROR(ec_tree_detail::closingIdentity(*acquired, 0), StatusCode::kTokenStale);
    auto closing =
        runTreeRead(f, [&](Tx &t) { return TreeReads::startClosing(t, intent, target.authority, revocations); });
    ASSERT_OK(closing);
    ASSERT_ERROR(ec_tree_detail::closingIdentity(*closing, shape.stripes), StatusCode::kInvalidArg);
    {
      auto changed = *closing;
      auto &pin = changed.stripes[last].snapshot;
      ASSERT_TRUE(pin);
      pin->endpoints[0].endpoint = pin->endpoints[1].endpoint;
      ASSERT_ERROR(ec_tree_detail::closingIdentity(changed, last), StatusCode::kDataCorruption);
      pin.reset();
      ASSERT_ERROR(ec_tree_detail::closingIdentity(changed, last), StatusCode::kDataCorruption);
    }
    remember();
    ASSERT_NO_FATAL_FAILURE(checkConcurrentRangeReceipts(f, target, intent, revocations, last));
    remember();
    RecordProperty(prefix + "restart_read_bytes", std::to_string(f.lastUsage.readBytes));
    RecordProperty(prefix + "restart_keys", std::to_string(f.lastUsage.keyOperations));
    for (size_t n = 0; n < shape.stripes; ++n) {
      auto drain = runTreeRead(f, [&](Tx &t) { return TreeReads::closingSource(t, intent, n); });
      ASSERT_OK(drain);
      auto bound = ec_tree_detail::closingIdentity(*closing, n);
      ASSERT_OK(bound);
      ASSERT_TRUE(same(*bound, drain->identity));
      remember();
      for (size_t endpoint = 0; endpoint < 12; ++endpoint) {
        if (n + 1 == shape.stripes && endpoint == 11)
          ASSERT_ERROR(runTreeRead(f, [&](Tx &t) { return TreeReads::finishRelease(t, intent, *target.key); }),
                       StatusCode::kTokenStale);
        ASSERT_NO_FATAL_FAILURE(recordTreeAck(f, target, intent, *drain, n, endpoint));
        remember();
        if (n == last && endpoint < 2) {
          const auto metric = prefix + (endpoint == 0 ? "first_receipt_" : "next_receipt_");
          RecordProperty(metric + "read_bytes", std::to_string(f.lastUsage.readBytes));
          RecordProperty(metric + "keys", std::to_string(f.lastUsage.keyOperations));
        }
      }
    }
    auto released = runTreeRead(f, [&](Tx &t) { return TreeReads::finishRelease(t, intent, *target.key); });
    ASSERT_OK(released);
    EXPECT_EQ(released->state, EcTreeReadState::Released);
    remember();
    ASSERT_OK(runTreeRead(f, [&](Tx &t) { return TreeReads::query(t, intent); }));
    remember();
    ASSERT_OK(runTreeRead(f, [&](Tx &t) { return TreeReads::finishRelease(t, intent, *target.key); }));
    remember();
    for (const auto &entry : acquired->stripes) {
      if (entry.slot.kind != EcTreeSlotKind::Data) continue;
      auto manifest = f.run(
          [&](Tx &t) { return EcCatalog::getManifest(t, f.birth.object, entry.slot.stripe, entry.slot.revision); });
      ASSERT_OK(manifest);
      EXPECT_EQ(manifest->pins, 0u);
      for (const auto &fragment : manifest->manifest.fragments) {
        auto count = f.run([&](Tx &t) -> CoTryTask<EcTreeSourceAllocationRecord> {
          auto key = allocationKey(kv::KeyPrefix::EcTreeSourceAllocation, fragment.identity);
          CO_RETURN_ON_ERROR(key);
          co_return co_await require<EcTreeSourceAllocationRecord>(t, *key);
        });
        ASSERT_OK(count);
        EXPECT_EQ(count->registered, 1u);
        EXPECT_EQ(count->released, 1u);
        EXPECT_EQ(count->active, 0u);
      }
    }
    const auto label = std::to_string(shape.stripes);
    RecordProperty("tree_read_" + label + "_data_max_key_value_conflict_bytes", std::to_string(maximumBytes));
    RecordProperty("tree_read_" + label + "_data_max_key_operations", std::to_string(maximumKeys));
    RecordProperty("tree_read_" + label + "_data_max_mutation_and_conflict_bytes",
                   std::to_string(maximumMutationAndConflictBytes));
  }
}
