// Actual same-handle Rust persistence/target lifecycle. The G2 issuer below
// is synthetic test evidence; real distributed T2 is covered by Meta tests.
class TestEcGcAbsentExecutor : public TestEcGcExecutor {
 protected:
  void SetUp() override {
    TestEcGcExecutor::SetUp();
    if (HasFatalFailure()) return;
    auto started=EcGcAbsentExecutor::create(key,authority,controlAuthority,node,[]{return 1000;},[this]{return readOnly;});
    ASSERT_OK(started);
    absent=std::move(*started);
  }
  void TearDown() override {
    if (absent) EXPECT_TRUE(absent->stopAndJoin());
    absent.reset();
    TestEcGcExecutor::TearDown();
  }
  EcScopeRevocation closure() const {
    EcScopeRevocation r{};
    r.binding.target=actual;
    std::copy(std::begin(request.identity.object.data),std::end(request.identity.object.data),r.binding.object.begin());
    r.binding.kind=static_cast<uint8_t>(EcGrantScope::WriteOperation);
    std::copy(std::begin(request.operationId.data),std::end(request.operationId.data),r.binding.scope.begin());
    r.binding.owner_uid=1000;
    std::copy(std::begin(request.writerNamespace.data),std::end(request.writerNamespace.data),r.binding.client_namespace.begin());
    r.id.fill(31); r.endpoint_set_digest.fill(32);
    return r;
  }
  EcGcAbsentRequest token(EcGcAbsentAction action,
                          uint16_t version = kEcGcAbsentProtocol,
                          uint16_t scopeVersion = kEcScopeControlVersion) const {
    EcGcAbsentRequestClaims c;
    c.version = version;
    c.action=action; c.keyId=keyId; c.authority=authority; c.nonce=Uuid::random();
    c.issuedAtSeconds = version == kEcGcAbsentCertificateVersion ? 0 : 1000;
    c.expiresAtSeconds = version == kEcGcAbsentCertificateVersion ? 0 : 1100;
    c.certificate=claims(EcGcAction::Collect).certificate;
    c.certificate.version=2;c.certificate.metaMode=4;c.certificate.catalogVersion=2;
    c.certificate.enrollmentVersion=2;c.certificate.gcProtocol=2;
    auto &w=c.closure;
    const auto local=closure();
    w.scopeId=request.operationId;w.ownerUid=flat::Uid{1000};w.clientNamespace=request.writerNamespace;
    w.objectEpoch=1;w.generation=request.identity.generation;w.revision=1;
    w.endpointSetDigest=local.endpoint_set_digest;
    std::copy(local.id.begin(),local.id.end(),std::begin(w.revocationId.data));
    w.originDrainEvidence=c.certificate.originDrainEvidence;
    w.scopeRequest.emplace();w.scopeAck.emplace();
    auto &r=w.scopeRequest->claims;const auto &e=c.certificate.endpoint;
    r.clusterAuthority=controlAuthority;r.nodeId=e.nodeId;r.chainId=e.chainId;r.targetId=e.targetId;
    r.engineUuid=e.engineUuid;r.targetIncarnation=e.targetIncarnation;r.object=request.identity.object;
    r.scopeKind=w.scopeKind;r.scopeId=w.scopeId;r.ownerUid=w.ownerUid;r.clientNamespace=w.clientNamespace;
    r.endpointSetDigest=w.endpointSetDigest;r.revocationId=w.revocationId;
    r.nonce=Uuid::from(901,902);r.issuedAtSeconds=900;r.expiresAtSeconds=1100;
    // Complete canonical synthetic C envelope; this fixture does not claim
    // to exercise Meta's verification of a distributed signed C exchange.
    w.scopeAck->claims.requestDigest.fill(41);w.scopeAck->claims.revocationDigest.fill(42);
    w.scopeAck->claims.bootNonce=Uuid::from(903,904);w.scopeAck->claims.observedAtSeconds=950;
    w.scopeAck->claims.state=EcScopeControlState::Drained;w.scopeAck->claims.durable=true;
    r.version = scopeVersion;
    w.scopeAck->claims.version = scopeVersion;
    if (scopeVersion == kEcScopeControlCertificateVersion) {
      r.issuedAtSeconds = r.expiresAtSeconds = 0;
      w.scopeAck->claims.observedAtSeconds = 0;
    }
    return remac(c);
  }
  // A real fixture G MAC, independent of the verifier under test. C/T2 here
  // remains synthetic; the Meta fixture supplies real distributed C evidence.
  EcGcAbsentRequest remac(const EcGcAbsentRequestClaims &c) const {
    const auto body=ec_gc_absent_detail::Codec::encode(c);
    EcSha256 mac{};unsigned size=0;
    if (!HMAC(EVP_sha256(),keyBytes.data(),keyBytes.size(),reinterpret_cast<const uint8_t *>(body.data()),body.size(),mac.data(),&size)||size!=32)
      throw std::runtime_error("absence fixture HMAC");
    auto result=ec_gc_absent_detail::Codec::decodeRequest(body,{reinterpret_cast<const char *>(mac.data()),mac.size()});
    if (!result) throw std::runtime_error("absence fixture shape");
    return std::move(*result);
  }
  void startAbsent(EcGcAbsentExecutor::Clock clock,
                   EcGcAbsentExecutor::ReadOnly policy = {}) {
    if (absent) ASSERT_OK(absent->stopAndJoin());
    absent.reset();
    if (!policy) policy = [this] { return readOnly; };
    auto started = EcGcAbsentExecutor::create(key, authority, controlAuthority, node, std::move(clock), std::move(policy));
    ASSERT_OK(started);
    absent = std::move(*started);
  }
  Result<EcGcAbsentAck> runAbsent(EcGcAbsentAction action, EcGcAbsentRequest request) {
    const bool before = gcTestCaller;
    gcTestCaller = true;
    SCOPE_EXIT { gcTestCaller = before; };
    return folly::coro::blockingWait(absent->execute(action, std::move(request), target));
  }
  Result<EcGcAbsentAck> exchange(EcGcAbsentAction action) {
    return runAbsent(action, token(action));
  }
  std::unique_ptr<EcGcAbsentExecutor> absent;
  const Uuid controlAuthority=Uuid::from(801,802);
  bool readOnly=false;
};

TEST_F(TestEcGcAbsentExecutor, PermanentAndLegacyAbsenceLedgersRetainOriginalWitnessAcrossColdReopen) {
  std::atomic<unsigned> samples{0};
  auto forbiddenClock = [&]() -> uint64_t {
    ++samples;
    throw std::runtime_error("permanent absence sampled wall clock");
  };
  for (const auto firstVersion : {kEcGcAbsentProtocol, kEcGcAbsentCertificateVersion}) {
    for (const auto scopeVersion : {kEcScopeControlVersion, kEcScopeControlCertificateVersion}) {
      SCOPED_TRACE(firstVersion);
      SCOPED_TRACE(scopeVersion);
      request.identity.allocation = Uuid::random();
      request.operationId = Uuid::random();
      claimId = Uuid::random();
      auto integrity = computeEcIntegrity(request.identity, data);
      ASSERT_OK(integrity);
      request.integrity = *integrity;
      {
        auto scope = target->ecScopeState();
        ASSERT_OK(scope);
        ASSERT_OK(scope->first->revoke(closure()));
      }
      samples = 0;
      if (firstVersion == kEcGcAbsentCertificateVersion) {
        ASSERT_NO_FATAL_FAILURE(startAbsent(forbiddenClock));
      } else {
        ASSERT_NO_FATAL_FAILURE(startAbsent([&] { ++samples; return uint64_t{1000}; }));
      }
      const auto confirm = token(EcGcAbsentAction::ConfirmAbsent, firstVersion, scopeVersion);
      auto first = runAbsent(EcGcAbsentAction::ConfirmAbsent, confirm);
      ASSERT_OK(first);
      ASSERT_OK(ec_gc_absent_detail::Codec::verifyAck(*key, *first, confirm));
      EXPECT_EQ(first->claims.version, firstVersion);
      EXPECT_EQ(first->claims.observedAtSeconds, firstVersion == kEcGcAbsentCertificateVersion ? 0u : 1000u);
      EXPECT_EQ(samples.load(), firstVersion == kEcGcAbsentCertificateVersion ? 0u : 3u);
      ASSERT_OK(absent->stopAndJoin());
      absent.reset();
      if (executor) ASSERT_OK(executor->stopAndJoin());
      executor.reset();
      target.reset();
      engine.reset();
      ASSERT_NO_FATAL_FAILURE(open(false));
      const auto secondVersion = firstVersion == kEcGcAbsentProtocol
                                     ? kEcGcAbsentCertificateVersion : kEcGcAbsentProtocol;
      samples = 0;
      if (secondVersion == kEcGcAbsentCertificateVersion) {
        ASSERT_NO_FATAL_FAILURE(startAbsent(forbiddenClock));
      } else {
        ASSERT_NO_FATAL_FAILURE(startAbsent([&] { ++samples; return uint64_t{1000}; }));
      }
      const auto query = token(EcGcAbsentAction::QueryAbsent, secondVersion, scopeVersion);
      auto reopened = runAbsent(EcGcAbsentAction::QueryAbsent, query);
      ASSERT_OK(reopened);
      ASSERT_OK(ec_gc_absent_detail::Codec::verifyAck(*key, *reopened, query));
      EXPECT_EQ(reopened->claims.version, secondVersion);
      EXPECT_EQ(reopened->claims.ledgerSha256, first->claims.ledgerSha256);
      EXPECT_EQ(reopened->claims.claimDigest, first->claims.claimDigest);
      EXPECT_EQ(reopened->claims.closureDigest, first->claims.closureDigest);
      EXPECT_EQ(reopened->claims.recordRevision, first->claims.recordRevision);
      EXPECT_NE(reopened->claims.bootNonce, first->claims.bootNonce);
      const auto repeated = token(EcGcAbsentAction::ConfirmAbsent, secondVersion, scopeVersion);
      auto reconfirmed = runAbsent(EcGcAbsentAction::ConfirmAbsent, repeated);
      ASSERT_OK(reconfirmed);
      ASSERT_OK(ec_gc_absent_detail::Codec::verifyAck(*key, *reconfirmed, repeated));
      EXPECT_EQ(reconfirmed->claims.ledgerSha256, first->claims.ledgerSha256);
      EXPECT_EQ(reconfirmed->claims.recordRevision, first->claims.recordRevision);
      EXPECT_EQ(samples.load(), secondVersion == kEcGcAbsentCertificateVersion ? 0u : 6u);
      EXPECT_EQ(used(), 0u);
      ASSERT_ERROR(target->executeEcStage(op(EcStageOperation::Query)), StorageCode::kChunkMetadataNotFound);
      EXPECT_FALSE(target->executeEcStage(request));
      auto scope = target->ecScopeState();
      ASSERT_OK(scope);
      ASSERT_ERROR(scope->first->tryAdmit(closure().binding), StatusCode::kTokenStale);
    }
  }
}

TEST_F(TestEcGcAbsentExecutor, PermanentAbsenceRequiresDurableDrainAndIndependentAuthoritiesWithoutClock) {
  std::atomic<unsigned> samples{0};
  ASSERT_NO_FATAL_FAILURE(startAbsent([&]() -> uint64_t {
    ++samples;
    throw std::runtime_error("permanent absence sampled wall clock");
  }));
  const auto confirm = token(EcGcAbsentAction::ConfirmAbsent, kEcGcAbsentCertificateVersion);
  const auto query = token(EcGcAbsentAction::QueryAbsent, kEcGcAbsentCertificateVersion);
  EXPECT_FALSE(runAbsent(EcGcAbsentAction::ConfirmAbsent, confirm));
  auto scope = target->ecScopeState();
  ASSERT_OK(scope);
  const auto close = closure();
  ASSERT_OK(scope->first->prepare(close.binding));
  auto admitted = scope->first->tryAdmit(close.binding);
  ASSERT_OK(admitted);
  std::optional<EcScopeTicket> ticket(std::move(*admitted));
  auto revoked = scope->first->revoke(close);
  ASSERT_OK(revoked);
  EXPECT_EQ(revoked->inflight, 1u);
  EXPECT_FALSE(revoked->drained);
  EXPECT_FALSE(runAbsent(EcGcAbsentAction::ConfirmAbsent, confirm));
  EXPECT_FALSE(runAbsent(EcGcAbsentAction::QueryAbsent, query));
  ticket.reset();
  ASSERT_ERROR(runAbsent(EcGcAbsentAction::QueryAbsent, query), StorageCode::kChunkMetadataNotFound);
  for (const auto field : {0, 1, 2, 3}) {
    auto changed = confirm.claims;
    if (field == 0) changed.authority = Uuid::random();
    if (field == 1) changed.closure.scopeRequest->claims.clusterAuthority = Uuid::random();
    if (field == 2) changed.certificate.endpoint.engineUuid = Uuid::random();
    if (field == 3) changed.certificate.endpoint.targetIncarnation = Uuid::random();
    // Update the corresponding synthetic C endpoint so shape is still valid;
    // the real loaded target, rather than malformed wire data, must reject it.
    changed.closure.scopeRequest->claims.engineUuid = changed.certificate.endpoint.engineUuid;
    changed.closure.scopeRequest->claims.targetIncarnation = changed.certificate.endpoint.targetIncarnation;
    EXPECT_FALSE(runAbsent(EcGcAbsentAction::ConfirmAbsent, remac(changed)));
  }
  readOnly = true;
  ASSERT_ERROR(runAbsent(EcGcAbsentAction::ConfirmAbsent, confirm), StatusCode::kReadOnlyMode);
  readOnly = false;
  auto confirmed = runAbsent(EcGcAbsentAction::ConfirmAbsent, confirm);
  ASSERT_OK(confirmed);
  readOnly = true;
  auto observed = runAbsent(EcGcAbsentAction::QueryAbsent, query);
  ASSERT_OK(observed);
  ASSERT_OK(ec_gc_absent_detail::Codec::verifyAck(*key, *observed, query));
  EXPECT_EQ(observed->claims.ledgerSha256, confirmed->claims.ledgerSha256);
  ASSERT_ERROR(runAbsent(EcGcAbsentAction::ConfirmAbsent, confirm), StatusCode::kReadOnlyMode);
  EXPECT_EQ(samples.load(), 0u);
  EXPECT_EQ(absent->activeRequests(), 0u);
  EXPECT_EQ(used(), 0u);
}

TEST_F(TestEcGcAbsentExecutor, PermanentQueuedAbsencePreservesCancellationOwnershipAndReadOnly) {
  {
    auto scope = target->ecScopeState();
    ASSERT_OK(scope);
    ASSERT_OK(scope->first->revoke(closure()));
  }
  ClockBarrier barrier;
  std::atomic<unsigned> samples{0};
  std::atomic<bool> policy{false};
  ASSERT_NO_FATAL_FAILURE(startAbsent([&]() -> uint64_t {
    ++samples;
    throw std::runtime_error("permanent absence sampled wall clock");
  }, [&] {
    barrier.clock();
    return policy.load();
  }));
  const auto confirm = token(EcGcAbsentAction::ConfirmAbsent, kEcGcAbsentCertificateVersion);
  folly::CancellationSource cancellation;
  auto pending = std::async(std::launch::async, [&, owned = std::shared_ptr<StorageTarget>(target)]() mutable {
    gcTestCaller = true;
    return folly::coro::blockingWait(folly::coro::co_withCancellation(
        cancellation.getToken(), absent->execute(EcGcAbsentAction::ConfirmAbsent, confirm, std::move(owned))));
  });
  auto release = folly::makeGuard([&] { barrier.release(); });
  ASSERT_EQ(barrier.entered.get_future().wait_for(5s), std::future_status::ready);
  EXPECT_EQ(absent->activeRequests(), 1u);
  cancellation.requestCancellation();
  EXPECT_EQ(pending.wait_for(20ms), std::future_status::timeout);
  auto stopping = std::async(std::launch::async, [&] { return absent->stopAndJoin(); });
  auto releaseForStop = folly::makeGuard([&] { barrier.release(); });
  EXPECT_EQ(stopping.wait_for(20ms), std::future_status::timeout);
  policy = true;
  barrier.release();
  ASSERT_ERROR(pending.get(), StatusCode::kReadOnlyMode);
  ASSERT_OK(stopping.get());
  EXPECT_EQ(absent->activeRequests(), 0u);
  ASSERT_NO_FATAL_FAILURE(startAbsent([&]() -> uint64_t {
    ++samples;
    throw std::runtime_error("permanent absence sampled wall clock");
  }));
  const auto query = token(EcGcAbsentAction::QueryAbsent, kEcGcAbsentCertificateVersion);
  ASSERT_ERROR(runAbsent(EcGcAbsentAction::QueryAbsent, query), StorageCode::kChunkMetadataNotFound);
  auto confirmed = runAbsent(EcGcAbsentAction::ConfirmAbsent, confirm);
  ASSERT_OK(confirmed);
  ASSERT_OK(ec_gc_absent_detail::Codec::verifyAck(*key, *confirmed, confirm));
  EXPECT_EQ(samples.load(), 0u);
  EXPECT_EQ(used(), 0u);
}

TEST_F(TestEcGcAbsentExecutor, AdjacentSecondAbsenceWaitsBeforeConfirmAndQuery) {
  const auto before = used();
  auto scope = target->ecScopeState();
  ASSERT_OK(scope);
  ASSERT_OK(scope->first->revoke(closure()));
  ASSERT_OK(absent->stopAndJoin());
  std::atomic<unsigned> samples{0};
  std::atomic<uint64_t> later{999};
  auto started = EcGcAbsentExecutor::create(key, authority, controlAuthority, node, [&] {
    return samples++ == 0 ? uint64_t{999} : later.load();
  });
  ASSERT_OK(started);
  absent = std::move(*started);
  const auto confirm = token(EcGcAbsentAction::ConfirmAbsent);
  auto wrong = confirm.claims;
  wrong.closure.scopeRequest->claims.clusterAuthority = Uuid::from(811, 812);
  ASSERT_ERROR(folly::coro::blockingWait(absent->execute(EcGcAbsentAction::ConfirmAbsent, remac(wrong), target)),
               StatusCode::kTokenMismatch);
  EXPECT_EQ(samples.load(), 1u);
  for (auto after : {999u, 1100u}) {
    SCOPED_TRACE(after);
    samples = 0;
    later = after;
    ASSERT_ERROR(folly::coro::blockingWait(absent->execute(EcGcAbsentAction::ConfirmAbsent, confirm, target)),
                 StatusCode::kAuthenticationFail);
    EXPECT_EQ(samples.load(), 2u);
    EXPECT_EQ(absent->activeRequests(), 0u);
  }
  later = 1000;
  samples = 0;
  ASSERT_ERROR(exchange(EcGcAbsentAction::QueryAbsent), StorageCode::kChunkMetadataNotFound);
  EXPECT_EQ(samples.load(), 3u);  // Arrival, fresh admission, one lookup without a receipt.
  samples = 0;
  auto first = folly::coro::blockingWait(absent->execute(EcGcAbsentAction::ConfirmAbsent, confirm, target));
  ASSERT_OK(first);
  ASSERT_OK(ec_gc_absent_detail::Codec::verifyAck(*key, *first, confirm));
  EXPECT_EQ(samples.load(), 4u);
  EXPECT_EQ(first->claims.recordRevision, 1u);
  samples = 0;
  const auto query = token(EcGcAbsentAction::QueryAbsent);
  auto observed = folly::coro::blockingWait(absent->execute(EcGcAbsentAction::QueryAbsent, query, target));
  ASSERT_OK(observed);
  ASSERT_OK(ec_gc_absent_detail::Codec::verifyAck(*key, *observed, query));
  EXPECT_EQ(samples.load(), 4u);
  EXPECT_EQ(observed->claims.ledgerSha256, first->claims.ledgerSha256);
  EXPECT_EQ(observed->claims.recordRevision, first->claims.recordRevision);
  EXPECT_EQ(used(), before);
  EXPECT_EQ(absent->activeRequests(), 0u);
}

TEST_F(TestEcGcAbsentExecutor, MissingRequiresOriginalDurableCloseAndQueryNeverCreatesLedger) {
  const auto before=used();
  const auto query = op(EcStageOperation::Query);
  ASSERT_ERROR(target->executeEcStage(query), StorageCode::kChunkMetadataNotFound);
  EXPECT_FALSE(exchange(EcGcAbsentAction::ConfirmAbsent));
  auto scope=target->ecScopeState();ASSERT_OK(scope);
  ASSERT_OK(scope->first->revoke(closure()));
  ASSERT_ERROR(exchange(EcGcAbsentAction::QueryAbsent), StorageCode::kChunkMetadataNotFound);
  // The bridge may have cached an empty slot. Ordinary stage lookup still
  // reports Missing, without granting a new writer or creating a GC receipt.
  ASSERT_ERROR(target->executeEcStage(query), StorageCode::kChunkMetadataNotFound);
  ASSERT_ERROR(scope->first->tryAdmit(closure().binding), StatusCode::kTokenStale);
  ASSERT_ERROR(exchange(EcGcAbsentAction::QueryAbsent), StorageCode::kChunkMetadataNotFound);
  EXPECT_EQ(used(),before);
  auto issued=token(EcGcAbsentAction::ConfirmAbsent);
  ASSERT_NE(authority,controlAuthority);
  using AbsentCodec=ec_gc_absent_detail::Codec;
  EcGcLocalTarget local{issued.claims.certificate.endpoint,2,3,2,true};
  ASSERT_OK(AbsentCodec::verifyRequest(*key,issued,authority,controlAuthority,local,1000));
  EXPECT_FALSE(EcGcAbsentExecutor::create(key,authority,Uuid::zero(),node,[]{return 1000;}));
  EXPECT_FALSE(AbsentCodec::verifyRequest(*key,issued,authority,Uuid::zero(),local,1000));
  auto wrongC=issued.claims;
  wrongC.closure.scopeRequest->claims.clusterAuthority=Uuid::from(811,812);
  ASSERT_ERROR(folly::coro::blockingWait(absent->execute(EcGcAbsentAction::ConfirmAbsent,remac(wrongC),target)),
               StatusCode::kTokenMismatch);
  auto wrongG=issued.claims;wrongG.authority=Uuid::from(813,814);
  ASSERT_ERROR(folly::coro::blockingWait(absent->execute(EcGcAbsentAction::ConfirmAbsent,remac(wrongG),target)),
               StatusCode::kAuthenticationFail);
  // The second original-witness variant must check C independently too.
  auto retired=issued.claims;auto &w=retired.closure;const auto &e=retired.certificate.endpoint;
  w.kind=EcGcClosureKind::TargetRetirement;w.scopeRequest.reset();w.scopeAck.reset();
  w.retirementRequest.emplace();w.retirementObservation.emplace();
  auto &r=w.retirementRequest->claims;
  r.clusterAuthority=controlAuthority;r.nodeId=e.nodeId;r.chainId=e.chainId;r.targetId=e.targetId;
  r.engineUuid=e.engineUuid;r.targetIncarnation=e.targetIncarnation;
  r.retirementId=Uuid::from(815,816);r.nonce=Uuid::from(817,818);r.issuedAtSeconds=900;r.expiresAtSeconds=1100;
  auto &a=w.retirementObservation->claims;
  a.requestDigest.fill(43);a.retirementDigest.fill(44);a.bootNonce=Uuid::from(819,820);a.observedAtSeconds=950;
  a.state=EcTargetRetirementState::LocalDataDrained;a.durable=true;
  ASSERT_OK(AbsentCodec::verifyRequest(*key,remac(retired),authority,controlAuthority,local,1000));
  r.clusterAuthority=Uuid::from(821,822);
  ASSERT_ERROR(folly::coro::blockingWait(absent->execute(EcGcAbsentAction::ConfirmAbsent,remac(retired),target)),
               StatusCode::kTokenMismatch);
  ASSERT_ERROR(exchange(EcGcAbsentAction::QueryAbsent), StorageCode::kChunkMetadataNotFound);
  EXPECT_EQ(used(),before);
  // No new global inequality rule: correctly configured historical equal
  // UUIDs still verify, without changing this executor's distinct C role.
  auto sameRoleIds=issued.claims;sameRoleIds.closure.scopeRequest->claims.clusterAuthority=authority;
  ASSERT_OK(AbsentCodec::verifyRequest(*key,remac(sameRoleIds),authority,authority,local,1000));
  auto confirmed=folly::coro::blockingWait(absent->execute(EcGcAbsentAction::ConfirmAbsent,issued,target));ASSERT_OK(confirmed);
  EXPECT_EQ(confirmed->claims.state,EcGcAbsentState::AbsentAfterClose);
  EXPECT_EQ(confirmed->claims.recordRevision,1u);
  ASSERT_OK(AbsentCodec::verifyAck(*key,*confirmed,issued));
  // Actual G verification and independent old-protocol rejection. Mutation of
  // any original closure/claim/action never selects Collect as a fallback.
  auto changed=issued;changed.claims.authority=Uuid::random();
  EXPECT_FALSE(AbsentCodec::verifyRequest(*key,changed,authority,controlAuthority,local,1000));
  changed=issued;changed.claims.closure.revocationId=Uuid::random();
  EXPECT_FALSE(AbsentCodec::verifyRequest(*key,changed,authority,controlAuthority,local,1000));
  changed=issued;changed.claims.action=static_cast<EcGcAbsentAction>(3);
  EXPECT_FALSE(AbsentCodec::verifyRequest(*key,changed,authority,controlAuthority,local,1000));
  changed=issued;changed.claims.expiresAtSeconds=1301;
  EXPECT_FALSE(AbsentCodec::verifyRequest(*key,changed,authority,controlAuthority,local,1000));
  EXPECT_FALSE(AbsentCodec::verifyRequest(*key,issued,authority,controlAuthority,local,1100));
  local.enabled=false;
  EXPECT_FALSE(AbsentCodec::verifyRequest(*key,issued,authority,controlAuthority,local,1000));
  local.enabled=true;
  EXPECT_FALSE(AbsentCodec::verifyAck(*key,*confirmed,token(EcGcAbsentAction::QueryAbsent)));
  const auto legacy=Codec::encode(claims(EcGcAction::Collect));
  EXPECT_FALSE(AbsentCodec::decodeRequest({reinterpret_cast<const char *>(legacy.data()),legacy.size()},std::string(32,'x')));
  std::array<uint8_t,32> otherBytes{};otherBytes.fill(0x73);
  writeFile(directory.path()/"other-g.key",{reinterpret_cast<const char *>(otherBytes.data()),otherBytes.size()});
  auto otherKey=EcGcKey::loadFile(std::filesystem::path((directory.path()/"other-g.key").string()),keyId,{});ASSERT_OK(otherKey);
  EXPECT_FALSE(AbsentCodec::verifyRequest(**otherKey,issued,authority,controlAuthority,local,1000));
  EXPECT_FALSE(AbsentCodec::verifyAck(**otherKey,*confirmed,issued));
  // Re-MAC a structurally valid ACK with the fixture oracle. The verifier must
  // compare identities/digests in addition to authenticating the envelope.
  for (int field=0;field!=3;++field) {
    auto a=confirmed->claims;
    if (field==0) a.claimDigest[0]^=1;
    if (field==1) a.closureDigest[0]^=1;
    if (field==2) a.requestDigest[0]^=1;
    const auto body=AbsentCodec::encode(a);EcSha256 mac{};unsigned size=0;
    ASSERT_NE(HMAC(EVP_sha256(),keyBytes.data(),keyBytes.size(),reinterpret_cast<const uint8_t *>(body.data()),body.size(),mac.data(),&size),nullptr);
    ASSERT_EQ(size,32u);
    auto mismatch=AbsentCodec::decodeAck(body,{reinterpret_cast<const char *>(mac.data()),mac.size()});ASSERT_OK(mismatch);
    EXPECT_FALSE(AbsentCodec::verifyAck(*key,*mismatch,issued));
  }
  EcGcAbsentDiscoveryClaims dc;
  dc.keyId=keyId;dc.authority=authority;dc.nodeId=node;dc.chainId=ChainId{actual.chain};dc.targetId=TargetId{actual.target};
  dc.nonce=Uuid::random();dc.issuedAtSeconds=1000;dc.expiresAtSeconds=1050;
  auto discovery=signEcGcAbsentDiscovery(*key,dc,1000);ASSERT_OK(discovery);
  auto capability=absent->observeCapabilities(*discovery,target,[]{return Result<Void>(Void{});});ASSERT_OK(capability);
  EXPECT_EQ(capability->claims.capabilities,kEcGcAbsentDiscoveryConfirmQuery);
  readOnly=true;
  auto queryOnly=absent->observeCapabilities(*discovery,target,[]{return Result<Void>(Void{});});ASSERT_OK(queryOnly);
  EXPECT_EQ(queryOnly->claims.capabilities,kEcGcAbsentDiscoveryQueryOnly);
  readOnly=false;
  auto queried=exchange(EcGcAbsentAction::QueryAbsent);ASSERT_OK(queried);
  EXPECT_EQ(queried->claims.ledgerSha256,confirmed->claims.ledgerSha256);
  ASSERT_ERROR(target->executeEcStage(query), StorageCode::kChunkMetadataNotFound);
  ASSERT_ERROR(scope->first->tryAdmit(closure().binding), StatusCode::kTokenStale);
  EXPECT_FALSE(target->executeEcStage(request));
  ASSERT_OK(absent->stopAndJoin());absent.reset();
  ASSERT_OK(executor->stopAndJoin());executor.reset();
  scope=makeError(StatusCode::kInvalidArg);target.reset();engine.reset();
  ASSERT_NO_FATAL_FAILURE(open(false));
  auto started=EcGcAbsentExecutor::create(key,authority,controlAuthority,node,[]{return 1000;});ASSERT_OK(started);
  absent=std::move(*started);
  auto reopened=exchange(EcGcAbsentAction::QueryAbsent);ASSERT_OK(reopened);
  EXPECT_EQ(reopened->claims.ledgerSha256,confirmed->claims.ledgerSha256);
  ASSERT_ERROR(target->executeEcStage(query), StorageCode::kChunkMetadataNotFound);
  EXPECT_EQ(used(),before);
}

TEST_F(TestEcGcAbsentExecutor, OriginalInFlightTicketBlocksAbsenceUntilItsOwnedRelease) {
  auto scope=target->ecScopeState();ASSERT_OK(scope);
  const auto close=closure();
  ASSERT_OK(scope->first->prepare(close.binding));
  auto admitted=scope->first->tryAdmit(close.binding);ASSERT_OK(admitted);
  std::optional<EcScopeTicket> ticket(std::move(*admitted));
  auto revoked=scope->first->revoke(close);ASSERT_OK(revoked);
  EXPECT_EQ(revoked->inflight,1u);EXPECT_FALSE(revoked->drained);
  EXPECT_FALSE(exchange(EcGcAbsentAction::ConfirmAbsent));
  EXPECT_FALSE(exchange(EcGcAbsentAction::QueryAbsent));
  ticket.reset();
  auto result=exchange(EcGcAbsentAction::ConfirmAbsent);ASSERT_OK(result);
  EXPECT_EQ(result->claims.recordRevision,1u);
  auto changed=token(EcGcAbsentAction::QueryAbsent);changed.claims.closure.revocationId=Uuid::random();
  EXPECT_FALSE(folly::coro::blockingWait(absent->execute(EcGcAbsentAction::QueryAbsent,changed,target)));
}

TEST_F(TestEcGcAbsentExecutor, ExistingStageAndCollectedLedgerCannotBecomeAbsentAndReadOnlyBlocksConfirm) {
  readOnly=true;
  auto denied=exchange(EcGcAbsentAction::ConfirmAbsent);ASSERT_FALSE(denied);
  EXPECT_EQ(denied.error().code(),StatusCode::kReadOnlyMode);
  readOnly=false;
  ASSERT_NO_FATAL_FAILURE(seal());
  auto scope=target->ecScopeState();ASSERT_OK(scope);ASSERT_OK(scope->first->revoke(closure()));
  EXPECT_FALSE(exchange(EcGcAbsentAction::ConfirmAbsent));
  auto c=claims(EcGcAction::Collect);
  c.certificate=token(EcGcAbsentAction::ConfirmAbsent).claims.certificate;
  auto collected=run(EcGcAction::Collect,sign(c));ASSERT_OK(collected);
  EXPECT_FALSE(exchange(EcGcAbsentAction::ConfirmAbsent));
  EXPECT_FALSE(exchange(EcGcAbsentAction::QueryAbsent));
  EXPECT_EQ(used(),0u);
}
