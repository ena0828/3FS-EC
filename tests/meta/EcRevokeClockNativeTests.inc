class TestEcRevokeGrantClock : public TestEcV2NativeLifecycle {
 protected:
  using Mode = detail::EcRmwClockFault::Mode;
  bool enableRmwClockFault() const override { return true; }
  bool legacyControlTiming() const override { return true; }

  void closing(EcV2DrainRecord &out) {
    auto create = request<CreateEcFileV2Req>();
    create.path = PathAt(parent_, "revoke-clock");
    create.shardBytes = kShardBytes;
    auto file = blockingWait(metaClient_->createEcFileV2(create));
    ASSERT_OK(file);
    Mutation mutation;
    ASSERT_NO_FATAL_FAILURE(prepare(mutation, file->object.object, 0, 17));
    auto tx = kv_->createReadWriteTransaction();
    const EcOwner owner{user_.uid, metaClient_->clientId().uuid};
    auto started = blockingWait(EcV2DrainCatalog::startCancel(
        *tx, file->object.object, mutation.begin.operation, owner, authority_, Uuid::random()));
    ASSERT_OK(started);
    ASSERT_GT(started->identity.endpoints.count, 0);
    ASSERT_OK(blockingWait(tx->commit()));
    out = std::move(*started);
  }
  void arm(const EcV2DrainRecord &record, Mode mode) {
    armControl(record.identity.scopeId, record.identity.endpoints.endpoints[0].placement.target,
               storage::EcScopeControlAction::Revoke, mode);
  }
  void armControl(Uuid scope, storage::TargetId target, storage::EcScopeControlAction action, Mode mode) {
    auto &probe = *controlFault_.rmwClock;
    std::lock_guard lock(probe.mutex);
    probe.revokeScope = scope;
    probe.revokeTarget = target;
    probe.watchedAction = action;
    probe.revokeMode = mode;
    probe.revokeCalls.clear();
    probe.until = {};
  }
  auto calls() {
    auto &probe = *controlFault_.rmwClock;
    std::lock_guard lock(probe.mutex);
    return probe.revokeCalls;
  }
  auto exchange(const EcV2DrainRecord &record, storage::client::EcRequestControl budget,
                storage::EcScopeControlAction action = storage::EcScopeControlAction::Revoke) {
    EcV2Coordinator coordinator(metaConfig_, mgmtd_, storageClient_);
    return blockingWait(exchangeEcDrain(*storageClient_, record, 0, coordinator.controlKey(),
                                        detail::EcRmwClockFault::wall, budget, action,
                                        legacyControlTiming() ? EcDrainAuthorization::LegacyTimed
                                                              : EcDrainAuthorization::Certificate));
  }
  void checkPreparedControlBounds(const EcV2DrainRecord &record) {
    using Action = storage::EcScopeControlAction;
    EcV2Coordinator coordinator(metaConfig_, mgmtd_, storageClient_);
    const auto &key = coordinator.controlKey();
    ASSERT_GE(record.identity.endpoints.count, 4u);
    uint64_t now = detail::EcRmwClockFault::wall();
    auto clock = [&] { return now; };
    EcDrainRound round(EcDrainAuthorization::LegacyTimed);
    auto first = round.take(record, 0, key, Action::Revoke, clock);
    ASSERT_OK(first);
    ASSERT_ERROR(round.take(record, 0, key, Action::Revoke, clock), StatusCode::kTokenStale);
    auto changed = record;
    ++changed.identity.objectEpoch;
    ASSERT_ERROR(round.take(changed, 1, key, Action::Revoke, clock), StatusCode::kTokenMismatch);
    ++now;
    ASSERT_OK(round.take(record, 1, key, Action::Revoke, clock));
    --now;
    ASSERT_ERROR(round.take(record, 2, key, Action::Revoke, clock), StatusCode::kAuthenticationFail);
    now = first->claims.expiresAtSeconds;
    ASSERT_ERROR(round.take(record, 3, key, Action::Revoke, clock), StatusCode::kAuthenticationFail);

    EcDrainRound next(EcDrainAuthorization::LegacyTimed);
    auto query = next.take(record, 0, key, Action::Query, clock);
    ASSERT_OK(query);
    EXPECT_EQ(query->claims.issuedAtSeconds, now);
    EXPECT_NE(query->claims.nonce, first->claims.nonce);
    ASSERT_ERROR(next.take(record, 1, key, Action::Revoke, clock), StatusCode::kTokenMismatch);
    --now;
    ASSERT_ERROR(next.take(record, 2, key, Action::Query, clock), StatusCode::kAuthenticationFail);
  }
  void resumeReadDrainAcrossOneTick() {
    auto create = request<CreateEcFileV2Req>();
    create.path = PathAt(parent_, "read-drain-round");
    create.shardBytes = kShardBytes;
    auto file = blockingWait(metaClient_->createEcFileV2(create));
    ASSERT_OK(file);
    const auto object = file->object.object;
    Mutation mutation;
    ASSERT_NO_FATAL_FAILURE(prepare(mutation, object, 0, 87));
    ASSERT_NO_FATAL_FAILURE(writeFragments(mutation));
    ASSERT_OK(blockingWait(metaClient_->publishEcMutationV2(mutation.publish)));
    const auto acquire = readRequest(object);
    auto pin = blockingWait(metaClient_->acquireEcReadV2(acquire));
    ASSERT_OK(pin);
    ASSERT_OK(readOne(*pin, 0));

    // Resume after T0 and one real T1. Neither the completed endpoint nor
    // its receipt may be replaced by the next round of revocations.
    const EcOwner owner{user_.uid, metaClientId_.uuid};
    auto tx = kv_->createReadWriteTransaction();
    auto started =
        blockingWait(EcV2DrainCatalog::startRead(*tx, object, acquire.pin, owner, authority_, Uuid::random()));
    ASSERT_OK(started);
    ASSERT_EQ(started->state, EcV2DrainState::Closing);
    ASSERT_EQ(started->identity.endpoints.count, 12u);
    ASSERT_OK(blockingWait(tx->commit()));
    tx.reset();
    auto prior = exchange(*started, control());
    ASSERT_OK(prior);
    EcV2Coordinator coordinator(metaConfig_, mgmtd_, storageClient_);
    const auto &key = coordinator.controlKey();
    auto evidence = EcVerifiedDrainAck::verify(key, *started, 0, prior->request, prior->ack);
    ASSERT_OK(evidence);
    tx = kv_->createReadWriteTransaction();
    ASSERT_OK(blockingWait(EcV2DrainCatalog::recordAck(*tx, *evidence, key)));
    ASSERT_OK(blockingWait(tx->commit()));
    tx.reset();
    ASSERT_NO_FATAL_FAILURE(checkPin(object, acquire.pin, false));

    auto release = request<ReleaseEcReadV2Req>();
    release.object = object;
    release.pin = acquire.pin;
    auto &probe = *controlFault_.rmwClock;
    {
      std::lock_guard lock(probe.mutex);
      probe.revokeScope = acquire.pin;
      probe.revokeCalls.clear();
      probe.drainRound = detail::EcRmwClockFault::DrainRound{};
    }
    SCOPE_EXIT {
      std::lock_guard lock(probe.mutex);
      probe.drainRound.reset();
    };
    const auto before = detail::EcRmwClockFault::wall();
    auto released = blockingWait(metaClient_->releaseEcReadV2(release));
    ASSERT_OK(released);
    ASSERT_EQ(released->drain.state, EcV2DrainState::ReadReleased);
    ASSERT_NO_FATAL_FAILURE(checkPin(object, acquire.pin, true));
    tx = kv_->createReadWriteTransaction();
    auto saved = blockingWait(EcV2DrainCatalog::get(*tx, object, storage::EcGrantScope::ReadPin, acquire.pin, owner));
    ASSERT_OK(saved);
    ASSERT_TRUE(*saved);
    const auto &drain = **saved;
    ASSERT_EQ(drain.state, EcV2DrainState::ReadReleased);
    ASSERT_EQ(serde::serialize(drain.identity), serde::serialize(started->identity));
    ASSERT_TRUE(drain.observations[0]);
    EXPECT_EQ(serde::serialize(*drain.observations[0]), serde::serialize(*prior));

    const auto delivered = calls();
    const size_t pending = drain.identity.endpoints.count - 1;
    RecordProperty("read_drain_deliveries", std::to_string(delivered.size()));
    EXPECT_EQ(delivered.size(), pending + 1);
    ASSERT_GE(delivered.size(), 2u);
    EXPECT_EQ(delivered[0].second, delivered[1].second);
    EXPECT_GE(delivered[1].first - delivered[0].first, std::chrono::seconds(1));
    std::set<Uuid> nonces;
    std::set<uint64_t> issued;
    for (size_t i = 0; i < drain.identity.endpoints.count; ++i) {
      ASSERT_TRUE(drain.observations[i]);
      const auto &observation = *drain.observations[i];
      ASSERT_OK(EcVerifiedDrainAck::verify(key, drain, i, observation.request, observation.ack));
      const auto &claims = observation.request.claims;
      EXPECT_TRUE(nonces.insert(claims.nonce).second);
      EXPECT_EQ(claims.action, storage::EcScopeControlAction::Revoke);
      const auto wire = serde::serialize(observation.request);
      const auto count = std::count_if(delivered.begin(), delivered.end(), [&](const auto &delivery) {
        return delivery.second == wire;
      });
      EXPECT_EQ(count, i == 0 ? 0 : (wire == delivered.front().second ? 2 : 1)) << "endpoint " << i;
      if (i != 0) issued.insert(claims.issuedAtSeconds);
    }
    RecordProperty("read_drain_issue_seconds", std::to_string(issued.size()));
    ASSERT_EQ(issued.size(), 1u);
    EXPECT_GE(*issued.begin(), before);
    {
      std::lock_guard lock(probe.mutex);
      EXPECT_LE(*issued.begin(), probe.drainRound->firstArrival);
    }
  }
};

class TestEcControlCertificateClock : public TestEcRevokeGrantClock {
 protected:
  bool legacyControlTiming() const override { return false; }
};

TEST_F(TestEcControlCertificateClock, DefaultExchangeAndRoundIgnoreWallClockWithoutRenewingDeadline) {
  using Action = storage::EcScopeControlAction;
  EcV2DrainRecord record;
  ASSERT_NO_FATAL_FAILURE(closing(record));
  ASSERT_GE(record.identity.endpoints.count, 3u);
  EcV2Coordinator coordinator(metaConfig_, mgmtd_, storageClient_);
  std::atomic<size_t> sampled{0};
  auto clock = [&] {
    return sampled.fetch_add(1) % 2 ? uint64_t{0} : std::numeric_limits<uint64_t>::max();
  };
  EcDrainRound round;
  auto budget = control();
  budget.deadline = SteadyClock::now() + 20_ms;
  const auto before = SteadyClock::now();
  auto first = round.take(record, 0, coordinator.controlKey(), Action::Revoke, clock);
  const auto after = SteadyClock::now();
  ASSERT_OK(first);
  ASSERT_EQ(first->claims.version, storage::kEcScopeControlCertificateVersion);
  EXPECT_EQ(first->claims.issuedAtSeconds, 0);
  EXPECT_EQ(first->claims.expiresAtSeconds, 0);
  const auto expiry = round.deadline();
  EXPECT_GE(expiry, before + 60_s);
  EXPECT_LE(expiry, after + 60_s);
  auto second = round.take(record, 1, coordinator.controlKey(), Action::Revoke, clock);
  ASSERT_OK(second);
  EXPECT_EQ(round.deadline(), expiry);
  EXPECT_NE(first->claims.nonce, second->claims.nonce);
  ASSERT_ERROR(round.take(record, 0, coordinator.controlKey(), Action::Revoke, clock), StatusCode::kTokenStale);
  auto changed = record;
  ++changed.identity.objectEpoch;
  ASSERT_ERROR(round.take(changed, 2, coordinator.controlKey(), Action::Revoke, clock), StatusCode::kTokenMismatch);
  arm(record, Mode::Frozen);
  std::this_thread::sleep_until(budget.deadline);
  ASSERT_ERROR(blockingWait(round.revoke(*storageClient_, record, 2, coordinator.controlKey(), clock, budget)),
               StorageClientCode::kTimeout);
  EXPECT_EQ(round.deadline(), expiry);
  EXPECT_TRUE(calls().empty());
  EXPECT_EQ(sampled.load(), 0);

  CancellationSource canceled;
  canceled.requestCancellation();
  auto stopped = control();
  stopped.cancellation = canceled.getToken();
  ASSERT_ERROR(blockingWait(exchangeEcDrain(*storageClient_, record, 0, coordinator.controlKey(), clock, stopped)),
               StorageClientCode::kRequestCanceled);
  EXPECT_TRUE(calls().empty());
  EXPECT_EQ(sampled.load(), 0);
  auto observed = blockingWait(exchangeEcDrain(*storageClient_, record, 0, coordinator.controlKey(), clock, control()));
  ASSERT_OK(observed);
  ASSERT_EQ(calls().size(), 1u);
  EXPECT_EQ(observed->request.claims.version, storage::kEcScopeControlCertificateVersion);
  EXPECT_EQ(observed->ack.claims.version, storage::kEcScopeControlCertificateVersion);
  EXPECT_EQ(observed->ack.claims.observedAtSeconds, 0);
  EXPECT_EQ(observed->ack.claims.state, storage::EcScopeControlState::Drained);
  armControl(record.identity.scopeId, record.identity.endpoints.endpoints[0].placement.target,
             Action::Query, Mode::Distant);
  auto query = blockingWait(exchangeEcDrain(*storageClient_, record, 0, coordinator.controlKey(), clock,
                                           control(), Action::Query));
  ASSERT_OK(query);
  ASSERT_EQ(calls().size(), 1u);
  EXPECT_EQ(query->request.claims.revocationId, record.identity.revocationId);
  EXPECT_EQ(query->ack.claims.state, storage::EcScopeControlState::Drained);
  EXPECT_EQ(sampled.load(), 0);
}

TEST_F(TestEcControlCertificateClock, DefaultMetaCancellationPersistsOnlyMatchingCertificateObservations) {
  EcV2DrainRecord record;
  ASSERT_NO_FATAL_FAILURE(closing(record));
  arm(record, Mode::Frozen);
  auto cancel = request<CancelEcMutationV2Req>();
  cancel.object = record.identity.object;
  cancel.operation = record.identity.scopeId;
  ASSERT_OK(blockingWait(metaClient_->cancelEcMutationV2(cancel)));
  ASSERT_EQ(calls().size(), 1u);
  auto tx = kv_->createReadWriteTransaction();
  auto saved = blockingWait(EcV2DrainCatalog::get(*tx, record.identity.object, record.identity.kind,
                                                record.identity.scopeId, record.identity.owner));
  ASSERT_OK(saved);
  ASSERT_TRUE(*saved);
  const auto &drain = **saved;
  EXPECT_EQ(drain.state, EcV2DrainState::Aborted);
  EXPECT_EQ(serde::serialize(drain.identity), serde::serialize(record.identity));
  EcV2Coordinator coordinator(metaConfig_, mgmtd_, storageClient_);
  for (size_t i = 0; i != drain.identity.endpoints.count; ++i) {
    ASSERT_TRUE(drain.observations[i]);
    const auto &observation = *drain.observations[i];
    ASSERT_OK(EcVerifiedDrainAck::verify(coordinator.controlKey(), drain, i,
                                        observation.request, observation.ack));
    EXPECT_EQ(observation.request.claims.version, storage::kEcScopeControlCertificateVersion);
    EXPECT_EQ(observation.request.claims.issuedAtSeconds, 0);
    EXPECT_EQ(observation.request.claims.expiresAtSeconds, 0);
    EXPECT_EQ(observation.ack.claims.version, storage::kEcScopeControlCertificateVersion);
    EXPECT_EQ(observation.ack.claims.observedAtSeconds, 0);
    EXPECT_EQ(observation.ack.claims.state, storage::EcScopeControlState::Drained);
  }
}

TEST_F(TestEcRevokeGrantClock, CatchUpReturnsDurableAckForTheOriginalRequest) {
  EcV2DrainRecord record;
  ASSERT_NO_FATAL_FAILURE(closing(record));
  arm(record, Mode::CatchUp);
  auto observed = exchange(record, control());
  ASSERT_OK(observed);
  const auto delivered = calls();
  ASSERT_EQ(delivered.size(), 2u);
  EXPECT_EQ(delivered[0].second, delivered[1].second);
  EXPECT_EQ(delivered[1].second, serde::serialize(observed->request));
  EXPECT_GE(delivered[1].first - delivered[0].first, std::chrono::seconds(1));
  EXPECT_EQ(observed->ack.claims.state, storage::EcScopeControlState::Drained);
  EXPECT_TRUE(observed->ack.claims.durable);
  EXPECT_EQ(observed->ack.claims.inflight, 0);
  auto cancel = request<CancelEcMutationV2Req>();
  cancel.object = record.identity.object;
  cancel.operation = record.identity.scopeId;
  // Complete using the original T0 identity; only Meta's ordinary T1/T2 can
  // persist a receipt and release the candidate.
  arm(record, Mode::Normal);
  ASSERT_OK(blockingWait(metaClient_->cancelEcMutationV2(cancel)));
  auto tx = kv_->createReadWriteTransaction();
  auto saved = blockingWait(EcV2DrainCatalog::get(*tx, record.identity.object, record.identity.kind,
                                                  record.identity.scopeId, record.identity.owner));
  ASSERT_OK(saved);
  ASSERT_TRUE(*saved);
  EXPECT_EQ((**saved).state, EcV2DrainState::Aborted);
  EXPECT_EQ((**saved).identity.revocationId, record.identity.revocationId);
  tx.reset();
  ASSERT_NO_FATAL_FAILURE(resumeReadDrainAcrossOneTick());
}

TEST_F(TestEcRevokeGrantClock, FrozenDistantAndShortBudgetCannotProduceADeny) {
  EcV2DrainRecord record;
  ASSERT_NO_FATAL_FAILURE(closing(record));
  ASSERT_NO_FATAL_FAILURE(checkPreparedControlBounds(record));
  arm(record, Mode::Normal);
  CancellationSource canceled;
  canceled.requestCancellation();
  auto stopped = control();
  stopped.cancellation = canceled.getToken();
  ASSERT_ERROR(exchange(record, stopped), StorageClientCode::kRequestCanceled);
  EXPECT_TRUE(calls().empty());
  auto expired = control();
  expired.deadline = SteadyClock::time_point::min();
  ASSERT_ERROR(exchange(record, expired), StorageClientCode::kTimeout);
  EXPECT_TRUE(calls().empty());
  for (const auto mode : {Mode::Distant, Mode::Frozen, Mode::CatchUp}) {
    arm(record, mode);
    auto budget = control();
    if (mode == Mode::CatchUp) budget.deadline = SteadyClock::now() + 500_ms;
    auto result = exchange(record, budget);
    ASSERT_FALSE(result);
    EXPECT_EQ(result.error().code(), mode == Mode::CatchUp ? StorageClientCode::kTimeout : StatusCode::kAuthenticationFail);
    EXPECT_EQ(calls().size(), mode == Mode::Frozen ? 2u : 1u);
    arm(record, Mode::Normal);
    auto queried = exchange(record, control(), storage::EcScopeControlAction::Query);
    ASSERT_ERROR(queried, StorageClientCode::kResourceBusy);
  }
  EcV2Coordinator coordinator(metaConfig_, mgmtd_, storageClient_);
  auto refused = [&](Duration rpcBudget, Duration metaBudget, status_code_t expected) {
    arm(record, Mode::Frozen);
    storageClientConfig_.retry().set_max_wait_time(rpcBudget);
    auto observed = blockingWait(coordinator.observeDrain(record, 0, storage::EcScopeControlAction::Revoke,
                                                          SteadyClock::now() + metaBudget));
    ASSERT_ERROR(observed, expected);
    EXPECT_EQ(calls().size(), 1u);
  };
  refused(5_s, 500_ms, MetaCode::kOperationTimeout);
  refused(500_ms, 5_s, StorageClientCode::kTimeout);
}

TEST_F(TestEcRevokeGrantClock, PostCommitAuthenticationErrorDoesNotRedeliverRevoke) {
  EcV2DrainRecord record;
  ASSERT_NO_FATAL_FAILURE(closing(record));
  arm(record, Mode::Normal);
  {
    std::lock_guard lock(controlFault_.mutex);
    controlFault_.scope = record.identity.scopeId;
    controlFault_.fail = true;
    controlFault_.failureCode = StatusCode::kAuthenticationFail;
  }
  ASSERT_ERROR(exchange(record, control()), StatusCode::kAuthenticationFail);
  EXPECT_EQ(calls().size(), 1u);
  auto query = exchange(record, control(), storage::EcScopeControlAction::Query);
  ASSERT_OK(query);
  EXPECT_EQ(query->request.claims.revocationId, record.identity.revocationId);
  EXPECT_TRUE(query->ack.claims.durable);
  EXPECT_EQ(query->ack.claims.state, storage::EcScopeControlState::Drained);
  EXPECT_EQ(calls().size(), 1u);
}

TEST_F(TestEcRevokeGrantClock, QueryActivationKeepsReadPinnedUntilExactDrain) {
  auto create = request<CreateEcFileV2Req>();
  create.path = PathAt(parent_, "query-clock");
  create.shardBytes = kShardBytes;
  auto file = blockingWait(metaClient_->createEcFileV2(create));
  ASSERT_OK(file);
  const auto object = file->object.object;
  Mutation mutation;
  ASSERT_NO_FATAL_FAILURE(prepare(mutation, object, 0, 87));
  ASSERT_NO_FATAL_FAILURE(writeFragments(mutation));
  ASSERT_OK(blockingWait(metaClient_->publishEcMutationV2(mutation.publish)));
  const auto pinReq = readRequest(object);
  auto pin = blockingWait(metaClient_->acquireEcReadV2(pinReq));
  ASSERT_OK(pin);
  ASSERT_OK(readOne(*pin, 0));
  const auto id = pin->manifest.fragments[0].placement.target;
  auto target = components_->targetMap.getByTargetId(id);
  ASSERT_OK(target);
  auto state = (*target)->storageTarget->ecScopeState();
  ASSERT_OK(state);
  storage::EcScopeBinding binding{};
  binding.target = state->second;
  binding.kind = static_cast<uint8_t>(storage::EcGrantScope::ReadPin);
  binding.owner_uid = user_.uid.toUnderType();
  std::copy(std::begin(object.incarnation.data), std::end(object.incarnation.data), binding.object.begin());
  std::copy(std::begin(pinReq.pin.data), std::end(pinReq.pin.data), binding.scope.begin());
  std::copy(std::begin(metaClientId_.uuid.data), std::end(metaClientId_.uuid.data), binding.client_namespace.begin());
  auto held = state->first->tryAdmit(binding);
  ASSERT_OK(held);
  auto release = request<ReleaseEcReadV2Req>();
  release.object = object;
  release.pin = pinReq.pin;
  metaConfig_.set_ec_v2_drain_timeout(60_s);
  constexpr auto query = storage::EcScopeControlAction::Query;
  armControl(pinReq.pin, id, query, Mode::Frozen);
  ASSERT_ERROR(blockingWait(meta_->releaseEcReadV2(release)), StatusCode::kAuthenticationFail);
  const auto refused = calls();
  ASSERT_EQ(refused.size(), 2u);
  EXPECT_EQ(refused[0].second, refused[1].second);
  ASSERT_NO_FATAL_FAILURE(checkPin(object, pinReq.pin, false));
  ASSERT_ERROR(state->first->tryAdmit(binding), StatusCode::kTokenStale);
  auto persisted = [&] {
    auto tx = kv_->createReadWriteTransaction();
    const EcOwner owner{user_.uid, metaClientId_.uuid};
    return blockingWait(EcV2DrainCatalog::get(*tx, object, storage::EcGrantScope::ReadPin, pinReq.pin, owner));
  };
  auto pending = persisted();
  ASSERT_OK(pending);
  ASSERT_TRUE(*pending);
  ASSERT_EQ((**pending).state, EcV2DrainState::Closing);
  const auto &endpoints = (**pending).identity.endpoints;
  size_t index = 0;
  while (index < endpoints.count && endpoints.endpoints[index].placement.target != id) ++index;
  ASSERT_LT(index, endpoints.count);
  ASSERT_FALSE((**pending).observations[index]);

  // Keep the real ticket through Revoke and the next successful Pending
  // Query. Only a later poll can collect the final Drained ACK.
  armControl(pinReq.pin, id, query, Mode::CatchUp);
  {
    std::lock_guard lock(controlFault_.mutex);
    controlFault_.scope = pinReq.pin;
    controlFault_.releaseOnPendingQuery.emplace(std::move(*held));
  }
  SCOPE_EXIT {
    std::lock_guard lock(controlFault_.mutex);
    controlFault_.releaseOnPendingQuery.reset();
  };
  auto result = blockingWait(metaClient_->releaseEcReadV2(release));
  ASSERT_OK(result);
  ASSERT_EQ(result->drain.state, EcV2DrainState::ReadReleased);
  const auto delivered = calls();
  ASSERT_EQ(delivered.size(), 3u);
  EXPECT_EQ(delivered[0].second, delivered[1].second);
  EXPECT_GE(delivered[1].first - delivered[0].first, std::chrono::seconds(1));
  EXPECT_NE(delivered[1].second, delivered[2].second);
  ASSERT_NO_FATAL_FAILURE(checkPin(object, pinReq.pin, true));
  auto terminal = persisted();
  ASSERT_OK(terminal);
  ASSERT_TRUE(*terminal);
  ASSERT_EQ((**terminal).identity.revocationId, (**pending).identity.revocationId);
  ASSERT_EQ((**terminal).state, EcV2DrainState::ReadReleased);
  ASSERT_TRUE((**terminal).observations[index]);
  const auto &saved = *(**terminal).observations[index];
  EXPECT_EQ(serde::serialize(saved.request), delivered.back().second);
  EcV2Coordinator coordinator(metaConfig_, mgmtd_, storageClient_);
  ASSERT_OK(EcVerifiedDrainAck::verify(coordinator.controlKey(), **terminal, index, saved.request, saved.ack));
}

TEST_F(TestEcRevokeGrantClock, QueryRejectsDistantClockShortBudgetAndPostObservationErrors) {
  EcV2DrainRecord record;
  ASSERT_NO_FATAL_FAILURE(closing(record));
  ASSERT_OK(exchange(record, control()));
  constexpr auto query = storage::EcScopeControlAction::Query;
  auto watch = [&](Mode mode) {
    armControl(record.identity.scopeId, record.identity.endpoints.endpoints[0].placement.target, query, mode);
  };
  watch(Mode::Distant);
  ASSERT_ERROR(exchange(record, control(), query), StatusCode::kAuthenticationFail);
  EXPECT_EQ(calls().size(), 1u);
  watch(Mode::CatchUp);
  auto budget = control();
  budget.deadline = SteadyClock::now() + 500_ms;
  ASSERT_ERROR(exchange(record, budget, query), StorageClientCode::kTimeout);
  EXPECT_EQ(calls().size(), 1u);
  for (const auto error : std::array<status_code_t, 2>{StatusCode::kAuthenticationFail, StorageCode::kEcSealOutcomeUnknown}) {
    watch(Mode::Normal);
    {
      std::lock_guard lock(controlFault_.mutex);
      controlFault_.scope = record.identity.scopeId;
      controlFault_.failQuery = true;
      controlFault_.failureCode = error;
    }
    ASSERT_ERROR(exchange(record, control(), query), error);
    EXPECT_EQ(calls().size(), 1u);
  }
}
