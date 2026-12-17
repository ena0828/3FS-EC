TEST_F(TestEcStageService, AutomaticTransportDeadlinesIncludeBothAdmissionQueues) {
  std::string bytes;
  const auto request = access(4097, 348, bytes);
  const auto token = grant(request);
  const auto reader = grant(request, uint16_t(EcGrantRightV2::ReadBlock), true);
  EcAppendStageV2Req append;
  append.request = request;
  append.grant = token;
  append.payload.data = bytes;
  checkEcAdmissionDeadlines(*mgmtd_->asCommon(), smallClient, [&](const auto &queued, auto timeout) {
    timeout(queued->beginEcStageV2({request, token}));
    timeout(queued->appendEcStageV2(append));
    timeout(queued->queryEcStageV2({request, token}));
    timeout(queued->reconcileEcStageV2({request, token}));
    timeout(queued->sealEcStageV2({request, token}));
    timeout(queued->readEcBlockV2({request, 0, reader}));
  });
  std::lock_guard lock(replyDrop_.mutex);
  EXPECT_EQ(replyDrop_.beginCalls, 0u);
}

TEST_F(TestEcStageService, AutomaticTransportAdmitsOnlyAfterGrantActivation) {
  std::string bytes;
  const auto request = access(4097, 349, bytes);
  const auto token = grant(request);
  std::atomic<uint64_t> now{999};
  StorageEcStageAuthorizationTestAccess::clock(components_->storageOperator, [&] { return now.load(); });
  {
    std::lock_guard lock(replyDrop_.mutex);
    replyDrop_.observeBegin = [&](const auto &, auto &reply, auto &) {
      if (!reply.result && reply.result.error().code() == StorageCode::kEcGrantAwaitingActivation) now.store(1000);
    };
  }
  SCOPE_EXIT {
    std::lock_guard lock(replyDrop_.mutex);
    replyDrop_.observeBegin = {};
    StorageEcStageAuthorizationTestAccess::clock(components_->storageOperator, [] { return uint64_t{1000}; });
  };
  auto begun = blockingWait(client_->beginEcStageV2({request, token}));
  ASSERT_OK(begun);
  EXPECT_EQ(begun->prefixBytes, 0u);
  std::lock_guard lock(replyDrop_.mutex);
  EXPECT_EQ(replyDrop_.beginCalls, 2u);
}

TEST_F(TestEcStageService, ControlledBeginRetriesOnlyAfterVerifiedPreAdmissionRefusal) {
  using namespace std::chrono_literals;
  using Clock = std::chrono::steady_clock;
  std::string bytes;
  const auto request = access(4097, 141, bytes);
  const auto token = grant(request);
  std::atomic<uint64_t> now{999};
  StorageEcStageAuthorizationTestAccess::clock(components_->storageOperator, [&] { return now.load(); });
  std::vector<EcBeginStageV2Req> received;
  std::vector<status_code_t> replies;
  std::vector<Clock::time_point> timestamps;
  {
    std::lock_guard lock(replyDrop_.mutex);
    replyDrop_.observeBegin = [&](const auto &wire, auto &reply, auto &) {
      received.push_back(wire);
      replies.push_back(reply.result ? StatusCode::kOK : reply.result.error().code());
      timestamps.push_back(Clock::now());
      if (received.size() == 1) now.store(1000);
    };
  }
  SCOPE_EXIT {
    std::lock_guard lock(replyDrop_.mutex);
    replyDrop_.observeBegin = {};
    StorageEcStageAuthorizationTestAccess::clock(components_->storageOperator, [] { return uint64_t{1000}; });
  };
  client::EcRpcObservation observation;
  client::EcRequestControl control{Clock::now() + 5s, {}, client::EcRequestControl::TransportPolicy::TcpOnly,
                                   &observation};
  auto begun = blockingWait(client_->beginEcStageV2Controlled({request, token}, control));
  ASSERT_OK(begun);
  EXPECT_EQ(begun->state, 1);
  EXPECT_EQ(begun->prefixBytes, 0);
  {
    std::lock_guard lock(replyDrop_.mutex);
    ASSERT_EQ(received.size(), 2);
    EXPECT_EQ(replies, (std::vector<status_code_t>{StorageCode::kEcGrantAwaitingActivation, StatusCode::kOK}));
    const auto gap = timestamps[1] - timestamps[0];
    EXPECT_GE(gap, 1s);
    RecordProperty("server_reply_gap_ms", static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(gap).count()));
    EXPECT_EQ(received[0].request.tag.clientId, received[1].request.tag.clientId);
    EXPECT_NE(received[0].request.tag.requestId, received[1].request.tag.requestId);
    const auto original = serde::serialize(EcBeginStageV2Req{request, token});
    for (auto wire : received) {
      wire.request.tag = request.tag;
      EXPECT_TRUE(serde::serialize(wire) == original);
    }
  }
  auto rpc = observation.snapshot().at(client::EcRpcMethod::Begin);
  EXPECT_EQ(rpc.messengerInvocations, 2);
  for (const auto &limiter : rpc.limiters) EXPECT_EQ(limiter.finished, 2);
  // Include the signed append payload in the pre-admission decision on Storage.
  // The raw Messenger bypasses the controlled client's own integrity check.
  now.store(999);
  EcAppendStageV2Req append;
  append.request = request;
  append.grant = token;
  append.payload.data = bytes;
  auto validFuture = blockingWait(messenger_->appendEcStageV2(address_, append, &options_));
  ASSERT_OK(validFuture);
  ASSERT_ERROR(validFuture->result, StorageCode::kEcGrantAwaitingActivation);
  append.payload.data[0] ^= 1;
  auto invalidFuture = blockingWait(messenger_->appendEcStageV2(address_, append, &options_));
  ASSERT_OK(invalidFuture);
  ASSERT_ERROR(invalidFuture->result, StatusCode::kAuthenticationFail);
  now.store(1000);
  auto empty = blockingWait(client_->queryEcStageV2({request, token}));
  ASSERT_OK(empty);
  EXPECT_EQ(empty->prefixBytes, 0);
  ASSERT_NO_FATAL_FAILURE(appendAll(request, token, bytes));
  ASSERT_OK(blockingWait(client_->sealEcStageV2({request, token})));
  auto read = blockingWait(client_->readEcBlockV2({request, 0, grant(request, uint16_t(EcGrantRightV2::ReadBlock), true)}));
  ASSERT_OK(read);
  EXPECT_EQ(read->payload.data, bytes);
  RecordProperty("tcp_begin_requests", static_cast<int>(rpc.messengerInvocations));
  RecordProperty("restored_bytes", static_cast<int>(read->payload.data.size()));
}

TEST_F(TestEcStageService, ShortGrantDelayRechecksTheReceiverClockOnTheSecondBegin) {
  using namespace std::chrono_literals;
  using Clock = std::chrono::steady_clock;
  std::atomic<Clock::rep> activation{Clock::time_point::max().time_since_epoch().count()};
  StorageEcStageAuthorizationTestAccess::clock(components_->storageOperator, [&] {
    return Clock::now().time_since_epoch().count() >= activation.load() ? uint64_t{1000} : uint64_t{999};
  });
  SCOPE_EXIT {
    std::lock_guard lock(replyDrop_.mutex);
    replyDrop_.observeBegin = {};
    StorageEcStageAuthorizationTestAccess::clock(components_->storageOperator, [] { return uint64_t{1000}; });
  };
  for (bool advance : {false, true}) {
    std::string bytes;
    const auto request = access(4097, advance ? 347 : 346, bytes);
    const auto token = grant(request);
    activation.store(Clock::time_point::max().time_since_epoch().count());
    std::vector<Clock::time_point> seen;
    {
      std::lock_guard lock(replyDrop_.mutex);
      // The harness supplies a synthetic fractional phase only after the
      // actual receiver returned its pre-admission refusal.
      replyDrop_.observeBegin = [&](const auto &, auto &reply, auto &) {
        seen.push_back(Clock::now());
        if (seen.size() == 1 && !reply.result &&
            reply.result.error().code() == StorageCode::kEcGrantAwaitingActivation) {
          if (advance) activation.store((seen.front() + 40ms).time_since_epoch().count());
          reply.result = makeError(ecGrantRefusal(999, std::chrono::system_clock::time_point{999s + 960ms}));
        }
      };
    }
    auto clearHook = folly::makeGuard([&] {
      std::lock_guard lock(replyDrop_.mutex);
      replyDrop_.observeBegin = {};
    });
    client::EcRequestControl control{Clock::now() + 600ms, {}};
    auto result = blockingWait(client_->beginEcStageV2Controlled({request, token}, control));
    if (advance) {
      ASSERT_OK(result);
      EXPECT_EQ(result->prefixBytes, 0u);
    } else {
      ASSERT_ERROR(result, StatusCode::kAuthenticationFail);
      activation.store(0);
      ASSERT_ERROR(blockingWait(client_->queryEcStageV2({request, token})), StorageCode::kChunkMetadataNotFound);
    }
    std::lock_guard lock(replyDrop_.mutex);
    ASSERT_EQ(seen.size(), 2u);
    EXPECT_GE(seen[1] - seen[0], 40ms);
    RecordProperty(advance ? "advancing_gap_us" : "frozen_gap_us",
                   static_cast<int>(std::chrono::duration_cast<std::chrono::microseconds>(seen[1] - seen[0]).count()));
  }

  // A target can become ready during the wait while the original worker
  // loses permission to retry. Keep the steady call deadline live on both
  // sides of the boundary. Only the worker window changes between runs.
  using Wall = std::chrono::system_clock;
  for (bool crosses : {false, true}) {
    SCOPED_TRACE(crosses);
    std::string bytes;
    const auto request = access(4097, crosses ? 351 : 350, bytes);
    const auto token = grant(request);
    activation.store(Clock::time_point::max().time_since_epoch().count());
    std::vector<status_code_t> replies;
    Wall::time_point first{};
    {
      std::lock_guard lock(replyDrop_.mutex);
      replyDrop_.observeBegin = [&](const auto &, auto &reply, auto &) {
        replies.push_back(reply.result ? StatusCode::kOK : reply.result.error().code());
        if (replies.size() == 1 && replies.front() == StorageCode::kEcGrantAwaitingActivation) {
          first = Wall::now();
          activation.store(0);
        }
      };
    }
    auto clearHook = folly::makeGuard([&] {
      std::lock_guard lock(replyDrop_.mutex);
      replyDrop_.observeBegin = {};
    });
    // Use a real adjacent-second refusal. The receiver's synthetic 999
    // cannot supply a subsecond phase, so this is a full one-second wait.
    const auto ready = std::chrono::floor<std::chrono::seconds>(Wall::now()) + 1s;
    std::this_thread::sleep_for(ready - Wall::now() + 25ms);
    const auto tick = static_cast<uint64_t>(ready.time_since_epoch().count());
    client::EcRpcObservation observation;
    client::EcRequestControl control{Clock::now() + 5s, {}, client::EcRequestControl::TransportPolicy::TcpOnly,
                                     &observation};
    control.workerWindow = client::EcWorkerWindow{tick - 60, tick + (crosses ? 1 : 30)};
    auto result = blockingWait(client_->beginEcStageV2Controlled({request, token}, control));
    const auto finished = Wall::now();
    EXPECT_LT(Clock::now(), control.deadline);
    EXPECT_GE(finished, ready + 1s);
    const auto attempts = observation.snapshot().at(client::EcRpcMethod::Begin).messengerInvocations;
    RecordProperty(crosses ? "expired_worker_calls" : "active_worker_calls", static_cast<int>(attempts));
    {
      std::lock_guard lock(replyDrop_.mutex);
      ASSERT_FALSE(replies.empty());
      ASSERT_EQ(replies[0], StorageCode::kEcGrantAwaitingActivation);
      ASSERT_GE(first, ready);
      ASSERT_LT(first, ready + 1s);
      EXPECT_EQ(replies.size(), crosses ? 1u : 2u);
      EXPECT_EQ(attempts, replies.size());
    }
    auto observed = blockingWait(client_->queryEcStageV2({request, token}));
    RecordProperty(crosses ? "expired_worker_stage" : "active_worker_stage", observed ? 1 : 0);
    if (crosses) {
      EXPECT_FALSE(result);
      if (!result) EXPECT_EQ(result.error().code(), StatusCode::kAuthenticationFail);
      EXPECT_FALSE(observed);
      if (!observed) EXPECT_EQ(observed.error().code(), StorageCode::kChunkMetadataNotFound);
    } else {
      ASSERT_OK(result);
      ASSERT_OK(observed);
      EXPECT_EQ(result->prefixBytes, 0u);
      EXPECT_EQ(observed->prefixBytes, 0u);
    }
  }
}

TEST_F(TestEcStageService, FutureGrantDeadlineFrozenClockAndInvalidBindingsLeaveNoStage) {
  using namespace std::chrono_literals;
  using Clock = std::chrono::steady_clock;
  std::string bytes;
  const auto request = access(4079, 142, bytes);
  const auto token = grant(request);
  std::atomic<uint64_t> now{999};
  StorageEcStageAuthorizationTestAccess::clock(components_->storageOperator, [&] { return now.load(); });
  SCOPE_EXIT {
    std::lock_guard lock(replyDrop_.mutex);
    replyDrop_.observeBegin = {};
    StorageEcStageAuthorizationTestAccess::clock(components_->storageOperator, [] { return uint64_t{1000}; });
  };
  auto physical = components_->targetMap.getByTargetId(targetId_);
  ASSERT_OK(physical);
  auto target = (*physical)->storageTarget;
  const auto before = target->usedSize();
  size_t totalAttempts = 0;
  auto refused = [&](const EcCapabilityV2 &capability, std::chrono::milliseconds budget,
                     status_code_t error, size_t expected) {
    client::EcRpcObservation observation;
    client::EcRequestControl control{Clock::now() + budget, {}, client::EcRequestControl::TransportPolicy::TcpOnly,
                                     &observation};
    ASSERT_ERROR(blockingWait(client_->beginEcStageV2Controlled({request, capability}, control)), error);
    const auto attempts = observation.snapshot().at(client::EcRpcMethod::Begin).messengerInvocations;
    EXPECT_EQ(attempts, expected);
    totalAttempts += attempts;
    const auto saved = now.exchange(1000);
    ASSERT_ERROR(blockingWait(client_->queryEcStageV2({request, token})), StorageCode::kChunkMetadataNotFound);
    EXPECT_EQ(target->usedSize(), before);
    now.store(saved);
  };
  ASSERT_NO_FATAL_FAILURE(refused(token, 600ms, StorageClientCode::kTimeout, 1));
  ASSERT_NO_FATAL_FAILURE(refused(token, 5s, StatusCode::kAuthenticationFail, 2));
  auto corrupted = token;
  corrupted.claims.grantId = Uuid::random();
  ASSERT_NO_FATAL_FAILURE(refused(corrupted, 5s, StatusCode::kAuthenticationFail, 1));
  const auto wrongRight = grant(request, uint16_t(EcGrantRightV2::ReadBlock), true);
  ASSERT_NO_FATAL_FAILURE(refused(wrongRight, 5s, StatusCode::kAuthenticationFail, 1));
  now.store(998);
  ASSERT_NO_FATAL_FAILURE(refused(token, 5s, StatusCode::kAuthenticationFail, 1));
  now.store(token.claims.expiresAtSeconds);
  ASSERT_NO_FATAL_FAILURE(refused(token, 5s, StatusCode::kAuthenticationFail, 1));
  now.store(999);
  {
    std::lock_guard lock(replyDrop_.mutex);
    replyDrop_.observeBegin = [](const auto &, auto &reply, auto &) { reply.tag = MessageTag{}; };
  }
  ASSERT_NO_FATAL_FAILURE(refused(token, 5s, StorageCode::kEcSealOutcomeUnknown, 1));
  RecordProperty("tcp_begin_requests", static_cast<int>(totalAttempts));
  RecordProperty("rust_used_size_delta", static_cast<int>(target->usedSize() - before));
}

TEST_F(TestEcStageService, CancelAfterRefusalReleasesBothPermitsAndNeverSendsAgain) {
  using namespace std::chrono_literals;
  using Clock = std::chrono::steady_clock;
  std::string bytes;
  const auto request = access(4097, 143, bytes);
  const auto token = grant(request);
  StorageEcStageAuthorizationTestAccess::clock(components_->storageOperator, [] { return uint64_t{999}; });
  CancellationSource cancel;
  client::EcRpcObservation observation;
  client::EcRequestControl control{Clock::now() + 5s, cancel.getToken(), client::EcRequestControl::TransportPolicy::TcpOnly,
                                   &observation};
  auto pending = std::async(std::launch::async, [&] {
    return blockingWait(client_->beginEcStageV2Controlled({request, token}, control));
  });
  auto released = [&] {
    auto sample = observation.snapshot().at(client::EcRpcMethod::Begin);
    return sample.limiters[0].finished && sample.limiters[1].finished;
  };
  while (!released() && Clock::now() < control.deadline) std::this_thread::sleep_for(1ms);
  ASSERT_TRUE(released());
  cancel.requestCancellation();
  ASSERT_ERROR(pending.get(), StorageClientCode::kRequestCanceled);
  const auto attempts = observation.snapshot().at(client::EcRpcMethod::Begin).messengerInvocations;
  EXPECT_EQ(attempts, 1);
  StorageEcStageAuthorizationTestAccess::clock(components_->storageOperator, [] { return uint64_t{1000}; });
  ASSERT_ERROR(blockingWait(client_->queryEcStageV2({request, token})), StorageCode::kChunkMetadataNotFound);
  RecordProperty("tcp_begin_requests", static_cast<int>(attempts));
}

TEST_F(TestEcStageService, LostBeginReplyBeforeAndAfterActivationRemainsUnknown) {
  using namespace std::chrono_literals;
  using Clock = std::chrono::steady_clock;
  for (size_t dropAt : {1u, 2u}) {
    SCOPED_TRACE(dropAt);
    std::string bytes;
    const auto request = access(4097, 150 + dropAt, bytes);
    const auto token = grant(request);
    std::atomic<uint64_t> now{999};
    StorageEcStageAuthorizationTestAccess::clock(components_->storageOperator, [&] { return now.load(); });
    size_t calls = 0;
    bool observedRefusal = false, observedBegin = false;
    int shutdownResult = -1;
    {
      std::lock_guard lock(replyDrop_.mutex);
      replyDrop_.observeBegin = [&](const auto &, auto &reply, auto &ctx) {
        ++calls;
        if (!reply.result) observedRefusal = reply.result.error().code() == StorageCode::kEcGrantAwaitingActivation;
        else observedBegin = reply.result->state == 1 && reply.result->prefixBytes == 0;
        now.store(1000);
        if (calls == dropAt && ctx.transport()->isTCP()) {
          auto &handler = static_cast<const net::EventLoop::EventHandler &>(*ctx.transport());
          shutdownResult = ::shutdown(handler.fd(), SHUT_RDWR);
          ctx.transport()->invalidate(false);
        }
      };
    }
    SCOPE_EXIT {
      std::lock_guard lock(replyDrop_.mutex);
      replyDrop_.observeBegin = {};
      StorageEcStageAuthorizationTestAccess::clock(components_->storageOperator, [] { return uint64_t{1000}; });
    };
    client::EcRpcObservation observation;
    client::EcRequestControl control{Clock::now() + 5s, {}, client::EcRequestControl::TransportPolicy::TcpOnly,
                                     &observation};
    ASSERT_ERROR(blockingWait(client_->beginEcStageV2Controlled({request, token}, control)),
                 StorageCode::kEcSealOutcomeUnknown);
    const auto attempts = observation.snapshot().at(client::EcRpcMethod::Begin).messengerInvocations;
    EXPECT_EQ(attempts, dropAt);
    RecordProperty(dropAt == 1 ? "pre_admission_loss_tcp_begin_requests" : "post_admission_loss_tcp_begin_requests",
                   static_cast<int>(attempts));
    {
      std::lock_guard lock(replyDrop_.mutex);
      EXPECT_EQ(calls, dropAt);
      EXPECT_TRUE(observedRefusal);
      EXPECT_EQ(observedBegin, dropAt == 2);
      EXPECT_EQ(shutdownResult, 0);
    }
    auto stored = blockingWait(client_->queryEcStageV2({request, token}));
    if (dropAt == 1) {
      ASSERT_ERROR(stored, StorageCode::kChunkMetadataNotFound);
    } else {
      ASSERT_OK(stored);
      EXPECT_EQ(stored->state, 1);
      EXPECT_EQ(stored->prefixBytes, 0);
    }
  }
}

TEST_F(TestEcStageService, ConcurrentFutureGrantsBoundTheNumberOfSleepingRequests) {
  using namespace std::chrono_literals;
  using Clock = std::chrono::steady_clock;
  constexpr size_t requests = 40;
  std::array<EcBeginStageV2Req, requests> inputs;
  std::array<client::EcRpcObservation, requests> observations;
  std::array<bool, requests> seen{};
  Clock::time_point lastInitial{}, firstRepeat = Clock::time_point::max();
  for (size_t i = 0; i < requests; ++i) {
    std::string bytes;
    auto request = access(31, 300 + i, bytes);
    inputs[i] = {request, grant(request)};
  }
  StorageEcStageAuthorizationTestAccess::clock(components_->storageOperator, [] { return uint64_t{999}; });
  {
    std::lock_guard lock(replyDrop_.mutex);
    replyDrop_.observeBegin = [&](const auto &wire, auto &, auto &) {
      const auto index = wire.request.identity.stripe - 300;
      if (index >= requests) return;
      if (seen[index]) firstRepeat = std::min(firstRepeat, Clock::now());
      else lastInitial = Clock::now();
      seen[index] = true;
    };
  }
  SCOPE_EXIT {
    std::lock_guard lock(replyDrop_.mutex);
    replyDrop_.observeBegin = {};
  };
  std::promise<void> start;
  auto barrier = start.get_future().share();
  std::vector<std::future<Result<EcStageStateV2>>> calls;
  calls.reserve(requests);
  auto unblock = folly::makeGuard([&] { start.set_value(); });
  for (size_t i = 0; i < requests; ++i) {
    calls.push_back(std::async(std::launch::async, [&, i] {
      barrier.wait();
      client::EcRequestControl control{Clock::now() + 5s, {}, client::EcRequestControl::TransportPolicy::TcpOnly,
                                       &observations[i]};
      return blockingWait(client_->beginEcStageV2Controlled(inputs[i], control));
    }));
  }
  start.set_value();
  unblock.dismiss();
  size_t repeated = 0;
  for (size_t i = 0; i < requests; ++i) {
    ASSERT_ERROR(calls[i].get(), StatusCode::kAuthenticationFail);
    const auto attempts = observations[i].snapshot().at(client::EcRpcMethod::Begin).messengerInvocations;
    ASSERT_GE(attempts, 1);
    ASSERT_LE(attempts, 2);
    repeated += attempts - 1;
  }
  {
    std::lock_guard lock(replyDrop_.mutex);
    ASSERT_TRUE(std::all_of(seen.begin(), seen.end(), [](bool v) { return v; }));
    ASSERT_LT(lastInitial, firstRepeat) << "all first calls must arrive during the same wait interval";
    EXPECT_EQ(replyDrop_.beginCalls, requests + repeated);
  }
  EXPECT_EQ(repeated, 32);
  RecordProperty("delayed_retries", static_cast<int>(repeated));
  RecordProperty("unscheduled_retries", static_cast<int>(requests - repeated));
}

TEST_F(TestEcStageService, ScopeRevocationBetweenRefusalAndRetryPreventsBegin) {
  using namespace std::chrono_literals;
  std::string bytes;
  const auto request = access(4097, 145, bytes);
  const auto token = grant(request);
  auto target = components_->targetMap.getByTargetId(targetId_);
  ASSERT_OK(target);
  auto storage = (*target)->storageTarget;
  auto scope = storage->ecScopeState();
  ASSERT_OK(scope);
  EcScopeRevocation revoke{};
  revoke.binding.target = scope->second;
  revoke.binding.kind = 2;
  auto copy = [](auto &to, const Uuid &from) { std::copy_n(std::begin(from.data), to.size(), to.begin()); };
  copy(revoke.binding.object, token.claims.scopeObject);
  copy(revoke.binding.scope, token.claims.scopeId);
  copy(revoke.binding.client_namespace, token.claims.clientNamespace);
  revoke.binding.owner_uid = token.claims.ownerUid;
  copy(revoke.id, Uuid::random());
  const EcScopeEndpoint endpoint{nodeId_, chainId_, targetId_, token.claims.engineUuid, token.claims.targetIncarnation};
  auto digest = computeEcScopeEndpointDigest(std::span(&endpoint, 1));
  ASSERT_OK(digest);
  revoke.endpoint_set_digest = *digest;
  std::atomic<uint64_t> now{999};
  StorageEcStageAuthorizationTestAccess::clock(components_->storageOperator, [&] { return now.load(); });
  bool revoked = false;
  {
    std::lock_guard lock(replyDrop_.mutex);
    replyDrop_.observeBegin = [&](const auto &, auto &reply, auto &) {
      if (!reply.result && reply.result.error().code() == StorageCode::kEcGrantAwaitingActivation) {
        auto result = scope->first->revoke(revoke);
        revoked = result && result->durable && result->drained && !result->inflight;
        now.store(1000);
      }
    };
  }
  SCOPE_EXIT {
    std::lock_guard lock(replyDrop_.mutex);
    replyDrop_.observeBegin = {};
    StorageEcStageAuthorizationTestAccess::clock(components_->storageOperator, [] { return uint64_t{1000}; });
  };
  client::EcRequestControl control{std::chrono::steady_clock::now() + 5s, {}, client::EcRequestControl::TransportPolicy::TcpOnly};
  ASSERT_ERROR(blockingWait(client_->beginEcStageV2Controlled({request, token}, control)), StatusCode::kTokenStale);
  {
    std::lock_guard lock(replyDrop_.mutex);
    EXPECT_TRUE(revoked);
    EXPECT_EQ(replyDrop_.beginCalls, 2);
    RecordProperty("tcp_begin_requests", static_cast<int>(replyDrop_.beginCalls));
  }
  EcStageRequest query;
  query.operation = EcStageOperation::Query;
  query.identity = request.identity;
  query.vChainId = request.vChainId;
  query.targetId = request.targetId;
  query.operationId = request.operationId;
  query.integrity = request.integrity;
  ASSERT_ERROR(storage->executeEcStage(query), StorageCode::kChunkMetadataNotFound);
}
