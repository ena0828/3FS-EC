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

// Real Storage TCP/Serde, scope admission, worker and Rust engine. This issuer
// replaces Meta only at the signing boundary; it does not simulate or certify
// the independent Meta issuance transaction.
class TestEcStageReceiverService : public TestEcStageService {
 protected:
  static constexpr uint64_t kBoot = 10'000'000;
  static constexpr uint64_t kLifetime = 1'000'000;
  void SetUp() override {
    ASSERT_NO_FATAL_FAILURE(TestEcStageService::SetUp());
    ASSERT_OK(install([clock = boot_] { return std::optional<uint64_t>{clock->load()}; }));
    StorageEcStageAuthorizationTestAccess::clock(components_->storageOperator, [calls = wallCalls_] {
      ++*calls;
      return uint64_t{0};
    });
  }
  Result<Void> install(EcReadAuthorizationRuntime::Clock clock) {
    CHECK_RESULT(runtime, EcReadAuthorizationRuntime::create(components_->sharedEcCapabilityKey(), nodeId_,
                                                            kLifetime, std::move(clock)));
    runtime_ = std::move(runtime);
    StorageEcStageAuthorizationTestAccess::receiverRuntime(components_->storageOperator, runtime_);
    return Void{};
  }
  client::EcRequestControl control(std::chrono::milliseconds duration = std::chrono::seconds(5)) const {
    return {std::chrono::steady_clock::now() + duration, {}, client::EcRequestControl::TransportPolicy::TcpOnly};
  }
  EcStageClockReq sampleRequest() const { return {nodeId_, Uuid::random(), kLifetime}; }
  Result<EcGrantBindingV2> binding(const EcFragmentAccessV2 &request) const {
    EcGrantBindingV2 value;
    std::copy(instance_.engine.begin(), instance_.engine.end(), value.engineUuid.data);
    std::copy(instance_.incarnation.begin(), instance_.incarnation.end(), value.targetIncarnation.data);
    value.identity = request.identity;
    value.fragmentOperationId = request.operationId;
    value.chainId = request.vChainId.chainId;
    value.targetId = request.targetId;
    value.nodeId = nodeId_;
    value.expectedLength = request.integrity.wholeLength;
    value.expectedCrc32c = request.integrity.wholeCrc32c;
    CHECK_RESULT(digest, digestEcIntegrityV2(request.identity, request.integrity));
    value.integrityDigest = digest;
    value.ownerUid = flat::Uid{1234};
    value.clientNamespace = Uuid::from(155, 66);
    value.scopeObject = request.identity.object;
    value.scopeKind = EcGrantScope::WriteOperation;
    value.scopeId = request.operationId;
    return value;
  }
  Result<EcCapabilityV2> issue(const EcFragmentAccessV2 &request, uint16_t rights = kEcGrantAllRightsV2) {
    auto query = sampleRequest();
    CHECK_RESULT(sample, blockingWait(client_->sampleEcStageClockControlled(query, control())));
    CHECK_RESULT(verified, verifyEcStageClockSample(*signingKey_, sample, query));
    CHECK_RESULT(bound, binding(request));
    return signEcStageGrant(*signingKey_, verified, bound, rights, kEcGrantMaxTtlSeconds);
  }
  EcScopeBinding scopeBinding(const EcGrantBindingV2 &value) const {
    EcScopeBinding out{};
    out.target = instance_;
    out.kind = 2;
    std::copy_n(value.scopeObject.data, 16, out.object.begin());
    std::copy_n(value.scopeId.data, 16, out.scope.begin());
    std::copy_n(value.clientNamespace.data, 16, out.client_namespace.begin());
    out.owner_uid = value.ownerUid;
    return out;
  }
  std::shared_ptr<std::atomic<uint64_t>> boot_ = std::make_shared<std::atomic<uint64_t>>(kBoot);
  std::shared_ptr<std::atomic<size_t>> wallCalls_ = std::make_shared<std::atomic<size_t>>(0);
  std::shared_ptr<EcReadAuthorizationRuntime> runtime_;
};

TEST_F(TestEcStageReceiverService, OwnedSampleAndAllStageMethodsUseReceiverTimeOverRealTcp) {
  std::string bytes;
  const auto request = access(65543, 155001, bytes);
  auto bound = binding(request);
  ASSERT_OK(bound);
  auto target = components_->targetMap.getByTargetId(targetId_);
  ASSERT_OK(target);
  auto scope = (*target)->storageTarget->ecScopeState();
  ASSERT_OK(scope);
  const auto scopeId = scopeBinding(*bound);
  ASSERT_FALSE(scope->first->tryAdmit(scopeId));
  auto query = sampleRequest();
  const auto original = query;
  auto task = client_->sampleEcStageClockControlled(query, control());
  // The public const& API must own the original before returning its lazy task.
  query.nodeId = NodeId{999};
  query.nonce = Uuid::random();
  query.lifetimeMicros = 0;
  auto sample = blockingWait(std::move(task));
  ASSERT_OK(sample);
  ASSERT_OK(validateEcStageClockSample(*sample, original));
  ASSERT_FALSE(scope->first->tryAdmit(scopeId));
  {
    std::lock_guard lock(replyDrop_.mutex);
    ASSERT_EQ(replyDrop_.stageClockRequests.size(), 1u);
    EXPECT_TRUE(serde::equals(replyDrop_.stageClockRequests.front(), original));
  }
  auto verified = verifyEcStageClockSample(*signingKey_, *sample, original);
  ASSERT_OK(verified);
  auto writer = signEcStageGrant(*signingKey_, *verified, *bound, kEcGrantAllRightsV2, kEcGrantMaxTtlSeconds);
  ASSERT_OK(writer);
  auto reader = signEcStageGrant(*signingKey_, *verified, *bound, uint16_t(EcGrantRightV2::ReadBlock),
                                 kEcGrantMaxTtlSeconds);
  ASSERT_OK(reader);
  EXPECT_EQ(writer->claims.version, kEcReceiverGrantVersion);
  EXPECT_EQ(writer->claims.issuedAtSeconds, 0u);
  EXPECT_EQ(writer->claims.expiresAtSeconds, 0u);
  auto begun = blockingWait(client_->beginEcStageV2Controlled({request, *writer}, control()));
  ASSERT_OK(begun);
  EXPECT_EQ(begun->receipt.version, kEcGrantVersionV2);
  EXPECT_EQ(begun->prefixBytes, 0u);
  for (uint32_t block = 0; block != request.integrity.blockCount; ++block) {
    EcAppendStageV2Req append;
    append.request = request;
    append.blockIndex = block;
    append.payload.data = bytes.substr(size_t(block) * kEcIntegrityBlockBytes, kEcIntegrityBlockBytes);
    append.grant = *writer;
    ASSERT_OK(blockingWait(client_->appendEcStageV2Controlled(append, control())));
  }
  auto queried = blockingWait(client_->queryEcStageV2Controlled({request, *writer}, control()));
  ASSERT_OK(queried);
  EXPECT_EQ(queried->prefixBytes, bytes.size());
  auto reconciled = blockingWait(client_->reconcileEcStageV2Controlled({request, *writer}, control()));
  ASSERT_OK(reconciled);
  EXPECT_FALSE(reconciled->pendingBlock || reconciled->needsReconcile);
  EXPECT_EQ(reconciled->prefixBytes, bytes.size());
  auto sealed = blockingWait(client_->sealEcStageV2Controlled({request, *writer}, control()));
  ASSERT_OK(sealed);
  ASSERT_OK(validateEcReceiptV2(*sealed, request, writer->claims));
  std::string restored;
  for (uint32_t block = 0; block != request.integrity.blockCount; ++block) {
    auto read = blockingWait(client_->readEcBlockV2Controlled({request, block, *reader}, control()));
    ASSERT_OK(read);
    restored += read->payload.data;
  }
  EXPECT_EQ(restored, bytes);
  EcReadbackV2Req readback{request, *reader};
  auto measured = blockingWait(client_->readbackEcReplacementV2Controlled(readback, control()));
  ASSERT_OK(measured);
  ASSERT_OK(validateEcReadbackV2(*measured, readback));
  EXPECT_EQ(measured->blocks, request.integrity.blocks);
  EXPECT_EQ(wallCalls_->load(), 0u);
  EXPECT_EQ(receiverReadAvailableBudget(components_->storageOperator), fragmentAdmissionLimit());
  RecordProperty("receiver_stage_path", "real TCP sample, Begin/Append/Query/Reconcile/Seal/ReadBlock/readback; no Meta transaction claim");
}

TEST_F(TestEcStageReceiverService, SampleControlBoundsBothAdmissionQueuesWithoutDispatch) {
  using namespace std::chrono_literals;
  const auto request = sampleRequest();
  checkEcAdmissionDeadlines(*mgmtd_->asCommon(), smallClient, [&](const auto &queued, auto timeout) {
    timeout(queued->sampleEcStageClockControlled(request, control(120ms)));
    CancellationSource cancelled;
    cancelled.requestCancellation();
    auto denied = control();
    denied.cancellation = cancelled.getToken();
    ASSERT_ERROR(blockingWait(queued->sampleEcStageClockControlled(request, denied)),
                 StorageClientCode::kRequestCanceled);
  });
  auto unsupported = control();
  unsupported.workerWindow = client::EcWorkerWindow{1, UINT64_MAX};
  ASSERT_ERROR(blockingWait(client_->sampleEcStageClockControlled(request, unsupported)), StatusCode::kInvalidArg);
  {
    std::lock_guard lock(replyDrop_.mutex);
    EXPECT_EQ(replyDrop_.stageClockCalls, 0u);
  }
  ASSERT_OK(blockingWait(client_->sampleEcStageClockControlled(request, control())));
  EXPECT_EQ(wallCalls_->load(), 0u);
}

TEST_F(TestEcStageReceiverService, NewGrantDoesNotRetryALegacyActivationReplyOrReadWallTime) {
  using namespace std::chrono_literals;
  std::string bytes;
  const auto request = access(4097, 155002, bytes);
  auto token = issue(request);
  ASSERT_OK(token);
  auto mixed = control();
  mixed.workerWindow = client::EcWorkerWindow{1, UINT64_MAX};
  ASSERT_ERROR(blockingWait(client_->beginEcStageV2Controlled({request, *token}, mixed)), StatusCode::kInvalidArg);
  boot_->store(kBoot + kLifetime);
  size_t actualRejections = 0;
  {
    std::lock_guard lock(replyDrop_.mutex);
    EXPECT_EQ(replyDrop_.beginCalls, 0u);
    replyDrop_.observeBegin = [&](const auto &, auto &reply, auto &) {
      if (!reply.result && reply.result.error().code() == StatusCode::kAuthenticationFail) {
        ++actualRejections;
        // Fault only after the real receiver rejected the expired authority.
        reply.result = makeError(ecGrantDelayHint(3ms));
      }
    };
  }
  SCOPE_EXIT { std::lock_guard lock(replyDrop_.mutex); replyDrop_.observeBegin = {}; };
  ASSERT_ERROR(blockingWait(client_->beginEcStageV2Controlled({request, *token}, control())),
               StorageCode::kEcGrantAwaitingActivation);
  {
    std::lock_guard lock(replyDrop_.mutex);
    EXPECT_EQ(actualRejections, 1u);
    EXPECT_EQ(replyDrop_.beginCalls, 1u);
  }
  EXPECT_EQ(wallCalls_->load(), 0u);
}

TEST_F(TestEcStageReceiverService, AppendClockFaultsAtActualWorkerBoundariesPreserveRecoverableState) {
  enum class Boundary { BeforeScope, AfterScope, BeforeData, BeforeDelivery };
  enum class Fault { Expired, Failed, Backwards };
  struct Probe {
    std::atomic<bool> armed{false}, returned{false}, data{false}, cut{false};
    size_t admission = 0;
    Boundary boundary;
    Fault fault;
  };
  auto &op = components_->storageOperator;
  uint64_t index = 155010;
  for (const auto boundary : {Boundary::BeforeScope, Boundary::AfterScope, Boundary::BeforeData,
                              Boundary::BeforeDelivery}) {
    for (const auto fault : {Fault::Expired, Fault::Failed, Fault::Backwards}) {
      SCOPED_TRACE(::testing::Message() << "boundary=" << int(boundary) << " fault=" << int(fault));
      auto probe = std::make_shared<Probe>();
      probe->boundary = boundary;
      probe->fault = fault;
      // The runtime serializes its clock callback. No gate is held in that
      // mutex, and no callback runs after the joined RPC returns below.
      ASSERT_OK(install([probe, &op]() -> std::optional<uint64_t> {
        if (!probe->armed) return kBoot;
        if (!probe->cut) {
          const bool worker = StorageEcStageAuthorizationTestAccess::onUpdateWorker(op);
          if (worker && !probe->returned) {
            ++probe->admission;
            probe->cut = (probe->boundary == Boundary::BeforeScope && probe->admission == 1) ||
                         (probe->boundary == Boundary::AfterScope && probe->admission == 3);
          } else if (worker) {
            probe->data = true;
            probe->cut = probe->boundary == Boundary::BeforeData;
          } else if (probe->admission) {
            probe->returned = true;
            probe->cut = probe->data && probe->boundary == Boundary::BeforeDelivery;
          }
        }
        if (!probe->cut) return kBoot;
        if (probe->fault == Fault::Failed) return std::nullopt;
        return probe->fault == Fault::Backwards ? kBoot - 1 : kBoot + kLifetime;
      }));
      std::string bytes;
      const auto request = access(4097, index++, bytes);
      auto token = issue(request);
      ASSERT_OK(token);
      ASSERT_OK(blockingWait(client_->beginEcStageV2Controlled({request, *token}, control())));
      EcAppendStageV2Req append;
      append.request = request;
      append.grant = *token;
      append.payload.data = bytes;
      probe->armed = true;
      auto result = blockingWait(client_->appendEcStageV2Controlled(append, control()));
      const auto clockError = fault == Fault::Expired ? StatusCode::kAuthenticationFail
                                                     : StorageCode::kEcReadClockInvalid;
      ASSERT_ERROR(result, boundary == Boundary::BeforeDelivery ? StorageCode::kEcSealOutcomeUnknown : clockError);
      EXPECT_TRUE(probe->cut.load());
      if (boundary == Boundary::BeforeDelivery) EXPECT_TRUE(probe->data && probe->returned);
      EXPECT_EQ(receiverReadAvailableBudget(op), fragmentAdmissionLimit());
      if (fault != Fault::Expired) {
        // Returning a healthy sample cannot resurrect a runtime whose clock failed.
        probe->armed = false;
        ASSERT_ERROR(blockingWait(client_->sampleEcStageClockControlled(sampleRequest(), control())),
                     StorageCode::kEcReadClockInvalid);
      }
      ASSERT_OK(install([] { return std::optional<uint64_t>{kBoot}; }));
      ASSERT_ERROR(blockingWait(client_->queryEcStageV2Controlled({request, *token}, control())),
                   StatusCode::kAuthenticationFail);
      auto recoveredGrant = issue(request);
      ASSERT_OK(recoveredGrant);
      auto recovered = blockingWait(client_->reconcileEcStageV2Controlled({request, *recoveredGrant}, control()));
      ASSERT_OK(recovered);
      EXPECT_FALSE(recovered->pendingBlock || recovered->needsReconcile);
      EXPECT_EQ(recovered->prefixBytes, boundary == Boundary::BeforeDelivery ? bytes.size() : 0u);
      append.grant = *recoveredGrant;
      // The same allocation/block is safe to resume, including the Append
      // whose success was withheld only at the final authorization boundary.
      ASSERT_OK(blockingWait(client_->appendEcStageV2Controlled(append, control())));
      auto sealed = blockingWait(client_->sealEcStageV2Controlled({request, *recoveredGrant}, control()));
      ASSERT_OK(sealed);
      auto read = blockingWait(client_->readEcBlockV2Controlled({request, 0, *recoveredGrant}, control()));
      ASSERT_OK(read);
      EXPECT_EQ(read->payload.data, bytes);
      auto target = components_->targetMap.getByTargetId(targetId_);
      ASSERT_OK(target);
      auto scope = (*target)->storageTarget->ecScopeState();
      ASSERT_OK(scope);
      EcScopeRevocation revoke{};
      revoke.binding = scopeBinding(recoveredGrant->claims);
      std::copy_n(Uuid::random().data, 16, revoke.id.begin());
      revoke.endpoint_set_digest.fill(0x55);
      auto drained = scope->first->revoke(revoke);
      ASSERT_OK(drained);
      EXPECT_TRUE(drained->durable && drained->drained);
      EXPECT_EQ(drained->inflight, 0u);
    }
  }
  EXPECT_EQ(wallCalls_->load(), 0u);
  RecordProperty("receiver_clock_boundaries", "12 real TCP Append trials; admission before/after scope preparation, worker I/O entry and result handoff");
}

TEST_F(TestEcStageReceiverService, StopClosesSamplingAndJoinsAnActuallyQueuedBegin) {
  using namespace std::chrono_literals;
  std::string bytes;
  const auto request = access(4097, 155030, bytes);
  auto token = issue(request);
  ASSERT_OK(token);
  auto target = components_->targetMap.getByTargetId(targetId_);
  ASSERT_OK(target);
  auto scope = (*target)->storageTarget->ecScopeState();
  ASSERT_OK(scope);
  auto &op = components_->storageOperator;
  auto &worker = StorageEcStageAuthorizationTestAccess::worker(op);
  ReceiverReadWorkerBlockade blockade(worker, (*target)->storageTarget, scope->first, scopeBinding(token->claims),
                                     config_.storage().write_worker().num_threads());
  ASSERT_OK(blockade.start());
  ASSERT_TRUE(blockade.entered());
  auto pending = std::async(std::launch::async, [&] {
    return blockingWait(client_->beginEcStageV2Controlled({request, *token}, control(30s)));
  });
  std::future<Result<Void>> stopped;
  SCOPE_EXIT {
    blockade.finish();
    if (pending.valid()) pending.wait();
    if (stopped.valid()) {
      auto result = stopped.get();
      EXPECT_TRUE(result) << result.error().describe();
      if (result) operatorInitialized_ = false;
    }
  };
  ASSERT_TRUE(receiverReadQueueReaches(op, 1));
  stopped = std::async(std::launch::async, [&] { return op.stopAndJoin(); });
  bool closed = false;
  const auto deadline = std::chrono::steady_clock::now() + 5s;
  while (std::chrono::steady_clock::now() < deadline) {
    auto candidate = worker.acquireEcSession();
    if (!candidate) {
      ASSERT_ERROR(candidate, StorageClientCode::kResourceBusy);
      closed = true;
      break;
    }
    std::this_thread::yield();
  }
  ASSERT_TRUE(closed);
  ASSERT_ERROR(blockingWait(client_->sampleEcStageClockControlled(sampleRequest(), control())),
               StorageClientCode::kRequestCanceled);
  EXPECT_EQ(pending.wait_for(0ms), std::future_status::timeout);
  EXPECT_EQ(stopped.wait_for(0ms), std::future_status::timeout);
  EXPECT_EQ(StorageEcStageAuthorizationTestAccess::queued(op, 0), 1u);
  blockade.finish();
  EXPECT_EQ(blockade.completed(), config_.storage().write_worker().num_threads());
  ASSERT_EQ(pending.wait_for(5s), std::future_status::ready);
  ASSERT_ERROR(pending.get(), StorageClientCode::kRequestCanceled);
  ASSERT_EQ(stopped.wait_for(5s), std::future_status::ready);
  ASSERT_OK(stopped.get());
  operatorInitialized_ = false;
  EXPECT_EQ(receiverReadAvailableBudget(op), fragmentAdmissionLimit());
  EXPECT_EQ(wallCalls_->load(), 0u);
}

TEST_F(TestEcStageReceiverService, LostSealReplyRemainsUnknownAndFreshGrantRecoversTheSameAllocation) {
  std::string bytes;
  const auto request = access(4097, 155031, bytes);
  auto token = issue(request);
  ASSERT_OK(token);
  ASSERT_OK(blockingWait(client_->beginEcStageV2Controlled({request, *token}, control())));
  EcAppendStageV2Req append;
  append.request = request;
  append.grant = *token;
  append.payload.data = bytes;
  ASSERT_OK(blockingWait(client_->appendEcStageV2Controlled(append, control())));
  replyDrop_.arm(request);
  ASSERT_ERROR(blockingWait(client_->sealEcStageV2Controlled({request, *token}, control())),
               StorageCode::kEcSealOutcomeUnknown);
  const auto dropped = replyDrop_.snapshot();
  ASSERT_TRUE(dropped.droppedReceipt);
  ASSERT_EQ(dropped.sealCalls, 1u);
  ASSERT_OK(validateEcReceiptV2(*dropped.droppedReceipt, request, token->claims));
  boot_->store(kBoot + kLifetime);
  ASSERT_ERROR(blockingWait(client_->queryEcStageV2Controlled({request, *token}, control())),
               StatusCode::kAuthenticationFail);
  auto renewed = issue(request);
  ASSERT_OK(renewed);
  EXPECT_NE(renewed->claims.grantId, token->claims.grantId);
  EXPECT_EQ(renewed->claims.receiver.runtime, token->claims.receiver.runtime);
  auto observed = blockingWait(client_->queryEcStageV2Controlled({request, *renewed}, control()));
  ASSERT_OK(observed);
  EXPECT_EQ(observed->state, 2u);
  EXPECT_EQ(observed->prefixBytes, bytes.size());
  auto retried = blockingWait(client_->sealEcStageV2Controlled({request, *renewed}, control()));
  ASSERT_OK(retried);
  EXPECT_TRUE(serde::equals(*retried, *dropped.droppedReceipt));
  auto reader = issue(request, uint16_t(EcGrantRightV2::ReadBlock));
  ASSERT_OK(reader);
  EcReadbackV2Req readback{request, *reader};
  auto measured = blockingWait(client_->readbackEcReplacementV2Controlled(readback, control()));
  ASSERT_OK(measured);
  ASSERT_OK(validateEcReadbackV2(*measured, readback));
  EXPECT_EQ(wallCalls_->load(), 0u);
  RecordProperty("recovery", "actual Rust Seal success followed by lost TCP reply; same allocation, expired old grant, fresh test-issued grant and readback");
}

TEST_F(TestEcStageReceiverService, CancelledSampleJoinsItsSentNativeWaiterBeforeReturning) {
  using namespace std::chrono_literals;
  auto delay = std::make_shared<StageReplyDropState::ReadDelay>();
  auto entered = delay->entered.get_future();
  {
    std::lock_guard lock(replyDrop_.mutex);
    replyDrop_.delayedStageClock = delay;
  }
  CancellationSource cancelled;
  auto budget = control(30s);
  budget.cancellation = cancelled.getToken();
  const auto request = sampleRequest();
  auto pending = std::async(std::launch::async, [&] {
    return blockingWait(client_->sampleEcStageClockControlled(request, budget));
  });
  SCOPE_EXIT {
    delay->unblock();
    if (pending.valid()) pending.wait();
    std::lock_guard lock(replyDrop_.mutex);
    replyDrop_.delayedStageClock.reset();
  };
  // The hook is entered only after the real Storage runtime produced a valid
  // sample. The original TCP Waiter still owns the request and response frame.
  ASSERT_EQ(entered.wait_for(5s), std::future_status::ready);
  cancelled.requestCancellation();
  EXPECT_EQ(pending.wait_for(20ms), std::future_status::timeout);
  {
    std::lock_guard lock(replyDrop_.mutex);
    ASSERT_EQ(replyDrop_.stageClockCalls, 1u);
    ASSERT_EQ(replyDrop_.stageClockRequests.size(), 1u);
    EXPECT_TRUE(serde::equals(replyDrop_.stageClockRequests.front(), request));
  }
  delay->unblock();
  ASSERT_EQ(pending.wait_for(5s), std::future_status::ready);
  ASSERT_ERROR(pending.get(), StorageClientCode::kRequestCanceled);
  // A cancelled call has released both SDK admission permits after the join.
  ASSERT_OK(blockingWait(client_->sampleEcStageClockControlled(sampleRequest(), control())));
  EXPECT_EQ(wallCalls_->load(), 0u);
}

TEST_F(TestEcStageReceiverService, ReadbackRechecksReceiverTimeAfterTheFinalMeasuredBlock) {
  enum class Fault { Expired, Failed, Backwards };
  struct Probe {
    std::atomic<bool> armed{false}, returned{false}, data{false};
    size_t admission = 0;
    std::atomic<size_t> afterData{0};
    Fault fault;
  };
  std::string bytes;
  const auto request = access(4097, 155032, bytes);
  auto writer = issue(request);
  ASSERT_OK(writer);
  ASSERT_OK(blockingWait(client_->beginEcStageV2Controlled({request, *writer}, control())));
  EcAppendStageV2Req append;
  append.request = request;
  append.grant = *writer;
  append.payload.data = bytes;
  ASSERT_OK(blockingWait(client_->appendEcStageV2Controlled(append, control())));
  ASSERT_OK(blockingWait(client_->sealEcStageV2Controlled({request, *writer}, control())));
  auto &op = components_->storageOperator;
  for (const auto fault : {Fault::Expired, Fault::Failed, Fault::Backwards}) {
    SCOPED_TRACE(::testing::Message() << "fault=" << int(fault));
    auto probe = std::make_shared<Probe>();
    probe->fault = fault;
    ASSERT_OK(install([probe, &op]() -> std::optional<uint64_t> {
      if (!probe->armed) return kBoot;
      const bool worker = StorageEcStageAuthorizationTestAccess::onUpdateWorker(op);
      if (worker && !probe->returned) ++probe->admission;
      else if (worker) probe->data = true;
      else if (probe->admission) {
        probe->returned = true;
        if (probe->data) ++probe->afterData;
      }
      // The first caller sample after the data worker is takeResult's access
      // check. The second is method 56's post-measurement runtime recheck.
      if (probe->afterData < 2) return kBoot;
      if (probe->fault == Fault::Failed) return std::nullopt;
      return probe->fault == Fault::Backwards ? kBoot - 1 : kBoot + kLifetime;
    }));
    auto reader = issue(request, uint16_t(EcGrantRightV2::ReadBlock));
    ASSERT_OK(reader);
    EcReadbackV2Req readback{request, *reader};
    probe->armed = true;
    auto measured = blockingWait(client_->readbackEcReplacementV2Controlled(readback, control()));
    ASSERT_ERROR(measured, fault == Fault::Expired ? StatusCode::kAuthenticationFail
                                                   : StorageCode::kEcReadClockInvalid);
    EXPECT_TRUE(probe->data && probe->returned);
    EXPECT_EQ(probe->afterData.load(), 2u);
    EXPECT_EQ(receiverReadAvailableBudget(op), fragmentAdmissionLimit());
  }
  ASSERT_OK(install([] { return std::optional<uint64_t>{kBoot}; }));
  auto reader = issue(request, uint16_t(EcGrantRightV2::ReadBlock));
  ASSERT_OK(reader);
  EcReadbackV2Req readback{request, *reader};
  auto recovered = blockingWait(client_->readbackEcReplacementV2Controlled(readback, control()));
  ASSERT_OK(recovered);
  ASSERT_OK(validateEcReadbackV2(*recovered, readback));
  EXPECT_EQ(recovered->blocks, request.integrity.blocks);
  EXPECT_EQ(wallCalls_->load(), 0u);
}
