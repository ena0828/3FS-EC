// Included by TestEcStageService.cc in the native repair fixture.
TEST_F(TestEcNativeRepairService, HelperReadsRespectDeadlineAndRevocationInDiskQueue) {
  using namespace std::chrono_literals;
  using Access = StorageEcStageAuthorizationTestAccess;
  // An unsealed first source gives an independent signal that the request
  // reached the engine. No other hop can run or mutate a target.
  auto value = prepare({0, 11}, kEcIntegrityBlockBytes + 7, 2, UINT64_MAX, {}, false);
  ASSERT_OK(value);
  auto &op = components_->storageOperator;
  auto &worker = Access::worker(op);
  const auto &input = value->plan->input();
  const auto &first = input.sources.front();
  auto target = components_->targetMap.getByTargetId(first.endpoint.targetId);
  ASSERT_OK(target);
  auto store = (*target)->storageTarget;
  auto scope = store->ecScopeState();
  ASSERT_OK(scope);
  const auto ingress = net::Address::TCP;
  auto returned = request(*value, 0);
  auto direct = directRequest(*value, 1);
  ASSERT_OK(direct);
  auto cleanReturn = blockingWait(op.executeEcHelper(returned, ingress));
  auto cleanDirect = blockingWait(op.executeEcHelperDirect(*direct, ingress));
  ASSERT_OK(cleanReturn);
  ASSERT_OK(cleanDirect);
  ASSERT_ERROR(cleanReturn->result, StorageCode::kEcFragmentNotSealed);
  ASSERT_ERROR(cleanDirect->result, StorageCode::kEcFragmentNotSealed);

  std::atomic<uint64_t> now{1000};
  Access::clock(op, [&] { return now.load(); });
  SCOPE_EXIT { Access::clock(op, [] { return uint64_t{1000}; }); };
  enum class Trial { Clocked, Legacy, ExpireRead, Revoke };
  for (auto trial : {Trial::Clocked, Trial::Legacy, Trial::ExpireRead, Trial::Revoke}) {
    SCOPED_TRACE(static_cast<int>(trial));
    now.store(1000);
    // Hold both real update workers until both helper reads are queued.
    // Always release them on test failure, even before a future has started.
    ASSERT_EQ(config_.storage().write_worker().num_threads(), 2u);
    std::promise<void> release;
    auto wait = release.get_future().share();
    std::array<std::promise<void>, 2> entered;
    std::array<std::unique_ptr<EcAdmissionJob>, 2> holds;
    std::future<Result<EcHelperHopRsp>> a;
    std::future<Result<EcHelperDirectHopRsp>> b;
    auto unblock = folly::makeGuard([&] { release.set_value(); });
    for (size_t i = 0; i != holds.size(); ++i) {
      auto session = worker.acquireEcSession();
      ASSERT_OK(session);
      auto ready = entered[i].get_future();
      holds[i] = std::make_unique<EcAdmissionJob>(
          EcScopeBinding{}, scope->first, *session, store, [&, i, wait]() -> Result<Void> {
            entered[i].set_value();
            if (wait.wait_for(10s) != std::future_status::ready) return makeError(StorageClientCode::kTimeout);
            return makeError(StatusCode::kInvalidArg);
          });
      blockingWait(worker.enqueue(holds[i].get()));
      ASSERT_EQ(ready.wait_for(3s), std::future_status::ready);
    }
    ASSERT_EQ(Access::queued(op, store->diskIndex()), 0u);
    const bool expire = trial == Trial::Clocked || trial == Trial::Legacy;
    const auto lifetime = expire ? 1s : 5s;
    const auto until = std::chrono::steady_clock::now() + lifetime;
    if (trial == Trial::Legacy) {
      returned.deadlineUnixMillis = direct->deadlineUnixMillis = EcHelperDeadline::forSend(until);
      a = std::async(std::launch::async, [&] { return blockingWait(op.executeEcHelper(returned, ingress)); });
      b = std::async(std::launch::async, [&] { return blockingWait(op.executeEcHelperDirect(*direct, ingress)); });
    } else {
      const auto confirm = [&](uint32_t block, uint8_t mode) -> Result<EcHelperClockConfirmation> {
        const auto micros = std::chrono::duration_cast<std::chrono::microseconds>(lifetime).count();
        CHECK_RESULT(binding, makeEcHelperClockBinding(value->plan->digest(), block, 0, mode, micros));
        CHECK_RESULT(reply, blockingWait(op.prepareEcHelperClock({binding, value->helpers[0]}, ingress)));
        return std::move(reply.result);
      };
      auto ra = confirm(0, kEcHelperClockReturn);
      auto rb = confirm(1, kEcHelperClockDirect);
      ASSERT_OK(ra);
      ASSERT_OK(rb);
      EcClockedHelperReq wa{*ra, returned};
      EcClockedHelperDirectReq wb{*rb, *direct};
      if (trial == Trial::ExpireRead) {
        auto claims = wa.request.reads[0].claims;
        claims.expiresAtSeconds = 1001;
        auto shortRead = signEcGrantV2(*components_->getEcCapabilityKey(), claims, 1000);
        ASSERT_OK(shortRead);
        wa.request.reads[0] = wb.request.reads[0] = *shortRead;
      }
      wa.request.deadlineUnixMillis = wb.request.deadlineUnixMillis = 0;
      wb.request.version = kEcHelperClockedDirectVersion;
      a = std::async(std::launch::async, [&, wa] { return blockingWait(op.executeClockedEcHelper(wa, ingress)); });
      b = std::async(std::launch::async, [&, wb] { return blockingWait(op.executeClockedEcHelperDirect(wb, ingress)); });
    }
    const auto releaseAfter = std::chrono::steady_clock::now() + lifetime + 5ms;
    while (Access::queued(op, store->diskIndex()) != 2 && std::chrono::steady_clock::now() < until)
      std::this_thread::sleep_for(1ms);
    ASSERT_EQ(Access::queued(op, store->diskIndex()), 2u);
    EcScopeRevocation close{};
    if (trial == Trial::Revoke) {
      close.binding.target = scope->second;
      close.binding.kind = 2;
      const auto assign = [](auto &to, const Uuid &from) {
        std::copy(std::begin(from.data), std::end(from.data), to.begin());
      };
      assign(close.binding.object, first.identity.object);
      assign(close.binding.scope, input.operationId);
      assign(close.binding.client_namespace, input.clientNamespace);
      close.binding.owner_uid = input.ownerUid.toUnderType();
      assign(close.id, Uuid::random());
      close.endpoint_set_digest = value->plan->endpointSetDigest();
      auto pending = scope->first->revoke(close);
      ASSERT_OK(pending);
      EXPECT_TRUE(pending->durable);
      EXPECT_FALSE(pending->drained);
      EXPECT_EQ(pending->inflight, 4u);  // Two parent tickets plus two independent disk tickets.
    } else if (trial == Trial::ExpireRead) {
      now.store(1001);  // Helper, predecessor and target grants remain active.
    } else {
      std::this_thread::sleep_until(releaseAfter);
    }
    EXPECT_EQ(a.wait_for(0ms), std::future_status::timeout);
    EXPECT_EQ(b.wait_for(0ms), std::future_status::timeout);
    release.set_value();
    unblock.dismiss();
    for (auto &hold : holds) {
      blockingWait(hold->complete());
      ASSERT_ERROR(hold->takeTicket(), StatusCode::kInvalidArg);
    }
    auto resultA = a.get();
    auto resultB = b.get();
    ASSERT_OK(resultA);
    ASSERT_OK(resultB);
    if (trial == Trial::Revoke) {
      ASSERT_ERROR(resultA->result, StatusCode::kTokenStale);
      ASSERT_ERROR(resultB->result, StatusCode::kTokenStale);
      auto drained = scope->first->drainStatus(close);
      ASSERT_OK(drained);
      EXPECT_TRUE(drained->drained);
      EXPECT_EQ(drained->inflight, 0u);
    } else if (trial == Trial::ExpireRead) {
      ASSERT_ERROR(resultA->result, StatusCode::kAuthenticationFail);
      ASSERT_ERROR(resultB->result, StatusCode::kAuthenticationFail);
    } else {
      ASSERT_ERROR(resultA->result, StorageClientCode::kTimeout);
      ASSERT_ERROR(resultB->result, StorageClientCode::kTimeout);
    }
    EXPECT_EQ(Access::queued(op, store->diskIndex()), 0u);
  }
}
