// These tests use the real TCP service/Engine fixture. Explicit RDMA calls
// exercise only missing-endpoint rejection; no RDMA socket or hardware is faked.
TEST_F(TestEcNativeRepairService, HelperTransportRejectsUnknownIngressBeforeOwnedWork) {
  auto value = prepare({0}, 31, 1);
  ASSERT_OK(value);
  const auto wire = request(*value);
  auto direct = directRequest(*value);
  ASSERT_OK(direct);
  const auto before = replyDrop_.snapshot();
  StorageService service(components_->storageOperator);
  // The real Service copies its scalar before returning the task. Both contexts
  // have already died when the tasks are awaited; neither may be borrowed.
  auto missingHelper = [&] {
    serde::MessagePacket<> packet;
    serde::CallContext::ServiceWrapper registration;
    serde::CallContext ctx(packet, nullptr, registration);
    return service.executeEcHelper(ctx, wire);
  }();
  auto missingDirect = [&] {
    serde::MessagePacket<> packet;
    serde::CallContext::ServiceWrapper registration;
    serde::CallContext ctx(packet, nullptr, registration);
    return service.executeEcHelperDirect(ctx, *direct);
  }();
  auto helper = blockingWait(std::move(missingHelper));
  ASSERT_OK(helper);
  ASSERT_ERROR(helper->result, StatusCode::kInvalidArg);
  auto result = blockingWait(std::move(missingDirect));
  ASSERT_OK(result);
  ASSERT_ERROR(result->result, StatusCode::kInvalidArg);
  for (auto type : {net::Address::LOCAL, net::Address::UNIX, net::Address::IPoIB,
                    static_cast<net::Address::Type>(65535)}) {
    auto rejected = blockingWait(components_->storageOperator.executeEcHelper(wire, type));
    ASSERT_OK(rejected);
    ASSERT_ERROR(rejected->result, StatusCode::kInvalidArg);
    auto rejectedDirect = blockingWait(components_->storageOperator.executeEcHelperDirect(*direct, type));
    ASSERT_OK(rejectedDirect);
    ASSERT_ERROR(rejectedDirect->result, StatusCode::kInvalidArg);
  }
  EcRmwInstallReq install;
  EcRmwPutReq put;
  EcRmwActionReq action;
  const auto withoutContext = [&](auto invoke) {
    serde::MessagePacket<> packet;
    serde::CallContext::ServiceWrapper registration;
    serde::CallContext ctx(packet, nullptr, registration);
    return invoke(ctx);
  };
  auto missingInstall = withoutContext([&](auto &ctx) { return service.installEcRmw(ctx, install); });
  auto missingPut = withoutContext([&](auto &ctx) { return service.putEcRmw(ctx, put); });
  auto missingAction = withoutContext([&](auto &ctx) { return service.actionEcRmw(ctx, action); });
  auto installed = blockingWait(std::move(missingInstall));
  auto uploaded = blockingWait(std::move(missingPut));
  auto observed = blockingWait(std::move(missingAction));
  ASSERT_OK(installed);
  ASSERT_OK(uploaded);
  ASSERT_OK(observed);
  ASSERT_ERROR(installed->result, StatusCode::kInvalidArg);
  ASSERT_ERROR(uploaded->result, StatusCode::kInvalidArg);
  ASSERT_ERROR(observed->result, StatusCode::kInvalidArg);
  EXPECT_EQ(replyDrop_.snapshot().appendCalls, before.appendCalls);
  std::lock_guard lock(replyDrop_.mutex);
  for (auto calls : replyDrop_.helperHopCalls) EXPECT_EQ(calls, 0);
  EXPECT_EQ(replyDrop_.direct.entered, 0);
}

TEST_F(TestEcNativeRepairService, HelperTransportTcpIngressSelectsOnlyTcpAtEveryHop) {
  auto value = prepare({0, 11}, 31, 1);
  ASSERT_OK(value);
  ASSERT_OK(beginDirect(*value));
  const auto wire = request(*value);
  auto direct = directRequest(*value);
  ASSERT_OK(direct);
  armDirect(*value);
  const auto original = routing_;
  SCOPE_EXIT {
    routing_ = original;
    mgmtd_->setRoutingInfo(original);
  };
  const auto advertise = [&](bool withTcp) {
    auto next = std::make_shared<flat::RoutingInfo>(*original);
    next->routingInfoVersion = flat::RoutingInfoVersion{++routingVersion_};
    size_t storageGroups = 0;
    for (auto &group : next->nodes.at(nodeId_).app.serviceGroups) {
      if (!group.services.contains("StorageSerde")) continue;
      ++storageGroups;
      auto rdma = address_;
      rdma.type = net::Address::RDMA;
      group.endpoints = {rdma};  // A different advertised type must never be selected.
      if (withTcp) group.endpoints.push_back(address_);
    }
    ASSERT_EQ(storageGroups, 1);
    routing_ = next;
    mgmtd_->setRoutingInfo(next);
  };
  ASSERT_NO_FATAL_FAILURE(advertise(true));
  auto recovered = blockingWait(messenger_->executeEcHelper(address_, wire, &options_));
  ASSERT_OK(recovered);
  ASSERT_OK(recovered->result);
  ASSERT_OK(verifyEcHelperFinal(*helperKey_, *value->plan, *recovered->result, 1000));
  for (uint8_t i = 0; i != 2; ++i)
    EXPECT_EQ(recovered->result->packet.outputs[i].data,
              repair_test::blockBytes(value->data, value->plan->input().targets[i], 0));
  auto written = blockingWait(messenger_->executeEcHelperDirect(address_, *direct, &options_));
  ASSERT_OK(written);
  ASSERT_OK(written->result);
  ASSERT_OK(verifyEcHelperDirectResult(*helperKey_, *value->plan, *direct, *written->result, 1000));
  ASSERT_TRUE(replyDrop_.waitDirect([](const auto &trace) { return trace.entered == trace.finished; }));
  auto trace = directTrace();
  EXPECT_EQ(trace.entered, 10);
  EXPECT_EQ(trace.zeroPrefixQueries, 2);
  EXPECT_EQ(trace.appends.size(), 2);
  {
    std::lock_guard lock(replyDrop_.mutex);
    for (auto calls : replyDrop_.helperHopCalls) EXPECT_EQ(calls, 1);
  }
  ASSERT_NO_FATAL_FAILURE(advertise(false));
  // Still enter the first real TCP listener explicitly. That listener must not
  // fall back to the only advertised RDMA next-hop address.
  auto unavailable = blockingWait(messenger_->executeEcHelper(address_, wire, &options_));
  ASSERT_OK(unavailable);
  ASSERT_ERROR(unavailable->result, StorageClientCode::kRoutingError);
  auto unavailableDirect = blockingWait(messenger_->executeEcHelperDirect(address_, *direct, &options_));
  ASSERT_OK(unavailableDirect);
  ASSERT_ERROR(unavailableDirect->result, StorageClientCode::kRoutingError);
  ASSERT_TRUE(replyDrop_.waitDirect([](const auto &state) { return state.entered == state.finished; }));
  trace = directTrace();
  EXPECT_EQ(trace.entered, 11);  // Only the new first-hop handler entered.
  EXPECT_EQ(trace.appends.size(), 2);
  EXPECT_EQ(trace.zeroPrefixQueries, 2);
  routing_ = original;
  mgmtd_->setRoutingInfo(original);
  ASSERT_NO_FATAL_FAILURE(expectDirectSealedBytes(*value));
  RecordProperty("transport_coverage", "real TCP ingress, ten return/direct hops and direct Query/Append; "
                                      "RDMA-first advertisements ignored; missing TCP rejected; not RDMA execution");
}

TEST_F(TestEcNativeRepairService, HelperTransportRdmaPolicyNeverFallsBackToTcp) {
  auto value = prepare({0, 11}, 31, 1);
  ASSERT_OK(value);
  ASSERT_OK(beginDirect(*value));
  const auto wire = request(*value);
  auto direct = directRequest(*value);
  ASSERT_OK(direct);
  armDirect(*value);
  size_t queries;
  {
    std::lock_guard lock(replyDrop_.mutex);
    queries = replyDrop_.queryCalls;
  }
  auto rdmaControl = control();
  rdmaControl.transport = client::EcRequestControl::TransportPolicy::RdmaOnly;
  ASSERT_ERROR(blockingWait(client_->executeEcHelperDirect(*direct, rdmaControl)),
               StorageClientCode::kRoutingError);
  CancellationSource canceled;
  canceled.requestCancellation();
  auto canceledControl = control();
  canceledControl.cancellation = canceled.getToken();
  ASSERT_ERROR(blockingWait(client_->executeEcHelperDirect(*direct, canceledControl)),
               StorageClientCode::kRequestCanceled);
  EXPECT_EQ(directTrace().entered, 0);  // Pre-dispatch errors are not Unknown.
  // Explicit Operator calls reach the actual owned executor and authenticated
  // source read. No RDMA endpoint exists, so they cannot delegate to TCP.
  auto helper = blockingWait(components_->storageOperator.executeEcHelper(wire, net::Address::RDMA));
  ASSERT_OK(helper);
  ASSERT_ERROR(helper->result, StorageClientCode::kRoutingError);
  auto first = blockingWait(components_->storageOperator.executeEcHelperDirect(*direct, net::Address::RDMA));
  ASSERT_OK(first);
  ASSERT_ERROR(first->result, StorageClientCode::kRoutingError);
  // Independently construct a valid predecessor chain to reach the real final
  // helper's target Query boundary without claiming nine RDMA network hops.
  auto tail = *direct;
  for (uint8_t position = 0; position != 9; ++position) {
    auto computed = EcRepairBlockCore::advance(*value->plan, position, repairBlock(tail.packet),
        repair_test::blockBytes(value->data, value->plan->input().sources[position], 0));
    ASSERT_OK(computed);
    auto packet = helperPacket(std::move(*computed));
    auto stamp = ec_helper_direct_detail::stamp(*helperKey_, *value->plan, tail, packet, 1000);
    ASSERT_OK(stamp);
    tail.packet = std::move(packet);
    tail.predecessor = std::move(*stamp);
  }
  ASSERT_EQ(tail.packet.nextHelper, 9);
  auto last = blockingWait(components_->storageOperator.executeEcHelperDirect(tail, net::Address::RDMA));
  ASSERT_OK(last);
  ASSERT_ERROR(last->result, StorageClientCode::kRoutingError);
  // A local hot force_use_tcp setting must not silently turn an explicitly
  // selected RDMA hop into a TCP call. The actual ClientContext rejects before
  // encoding/Waiter/send; the Direct forwarding path still preserves Unknown.
  const auto original = routing_;
  const auto originalForce = config_.forward_client().force_use_tcp();
  SCOPE_EXIT {
    config_.forward_client().set_force_use_tcp(originalForce);
    routing_ = original;
    mgmtd_->setRoutingInfo(original);
  };
  auto next = std::make_shared<flat::RoutingInfo>(*original);
  next->routingInfoVersion = flat::RoutingInfoVersion{++routingVersion_};
  for (auto &group : next->nodes.at(nodeId_).app.serviceGroups) {
    if (!group.services.contains("StorageSerde")) continue;
    auto advertisedRdma = address_;
    advertisedRdma.type = net::Address::RDMA;
    group.endpoints = {advertisedRdma};
  }
  routing_ = next;
  mgmtd_->setRoutingInfo(next);
  config_.forward_client().set_force_use_tcp(true);
  auto forcedHelper = blockingWait(components_->storageOperator.executeEcHelper(wire, net::Address::RDMA));
  ASSERT_OK(forcedHelper);
  ASSERT_ERROR(forcedHelper->result, StatusCode::kInvalidArg);
  auto forcedFirst = blockingWait(components_->storageOperator.executeEcHelperDirect(*direct, net::Address::RDMA));
  ASSERT_OK(forcedFirst);
  ASSERT_ERROR(forcedFirst->result, StorageCode::kEcSealOutcomeUnknown);
  auto forcedLast = blockingWait(components_->storageOperator.executeEcHelperDirect(tail, net::Address::RDMA));
  ASSERT_OK(forcedLast);
  ASSERT_ERROR(forcedLast->result, StatusCode::kInvalidArg);
  routing_ = original;
  mgmtd_->setRoutingInfo(original);
  config_.forward_client().set_force_use_tcp(originalForce);
  EXPECT_TRUE(directTrace().appendAttempts.empty());
  {
    std::lock_guard lock(replyDrop_.mutex);
    EXPECT_EQ(replyDrop_.queryCalls, queries);
    for (auto calls : replyDrop_.helperHopCalls) EXPECT_EQ(calls, 0);
  }
  for (const auto &fixed : value->bindings.targets) {
    auto state = blockingWait(client_->queryEcStageV2Controlled({fixed.request, fixed.grant}, control()));
    ASSERT_OK(state);
    EXPECT_EQ(state->prefixBytes, 0);
    EXPECT_FALSE(state->pendingBlock);
  }
  RecordProperty("transport_coverage", "owned RDMA policy rejects TCP-only next hop and direct final target; "
                                      "no RDMA connection attempted or hardware result claimed");
}

class TestEcDefaultRepairClock : public TestEcNativeRepairService {
 protected:
  bool legacyHelperProtocol() const override { return false; }
  enum class Action { Continue, Rollback, Close };
  void exerciseInteriorPrepare(bool direct, bool ceiling, Action action);
  enum class Activation { CatchUp, Frozen, Unrelated, Short };
  void exerciseTargetActivation(bool append, Activation action);
};

TEST_F(TestEcDefaultRepairClock, RejectsZeroChainVersionBeforeClockPreparation) {
  auto value = prepare({0, 11}, 31, 1);
  ASSERT_OK(value);
  auto wire = request(*value);
  wire.deadlineUnixMillis = 0;
  const auto &source = wire.plan.sources[0].endpoint;
  auto bad = std::make_shared<flat::RoutingInfo>(*routing_);
  bad->chains.at(source.chainId).chainVersion = ChainVer{};
  wire.routeVersions[0] = ChainVer{};
  SCOPE_EXIT { mgmtd_->setRoutingInfo(routing_); };
  mgmtd_->setRoutingInfo(bad);
  ASSERT_ERROR(blockingWait(client_->executeClockedEcHelper(std::move(wire), control())),
               StorageClientCode::kRoutingVersionMismatch);
  EXPECT_EQ(clockProbes_.load(), 0u);
  EXPECT_EQ(clockReturns_.load(), 0u);
}

TEST_F(TestEcDefaultRepairClock, RejectsConflictingHelperRoutesAndRetriesTheSamePlan) {
  auto value = prepare({0, 11}, 31, 1);
  ASSERT_OK(value);
  ASSERT_OK(beginDirect(*value));
  armDirect(*value);
  auto wire = request(*value);
  wire.deadlineUnixMillis = 0;
  auto direct = directRequest(*value);
  ASSERT_OK(direct);
  direct->version = kEcHelperClockedDirectVersion;
  direct->deadlineUnixMillis = 0;

  // Isolate the forwarder's view. The SDK must still dispatch to the first
  // helper, and neither the local target map nor the plan changes.
  const auto original = components_->mgmtdClient.load();
  const auto view = std::make_shared<hf3fs::test::FakeMgmtdClient>(routing_);
  SCOPE_EXIT { components_->mgmtdClient.store(original); };
  components_->mgmtdClient.store(std::shared_ptr<hf3fs::client::IMgmtdClientForServer>(view));
  const auto &first = wire.plan.sources[0].endpoint;
  const auto &second = wire.plan.sources[1].endpoint;
  ASSERT_NE(first.chainId, second.chainId);
  ASSERT_NE(first.targetId, second.targetId);
  ASSERT_NE(second.nodeId, flat::NodeId{9999});
  const auto reject = [&](const char *name, auto corrupt) {
    SCOPED_TRACE(name);
    auto bad = std::make_shared<flat::RoutingInfo>(*routing_);
    corrupt(*bad);
    view->setRoutingInfo(bad);
    auto returns = clockReturns_.load();
    ASSERT_ERROR(blockingWait(client_->executeClockedEcHelper(wire, control())),
                 StorageClientCode::kRoutingVersionMismatch);
    EXPECT_EQ(clockReturns_.load(), returns + 1);
    bool sent = false;
    auto calls = clockDirects_.load();
    ASSERT_ERROR(blockingWait(client_->executeClockedEcHelperDirect(*direct, control(), sent)),
                 StorageCode::kEcSealOutcomeUnknown);
    EXPECT_TRUE(sent);
    EXPECT_EQ(clockDirects_.load(), calls + 1);
    EXPECT_TRUE(directTrace().prefixQueries.empty());
    EXPECT_TRUE(directTrace().appendAttempts.empty());
  };
  reject("chain", [&](auto &r) { r.chains.at(second.chainId).chainId = first.chainId; });
  reject("target", [&](auto &r) { r.targets.at(second.targetId).targetId = first.targetId; });
  reject("node", [&](auto &r) { r.nodes.at(second.nodeId).app.nodeId = flat::NodeId{9999}; });

  auto zero = std::make_shared<flat::RoutingInfo>(*routing_);
  zero->chains.at(second.chainId).chainVersion = ChainVer{};
  view->setRoutingInfo(zero);
  auto noVersion = wire;
  noVersion.routeVersions[1] = ChainVer{};
  const auto returns = clockReturns_.load();
  ASSERT_ERROR(blockingWait(client_->executeClockedEcHelper(std::move(noVersion), control())),
               StorageClientCode::kRoutingVersionMismatch);
  EXPECT_EQ(clockReturns_.load(), returns + 1);

  // Reach the last helper with intact source routes. The first target's
  // Query must succeed before the second target is rejected without Append.
  auto bad = std::make_shared<flat::RoutingInfo>(*routing_);
  const auto a = wire.plan.targets[0].endpoint.targetId;
  const auto b = wire.plan.targets[1].endpoint.targetId;
  ASSERT_NE(a, b);
  bad->targets.at(b).targetId = a;
  view->setRoutingInfo(bad);
  const auto calls = clockDirects_.load();
  bool sent = false;
  ASSERT_ERROR(blockingWait(client_->executeClockedEcHelperDirect(*direct, control(), sent)),
               StorageCode::kEcSealOutcomeUnknown);
  EXPECT_TRUE(sent);
  EXPECT_EQ(clockDirects_.load(), calls + 10);
  const auto trace = directTrace();
  ASSERT_EQ(trace.prefixQueries.size(), 1u);
  EXPECT_EQ(trace.prefixQueries.front().first, a);
  EXPECT_EQ(trace.prefixQueries.front().second, 0u);
  EXPECT_TRUE(trace.appendAttempts.empty());

  view->setRoutingInfo(routing_);
  ASSERT_OK(beginDirect(*value));
  auto returned = blockingWait(client_->executeClockedEcHelper(wire, control()));
  ASSERT_OK(returned);
  ASSERT_OK(verifyEcHelperFinal(*helperKey_, *value->plan, *returned, 1000, true));
  for (size_t i = 0; i < 2; ++i)
    EXPECT_EQ(returned->packet.outputs[i].data, value->data.shards[wire.plan.targets[i].identity.shard]);
  auto retry = blockingWait(client_->executeClockedEcHelperDirect(*direct, control(), sent));
  ASSERT_OK(retry);
  EXPECT_TRUE(sent);
  EXPECT_EQ(directTrace().appends.size(), 2u);
  ASSERT_NO_FATAL_FAILURE(expectDirectSealedBytes(*value));
}

TEST_F(TestEcDefaultRepairClock, DefaultHelperTransportDeclinesBothAbsoluteWallDeadlines) {
  ASSERT_TRUE(client_->useEcHelperClockHandshake());
  ASSERT_TRUE(config_.storage().require_ec_helper_clock_handshake());
  auto value = prepare({0, 11}, kEcIntegrityBlockBytes + 7, 1);
  ASSERT_OK(value);
  net::UserRequestOptions options;
  options.timeout = 5_s;
  auto old = request(*value);
  auto result = blockingWait(messenger_->executeEcHelper(address_, old, &options));
  ASSERT_OK(result);
  ASSERT_ERROR(result->result, StatusCode::kInvalidArg);
  auto direct = directRequest(*value);
  ASSERT_OK(direct);
  auto other = blockingWait(messenger_->executeEcHelperDirect(address_, *direct, &options));
  ASSERT_OK(other);
  ASSERT_ERROR(other->result, StatusCode::kInvalidArg);
  EXPECT_EQ(clockProbes_.load(), 0u);
  EXPECT_EQ(clockReturns_.load(), 0u);
  EXPECT_EQ(clockDirects_.load(), 0u);
}

TEST_F(TestEcNativeRepairService, BothHelperProtocolsHonorAnEarlierLocalBootDeadline) {
  auto value = prepare({0, 11}, 257, 1);
  ASSERT_OK(value);
  auto returned = request(*value);
  auto direct = directRequest(*value);
  ASSERT_OK(direct);
  armDirect(*value);
  client::EcRpcObservation observation;
  auto ctl = control();
  ctl.observation = &observation;
  ctl.helperBootDeadlineMicros = ecHelperBootMicros();
  ASSERT_TRUE(ctl.helperBootDeadlineMicros);
  ASSERT_GT(*ctl.helperBootDeadlineMicros, 0u);
  ASSERT_GT(ctl.deadline, std::chrono::steady_clock::now());

  // Both legacy wire deadlines are still in the future. The local limit
  // must prevent dispatch even with the compatibility protocol enabled.
  ASSERT_ERROR(blockingWait(client_->executeEcHelper(returned, ctl)), StorageClientCode::kTimeout);
  ASSERT_ERROR(blockingWait(client_->executeEcHelperDirect(*direct, ctl)), StorageClientCode::kTimeout);
  returned.deadlineUnixMillis = 0;
  direct->deadlineUnixMillis = 0;
  direct->version = kEcHelperClockedDirectVersion;
  bool sent = true;
  ASSERT_ERROR(blockingWait(client_->executeClockedEcHelper(std::move(returned), ctl)), StorageClientCode::kTimeout);
  ASSERT_ERROR(blockingWait(client_->executeClockedEcHelperDirect(*direct, ctl, sent)), StorageClientCode::kTimeout);
  EXPECT_FALSE(sent);
  const auto calls = observation.snapshot();
  for (auto m : {client::EcRpcMethod::Helper, client::EcRpcMethod::HelperDirect, client::EcRpcMethod::HelperClockPrepare})
    EXPECT_EQ(calls.at(m).messengerInvocations, 0u);
  EXPECT_EQ(helperDispatches_.load(), 0u);
  EXPECT_EQ(clockProbes_.load(), 0u);
  EXPECT_EQ(directTrace().entered, 0u);
  EXPECT_TRUE(directTrace().appends.empty());
}

TEST_F(TestEcNativeRepairService, LegacyDirectWireStopsAtEarlierBootDeadlineAfterDispatch) {
  using namespace hf3fs::client::ec;
  using Clock = std::chrono::steady_clock;
  auto value = prepare({0, 11}, 257, 1);
  ASSERT_OK(value);
  ASSERT_OK(beginDirect(*value));
  armDirect(*value);
  auto direct = directRequest(*value);
  ASSERT_OK(direct);
  auto transport = NativeEcRepairTransport::create(value->plan, client_, value->bindings, value->helpers,
                                                  nullptr, direct->delegation);
  ASSERT_OK(transport);
  ASSERT_FALSE((*transport)->usesHelperClockHandshake());
  auto delay = std::make_shared<StageReplyDropState::ReadDelay>();
  auto entered = delay->entered.get_future();
  {
    std::lock_guard lock(replyDrop_.mutex);
    replyDrop_.directDelayPosition = 4;
    replyDrop_.directDelay = delay;
  }
  const auto boot = ecHelperBootMicros();
  ASSERT_TRUE(boot);
  const auto releaseAt = Clock::now() + std::chrono::milliseconds(2100);
  EcRepairControl ctl{Clock::now() + std::chrono::seconds(20), {}, *boot + 2'000'000};
  auto running = std::async(std::launch::async, [&] {
    return blockingWait((*transport)->helperDirectBlock(value->plan, 0, ctl));
  });
  SCOPE_EXIT { delay->unblock(); if (running.valid()) running.wait(); };
  ASSERT_EQ(entered.wait_for(std::chrono::seconds(3)), std::future_status::ready);
  ASSERT_GT(ecHelperClockRemainingMicros(*ctl.helperBootDeadlineMicros), 0u);
  // Four upstream calls were sent. Release the fifth handler after BOOTTIME
  // expired but long before the caller's steady deadline.
  std::this_thread::sleep_until(releaseAt);
  ASSERT_EQ(ecHelperClockRemainingMicros(*ctl.helperBootDeadlineMicros), 0u);
  ASSERT_LT(Clock::now(), ctl.deadline);
  delay->unblock();
  ASSERT_ERROR(running.get(), StorageCode::kEcSealOutcomeUnknown);
  ASSERT_TRUE(replyDrop_.waitDirect([](const auto &t) { return t.entered == t.finished; }));
  const auto trace = directTrace();
  EXPECT_EQ(trace.entered, 5u);
  EXPECT_TRUE(trace.appends.empty());
  EcRepairControl retry{Clock::now() + std::chrono::seconds(20), {}};
  for (uint8_t i = 0; i < 2; ++i) {
    const auto &target = value->bindings.targets[i];
    auto state = blockingWait(client_->queryEcStageV2Controlled({target.request, target.grant}, control()));
    ASSERT_OK(state);
    EXPECT_EQ(state->prefixBytes, 0u);
    EXPECT_FALSE(state->pendingBlock);
    ASSERT_OK(blockingWait((*transport)->begin(value->plan, i, retry)));
  }
  ASSERT_OK(blockingWait((*transport)->helperDirectBlock(value->plan, 0, retry)));
  ASSERT_NO_FATAL_FAILURE(expectDirectSealedBytes(*value));
}

TEST_F(TestEcNativeRepairService, ClockedHelperBothDeliveriesSealAndReadBackTwoShards) {
  using namespace hf3fs::client::ec;
  folly::CPUThreadPoolExecutor executor(2);
  clientConfig_.set_ec_helper_clock_handshake(true);
  config_.storage().set_require_ec_helper_clock_handshake(true);
  for (auto delivery : {EcRepairDelivery::ClientAppend, EcRepairDelivery::HelperDirect}) {
    auto value = prepare({0, 11}, kEcIntegrityBlockBytes + 7, 1);
    ASSERT_OK(value);
    auto direct = directRequest(*value);
    ASSERT_OK(direct);
    auto transport = NativeEcRepairTransport::create(value->plan, client_, value->bindings, value->helpers,
                                                      nullptr, direct->delegation);
    ASSERT_OK(transport);
    std::array<uint64_t, 2> before{};
    for (size_t i = 0; i < before.size(); ++i) {
      auto used = committedBytes(value->plan->input().targets[i]);
      ASSERT_OK(used);
      before[i] = *used;
    }
    const auto probes = clockProbes_.load(), returns = clockReturns_.load(), directs = clockDirects_.load();
    auto ctl = control();
    ctl.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
    auto sealed = blockingWait(EcRepairPipeline::run(value->plan, *transport, EcRepairMode::HelperChain,
        {ctl.deadline, ctl.cancellation}, executor, nullptr, delivery));
    ASSERT_OK(sealed);
    const size_t hops = 10 * value->plan->blockCount();
    EXPECT_GE(clockProbes_.load() - probes, hops);
    EXPECT_LE(clockProbes_.load() - probes, 2 * hops);
    EXPECT_EQ(clockReturns_.load() - returns, delivery == EcRepairDelivery::ClientAppend ? hops : 0u);
    EXPECT_EQ(clockDirects_.load() - directs, delivery == EcRepairDelivery::HelperDirect ? hops : 0u);
    ASSERT_NO_FATAL_FAILURE(expectRecovered(*value, *sealed, before));
  }
}

TEST_F(TestEcNativeRepairService, HelperClockActivationRepairsAfterTheActualReceiverTick) {
  using namespace std::chrono_literals;
  using Clock = std::chrono::steady_clock;
  auto value = prepare({0, 11}, 257, 1);
  ASSERT_OK(value);
  auto wire = request(*value);
  wire.deadlineUnixMillis = 0;
  std::once_flag firstSample;
  Clock::time_point anchor;
  StorageEcStageAuthorizationTestAccess::clock(components_->storageOperator, [&] {
    std::call_once(firstSample, [&] { anchor = Clock::now(); });
    return Clock::now() - anchor < 500ms ? uint64_t{999} : uint64_t{1000};
  });
  SCOPE_EXIT {
    StorageEcStageAuthorizationTestAccess::clock(components_->storageOperator, [] { return uint64_t{1000}; });
  };
  client::EcRpcObservation observation;
  auto ctl = control();
  ctl.observation = &observation;
  const auto start = Clock::now();
  auto result = blockingWait(client_->executeClockedEcHelper(std::move(wire), ctl));
  const auto attempts = observation.snapshot().at(client::EcRpcMethod::HelperClockPrepare).messengerInvocations;
  RecordProperty("result_code", result ? StatusCode::kOK : result.error().code());
  RecordProperty("first_hop_proposals", static_cast<int>(attempts));
  RecordProperty("executed_hops", static_cast<int>(clockReturns_.load()));
  ASSERT_OK(result);
  EXPECT_GE(Clock::now() - start, 1s);
  EXPECT_EQ(attempts, 2u);
  EXPECT_EQ(clockReturns_.load(), 10u);
  ASSERT_OK(verifyEcHelperFinal(*helperKey_, *value->plan, *result, 1000, true));
  EXPECT_EQ(result->packet.outputs[0].data, value->data.shards[0]);
  EXPECT_EQ(result->packet.outputs[1].data, value->data.shards[11]);
}

TEST_F(TestEcNativeRepairService, HelperClockActivationRefusesWithoutAllocatingOrDispatching) {
  using namespace std::chrono_literals;
  auto value = prepare({0}, 97, 1);
  ASSERT_OK(value);
  auto direct = directRequest(*value);
  ASSERT_OK(direct);
  direct->version = kEcHelperClockedDirectVersion;
  direct->deadlineUnixMillis = 0;
  std::atomic<uint64_t> now{999};
  StorageEcStageAuthorizationTestAccess::clock(components_->storageOperator, [&] { return now.load(); });
  SCOPE_EXIT {
    StorageEcStageAuthorizationTestAccess::clock(components_->storageOperator, [] { return uint64_t{1000}; });
  };
  const auto denied = [&](const EcHelperCapability &grant, std::chrono::milliseconds budget,
                          status_code_t expected, unsigned attempts) {
    auto wire = *direct;
    wire.helpers[0] = grant;
    auto ctl = control();
    ctl.deadline = std::chrono::steady_clock::now() + budget;
    const auto before = clockProbes_.load();
    bool dispatched = true;
    auto response = blockingWait(client_->executeClockedEcHelperDirect(std::move(wire), ctl, dispatched));
    ASSERT_ERROR(response, expected);
    EXPECT_FALSE(dispatched);
    EXPECT_EQ(clockProbes_.load() - before, attempts);
    EXPECT_EQ(clockDirects_.load(), 0u);
  };
  const auto grant = value->helpers[0];
  ASSERT_NO_FATAL_FAILURE(denied(grant, 600ms, StorageClientCode::kTimeout, 1));
  ASSERT_NO_FATAL_FAILURE(denied(grant, 5s, StatusCode::kAuthenticationFail, 2));  // Frozen receiver.
  auto invalid = grant;
  invalid.claims.grantId = Uuid::random();
  ASSERT_NO_FATAL_FAILURE(denied(invalid, 5s, StatusCode::kAuthenticationFail, 1));
  now.store(998);
  ASSERT_NO_FATAL_FAILURE(denied(grant, 5s, StatusCode::kAuthenticationFail, 1));
  now.store(grant.claims.expiresAtSeconds);
  ASSERT_NO_FATAL_FAILURE(denied(grant, 5s, StatusCode::kAuthenticationFail, 1));

  now.store(999);
  EcHelperClockBinding binding{value->plan->digest(), 0, 0, kEcHelperClockReturn, 1'000'000, Uuid::random()};
  const auto probe = [&] { return blockingWait(messenger_->prepareEcHelperClock(address_, {binding, grant}, &options_)); };
  auto early = probe();
  ASSERT_OK(early);
  ASSERT_ERROR(early->result, StorageCode::kEcGrantAwaitingActivation);
  binding.mode = kEcHelperClockDirect;  // A previous table entry would reject reuse of this nonce.
  now.store(1000);
  auto active = probe();
  ASSERT_OK(active);
  ASSERT_OK(active->result);
  ASSERT_EQ(active->result->binding, binding);

  now.store(999);
  const auto before = clockProbes_.load();
  auto legacy = blockingWait(client_->executeEcHelper(request(*value), control()));
  ASSERT_ERROR(legacy, StatusCode::kAuthenticationFail);
  EXPECT_EQ(clockProbes_.load(), before);
  EXPECT_EQ(helperDispatches_.load(), 1u);

  std::atomic<unsigned> samples{0};
  StorageEcStageAuthorizationTestAccess::clock(components_->storageOperator, [&] {
    return samples.fetch_add(1) == 0 ? uint64_t{999} : grant.claims.expiresAtSeconds;
  });
  ASSERT_NO_FATAL_FAILURE(denied(grant, 5s, StatusCode::kAuthenticationFail, 2));
}

TEST_F(TestEcNativeRepairService, ClockedHelperDirectSeparatesPreparationFailureFromLostAppendReply) {
  auto value = prepare({0, 11}, 31, 1);
  ASSERT_OK(value);
  ASSERT_OK(beginDirect(*value));
  auto request = directRequest(*value);
  ASSERT_OK(request);
  request->version = kEcHelperClockedDirectVersion;
  request->deadlineUnixMillis = 0;
  auto invalid = *request;
  invalid.helpers[0].claims.grantId = Uuid::random();  // Shape is valid, the original MAC is not.
  bool dispatched = true;
  auto rejected = blockingWait(client_->executeClockedEcHelperDirect(std::move(invalid), control(), dispatched));
  ASSERT_ERROR(rejected, StatusCode::kAuthenticationFail);
  EXPECT_FALSE(dispatched);
  EXPECT_EQ(clockProbes_.load(), 1u);
  EXPECT_EQ(clockDirects_.load(), 0u);

  const auto &first = value->bindings.targets[0];
  armDirect(*value);
  replyDrop_.armAppend(first.request, 0);
  auto failed = blockingWait(client_->executeClockedEcHelperDirect(*request, control(), dispatched));
  ASSERT_ERROR(failed, StorageCode::kEcSealOutcomeUnknown);
  ASSERT_TRUE(dispatched);
  const auto saved = replyDrop_.snapshot();
  ASSERT_TRUE(saved.droppedAppend);
  ASSERT_EQ(saved.droppedAppend->prefixBytes, 31u);
  {
    std::unique_lock lock(replyDrop_.mutex);
    ASSERT_TRUE(replyDrop_.directChanged.wait_for(lock, std::chrono::seconds(15),
        [&] { return replyDrop_.clockedDirectFinished == 10; }));
    EXPECT_EQ(replyDrop_.direct.shutdownCalls, 1u);
    EXPECT_EQ(replyDrop_.direct.shutdownResult, 0);
  }
  EXPECT_EQ(clockDirects_.load(), 10u);
  auto query = blockingWait(client_->queryEcStageV2Controlled({first.request, first.grant}, control()));
  ASSERT_OK(query);
  EXPECT_EQ(query->prefixBytes, saved.droppedAppend->prefixBytes);
  ASSERT_OK(blockingWait(client_->reconcileEcStageV2Controlled({first.request, first.grant}, control())));
  auto retry = blockingWait(client_->executeClockedEcHelperDirect(*request, control(), dispatched));
  ASSERT_OK(retry);
  EXPECT_TRUE(dispatched);
  ASSERT_NO_FATAL_FAILURE(expectDirectSealedBytes(*value));
}

TEST_F(TestEcNativeRepairService, ClockedHelperBoundAtReceiverRejectsLateAndPreRestartTickets) {
  auto value = prepare({0}, 31, 1);
  ASSERT_OK(value);
  auto inner = request(*value);
  inner.deadlineUnixMillis = 0;
  net::UserRequestOptions options;
  options.timeout = 5_s;
  options.sendRetryTimes = 0;
  const auto prepareAtReceiver = [&](uint64_t budget) -> Result<EcHelperClockConfirmation> {
    EcHelperClockBinding binding{value->plan->digest(), 0, 0, kEcHelperClockReturn, budget, Uuid::random()};
    auto receipt = blockingWait(messenger_->prepareEcHelperClock(address_, {binding, value->helpers[0]}, &options));
    RETURN_ON_ERROR(receipt);
    return std::move(receipt->result);
  };
  auto late = prepareAtReceiver(20'000);
  ASSERT_OK(late);
  std::this_thread::sleep_for(std::chrono::milliseconds(25));
  auto send = [&](const EcHelperClockConfirmation &sample) {
    return blockingWait(messenger_->executeClockedEcHelper(address_, EcClockedHelperReq{sample, inner}, &options));
  };
  auto expired = send(*late);
  ASSERT_OK(expired);
  ASSERT_ERROR(expired->result, StorageClientCode::kTimeout);
  EXPECT_EQ(clockProbes_.load(), 1u);  // No downstream Prepare followed the late first hop.
  const auto start = ecHelperBootMicros();
  ASSERT_TRUE(start);
  const auto fresh = prepareAtReceiver(kEcHelperClockMaxMicros);
  ASSERT_OK(fresh);
  ASSERT_NO_FATAL_FAILURE(reopenStorage());
  auto previousRuntime = send(*fresh);
  ASSERT_OK(previousRuntime);
  ASSERT_ERROR(previousRuntime->result, StatusCode::kAuthenticationFail);
  const auto stop = ecHelperBootMicros();
  ASSERT_TRUE(stop);
  // Positive margin proves the old ticket was rejected while its original
  // sixty-second grant would still have admitted on the intact instance.
  ASSERT_LT(*stop - *start, 59'000'000u);
  EXPECT_EQ(clockProbes_.load(), 2u);
}

TEST_F(TestEcNativeRepairService, ClockedHelperRejectsPredecessorsFromTheOtherProtocol) {
  auto value = prepare({0, 11}, 31, 1);
  ASSERT_OK(value);
  auto legacy = request(*value);
  auto original = blockingWait(client_->executeEcHelper(legacy, control()));
  ASSERT_OK(original);
  ASSERT_OK(verifyEcHelperFinal(*helperKey_, *value->plan, *original, 1000));
  ASSERT_ERROR(verifyEcHelperFinal(*helperKey_, *value->plan, *original, 1000, true),
               StatusCode::kAuthenticationFail);
  auto strict = legacy;
  strict.deadlineUnixMillis = 0;
  auto current = blockingWait(client_->executeClockedEcHelper(strict, control()));
  ASSERT_OK(current);
  ASSERT_OK(verifyEcHelperFinal(*helperKey_, *value->plan, *current, 1000, true));
  ASSERT_ERROR(verifyEcHelperFinal(*helperKey_, *value->plan, *current, 1000),
               StatusCode::kAuthenticationFail);

  auto first = EcRepairBlockCore::advance(*value->plan, 0, repairBlock(legacy.packet),
      repair_test::blockBytes(value->data, value->plan->input().sources[0], 0));
  ASSERT_OK(first);
  legacy.packet = helperPacket(std::move(*first));
  strict.packet = legacy.packet;
  auto oldStamp = ec_helper_detail::stamp(*helperKey_, *value->plan, legacy.packet, 1000, 1100);
  auto newStamp = ec_helper_detail::stamp(*helperKey_, *value->plan, legacy.packet, 1000, 1100, true);
  ASSERT_OK(oldStamp);
  ASSERT_OK(newStamp);
  legacy.predecessor = *newStamp;
  strict.predecessor = *oldStamp;
  net::UserRequestOptions options;
  options.timeout = 5_s;
  options.sendRetryTimes = 0;
  auto wrongOld = blockingWait(messenger_->executeEcHelper(address_, legacy, &options));
  ASSERT_OK(wrongOld);
  ASSERT_ERROR(wrongOld->result, StatusCode::kAuthenticationFail);
  EcHelperClockBinding binding{value->plan->digest(), 0, 1, kEcHelperClockReturn, 1'000'000, Uuid::random()};
  auto sample = blockingWait(messenger_->prepareEcHelperClock(address_, {binding, value->helpers[1]}, &options));
  ASSERT_OK(sample);
  ASSERT_OK(sample->result);
  auto mac = ec_helper_detail::clockForwardMac(*helperKey_, *sample->result, strict.predecessor);
  ASSERT_OK(mac);
  auto wrongNew = blockingWait(messenger_->executeClockedEcHelper(
      address_, EcClockedHelperReq{*sample->result, strict, *mac}, &options));
  ASSERT_OK(wrongNew);
  ASSERT_ERROR(wrongNew->result, StatusCode::kAuthenticationFail);

  config_.storage().set_require_ec_helper_clock_handshake(true);
  auto validOld = request(*value);
  auto denied = blockingWait(messenger_->executeEcHelper(address_, validOld, &options));
  ASSERT_OK(denied);
  ASSERT_ERROR(denied->result, StatusCode::kInvalidArg);
  auto direct = directRequest(*value);
  ASSERT_OK(direct);
  auto deniedDirect = blockingWait(messenger_->executeEcHelperDirect(address_, *direct, &options));
  ASSERT_OK(deniedDirect);
  ASSERT_ERROR(deniedDirect->result, StatusCode::kInvalidArg);

  // Use actual V2 data grants: even binary decoding of those grants checks
  // their scope, rights and lifetime. Blank grant structures are malformed.
  const auto roundTrip = [](const auto &sent) {
    const auto bytes = serde::serialize(sent);
    std::decay_t<decltype(sent)> decoded{};
    ASSERT_OK(serde::deserialize(decoded, bytes));
    EXPECT_EQ(bytes, serde::serialize(decoded));
    EXPECT_EQ(sent.forwardMac, decoded.forwardMac);
    EXPECT_TRUE(sent.confirmation.binding == decoded.confirmation.binding);
    EXPECT_EQ(sent.confirmation.ticket, decoded.confirmation.ticket);
  };
  roundTrip(EcClockedHelperReq{*sample->result, strict, *mac});
  roundTrip(EcClockedHelperDirectReq{*sample->result, *direct, *mac});
}

TEST_F(TestEcDefaultRepairClock, OnlyForwardingHelpersUseTheNegotiatedIntervalCeiling) {
  ASSERT_FALSE(config_.storage().ec_helper_shorten_forward_budget());
  config_.storage().set_ec_helper_shorten_forward_budget(true);
  for (bool direct : {false, true}) {
    auto value = prepare({0, 11}, 257, 1);
    ASSERT_OK(value);
    const auto digest = value->plan->digest();
    std::vector<EcHelperClockBinding> observed;
    {
      std::lock_guard lock(replyDrop_.mutex);
      replyDrop_.observeConfirmedClock = [&](const EcHelperClockBinding &binding) {
        if (binding.planDigest == digest) observed.push_back(binding);
      };
    }
    SCOPE_EXIT {
      std::lock_guard lock(replyDrop_.mutex);
      replyDrop_.observeConfirmedClock = {};
    };
    if (direct) {
      ASSERT_OK(beginDirect(*value));
      auto wire = directRequest(*value);
      ASSERT_OK(wire);
      wire->version = kEcHelperClockedDirectVersion;
      wire->deadlineUnixMillis = 0;
      bool sent = false;
      auto result = blockingWait(client_->executeClockedEcHelperDirect(*wire, control(), sent));
      ASSERT_OK(result);
      ASSERT_TRUE(sent);
      ASSERT_OK(validateEcHelperDirectResult(*value->plan, *wire, *result));
      ASSERT_NO_FATAL_FAILURE(expectDirectSealedBytes(*value));
    } else {
      auto wire = request(*value);
      wire.deadlineUnixMillis = 0;
      auto result = blockingWait(client_->executeClockedEcHelper(std::move(wire), control()));
      ASSERT_OK(result);
      ASSERT_OK(verifyEcHelperFinal(*helperKey_, *value->plan, *result, 1000, true));
      EXPECT_EQ(result->packet.outputs[0].data, value->data.shards[0]);
      EXPECT_EQ(result->packet.outputs[1].data, value->data.shards[11]);
    }
    std::lock_guard lock(replyDrop_.mutex);
    std::array<unsigned, 10> samples{};
    for (const auto &binding : observed) {
      ASSERT_LT(binding.position, samples.size());
      EXPECT_EQ(binding.operation(), direct ? kEcHelperClockDirect : kEcHelperClockReturn);
      EXPECT_EQ(ecHelperClockAllowsShortening(binding.mode), binding.position != 0);
      ++samples[binding.position];
    }
    EXPECT_GE(samples[0], 1u);
    EXPECT_LE(samples[0], 2u);
    for (size_t i = 1; i < samples.size(); ++i) EXPECT_EQ(samples[i], 1u);
  }
}

TEST_F(TestEcDefaultRepairClock, DirectSeedCompressionUsesExistingFramesAndExcludesShortTails) {
  ASSERT_FALSE(clientConfig_.ec_helper_compress_seed());
  ASSERT_EQ(clientConfig_.net_client().default_compression_level(), 0u);
  for (const auto &missing : {std::vector<uint16_t>{0}, std::vector<uint16_t>{1, 11}}) {
    auto value = prepare(missing, kEcIntegrityBlockBytes + 7, 1);
    ASSERT_OK(value);
    ASSERT_OK(beginDirect(*value));
    clientConfig_.set_ec_helper_compress_seed(true);
    for (uint32_t block = 0; block < 2; ++block) {
      auto wire = directRequest(*value, block);
      ASSERT_OK(wire);
      wire->version = kEcHelperClockedDirectVersion;
      wire->deadlineUnixMillis = 0;
      client::EcRpcObservation observation;
      auto ctl = control();
      ctl.observation = &observation;
      bool sent = false;
      auto stored = blockingWait(client_->executeClockedEcHelperDirect(*wire, ctl, sent));
      ASSERT_OK(stored);
      ASSERT_TRUE(sent);
      ASSERT_OK(validateEcHelperDirectResult(*value->plan, *wire, *stored));
      auto counts = observation.snapshot();
      const auto &first = counts.at(client::EcRpcMethod::HelperDirect);
      EXPECT_EQ(first.observedEncodedRequestFrames, 1u);
      EXPECT_EQ(first.compressedRequestFrames, block == 0 ? 1u : 0u);
      EXPECT_LT(first.requestFrameBytes, kEcIntegrityBlockBytes);
      EXPECT_EQ(counts.at(client::EcRpcMethod::HelperClockPrepare).compressedRequestFrames, 0u);
    }
    ASSERT_NO_FATAL_FAILURE(expectDirectSealedBytes(*value));
  }
}

TEST_F(TestEcDefaultRepairClock, DirectSeedHonorsAnExistingNetworkThreshold) {
  clientConfig_.net_client().set_default_compression_threshold(1_MB);
  clientConfig_.net_client().set_default_compression_level(2);
  clientConfig_.set_ec_helper_compress_seed(true);
  auto value = prepare({0, 11}, kEcIntegrityBlockBytes, 1);
  ASSERT_OK(value);
  ASSERT_OK(beginDirect(*value));
  auto wire = directRequest(*value);
  ASSERT_OK(wire);
  wire->version = kEcHelperClockedDirectVersion;
  wire->deadlineUnixMillis = 0;
  auto ctl = control();
  client::EcRpcObservation observation;
  ctl.observation = &observation;
  bool sent = false;
  auto stored = blockingWait(client_->executeClockedEcHelperDirect(*wire, ctl, sent));
  ASSERT_OK(stored);
  ASSERT_TRUE(sent);
  const auto first = observation.snapshot().at(client::EcRpcMethod::HelperDirect);
  EXPECT_EQ(first.observedEncodedRequestFrames, 1u);
  EXPECT_EQ(first.compressedRequestFrames, 0u);
  EXPECT_GT(first.requestFrameBytes, 2u * kEcIntegrityBlockBytes);
  ASSERT_NO_FATAL_FAILURE(expectDirectSealedBytes(*value));
}
