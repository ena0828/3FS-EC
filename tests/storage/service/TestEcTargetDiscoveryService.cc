#include <algorithm>
#include <atomic>
#include <chrono>
#include <folly/ScopeGuard.h>
#include <folly/experimental/coro/BlockingWait.h>
#include <fstream>
#include <future>
#include <linux/magic.h>
#include <new>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <thread>

#include "client/storage/StorageClient.h"
#include "common/net/Server.h"
#include "storage/service/Components.h"
#include "storage/service/StorageService.h"
#include "tests/GtestHelpers.h"
#include "tests/lib/UnitTestFabric.h"
#include "tests/storage/service/EcAuthorizationTestAccess.h"

namespace hf3fs::storage {
class EcTargetProbeExecutorTestAccess {
 public:
  static CoTryTask<EcGcProbeObservation> observe(EcTargetDiscoveryExecutor &executor,
                                                 EcGcProbeConfirmation confirmation,
                                                 std::shared_ptr<StorageTarget> target,
                                                 void (*beforeAwait)()) {
    return executor.observeProbeImpl(std::move(confirmation), std::move(target), beforeAwait);
  }
};
namespace {
using folly::coro::blockingWait;
void smallDiscoveryThreads(net::ThreadPoolGroup::Config &config) {
  config.set_num_proc_threads(2);
  config.set_num_io_threads(1);
  config.set_num_bg_threads(1);
  config.set_num_connect_threads(1);
}
void smallDiscoveryClient(net::Client::Config &config) {
  smallDiscoveryThreads(config.thread_pool());
  config.processor().set_max_processing_requests_num(16);
  config.processor().set_max_coroutines_num(16);
  config.processor().set_response_compression_level(0);
  config.set_default_timeout(10_s);
}
Uuid fromBytes(const std::array<uint8_t, 16> &bytes) {
  Uuid value;
  std::copy(bytes.begin(), bytes.end(), std::begin(value.data));
  return value;
}
class TestEcTargetDiscoveryService : public ::testing::Test {
 protected:
  virtual bool enableDiscovery() const { return true; }
  std::atomic<int> storageOffset{0};
  std::atomic<uint64_t> frozenSecond{0};
  std::atomic<size_t> wallSamples{0};
  void checkAdjacentClock(int offset) {
    storageOffset.store(offset);
    auto intent = claims();
    auto request = signEcTargetDiscovery(*key, intent, intent.issuedAtSeconds);
    ASSERT_OK(request);
    auto observed = blockingWait(storageClient->getEcTargetIdentityControlled(*request, key, control()));
    ASSERT_OK(observed);
    ASSERT_OK(verifyEcTargetDiscoveryObservation(*key, *observed, *request, now()));
    EXPECT_EQ(observed->claims.endpoint.targetIncarnation, fromBytes(identity.incarnation));
    EXPECT_GE(observed->claims.observedAtSeconds, intent.issuedAtSeconds);
    EXPECT_LE(observed->claims.observedAtSeconds, now());
  }

  void SetUp() override {
    struct statfs fs {};
    ASSERT_EQ(::statfs(directory.path().c_str(), &fs), 0);
    ASSERT_EQ(fs.f_type, EXT4_SUPER_MAGIC) << "native V2 control requires local ext4 TMPDIR";
    struct rlimit limit {};
    ASSERT_EQ(::getrlimit(RLIMIT_NOFILE, &limit), 0);
    ASSERT_GE(limit.rlim_cur, 8192u);
    const auto path = keys.path() / "control.key";
    std::ofstream output(path.string(), std::ios::binary | std::ios::trunc);
    const std::string bytes(32, 'C');
    output.write(bytes.data(), bytes.size());
    output.close();
    ASSERT_TRUE(output.good());
    ASSERT_EQ(::chmod(path.c_str(), 0600), 0);
    auto loaded = EcScopeControlKey::loadFile(std::filesystem::path(path.string()));
    ASSERT_OK(loaded);
    key = std::shared_ptr<const EcScopeControlKey>(std::move(*loaded));
    config.set_speed_up_quit(false);
    config.targets().set_target_paths({directory.path()});
    config.targets().set_ec_only(true);
    config.targets().set_ec_staging_v2(true);
    config.targets().set_allow_disk_without_uuid(true);
    config.targets().set_collect_all_fds(false);
    config.storage().set_enable_ec_fragments(true);
    config.storage().set_allow_unsafe_ec_fragment_rpc_for_testing(false);
    config.storage().set_enable_ec_scope_control(enableDiscovery());
    config.storage().set_ec_scope_control_key_file(path);
    config.storage().set_ec_scope_control_authority(fmt::to_string(authority));
    config.storage().write_worker().set_num_threads(1);
    config.storage().write_worker().set_bg_num_threads(1);
    config.storage().write_worker().set_queue_size(1);
    config.storage().event_trace_log().set_enabled(false);
    config.storage().event_trace_log().set_trace_file_dir(traces.path());
    config.aio_read_worker().set_num_threads(1);
    config.aio_read_worker().set_queue_size(8);
    config.sync_worker().set_num_threads(2);
    for (auto *pool : {&config.coroutines_pool_read(),
                       &config.coroutines_pool_update(),
                       &config.coroutines_pool_sync(),
                       &config.coroutines_pool_default()}) {
      pool->set_threads_num(1);
      pool->set_coroutines_num(2);
      pool->set_queue_size(8);
    }
    smallDiscoveryClient(config.client());
    smallDiscoveryClient(config.forward_client());
    ASSERT_NO_FATAL_FAILURE(openStorage(true));
    ASSERT_NO_FATAL_FAILURE(startNetwork());
  }
  void openStorage(bool createTarget) {
    components = std::make_unique<Components>(config);
    StorageEcAuthorizationTestAccess::clock(components->storageOperator, [this] {
      ++wallSamples;
      const auto fixed = frozenSecond.load();
      return fixed ? fixed : static_cast<uint64_t>(static_cast<int64_t>(now()) + storageOffset.load());
    });
    components->appInfo.nodeId = nodeId;
    ASSERT_OK(components->storageTargets.load(loader));
    ASSERT_OK(components->storageOperator.init(1));
    initialized = true;
    if (createTarget) {
      CreateTargetReq create;
      create.chainId = chainId;
      create.targetId = targetId;
      create.onlyChunkEngine = true;
      EcCreateTargetReq createRequest;
      createRequest.settings = create;
      ASSERT_OK(blockingWait(components->storageOperator.createEcTarget(createRequest)));
    }
    auto found = components->targetMap.getByTargetId(targetId);
    ASSERT_OK(found);
    auto state = (*found)->storageTarget->ecScopeState();
    ASSERT_OK(state);
    scope = state->first;
    identity = state->second;
  }
  void startNetwork() {
    smallDiscoveryThreads(serverConfig.thread_pool());
    smallDiscoveryThreads(serverConfig.independent_thread_pool());
    serverConfig.set_groups_length(1);
    auto &group = serverConfig.groups(0);
    group.set_network_type(net::Address::TCP);
    group.set_services({"StorageSerde"});
    group.listener().set_listen_port(0);
    group.listener().set_filter_list({"lo"});
    group.listener().set_custom_tcp_nic_prefix("lo");
    group.processor().set_max_processing_requests_num(16);
    group.processor().set_max_coroutines_num(16);
    group.processor().set_response_compression_level(0);
    server = std::make_unique<net::Server>(serverConfig);
    ASSERT_OK(server->addSerdeService(std::make_unique<StorageService>(components->storageOperator), true));
    ASSERT_OK(server->setup());
    flat::AppInfo app;
    app.nodeId = nodeId;
    ASSERT_OK(server->start(app));
    auto groups = server->getServiceGroupInfos();
    ASSERT_EQ(groups.size(), 1);
    auto endpoint = std::find_if(groups[0].endpoints.begin(), groups[0].endpoints.end(), [](const auto &value) {
      return value.type == net::Address::TCP && value.ipStr() == "127.0.0.1";
    });
    ASSERT_NE(endpoint, groups[0].endpoints.end());
    const auto address = *endpoint;
    groups[0].endpoints.assign(1, address);
    auto routing = std::make_shared<flat::RoutingInfo>();
    routing->routingInfoVersion = flat::RoutingInfoVersion(1);
    flat::NodeInfo node;
    node.app.nodeId = nodeId;
    node.app.serviceGroups = std::move(groups);
    node.type = flat::NodeType::STORAGE;
    // Control must reach a retained physical instance without a serving chain
    // and without requiring the node's heartbeat state to still be connected.
    node.status = flat::NodeStatus::HEARTBEAT_FAILED;
    routing->nodes.emplace(nodeId, std::move(node));
    mgmtd = std::make_unique<hf3fs::test::FakeMgmtdClient>(routing);
    clientConfig.set_implementation_type(client::StorageClient::ImplementationType::RPC);
    clientConfig.retry().set_max_wait_time(10_s);
    smallDiscoveryClient(clientConfig.net_client());
    smallDiscoveryClient(clientConfig.net_client_for_updates());
    storageClient = client::StorageClient::create(ClientId::random(), clientConfig, *mgmtd->asCommon());
    ASSERT_NE(storageClient, nullptr);
  }
  void closeStorage() {
    if (storageClient) storageClient->stop();
    if (server) server->stopAndJoin();
    if (components && initialized) {
      auto stopped = components->storageOperator.stopAndJoin();
      EXPECT_TRUE(stopped);
      initialized = false;
    }
    storageClient.reset();
    server.reset();
    scope.reset();
    if (components) {
      auto map = components->targetMap.release();
      if (map)
        for (const auto &[id, target] : map->getTargets())
          if (target.storageTarget) EXPECT_TRUE(target.storageTarget->release());
      map.reset();
      EXPECT_TRUE(components->storageTargets.globalFileStore().clear(loader));
      components.reset();
    }
  }
  void TearDown() override { closeStorage(); }
  Result<std::shared_ptr<EcGcProbeSession>> targetSession(uint64_t lifetime = 5'000'000) const {
    return EcGcProbeSession::startTarget(key, authority, nodeId, chainId, targetId, lifetime);
  }
  void expectTargetProbe(const EcGcProbeObservation &observed) const {
    EXPECT_EQ(observed.endpoint.nodeId, nodeId);
    EXPECT_EQ(observed.endpoint.chainId, chainId);
    EXPECT_EQ(observed.endpoint.targetId, targetId);
    EXPECT_EQ(observed.endpoint.engineUuid, fromBytes(identity.engine));
    EXPECT_EQ(observed.endpoint.targetIncarnation, fromBytes(identity.incarnation));
    EXPECT_EQ(observed.dataProtocol, 2);
    EXPECT_EQ(observed.diskFormat, 0);
    EXPECT_EQ(observed.gcProtocol, 0);
    EXPECT_EQ(observed.capabilities, 0);
    EXPECT_EQ(observed.confirmation.challenge.request.kind, EcGcProbeKind::Target);
    EXPECT_TRUE(observed.confirmation.challenge.request.keyId.is_nil());
    EXPECT_FALSE(observed.confirmation.challenge.bootNonce.is_nil());
    using Codec = ec_gc_probe_detail::Codec;
    const auto bytes = Codec::frame(observed);
    const std::string_view frame(reinterpret_cast<const char *>(bytes.data()), bytes.size());
    EXPECT_EQ(frame.substr(0, 8), "3FSCPR01");
    EcGcProbeObservation decoded;
    ASSERT_OK(serde::deserialize(decoded, serde::serialize(observed)));
    EXPECT_EQ(Codec::frame(decoded), bytes);
    EXPECT_EQ(fmt::format("{}", observed), "EcGcProbeObservation(REDACTED)");
    EXPECT_EQ(serde::toJsonString(observed), "\"EcGcProbeObservation(REDACTED)\"");
  }
  EcTargetDiscoveryClaims claims() const {
    EcTargetDiscoveryClaims value;
    value.clusterAuthority = authority;
    value.nodeId = nodeId;
    value.chainId = chainId;
    value.targetId = targetId;
    value.nonce = Uuid::random();
    value.issuedAtSeconds = now();
    value.expiresAtSeconds = value.issuedAtSeconds + 30;
    return value;
  }
  static uint64_t now() {
    return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
        .count();
  }
  client::EcRequestControl control() const {
    client::EcRequestControl value;
    value.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    return value;
  }
  const NodeId nodeId{61};
  const ChainId chainId{81};
  const TargetId targetId{71};
  const Uuid authority = Uuid::from(201, 202);
  folly::test::TemporaryDirectory directory, keys, traces;
  Components::Config config;
  CPUExecutorGroup loader{1, "EcDiscoveryRpc"};
  std::unique_ptr<Components> components;
  bool initialized = false;
  std::shared_ptr<EcScope> scope;
  EcScopeTargetIdentity identity{};
  std::shared_ptr<const EcScopeControlKey> key;
  net::Server::Config serverConfig;
  std::unique_ptr<net::Server> server;
  client::StorageClient::Config clientConfig;
  std::unique_ptr<hf3fs::test::FakeMgmtdClient> mgmtd;
  std::shared_ptr<client::StorageClient> storageClient;
};

class TestEcTargetDiscoveryDisabled : public TestEcTargetDiscoveryService {
 protected:
  bool enableDiscovery() const override { return false; }
};
TEST_F(TestEcTargetDiscoveryDisabled, ServerNeverFallsBackWhenControlAuthorityIsDisabled) {
  auto request = signEcTargetDiscovery(*key, claims(), now());
  ASSERT_OK(request);
  ASSERT_ERROR(blockingWait(storageClient->getEcTargetIdentityControlled(*request, key, control())),
               StatusCode::kAuthenticationFail);
}
TEST_F(TestEcTargetDiscoveryService, StorageOneTickBehindUsesTheOriginalRequest) {
  checkAdjacentClock(-1);
}

TEST_F(TestEcTargetDiscoveryService, StorageOneTickAheadReturnsACurrentObservation) {
  checkAdjacentClock(1);
}

TEST_F(TestEcTargetDiscoveryService, FrozenOrDistantClockCannotGrantDiscovery) {
  auto intent = claims();
  auto request = signEcTargetDiscovery(*key, intent, intent.issuedAtSeconds);
  ASSERT_OK(request);
  frozenSecond.store(intent.issuedAtSeconds - 1);
  ASSERT_ERROR(blockingWait(storageClient->getEcTargetIdentityControlled(*request, key, control())),
               StatusCode::kAuthenticationFail);
  frozenSecond.store(intent.issuedAtSeconds + 12);
  ASSERT_ERROR(blockingWait(storageClient->getEcTargetIdentityControlled(*request, key, control())),
               StatusCode::kAuthenticationFail);
}

TEST_F(TestEcTargetDiscoveryService, ActualLoadedInstanceCanBeDiscoveredWithoutServingRoute) {
  auto request = signEcTargetDiscovery(*key, claims(), now());
  ASSERT_OK(request);
  auto observed = blockingWait(storageClient->getEcTargetIdentityControlled(*request, key, control()));
  ASSERT_OK(observed);
  ASSERT_OK(verifyEcTargetDiscoveryObservation(*key, *observed, *request, now()));
  EXPECT_EQ(observed->claims.endpoint.engineUuid, fromBytes(identity.engine));
  EXPECT_EQ(observed->claims.endpoint.targetIncarnation, fromBytes(identity.incarnation));
  EXPECT_EQ(observed->claims.endpoint.nodeId, nodeId);
  auto another = signEcTargetDiscovery(*key, claims(), now());
  ASSERT_OK(another);
  ASSERT_ERROR(verifyEcTargetDiscoveryObservation(*key, *observed, *another, now()), StatusCode::kAuthenticationFail);
  auto changed = *observed;
  changed.claims.endpoint.engineUuid.data[0] ^= 1;
  ASSERT_ERROR(verifyEcTargetDiscoveryObservation(*key, changed, *request, now()), StatusCode::kAuthenticationFail);
  EcCreateTargetReq existing;
  existing.settings.chainId = chainId;
  existing.settings.targetId = targetId;
  existing.settings.onlyChunkEngine = true;
  existing.settings.allowExistingTarget = true;
  // Discovery reaches retained instances after heartbeat failure; creation
  // still requires a connected node. Neither operation needs a serving chain.
  ASSERT_ERROR(blockingWait(storageClient->createEcTarget(nodeId, existing)), StorageClientCode::kNotAvailable);
  auto connected = std::make_shared<flat::RoutingInfo>(*mgmtd->getRoutingInfo()->raw());
  connected->routingInfoVersion = flat::RoutingInfoVersion(2);
  connected->nodes.at(nodeId).status = flat::NodeStatus::HEARTBEAT_CONNECTED;
  mgmtd->setRoutingInfo(connected);
  ASSERT_OK(blockingWait(storageClient->createEcTarget(nodeId, existing)));
  auto disconnected = std::make_shared<flat::RoutingInfo>(*connected);
  disconnected->routingInfoVersion = flat::RoutingInfoVersion(3);
  disconnected->nodes.at(nodeId).status = flat::NodeStatus::HEARTBEAT_FAILED;
  mgmtd->setRoutingInfo(disconnected);
  auto repeated = blockingWait(storageClient->getEcTargetIdentityControlled(*another, key, control()));
  ASSERT_OK(repeated);
  EXPECT_EQ(repeated->claims.endpoint.engineUuid, observed->claims.endpoint.engineUuid);
  EXPECT_EQ(repeated->claims.endpoint.targetIncarnation, observed->claims.endpoint.targetIncarnation);
}
TEST_F(TestEcTargetDiscoveryService, ServerRejectsForgeryExpiryAndMissingTargetsWithoutRegistering) {
  auto request = signEcTargetDiscovery(*key, claims(), now());
  ASSERT_OK(request);
  auto changed = *request;
  changed.claims.nonce.data[0] ^= 1;
  auto raw = blockingWait(components->storageOperator.getEcTargetIdentity(changed));
  ASSERT_OK(raw);
  ASSERT_ERROR(raw->result, StatusCode::kAuthenticationFail);
  auto intent = claims();
  intent.clusterAuthority = Uuid::random();
  auto wrongAuthority = signEcTargetDiscovery(*key, intent, now());
  ASSERT_OK(wrongAuthority);
  ASSERT_ERROR(blockingWait(storageClient->getEcTargetIdentityControlled(*wrongAuthority, key, control())),
               StatusCode::kAuthenticationFail);
  intent = claims();
  intent.nodeId = NodeId(999);
  auto wrongNode = signEcTargetDiscovery(*key, intent, now());
  ASSERT_OK(wrongNode);
  raw = blockingWait(components->storageOperator.getEcTargetIdentity(*wrongNode));
  ASSERT_OK(raw);
  ASSERT_ERROR(raw->result, StatusCode::kAuthenticationFail);
  intent = claims();
  intent.issuedAtSeconds = now() - 60;
  intent.expiresAtSeconds = now() - 30;
  auto expired = signEcTargetDiscovery(*key, intent, intent.issuedAtSeconds);
  ASSERT_OK(expired);
  raw = blockingWait(components->storageOperator.getEcTargetIdentity(*expired));
  ASSERT_OK(raw);
  ASSERT_ERROR(raw->result, StatusCode::kAuthenticationFail);
  intent = claims();
  intent.targetId = TargetId(999);
  auto missing = signEcTargetDiscovery(*key, intent, now());
  ASSERT_OK(missing);
  ASSERT_FALSE(scope->loadTarget(chainId.toUnderType(), 999));
  ASSERT_ERROR(blockingWait(storageClient->getEcTargetIdentityControlled(*missing, key, control())),
               StorageCode::kTargetStateInvalid);
  ASSERT_FALSE(scope->loadTarget(chainId.toUnderType(), 999));
  intent = claims();
  intent.chainId = ChainId(999);
  auto wrongChain = signEcTargetDiscovery(*key, intent, now());
  ASSERT_OK(wrongChain);
  ASSERT_ERROR(blockingWait(storageClient->getEcTargetIdentityControlled(*wrongChain, key, control())),
               StatusCode::kTokenMismatch);
}
TEST_F(TestEcTargetDiscoveryService, ControlledClientRejectsMissingKeyCancellationAndUnboundedDeadline) {
  auto request = signEcTargetDiscovery(*key, claims(), now());
  ASSERT_OK(request);
  ASSERT_ERROR(blockingWait(storageClient->getEcTargetIdentityControlled(*request, {}, control())),
               StatusCode::kAuthenticationFail);
  auto expired = control();
  expired.deadline = std::chrono::steady_clock::now();
  ASSERT_ERROR(blockingWait(storageClient->getEcTargetIdentityControlled(*request, key, expired)),
               StorageClientCode::kTimeout);
  auto tooLong = control();
  tooLong.deadline += std::chrono::minutes(2);
  ASSERT_ERROR(blockingWait(storageClient->getEcTargetIdentityControlled(*request, key, tooLong)),
               StatusCode::kInvalidArg);
  CancellationSource cancellation;
  cancellation.requestCancellation();
  auto stopped = control();
  stopped.cancellation = cancellation.getToken();
  ASSERT_ERROR(blockingWait(storageClient->getEcTargetIdentityControlled(*request, key, stopped)),
               StorageClientCode::kRequestCanceled);
}

TEST_F(TestEcTargetDiscoveryDisabled, ReceiverProbeRequiresConfiguredControlAuthority) {
  auto session = targetSession();
  ASSERT_OK(session);
  ASSERT_ERROR(blockingWait(storageClient->getEcGcProbeControlled(*session, control())),
               StatusCode::kAuthenticationFail);
}

TEST_F(TestEcTargetDiscoveryService, ReceiverProbeUsesRealTcpWithoutWallTimeOrGcAuthority) {
  frozenSecond.store(1);
  wallSamples.store(0);
  auto session = targetSession();
  ASSERT_OK(session);
  auto observed = blockingWait(storageClient->getEcGcProbeControlled(*session, control()));
  ASSERT_OK(observed);
  ASSERT_NO_FATAL_FAILURE(expectTargetProbe(*observed));
  ASSERT_OK((*session)->verify(*observed));
  ASSERT_OK((*session)->verify(*observed));
  EXPECT_EQ(wallSamples.load(), 0u);
  auto other = targetSession();
  ASSERT_OK(other);
  ASSERT_FALSE((*other)->verify(*observed));
  auto changed = *observed;
  changed.endpoint.engineUuid.data[0] ^= 1;
  ASSERT_FALSE((*session)->verify(changed));
  // The same actual target remains discoverable by the explicitly old RPC.
  frozenSecond.store(0);
  auto legacy = signEcTargetDiscovery(*key, claims(), now());
  ASSERT_OK(legacy);
  auto old = blockingWait(storageClient->getEcTargetIdentityControlled(*legacy, key, control()));
  ASSERT_OK(old);
  EXPECT_EQ(old->claims.endpoint.engineUuid, observed->endpoint.engineUuid);
  EXPECT_EQ(old->claims.endpoint.targetIncarnation, observed->endpoint.targetIncarnation);
  EXPECT_GT(wallSamples.load(), 0u);
}

TEST_F(TestEcTargetDiscoveryService, ReceiverConfirmationIsAuthenticatedBeforeMissingTargetLookup) {
  auto session = targetSession();
  ASSERT_OK(session);
  auto challenge = blockingWait(components->storageOperator.challengeEcGcProbe((*session)->request()));
  ASSERT_OK(challenge);
  ASSERT_OK(challenge->result);
  auto confirmation = (*session)->confirm(*challenge->result);
  ASSERT_OK(confirmation);
  auto tampered = *confirmation;
  tampered.challenge.request.targetId = TargetId(999);
  ASSERT_FALSE(scope->loadTarget(chainId.toUnderType(), 999));
  auto denied = blockingWait(components->storageOperator.observeEcGcProbe(tampered));
  ASSERT_OK(denied);
  ASSERT_ERROR(denied->result, StatusCode::kAuthenticationFail);
  ASSERT_FALSE(scope->loadTarget(chainId.toUnderType(), 999));
  auto wrongAuthority = EcGcProbeSession::startTarget(key, Uuid::random(), nodeId, chainId, targetId);
  ASSERT_OK(wrongAuthority);
  ASSERT_ERROR(blockingWait(storageClient->getEcGcProbeControlled(*wrongAuthority, control())),
               StatusCode::kAuthenticationFail);
  auto missing = EcGcProbeSession::startTarget(key, authority, nodeId, chainId, TargetId(999));
  ASSERT_OK(missing);
  ASSERT_ERROR(blockingWait(storageClient->getEcGcProbeControlled(*missing, control())),
               StorageCode::kTargetStateInvalid);
  ASSERT_FALSE(scope->loadTarget(chainId.toUnderType(), 999));
  auto wrongChain = EcGcProbeSession::startTarget(key, authority, nodeId, ChainId(999), targetId);
  ASSERT_OK(wrongChain);
  ASSERT_ERROR(blockingWait(storageClient->getEcGcProbeControlled(*wrongChain, control())), StatusCode::kTokenMismatch);
  auto replay = blockingWait(components->storageOperator.observeEcGcProbe(*confirmation));
  ASSERT_OK(replay);
  ASSERT_OK(replay->result);
  ASSERT_OK((*session)->verify(*replay->result));
}

TEST_F(TestEcTargetDiscoveryService, RealEngineReopenPreservesIdentityAndRejectsPreviousRuntimeConfirmation) {
  auto session = targetSession(kEcTargetProbeMaxMicros);
  ASSERT_OK(session);
  auto before = blockingWait(storageClient->getEcGcProbeControlled(*session, control()));
  ASSERT_OK(before);
  const auto confirmation = before->confirmation;
  const auto original = identity;
  ASSERT_NO_FATAL_FAILURE(closeStorage());
  ASSERT_NO_FATAL_FAILURE(openStorage(false));
  ASSERT_NO_FATAL_FAILURE(startNetwork());
  EXPECT_EQ(identity.engine, original.engine);
  EXPECT_EQ(identity.incarnation, original.incarnation);
  auto old = blockingWait(components->storageOperator.observeEcGcProbe(confirmation));
  ASSERT_OK(old);
  ASSERT_ERROR(old->result, StatusCode::kAuthenticationFail);
  auto fresh = targetSession();
  ASSERT_OK(fresh);
  auto after = blockingWait(storageClient->getEcGcProbeControlled(*fresh, control()));
  ASSERT_OK(after);
  ASSERT_NO_FATAL_FAILURE(expectTargetProbe(*after));
  EXPECT_NE(after->confirmation.challenge.bootNonce, confirmation.challenge.bootNonce);
  ASSERT_OK((*fresh)->verify(*after));
}

TEST_F(TestEcTargetDiscoveryService, ReceiverProbeStopClosesTheRetainedRuntimeOwner) {
  auto session = targetSession();
  ASSERT_OK(session);
  auto observed = blockingWait(storageClient->getEcGcProbeControlled(*session, control()));
  ASSERT_OK(observed);
  ASSERT_OK(components->storageOperator.stopAndJoin());
  initialized = false;
  auto fresh = targetSession();
  ASSERT_OK(fresh);
  ASSERT_ERROR(blockingWait(storageClient->getEcGcProbeControlled(*fresh, control())),
               StorageClientCode::kResourceBusy);
  auto old = blockingWait(components->storageOperator.observeEcGcProbe(observed->confirmation));
  ASSERT_OK(old);
  ASSERT_ERROR(old->result, StorageClientCode::kResourceBusy);
}

struct TargetProbeAwaitGate {
  std::promise<void> entered;
  std::shared_future<void> release;
};
thread_local TargetProbeAwaitGate *targetProbeAwaitGate = nullptr;
void pauseTargetProbeAwait() {
  targetProbeAwaitGate->entered.set_value();
  targetProbeAwaitGate->release.wait();
}
void failTargetProbeAwait() { throw std::bad_alloc(); }

TEST_F(TestEcTargetDiscoveryService, ReceiverProbeStopJoinsAnAdmittedObservationBeforeReturning) {
  std::atomic<size_t> sampledWall{0};
  auto executor = EcTargetDiscoveryExecutor::create(key, authority, nodeId, [&] {
    ++sampledWall;
    return uint64_t{1};
  });
  ASSERT_OK(executor);
  auto session = targetSession(kEcTargetProbeMaxMicros);
  ASSERT_OK(session);
  auto challenge = (*executor)->challengeProbe((*session)->request());
  ASSERT_OK(challenge);
  auto confirmation = (*session)->confirm(*challenge);
  ASSERT_OK(confirmation);
  auto found = components->targetMap.getByTargetId(targetId);
  ASSERT_OK(found);
  auto actual = (*found)->storageTarget;
  ASSERT_ERROR(blockingWait(EcTargetProbeExecutorTestAccess::observe(**executor, *confirmation, actual,
                                                                     failTargetProbeAwait)),
               StatusCode::kNotEnoughMemory);
  // The failed await still joins the real job, releasing its admission slot.
  auto recovered = blockingWait((*executor)->observeProbe(*confirmation, actual));
  ASSERT_OK(recovered);
  ASSERT_OK((*session)->verify(*recovered));
  std::promise<void> release;
  TargetProbeAwaitGate gate{{}, release.get_future().share()};
  auto entered = gate.entered.get_future();
  std::future<Result<EcGcProbeObservation>> observing;
  std::future<void> stopping;
  auto unblock = folly::makeGuard([&] { release.set_value(); });
  observing = std::async(std::launch::async, [&] {
    targetProbeAwaitGate = &gate;
    auto reset = folly::makeGuard([] { targetProbeAwaitGate = nullptr; });
    return blockingWait(EcTargetProbeExecutorTestAccess::observe(**executor, *confirmation, actual,
                                                                 pauseTargetProbeAwait));
  });
  ASSERT_EQ(entered.wait_for(std::chrono::seconds(5)), std::future_status::ready);
  stopping = std::async(std::launch::async, [&] { (*executor)->stopAndJoin(); });
  const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(5);
  bool closed = false;
  while (std::chrono::steady_clock::now() < until) {
    auto next = (*executor)->challengeProbe((*session)->request());
    if (!next && next.error().code() == StorageClientCode::kResourceBusy) {
      closed = true;
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  ASSERT_TRUE(closed);
  EXPECT_EQ(stopping.wait_for(std::chrono::seconds(0)), std::future_status::timeout);
  release.set_value();
  unblock.dismiss();
  ASSERT_ERROR(observing.get(), StorageClientCode::kResourceBusy);
  stopping.get();
  ASSERT_ERROR((*executor)->validateProbe(*confirmation), StorageClientCode::kResourceBusy);
  EXPECT_EQ(sampledWall.load(), 0u);
}
}  // namespace
}  // namespace hf3fs::storage
