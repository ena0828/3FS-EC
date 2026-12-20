#include <algorithm>
#include <atomic>
#include <chrono>
#include <folly/ScopeGuard.h>
#include <folly/experimental/coro/BlockingWait.h>
#include <fstream>
#include <future>
#include <linux/magic.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <thread>
#include <vector>

#include "client/storage/StorageClient.h"
#include "fbs/storage/EcGcAbsentDiscovery.h"
#include "fbs/storage/EcGcProbe.h"
#include "common/net/Server.h"
#include "storage/service/Components.h"
#include "storage/service/StorageService.h"
#include "tests/GtestHelpers.h"
#include "tests/lib/UnitTestFabric.h"
#include "tests/storage/service/EcAuthorizationTestAccess.h"

namespace hf3fs::storage {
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
class TestEcGcDiscoveryService : public ::testing::Test {
 protected:
  virtual bool enableGc() const { return true; }
  virtual bool enableAbsence() const { return false; }
  std::atomic<int> offset{0};
  std::atomic<uint64_t> frozen{0};
  std::atomic<uint64_t> wallSamples{0};
  void SetUp() override {
    struct statfs fs {};
    ASSERT_EQ(::statfs(directory.path().c_str(), &fs), 0);
    ASSERT_EQ(fs.f_type, EXT4_SUPER_MAGIC) << "native V2 control requires local ext4 TMPDIR";
    struct rlimit limit {};
    ASSERT_EQ(::getrlimit(RLIMIT_NOFILE, &limit), 0);
    ASSERT_GE(limit.rlim_cur, 8192u);
    const auto path = keys.path() / "gc.key";
    std::ofstream output(path.string(), std::ios::binary | std::ios::trunc);
    const std::string bytes(32, 'G');
    output.write(bytes.data(), bytes.size());
    output.close();
    ASSERT_TRUE(output.good());
    ASSERT_EQ(::chmod(path.c_str(), 0600), 0);
    auto loaded = EcGcKey::loadFile(std::filesystem::path(path.string()), keyId, {});
    ASSERT_OK(loaded);
    key = std::shared_ptr<const EcGcKey>(std::move(*loaded));
    const auto dataPath = keys.path() / "data.key";
    std::ofstream dataOutput(dataPath.string(), std::ios::binary | std::ios::trunc);
    const std::string dataBytes(32, 'D');
    dataOutput.write(dataBytes.data(), dataBytes.size());
    dataOutput.close();
    ASSERT_TRUE(dataOutput.good());
    ASSERT_EQ(::chmod(dataPath.c_str(), 0600), 0);
    config.set_speed_up_quit(false);
    config.targets().set_target_paths({directory.path()});
    config.targets().set_ec_only(true);
    config.targets().set_ec_staging_v2(true);
    config.targets().set_ec_exact_gc(true);
    config.targets().set_allow_disk_without_uuid(true);
    config.targets().set_collect_all_fds(false);
    config.storage().set_enable_ec_fragments(true);
    config.storage().set_allow_unsafe_ec_fragment_rpc_for_testing(false);
    config.storage().set_ec_capability_key_file(dataPath);
    if (enableAbsence()) {
      const auto file = keys.path() / "scope.key";
      std::ofstream controlFile(file.string(), std::ios::binary | std::ios::trunc);
      const std::string controlBytes(32, 'C');
      controlFile.write(controlBytes.data(), controlBytes.size());
      controlFile.close();
      ASSERT_TRUE(controlFile.good());
      ASSERT_EQ(::chmod(file.c_str(), 0600), 0);
      config.storage().set_enable_ec_scope_control(true);
      config.storage().set_ec_scope_control_key_file(file);
      config.storage().set_ec_scope_control_authority(fmt::to_string(Uuid::from(205, 206)));
    }
    config.storage().set_enable_ec_gc(enableGc());
    config.storage().set_ec_gc_key_file(path);
    config.storage().set_ec_gc_key_id(fmt::to_string(keyId));
    config.storage().set_ec_gc_authority(fmt::to_string(authority));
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
    components = std::make_unique<Components>(config);
    StorageEcAuthorizationTestAccess::clock(components->storageOperator, [this] {
      wallSamples.fetch_add(1);
      const auto fixed = frozen.load();
      return fixed ? fixed : static_cast<uint64_t>(static_cast<int64_t>(now()) + offset.load());
    });
    components->appInfo.nodeId = nodeId;
    ASSERT_OK(components->storageTargets.load(loader));
    ASSERT_OK(components->storageOperator.init(1));
    initialized = true;
    CreateTargetReq create;
    create.chainId = chainId;
    create.targetId = targetId;
    create.onlyChunkEngine = true;
    EcCreateTargetReq createRequest;
    createRequest.settings = create;
    ASSERT_OK(blockingWait(components->storageOperator.createEcTarget(createRequest)));
    auto found = components->targetMap.getByTargetId(targetId);
    ASSERT_OK(found);
    auto state = (*found)->storageTarget->ecScopeState();
    ASSERT_OK(state);
    scope = state->first;
    identity = state->second;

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
  void TearDown() override {
    if (storageClient) storageClient->stop();
    if (server) server->stopAndJoin();
    if (components && initialized) {
      auto stopped = components->storageOperator.stopAndJoin();
      EXPECT_TRUE(stopped);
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
  EcGcDiscoveryClaims claims() const {
    EcGcDiscoveryClaims value;
    value.keyId = keyId;
    value.authority = authority;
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
  Result<std::shared_ptr<EcGcProbeSession>> probeSession(EcGcProbeKind kind,
                                                         uint64_t lifetime = 5'000'000) const {
    return EcGcProbeSession::start(key, kind, authority, nodeId, chainId, targetId, lifetime);
  }
  void expectProbe(const EcGcProbeObservation &observed, EcGcProbeKind kind, uint16_t capabilities) const {
    EXPECT_EQ(observed.endpoint.nodeId, nodeId);
    EXPECT_EQ(observed.endpoint.chainId, chainId);
    EXPECT_EQ(observed.endpoint.targetId, targetId);
    EXPECT_EQ(observed.endpoint.engineUuid, fromBytes(identity.engine));
    EXPECT_EQ(observed.endpoint.targetIncarnation, fromBytes(identity.incarnation));
    EXPECT_EQ(observed.dataProtocol, 2);
    EXPECT_EQ(observed.diskFormat, 3);
    EXPECT_EQ(observed.gcProtocol, kind == EcGcProbeKind::Absent ? 2 : kEcGcSupportedProtocol);
    EXPECT_EQ(observed.capabilities, capabilities);
    EXPECT_EQ(observed.confirmation.challenge.request.kind, kind);
    EXPECT_EQ(observed.confirmation.challenge.request.keyId, keyId);
    EXPECT_EQ(observed.confirmation.challenge.request.authority, authority);
    EXPECT_FALSE(observed.confirmation.challenge.bootNonce.is_nil());
    using Codec = ec_gc_probe_detail::Codec;
    static_assert(EcGcProbeObservation::kFrameBytes == 345);
    const auto bytes = Codec::frame(observed);
    const std::string_view frame(reinterpret_cast<const char *>(bytes.data()), bytes.size());
    EXPECT_EQ(frame.substr(0, 8), kind == EcGcProbeKind::Gc ? "3FSGPR01" : "3FSAPR01");
    EXPECT_EQ(serde::serialize(observed), serde::serialize(frame));
    EcGcProbeObservation decoded;
    ASSERT_OK(serde::deserialize(decoded, serde::serialize(observed)));
    EXPECT_EQ(Codec::frame(decoded), bytes);
    EXPECT_FALSE(Codec::decode<EcGcProbeObservation>(frame.substr(0, frame.size() - 1)));
    std::string wrongDomain(frame);
    wrongDomain[3] = kind == EcGcProbeKind::Gc ? 'A' : 'G';
    EXPECT_FALSE(Codec::decode<EcGcProbeObservation>(wrongDomain));
    EXPECT_EQ(fmt::format("{}", observed), "EcGcProbeObservation(REDACTED)");
    EXPECT_EQ(serde::toJsonString(observed), "\"EcGcProbeObservation(REDACTED)\"");
    EXPECT_FALSE(serde::fromJsonString(decoded, serde::toJsonString(observed)));
  }
  template <typename Executor>
  void probeFences(Executor &executor, EcGcProbeKind kind, std::atomic<bool> &readOnly) {
    auto session = probeSession(kind, 60'000'000);
    ASSERT_OK(session);
    auto challenge = executor.challengeProbe((*session)->request());
    ASSERT_OK(challenge);
    auto confirmation = (*session)->confirm(*challenge);
    ASSERT_OK(confirmation);
    auto found = components->targetMap.getByTargetId(targetId);
    ASSERT_OK(found);
    auto actual = (*found)->storageTarget;
    size_t checks = 0;
    auto changed = executor.observeProbe(*confirmation, actual, [&]() -> Result<Void> {
      if (++checks == 2) return makeError(StorageCode::kTargetStateInvalid);
      return Void{};
    });
    ASSERT_ERROR(changed, StorageCode::kTargetStateInvalid);
    EXPECT_EQ(checks, 2u);
    EXPECT_EQ(executor.activeRequests(), 0u);
    checks = 0;
    changed = executor.observeProbe(*confirmation, actual, [&]() -> Result<Void> {
      if (++checks == 2) readOnly = true;
      return Void{};
    });
    ASSERT_ERROR(changed, StorageClientCode::kResourceBusy);
    EXPECT_EQ(checks, 2u);
    EXPECT_EQ(executor.activeRequests(), 0u);
    readOnly = false;

    std::promise<void> entered, release;
    auto enteredFuture = entered.get_future();
    auto released = release.get_future().share();
    // These futures precede the guard so failed assertions release the actual
    // observer before either future's destructor waits for completion.
    std::future<Result<EcGcProbeObservation>> observing;
    std::future<Result<Void>> stopping;
    auto unblock = folly::makeGuard([&] { release.set_value(); });
    observing = std::async(std::launch::async, [&] {
      bool first = true;
      return executor.observeProbe(*confirmation, actual, [&]() -> Result<Void> {
        if (first) {
          first = false;
          entered.set_value();
          released.wait();
        }
        return Void{};
      });
    });
    ASSERT_EQ(enteredFuture.wait_for(std::chrono::seconds(5)), std::future_status::ready);
    EXPECT_EQ(executor.activeRequests(), 1u);
    stopping = std::async(std::launch::async, [&] { return executor.stopAndJoin(); });
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    bool closed = false;
    while (std::chrono::steady_clock::now() < until) {
      auto next = executor.challengeProbe((*session)->request());
      if (!next && next.error().code() == StorageClientCode::kResourceBusy) {
        closed = true;
        break;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    ASSERT_TRUE(closed);
    EXPECT_EQ(stopping.wait_for(std::chrono::seconds(0)), std::future_status::timeout);
    EXPECT_EQ(executor.activeRequests(), 1u);
    release.set_value();
    unblock.dismiss();
    auto observed = observing.get();
    EXPECT_FALSE(observed);
    ASSERT_OK(stopping.get());
    EXPECT_EQ(executor.activeRequests(), 0u);
    ASSERT_ERROR(executor.challengeProbe((*session)->request()), StorageClientCode::kResourceBusy);
    ASSERT_ERROR(executor.validateProbe(*confirmation), StorageClientCode::kResourceBusy);
  }
  const NodeId nodeId{61};
  const ChainId chainId{81};
  const TargetId targetId{71};
  const Uuid authority = Uuid::from(201, 202);
  const Uuid keyId = Uuid::from(203, 204);
  folly::test::TemporaryDirectory directory, keys, traces;
  Components::Config config;
  CPUExecutorGroup loader{1, "EcDiscoveryRpc"};
  std::unique_ptr<Components> components;
  bool initialized = false;
  std::shared_ptr<EcScope> scope;
  EcScopeTargetIdentity identity{};
  std::shared_ptr<const EcGcKey> key;
  net::Server::Config serverConfig;
  std::unique_ptr<net::Server> server;
  client::StorageClient::Config clientConfig;
  std::unique_ptr<hf3fs::test::FakeMgmtdClient> mgmtd;
  std::shared_ptr<client::StorageClient> storageClient;
};

class TestEcGcDiscoveryDisabled : public TestEcGcDiscoveryService {
 protected:
  bool enableGc() const override { return false; }
};
TEST_F(TestEcGcDiscoveryDisabled, DiskFormat3DoesNotImplyInitializedGcAuthority) {
  auto request = signEcGcDiscovery(*key, claims(), now());
  ASSERT_OK(request);
  ASSERT_ERROR(blockingWait(storageClient->getEcGcCapabilityControlled(*request, key, control())),
               StatusCode::kAuthenticationFail);
}
TEST_F(TestEcGcDiscoveryService, RealTcpReturnsActualInstanceAndCurrentReadOnlyMask) {
  auto request = signEcGcDiscovery(*key, claims(), now());
  ASSERT_OK(request);
  auto observed = blockingWait(storageClient->getEcGcCapabilityControlled(*request, key, control()));
  ASSERT_OK(observed);
  ASSERT_OK(verifyEcGcDiscoveryObservation(*key, *observed, *request, now()));
  EXPECT_EQ(observed->claims.endpoint.engineUuid, fromBytes(identity.engine));
  EXPECT_EQ(observed->claims.endpoint.targetIncarnation, fromBytes(identity.incarnation));
  EXPECT_EQ(observed->claims.endpoint.nodeId, nodeId);
  EXPECT_EQ(observed->claims.keyId, keyId);
  EXPECT_EQ(observed->claims.authority, authority);
  EXPECT_EQ(observed->claims.dataProtocol, 2);
  EXPECT_EQ(observed->claims.diskFormat, 3);
  EXPECT_EQ(observed->claims.gcProtocol, kEcGcSupportedProtocol);
  EXPECT_EQ(observed->claims.capabilities, kEcGcDiscoveryCollectQuery);
  EXPECT_FALSE(observed->claims.bootNonce.is_nil());
  // This fixture intentionally configures G without C. Ordinary GC discovery
  // remains usable; it must not advertise or execute absence without a loaded C role.
  ASSERT_FALSE(config.storage().enable_ec_scope_control());
  EcGcAbsentDiscoveryClaims absence;
  absence.keyId=keyId;absence.authority=authority;absence.nodeId=nodeId;
  absence.chainId=chainId;absence.targetId=targetId;absence.nonce=Uuid::random();
  absence.issuedAtSeconds=now();absence.expiresAtSeconds=absence.issuedAtSeconds+30;
  auto absentRequest=signEcGcAbsentDiscovery(*key,absence,now());ASSERT_OK(absentRequest);
  ASSERT_ERROR(blockingWait(storageClient->getEcGcAbsentCapabilityControlled(*absentRequest,key,control())),
               StatusCode::kAuthenticationFail);
  auto noC=blockingWait(components->storageOperator.exchangeEcGcAbsent(EcGcAbsentRequest{}));ASSERT_OK(noC);
  ASSERT_ERROR(noC->result,StatusCode::kAuthenticationFail);
  config.storage().set_read_only(true);
  auto next = signEcGcDiscovery(*key, claims(), now());
  ASSERT_OK(next);
  auto readOnly = blockingWait(storageClient->getEcGcCapabilityControlled(*next, key, control()));
  ASSERT_OK(readOnly);
  EXPECT_EQ(readOnly->claims.capabilities, kEcGcDiscoveryQueryOnly);
  EXPECT_EQ(readOnly->claims.bootNonce, observed->claims.bootNonce);
  // Both observations are point-in-time statements, not authority to Collect.
  EXPECT_FALSE(verifyEcGcDiscoveryObservation(*key, *readOnly, *request, now()));
}
TEST_F(TestEcGcDiscoveryService, ServerRejectsTamperMissingTargetAndExpiredRequest) {
  auto request = signEcGcDiscovery(*key, claims(), now());
  ASSERT_OK(request);
  auto forged = *request;
  forged.claims.nonce.data[0] ^= 1;
  auto rejected = blockingWait(components->storageOperator.getEcGcCapability(forged));
  ASSERT_OK(rejected);
  ASSERT_ERROR(rejected->result, StatusCode::kAuthenticationFail);
  auto missing = claims();
  missing.targetId = TargetId{999};
  auto signedMissing = signEcGcDiscovery(*key, missing, now());
  ASSERT_OK(signedMissing);
  ASSERT_ERROR(blockingWait(storageClient->getEcGcCapabilityControlled(*signedMissing, key, control())),
               StorageCode::kTargetStateInvalid);
  auto stale = claims();
  stale.issuedAtSeconds -= 100;
  stale.expiresAtSeconds -= 100;
  auto signedStale = signEcGcDiscovery(*key, stale, stale.issuedAtSeconds);
  ASSERT_OK(signedStale);
  rejected = blockingWait(components->storageOperator.getEcGcCapability(*signedStale));
  ASSERT_OK(rejected);
  ASSERT_ERROR(rejected->result, StatusCode::kAuthenticationFail);
}
TEST_F(TestEcGcDiscoveryService, AdjacentSecondsRequireRealTimeAtBothEnds) {
  for (const int delta : {-1, 1}) {
    SCOPED_TRACE(delta);
    offset = delta;
    auto intent = claims();
    auto request = signEcGcDiscovery(*key, intent, intent.issuedAtSeconds);
    ASSERT_OK(request);
    auto observed = blockingWait(storageClient->getEcGcCapabilityControlled(*request, key, control()));
    ASSERT_OK(observed);
    ASSERT_OK(verifyEcGcDiscoveryObservation(*key, *observed, *request, now()));
    EXPECT_GE(observed->claims.observedAtSeconds, intent.issuedAtSeconds);
    EXPECT_LE(observed->claims.observedAtSeconds, now());
    EXPECT_EQ(observed->claims.endpoint.engineUuid, fromBytes(identity.engine));
  }
}

TEST_F(TestEcGcDiscoveryService, NeitherFrozenNorDistantTimeCanAuthorizeObservation) {
  auto intent = claims();
  auto request = signEcGcDiscovery(*key, intent, intent.issuedAtSeconds);
  ASSERT_OK(request);
  for (const auto fixed : {intent.issuedAtSeconds - 1, intent.issuedAtSeconds - 2, intent.issuedAtSeconds + 12}) {
    frozen = fixed;
    ASSERT_ERROR(blockingWait(storageClient->getEcGcCapabilityControlled(*request, key, control())),
                 StatusCode::kAuthenticationFail);
  }
}

class TestEcGcAbsentDiscoveryService : public TestEcGcDiscoveryService {
 protected:
  bool enableAbsence() const override { return true; }
};

TEST_F(TestEcGcAbsentDiscoveryService, AdjacentSecondsRevalidateTheOriginalAbsenceQuery) {
  for (const int delta : {-1, 1}) {
    SCOPED_TRACE(delta);
    offset = delta;
    EcGcAbsentDiscoveryClaims intent;
    intent.keyId = keyId;
    intent.authority = authority;
    intent.nodeId = nodeId;
    intent.chainId = chainId;
    intent.targetId = targetId;
    intent.nonce = Uuid::random();
    intent.issuedAtSeconds = now();
    intent.expiresAtSeconds = intent.issuedAtSeconds + 30;
    auto request = signEcGcAbsentDiscovery(*key, intent, intent.issuedAtSeconds);
    ASSERT_OK(request);
    auto observed = blockingWait(storageClient->getEcGcAbsentCapabilityControlled(*request, key, control()));
    ASSERT_OK(observed);
    ASSERT_OK(verifyEcGcAbsentDiscoveryObservation(*key, *observed, *request, now()));
    EXPECT_EQ(observed->claims.endpoint.engineUuid, fromBytes(identity.engine));
    EXPECT_LE(observed->claims.observedAtSeconds, now());
    frozen = intent.issuedAtSeconds - 1;
    ASSERT_ERROR(blockingWait(storageClient->getEcGcAbsentCapabilityControlled(*request, key, control())),
                 StatusCode::kAuthenticationFail);
    frozen = 0;
  }
}

TEST_F(TestEcGcDiscoveryService, StoppedRuntimeDoesNotAdvertiseViaNonNullOwner) {
  auto request = signEcGcDiscovery(*key, claims(), now());
  ASSERT_OK(request);
  ASSERT_OK(components->storageOperator.stopAndJoin());
  // The network server and target map remain alive; ecGc_ still exists but its
  // lifecycle gate is closed. Successful prior observations cannot reopen it.
  ASSERT_ERROR(blockingWait(storageClient->getEcGcCapabilityControlled(*request, key, control())),
               StorageClientCode::kResourceBusy);
}

TEST_F(TestEcGcDiscoveryDisabled, ProbeRequiresInitializedGcAuthority) {
  auto session = probeSession(EcGcProbeKind::Gc);
  ASSERT_OK(session);
  ASSERT_ERROR(blockingWait(storageClient->getEcGcProbeControlled(*session, control())),
               StatusCode::kAuthenticationFail);
}

TEST_F(TestEcGcDiscoveryService, ProbeRealTcpUsesReceiverClockAndCurrentReadOnlyMask) {
  frozen = 1;
  const auto samples = wallSamples.load();
  auto session = probeSession(EcGcProbeKind::Gc);
  ASSERT_OK(session);
  auto observed = blockingWait(storageClient->getEcGcProbeControlled(*session, control()));
  ASSERT_OK(observed);
  ASSERT_OK((*session)->verify(*observed));
  expectProbe(*observed, EcGcProbeKind::Gc, kEcGcDiscoveryCollectQuery);
  config.storage().set_read_only(true);
  auto next = probeSession(EcGcProbeKind::Gc);
  ASSERT_OK(next);
  auto readOnly = blockingWait(storageClient->getEcGcProbeControlled(*next, control()));
  ASSERT_OK(readOnly);
  ASSERT_OK((*next)->verify(*readOnly));
  expectProbe(*readOnly, EcGcProbeKind::Gc, kEcGcDiscoveryQueryOnly);
  EXPECT_EQ(observed->confirmation.challenge.bootNonce, readOnly->confirmation.challenge.bootNonce);
  EXPECT_FALSE((*session)->verify(*readOnly));
  EXPECT_EQ(wallSamples.load(), samples);
}

TEST_F(TestEcGcDiscoveryService, ProbeDoesNotAdvertiseAbsenceWithoutControlAuthority) {
  ASSERT_FALSE(config.storage().enable_ec_scope_control());
  auto session = probeSession(EcGcProbeKind::Absent);
  ASSERT_OK(session);
  ASSERT_ERROR(blockingWait(storageClient->getEcGcProbeControlled(*session, control())),
               StatusCode::kAuthenticationFail);
}

TEST_F(TestEcGcAbsentDiscoveryService, ProbeRealTcpSeparatesKindsAndPreservesReadOnlyPolicy) {
  frozen = 1;
  const auto samples = wallSamples.load();
  Uuid gcRuntime = Uuid::zero();
  for (const auto kind : {EcGcProbeKind::Gc, EcGcProbeKind::Absent}) {
    SCOPED_TRACE(static_cast<unsigned>(kind));
    for (const bool readOnly : {false, true}) {
      config.storage().set_read_only(readOnly);
      auto session = probeSession(kind);
      ASSERT_OK(session);
      auto observed = blockingWait(storageClient->getEcGcProbeControlled(*session, control()));
      ASSERT_OK(observed);
      ASSERT_OK((*session)->verify(*observed));
      expectProbe(*observed, kind, readOnly ? 2 : 3);
      if (kind == EcGcProbeKind::Gc) {
        gcRuntime = observed->confirmation.challenge.bootNonce;
      } else {
        EXPECT_NE(observed->confirmation.challenge.bootNonce, gcRuntime);
      }
    }
  }
  EXPECT_EQ(wallSamples.load(), samples);
}

TEST_F(TestEcGcAbsentDiscoveryService, ProbeAuthenticatesBeforeTargetLookupAndRejectsCrossKind) {
  for (const auto kind : {EcGcProbeKind::Gc, EcGcProbeKind::Absent}) {
    SCOPED_TRACE(static_cast<unsigned>(kind));
    auto session = probeSession(kind);
    ASSERT_OK(session);
    auto challenge = blockingWait(components->storageOperator.challengeEcGcProbe((*session)->request()));
    ASSERT_OK(challenge);
    ASSERT_OK(challenge->result);
    auto confirmation = (*session)->confirm(*challenge->result);
    ASSERT_OK(confirmation);
    auto forged = *confirmation;
    forged.challenge.request.targetId = TargetId{999};
    auto rejected = blockingWait(components->storageOperator.observeEcGcProbe(forged));
    ASSERT_OK(rejected);
    ASSERT_ERROR(rejected->result, StatusCode::kAuthenticationFail);
    forged = *confirmation;
    forged.challenge.request.kind = kind == EcGcProbeKind::Gc ? EcGcProbeKind::Absent : EcGcProbeKind::Gc;
    rejected = blockingWait(components->storageOperator.observeEcGcProbe(forged));
    ASSERT_OK(rejected);
    ASSERT_ERROR(rejected->result, StatusCode::kAuthenticationFail);
    // The original confirmation remains valid; malformed copies cannot
    // consume or extend its fixed receiver deadline.
    auto observed = blockingWait(components->storageOperator.observeEcGcProbe(*confirmation));
    ASSERT_OK(observed);
    ASSERT_OK(observed->result);
    ASSERT_OK((*session)->verify(*observed->result));
    auto missing = EcGcProbeSession::start(key, kind, authority, nodeId, chainId, TargetId{999}, 5'000'000);
    ASSERT_OK(missing);
    // Bootstrap does not access an actual target, while confirmed observation does.
    auto minted = blockingWait(components->storageOperator.challengeEcGcProbe((*missing)->request()));
    ASSERT_OK(minted);
    ASSERT_OK(minted->result);
    auto confirmedMissing = (*missing)->confirm(*minted->result);
    ASSERT_OK(confirmedMissing);
    rejected = blockingWait(components->storageOperator.observeEcGcProbe(*confirmedMissing));
    ASSERT_OK(rejected);
    ASSERT_ERROR(rejected->result, StorageCode::kTargetStateInvalid);
  }
}

TEST_F(TestEcGcAbsentDiscoveryService, ProbeStopClosesBothNonNullRuntimeOwners) {
  std::vector<EcGcProbeConfirmation> confirmations;
  for (const auto kind : {EcGcProbeKind::Gc, EcGcProbeKind::Absent}) {
    auto session = probeSession(kind);
    ASSERT_OK(session);
    auto challenge = blockingWait(components->storageOperator.challengeEcGcProbe((*session)->request()));
    ASSERT_OK(challenge);
    ASSERT_OK(challenge->result);
    auto confirmation = (*session)->confirm(*challenge->result);
    ASSERT_OK(confirmation);
    confirmations.push_back(*confirmation);
  }
  ASSERT_OK(components->storageOperator.stopAndJoin());
  for (const auto &confirmation : confirmations) {
    auto observed = blockingWait(components->storageOperator.observeEcGcProbe(confirmation));
    ASSERT_OK(observed);
    ASSERT_ERROR(observed->result, StorageClientCode::kResourceBusy);
    auto challenge = blockingWait(components->storageOperator.challengeEcGcProbe(confirmation.challenge.request));
    ASSERT_OK(challenge);
    ASSERT_ERROR(challenge->result, StorageClientCode::kResourceBusy);
  }
}

TEST_F(TestEcGcAbsentDiscoveryService, ProbeKeepsPolicyMapFencesAndJoinsAnAdmittedObserver) {
  std::atomic<bool> readOnly{false};
  std::atomic<size_t> samples{0};
  auto wall = [&] {
    samples.fetch_add(1);
    return uint64_t{1};
  };
  auto policy = [&] { return readOnly.load(); };
  auto gc = EcGcExecutor::create(key, authority, nodeId, wall, policy);
  ASSERT_OK(gc);
  ASSERT_NO_FATAL_FAILURE(probeFences(**gc, EcGcProbeKind::Gc, readOnly));
  auto absent = EcGcAbsentExecutor::create(key, authority, Uuid::from(205, 206), nodeId, wall, policy);
  ASSERT_OK(absent);
  ASSERT_NO_FATAL_FAILURE(probeFences(**absent, EcGcProbeKind::Absent, readOnly));
  EXPECT_EQ(samples.load(), 0u);
}

TEST_F(TestEcGcAbsentDiscoveryService, ProbeExpiredConfirmationsCannotAcquireAFreshLifetime) {
  std::vector<EcGcProbeConfirmation> confirmations;
  for (const auto kind : {EcGcProbeKind::Gc, EcGcProbeKind::Absent}) {
    auto session = probeSession(kind, 1'000'000);
    ASSERT_OK(session);
    auto challenge = blockingWait(components->storageOperator.challengeEcGcProbe((*session)->request()));
    ASSERT_OK(challenge);
    ASSERT_OK(challenge->result);
    auto confirmation = (*session)->confirm(*challenge->result);
    ASSERT_OK(confirmation);
    confirmations.push_back(*confirmation);
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(1100));
  for (const auto &confirmation : confirmations) {
    auto observed = blockingWait(components->storageOperator.observeEcGcProbe(confirmation));
    ASSERT_OK(observed);
    ASSERT_ERROR(observed->result, StatusCode::kAuthenticationFail);
    // Replaying bootstrap is harmless; it produces a different challenge but
    // does not authorize the old confirmation or return actual target state.
    auto replacement = blockingWait(components->storageOperator.challengeEcGcProbe(confirmation.challenge.request));
    ASSERT_OK(replacement);
    ASSERT_OK(replacement->result);
    EXPECT_NE(replacement->result->nonce, confirmation.challenge.nonce);
    observed = blockingWait(components->storageOperator.observeEcGcProbe(confirmation));
    ASSERT_OK(observed);
    ASSERT_ERROR(observed->result, StatusCode::kAuthenticationFail);
  }
}
}  // namespace
}  // namespace hf3fs::storage
