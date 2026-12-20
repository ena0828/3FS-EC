#include <algorithm>
#include <atomic>
#include <chrono>
#include <folly/ScopeGuard.h>
#include <folly/experimental/coro/BlockingWait.h>
#include <fstream>
#include <functional>
#include <future>
#include <limits>
#include <stdexcept>
#include <sys/stat.h>
#include <thread>
#include <type_traits>

#include "fbs/storage/EcScopeControl.h"
#include "storage/ec_scope/EcScopeControlExecutor.h"
#include "storage/store/StorageTargets.h"
#include "tests/GtestHelpers.h"

namespace hf3fs::storage {
class EcControlExecutorTestAccess {
 public:
  static CoTryTask<EcScopeControlAck> execute(EcScopeControlExecutor &executor,
                                              EcScopeControlAction action,
                                              EcScopeControlRequest request,
                                              std::shared_ptr<StorageTarget> target,
                                              void (*beforeAwait)()) {
    return executor.executeImpl(action, std::move(request), std::move(target), beforeAwait);
  }
};
namespace {
constexpr uint64_t issued = 1700000000;
Uuid uuid(uint8_t first) {
  Uuid value;
  for (size_t i = 0; i != 16; ++i) value.data[i] = first + i;
  return value;
}
Uuid uuid(const std::array<uint8_t, 16> &bytes) {
  Uuid value;
  std::copy(bytes.begin(), bytes.end(), std::begin(value.data));
  return value;
}
std::string hex(std::span<const uint8_t> bytes) {
  constexpr char digits[] = "0123456789abcdef";
  std::string result;
  for (auto byte : bytes) {
    result.push_back(digits[byte >> 4]);
    result.push_back(digits[byte & 15]);
  }
  return result;
}
EcScopeControlClaims claims() {
  EcScopeControlClaims value;
  value.clusterAuthority = uuid(1);
  value.nodeId = NodeId(0x10203040);
  value.chainId = ChainId(0x01020304);
  value.targetId = TargetId(0x1122334455667788);
  value.engineUuid = uuid(21);
  value.targetIncarnation = uuid(41);
  value.object = uuid(61);
  value.scopeId = uuid(81);
  value.ownerUid = flat::Uid(1000);
  value.clientNamespace = uuid(101);
  for (size_t i = 0; i != 32; ++i) value.endpointSetDigest[i] = i;
  value.revocationId = uuid(121);
  value.nonce = uuid(141);
  value.issuedAtSeconds = issued;
  value.expiresAtSeconds = issued + 60;
  return value;
}
Result<std::unique_ptr<EcScopeControlKey>> testKey(const Path &directory, uint8_t offset = 0) {
  const auto path = directory / ("control-" + std::to_string(offset) + ".key");
  std::array<uint8_t, 32> key{};
  for (size_t i = 0; i != key.size(); ++i) key[i] = i + offset;
  std::ofstream output(path.string(), std::ios::binary | std::ios::trunc);
  output.write(reinterpret_cast<const char *>(key.data()), key.size());
  output.close();
  if (!output.good() || ::chmod(path.c_str(), 0600) != 0) return makeError(StatusCode::kIOError);
  return EcScopeControlKey::loadFile(std::filesystem::path(path.string()));
}
static_assert(!std::is_constructible_v<EcScopeControlKey, const EcCapabilityKey &>);
static_assert(!std::is_copy_constructible_v<EcScopeControlKey>);

TEST(TestEcScopeControl, IndependentCanonicalAndHmacGolden) {
  folly::test::TemporaryDirectory directory;
  auto key = testKey(directory.path());
  ASSERT_OK(key);
  auto request = signEcScopeControl(**key, claims(), issued);
  ASSERT_OK(request);
  // Independently assembled with Python struct.pack('>...') and hashlib/hmac,
  // not generated through the production encoder under test.
  const std::string expected =
      "33465345435251310001010102030405060708090a0b0c0d0e0f10"
      "1020304001020304112233445566778815161718191a1b1c1d1e1f2021222324"
      "292a2b2c2d2e2f3031323334353637383d3e3f404142434445464748494a4b4c"
      "015152535455565758595a5b5c5d5e5f60000003e865666768696a6b6c6d6e6f7071727374"
      "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
      "797a7b7c7d7e7f8081828384858687888d8e8f909192939495969798999a9b9c"
      "000000006553f100000000006553f13c";
  auto canonical = ec_scope_control_detail::Codec::encode(request->claims);
  ASSERT_EQ(canonical.size(), 208);
  EXPECT_EQ(hex(canonical), expected);
  auto wire = serde::serialize(*request);
  EXPECT_EQ(hex({reinterpret_cast<const uint8_t *>(wire.data() + wire.size() - 32), 32}),
            "b8b2512125cfda9bab064bf75abb6e7930f792813e0d00062fe022c0a8c10f63");
  EcScopeControlRequest decoded;
  ASSERT_OK(serde::deserialize(decoded, wire));
  EXPECT_EQ(serde::serialize(decoded), wire);
  ASSERT_OK(verifyEcScopeControl(**key,
                                 decoded,
                                 claims().clusterAuthority,
                                 claims().nodeId,
                                 EcScopeControlAction::Revoke,
                                 issued + 1));
}

TEST(TestEcScopeControl, EveryRequestFieldIsAuthenticatedAndActionsAreSeparated) {
  folly::test::TemporaryDirectory directory;
  auto key = testKey(directory.path());
  ASSERT_OK(key);
  auto request = signEcScopeControl(**key, claims(), issued);
  ASSERT_OK(request);
  const std::vector<std::function<void(EcScopeControlClaims &)>> changes{
      [](auto &c) { ++c.version; },
      [](auto &c) { c.action = EcScopeControlAction::Query; },
      [](auto &c) { c.clusterAuthority.data[0] ^= 1; },
      [](auto &c) { ++c.nodeId; },
      [](auto &c) { ++c.chainId; },
      [](auto &c) { ++c.targetId; },
      [](auto &c) { c.engineUuid.data[0] ^= 1; },
      [](auto &c) { c.targetIncarnation.data[0] ^= 1; },
      [](auto &c) { c.object.data[0] ^= 1; },
      [](auto &c) { c.scopeKind = EcGrantScope::WriteOperation; },
      [](auto &c) { c.scopeId.data[0] ^= 1; },
      [](auto &c) { ++c.ownerUid; },
      [](auto &c) { c.clientNamespace.data[0] ^= 1; },
      [](auto &c) { c.endpointSetDigest[0] ^= 1; },
      [](auto &c) { c.revocationId.data[0] ^= 1; },
      [](auto &c) { c.nonce.data[0] ^= 1; },
      [](auto &c) { ++c.issuedAtSeconds; },
      [](auto &c) { --c.expiresAtSeconds; }};
  for (size_t i = 0; i != changes.size(); ++i) {
    SCOPED_TRACE(i);
    auto changed = *request;
    changes[i](changed.claims);
    ASSERT_FALSE(verifyEcScopeControl(**key,
                                      changed,
                                      claims().clusterAuthority,
                                      claims().nodeId,
                                      EcScopeControlAction::Revoke,
                                      issued + 1));
  }
  ASSERT_ERROR(verifyEcScopeControl(**key,
                                    *request,
                                    claims().clusterAuthority,
                                    claims().nodeId,
                                    EcScopeControlAction::Query,
                                    issued),
               StatusCode::kTokenMismatch);
  ASSERT_ERROR(verifyEcScopeControl(**key, *request, uuid(2), claims().nodeId, EcScopeControlAction::Revoke, issued),
               StatusCode::kTokenMismatch);
  ASSERT_ERROR(
      verifyEcScopeControl(**key, *request, claims().clusterAuthority, NodeId(1), EcScopeControlAction::Revoke, issued),
      StatusCode::kTokenMismatch);
}

TEST(TestEcScopeControl, CertificateCanonicalGoldenAndEveryWireByteRemainAuthenticated) {
  folly::test::TemporaryDirectory directory;
  auto key = testKey(directory.path());
  ASSERT_OK(key);
  auto intent = claims();
  intent.version = kEcScopeControlCertificateVersion;
  intent.issuedAtSeconds = intent.expiresAtSeconds = 0;
  auto request = signEcScopeControl(**key, intent, std::numeric_limits<uint64_t>::max());
  ASSERT_OK(request);
  // Independent Python struct.pack/HMAC fixture; the new domain and version
  // are authenticated together, and neither time field carries authority.
  const std::string expected =
      "33465345435251320002010102030405060708090a0b0c0d0e0f10"
      "1020304001020304112233445566778815161718191a1b1c1d1e1f2021222324"
      "292a2b2c2d2e2f3031323334353637383d3e3f404142434445464748494a4b4c"
      "015152535455565758595a5b5c5d5e5f60000003e865666768696a6b6c6d6e6f7071727374"
      "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
      "797a7b7c7d7e7f8081828384858687888d8e8f909192939495969798999a9b9c"
      "00000000000000000000000000000000";
  const auto canonical = ec_scope_control_detail::Codec::encode(intent);
  ASSERT_EQ(canonical.size(), 208);
  ASSERT_EQ(hex(canonical), expected);
  const auto wire = serde::serialize(*request);
  EXPECT_EQ(hex({reinterpret_cast<const uint8_t *>(wire.data() + wire.size() - 32), 32}),
            "a5ab9701581a936ababaf33b637fda0c5b1f5e53381280f6f36dcceb76e3c007");
  EcScopeControlRequest decoded;
  ASSERT_OK(serde::deserialize(decoded, wire));
  EXPECT_EQ(serde::serialize(decoded), wire);
  for (const auto now : {uint64_t{0}, issued - 1, issued + 60, std::numeric_limits<uint64_t>::max()}) {
    ASSERT_OK(verifyEcScopeControl(**key, decoded, intent.clusterAuthority, intent.nodeId, intent.action, now));
  }
  const std::string bytes(reinterpret_cast<const char *>(canonical.data()), canonical.size());
  const auto start = wire.find(bytes);
  ASSERT_NE(start, std::string::npos);
  ASSERT_EQ(wire.find(bytes, start + 1), std::string::npos);
  for (size_t i = 0; i < canonical.size(); ++i) {
    SCOPED_TRACE(i);
    auto changed = wire;
    changed[start + i] ^= 1;
    EcScopeControlRequest altered;
    if (serde::deserialize(altered, changed)) {
      EXPECT_FALSE(verifyEcScopeControl(**key, altered, intent.clusterAuthority, intent.nodeId, intent.action, 0));
    }
  }
  auto other = testKey(directory.path(), 1);
  ASSERT_OK(other);
  EXPECT_FALSE(verifyEcScopeControl(**other, decoded, intent.clusterAuthority, intent.nodeId, intent.action, 0));
  EXPECT_FALSE(verifyEcScopeControl(**key, decoded, intent.clusterAuthority, intent.nodeId,
                                    EcScopeControlAction::Query, 0));
  for (const auto &times : {std::pair{uint64_t{1}, uint64_t{0}}, std::pair{uint64_t{0}, uint64_t{1}},
                          std::pair{issued, issued + 60}}) {
    auto malformed = intent;
    malformed.issuedAtSeconds = times.first;
    malformed.expiresAtSeconds = times.second;
    EXPECT_FALSE(signEcScopeControl(**key, malformed, times.first));
    const auto encoded = ec_scope_control_detail::Codec::encode(malformed);
    EXPECT_FALSE(ec_scope_control_detail::Codec::decodeRequest(
        {reinterpret_cast<const char *>(encoded.data()), encoded.size()}));
  }
}

TEST(TestEcScopeControl, CertificateAckCanonicalDomainVersionAndZeroObservationTime) {
  using ec_scope_control_detail::Codec;
  EcScopeControlAckClaims claims;
  claims.version = kEcScopeControlCertificateVersion;
  for (size_t i = 0; i != 32; ++i) {
    claims.requestDigest[i] = i;
    claims.revocationDigest[i] = 32 + i;
  }
  claims.bootNonce = uuid(65);
  claims.state = EcScopeControlState::Drained;
  claims.durable = true;
  const auto canonical = Codec::encode(claims);
  ASSERT_EQ(canonical.size(), 108);
  // Independent big-endian fixture, including the distinct v2 ACK domain.
  EXPECT_EQ(hex(canonical),
            "3346534543414b320002"
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
            "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
            "4142434445464748494a4b4c4d4e4f50020100000000000000000000000000000000");
  const std::string bytes(reinterpret_cast<const char *>(canonical.data()), canonical.size());
  auto decoded = Codec::decodeAck(bytes);
  ASSERT_OK(decoded);
  EXPECT_EQ(Codec::encode(*decoded), canonical);
  for (const auto position : {size_t{7}, size_t{9}}) {
    auto mismatched = bytes;
    mismatched[position] = position == 7 ? '1' : char{1};
    EXPECT_FALSE(Codec::decodeAck(mismatched));
  }
  auto timed = bytes;
  timed.back() = 1;
  EXPECT_FALSE(Codec::decodeAck(timed));
  auto legacy = claims;
  legacy.version = kEcScopeControlVersion;
  legacy.observedAtSeconds = issued;
  const auto old = Codec::encode(legacy);
  EXPECT_EQ(hex(std::span(old).first(8)), "3346534543414b31");
  EXPECT_TRUE(Codec::decodeAck({reinterpret_cast<const char *>(old.data()), old.size()}));
}

TEST(TestEcScopeControl, ExpiryWrongKeyAndMalformedFramesFailClosed) {
  folly::test::TemporaryDirectory directory;
  auto key = testKey(directory.path());
  auto other = testKey(directory.path(), 1);
  ASSERT_OK(key);
  ASSERT_OK(other);
  auto request = signEcScopeControl(**key, claims(), issued);
  ASSERT_OK(request);
  for (auto now : {issued - 1, issued + 60}) {
    ASSERT_ERROR(verifyEcScopeControl(**key,
                                      *request,
                                      claims().clusterAuthority,
                                      claims().nodeId,
                                      EcScopeControlAction::Revoke,
                                      now),
                 StatusCode::kAuthenticationFail);
  }
  ASSERT_ERROR(verifyEcScopeControl(**other,
                                    *request,
                                    claims().clusterAuthority,
                                    claims().nodeId,
                                    EcScopeControlAction::Revoke,
                                    issued),
               StatusCode::kAuthenticationFail);
  auto tooLong = claims();
  tooLong.expiresAtSeconds = issued + 301;
  ASSERT_FALSE(signEcScopeControl(**key, tooLong, issued));
  auto bytes = ec_scope_control_detail::Codec::encode(claims());
  std::string text(reinterpret_cast<const char *>(bytes.data()), bytes.size());
  ASSERT_FALSE(ec_scope_control_detail::Codec::decodeRequest(text.substr(1)));
  text[0] ^= 1;
  ASSERT_FALSE(ec_scope_control_detail::Codec::decodeRequest(text));
  auto wire = serde::serialize(*request);
  wire.back() ^= 1;
  EcScopeControlRequest decoded;
  ASSERT_OK(serde::deserialize(decoded, wire));
  ASSERT_ERROR(verifyEcScopeControl(**key,
                                    decoded,
                                    claims().clusterAuthority,
                                    claims().nodeId,
                                    EcScopeControlAction::Revoke,
                                    issued),
               StatusCode::kAuthenticationFail);
  const auto malformed = serde::serialize(Varint64(3)) + wire.substr(1);
  ASSERT_FALSE(serde::deserialize(decoded, malformed));
}

TEST(TestEcScopeControl, EndpointSetCanonicalOrderDeduplicatesOnlyExactInstances) {
  const auto c = claims();
  EcScopeEndpoint endpoint{c.nodeId, c.chainId, c.targetId, c.engineUuid, c.targetIncarnation};
  auto single = computeEcScopeEndpointDigest(std::span(&endpoint, 1));
  ASSERT_OK(single);
  EXPECT_EQ(hex(*single), "8bdb6b1f96b8e3b51143d832ec4a7edfdbce34fd78c1180ebf8acfafd78e52db");
  std::array endpoints{endpoint, endpoint};
  ASSERT_RESULT_EQ(*single, computeEcScopeEndpointDigest(endpoints));
  endpoints[1].targetIncarnation.data[0] ^= 1;
  auto both = computeEcScopeEndpointDigest(endpoints);
  ASSERT_OK(both);
  EXPECT_NE(*both, *single);
  std::swap(endpoints[0], endpoints[1]);
  ASSERT_RESULT_EQ(*both, computeEcScopeEndpointDigest(endpoints));
  ASSERT_FALSE(computeEcScopeEndpointDigest({}));
  std::array<EcScopeEndpoint, 25> many{};
  many.fill(endpoint);
  ASSERT_FALSE(computeEcScopeEndpointDigest(many));
  endpoint.engineUuid = Uuid::zero();
  ASSERT_FALSE(computeEcScopeEndpointDigest(std::span(&endpoint, 1)));
}

TEST(TestEcScopeControl, ContradictoryAckStateCannotDecodeAsDrained) {
  EcScopeControlAckClaims value;
  value.requestDigest.fill(1);
  value.revocationDigest.fill(2);
  value.bootNonce = uuid(1);
  value.state = EcScopeControlState::Drained;
  value.durable = false;
  value.inflight = 0;
  auto encoded = ec_scope_control_detail::Codec::encode(value);
  auto decode = [&](const auto &bytes) {
    return ec_scope_control_detail::Codec::decodeAck({reinterpret_cast<const char *>(bytes.data()), bytes.size()});
  };
  ASSERT_FALSE(decode(encoded));
  value.durable = true;
  value.inflight = 1;
  ASSERT_FALSE(decode(ec_scope_control_detail::Codec::encode(value)));
  value.inflight = 0;
  ASSERT_OK(decode(ec_scope_control_detail::Codec::encode(value)));
  encoded = ec_scope_control_detail::Codec::encode(value);
  encoded[91] = 2;
  ASSERT_FALSE(decode(encoded));
}

class TestEcScopeControlExecutor : public ::testing::Test {
 protected:
  void SetUp() override {
    auto loaded = testKey(keys.path());
    ASSERT_OK(loaded);
    key = std::shared_ptr<const EcScopeControlKey>(std::move(*loaded));
    config.set_target_paths({directory.path()});
    config.set_allow_disk_without_uuid(true);
    config.set_ec_only(true);
    config.set_ec_staging_v2(true);
    targets = std::make_unique<StorageTargets>(config, map);
    ASSERT_OK(targets->load(cpu));
    CreateTargetReq create;
    create.chainId = ChainId(91);
    create.targetId = TargetId(92);
    create.onlyChunkEngine = true;
    ASSERT_OK(targets->create(create, true));
    auto found = map.getByTargetId(create.targetId);
    ASSERT_OK(found);
    target = (*found)->storageTarget;
    ASSERT_TRUE(target->usesEcStagingEngine());
    auto state = target->ecScopeState();
    ASSERT_OK(state);
    scope = state->first;
    original = claims();
    original.chainId = create.chainId;
    original.targetId = create.targetId;
    original.engineUuid = uuid(state->second.engine);
    original.targetIncarnation = uuid(state->second.incarnation);
    EcScopeEndpoint endpoint{original.nodeId,
                             original.chainId,
                             original.targetId,
                             original.engineUuid,
                             original.targetIncarnation};
    auto endpoints = computeEcScopeEndpointDigest(std::span(&endpoint, 1));
    ASSERT_OK(endpoints);
    original.endpointSetDigest = *endpoints;
    binding.target = state->second;
    std::copy(std::begin(original.object.data), std::end(original.object.data), binding.object.begin());
    binding.kind = static_cast<uint8_t>(original.scopeKind);
    std::copy(std::begin(original.scopeId.data), std::end(original.scopeId.data), binding.scope.begin());
    binding.owner_uid = original.ownerUid.toUnderType();
    std::copy(std::begin(original.clientNamespace.data),
              std::end(original.clientNamespace.data),
              binding.client_namespace.begin());
    auto created =
        EcScopeControlExecutor::create(key, original.clusterAuthority, original.nodeId, [] { return issued + 1; });
    ASSERT_OK(created);
    control = std::move(*created);
  }
  void TearDown() override {
    control.reset();
    scope.reset();
    target.reset();
    map.release().reset();
    targets.reset();
    key.reset();
  }
  Result<EcScopeControlAck> execute(const EcScopeControlRequest &request, EcScopeControlAction action) {
    return folly::coro::blockingWait(control->execute(action, request, target));
  }
  folly::test::TemporaryDirectory directory;
  folly::test::TemporaryDirectory keys;
  CPUExecutorGroup cpu{1, "EcControlTest"};
  StorageTargets::Config config;
  AtomicallyTargetMap map;
  std::unique_ptr<StorageTargets> targets;
  std::shared_ptr<StorageTarget> target;
  std::shared_ptr<EcScope> scope;
  std::shared_ptr<const EcScopeControlKey> key;
  std::unique_ptr<EcScopeControlExecutor> control;
  EcScopeControlClaims original;
  EcScopeBinding binding{};
};

TEST_F(TestEcScopeControlExecutor, RealDurableDenySignsPendingThenExactDrainedAck) {
  auto revoke = signEcScopeControl(*key, original, issued);
  ASSERT_OK(revoke);
  ASSERT_OK(scope->prepare(binding));
  {
    auto ticket = scope->tryAdmit(binding);
    ASSERT_OK(ticket);
    auto pending = execute(*revoke, EcScopeControlAction::Revoke);
    ASSERT_OK(pending);
    ASSERT_OK(verifyEcScopeControlAck(*key, *pending, *revoke));
    EXPECT_EQ(pending->claims.state, EcScopeControlState::Pending);
    EXPECT_TRUE(pending->claims.durable);
    EXPECT_EQ(pending->claims.inflight, 1);
    ASSERT_ERROR(ticket->checkExecution(), StatusCode::kTokenStale);
  }
  auto queryClaims = original;
  queryClaims.action = EcScopeControlAction::Query;
  queryClaims.nonce.data[0] ^= 1;
  auto query = signEcScopeControl(*key, queryClaims, issued);
  ASSERT_OK(query);
  auto drained = execute(*query, EcScopeControlAction::Query);
  ASSERT_OK(drained);
  ASSERT_OK(verifyEcScopeControlAck(*key, *drained, *query));
  EXPECT_EQ(drained->claims.state, EcScopeControlState::Drained);
  EXPECT_TRUE(drained->claims.durable);
  EXPECT_EQ(drained->claims.inflight, 0);
  ASSERT_FALSE(verifyEcScopeControlAck(*key, *drained, *revoke));
  auto tampered = *drained;
  tampered.claims.bootNonce.data[0] ^= 1;
  ASSERT_FALSE(verifyEcScopeControlAck(*key, tampered, *query));
  EcScopeControlAck decoded;
  auto wire = serde::serialize(*drained);
  ASSERT_OK(serde::deserialize(decoded, wire));
  ASSERT_OK(verifyEcScopeControlAck(*key, decoded, *query));
}

TEST_F(TestEcScopeControlExecutor, CertificateRevokeAndQueryNeverReadWallClockOrReleaseInflightWork) {
  std::atomic<size_t> sampled{0};
  auto opened = EcScopeControlExecutor::create(key, original.clusterAuthority, original.nodeId, [&] {
    return sampled.fetch_add(1) % 2 ? std::numeric_limits<uint64_t>::max() : uint64_t{0};
  });
  ASSERT_OK(opened);
  control = std::move(*opened);
  original.version = kEcScopeControlCertificateVersion;
  original.issuedAtSeconds = original.expiresAtSeconds = 0;
  auto revoke = signEcScopeControl(*key, original, 0);
  ASSERT_OK(revoke);
  ASSERT_OK(control->validateRequest(EcScopeControlAction::Revoke, *revoke,
                                    [&](TargetId id) { return id == original.targetId ? target : nullptr; }));
  auto queryClaims = original;
  queryClaims.action = EcScopeControlAction::Query;
  queryClaims.nonce = Uuid::random();
  auto query = signEcScopeControl(*key, queryClaims, std::numeric_limits<uint64_t>::max());
  ASSERT_OK(query);
  ASSERT_FALSE(execute(*query, EcScopeControlAction::Query));  // No persistent deny exists yet.
  ASSERT_OK(scope->prepare(binding));
  {
    auto ticket = scope->tryAdmit(binding);
    ASSERT_OK(ticket);
    auto pending = execute(*revoke, EcScopeControlAction::Revoke);
    ASSERT_OK(pending);
    ASSERT_OK(verifyEcScopeControlAck(*key, *pending, *revoke));
    EXPECT_EQ(pending->claims.version, kEcScopeControlCertificateVersion);
    EXPECT_EQ(pending->claims.observedAtSeconds, 0);
    EXPECT_EQ(pending->claims.state, EcScopeControlState::Pending);
    EXPECT_TRUE(pending->claims.durable);
    EXPECT_EQ(pending->claims.inflight, 1);
    ASSERT_ERROR(ticket->checkExecution(), StatusCode::kTokenStale);
    auto repeated = execute(*revoke, EcScopeControlAction::Revoke);
    ASSERT_OK(repeated);
    EXPECT_EQ(repeated->claims.inflight, 1);
    auto waiting = execute(*query, EcScopeControlAction::Query);
    ASSERT_OK(waiting);
    EXPECT_EQ(waiting->claims.state, EcScopeControlState::Pending);
  }
  auto drained = execute(*query, EcScopeControlAction::Query);
  ASSERT_OK(drained);
  ASSERT_OK(verifyEcScopeControlAck(*key, *drained, *query));
  EXPECT_EQ(drained->claims.version, kEcScopeControlCertificateVersion);
  EXPECT_EQ(drained->claims.observedAtSeconds, 0);
  EXPECT_EQ(drained->claims.state, EcScopeControlState::Drained);
  EXPECT_TRUE(drained->claims.durable);
  EXPECT_EQ(drained->claims.inflight, 0);
  EXPECT_FALSE(scope->tryAdmit(binding));
  EcScopeControlAck decoded;
  ASSERT_OK(serde::deserialize(decoded, serde::serialize(*drained)));
  ASSERT_OK(verifyEcScopeControlAck(*key, decoded, *query));
  for (const auto field : {0, 1}) {
    auto altered = *drained;
    if (field == 0) altered.claims.version = kEcScopeControlVersion;
    else altered.claims.observedAtSeconds = issued;
    EXPECT_FALSE(verifyEcScopeControlAck(*key, altered, *query));
  }
  auto wrong = original;
  wrong.targetIncarnation = Uuid::random();
  auto wrongInstance = signEcScopeControl(*key, wrong, 0);
  ASSERT_OK(wrongInstance);
  ASSERT_ERROR(execute(*wrongInstance, EcScopeControlAction::Revoke), StatusCode::kTokenMismatch);
  wrong = original;
  wrong.revocationId = Uuid::random();
  auto wrongRevoke = signEcScopeControl(*key, wrong, 0);
  ASSERT_OK(wrongRevoke);
  ASSERT_FALSE(execute(*wrongRevoke, EcScopeControlAction::Revoke));
  EXPECT_EQ(sampled.load(), 0);
}

TEST_F(TestEcScopeControlExecutor, MissingDenyAndWrongInstanceNeverProduceAck) {
  auto query = original;
  query.action = EcScopeControlAction::Query;
  auto signedQuery = signEcScopeControl(*key, query, issued);
  ASSERT_OK(signedQuery);
  ASSERT_FALSE(execute(*signedQuery, EcScopeControlAction::Query));
  auto wrong = original;
  wrong.engineUuid.data[0] ^= 1;
  auto signedWrong = signEcScopeControl(*key, wrong, issued);
  ASSERT_OK(signedWrong);
  ASSERT_ERROR(execute(*signedWrong, EcScopeControlAction::Revoke), StatusCode::kTokenMismatch);
  auto request = signEcScopeControl(*key, original, issued);
  ASSERT_OK(request);
  ASSERT_ERROR(execute(*request, EcScopeControlAction::Query), StatusCode::kTokenMismatch);
}

TEST_F(TestEcScopeControlExecutor, EarlyRefusalBindsSignedRequestAndCannotCloseAdmission) {
  using ec_scope_control_detail::Codec;
  auto intent = original;
  intent.issuedAtSeconds = issued + 2;  // The fixture clock stays at issued + 1.
  auto request = signEcScopeControl(*key, intent, intent.issuedAtSeconds);
  ASSERT_OK(request);
  auto targetLookup = [&](TargetId id) { return id == original.targetId ? target : nullptr; };
  auto check = [&](const EcScopeControlRequest &req) {
    return control->validateRequest(req.claims.action, req, targetLookup);
  };
  auto early = check(*request);
  ASSERT_ERROR(early, StatusCode::kAuthenticationFail);
  ASSERT_TRUE(Codec::matchesEarlyRevoke(*key, *request, early.error()));
  Status transported = Status::OK;
  ASSERT_OK(serde::deserialize(transported, serde::serialize(early.error())));
  EXPECT_TRUE(Codec::matchesEarlyRevoke(*key, *request, transported));
  auto invalidProof = std::string(transported.message());
  invalidProof.back() = invalidProof.back() == '0' ? '1' : '0';
  EXPECT_FALSE(Codec::matchesEarlyRevoke(*key, *request, Status(StatusCode::kAuthenticationFail, invalidProof)));
  EXPECT_FALSE(Codec::matchesEarlyRevoke(*key, *request, Status(StorageClientCode::kTimeout, transported.message())));
  EXPECT_FALSE(Codec::matchesEarlyRevoke(*key, *request, Status(StatusCode::kAuthenticationFail)));
  auto otherKey = testKey(keys.path(), 1);
  ASSERT_OK(otherKey);
  EXPECT_FALSE(Codec::matchesEarlyRevoke(**otherKey, *request, transported));

  auto changed = *request;
  changed.claims.nonce = Uuid::random();
  auto invalid = check(changed);
  ASSERT_ERROR(invalid, StatusCode::kAuthenticationFail);
  EXPECT_FALSE(Codec::matchesEarlyRevoke(*key, changed, invalid.error()));
  EXPECT_FALSE(Codec::matchesEarlyRevoke(*key, changed, transported));
  auto rejectsWithoutProof = [&](const char *caseName, auto changeClaims) {
    SCOPED_TRACE(caseName);
    auto claims = intent;
    changeClaims(claims);
    auto signedRequest = signEcScopeControl(*key, claims, claims.issuedAtSeconds);
    ASSERT_OK(signedRequest);
    auto rejected = check(*signedRequest);
    ASSERT_ERROR(rejected, StatusCode::kAuthenticationFail);
    EXPECT_FALSE(Codec::matchesEarlyRevoke(*key, *signedRequest, rejected.error()));
    EXPECT_FALSE(Codec::matchesEarlyRevoke(*key, *signedRequest, transported));
  };
  rejectsWithoutProof("two seconds ahead", [](auto &c) { ++c.issuedAtSeconds; });
  rejectsWithoutProof("replaced physical instance", [](auto &c) { c.targetIncarnation = Uuid::random(); });
  rejectsWithoutProof("query cannot yield a revoke proof", [](auto &c) { c.action = EcScopeControlAction::Query; });
  rejectsWithoutProof("expired", [](auto &c) { c.issuedAtSeconds = issued - 1; c.expiresAtSeconds = issued; });
  ASSERT_OK(scope->prepare(binding));
  ASSERT_OK(scope->tryAdmit(binding));  // An early refusal did not install a deny.
}

TEST_F(TestEcScopeControlExecutor, EarlyQueryRefusalRequiresExactRequestAndLoadedInstance) {
  using ec_scope_control_detail::Codec;
  auto claims = original;
  claims.action = EcScopeControlAction::Query;
  claims.issuedAtSeconds = issued + 2;
  auto query = signEcScopeControl(*key, claims, claims.issuedAtSeconds);
  ASSERT_OK(query);
  auto lookup = [&](TargetId id) { return id == original.targetId ? target : nullptr; };
  auto check = [&](const EcScopeControlRequest &req) {
    return control->validateRequest(req.claims.action, req, lookup);
  };
  auto early = check(*query);
  ASSERT_ERROR(early, StatusCode::kAuthenticationFail);
  Status transported = Status::OK;
  ASSERT_OK(serde::deserialize(transported, serde::serialize(early.error())));
  EXPECT_TRUE(Codec::matchesEarlyControl(*key, *query, transported));
  EXPECT_FALSE(Codec::matchesEarlyRevoke(*key, *query, transported));
  EXPECT_FALSE(Codec::matchesEarlyControl(*key, *query, Status(StatusCode::kAuthenticationFail)));
  EXPECT_FALSE(Codec::matchesEarlyControl(*key, *query, Status(StorageCode::kEcSealOutcomeUnknown, transported.message())));
  auto other = claims;
  other.action = EcScopeControlAction::Revoke;
  auto revoke = signEcScopeControl(*key, other, other.issuedAtSeconds);
  ASSERT_OK(revoke);
  auto rejected = check(*revoke);
  ASSERT_ERROR(rejected, StatusCode::kAuthenticationFail);
  EXPECT_TRUE(Codec::matchesEarlyRevoke(*key, *revoke, rejected.error()));
  EXPECT_FALSE(Codec::matchesEarlyControl(*key, *revoke, transported));
  EXPECT_FALSE(Codec::matchesEarlyControl(*key, *query, rejected.error()));

  auto altered = *query;
  altered.claims.nonce = Uuid::random();
  auto invalid = check(altered);
  ASSERT_ERROR(invalid, StatusCode::kAuthenticationFail);
  EXPECT_FALSE(Codec::matchesEarlyControl(*key, altered, invalid.error()));
  EXPECT_FALSE(Codec::matchesEarlyControl(*key, altered, transported));
  auto noProof = [&](auto change) {
    auto changed = claims;
    change(changed);
    auto request = signEcScopeControl(*key, changed, changed.issuedAtSeconds);
    ASSERT_OK(request);
    auto refusal = check(*request);
    ASSERT_ERROR(refusal, StatusCode::kAuthenticationFail);
    EXPECT_FALSE(Codec::matchesEarlyControl(*key, *request, refusal.error()));
  };
  noProof([](auto &c) { ++c.issuedAtSeconds; });
  noProof([](auto &c) { c.targetIncarnation = Uuid::random(); });
  noProof([](auto &c) { c.issuedAtSeconds = issued - 1; c.expiresAtSeconds = issued; });
  // The worker cannot use the pre-admission refusal path, even at the same tick.
  auto worker = execute(*query, EcScopeControlAction::Query);
  ASSERT_ERROR(worker, StatusCode::kAuthenticationFail);
  EXPECT_FALSE(Codec::matchesEarlyControl(*key, *query, worker.error()));
  ASSERT_OK(scope->prepare(binding));
  ASSERT_OK(scope->tryAdmit(binding));
}

TEST_F(TestEcScopeControlExecutor, ExpiryAfterDurableRevokeReturnsOrdinaryErrorUntilExactQuery) {
  std::atomic<unsigned> samples{0};
  auto timed = EcScopeControlExecutor::create(key, original.clusterAuthority, original.nodeId, [&] {
    // Admission and the worker's precheck see an active request. Only its
    // post-registry ACK check sees expiry.
    return samples.fetch_add(1) < 2 ? issued : original.expiresAtSeconds;
  });
  ASSERT_OK(timed);
  auto revoke = signEcScopeControl(*key, original, issued);
  ASSERT_OK(revoke);
  auto rejected = folly::coro::blockingWait((*timed)->execute(EcScopeControlAction::Revoke, *revoke, target));
  ASSERT_ERROR(rejected, StatusCode::kAuthenticationFail);
  EXPECT_EQ(samples.load(), 3u);
  EXPECT_FALSE(ec_scope_control_detail::Codec::matchesEarlyRevoke(*key, *revoke, rejected.error()));
  auto claims = original;
  claims.action = EcScopeControlAction::Query;
  claims.nonce = Uuid::random();
  auto query = signEcScopeControl(*key, claims, issued);
  ASSERT_OK(query);
  auto observation = execute(*query, EcScopeControlAction::Query);
  ASSERT_OK(observation);
  ASSERT_OK(verifyEcScopeControlAck(*key, *observation, *query));
  EXPECT_TRUE(observation->claims.durable);
  EXPECT_EQ(observation->claims.state, EcScopeControlState::Drained);
}

TEST_F(TestEcScopeControlExecutor, DifferentRevocationCannotReplaceExistingFence) {
  auto request = signEcScopeControl(*key, original, issued);
  ASSERT_OK(request);
  auto ack = execute(*request, EcScopeControlAction::Revoke);
  ASSERT_OK(ack);
  auto changed = original;
  changed.revocationId.data[0] ^= 1;
  auto second = signEcScopeControl(*key, changed, issued);
  ASSERT_OK(second);
  ASSERT_ERROR(execute(*second, EcScopeControlAction::Revoke), StatusCode::kTokenMismatch);
  changed = original;
  changed.endpointSetDigest[0] ^= 1;
  second = signEcScopeControl(*key, changed, issued);
  ASSERT_OK(second);
  ASSERT_ERROR(execute(*second, EcScopeControlAction::Revoke), StatusCode::kTokenMismatch);
}

void coldReopenQuery(uint16_t version) {
  folly::test::TemporaryDirectory directory, keys;
  auto loaded = testKey(keys.path());
  ASSERT_OK(loaded);
  auto key = std::shared_ptr<const EcScopeControlKey>(std::move(*loaded));
  StorageTargets::Config config;
  config.set_target_paths({directory.path()});
  config.set_allow_disk_without_uuid(true);
  config.set_ec_only(true);
  config.set_ec_staging_v2(true);
  CPUExecutorGroup cpu(1, "EcControlReopen");
  auto original = claims();
  original.version = version;
  if (version == kEcScopeControlCertificateVersion) original.issuedAtSeconds = original.expiresAtSeconds = 0;
  original.chainId = ChainId(91);
  original.targetId = TargetId(92);
  Uuid priorBoot = Uuid::zero();
  for (unsigned reopen = 0; reopen != 2; ++reopen) {
    AtomicallyTargetMap map;
    StorageTargets targets(config, map);
    ASSERT_OK(targets.load(cpu));
    if (reopen == 0) {
      CreateTargetReq request;
      request.chainId = original.chainId;
      request.targetId = original.targetId;
      request.onlyChunkEngine = true;
      ASSERT_OK(targets.create(request, true));
    }
    auto target = map.getByTargetId(original.targetId);
    ASSERT_OK(target);
    auto state = (*target)->storageTarget->ecScopeState();
    ASSERT_OK(state);
    if (reopen == 0) {
      original.engineUuid = uuid(state->second.engine);
      original.targetIncarnation = uuid(state->second.incarnation);
    } else {
      EXPECT_EQ(original.engineUuid, uuid(state->second.engine));
      EXPECT_EQ(original.targetIncarnation, uuid(state->second.incarnation));
      original.action = EcScopeControlAction::Query;
      original.nonce.data[0] ^= 1;
    }
    auto control = EcScopeControlExecutor::create(key, original.clusterAuthority, original.nodeId, [version] {
      if (version == kEcScopeControlCertificateVersion) throw std::logic_error("certificate sampled wall clock");
      return issued + 1;
    });
    ASSERT_OK(control);
    auto request = signEcScopeControl(*key, original, issued);
    ASSERT_OK(request);
    auto result = folly::coro::blockingWait((*control)->execute(original.action, *request, (*target)->storageTarget));
    ASSERT_OK(result);
    ASSERT_OK(verifyEcScopeControlAck(*key, *result, *request));
    EXPECT_EQ(result->claims.version, version);
    if (version == kEcScopeControlCertificateVersion) EXPECT_EQ(result->claims.observedAtSeconds, 0);
    EXPECT_EQ(result->claims.state, EcScopeControlState::Drained);
    if (reopen) EXPECT_NE(result->claims.bootNonce, priorBoot);
    priorBoot = result->claims.bootNonce;
    control->reset();
    // No ticket or scope handle crosses the physical close/reopen boundary.
  }
}

TEST(TestEcScopeControl, ColdReopenQueryConfirmsSamePersistentDeny) {
  coldReopenQuery(kEcScopeControlVersion);
}

TEST(TestEcScopeControl, CertificateColdReopenQueryConfirmsSamePersistentDeny) {
  coldReopenQuery(kEcScopeControlCertificateVersion);
}

TEST(TestEcScopeControl, LegacyTargetCannotIssueDrainedEvenIfLocalScopeWasInitialized) {
  folly::test::TemporaryDirectory directory, keys;
  auto loaded = testKey(keys.path());
  ASSERT_OK(loaded);
  auto key = std::shared_ptr<const EcScopeControlKey>(std::move(*loaded));
  StorageTargets::Config config;
  config.set_target_paths({directory.path()});
  config.set_allow_disk_without_uuid(true);
  config.set_ec_only(true);
  CPUExecutorGroup cpu(1, "EcControlLegacy");
  AtomicallyTargetMap map;
  StorageTargets targets(config, map);
  ASSERT_OK(targets.load(cpu));
  CreateTargetReq create;
  create.chainId = ChainId(91);
  create.targetId = TargetId(92);
  create.onlyChunkEngine = true;
  ASSERT_OK(targets.create(create, true));
  auto target = map.getByTargetId(create.targetId);
  ASSERT_OK(target);
  ASSERT_OK((*target)->storageTarget->initializeEcScope(StorageTarget::EcScopeOpenMode::RegisterNew));
  auto state = (*target)->storageTarget->ecScopeState();
  ASSERT_OK(state);
  auto original = claims();
  original.chainId = create.chainId;
  original.targetId = create.targetId;
  original.engineUuid = uuid(state->second.engine);
  original.targetIncarnation = uuid(state->second.incarnation);
  auto request = signEcScopeControl(*key, original, issued);
  ASSERT_OK(request);
  auto control =
      EcScopeControlExecutor::create(key, original.clusterAuthority, original.nodeId, [] { return issued + 1; });
  ASSERT_OK(control);
  ASSERT_ERROR(folly::coro::blockingWait((*control)->execute(original.action, *request, (*target)->storageTarget)),
               StorageCode::kTargetStateInvalid);
}

thread_local bool controlTestCaller = false;
thread_local std::promise<void> *controlWaitInjection = nullptr;
void throwControlAwaitBadAlloc() {
  controlWaitInjection->set_value();
  throw std::bad_alloc();
}
void throwControlAwaitError() {
  controlWaitInjection->set_value();
  throw std::runtime_error("test await construction");
}

TEST_F(TestEcScopeControlExecutor, PostEnqueueExceptionRetainsBorrowAndUnknownUntilRealRevokeCompletes) {
  using namespace std::chrono_literals;
  for (bool badAlloc : {true, false}) {
    auto intent = original;
    intent.scopeId.data[0] ^= badAlloc ? 3 : 7;
    auto request = signEcScopeControl(*key, intent, issued);
    ASSERT_OK(request);
    std::promise<void> entered, resume, injected;
    auto resumed = resume.get_future().share();
    std::atomic<bool> blocked{false};
    auto isolated = EcScopeControlExecutor::create(key, intent.clusterAuthority, intent.nodeId, [&] {
      if (!controlTestCaller && !blocked.exchange(true)) {
        entered.set_value();
        resumed.wait();
      }
      return issued + 1;
    });
    ASSERT_OK(isolated);
    auto pending = std::async(std::launch::async, [&] {
      controlTestCaller = true;
      controlWaitInjection = &injected;
      SCOPE_EXIT { controlWaitInjection = nullptr; };
      return folly::coro::blockingWait(
          EcControlExecutorTestAccess::execute(**isolated,
                                               EcScopeControlAction::Revoke,
                                               *request,
                                               target,
                                               badAlloc ? throwControlAwaitBadAlloc : throwControlAwaitError));
    });
    auto unblock = folly::makeGuard([&] { resume.set_value(); });
    ASSERT_EQ(entered.get_future().wait_for(5s), std::future_status::ready);
    ASSERT_EQ(injected.get_future().wait_for(5s), std::future_status::ready);
    EXPECT_EQ(pending.wait_for(20ms), std::future_status::timeout);
    std::promise<void> stopStarted;
    auto stopper = std::async(std::launch::async, [&] {
      stopStarted.set_value();
      (*isolated)->stopAndJoin();
    });
    stopStarted.get_future().wait();
    EXPECT_EQ(stopper.wait_for(20ms), std::future_status::timeout);
    resume.set_value();
    unblock.dismiss();
    auto result = pending.get();
    ASSERT_FALSE(result);
    EXPECT_EQ(result.error().code(), StorageCode::kEcSealOutcomeUnknown);
    stopper.get();
    // Observe the actual durable deny through a normal separately-owned query;
    // the failed await must not be mistaken for "Revoke never executed".
    intent.action = EcScopeControlAction::Query;
    intent.nonce.data[0] ^= 1;
    auto query = signEcScopeControl(*key, intent, issued);
    ASSERT_OK(query);
    auto ack = execute(*query, EcScopeControlAction::Query);
    ASSERT_OK(ack);
    ASSERT_OK(verifyEcScopeControlAck(*key, *ack, *query));
    EXPECT_EQ(ack->claims.state, EcScopeControlState::Drained);
    EXPECT_TRUE(ack->claims.durable);
  }
}

TEST_F(TestEcScopeControlExecutor, WorkerReentryIsRejectedBeforeQueueBorrow) {
  auto request = signEcScopeControl(*key, original, issued);
  ASSERT_OK(request);
  const auto caller = std::this_thread::get_id();
  EcScopeControlExecutor *raw = nullptr;
  std::atomic<bool> rejected{false};
  auto isolated = EcScopeControlExecutor::create(key, original.clusterAuthority, original.nodeId, [&] {
    if (std::this_thread::get_id() != caller) {
      auto nested = folly::coro::blockingWait(raw->execute(EcScopeControlAction::Revoke, *request, target));
      rejected = !nested && nested.error().code() == StatusCode::kInvalidArg;
    }
    return issued + 1;
  });
  ASSERT_OK(isolated);
  raw = isolated->get();
  auto ack = folly::coro::blockingWait((*isolated)->execute(EcScopeControlAction::Revoke, *request, target));
  ASSERT_OK(ack);
  ASSERT_OK(verifyEcScopeControlAck(*key, *ack, *request));
  EXPECT_TRUE(rejected);
}
}  // namespace
}  // namespace hf3fs::storage
