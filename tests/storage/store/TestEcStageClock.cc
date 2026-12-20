#include <algorithm>
#include <functional>
#include <limits>
#include <openssl/hmac.h>
#include <stdexcept>
#include <type_traits>
#include <vector>

#include "fbs/storage/EcAuthorizedV2.h"
#include "fbs/storage/EcGcControl.h"
#include "fbs/storage/EcScopeControl.h"
#include "storage/ec_scope/EcReadAuthorizationRuntime.h"
#include "tests/GtestHelpers.h"

namespace hf3fs::storage {
namespace {
using ClockCodec = ec_stage_clock_detail::Codec;
constexpr std::array kRights{EcGrantRightV2::ReadBlock, EcGrantRightV2::Begin, EcGrantRightV2::Append,
                             EcGrantRightV2::Query, EcGrantRightV2::Reconcile, EcGrantRightV2::Seal};

Uuid uuid(uint8_t start) {
  Uuid value;
  for (size_t i = 0; i < 16; ++i) value.data[i] = start + i;
  return value;
}
std::array<uint8_t, 32> keyBytes() {
  std::array<uint8_t, 32> value{};
  for (size_t i = 0; i < value.size(); ++i) value[i] = i;
  return value;
}
template <size_t N>
std::string bytes(const std::array<uint8_t, N> &value) {
  return {reinterpret_cast<const char *>(value.data()), value.size()};
}
std::string hex(std::string_view value) {
  constexpr char digits[] = "0123456789abcdef";
  std::string out;
  for (uint8_t byte : value) {
    out.push_back(digits[byte >> 4]);
    out.push_back(digits[byte & 15]);
  }
  return out;
}
// Independent field-offset construction, without a production encoder or
// native struct layout. The public wire contract uses big-endian integers.
void integer(std::string &out, size_t offset, uint64_t value, size_t width) {
  for (size_t i = 0; i < width; ++i) out.at(offset + i) = char(value >> (8 * (width - i - 1)));
}
void putUuid(std::string &out, size_t offset, const Uuid &value) {
  out.replace(offset, 16, reinterpret_cast<const char *>(value.data), 16);
}
EcSha256 referenceMac(std::string_view message) {
  const auto key = keyBytes();
  EcSha256 result{};
  unsigned int length = 0;
  const auto *written = HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()),
                             reinterpret_cast<const unsigned char *>(message.data()), message.size(),
                             result.data(), &length);
  EXPECT_NE(written, nullptr);
  EXPECT_EQ(length, result.size());
  return result;
}
std::string referenceClaims(const EcGrantClaimsV2 &c) {
  std::string out(272, '\0');
  out.replace(0, 8, std::string_view("3FSECG\0\3", 8));
  integer(out, 8, 3, 2);
  integer(out, 10, c.identity.version, 2);
  putUuid(out, 12, c.identity.object);
  integer(out, 28, c.identity.stripe, 8);
  integer(out, 36, c.identity.generation, 8);
  integer(out, 44, c.identity.shard, 2);
  putUuid(out, 46, c.identity.allocation);
  putUuid(out, 62, c.fragmentOperationId);
  integer(out, 78, c.chainId.toUnderType(), 4);
  integer(out, 82, c.targetId.toUnderType(), 8);
  integer(out, 90, c.nodeId.toUnderType(), 4);
  integer(out, 94, c.expectedLength, 4);
  integer(out, 98, c.expectedCrc32c, 4);
  putUuid(out, 102, c.engineUuid);
  putUuid(out, 118, c.targetIncarnation);
  out.replace(134, 32, bytes(c.integrityDigest));
  integer(out, 166, c.rights, 2);
  putUuid(out, 168, c.grantId);
  integer(out, 184, c.ownerUid.toUnderType(), 4);
  putUuid(out, 188, c.clientNamespace);
  putUuid(out, 204, c.scopeObject);
  integer(out, 220, static_cast<uint8_t>(c.scopeKind), 1);
  putUuid(out, 221, c.scopeId);
  putUuid(out, 237, c.receiver.runtime);
  integer(out, 253, c.receiver.issuedBootMicros, 8);
  integer(out, 261, c.receiver.expiresBootMicros, 8);
  return out;  // Offsets 269..271 remain reserved zeros.
}
struct Envelope {
  SERDE_STRUCT_FIELD(sample, EcStageClockSample{});
  SERDE_STRUCT_FIELD(grant, EcCapabilityV2{});
};

class TestEcStageClock : public ::testing::Test {
 protected:
  void SetUp() override {
    binding.engineUuid = uuid(131);
    binding.targetIncarnation = uuid(151);
    binding.identity.object = uuid(1);
    binding.identity.stripe = 0x0102030405060708;
    binding.identity.generation = 9;
    binding.identity.shard = 10;
    binding.identity.allocation = uuid(21);
    binding.fragmentOperationId = uuid(41);
    binding.chainId = ChainId(0x01020304);
    binding.targetId = TargetId(0x1122334455667788);
    binding.nodeId = NodeId(0x10203040);
    auto descriptor = computeEcIntegrity(binding.identity, payload);
    ASSERT_OK(descriptor);
    integrity = *descriptor;
    binding.expectedLength = integrity.wholeLength;
    binding.expectedCrc32c = integrity.wholeCrc32c;
    auto digest = digestEcIntegrityV2(binding.identity, integrity);
    ASSERT_OK(digest);
    binding.integrityDigest = *digest;
    binding.ownerUid = flat::Uid(1000);
    binding.clientNamespace = uuid(81);
    binding.scopeObject = binding.identity.object;
    binding.scopeKind = EcGrantScope::WriteOperation;
    binding.scopeId = uuid(101);
    request.nodeId = binding.nodeId;
    request.nonce = uuid(171);
    request.lifetimeMicros = 100;
    local.engineUuid = binding.engineUuid;
    local.targetIncarnation = binding.targetIncarnation;
    local.vChainId = {binding.chainId, ChainVer(7)};
    local.targetId = binding.targetId;
    local.nodeId = binding.nodeId;
    access.identity = binding.identity;
    access.operationId = binding.fragmentOperationId;
    access.vChainId = local.vChainId;
    access.targetId = binding.targetId;
    access.integrity = integrity;
  }
  Result<EcCapabilityV2> grant(uint16_t rights = kEcGrantAllRightsV2) {
    CHECK_RESULT(sample, signEcStageClockSample(*key, request, window));
    CHECK_RESULT(verified, verifyEcStageClockSample(*key, sample, request));
    return signEcStageGrant(*key, verified, binding, rights, 1);
  }
  std::shared_ptr<const EcCapabilityKey> key = std::make_shared<EcCapabilityKey>(keyBytes());
  const std::string payload = std::string(65539, 'x');
  EcGrantBindingV2 binding;
  EcStageClockReq request;
  EcDataWindow window{uuid(191), 1000, 1100};
  EcIntegrityDescriptor integrity;
  EcLocalTargetV2 local;
  EcFragmentAccessV2 access;
};

TEST_F(TestEcStageClock, SampleHasIndependentFixedFrameMacAndBinaryRoundtrip) {
  static_assert(EcStageClockSample::kFrameBytes == 100);
  auto sample = signEcStageClockSample(*key, request, window);
  ASSERT_OK(sample);
  std::string expected(68, '\0');
  expected.replace(0, 8, "3FSSCW01");
  integer(expected, 8, 0x10203040, 4);
  putUuid(expected, 12, uuid(171));
  integer(expected, 28, 100, 8);
  putUuid(expected, 36, uuid(191));
  integer(expected, 52, 1000, 8);
  integer(expected, 60, 1100, 8);
  ASSERT_EQ(bytes(ClockCodec::encode(*sample)), expected + bytes(referenceMac(expected)));
  auto decoded = ClockCodec::decode(bytes(ClockCodec::encode(*sample)));
  ASSERT_OK(decoded);
  ASSERT_OK(verifyEcStageClockSample(*key, *decoded, request));
  EcStageClockSample roundtrip;
  ASSERT_OK(serde::deserialize(roundtrip, serde::serialize(*sample)));
  ASSERT_EQ(ClockCodec::encode(roundtrip), ClockCodec::encode(*sample));
}

TEST_F(TestEcStageClock, SampleBindsEveryFieldAndRequiresAnExactBoundedRequest) {
  auto sample = signEcStageClockSample(*key, request, window);
  ASSERT_OK(sample);
  const auto original = bytes(ClockCodec::encode(*sample));
  for (size_t offset = 0; offset < original.size(); ++offset) {
    SCOPED_TRACE(offset);
    auto changed = original;
    changed[offset] ^= 1;
    auto decoded = ClockCodec::decode(changed);
    if (decoded) ASSERT_FALSE(verifyEcStageClockSample(*key, *decoded, request));
  }
  for (size_t size : {size_t(0), size_t(68), size_t(99), size_t(101), size_t(304)})
    ASSERT_FALSE(ClockCodec::decode(std::string(size, '\0')));
  for (size_t change = 0; change < 3; ++change) {
    auto other = request;
    if (change == 0) other.nodeId = NodeId(9);
    if (change == 1) other.nonce = uuid(7);
    if (change == 2) ++other.lifetimeMicros;
    ASSERT_FALSE(verifyEcStageClockSample(*key, *sample, other));
  }
  for (uint64_t lifetime : {uint64_t(0), kEcStageClockMaxMicros + 1}) {
    auto other = request;
    other.lifetimeMicros = lifetime;
    ASSERT_FALSE(validateEcStageClockRequest(other));
  }
  auto invalid = request;
  invalid.nonce = Uuid::zero();
  ASSERT_FALSE(validateEcStageClockRequest(invalid));
  invalid = request;
  invalid.nodeId = NodeId{};
  ASSERT_FALSE(validateEcStageClockRequest(invalid));
  for (const auto &invalidWindow : {EcDataWindow{Uuid::zero(), 1000, 1100},
                                    EcDataWindow{window.runtime, 1000, 1000},
                                    EcDataWindow{window.runtime, 1000, 1101}})
    ASSERT_FALSE(signEcStageClockSample(*key, request, invalidWindow));
}

TEST_F(TestEcStageClock, ReceiverGrantHasIndependent272ByteFieldsAndMac) {
  static_assert(kEcGrantCanonicalBytesV2 == 256 && kEcReceiverGrantBytes == 272);
  auto issued = grant();
  ASSERT_OK(issued);
  ASSERT_EQ(issued->claims.version, 3);
  ASSERT_EQ(issued->claims.issuedAtSeconds, 0u);
  ASSERT_EQ(issued->claims.expiresAtSeconds, 0u);
  ASSERT_EQ(issued->claims.receiver, window);
  const auto expected = referenceClaims(issued->claims);
  ASSERT_EQ(bytes(ec_authorization_v2_detail::encodeReceiverClaims(issued->claims)), expected);
  const auto wire = serde::serialize(*issued);
  ASSERT_EQ(wire.size(), 308u);  // Two-field Serde envelope plus 272 + 32 bytes.
  ASSERT_EQ(wire.substr(wire.size() - 32), bytes(referenceMac(expected)));
  EcCapabilityV2 decoded;
  ASSERT_OK(serde::deserialize(decoded, wire));
  ASSERT_EQ(serde::serialize(decoded), wire);
  ASSERT_OK(verifyEcGrantV2(*key, decoded, binding, EcGrantRightV2::Begin,
                           EcGrantTime::receiver(window.runtime, 1000)));
  for (size_t offset : {size_t(7), size_t(9), size_t(269), size_t(270), size_t(271)}) {
    auto bad = expected;
    bad[offset] ^= 1;
    ASSERT_FALSE(ec_authorization_v2_detail::decodeClaims(bad));
  }
  for (size_t length : {size_t(255), size_t(257), size_t(271), size_t(273)})
    ASSERT_FALSE(ec_authorization_v2_detail::decodeClaims(std::string(length, '\0')));
  auto mixed = issued->claims;
  mixed.issuedAtSeconds = 1;
  ASSERT_FALSE(ecValidDataGrantTime(mixed));
  ASSERT_FALSE(ec_authorization_v2_detail::decodeClaims(bytes(ec_authorization_v2_detail::encodeReceiverClaims(mixed))));
}

TEST_F(TestEcStageClock, ClockDomainsNeverFallbackAndReapprovalCannotExtendTheWindow) {
  auto sample = signEcStageClockSample(*key, request, window);
  ASSERT_OK(sample);
  auto verifiedSample = verifyEcStageClockSample(*key, *sample, request);
  ASSERT_OK(verifiedSample);
  auto issued = signEcStageGrant(*key, *verifiedSample, binding, kEcGrantAllRightsV2, 1);
  ASSERT_OK(issued);
  auto repeated = signEcStageGrant(*key, *verifiedSample, binding, kEcGrantAllRightsV2, 3600);
  ASSERT_OK(repeated);
  ASSERT_EQ(repeated->claims.receiver, issued->claims.receiver);
  ASSERT_ERROR(verifyEcGrantV2(*key, *issued, binding, EcGrantRightV2::Begin, uint64_t(1000)),
               StatusCode::kAuthenticationFail);
  for (const auto &time : {EcGrantTime::receiver(Uuid::zero(), 1000), EcGrantTime::receiver(uuid(7), 1000),
                            EcGrantTime::receiver(window.runtime, 999), EcGrantTime::receiver(window.runtime, 1100)})
    ASSERT_ERROR(verifyEcGrantV2(*key, *repeated, binding, EcGrantRightV2::Begin, time), StatusCode::kAuthenticationFail);
  ASSERT_OK(verifyEcGrantV2(*key, *repeated, binding, EcGrantRightV2::Begin,
                           EcGrantTime::receiver(window.runtime, 1099)));
  ASSERT_FALSE(signEcGrantV2(*key, issued->claims, 1000));
  auto legacy = issued->claims;
  legacy.version = 2;
  legacy.receiver = {};
  legacy.issuedAtSeconds = 1000;
  legacy.expiresAtSeconds = 1100;
  auto old = signEcGrantV2(*key, legacy, 1000);
  ASSERT_OK(old);
  ASSERT_EQ(serde::serialize(*old).size(), 292u);
  ASSERT_OK(verifyEcGrantV2(*key, *old, binding, EcGrantRightV2::Begin, uint64_t(1000)));
  ASSERT_ERROR(verifyEcGrantV2(*key, *old, binding, EcGrantRightV2::Begin,
                              EcGrantTime::receiver(window.runtime, 1000)), StatusCode::kAuthenticationFail);
  legacy.receiver = window;
  ASSERT_FALSE(signEcGrantV2(*key, legacy, 1000));
}

TEST_F(TestEcStageClock, AllSixRightsAreExactAndTheClockSampleCannotIssueAReadPin) {
  for (auto allowed : kRights) {
    auto issued = grant(static_cast<uint16_t>(allowed));
    ASSERT_OK(issued);
    for (auto required : kRights) {
      SCOPED_TRACE(static_cast<uint16_t>(allowed));
      SCOPED_TRACE(static_cast<uint16_t>(required));
      auto checked = verifyEcGrantV2(*key, *issued, binding, required, EcGrantTime::receiver(window.runtime, 1000));
      ASSERT_EQ(bool(checked), allowed == required);
    }
  }
  ASSERT_FALSE(grant(0));
  ASSERT_FALSE(grant(64));
  auto sample = signEcStageClockSample(*key, request, window);
  ASSERT_OK(sample);
  auto checked = verifyEcStageClockSample(*key, *sample, request);
  ASSERT_OK(checked);
  auto pin = binding;
  pin.scopeKind = EcGrantScope::ReadPin;
  ASSERT_ERROR(signEcStageGrant(*key, *checked, pin, static_cast<uint16_t>(EcGrantRightV2::ReadBlock), 1),
               StatusCode::kAuthenticationFail);
  auto wrongNode = binding;
  wrongNode.nodeId = NodeId(7);
  ASSERT_ERROR(signEcStageGrant(*key, *checked, wrongNode, 1, 1), StatusCode::kAuthenticationFail);
}

TEST_F(TestEcStageClock, ReceiverGrantKeepsIdentityOwnerNamespaceAndScopeBindings) {
  auto issued = grant();
  ASSERT_OK(issued);
  const std::vector<std::function<void(EcGrantBindingV2 &)>> changes{
      [](auto &b) { b.engineUuid = uuid(3); }, [](auto &b) { b.targetIncarnation = uuid(3); },
      [](auto &b) { b.identity.allocation = uuid(3); }, [](auto &b) { ++b.identity.generation; },
      [](auto &b) { ++b.identity.stripe; }, [](auto &b) { b.identity.shard = 4; },
      [](auto &b) { b.fragmentOperationId = uuid(3); }, [](auto &b) { b.nodeId = NodeId(3); },
      [](auto &b) { b.targetId = TargetId(3); }, [](auto &b) { b.chainId = ChainId(3); },
      [](auto &b) { ++b.expectedLength; }, [](auto &b) { ++b.expectedCrc32c; },
      [](auto &b) { b.integrityDigest[0] ^= 1; }, [](auto &b) { b.ownerUid = flat::Uid(3); },
      [](auto &b) { b.clientNamespace = uuid(3); }, [](auto &b) { b.scopeId = uuid(3); },
      [](auto &b) { b.identity.object = b.scopeObject = uuid(3); }};
  for (size_t i = 0; i < changes.size(); ++i) {
    SCOPED_TRACE(i);
    auto wrong = binding;
    changes[i](wrong);
    ASSERT_ERROR(verifyEcGrantV2(*key, *issued, wrong, EcGrantRightV2::Begin,
                                EcGrantTime::receiver(window.runtime, 1000)), StatusCode::kAuthenticationFail);
  }
  const auto canonical = referenceClaims(issued->claims);
  const auto mac = serde::serialize(*issued).substr(serde::serialize(*issued).size() - 32);
  for (size_t i = 0; i < canonical.size() + mac.size(); ++i) {
    SCOPED_TRACE(i);
    auto changed = canonical + mac;
    changed[i] ^= 1;
    const auto wire = serde::serialize(Varint64(2)) + serde::serialize(std::string_view(changed).substr(0, 272)) +
                      serde::serialize(std::string_view(changed).substr(272));
    EcCapabilityV2 decoded;
    if (serde::deserialize(decoded, wire))
      ASSERT_FALSE(verifyEcGrantV2(*key, decoded, binding, EcGrantRightV2::Begin,
                                  EcGrantTime::receiver(window.runtime, 1000)));
  }
}

TEST_F(TestEcStageClock, AllSixRequestOverloadsAndPlacementRechecksUseReceiverTime) {
  auto issued = grant();
  ASSERT_OK(issued);
  EcReadBlockV2Req read;
  EcBeginStageV2Req begin;
  EcAppendStageV2Req append;
  EcQueryStageV2Req query;
  EcReconcileStageV2Req reconcile;
  EcSealStageV2Req seal;
  const auto prepare = [&](auto &r) { r.request = access; r.grant = *issued; };
  prepare(read); prepare(begin); prepare(append); prepare(query); prepare(reconcile); prepare(seal);
  append.payload.data = payload.substr(0, kEcIntegrityBlockBytes);
  const auto check = [&](const auto &r) {
    auto verified = verifyEcRequestV2(*key, r, local, EcGrantTime::receiver(window.runtime, 1000));
    ASSERT_OK(verified);
    ASSERT_OK(recheckEcPlacementV2(*verified, access.vChainId, local, EcGrantTime::receiver(window.runtime, 1099)));
    ASSERT_ERROR(verifyEcRequestV2(*key, r, local, uint64_t(1000)), StatusCode::kAuthenticationFail);
    ASSERT_ERROR(recheckEcPlacementV2(*verified, access.vChainId, local, uint64_t(1000)), StatusCode::kAuthenticationFail);
    ASSERT_ERROR(recheckEcPlacementV2(*verified, access.vChainId, local, EcGrantTime::receiver(window.runtime, 1100)),
                 StatusCode::kAuthenticationFail);
    auto moved = local;
    moved.targetIncarnation = uuid(3);
    ASSERT_ERROR(recheckEcPlacementV2(*verified, access.vChainId, moved, EcGrantTime::receiver(window.runtime, 1000)),
                 StatusCode::kAuthenticationFail);
    moved = local;
    ++moved.vChainId.chainVer;
    ASSERT_ERROR(recheckEcPlacementV2(*verified, access.vChainId, moved, EcGrantTime::receiver(window.runtime, 1000)),
                 StorageClientCode::kRoutingVersionMismatch);
  };
  check(read); check(begin); check(append); check(query); check(reconcile); check(seal);
}

TEST_F(TestEcStageClock, DifferentRoleKeysAndRecycledKeyStorageCannotApproveTheSample) {
  static_assert(!std::is_invocable_v<decltype(&signEcStageClockSample), const EcScopeControlKey &,
                                     const EcStageClockReq &, const EcDataWindow &>);
  static_assert(!std::is_invocable_v<decltype(&signEcStageClockSample), const EcGcKey &,
                                     const EcStageClockReq &, const EcDataWindow &>);
  auto otherBytes = keyBytes();
  otherBytes[0] ^= 1;
  EcCapabilityKey other(otherBytes);
  auto sample = signEcStageClockSample(*key, request, window);
  ASSERT_OK(sample);
  ASSERT_ERROR(verifyEcStageClockSample(other, *sample, request), StatusCode::kAuthenticationFail);
  auto checked = verifyEcStageClockSample(*key, *sample, request);
  ASSERT_OK(checked);
  ASSERT_ERROR(signEcStageGrant(other, *checked, binding, 2, 1), StatusCode::kAuthenticationFail);
  auto issued = grant();
  ASSERT_OK(issued);
  ASSERT_ERROR(verifyEcGrantV2(other, *issued, binding, EcGrantRightV2::Begin,
                              EcGrantTime::receiver(window.runtime, 1000)), StatusCode::kAuthenticationFail);
  std::optional<EcCapabilityKey> reused;
  reused.emplace(keyBytes());
  const auto *address = &*reused;
  sample = signEcStageClockSample(*reused, request, window);
  ASSERT_OK(sample);
  auto retained = verifyEcStageClockSample(*reused, *sample, request);
  ASSERT_OK(retained);
  reused.reset();
  reused.emplace(otherBytes);
  ASSERT_EQ(&*reused, address);
  ASSERT_ERROR(signEcStageGrant(*reused, *retained, binding, 2, 1), StatusCode::kAuthenticationFail);
}

TEST_F(TestEcStageClock, RuntimeClampsTheWindowAndReservesTheLastFractionalTick) {
  uint64_t now = 1000;
  auto runtime = EcReadAuthorizationRuntime::create(key, binding.nodeId, 100, [&]() { return now; });
  ASSERT_OK(runtime);
  request.lifetimeMicros = 200;
  auto sample = (*runtime)->sampleStageClock(request);
  ASSERT_OK(sample);
  ASSERT_EQ(sample->window.issuedBootMicros, 1000u);
  ASSERT_EQ(sample->window.expiresBootMicros, 1100u);
  auto clock = verifyEcStageClockSample(*key, *sample, request);
  ASSERT_OK(clock);
  auto issued = signEcStageGrant(*key, *clock, binding, 2, 1);
  ASSERT_OK(issued);
  auto time = (*runtime)->sampleGrantTime();
  ASSERT_OK(time);
  auto verified = verifyEcGrantV2(*key, *issued, binding, EcGrantRightV2::Begin, *time);
  ASSERT_OK(verified);
  ASSERT_RESULT_EQ(99u, (*runtime)->remainingMicros(*verified));
  now = 1099;
  ASSERT_RESULT_EQ(0u, (*runtime)->remainingMicros(*verified));
  ASSERT_OK((*runtime)->recheck(*verified));
  now = 1100;
  ASSERT_ERROR((*runtime)->remainingMicros(*verified), StatusCode::kAuthenticationFail);
  auto repeated = signEcStageGrant(*key, *clock, binding, 2, 3600);
  ASSERT_OK(repeated);
  ASSERT_EQ(repeated->claims.receiver, issued->claims.receiver);
  time = (*runtime)->sampleGrantTime();
  ASSERT_OK(time);
  ASSERT_ERROR(verifyEcGrantV2(*key, *repeated, binding, EcGrantRightV2::Begin, *time), StatusCode::kAuthenticationFail);
}

TEST_F(TestEcStageClock, StageAndReadPoliciesHaveIndependentUpperBounds) {
  const auto local = [] { return std::optional<uint64_t>{1000}; };
  for (const auto limit : {uint64_t{25}, uint64_t{80}, uint64_t{150}}) {
    auto runtime = EcReadAuthorizationRuntime::create(key, binding.nodeId, 50, local, limit);
    ASSERT_OK(runtime);
    auto sample = (*runtime)->sampleStageClock(request);
    ASSERT_OK(sample);
    EXPECT_EQ(sample->window.expiresBootMicros, 1000 + std::min(request.lifetimeMicros, limit));
    EXPECT_EQ(sample->request.lifetimeMicros, request.lifetimeMicros);
    ASSERT_OK(verifyEcStageClockSample(*key, *sample, request));
  }
  for (const auto invalid : {uint64_t{0}, kEcStageClockMaxMicros + 1}) {
    ASSERT_ERROR(EcReadAuthorizationRuntime::create(key, binding.nodeId, 50, local, invalid),
                 StatusCode::kInvalidConfig);
  }
}

TEST_F(TestEcStageClock, RestartAndStopRejectPreviouslyVerifiedStageAuthority) {
  const auto clock = []() { return std::optional<uint64_t>(1000); };
  auto first = EcReadAuthorizationRuntime::create(key, binding.nodeId, 100, clock);
  auto restarted = EcReadAuthorizationRuntime::create(key, binding.nodeId, 100, clock);
  ASSERT_OK(first);
  ASSERT_OK(restarted);
  auto sample = (*first)->sampleStageClock(request);
  ASSERT_OK(sample);
  auto checked = verifyEcStageClockSample(*key, *sample, request);
  ASSERT_OK(checked);
  auto issued = signEcStageGrant(*key, *checked, binding, 2, 1);
  ASSERT_OK(issued);
  auto verified = verifyEcGrantV2(*key, *issued, binding, EcGrantRightV2::Begin,
                                  EcGrantTime::receiver((*first)->runtime(), 1000));
  ASSERT_OK(verified);
  ASSERT_NE((*first)->runtime(), (*restarted)->runtime());
  ASSERT_ERROR((*restarted)->recheck(*verified), StatusCode::kAuthenticationFail);
  (*first)->stop();
  ASSERT_ERROR((*first)->sampleGrantTime(), StorageClientCode::kRequestCanceled);
  ASSERT_ERROR((*first)->sampleStageClock(request), StorageClientCode::kRequestCanceled);
  ASSERT_ERROR((*first)->recheck(*verified), StorageClientCode::kRequestCanceled);
}

TEST_F(TestEcStageClock, InjectedClockRollbackMissingExceptionAndOverflowPermanentlyFail) {
  for (int fault = 0; fault < 4; ++fault) {
    SCOPED_TRACE(fault);
    std::optional<uint64_t> now = 1000;
    bool throws = false;
    size_t samples = 0;
    auto runtime = EcReadAuthorizationRuntime::create(key, binding.nodeId, 100, [&]() -> std::optional<uint64_t> {
      ++samples;
      if (throws) throw std::runtime_error("injected BOOTTIME failure");
      return now;
    });
    ASSERT_OK(runtime);
    ASSERT_OK((*runtime)->sampleStageClock(request));
    if (fault == 0) now = 999;
    if (fault == 1) now.reset();
    if (fault == 2) throws = true;
    if (fault == 3) now = std::numeric_limits<uint64_t>::max() - 99;
    ASSERT_ERROR((*runtime)->sampleStageClock(request), StorageCode::kEcReadClockInvalid);
    now = 2000;
    throws = false;
    const auto before = samples;
    ASSERT_ERROR((*runtime)->sampleGrantTime(), StorageCode::kEcReadClockInvalid);
    ASSERT_ERROR((*runtime)->sampleStageClock(request), StorageCode::kEcReadClockInvalid);
    ASSERT_EQ(samples, before);  // Recovery of the provider cannot clear the failure latch.
  }
}

TEST_F(TestEcStageClock, SampleDeliveryRechecksTheSameDeadlineAndTextRedactsBothMacs) {
  size_t calls = 0;
  auto runtime = EcReadAuthorizationRuntime::create(key, binding.nodeId, 100, [&]() -> std::optional<uint64_t> {
    return ++calls < 3 ? 1000 : 1100;
  });
  ASSERT_OK(runtime);
  ASSERT_ERROR((*runtime)->sampleStageClock(request), StorageCode::kEcReadReceiverExpired);
  auto sample = signEcStageClockSample(*key, request, window);
  auto issued = grant();
  ASSERT_OK(sample);
  ASSERT_OK(issued);
  Envelope envelope;
  envelope.sample = *sample;
  envelope.grant = *issued;
  const auto json = serde::toJsonString(envelope);
  const auto toml = serde::toTomlString(envelope);
  const auto formatted = fmt::format("{} {}", *sample, *issued);
  const auto sampleMac = bytes(ClockCodec::encode(*sample)).substr(68);
  const auto wire = serde::serialize(*issued);
  const auto grantMac = wire.substr(wire.size() - 32);
  for (const auto &text : {json, toml, formatted}) {
    ASSERT_NE(text.find("REDACTED"), std::string::npos);
    ASSERT_EQ(text.find(sampleMac), std::string::npos);
    ASSERT_EQ(text.find(hex(sampleMac)), std::string::npos);
    ASSERT_EQ(text.find(grantMac), std::string::npos);
    ASSERT_EQ(text.find(hex(grantMac)), std::string::npos);
  }
  ASSERT_ERROR(serde::fromJsonString(envelope, json), StatusCode::kInvalidFormat);
  ASSERT_ERROR(serde::fromTomlString(envelope, toml), StatusCode::kInvalidFormat);
}

TEST_F(TestEcStageClock, FileSourceReadIssuerPreservesExactRightsAndFixedReceiverWire) {
  auto source = binding;
  source.scopeKind = EcGrantScope::ReadPin;
  source.scopeId = uuid(121);
  const auto pin = source.scopeId;
  auto sample = signEcStageClockSample(*key, request, window);
  ASSERT_OK(sample);
  auto clock = verifyEcStageClockSample(*key, *sample, request);
  ASSERT_OK(clock);
  auto issued = signEcFileSourceReadGrant(*key, *clock, source, pin, 1);
  ASSERT_OK(issued);
  EXPECT_EQ(issued->claims.version, kEcReceiverGrantVersion);
  EXPECT_EQ(issued->claims.rights, static_cast<uint16_t>(EcGrantRightV2::ReadBlock));
  EXPECT_EQ(issued->claims.scopeKind, EcGrantScope::ReadPin);
  EXPECT_EQ(issued->claims.scopeId, pin);
  EXPECT_EQ(issued->claims.receiver, window);
  EXPECT_EQ(issued->claims.issuedAtSeconds, 0u);
  EXPECT_EQ(issued->claims.expiresAtSeconds, 0u);
  const auto expected = referenceClaims(issued->claims);
  EXPECT_EQ(bytes(ec_authorization_v2_detail::encodeReceiverClaims(issued->claims)), expected);
  const auto wire = serde::serialize(*issued);
  ASSERT_EQ(wire.size(), 308u);
  EXPECT_EQ(wire.substr(wire.size() - 32), bytes(referenceMac(expected)));
  EcCapabilityV2 restored;
  ASSERT_OK(serde::deserialize(restored, wire));
  EXPECT_EQ(serde::serialize(restored), wire);
  const auto at = EcGrantTime::receiver(window.runtime, window.issuedBootMicros);
  for (auto right : kRights) {
    auto verified = verifyEcGrantV2(*key, restored, source, right, at);
    EXPECT_EQ(bool(verified), right == EcGrantRightV2::ReadBlock);
  }
  EcReadBlockV2Req read{access, 0, restored};
  auto verifiedRead = verifyEcRequestV2(*key, read, local, at);
  ASSERT_OK(verifiedRead);
  ASSERT_ERROR(deriveEcStageSpecV2(*verifiedRead), StatusCode::kInvalidArg);
  ASSERT_ERROR(verifyEcRequestV2(*key, EcBeginStageV2Req{access, restored}, local, at),
               StatusCode::kAuthenticationFail);
  ASSERT_ERROR(verifyEcRequestV2(*key, EcQueryStageV2Req{access, restored}, local, at),
               StatusCode::kAuthenticationFail);
  EcAppendStageV2Req append;
  append.request = access;
  append.grant = restored;
  append.payload.data = payload.substr(0, kEcIntegrityBlockBytes);
  ASSERT_ERROR(verifyEcRequestV2(*key, append, local, at), StatusCode::kAuthenticationFail);
  // The broader stage issuer remains closed to ReadPin despite sharing the
  // internal receiver encoder and sample/key validation with this narrow API.
  ASSERT_ERROR(signEcStageGrant(*key, *clock, source, uint16_t(EcGrantRightV2::ReadBlock), 1),
               StatusCode::kAuthenticationFail);
  auto mixed = restored;
  mixed.claims.rights |= uint16_t(EcGrantRightV2::Query);
  ASSERT_ERROR(verifyEcGrantV2(*key, mixed, source, EcGrantRightV2::ReadBlock, at), StatusCode::kInvalidArg);
}

TEST_F(TestEcStageClock, FileSourceReadIssuerRejectsDifferentPinsBindingsAndSampleKeys) {
  auto source = binding;
  source.scopeKind = EcGrantScope::ReadPin;
  source.scopeId = uuid(121);
  const auto pin = source.scopeId;
  auto sample = signEcStageClockSample(*key, request, window);
  ASSERT_OK(sample);
  auto clock = verifyEcStageClockSample(*key, *sample, request);
  ASSERT_OK(clock);
  ASSERT_ERROR(signEcFileSourceReadGrant(*key, *clock, binding, pin, 1), StatusCode::kAuthenticationFail);
  ASSERT_ERROR(signEcFileSourceReadGrant(*key, *clock, source, Uuid::zero(), 1), StatusCode::kAuthenticationFail);
  ASSERT_ERROR(signEcFileSourceReadGrant(*key, *clock, source, uuid(7), 1), StatusCode::kAuthenticationFail);
  auto emptyPin = source;
  emptyPin.scopeId = Uuid::zero();
  ASSERT_ERROR(signEcFileSourceReadGrant(*key, *clock, emptyPin, Uuid::zero(), 1), StatusCode::kAuthenticationFail);
  auto wrongNode = source;
  wrongNode.nodeId = NodeId(7);
  ASSERT_ERROR(signEcFileSourceReadGrant(*key, *clock, wrongNode, pin, 1), StatusCode::kAuthenticationFail);
  auto wrongObject = source;
  wrongObject.scopeObject = uuid(7);
  ASSERT_ERROR(signEcFileSourceReadGrant(*key, *clock, wrongObject, pin, 1), StatusCode::kInvalidArg);
  EcCapabilityKey equivalentKey{keyBytes()};
  ASSERT_ERROR(signEcFileSourceReadGrant(equivalentKey, *clock, source, pin, 1), StatusCode::kAuthenticationFail);
  auto otherBytes = keyBytes();
  otherBytes[0] ^= 1;
  std::optional<EcCapabilityKey> reused;
  reused.emplace(keyBytes());
  auto firstSample = signEcStageClockSample(*reused, request, window);
  ASSERT_OK(firstSample);
  auto retained = verifyEcStageClockSample(*reused, *firstSample, request);
  ASSERT_OK(retained);
  const auto *address = &*reused;
  reused.reset();
  reused.emplace(otherBytes);
  ASSERT_EQ(&*reused, address);
  ASSERT_ERROR(signEcFileSourceReadGrant(*reused, *retained, source, pin, 1), StatusCode::kAuthenticationFail);

  auto issued = signEcFileSourceReadGrant(*key, *clock, source, pin, 1);
  ASSERT_OK(issued);
  const std::vector<std::function<void(EcGrantBindingV2 &)>> changes{
      [](auto &b) { b.scopeId = uuid(7); }, [](auto &b) { b.scopeKind = EcGrantScope::WriteOperation; },
      [](auto &b) { b.identity.object = b.scopeObject = uuid(7); }, [](auto &b) { ++b.identity.stripe; },
      [](auto &b) { ++b.identity.generation; }, [](auto &b) { b.identity.allocation = uuid(7); },
      [](auto &b) { b.fragmentOperationId = uuid(7); }, [](auto &b) { b.integrityDigest[0] ^= 1; },
      [](auto &b) { b.ownerUid = flat::Uid(7); }, [](auto &b) { b.clientNamespace = uuid(7); }};
  for (size_t i = 0; i < changes.size(); ++i) {
    SCOPED_TRACE(i);
    auto expected = source;
    changes[i](expected);
    ASSERT_ERROR(verifyEcGrantV2(*key, *issued, expected, EcGrantRightV2::ReadBlock,
                                EcGrantTime::receiver(window.runtime, window.issuedBootMicros)),
                 StatusCode::kAuthenticationFail);
  }
}

TEST_F(TestEcStageClock, FileSourceReadReissuanceCannotRenewOrChangeItsClockDomain) {
  auto source = binding;
  source.scopeKind = EcGrantScope::ReadPin;
  source.scopeId = uuid(121);
  uint64_t now = 1000;
  auto runtime = EcReadAuthorizationRuntime::create(key, binding.nodeId, 100, [&] { return now; });
  ASSERT_OK(runtime);
  auto sample = (*runtime)->sampleStageClock(request);
  ASSERT_OK(sample);
  auto clock = verifyEcStageClockSample(*key, *sample, request);
  ASSERT_OK(clock);
  auto issued = signEcFileSourceReadGrant(*key, *clock, source, source.scopeId, 1);
  ASSERT_OK(issued);
  auto sampled = (*runtime)->sampleGrantTime();
  ASSERT_OK(sampled);
  EcReadBlockV2Req read{access, 0, *issued};
  auto verified = verifyEcRequestV2(*key, read, local, *sampled);
  ASSERT_OK(verified);
  ASSERT_RESULT_EQ(99u, (*runtime)->remainingMicros(*verified));
  now = 1099;
  ASSERT_RESULT_EQ(0u, (*runtime)->remainingMicros(*verified));
  now = 1100;
  ASSERT_ERROR((*runtime)->recheck(*verified), StatusCode::kAuthenticationFail);
  // Issuance has no clock of its own: reusing a committed sample may produce
  // an already expired grant, but cannot restart or extend that sample.
  auto repeated = signEcFileSourceReadGrant(*key, *clock, source, source.scopeId, kEcGrantMaxTtlSeconds);
  ASSERT_OK(repeated);
  EXPECT_NE(repeated->claims.grantId, issued->claims.grantId);
  EXPECT_EQ(repeated->claims.receiver, issued->claims.receiver);
  for (const auto &at : {EcGrantTime(1000), EcGrantTime::receiver(uuid(7), 1000),
                         EcGrantTime::receiver(sample->window.runtime, 999),
                         EcGrantTime::receiver(sample->window.runtime, 1100)})
    ASSERT_ERROR(verifyEcGrantV2(*key, *repeated, source, EcGrantRightV2::ReadBlock, at),
                 StatusCode::kAuthenticationFail);
  ASSERT_FALSE(signEcGrantV2(*key, repeated->claims, 1000));
  for (const auto invalid : {uint64_t{0}, kEcGrantMaxTtlSeconds + 1})
    ASSERT_ERROR(signEcFileSourceReadGrant(*key, *clock, source, source.scopeId, invalid), StatusCode::kInvalidArg);

  auto longerRequest = request;
  longerRequest.lifetimeMicros = 2'000'001;
  const EcDataWindow longer{window.runtime, 1000, 2'001'001};
  auto longerSample = signEcStageClockSample(*key, longerRequest, longer);
  ASSERT_OK(longerSample);
  auto longerClock = verifyEcStageClockSample(*key, *longerSample, longerRequest);
  ASSERT_OK(longerClock);
  ASSERT_ERROR(signEcFileSourceReadGrant(*key, *longerClock, source, source.scopeId, 2), StatusCode::kInvalidArg);
  auto accepted = signEcFileSourceReadGrant(*key, *longerClock, source, source.scopeId, 3);
  ASSERT_OK(accepted);
  EXPECT_EQ(accepted->claims.receiver, longer);
}
}  // namespace
}  // namespace hf3fs::storage
