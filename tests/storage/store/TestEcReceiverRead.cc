#include <atomic>
#include <limits>
#include <stdexcept>
#include <thread>
#include <vector>

#include "fbs/storage/EcStageResultV2.h"
#include "storage/ec_scope/EcReadAuthorizationRuntime.h"
#include "storage/ec_scope/EcScopeLoadBudget.h"
#include "tests/GtestHelpers.h"

namespace hf3fs::storage {
namespace {
using Codec = ec_receiver_read_detail::Codec;
Uuid id(uint8_t first) {
  Uuid out;
  for (size_t i = 0; i < 16; ++i) out.data[i] = first + i;
  return out;
}
std::array<uint8_t, 32> keyBytes() {
  std::array<uint8_t, 32> out{};
  for (size_t i = 0; i < out.size(); ++i) out[i] = i;
  return out;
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
class TestEcReceiverRead : public ::testing::Test {
 protected:
  void SetUp() override {
    claims.identity.object = id(1);
    claims.identity.stripe = 7;
    claims.identity.generation = 9;
    claims.identity.shard = 3;
    claims.identity.allocation = id(21);
    claims.fragmentOperationId = id(41);
    claims.chainId = ChainId(12);
    claims.targetId = TargetId(34);
    claims.nodeId = NodeId(56);
    claims.expectedLength = 65536;
    claims.expectedCrc32c = 0x12345678;
    claims.engineUuid = id(61);
    claims.targetIncarnation = id(81);
    claims.integrityDigest.fill(0x91);
    claims.ownerUid = flat::Uid(1000);
    claims.clientNamespace = id(101);
    claims.scopeObject = claims.identity.object;
    claims.scopeId = id(131);
    claims.revision = 11;
    claims.descriptorDigest.fill(0xa2);
    claims.runtime = id(151);
    claims.nonce = id(171);
    claims.issuedBootMicros = 1000000;
    claims.expiresBootMicros = 1100000;
  }
  Result<EcReceiverReadCapability> approve(const EcReadReceiverChallenge &challenge) {
    CHECK_RESULT(verified, verifyEcReadReceiverChallenge(*key, challenge, claims));
    return signEcReceiverReadCapability(*key, verified);
  }
  std::shared_ptr<const EcCapabilityKey> key = std::make_shared<EcCapabilityKey>(keyBytes());
  EcReadReceiverClaims claims;
};

TEST_F(TestEcReceiverRead, IndependentCanonicalGoldenAndFixedBinaryRoundtrip) {
  // Independent Python struct/int byte encoding and standard-library HMAC
  // vector: artifacts/ec-research-152/analysis/receiver-read-golden.py.
  const auto canonical = bytes(Codec::encodeClaims(claims));
  ASSERT_EQ(hex(canonical),
            "33465352525130310001010100010102030405060708090a0b0c0d0e0f10000000000000000700000000000000090003"
            "15161718191a1b1c1d1e1f2021222324292a2b2c2d2e2f3031323334353637380000000c000000000000002200000038"
            "00010000123456783d3e3f404142434445464748494a4b4c5152535455565758595a5b5c5d5e5f60"
            "9191919191919191919191919191919191919191919191919191919191919191000003e8"
            "65666768696a6b6c6d6e6f70717273740102030405060708090a0b0c0d0e0f1001838485868788898a8b8c8d8e8f909192"
            "000000000000000ba2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2"
            "9798999a9b9c9d9e9fa0a1a2a3a4a5a6abacadaeafb0b1b2b3b4b5b6b7b8b9ba"
            "00000000000f4240000000000010c8e00000000000000000000000");
  auto challenge = signEcReadReceiverChallenge(*key, claims);
  ASSERT_OK(challenge);
  ASSERT_EQ(hex(bytes(Codec::encode(*challenge)).substr(320)),
            "6b7236f3bd4eae0eb6c4df8a2c26f45d71577e91665e6dc0ac0e5c690564317c");
  auto capability = approve(*challenge);
  ASSERT_OK(capability);
  ASSERT_EQ(hex(bytes(Codec::encode(*capability)).substr(352)),
            "c9a462d47faf914fb1ffff6c2413aa898c9544b004f6341d972acd901427dd5a");
  EcReadPinBinding binding;
  ASSERT_OK(serde::deserialize(binding, serde::serialize(static_cast<const EcReadPinBinding &>(claims))));
  ASSERT_EQ(Codec::encode(binding), Codec::encode(static_cast<const EcReadPinBinding &>(claims)));
  EcReadReceiverChallenge roundChallenge;
  ASSERT_OK(serde::deserialize(roundChallenge, serde::serialize(*challenge)));
  ASSERT_EQ(Codec::encode(roundChallenge), Codec::encode(*challenge));
  EcReceiverReadCapability roundCapability;
  ASSERT_OK(serde::deserialize(roundCapability, serde::serialize(*capability)));
  ASSERT_EQ(Codec::encode(roundCapability), Codec::encode(*capability));
  ASSERT_OK(verifyEcReceiverReadCapability(*key, roundCapability, binding, claims.runtime, 1000000));
  static_assert(kEcGrantCanonicalBytesV2 == 256);
}

TEST_F(TestEcReceiverRead, RejectsMalformedFramesAndEveryMutatedCapabilityByte) {
  auto challenge = signEcReadReceiverChallenge(*key, claims);
  ASSERT_OK(challenge);
  auto capability = approve(*challenge);
  ASSERT_OK(capability);
  const auto original = bytes(Codec::encode(*capability));
  for (size_t i = 0; i < original.size(); ++i) {
    auto changed = original;
    changed[i] ^= 1;
    auto decoded = Codec::decodeCapability(changed);
    if (decoded) ASSERT_FALSE(verifyEcReceiverReadCapability(*key, *decoded, claims, claims.runtime, 1000000)) << i;
  }
  for (size_t size : {size_t(0), size_t(256), size_t(319), size_t(351), size_t(383), size_t(385)})
    ASSERT_FALSE(Codec::decodeCapability(std::string(size, '\0')));
  auto binding = bytes(Codec::encode(static_cast<const EcReadPinBinding &>(claims)));
  binding.back() = 1;
  ASSERT_ERROR(Codec::decodeBinding(binding), StatusCode::kInvalidFormat);
  EcCapabilityV2 legacy;
  ASSERT_FALSE(serde::deserialize(legacy, serde::serialize(*capability)));
  ASSERT_FALSE(Codec::decodeChallenge(original));
}

TEST_F(TestEcReceiverRead, RejectsWrongBindingRoleKeyRuntimeAndLifetime) {
  auto challenge = signEcReadReceiverChallenge(*key, claims);
  ASSERT_OK(challenge);
  auto capability = approve(*challenge);
  ASSERT_OK(capability);
  auto other = claims;
  other.origin = EcReadOrigin::TreeRange;
  ASSERT_ERROR(validateEcReadReceiverChallengeBinding(*challenge, other), StatusCode::kTokenMismatch);
  other = claims;
  other.targetIncarnation = id(191);
  ASSERT_ERROR(verifyEcReceiverReadCapability(*key, *capability, other, claims.runtime, 1000000),
               StatusCode::kTokenMismatch);
  ASSERT_ERROR(verifyEcReceiverReadCapability(*key, *capability, claims, id(191), 1000000),
               StorageCode::kEcReadRuntimeChanged);
  ASSERT_ERROR(verifyEcReceiverReadCapability(*key, *capability, claims, claims.runtime, 999999),
               StatusCode::kAuthenticationFail);
  ASSERT_ERROR(verifyEcReceiverReadCapability(*key, *capability, claims, claims.runtime, 1100000),
               StorageCode::kEcReadReceiverExpired);
  auto wrongBytes = keyBytes();
  wrongBytes[0] ^= 1;
  EcCapabilityKey wrong(wrongBytes);
  ASSERT_ERROR(verifyEcReadReceiverChallenge(wrong, *challenge, claims), StatusCode::kAuthenticationFail);
  auto verified = verifyEcReadReceiverChallenge(*key, *challenge, claims);
  ASSERT_OK(verified);
  ASSERT_ERROR(signEcReceiverReadCapability(wrong, *verified), StatusCode::kAuthenticationFail);
  ASSERT_FALSE(signEcReadReceiverChallenge(*key, claims, 99999));
  other = claims;
  other.scopeKind = EcGrantScope::WriteOperation;
  ASSERT_FALSE(signEcReadReceiverChallenge(*key, other));
  other = claims;
  other.origin = static_cast<EcReadOrigin>(3);
  ASSERT_FALSE(signEcReadReceiverChallenge(*key, other));
}

TEST_F(TestEcReceiverRead, RetainedChallengeRequiresTheOriginalKeyBytes) {
  std::optional<EcCapabilityKey> recycled;
  recycled.emplace(keyBytes());
  const auto *address = &*recycled;
  auto challenge = signEcReadReceiverChallenge(*recycled, claims);
  ASSERT_OK(challenge);
  auto verified = verifyEcReadReceiverChallenge(*recycled, *challenge, claims);
  ASSERT_OK(verified);
  auto changed = keyBytes();
  changed[0] ^= 1;
  recycled.reset();
  recycled.emplace(changed);
  ASSERT_EQ(&*recycled, address);
  ASSERT_ERROR(signEcReceiverReadCapability(*recycled, *verified), StatusCode::kAuthenticationFail);
}

TEST_F(TestEcReceiverRead, RuntimeClampsSpanAndNeverRenewsReplay) {
  uint64_t now = 1000;
  auto runtime = EcReadAuthorizationRuntime::create(key, claims.nodeId, 100, [&]() { return now; });
  ASSERT_OK(runtime);
  auto challenge = (*runtime)->challenge(claims, 200);
  ASSERT_OK(challenge);
  ASSERT_EQ(challenge->claims.expiresBootMicros, 1100u);
  auto first = approve(*challenge);
  ASSERT_OK(first);
  now = 1050;
  auto repeated = approve(*challenge);
  ASSERT_OK(repeated);
  ASSERT_EQ(Codec::encode(*first), Codec::encode(*repeated));
  auto verified = (*runtime)->verify(*repeated, claims);
  ASSERT_OK(verified);
  auto left = (*runtime)->remainingMicros(*verified);
  ASSERT_OK(left);
  ASSERT_EQ(*left, 49u);
  now = 1100;
  ASSERT_ERROR((*runtime)->recheck(*verified), StorageCode::kEcReadReceiverExpired);
  ASSERT_ERROR((*runtime)->verify(*first, claims), StorageCode::kEcReadReceiverExpired);
}

TEST_F(TestEcReceiverRead, ExactDeadlineAndConservativeScopeWaitRounding) {
  uint64_t now = 1000;
  auto runtime = EcReadAuthorizationRuntime::create(key, claims.nodeId, 10000, [&]() { return now; });
  ASSERT_OK(runtime);
  auto challenge = (*runtime)->challenge(claims, 10000);
  ASSERT_OK(challenge);
  auto capability = approve(*challenge);
  ASSERT_OK(capability);
  auto verified = (*runtime)->verify(*capability, claims);
  ASSERT_OK(verified);
  ASSERT_OK((*runtime)->recheck(*verified));  // Repeated samples within one microsecond are valid.
  const auto receivedAt = EcScopeLoadBudget::Clock::now();
  const EcScopeLoadBudget budget{250, receivedAt, std::nullopt};
  now = 9999;
  auto remaining = (*runtime)->remainingMicros(*verified);
  ASSERT_OK(remaining);
  ASSERT_EQ(*remaining, 1000u);
  ASSERT_RESULT_EQ(1u, budget.remainingReceiver(receivedAt, *remaining));
  now = 10000;
  remaining = (*runtime)->remainingMicros(*verified);
  ASSERT_OK(remaining);
  ASSERT_EQ(*remaining, 999u);
  ASSERT_RESULT_EQ(0u, budget.remainingReceiver(receivedAt, *remaining));
  now = 10999;
  remaining = (*runtime)->remainingMicros(*verified);
  ASSERT_OK(remaining);
  ASSERT_EQ(*remaining, 0u);
  ASSERT_OK((*runtime)->recheck(*verified));
  ASSERT_RESULT_EQ(0u, budget.remainingReceiver(receivedAt, *remaining));
  now = 11000;
  ASSERT_ERROR((*runtime)->recheck(*verified), StorageCode::kEcReadReceiverExpired);
}

TEST_F(TestEcReceiverRead, RuntimePoisonsClockFailureRollbackAndOverflow) {
  for (bool missing : {false, true}) {
    std::optional<uint64_t> now = 1000;
    auto runtime = EcReadAuthorizationRuntime::create(key, claims.nodeId, 100, [&]() { return now; });
    ASSERT_OK(runtime);
    auto challenge = (*runtime)->challenge(claims, 100);
    ASSERT_OK(challenge);
    now = missing ? std::nullopt : std::optional<uint64_t>(999);
    ASSERT_ERROR((*runtime)->challenge(claims, 100), StorageCode::kEcReadClockInvalid);
    now = 2000;
    ASSERT_ERROR((*runtime)->challenge(claims, 100), StorageCode::kEcReadClockInvalid);
  }
  auto overflow = EcReadAuthorizationRuntime::create(
      key, claims.nodeId, 100, []() { return std::optional<uint64_t>(std::numeric_limits<uint64_t>::max() - 10); });
  ASSERT_OK(overflow);
  ASSERT_ERROR((*overflow)->challenge(claims, 100), StorageCode::kEcReadClockInvalid);
  ASSERT_ERROR((*overflow)->challenge(claims, 1), StorageCode::kEcReadClockInvalid);
  ASSERT_ERROR(
      EcReadAuthorizationRuntime::create(
          key, claims.nodeId, 100, []() -> std::optional<uint64_t> { throw std::runtime_error("clock failure"); }),
      StorageCode::kEcReadClockInvalid);
}

TEST_F(TestEcReceiverRead, RuntimeRestartAndStopInvalidatePriorAuthority) {
  const auto clock = []() { return std::optional<uint64_t>(1000); };
  auto first = EcReadAuthorizationRuntime::create(key, claims.nodeId, 100, clock);
  auto second = EcReadAuthorizationRuntime::create(key, claims.nodeId, 100, clock);
  ASSERT_OK(first);
  ASSERT_OK(second);
  auto challenge = (*first)->challenge(claims, 100);
  ASSERT_OK(challenge);
  auto capability = approve(*challenge);
  ASSERT_OK(capability);
  ASSERT_ERROR((*second)->verify(*capability, claims), StorageCode::kEcReadRuntimeChanged);
  auto verified = (*first)->verify(*capability, claims);
  ASSERT_OK(verified);
  (*first)->stop();
  ASSERT_ERROR((*first)->recheck(*verified), StorageClientCode::kRequestCanceled);
  ASSERT_ERROR((*first)->challenge(claims, 100), StorageClientCode::kRequestCanceled);
}

TEST_F(TestEcReceiverRead, ConcurrentClockSamplingRemainsOrdered) {
  std::atomic<uint64_t> ticks{1000};
  auto runtime = EcReadAuthorizationRuntime::create(key, claims.nodeId, 100000, [&]() { return ticks.fetch_add(1); });
  ASSERT_OK(runtime);
  auto challenge = (*runtime)->challenge(claims, 100000);
  ASSERT_OK(challenge);
  auto capability = approve(*challenge);
  ASSERT_OK(capability);
  auto verified = (*runtime)->verify(*capability, claims);
  ASSERT_OK(verified);
  std::atomic<bool> failed{false};
  std::vector<std::thread> threads;
  for (size_t i = 0; i < 8; ++i) {
    threads.emplace_back([&] {
      for (size_t n = 0; n < 256; ++n)
        if (!(*runtime)->recheck(*verified)) failed.store(true);
    });
  }
  for (auto &thread : threads) thread.join();
  ASSERT_FALSE(failed.load());
}

TEST_F(TestEcReceiverRead, ValidatesReadReceiptWithoutConstructingLegacyGrant) {
  const std::string payload(65536, 'q');
  auto integrity = computeEcIntegrity(claims.identity, payload);
  ASSERT_OK(integrity);
  auto digest = digestEcIntegrityV2(claims.identity, *integrity);
  ASSERT_OK(digest);
  claims.integrityDigest = *digest;
  claims.expectedCrc32c = integrity->wholeCrc32c;
  EcFragmentAccessV2 request;
  request.identity = claims.identity;
  request.operationId = claims.fragmentOperationId;
  request.vChainId = {claims.chainId, ChainVer(7)};
  request.targetId = claims.targetId;
  request.integrity = *integrity;
  EcReadBlockResultV2 result;
  result.receipt.identity = request.identity;
  result.receipt.operationId = request.operationId;
  result.receipt.vChainId = request.vChainId;
  result.receipt.targetId = request.targetId;
  result.receipt.engineUuid = claims.engineUuid;
  result.receipt.targetIncarnation = claims.targetIncarnation;
  result.receipt.length = integrity->wholeLength;
  result.receipt.crc32c = integrity->wholeCrc32c;
  result.receipt.integrityRoot = integrity->root;
  result.payload.data = payload;
  ASSERT_OK(validateEcReceiverReadBlock(result, request, 0, claims));
  result.payload.data[0] ^= 1;
  ASSERT_FALSE(validateEcReceiverReadBlock(result, request, 0, claims));
  result.payload.data = payload;
  result.receipt.targetIncarnation = id(191);
  ASSERT_ERROR(validateEcReceiverReadBlock(result, request, 0, claims), StorageClientCode::kProtocolMismatch);
}
}  // namespace
}  // namespace hf3fs::storage
