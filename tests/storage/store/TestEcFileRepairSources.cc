#include <bit>

#include "fbs/storage/EcReadSources.h"
#include "fbs/storage/EcRmwRpc.h"
#include "fbs/storage/EcStageClock.h"
#include "tests/GtestHelpers.h"

namespace hf3fs::storage {
namespace {
using Codec = serde::SerdeMethod<EcReadSources>;
using Values = EcReadSources::Values;

Uuid uuid(uint8_t start) {
  Uuid value;
  for (size_t n = 0; n < 16; ++n) value.data[n] = start + n;
  return value;
}

// Independent container writer. Scalar grants retain their existing Serde.
std::string optionalSlots(const Values &values, uint16_t mask) {
  auto wire = serde::serialize(Varint64(12));
  for (size_t n = 0; n < values.size(); ++n) {
    const bool present = (mask & (uint16_t{1} << n)) != 0;
    wire += serde::serialize(Varint64(present ? 1 : 0));
    if (present) wire += serde::serialize(values[n]);
  }
  return wire;
}
std::string optionalFrame(std::string_view slots,
                          std::string_view marker = "3FS-EC-READ-SOURCES-1") {
  return serde::serialize(Varint64(2)) + serde::serialize(marker) + serde::serialize(slots);
}
std::string optionalWire(const Values &values, uint16_t mask,
                         std::string_view marker = "3FS-EC-READ-SOURCES-1") {
  return optionalFrame(optionalSlots(values, mask), marker);
}

struct Envelope {
  SERDE_STRUCT_FIELD(reads, EcReadSources{});
  SERDE_STRUCT_FIELD(followingField, uint64_t{0x1020304050607080});
};

class TestEcFileRepairSources : public ::testing::Test {
 protected:
  Result<Values> grants(bool receiver) {
    Values result;
    for (size_t n = 0; n < result.size(); ++n) {
      EcGrantBindingV2 binding;
      binding.engineUuid = uuid(120 + n);
      binding.targetIncarnation = uuid(140 + n);
      binding.identity.object = uuid(1);
      binding.identity.stripe = 7;
      binding.identity.generation = 9;
      binding.identity.shard = n;
      binding.identity.allocation = uuid(20 + n);
      binding.fragmentOperationId = uuid(90 + n);
      binding.chainId = ChainId(1 + n);
      binding.targetId = TargetId(100 + n);
      binding.nodeId = NodeId(200 + n);
      CHECK_RESULT(integrity, computeEcIntegrity(binding.identity, "repair-source-data"));
      binding.expectedLength = integrity.wholeLength;
      binding.expectedCrc32c = integrity.wholeCrc32c;
      CHECK_RESULT(digest, digestEcIntegrityV2(binding.identity, integrity));
      binding.integrityDigest = digest;
      binding.ownerUid = flat::Uid(42);
      binding.clientNamespace = uuid(180);
      binding.scopeObject = binding.identity.object;
      binding.scopeKind = EcGrantScope::ReadPin;
      binding.scopeId = uuid(200);
      if (receiver) {
        EcStageClockReq request;
        request.nodeId = binding.nodeId;
        request.nonce = uuid(220 + n);
        request.lifetimeMicros = 1000000;
        // Different nodes have independent BOOTTIME origins and runtimes.
        EcDataWindow window{uuid(40 + n), 1000 + n * 100, 1001000 + n * 100};
        CHECK_RESULT(sample, signEcStageClockSample(key, request, window));
        CHECK_RESULT(verified, verifyEcStageClockSample(key, sample, request));
        CHECK_RESULT(grant, signEcFileSourceReadGrant(key, verified, binding, binding.scopeId, 1));
        result[n] = grant;
      } else {
        EcGrantClaimsV2 claims;
        static_cast<EcGrantBindingV2 &>(claims) = binding;
        claims.rights = static_cast<uint16_t>(EcGrantRightV2::ReadBlock);
        claims.grantId = uuid(50 + n);
        claims.issuedAtSeconds = 100;
        claims.expiresAtSeconds = 200;
        CHECK_RESULT(grant, signEcGrantV2(key, claims, 100));
        result[n] = grant;
      }
    }
    return result;
  }

  void expectRejected(const Values &values) {
    EcReadSources invalid = values;
    EXPECT_FALSE(invalid.presentMask());
    EcReadSources decoded;
    EXPECT_FALSE(serde::deserialize(decoded, serde::serialize(invalid)));
  }

  EcCapabilityKey key{[] {
    std::array<uint8_t, 32> bytes{};
    for (size_t n = 0; n < bytes.size(); ++n) bytes[n] = n + 1;
    return bytes;
  }()};
};

TEST_F(TestEcFileRepairSources, CompleteSetsRetainTheOriginalTwelveGrantEncoding) {
  for (const bool receiver : {false, true}) {
    auto values = grants(receiver);
    ASSERT_OK(values);
    EcReadSources sources;
    sources = *values;
    ASSERT_EQ(sources.size(), 12u);
    ASSERT_RESULT_EQ(EcReadSources::kAll, sources.presentMask());
    const auto original = serde::serialize(*values);
    ASSERT_EQ(serde::serialize(sources), original);
    EcReadSources decoded;
    ASSERT_OK(serde::deserialize(decoded, original));
    ASSERT_RESULT_EQ(EcReadSources::kAll, decoded.presentMask());
    Values legacyDecoded;
    ASSERT_OK(serde::deserialize(legacyDecoded, serde::serialize(decoded)));
    for (size_t n = 0; n < values->size(); ++n)
      EXPECT_EQ(serde::serialize(legacyDecoded[n]), serde::serialize((*values)[n]));
  }
  // The original twelve-valid-grant array has not gained empty-slot support.
  Values empty;
  Values originalDecoded;
  ASSERT_FALSE(serde::deserialize(originalDecoded, serde::serialize(empty)));
  EcReadSources decoded;
  ASSERT_FALSE(serde::deserialize(decoded, serde::serialize(empty)));
  ASSERT_FALSE(decoded.presentMask());
}

TEST_F(TestEcFileRepairSources, EveryOneOrTwoMissingPositionRoundTripsWithoutReordering) {
  auto values = grants(true);
  ASSERT_OK(values);
  size_t exercised = 0;
  for (uint16_t missing = 1; missing <= EcReadSources::kAll; ++missing) {
    if (std::popcount(missing) != 1 && std::popcount(missing) != 2) continue;
    const uint16_t present = EcReadSources::kAll ^ missing;
    EcReadSources sources = *values;
    for (size_t n = 0; n < sources.size(); ++n)
      if (missing & (uint16_t{1} << n)) sources[n] = EcCapabilityV2{};
    ASSERT_RESULT_EQ(present, sources.presentMask());
    const auto wire = serde::serialize(sources);
    ASSERT_EQ(wire, optionalWire(*values, present));
    EcReadSources decoded;
    serde::In<std::string_view> in(wire);
    ASSERT_OK(serde::deserialize(decoded, in));
    ASSERT_TRUE(in.str().empty());
    ASSERT_RESULT_EQ(present, decoded.presentMask());
    for (size_t n = 0; n < sources.size(); ++n) {
      EXPECT_EQ(serde::serialize(decoded[n]), serde::serialize(sources[n]));
      if (!(present & (uint16_t{1} << n))) continue;
      const auto &grant = decoded[n];
      ASSERT_OK(verifyEcGrantV2(key, grant, grant.claims, EcGrantRightV2::ReadBlock,
                              EcGrantTime::receiver(grant.claims.receiver.runtime,
                                                    grant.claims.receiver.issuedBootMicros)));
    }
    Values oldArray;
    ASSERT_FALSE(serde::deserialize(oldArray, wire));
    Envelope envelope;
    envelope.reads = sources;
    Envelope envelopeDecoded;
    ASSERT_OK(serde::deserialize(envelopeDecoded, serde::serialize(envelope)));
    EXPECT_EQ(envelopeDecoded.followingField, envelope.followingField);
    ASSERT_RESULT_EQ(present, envelopeDecoded.reads.presentMask());
    ++exercised;
  }
  EXPECT_EQ(exercised, 78u);
}

TEST_F(TestEcFileRepairSources, RejectsWrongCountsDomainsScopesAndRights) {
  auto receiver = grants(true);
  auto legacy = grants(false);
  ASSERT_OK(receiver);
  ASSERT_OK(legacy);
  for (size_t count : {0u, 1u, 9u}) {
    auto values = *receiver;
    for (size_t n = count; n < values.size(); ++n) values[n] = {};
    expectRejected(values);
  }
  auto partialLegacy = *legacy;
  partialLegacy[11] = {};
  expectRejected(partialLegacy);
  auto mixed = *receiver;
  mixed[0] = (*legacy)[0];
  expectRejected(mixed);
  mixed[11] = {};
  expectRejected(mixed);
  auto values = *receiver;
  values[11] = {};
  const auto valid = values;
  values[0].claims.scopeKind = EcGrantScope::WriteOperation;
  expectRejected(values);
  values = valid;
  values[0].claims.rights |= static_cast<uint16_t>(EcGrantRightV2::Query);
  expectRejected(values);
  values = valid;
  values[0].claims.issuedAtSeconds = 1;
  expectRejected(values);
  values = valid;
  values[0].claims.receiver.expiresBootMicros = values[0].claims.receiver.issuedBootMicros;
  expectRejected(values);
  values = valid;
  values[0].claims.receiver.runtime = Uuid::zero();
  expectRejected(values);
  values = valid;
  values[0].claims.scopeId = Uuid::zero();
  expectRejected(values);
  auto legacyMixed = *legacy;
  legacyMixed[0].claims.receiver = (*receiver)[0].claims.receiver;
  expectRejected(legacyMixed);
}

TEST_F(TestEcFileRepairSources, EmptySlotsMustNotDiscardHiddenSignaturesOrUnencodedFields) {
  auto values = grants(true);
  ASSERT_OK(values);
  auto partial = *values;
  partial[10] = {};
  partial[11] = {};
  EcReadSources valid = partial;
  ASSERT_RESULT_EQ(uint16_t{0x03ff}, valid.presentMask());

  auto hiddenSignature = partial;
  hiddenSignature[11] = (*values)[11];
  hiddenSignature[11].claims = EcGrantClaimsV2{};
  ASSERT_NE(serde::serialize(hiddenSignature[11]), serde::serialize(EcCapabilityV2{}));
  expectRejected(hiddenSignature);

  // Legacy claims have no receiver fields. Any residual clock field sets
  // the reserved trailer to 1, making the scalar invalid even on its own.
  auto marked = ec_authorization_v2_detail::encodeClaims(EcGrantClaimsV2{});
  ASSERT_EQ(marked.back(), 0u);
  marked.back() = 1;
  EcReadSources decoded;
  for (const auto &window : {EcDataWindow{uuid(80), 0, 0},
                             EcDataWindow{Uuid::zero(), 1, 0},
                             EcDataWindow{Uuid::zero(), 0, 1}}) {
    auto mixed = partial;
    mixed[11].claims.receiver = window;
    ASSERT_EQ(ec_authorization_v2_detail::encodeClaims(mixed[11].claims), marked);
    const auto wire = serde::serialize(mixed[11]);
    ASSERT_NE(wire, serde::serialize(EcCapabilityV2{}));
    EcCapabilityV2 scalar;
    ASSERT_ERROR(serde::deserialize(scalar, wire), StatusCode::kInvalidFormat);
    expectRejected(mixed);
    ASSERT_ERROR(serde::deserialize(decoded, optionalWire(mixed, 0x0bff)), StatusCode::kInvalidFormat);
  }
  auto nondefault = partial;
  nondefault[11].claims.ownerUid = flat::Uid(1);
  expectRejected(nondefault);

  // A present scalar default is invalid, even though an absent slot is valid.
  ASSERT_FALSE(serde::deserialize(decoded, optionalWire(partial, 0x07ff)));
  // Wire-level decoding must also preserve and reject the residual signature.
  ASSERT_FALSE(serde::deserialize(decoded, optionalWire(hiddenSignature, 0x0bff)));
}

TEST_F(TestEcFileRepairSources, RejectsMalformedFramingWithoutPartiallyReplacingTheDestination) {
  auto values = grants(true);
  ASSERT_OK(values);
  const uint16_t mask = 0x07ff;
  const auto wire = optionalWire(*values, mask);
  EcReadSources destination = *values;
  const auto before = serde::serialize(destination);
  const auto reject = [&](const std::string &bad) {
    EXPECT_FALSE(serde::deserialize(destination, bad));
    EXPECT_EQ(serde::serialize(destination), before);
  };
  for (uint64_t extent : {0u, 10u, 11u, 12u, 13u, 14u})
    reject(serde::serialize(Varint64(extent)) + wire.substr(1));
  reject(optionalWire(*values, mask, "3FS-EC-READ-SOURCES-2"));
  reject(optionalWire(*values, 0));
  reject(optionalWire(*values, 0x01ff));
  reject(optionalWire(*values, EcReadSources::kAll));
  const auto slots = optionalSlots(*values, mask);
  for (uint64_t extent : {0u, 10u, 11u, 13u})
    reject(optionalFrame(serde::serialize(Varint64(extent)) + slots.substr(1)));
  // An occupied slot is exactly one value; an absent one is exactly zero.
  reject(optionalFrame(serde::serialize(Varint64(12)) + serde::serialize(Varint64(2)) + slots.substr(2)));
  auto paddedEmpty = slots;
  paddedEmpty.back() = 2;
  reject(optionalFrame(paddedEmpty));
  // The bounded inner frame rejects both surplus slots and arbitrary padding.
  reject(optionalFrame(slots + serde::serialize(Varint64(0))));
  reject(optionalFrame(slots + std::string(8, '\0')));
  reject(optionalFrame(std::string(Codec::kMaximumSlotBytes + 1, '\0')));
  reject(wire.substr(0, wire.size() - 1));
  reject(optionalFrame(slots.substr(0, slots.size() - 1)));
  reject(optionalFrame(""));

  // Scalar reserved padding remains subject to the original capability codec.
  const auto scalar = serde::serialize((*values)[0]);
  serde::In<std::string_view> input(scalar);
  Varint64 scalarExtent = 0;
  std::string_view claims;
  EcSha256 signature{};
  ASSERT_OK(serde::deserialize(scalarExtent, input));
  ASSERT_OK(serde::deserialize(claims, input));
  ASSERT_OK(serde::deserialize(signature, input));
  ASSERT_EQ(scalarExtent, 2u);
  ASSERT_TRUE(input.str().empty());
  auto padding = std::string(claims);
  padding.back() = 1;
  const auto badScalar = serde::serialize(Varint64(2)) +
                         serde::serialize(std::string_view(padding)) + serde::serialize(signature);
  reject(optionalFrame(serde::serialize(Varint64(12)) + serde::serialize(Varint64(1)) + badScalar +
                       slots.substr(2 + scalar.size())));

  Envelope envelope;
  envelope.reads = destination;
  ASSERT_ERROR(serde::fromJsonString(envelope, serde::toJsonString(envelope)), StatusCode::kInvalidFormat);
}
}  // namespace
}  // namespace hf3fs::storage
