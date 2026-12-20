#include <fstream>
#include <openssl/hmac.h>
#include <sys/stat.h>
#include <type_traits>

#include "storage/ec_repair/EcHelperAuthorization.h"
#include "fbs/storage/EcHelperClock.h"
#include "fbs/storage/EcHelperDirect.h"
#include "fbs/storage/EcStageClock.h"
#include "tests/EcRepairTestData.h"

namespace hf3fs::storage {
namespace {
Uuid bytesUuid(uint8_t first) {
  Uuid value;
  for (size_t i = 0; i != 16; ++i) value.data[i] = first + i;
  return value;
}
Result<std::unique_ptr<EcHelperKey>> helperKey(const Path &directory, uint8_t offset = 0) {
  const auto path = directory / ("helper-" + std::to_string(offset) + ".key");
  std::array<uint8_t, 32> bytes;
  for (size_t i = 0; i != bytes.size(); ++i) bytes[i] = i + offset;
  std::ofstream out(path.string(), std::ios::binary);
  out.write(reinterpret_cast<const char *>(bytes.data()), bytes.size());
  out.close();
  if (!out.good() || ::chmod(path.c_str(), 0600) != 0) return makeError(StatusCode::kIOError);
  return EcHelperKey::loadFile(std::filesystem::path(path.string()));
}
std::string hex(std::string_view bytes) {
  const char *digits = "0123456789abcdef";
  std::string out;
  for (uint8_t byte : bytes) {
    out.push_back(digits[byte >> 4]);
    out.push_back(digits[byte & 15]);
  }
  return out;
}
// Build real, separately signed data and helper credentials. A default V2
// capability is intentionally not a deserializable empty placeholder.
Result<EcHelperHopReq> signedHopRequest(const EcRepairPlanInput &input,
                                        const EcHelperKey &helper,
                                        const EcCapabilityKey &dataKey) {
  CHECK_RESULT(plan, EcRepairPlan::create(input));
  CHECK_RESULT(block, EcRepairBlockCore::begin(*plan, 0));
  EcHelperHopReq request;
  request.plan = input;
  request.packet = helperPacket(block);
  request.deadlineUnixMillis = 1001000;
  for (size_t i = 0; i != request.reads.size(); ++i) {
    const auto &source = input.sources[i];
    CHECK_RESULT(helperClaims, makeEcHelperClaims(*plan, i, 1, 1000, 30));
    CHECK_RESULT(helperGrant, signEcHelperGrant(helper, helperClaims, 1000));
    request.helpers[i] = std::move(helperGrant);
    EcGrantClaimsV2 claims;
    claims.identity = source.identity;
    claims.fragmentOperationId = source.operationId;
    claims.engineUuid = source.endpoint.engineUuid;
    claims.targetIncarnation = source.endpoint.targetIncarnation;
    claims.nodeId = source.endpoint.nodeId;
    claims.chainId = source.endpoint.chainId;
    claims.targetId = source.endpoint.targetId;
    claims.expectedLength = source.integrity.wholeLength;
    claims.expectedCrc32c = source.integrity.wholeCrc32c;
    CHECK_RESULT(integrity, digestEcIntegrityV2(source.identity, source.integrity));
    claims.integrityDigest = integrity;
    claims.ownerUid = input.ownerUid;
    claims.clientNamespace = input.clientNamespace;
    claims.scopeObject = source.identity.object;
    claims.scopeKind = EcGrantScope::WriteOperation;
    claims.scopeId = input.operationId;
    claims.rights = uint16_t(EcGrantRightV2::ReadBlock);
    claims.grantId = Uuid::random();
    claims.issuedAtSeconds = 1000;
    claims.expiresAtSeconds = 1030;
    CHECK_RESULT(read, signEcGrantV2(dataKey, claims, 1000));
    request.reads[i] = std::move(read);
    request.routeVersions[i] = ChainVer(1);
  }
  return request;
}

struct ReceiverHop {
  EcHelperHopReq request;
  std::array<EcStageClockSample, 10> samples;
};
Result<ReceiverHop> receiverHopRequest(const EcRepairPlanInput &input, const EcHelperKey &helper,
                                       const EcCapabilityKey &dataKey) {
  CHECK_RESULT(plan, EcRepairPlan::create(input));
  // Reuse the fixture's full immutable source bindings, then replace every
  // credential through the actual receiver-sample and v3 signing APIs.
  CHECK_RESULT(legacy, signedHopRequest(input, helper, dataKey));
  ReceiverHop result;
  result.request = std::move(legacy);
  auto &request = result.request;
  request.deadlineUnixMillis = 0;
  const auto mask = static_cast<uint16_t>((uint32_t{1} << plan->blockCount()) - 1);
  for (size_t i = 0; i != request.reads.size(); ++i) {
    const auto &binding = static_cast<const EcGrantBindingV2 &>(request.reads[i].claims);
    const EcStageClockReq query{binding.nodeId, Uuid::random(), 600'000'000};
    // Deliberately nonoverlapping node-local numerical intervals. No node's
    // absolute BOOTTIME value is a clock sample for another node.
    const uint64_t start = 1'000'000 + i * 1'000'000'000;
    const EcDataWindow window{Uuid::random(), start, start + query.lifetimeMicros};
    CHECK_RESULT(sample, signEcStageClockSample(dataKey, query, window));
    CHECK_RESULT(verified, verifyEcStageClockSample(dataKey, sample, query));
    CHECK_RESULT(read, signEcStageGrant(dataKey, verified, binding, uint16_t(EcGrantRightV2::ReadBlock), 600));
    result.samples[i] = sample;
    request.reads[i] = std::move(read);
  }
  CHECK_RESULT(batch, digestEcHelperBatch(*plan, request.reads, nullptr));
  for (uint8_t i = 0; i != 10; ++i) {
    const auto &sample = result.samples[i];
    CHECK_RESULT(verified, verifyEcStageClockSample(dataKey, sample, sample.request));
    CHECK_RESULT(grant, signEcReceiverHelperGrant(helper, *plan, i, mask, verified, 30, batch));
    request.helpers[i] = std::move(grant);
  }
  return result;
}

static_assert(!std::is_constructible_v<EcHelperKey, const EcCapabilityKey &>);
static_assert(!std::is_copy_constructible_v<EcHelperKey>);

TEST(TestEcHelperAuthorization, IndependentHelperDomainHmacGolden) {
  folly::test::TemporaryDirectory directory;
  auto key = helperKey(directory.path());
  ASSERT_OK(key);
  EcHelperClaims claims;
  claims.rights = 3;
  for (size_t i = 0; i != 32; ++i) claims.planDigest[i] = i;
  claims.recipient = {NodeId(11), ChainId(22), TargetId(33), bytesUuid(1), bytesUuid(21)};
  claims.helperPosition = 2;
  claims.blockMask = 3;
  claims.grantId = bytesUuid(41);
  claims.issuedAtSeconds = 1000;
  claims.expiresAtSeconds = 1030;
  auto grant = signEcHelperGrant(**key, claims, 1000);
  ASSERT_OK(grant);
  auto wire = serde::serialize(*grant);
  // Python struct.pack big-endian canonical claims (127 bytes), hashlib/hmac;
  // the production encoder is not used to produce this expected value.
  EXPECT_EQ(hex(std::string_view(wire).substr(wire.size() - 32)),
            "509ebd44dcd37e339065032597b84ee20eea8ba9435013593833d76070edfaad");
  EcHelperCapability decoded;
  ASSERT_OK(serde::deserialize(decoded, wire));
  EXPECT_EQ(serde::serialize(decoded), wire);
}

TEST(TestEcHelperAuthorization, BindsRightsHopInstanceBlockAndPlan) {
  folly::test::TemporaryDirectory directory;
  auto key = helperKey(directory.path());
  ASSERT_OK(key);
  auto data = repair_test::makeData(31);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  auto claims = makeEcHelperClaims(**plan, 0, 1, 1000, 30);
  ASSERT_OK(claims);
  auto grant = signEcHelperGrant(**key, *claims, 1000);
  ASSERT_OK(grant);
  const auto endpoint = data.input.sources[0].endpoint;
  ASSERT_OK(verifyEcHelperGrant(**key, *grant, **plan, endpoint, 0, 0, 1001));
  EXPECT_FALSE(verifyEcHelperGrant(**key, *grant, **plan, endpoint, 1, 0, 1001));
  EXPECT_FALSE(verifyEcHelperGrant(**key, *grant, **plan, endpoint, 0, 1, 1001));
  EXPECT_FALSE(verifyEcHelperGrant(**key, *grant, **plan, endpoint, 0, 0, 1030));
  auto replaced = endpoint;
  replaced.targetIncarnation = Uuid::random();
  EXPECT_FALSE(verifyEcHelperGrant(**key, *grant, **plan, replaced, 0, 0, 1001));
  claims->rights = uint16_t(EcHelperRight::Compute);
  auto computeOnly = signEcHelperGrant(**key, *claims, 1000);
  ASSERT_OK(computeOnly);
  EXPECT_FALSE(verifyEcHelperGrant(**key, *computeOnly, **plan, endpoint, 0, 0, 1001));
  auto changed = data.input;
  changed.ownerUid = flat::Uid(2000);
  auto other = EcRepairPlan::create(changed);
  ASSERT_OK(other);
  EXPECT_FALSE(verifyEcHelperGrant(**key, *grant, **other, endpoint, 0, 0, 1001));
}

TEST(TestEcHelperAuthorization, TamperedCapabilityAndWrongRoleKeyDoNotAuthenticate) {
  folly::test::TemporaryDirectory directory;
  auto key = helperKey(directory.path());
  auto wrongKey = helperKey(directory.path(), 1);
  ASSERT_OK(key);
  ASSERT_OK(wrongKey);
  auto data = repair_test::makeData(31);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  auto claims = makeEcHelperClaims(**plan, 9, 1, 1000, 30);
  ASSERT_OK(claims);
  auto grant = signEcHelperGrant(**key, *claims, 1000);
  ASSERT_OK(grant);
  const auto endpoint = data.input.sources[9].endpoint;
  ASSERT_OK(verifyEcHelperGrant(**key, *grant, **plan, endpoint, 9, 0, 1000));
  EXPECT_FALSE(verifyEcHelperGrant(**wrongKey, *grant, **plan, endpoint, 9, 0, 1000));
  auto wire = serde::serialize(*grant);
  wire.back() ^= 1;
  EcHelperCapability changed;
  ASSERT_OK(serde::deserialize(changed, wire));
  EXPECT_FALSE(verifyEcHelperGrant(**key, changed, **plan, endpoint, 9, 0, 1000));
  grant->claims.planDigest[0] ^= 1;
  EXPECT_FALSE(verifyEcHelperGrant(**key, *grant, **plan, endpoint, 9, 0, 1000));
}

TEST(TestEcHelperAuthorization, PredecessorMacBindsPacketAndExactContributionPrefix) {
  folly::test::TemporaryDirectory directory;
  auto key = helperKey(directory.path());
  ASSERT_OK(key);
  auto data = repair_test::makeData(31);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  auto block = EcRepairBlockCore::begin(**plan, 0);
  ASSERT_OK(block);
  auto zero = helperPacket(*block);
  ASSERT_OK(verifyEcHelperPredecessor(**key, **plan, zero, {}, 0, 1000));
  block =
      EcRepairBlockCore::advance(**plan, 0, std::move(*block), repair_test::blockBytes(data, data.input.sources[0], 0));
  ASSERT_OK(block);
  auto packet = helperPacket(*block);
  auto stamp = ec_helper_detail::stamp(**key, **plan, packet, 1000, 1030);
  ASSERT_OK(stamp);
  ASSERT_OK(verifyEcHelperPredecessor(**key, **plan, packet, *stamp, 1, 1001));
  auto wire = serde::serialize(*stamp);
  wire.back() ^= 1;
  EcHelperStamp changed;
  ASSERT_OK(serde::deserialize(changed, wire));
  EXPECT_FALSE(verifyEcHelperPredecessor(**key, **plan, packet, changed, 1, 1001));
  packet.outputs[0].data[0] ^= 1;
  EXPECT_FALSE(verifyEcHelperPredecessor(**key, **plan, packet, *stamp, 1, 1001));
  packet = helperPacket(*block);
  packet.contributorMask = 3;
  EXPECT_FALSE(verifyEcHelperPredecessor(**key, **plan, packet, *stamp, 1, 1001));
  EXPECT_FALSE(verifyEcHelperPredecessor(**key, **plan, zero, *stamp, 0, 1001));
}

TEST(TestEcHelperAuthorization, FinalStampRequiresCompleteVerifiedTargets) {
  folly::test::TemporaryDirectory directory;
  auto key = helperKey(directory.path());
  ASSERT_OK(key);
  auto data = repair_test::makeData(31);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  auto block = EcRepairBlockCore::begin(**plan, 0);
  ASSERT_OK(block);
  for (uint8_t i = 0; i != 10; ++i) {
    block = EcRepairBlockCore::advance(**plan,
                                       i,
                                       std::move(*block),
                                       repair_test::blockBytes(data, data.input.sources[i], 0));
    ASSERT_OK(block);
  }
  EcHelperHopResult result;
  result.packet = helperPacket(*block);
  auto stamp = ec_helper_detail::stamp(**key, **plan, result.packet, 1000, 1030);
  ASSERT_OK(stamp);
  result.finalStamp = *stamp;
  ASSERT_OK(verifyEcHelperFinal(**key, **plan, result, 1001));
  result.packet.outputs[1].data[0] ^= 1;
  EXPECT_FALSE(verifyEcHelperFinal(**key, **plan, result, 1001));
}

TEST(TestEcHelperAuthorization, PreservesLegacyWireAndRejectsDisguisedReceiverClaims) {
  const auto legacy = [](const auto &...fields) {
    return (serde::serialize(Varint64(sizeof...(fields))) + ... + serde::serialize(fields));
  };
  EcHelperClaims h;
  h.rights = 3;
  h.planDigest.fill(5);
  h.recipient = {NodeId(11), ChainId(22), TargetId(33), bytesUuid(1), bytesUuid(21)};
  h.helperPosition = 4;
  h.blockMask = 7;
  h.grantId = bytesUuid(41);
  h.issuedAtSeconds = 101;
  h.expiresAtSeconds = 103;
  EXPECT_EQ(serde::serialize(h), legacy(h.version, h.rights, h.planDigest, h.recipient, h.helperPosition,
                                        h.blockMask, h.grantId, h.issuedAtSeconds, h.expiresAtSeconds));
  EcHelperDirectClaims d;
  d.planDigest = h.planDigest;
  d.delegationDigest.fill(9);
  d.lastHelper = h.recipient;
  d.targetCount = 2;
  d.maxBlocksInFlight = 3;
  d.blockMask = 7;
  d.grantId = bytesUuid(2);
  d.issuedAtSeconds = 107;
  d.expiresAtSeconds = 109;
  EXPECT_EQ(serde::serialize(d), legacy(d.version, d.planDigest, d.delegationDigest, d.lastHelper, d.targetCount,
                                        d.maxBlocksInFlight, d.blockMask, d.grantId, d.issuedAtSeconds, d.expiresAtSeconds));
  auto check = []<class Claims>(Claims c) {
    const auto original = serde::serialize(c);
    c.version = kEcReceiverHelperVersion;
    c.receiver = {bytesUuid(71), 500, 10'500};
    if constexpr (std::is_same_v<Claims, EcHelperClaims>) c.batchDigest.fill(42);
    Claims decoded;
    ASSERT_FALSE(serde::deserialize(decoded, serde::serialize(c)));  // Both time domains present.
    c.issuedAtSeconds = c.expiresAtSeconds = 0;
    const auto current = serde::serialize(c);
    ASSERT_OK(serde::deserialize(decoded, current));
    ASSERT_EQ(current, serde::serialize(decoded));
    // Both extended records have thirteen fields. Replacing just the
    // version or array extent must not admit a shortened or padded record.
    auto disguised = original;
    disguised.replace(1, serde::serialize(kEcHelperVersion).size(), serde::serialize(kEcReceiverHelperVersion));
    ASSERT_FALSE(serde::deserialize(decoded, disguised));
    ASSERT_FALSE(serde::deserialize(decoded, serde::serialize(Varint64{12}) + current.substr(1)));
    ASSERT_FALSE(serde::deserialize(decoded, current.substr(0, current.size() - 1)));
    c.version = kEcHelperVersion;
    ASSERT_FALSE(serde::deserialize(decoded, serde::serialize(c)));
    ASSERT_EQ(current, serde::serialize(decoded));
    ASSERT_OK(serde::deserialize(decoded, original));
    EXPECT_EQ(original, serde::serialize(decoded));
    EXPECT_EQ(decoded.receiver, EcDataWindow{});
  };
  check(h);
  check(d);
}

TEST(TestEcHelperAuthorization, BoundedSerdeRejectsWrongArraysAndOversizeBeforeOwnedCopy) {
  std::array<EcHelperCapability, 10> grants;
  auto wire = serde::serialize(grants);
  auto malformed = serde::serialize(Varint64(11)) + wire.substr(1);
  EXPECT_FALSE(serde::deserialize(grants, malformed));
  EcHelperPacket packet;
  packet.outputs[0].data.resize(kEcIntegrityBlockBytes + 1);
  wire = serde::serialize(packet);
  EcHelperPacket decoded;
  EXPECT_FALSE(serde::deserialize(decoded, wire));
  folly::test::TemporaryDirectory directory;
  auto helper = helperKey(directory.path());
  ASSERT_OK(helper);
  std::array<uint8_t, 32> secret{};
  secret.fill(43);
  EcCapabilityKey dataKey(secret);
  for (const auto &missing : {std::vector<uint16_t>{0}, std::vector<uint16_t>{0, 11}}) {
    auto data = repair_test::makeData(31, missing);
    auto request = signedHopRequest(data.input, **helper, dataKey);
    ASSERT_OK(request);
    wire = serde::serialize(*request);
    EcHelperHopReq restored;
    ASSERT_OK(serde::deserialize(restored, wire));
    EXPECT_EQ(serde::serialize(restored), wire);
    EXPECT_LT(wire.size(), 32u << 10);  // Fixed metadata/grants and two tiny accumulators.
    auto decodedPlan = EcRepairPlan::create(restored.plan);
    ASSERT_OK(decodedPlan);
    auto originalPlan = EcRepairPlan::create(data.input);
    ASSERT_OK(originalPlan);
    EXPECT_EQ((*decodedPlan)->digest(), (*originalPlan)->digest());
    if (missing.size() == 1) {
      // The unused fixed target slot remains its canonical default record.
      // Unlike a V2 capability, a fragment placeholder has no standalone rights.
      EXPECT_EQ(serde::serialize(restored.plan.targets[1]), serde::serialize(EcRepairFragment{}));
    }
    for (size_t i = 0; i != restored.reads.size(); ++i) {
      ASSERT_OK(verifyEcGrantV2(dataKey, restored.reads[i], request->reads[i].claims, EcGrantRightV2::ReadBlock, 1000));
      ASSERT_OK(verifyEcHelperGrant(**helper,
                                    restored.helpers[i],
                                    **decodedPlan,
                                    restored.plan.sources[i].endpoint,
                                    i,
                                    0,
                                    1000));
    }
  }
}

TEST(TestEcHelperAuthorization, EmptyReadCapabilityCannotDecodeAsAnAuthorizedHelperRequest) {
  EcCapabilityV2 empty;
  EcCapabilityV2 decoded;
  EXPECT_FALSE(serde::deserialize(decoded, serde::serialize(empty)));
  folly::test::TemporaryDirectory directory;
  auto helper = helperKey(directory.path());
  ASSERT_OK(helper);
  std::array<uint8_t, 32> secret{};
  secret.fill(47);
  EcCapabilityKey dataKey(secret);
  auto data = repair_test::makeData(31, {0});
  auto request = signedHopRequest(data.input, **helper, dataKey);
  ASSERT_OK(request);
  for (size_t i = 0; i != request->reads.size(); ++i) {
    auto changed = *request;
    changed.reads[i] = {};
    EcHelperHopReq restored;
    EXPECT_FALSE(serde::deserialize(restored, serde::serialize(changed))) << i;
  }
}

class TestEcReceiverHelperAuthorization : public ::testing::Test {
 protected:
  void SetUp() override {
    auto loaded = helperKey(directory.path());
    ASSERT_OK(loaded);
    helper = std::move(*loaded);
    auto made = EcRepairPlan::create(data.input);
    ASSERT_OK(made);
    plan = std::move(*made);
    auto issued = receiverHopRequest(data.input, *helper, dataKey);
    ASSERT_OK(issued);
    hop = std::move(*issued);
  }
  folly::test::TemporaryDirectory directory;
  const std::array<uint8_t, 32> secret = [] {
    std::array<uint8_t, 32> value;
    value.fill(43);
    return value;
  }();
  EcCapabilityKey dataKey{secret};
  std::unique_ptr<EcHelperKey> helper;
  repair_test::Data data = repair_test::makeData(kEcIntegrityBlockBytes + 7, {0, 11}, 2);
  std::shared_ptr<const EcRepairPlan> plan;
  ReceiverHop hop;
};

TEST_F(TestEcReceiverHelperAuthorization, NodeLocalWindowsDoNotIntersectAndOnlyTheReceivingClockCanVerify) {
  ASSERT_OK(validateEcHelperBatch(*plan, hop.request.helpers, hop.request.reads, nullptr));
  for (uint8_t i = 0; i != 10; ++i) {
    SCOPED_TRACE(unsigned(i));
    const auto &grant = hop.request.helpers[i];
    const auto &w = grant.claims.receiver;
    const auto &endpoint = data.input.sources[i].endpoint;
    EXPECT_EQ(grant.claims.version, kEcReceiverHelperVersion);
    EXPECT_EQ(grant.claims.issuedAtSeconds, 0u);
    EXPECT_EQ(grant.claims.expiresAtSeconds, 0u);
    EXPECT_EQ(w.expiresBootMicros - w.issuedBootMicros, 30'000'000u);
    if (i) EXPECT_GT(w.issuedBootMicros, hop.request.reads[i - 1].claims.receiver.expiresBootMicros);
    for (uint64_t at : {w.issuedBootMicros, w.expiresBootMicros - 1})
      ASSERT_OK(verifyEcHelperGrant(*helper, grant, *plan, endpoint, i, 0, EcGrantTime::receiver(w.runtime, at)));
    for (const auto &at : {EcGrantTime(w.issuedBootMicros),
                           EcGrantTime::receiver(Uuid::random(), w.issuedBootMicros),
                           EcGrantTime::receiver(w.runtime, w.issuedBootMicros - 1),
                           EcGrantTime::receiver(w.runtime, w.expiresBootMicros)})
      ASSERT_ERROR(verifyEcHelperGrant(*helper, grant, *plan, endpoint, i, 0, at), StatusCode::kAuthenticationFail);
    auto binding = makeEcHelperClockBinding(plan->digest(), 0, i, kEcHelperClockReturn, 100'000);
    ASSERT_OK(binding);
    ASSERT_OK(verifyEcClockSampleGrant(*helper, grant, *binding, endpoint.nodeId,
                                       EcGrantTime::receiver(w.runtime, w.issuedBootMicros)));
    ASSERT_ERROR(verifyEcClockSampleGrant(*helper, grant, *binding, endpoint.nodeId,
                                          EcGrantTime::receiver(w.runtime, w.issuedBootMicros - 1)),
                 StatusCode::kAuthenticationFail);
  }
  const auto &sample = hop.samples[0];
  auto verified = verifyEcStageClockSample(dataKey, sample, sample.request);
  ASSERT_OK(verified);
  auto capped = signEcReceiverHelperGrant(*helper, *plan, 0, 3, *verified, 300,
                                         hop.request.helpers[0].claims.batchDigest);
  ASSERT_OK(capped);
  EXPECT_EQ(capped->claims.receiver.expiresBootMicros, sample.window.issuedBootMicros + 300'000'000);
  ASSERT_FALSE(signEcReceiverHelperGrant(*helper, *plan, 0, 3, *verified, 301, capped->claims.batchDigest));
  ASSERT_FALSE(signEcReceiverHelperGrant(*helper, *plan, 0, 3, *verified, 0, capped->claims.batchDigest));
  ASSERT_FALSE(signEcReceiverHelperGrant(*helper, *plan, 0, 4, *verified, 30, capped->claims.batchDigest));
  ASSERT_FALSE(signEcReceiverHelperGrant(*helper, *plan, 1, 3, *verified, 30, capped->claims.batchDigest));
  ASSERT_FALSE(signEcReceiverHelperGrant(*helper, *plan, 0, 3, *verified, 30, {}));
}

TEST_F(TestEcReceiverHelperAuthorization, FixedBatchBindsOrderedExactReadsAndEachLocalHelperWindow) {
  const auto &request = hop.request;
  auto digest = digestEcHelperBatch(*plan, request.reads, nullptr);
  ASSERT_OK(digest);
  auto changed = request.reads;
  changed[0].claims.rights |= uint16_t(EcGrantRightV2::Query);
  ASSERT_FALSE(digestEcHelperBatch(*plan, changed, nullptr));
  changed = request.reads;
  changed[0].claims.scopeKind = EcGrantScope::ReadPin;
  ASSERT_FALSE(digestEcHelperBatch(*plan, changed, nullptr));
  changed = request.reads;
  std::swap(changed[0], changed[1]);
  ASSERT_FALSE(digestEcHelperBatch(*plan, changed, nullptr));
  const auto &sample = hop.samples[0];
  auto verified = verifyEcStageClockSample(dataKey, sample, sample.request);
  ASSERT_OK(verified);
  auto renewed = signEcStageGrant(dataKey, *verified, request.reads[0].claims, uint16_t(EcGrantRightV2::ReadBlock), 600);
  ASSERT_OK(renewed);
  changed = request.reads;
  changed[0] = *renewed;
  auto otherDigest = digestEcHelperBatch(*plan, changed, nullptr);
  ASSERT_OK(otherDigest);
  EXPECT_NE(*otherDigest, *digest);
  ASSERT_FALSE(validateEcHelperBatch(*plan, request.helpers, changed, nullptr));
  for (unsigned mutation = 0; mutation != 9; ++mutation) {
    SCOPED_TRACE(mutation);
    auto helpers = request.helpers;
    auto &c = helpers[0].claims;
    if (mutation == 0) c.receiver.runtime = Uuid::random();
    if (mutation == 1) ++c.receiver.issuedBootMicros;
    if (mutation == 2) c.receiver.expiresBootMicros = request.reads[0].claims.receiver.expiresBootMicros + 1;
    if (mutation == 3) c.batchDigest[0] ^= 1;
    if (mutation == 4) c.helperPosition = 1;
    if (mutation == 5) c.recipient.targetIncarnation = Uuid::random();
    if (mutation == 6) c.blockMask = 4;
    if (mutation == 7) c.rights = uint16_t(EcHelperRight::Compute);
    if (mutation == 8) c.issuedAtSeconds = 1;
    ASSERT_FALSE(validateEcHelperBatch(*plan, helpers, request.reads, nullptr));
  }
  // A shorter D can be a valid independent grant, but this H must not outlive it.
  auto shortWindow = sample.window;
  shortWindow.expiresBootMicros = shortWindow.issuedBootMicros + 10'000'000;
  auto shortSample = signEcStageClockSample(dataKey, sample.request, shortWindow);
  ASSERT_OK(shortSample);
  auto shortVerified = verifyEcStageClockSample(dataKey, *shortSample, sample.request);
  ASSERT_OK(shortVerified);
  auto shortRead = signEcStageGrant(dataKey, *shortVerified, request.reads[0].claims,
                                    uint16_t(EcGrantRightV2::ReadBlock), 600);
  ASSERT_OK(shortRead);
  changed[0] = *shortRead;
  otherDigest = digestEcHelperBatch(*plan, changed, nullptr);
  ASSERT_OK(otherDigest);
  auto helpers = request.helpers;
  for (uint8_t i = 0; i != 10; ++i) {
    auto clock = verifyEcStageClockSample(dataKey, hop.samples[i], hop.samples[i].request);
    ASSERT_OK(clock);
    auto grant = signEcReceiverHelperGrant(*helper, *plan, i, 3, *clock, 30, *otherDigest);
    ASSERT_OK(grant);
    helpers[i] = std::move(*grant);
  }
  ASSERT_FALSE(validateEcHelperBatch(*plan, helpers, changed, nullptr));
  auto cappedHelper = signEcReceiverHelperGrant(*helper, *plan, 0, 3, *shortVerified, 30, *otherDigest);
  ASSERT_OK(cappedHelper);
  EXPECT_EQ(cappedHelper->claims.receiver.expiresBootMicros, shortWindow.expiresBootMicros);
  helpers[0] = std::move(*cappedHelper);
  ASSERT_OK(validateEcHelperBatch(*plan, helpers, changed, nullptr));
}

TEST_F(TestEcReceiverHelperAuthorization, ReceiverHelperMacCommitsWindowBatchAndVersionWithIndependentBytes) {
  const auto &grant = hop.request.helpers[0];
  const auto &c = grant.claims;
  std::string canonical("3FSECHG3", 8);
  const auto number = [&](uint64_t value, size_t width) {
    for (size_t n = width; n; --n) canonical.push_back(char(value >> ((n - 1) * 8)));
  };
  const auto hash = [&](const EcSha256 &value) {
    canonical.append(reinterpret_cast<const char *>(value.data()), value.size());
  };
  number(3, 2); number(c.rights, 2); hash(c.planDigest);
  number(c.recipient.nodeId.toUnderType(), 4); number(c.recipient.chainId.toUnderType(), 4);
  number(c.recipient.targetId.toUnderType(), 8);
  canonical.append(c.recipient.engineUuid.asStringView());
  canonical.append(c.recipient.targetIncarnation.asStringView());
  number(c.helperPosition, 1); number(c.blockMask, 2);
  canonical.append(c.grantId.asStringView());
  canonical.append(c.receiver.runtime.asStringView());
  number(c.receiver.issuedBootMicros, 8); number(c.receiver.expiresBootMicros, 8); hash(c.batchDigest);
  ASSERT_EQ(canonical.size(), 175u);
  std::array<uint8_t, 32> helperBytes{};
  for (size_t i = 0; i != helperBytes.size(); ++i) helperBytes[i] = i;
  EcSha256 expected{};
  unsigned int length = 0;
  ASSERT_NE(HMAC(EVP_sha256(), helperBytes.data(), static_cast<int>(helperBytes.size()),
                  reinterpret_cast<const unsigned char *>(canonical.data()), canonical.size(),
                  expected.data(), &length), nullptr);
  ASSERT_EQ(length, expected.size());
  const auto wire = serde::serialize(grant);
  EXPECT_EQ(wire.substr(wire.size() - expected.size()),
             std::string(reinterpret_cast<const char *>(expected.data()), expected.size()));
  EcHelperHopReq restored;
  ASSERT_OK(serde::deserialize(restored, serde::serialize(hop.request)));
  EXPECT_EQ(serde::serialize(restored), serde::serialize(hop.request));
  for (unsigned mutation = 0; mutation != 4; ++mutation) {
    auto changed = grant;
    if (mutation == 0) ++changed.claims.receiver.expiresBootMicros;
    if (mutation == 1) changed.claims.batchDigest[0] ^= 1;
    if (mutation == 2) changed.claims.receiver.runtime = Uuid::random();
    if (mutation == 3) changed.claims.version = kEcHelperVersion;
    ASSERT_FALSE(verifyEcHelperGrant(*helper, changed, *plan, c.recipient, 0, 0,
                                     EcGrantTime::receiver(c.receiver.runtime, c.receiver.issuedBootMicros)));
  }
  ASSERT_FALSE(signEcHelperGrant(*helper, c, 1000));
  auto legacyClaims = makeEcHelperClaims(*plan, 0, 3, 1000, 30);
  ASSERT_OK(legacyClaims);
  legacyClaims->receiver = c.receiver;
  ASSERT_FALSE(signEcHelperGrant(*helper, *legacyClaims, 1000));
  legacyClaims->receiver = {};
  legacyClaims->batchDigest = c.batchDigest;
  ASSERT_FALSE(signEcHelperGrant(*helper, *legacyClaims, 1000));
}

TEST_F(TestEcReceiverHelperAuthorization, ReturnContextPreservesTheBatchAcrossHopsAndBindsRoutesAndBlock) {
  auto &request = hop.request;
  auto context = digestEcHelperReturnContext(*plan, request);
  ASSERT_OK(context);
  auto changed = request;
  changed.deadlineUnixMillis = 1;
  ASSERT_FALSE(digestEcHelperReturnContext(*plan, changed));
  changed = request;
  changed.routeVersions[0] = ChainVer{};
  ASSERT_FALSE(digestEcHelperReturnContext(*plan, changed));
  changed = request;
  ++changed.routeVersions[0];
  auto other = digestEcHelperReturnContext(*plan, changed);
  ASSERT_OK(other);
  EXPECT_NE(*other, *context);
  changed = request;
  changed.packet.blockIndex = 1;
  other = digestEcHelperReturnContext(*plan, changed);
  ASSERT_OK(other);
  EXPECT_NE(*other, *context);
  changed = request;
  changed.plan.maxBlocksInFlight = 1;
  ASSERT_FALSE(digestEcHelperReturnContext(*plan, changed));
  changed = request;
  auto legacyClaims = makeEcHelperClaims(*plan, 0, 3, 1000, 30);
  ASSERT_OK(legacyClaims);
  auto legacy = signEcHelperGrant(*helper, *legacyClaims, 1000);
  ASSERT_OK(legacy);
  changed.helpers[0] = *legacy;
  ASSERT_FALSE(digestEcHelperReturnContext(*plan, changed));
  auto block = EcRepairBlockCore::begin(*plan, 0);
  ASSERT_OK(block);
  for (uint8_t i = 0; i != 10; ++i) {
    block = EcRepairBlockCore::advance(*plan, i, std::move(*block), repair_test::blockBytes(data, data.input.sources[i], 0));
    ASSERT_OK(block);
    request.packet = helperPacket(*block);
    auto next = digestEcHelperReturnContext(*plan, request);
    ASSERT_OK(next);
    EXPECT_EQ(*next, *context);
  }
  // This assertion covers delivery-domain separation only. A direct caller
  // must independently reject this deliberately empty delegation.
  EcHelperDirectDelegation empty;
  auto returnBatch = digestEcHelperBatch(*plan, request.reads, nullptr);
  auto directBatch = digestEcHelperBatch(*plan, request.reads, &empty);
  ASSERT_OK(returnBatch);
  ASSERT_OK(directBatch);
  EXPECT_NE(*returnBatch, *directBatch);
  ASSERT_FALSE(validateEcHelperBatch(*plan, request.helpers, request.reads, &empty));
}

TEST_F(TestEcReceiverHelperAuthorization, ReceiverStampsBindHistoricalComputationWithoutRenewingLocalAuthority) {
  auto &request = hop.request;
  auto context = digestEcHelperReturnContext(*plan, request);
  ASSERT_OK(context);
  ASSERT_OK(verifyEcHelperPredecessor(*helper, *plan, request.packet, {}, 0, 0, true, &*context));
  ASSERT_FALSE(verifyEcHelperPredecessor(*helper, *plan, request.packet, {}, 0, 0, false, &*context));
  auto block = EcRepairBlockCore::begin(*plan, 0);
  ASSERT_OK(block);
  EcHelperStamp prior;
  for (uint8_t i = 0; i != 10; ++i) {
    const auto incoming = helperPacket(*block);
    ASSERT_OK(verifyEcHelperPredecessor(*helper, *plan, incoming, prior, i, 0, true, &*context));
    block = EcRepairBlockCore::advance(*plan, i, std::move(*block), repair_test::blockBytes(data, data.input.sources[i], 0));
    ASSERT_OK(block);
    auto packet = helperPacket(*block);
    auto stamp = ec_helper_detail::stamp(*helper, *plan, packet, 0, 0, true, &*context);
    ASSERT_OK(stamp);
    EXPECT_EQ(stamp->version, kEcReceiverHelperVersion);
    EXPECT_EQ(stamp->issuedAtSeconds, 0u);
    EXPECT_EQ(stamp->expiresAtSeconds, 0u);
    if (i != 9) {
      const auto &local = request.helpers[i + 1].claims;
      ASSERT_ERROR(verifyEcHelperGrant(*helper, request.helpers[i + 1], *plan, local.recipient, i + 1, 0,
                                       EcGrantTime::receiver(local.receiver.runtime, local.receiver.expiresBootMicros)),
                   StatusCode::kAuthenticationFail);
      // Verifying a historical prefix is deliberately not permission for the
      // expired next hop to execute. Its separate local check above rejects.
      ASSERT_OK(verifyEcHelperPredecessor(*helper, *plan, packet, *stamp, i + 1, 0, true, &*context));
      auto changedContext = *context;
      changedContext[0] ^= 1;
      ASSERT_FALSE(verifyEcHelperPredecessor(*helper, *plan, packet, *stamp, i + 1, 0, true, &changedContext));
      ASSERT_FALSE(verifyEcHelperPredecessor(*helper, *plan, packet, *stamp, i + 1, 1000, true));
      ASSERT_FALSE(verifyEcHelperPredecessor(*helper, *plan, packet, *stamp, i + 1, 1, true, &*context));
    }
    prior = *stamp;
  }
  EcHelperHopResult result{helperPacket(*block), prior};
  ASSERT_OK(verifyEcHelperFinal(*helper, *plan, result, 0, true, &*context));
  ASSERT_FALSE(verifyEcHelperFinal(*helper, *plan, result, 1000, true));
  ASSERT_FALSE(verifyEcHelperFinal(*helper, *plan, result, 0, false, &*context));
  ASSERT_FALSE(ec_helper_detail::stamp(*helper, *plan, result.packet, 1000, 1030, true, &*context));
  auto old = ec_helper_detail::stamp(*helper, *plan, result.packet, 1000, 1030, true);
  ASSERT_OK(old);
  auto mixed = result;
  mixed.finalStamp = *old;
  ASSERT_FALSE(verifyEcHelperFinal(*helper, *plan, mixed, 0, true, &*context));
  mixed = result;
  mixed.finalStamp.issuedAtSeconds = 1;
  ASSERT_FALSE(verifyEcHelperFinal(*helper, *plan, mixed, 0, true, &*context));
  mixed = result;
  mixed.packet.outputs[0].data[0] ^= 1;
  ASSERT_FALSE(verifyEcHelperFinal(*helper, *plan, mixed, 0, true, &*context));
  auto renewed = receiverHopRequest(data.input, *helper, dataKey);
  ASSERT_OK(renewed);
  auto renewedContext = digestEcHelperReturnContext(*plan, renewed->request);
  ASSERT_OK(renewedContext);
  EXPECT_NE(*renewedContext, *context);
  ASSERT_FALSE(verifyEcHelperFinal(*helper, *plan, result, 0, true, &*renewedContext));
}

}  // namespace
}  // namespace hf3fs::storage
