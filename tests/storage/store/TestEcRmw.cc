#include <atomic>
#include <folly/ScopeGuard.h>
#include <folly/experimental/coro/Baton.h>
#include <folly/experimental/coro/BlockingWait.h>
#include <future>
#include <limits>
#include <openssl/hmac.h>
#include <thread>

#include "storage/ec_codec/EcCodec.h"
#include "storage/ec_scope/EcReadAuthorizationRuntime.h"
#include "tests/EcRepairTestData.h"
#include "tests/GtestHelpers.h"
#include "tests/storage/EcRmwTestAccess.h"

namespace hf3fs::storage {
namespace {
using namespace ec_rmw_detail;
using folly::coro::blockingWait;
class MemoryIo : public EcRmwIo {
 public:
  explicit MemoryIo(std::shared_ptr<const EcRmwPlan> p)
      : plan(std::move(p)) {}
  Result<Void> check() const override { return Void{}; }
  CoTryTask<std::string> readSource(uint8_t i) override {
    ++reads;
    if (throwRead) throw std::bad_alloc();
    if (i < missing) co_return makeError(StorageClientCode::kTimeout);
    co_return sources[i];
  }
  CoTryTask<Void> bindOutput(const EcRmwOutputCommitment &c) override {
    ++binds;
    commitment = c;
    if (delay) {
      entered.set_value();
      co_await resume;
    }
    co_return Void{};
  }
  CoTryTask<EcFragmentReceiptV2> writeTarget(uint8_t i, const EcIntegrityDescriptor &d, std::string bytes) override {
    ++writes;
    if (throwWrite && i == 1) throw std::bad_alloc();
    output[i] = std::move(bytes);
    const auto &p = plan->input();
    const auto &t = p.targets[i];
    EcFragmentReceiptV2 r;
    r.identity = t.identity;
    r.operationId = p.operationId;
    r.engineUuid = t.endpoint.engineUuid;
    r.targetIncarnation = t.endpoint.targetIncarnation;
    r.vChainId = {t.endpoint.chainId, ChainVer(1)};
    r.targetId = t.endpoint.targetId;
    r.length = p.shardBytes;
    r.crc32c = d.wholeCrc32c;
    r.integrityRoot = d.root;
    co_return r;
  }
  std::shared_ptr<const EcRmwPlan> plan;
  EcCodec::Shards sources, output;
  EcRmwOutputCommitment commitment;
  size_t reads = 0, binds = 0, writes = 0;
  uint8_t missing = 0;
  bool throwRead = false, throwWrite = false, delay = false;
  std::promise<void> entered;
  folly::coro::Baton resume;
};
Result<VerifiedEcRmwPlan> execution(const EcRmwKey &key, std::shared_ptr<const EcRmwPlan> plan) {
  CHECK_RESULT(grant, AuthorizationTestAccess::grant(key, *plan));
  return EcRmwAuthorization::verify(key, grant, plan, plan->worker(), Uuid::from(91, 92), EcRmwRight::Execute, 1000);
}
Result<EcRmwPlanInput> rmwDataInput(const repair_test::Data &old, std::string_view patch, uint32_t offset) {
  auto p = zeroPlan(patch, old.shards[0].size());
  p.patchOffset = offset;
  p.sourceKind = EcRmwSourceKind::Data;
  p.sourceRoot = Uuid::from(20, 1);
  p.sourcePin = Uuid::from(21, 1);
  p.sourceRevision = p.sourceGeneration = 1;
  p.sourceLogicalLength = old.logical.size();
  p.sourceLogicalSha256 = old.input.logicalSha256;
  p.lengthAtPlan = p.sourceLogicalLength;
  p.targetLogicalLength = std::max(p.sourceLogicalLength, offset + p.patchLength);
  p.targetRevision = p.targetGeneration = 2;
  for (size_t i = 0; i < p.sources.size(); ++i) {
    auto &f = p.sources[i];
    f.identity = p.targets[i].identity;
    f.endpoint = p.targets[i].endpoint;
    f.operationId = Uuid::from(22, 1);
    f.writerNamespace = p.clientNamespace;
    CHECK_RESULT(descriptor, computeEcIntegrity(f.identity, old.shards[i]));
    f.integrity = descriptor;
    p.targets[i].identity.generation = 2;
    p.targets[i].identity.allocation = Uuid::from(500 + i, 1);
  }
  return p;
}

// Independent fixed-field construction checks the historical wire bytes as
// well as the new domains; it does not use EcRmwWireCodec or private MACs.
struct RmwReferenceBytes {
  std::string bytes;
  void number(uint64_t value, size_t width) {
    for (size_t n = width; n; --n) bytes.push_back(static_cast<char>(value >> ((n - 1) * 8)));
  }
  void uuid(const Uuid &value) { bytes.append(value.asStringView()); }
  void hash(const EcSha256 &value) {
    bytes.append(reinterpret_cast<const char *>(value.data()), value.size());
  }
  void endpoint(const EcScopeEndpoint &value) {
    number(value.nodeId.toUnderType(), 4);
    number(value.chainId.toUnderType(), 4);
    number(value.targetId.toUnderType(), 8);
    uuid(value.engineUuid);
    uuid(value.targetIncarnation);
  }
  void descriptor(const EcIntegrityDescriptor &value) {
    number(value.version, 2);
    number(value.codecId, 2);
    number(value.matrixVersion, 2);
    number(value.dataShards, 2);
    number(value.parityShards, 2);
    number(value.fieldPolynomial, 2);
    number(value.blockBytes, 4);
    number(value.wholeLength, 4);
    number(value.wholeCrc32c, 4);
    number(value.blockCount, 2);
    for (const auto &block : value.blocks) {
      number(block.validLength, 4);
      number(block.crc32c, 4);
      hash(block.sha256);
    }
    hash(value.root);
  }
};
Result<std::string> rmwReferenceMac(std::string_view bytes) {
  std::array<uint8_t, 32> key{}, mac{};
  for (size_t n = 0; n < key.size(); ++n) key[n] = static_cast<uint8_t>(n + 73);
  unsigned int length = 0;
  if (!HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()), reinterpret_cast<const uint8_t *>(bytes.data()),
            bytes.size(), mac.data(), &length) || length != mac.size())
    return makeError(StatusCode::kInvalidArg);
  return std::string(reinterpret_cast<const char *>(mac.data()), mac.size());
}
Result<std::string> rmwGrantReference(const EcRmwGrantClaims &c) {
  RmwReferenceBytes fields;
  fields.number(c.version, 2);
  fields.number(c.rights, 2);
  fields.uuid(c.authority);
  fields.hash(c.planDigest);
  fields.endpoint(c.worker);
  fields.uuid(c.grantId);
  const bool receiver = c.version == kEcRmwReceiverVersion;
  if (receiver) {
    fields.uuid(c.receiver.runtime);
    fields.number(c.receiver.issuedBootMicros, 8);
    fields.number(c.receiver.expiresBootMicros, 8);
  } else {
    fields.number(c.issuedAtSeconds, 8);
    fields.number(c.expiresAtSeconds, 8);
  }
  CHECK_RESULT(mac, rmwReferenceMac(std::string(receiver ? "3FS-RMW-GRANT-v2" : "3FS-RMW-GRANT-v1") + fields.bytes));
  return fields.bytes + mac;
}
Result<EcRmwOutputCommitment> rmwCommitment(const EcRmwPlan &plan, std::string_view logical) {
  CHECK_RESULT(shards, EcCodec::encode(logical, plan.input().shardBytes));
  EcRmwOutputCommitment output;
  output.planDigest = plan.digest();
  CHECK_RESULT(logicalSha, sha256(logical));
  output.logicalSha256 = logicalSha;
  for (size_t n = 0; n < output.descriptors.size(); ++n) {
    CHECK_RESULT(descriptor, computeEcIntegrity(plan.input().targets[n].identity, shards[n]));
    output.descriptors[n] = descriptor;
  }
  return output;
}
Result<std::string> rmwComputedReference(const EcRmwPlan &plan, const EcRmwComputedCommitment &value) {
  const bool receiver = value.version == kEcRmwReceiverVersion;
  RmwReferenceBytes wire, canonical;
  canonical.bytes = receiver ? "3FS-RMW-COMPUTED-v2" : "3FS-RMW-COMPUTED-v1";
  if (receiver) {
    wire.number(value.version, 2);
    canonical.number(value.version, 2);
    canonical.uuid(value.executionGrantId);
  }
  wire.hash(value.output.planDigest);
  wire.hash(value.output.logicalSha256);
  canonical.hash(value.output.planDigest);
  canonical.hash(value.output.logicalSha256);
  canonical.endpoint(value.worker);
  for (size_t n = 0; n < value.output.descriptors.size(); ++n) {
    wire.descriptor(value.output.descriptors[n]);
    CHECK_RESULT(digest, digestEcIntegrityV2(plan.input().targets[n].identity, value.output.descriptors[n]));
    canonical.hash(digest);
  }
  wire.endpoint(value.worker);
  if (receiver) wire.uuid(value.executionGrantId);
  CHECK_RESULT(mac, rmwReferenceMac(canonical.bytes));
  return wire.bytes + mac;
}

TEST(TestEcRmw, ReceiverGrantPreservesLegacyWireAndUsesOnlyItsLocalWindow) {
  auto plan = EcRmwPlan::create(zeroPlan("receiver", 17));
  ASSERT_OK(plan);
  auto key = AuthorizationTestAccess::key();
  auto legacy = AuthorizationTestAccess::grant(*key, **plan);
  ASSERT_OK(legacy);
  const EcDataWindow window{Uuid::from(159, 1), 1000, 1100};
  auto receiver = AuthorizationTestAccess::receiverGrant(*key, **plan, window);
  ASSERT_OK(receiver);
  auto oldReference = rmwGrantReference(legacy->claims);
  auto newReference = rmwGrantReference(receiver->claims);
  ASSERT_OK(oldReference);
  ASSERT_OK(newReference);
  EXPECT_EQ(oldReference->size(), kEcRmwGrantWireBytes);
  EXPECT_EQ(newReference->size(), kEcRmwReceiverGrantWireBytes);
  EXPECT_EQ(EcRmwWireCodec::encode(*legacy), *oldReference);
  EXPECT_EQ(EcRmwWireCodec::encode(*receiver), *newReference);
  auto decoded = EcRmwWireCodec::grant(*newReference);
  ASSERT_OK(decoded);
  EXPECT_EQ(decoded->claims.receiver, window);
  EXPECT_EQ(decoded->claims.issuedAtSeconds, 0u);
  EXPECT_EQ(decoded->claims.expiresAtSeconds, 0u);
  const auto verify = [&](const EcRmwGrant &value, EcRmwRight right, EcGrantTime now) {
    return EcRmwAuthorization::verify(*key, value, *plan, (*plan)->worker(), value.claims.authority, right, now);
  };
  for (auto right : {EcRmwRight::Install, EcRmwRight::Upload, EcRmwRight::Execute, EcRmwRight::Observe}) {
    ASSERT_OK(verify(*decoded, right, EcGrantTime::receiver(window.runtime, 1000)));
    ASSERT_OK(verify(*decoded, right, EcGrantTime::receiver(window.runtime, 1099)));
    EXPECT_FALSE(verify(*decoded, right, EcGrantTime::receiver(window.runtime, 999)));
    EXPECT_FALSE(verify(*decoded, right, EcGrantTime::receiver(window.runtime, 1100)));
    EXPECT_FALSE(verify(*decoded, right, EcGrantTime::receiver(Uuid::from(159, 2), 1000)));
    EXPECT_FALSE(verify(*decoded, right, 1000));
    ASSERT_OK(verify(*legacy, right, 1000));
    EXPECT_FALSE(verify(*legacy, right, EcGrantTime::receiver(window.runtime, 1000)));
    auto single = AuthorizationTestAccess::receiverGrant(*key, **plan, window, uint16_t(right));
    ASSERT_OK(single);
    for (auto required : {EcRmwRight::Install, EcRmwRight::Upload, EcRmwRight::Execute, EcRmwRight::Observe})
      EXPECT_EQ(bool(verify(*single, required, EcGrantTime::receiver(window.runtime, 1000))), right == required);
  }
  EXPECT_FALSE(verify(*decoded, static_cast<EcRmwRight>(3), EcGrantTime::receiver(window.runtime, 1000)));
  EcRmwGrant roundTrip;
  ASSERT_OK(serde::deserialize(roundTrip, serde::serialize(*receiver)));
  EXPECT_EQ(EcRmwWireCodec::encode(roundTrip), *newReference);
  for (auto wire : {*oldReference, *newReference}) {
    EXPECT_FALSE(EcRmwWireCodec::grant(wire + "x"));
    EXPECT_FALSE(EcRmwWireCodec::grant(std::string_view(wire).substr(1)));
    wire[1] = wire.size() == kEcRmwGrantWireBytes ? 2 : 1;
    EXPECT_FALSE(EcRmwWireCodec::grant(wire));
  }
}

TEST(TestEcRmw, ReceiverGrantRejectsMixedDomainsUnboundedTimeAndChangedBindings) {
  auto plan = EcRmwPlan::create(zeroPlan("receiver", 17));
  ASSERT_OK(plan);
  auto key = AuthorizationTestAccess::key();
  const EcDataWindow window{Uuid::from(159, 1), 1000, 1100};
  auto grant = AuthorizationTestAccess::receiverGrant(*key, **plan, window);
  ASSERT_OK(grant);
  const auto now = EcGrantTime::receiver(window.runtime, 1000);
  for (int fault = 0; fault < 11; ++fault) {
    SCOPED_TRACE(fault);
    auto claims = grant->claims;
    switch (fault) {
      case 0: claims.issuedAtSeconds = 1; break;
      case 1: claims.expiresAtSeconds = 1; break;
      case 2: claims.receiver.runtime = Uuid::zero(); break;
      case 3: claims.receiver.expiresBootMicros = claims.receiver.issuedBootMicros; break;
      case 4: claims.receiver.expiresBootMicros = claims.receiver.issuedBootMicros + 300000001; break;
      case 5: claims.receiver.issuedBootMicros = std::numeric_limits<uint64_t>::max(); break;
      case 6: claims.rights = 0; break;
      case 7: claims.rights |= 16; break;
      case 8: claims.version = 3; break;
      case 9: claims.grantId = Uuid::zero(); break;
      case 10: claims.worker.nodeId = NodeId{}; break;
    }
    EXPECT_FALSE(AuthorizationTestAccess::sign(*key, claims, now));
    EXPECT_FALSE(EcRmwAuthorization::checkLifetime(claims, now));
  }
  auto maximum = window;
  maximum.expiresBootMicros = maximum.issuedBootMicros + 300000000;
  ASSERT_OK(AuthorizationTestAccess::receiverGrant(*key, **plan, maximum));
  const auto end = std::numeric_limits<uint64_t>::max();
  auto nearLimit = AuthorizationTestAccess::receiverGrant(*key, **plan, {window.runtime, end - 10, end});
  ASSERT_OK(nearLimit);
  ASSERT_OK(EcRmwAuthorization::checkLifetime(nearLimit->claims, EcGrantTime::receiver(window.runtime, end - 1)));
  EXPECT_FALSE(EcRmwAuthorization::checkLifetime(nearLimit->claims, EcGrantTime::receiver(window.runtime, end)));
  auto legacy = AuthorizationTestAccess::grant(*key, **plan);
  ASSERT_OK(legacy);
  legacy->claims.receiver = window;
  EXPECT_FALSE(AuthorizationTestAccess::sign(*key, legacy->claims, 1000));
  EXPECT_FALSE(EcRmwWireCodec::grant(EcRmwWireCodec::encode(*legacy)));
  auto mixed = *grant;
  mixed.claims.expiresAtSeconds = 1100;
  EXPECT_FALSE(EcRmwWireCodec::grant(EcRmwWireCodec::encode(mixed)));
  for (int field = 0; field < 10; ++field) {
    SCOPED_TRACE(field);
    auto changed = *grant;
    auto &c = changed.claims;
    switch (field) {
      case 0: c.authority = Uuid::from(700, 1); break;
      case 1: c.planDigest[0] ^= 1; break;
      case 2: c.worker.nodeId = NodeId(2); break;
      case 3: c.worker.chainId = ChainId(777); break;
      case 4: c.worker.targetId = TargetId(777); break;
      case 5: c.worker.engineUuid = Uuid::from(777, 1); break;
      case 6: c.worker.targetIncarnation = Uuid::from(777, 2); break;
      case 7: c.grantId = Uuid::from(777, 3); break;
      case 8: ++c.receiver.expiresBootMicros; break;
      case 9: c.receiver.runtime = Uuid::from(777, 4); break;
    }
    EXPECT_FALSE(EcRmwAuthorization::verify(*key, changed, *plan, c.worker, c.authority,
                                           EcRmwRight::Execute, EcGrantTime::receiver(c.receiver.runtime, 1000)));
  }
}

TEST(TestEcRmw, PreliminaryExecutionAuthenticationDoesNotGrantTimeValidity) {
  auto input = zeroPlan("receiver", 17);
  auto plan = EcRmwPlan::create(input);
  ASSERT_OK(plan);
  auto key = AuthorizationTestAccess::key();
  const EcDataWindow window{Uuid::from(159, 1), 1000, 1100};
  auto grant = AuthorizationTestAccess::receiverGrant(*key, **plan, window);
  ASSERT_OK(grant);
  const auto authority = grant->claims.authority;
  ASSERT_OK(AuthorizationTestAccess::authenticateExecution(*key, *grant, *plan, authority));
  EXPECT_FALSE(EcRmwAuthorization::verify(*key, *grant, *plan, (*plan)->worker(), authority,
                                         EcRmwRight::Execute, EcGrantTime::receiver(window.runtime, 1100)));
  // The preliminary result intentionally remains a MAC/identity fact only.
  ASSERT_OK(AuthorizationTestAccess::authenticateExecution(*key, *grant, *plan, authority));
  for (uint16_t rights : {uint16_t{1}, uint16_t{4}, uint16_t{5}, uint16_t{14}}) {
    auto restricted = AuthorizationTestAccess::receiverGrant(*key, **plan, window, rights);
    ASSERT_OK(restricted);
    EXPECT_FALSE(AuthorizationTestAccess::authenticateExecution(*key, *restricted, *plan, authority));
  }
  auto legacy = AuthorizationTestAccess::grant(*key, **plan);
  ASSERT_OK(legacy);
  EXPECT_FALSE(AuthorizationTestAccess::authenticateExecution(*key, *legacy, *plan, authority));
  EXPECT_FALSE(AuthorizationTestAccess::authenticateExecution(*key, *grant, nullptr, authority));
  EXPECT_FALSE(AuthorizationTestAccess::authenticateExecution(*key, *grant, *plan, Uuid::from(888, 1)));
  input.planId = Uuid::from(888, 2);
  auto other = EcRmwPlan::create(input);
  ASSERT_OK(other);
  EXPECT_FALSE(AuthorizationTestAccess::authenticateExecution(*key, *grant, *other, authority));
  auto bytes = EcRmwWireCodec::encode(*grant);
  bytes.back() ^= 1;
  auto changed = EcRmwWireCodec::grant(bytes);
  ASSERT_OK(changed);
  EXPECT_FALSE(AuthorizationTestAccess::authenticateExecution(*key, *changed, *plan, authority));
}

TEST(TestEcRmw, ComputedReceiverResultBindsTheExactExecutionAndKeepsTheLegacyDomain) {
  const std::string patch = "receiver";
  auto plan = EcRmwPlan::create(zeroPlan(patch, 17));
  ASSERT_OK(plan);
  auto key = AuthorizationTestAccess::key();
  auto execution = AuthorizationTestAccess::receiverGrant(*key, **plan, {Uuid::from(159, 1), 1000, 1100});
  ASSERT_OK(execution);
  const auto executionId = execution->claims.grantId;
  const auto otherId = Uuid::from(159, 99);
  auto otherExecution = AuthorizationTestAccess::receiverGrant(*key, **plan,
                                                              execution->claims.receiver, kEcRmwAllRights, otherId);
  ASSERT_OK(otherExecution);
  auto output = rmwCommitment(**plan, std::string(3, '\0') + patch);
  ASSERT_OK(output);
  auto legacy = AuthorizationTestAccess::computed(*key, **plan, *output);
  auto receiver = AuthorizationTestAccess::computed(*key, **plan, *output, executionId);
  ASSERT_OK(legacy);
  ASSERT_OK(receiver);
  auto oldReference = rmwComputedReference(**plan, *legacy);
  auto newReference = rmwComputedReference(**plan, *receiver);
  ASSERT_OK(oldReference);
  ASSERT_OK(newReference);
  EXPECT_EQ(oldReference->size(), kEcRmwComputedWireBytes);
  EXPECT_EQ(newReference->size(), kEcRmwReceiverComputedWireBytes);
  EXPECT_EQ(EcRmwWireCodec::encode(*legacy), *oldReference);
  EXPECT_EQ(EcRmwWireCodec::encode(*receiver), *newReference);
  ASSERT_OK(EcRmwComputationAuthorization::verify(*key, *plan, *legacy));
  ASSERT_OK(EcRmwComputationAuthorization::verify(*key, *plan, *receiver, executionId));
  EXPECT_FALSE(EcRmwComputationAuthorization::verify(*key, *plan, *receiver));
  EXPECT_FALSE(EcRmwComputationAuthorization::verify(*key, *plan, *legacy, executionId));
  EXPECT_FALSE(EcRmwComputationAuthorization::verify(*key, *plan, *receiver, otherId));
  auto changed = *receiver;
  changed.executionGrantId = otherId;
  EXPECT_FALSE(EcRmwComputationAuthorization::verify(*key, *plan, changed, otherId));
  changed = *receiver;
  changed.executionGrantId = Uuid::zero();
  EXPECT_FALSE(EcRmwComputationAuthorization::verify(*key, *plan, changed));
  EXPECT_FALSE(EcRmwWireCodec::computed(EcRmwWireCodec::encode(changed)));
  changed.version = 1;
  auto stripped = EcRmwWireCodec::computed(EcRmwWireCodec::encode(changed));
  ASSERT_OK(stripped);  // A legacy-shaped frame still carries the V2 MAC.
  EXPECT_FALSE(EcRmwComputationAuthorization::verify(*key, *plan, *stripped));
  changed = *legacy;
  changed.version = kEcRmwReceiverVersion;
  changed.executionGrantId = executionId;
  auto promoted = EcRmwWireCodec::computed(EcRmwWireCodec::encode(changed));
  ASSERT_OK(promoted);
  EXPECT_FALSE(EcRmwComputationAuthorization::verify(*key, *plan, *promoted, executionId));
  EcRmwComputedCommitment roundTrip;
  ASSERT_OK(serde::deserialize(roundTrip, serde::serialize(*receiver)));
  ASSERT_OK(EcRmwComputationAuthorization::verify(*key, *plan, roundTrip, executionId));
  EXPECT_EQ(EcRmwWireCodec::encode(roundTrip), *newReference);
  for (const auto &wire : {*oldReference, *newReference}) {
    EXPECT_FALSE(EcRmwWireCodec::computed(wire + "x"));
    EXPECT_FALSE(EcRmwWireCodec::computed(std::string_view(wire).substr(1)));
  }
  // Exact lengths and explicit V2 version do not reinterpret a V1 prefix.
  EXPECT_FALSE(EcRmwWireCodec::computed(*oldReference + std::string(18, '\0')));
  auto wrongVersion = *newReference;
  wrongVersion[1] = 1;
  EXPECT_FALSE(EcRmwWireCodec::computed(wrongVersion));
  auto missingId = *newReference;
  missingId.replace(missingId.size() - 48, 16, std::string(16, '\0'));
  EXPECT_FALSE(EcRmwWireCodec::computed(missingId));
  auto changedId = *newReference;
  changedId.replace(changedId.size() - 48, 16, otherId.asStringView());
  auto parsed = EcRmwWireCodec::computed(changedId);
  ASSERT_OK(parsed);
  EXPECT_FALSE(EcRmwComputationAuthorization::verify(*key, *plan, *parsed, otherId));
  for (int field = 0; field < 4; ++field) {
    SCOPED_TRACE(field);
    auto altered = *receiver;
    switch (field) {
      case 0: altered.output.planDigest[0] ^= 1; break;
      case 1: altered.output.logicalSha256[0] ^= 1; break;
      case 2: altered.worker.targetIncarnation = Uuid::from(159, 100); break;
      case 3: altered.output.descriptors[0].root[0] ^= 1; break;
    }
    EXPECT_FALSE(EcRmwComputationAuthorization::verify(*key, *plan, altered, executionId));
  }
}

TEST(TestEcRmw, ReconstructedDataMustMatchThePinnedRowEvenOutsideTheRetainedExtent) {
  constexpr uint32_t width = 73;
  const auto old = repair_test::makeData(width, {0, 11}, 2, 2 * width + 5);
  const auto key = AuthorizationTestAccess::key();
  for (size_t index : {0u, 2u, 9u}) {
    SCOPED_TRACE(index);
    // A full overwrite, a discarded truncate suffix, and a pure padding row.
    const std::string patch(index == 0 ? 10 * width : (index == 2 ? 0 : 1), 'x');
    auto input = rmwDataInput(old, patch, 0);
    ASSERT_OK(input);
    if (index == 2) {
      input->action = EcRmwAction::TruncateTail;
      input->targetLogicalLength = width - 1;
    }
    // Structurally valid, but inconsistent with both surviving parity rows
    // and the source bytes. The stripe SHA still matches the recovered data.
    auto different = old.shards[index];
    different[0] ^= 1;
    auto &source = input->sources[index];
    auto descriptor = computeEcIntegrity(source.identity, different);
    ASSERT_OK(descriptor);
    source.integrity = *descriptor;
    auto plan = EcRmwPlan::create(*input);
    ASSERT_OK(plan);
    auto auth = execution(*key, *plan);
    ASSERT_OK(auth);
    auto io = std::make_shared<MemoryIo>(*plan);
    io->sources = old.shards;
    if (index == 0) io->missing = 1;  // Otherwise the read fails its source check.
    ASSERT_ERROR(blockingWait(EcRmwExecution::run(*auth, patch, io)), StatusCode::kDataCorruption);
    EXPECT_EQ(io->reads, 11u);
    EXPECT_EQ(io->binds, 0u);
    EXPECT_EQ(io->writes, 0u);
  }
}

TEST(TestEcRmw, CrossRowPatchReconstructsEveryPairIncludingPaddingAndParity) {
  constexpr uint32_t width = 73, offset = width - 3;
  const auto old = repair_test::makeData(width, {0, 11}, 2, 3 * width + 5);
  const std::string patch("A\0BCDEFGH", 9);
  auto bytes = old.logical;
  bytes.replace(offset, patch.size(), patch);
  const auto expected = repair_test::makeData(width, {0, 11}, 2, bytes.size(), bytes);
  auto input = rmwDataInput(old, patch, offset);
  ASSERT_OK(input);
  auto plan = EcRmwPlan::create(*input);
  ASSERT_OK(plan);
  auto key = AuthorizationTestAccess::key();
  auto auth = execution(*key, *plan);
  ASSERT_OK(auth);
  for (size_t a = 0; a < 11; ++a) {
    for (size_t b = a + 1; b < 12; ++b) {
      SCOPED_TRACE(::testing::Message() << a << "," << b);
      auto io = std::make_shared<MemoryIo>(*plan);
      io->sources = old.shards;
      io->sources[a].back() ^= 1;
      io->sources[b].back() ^= 1;
      auto sealed = blockingWait(EcRmwExecution::run(*auth, patch, io));
      ASSERT_OK(sealed);
      EXPECT_EQ(io->reads, a == 10 ? 10u : (b == 11 ? 11u : 12u));
      EXPECT_EQ(io->binds, 1u);
      EXPECT_EQ(io->writes, 12u);
      EXPECT_EQ(io->output, expected.shards);
      EXPECT_EQ(sealed->commitment.logicalSha256, expected.input.logicalSha256);
    }
  }
}

TEST(TestEcRmw, SparseVisibleSuffixFullOverwriteAndTruncateRetainExactBytes) {
  constexpr uint32_t width = kEcIntegrityBlockBytes + 37, visible = 6 * width + 17;
  const auto old = repair_test::makeData(width, {0, 11}, 2, 2 * width + 3);
  auto key = AuthorizationTestAccess::key();
  for (const auto &[offset, length] :
       {std::pair{5 * width, 19u}, std::pair{0u, 10 * width}, std::pair{0u, 0u}}) {
    SCOPED_TRACE(::testing::Message() << offset << "," << length);
    const std::string patch(length, 'X');
    auto input = rmwDataInput(old, patch, offset);
    ASSERT_OK(input);
    input->lengthAtPlan = visible;
    input->targetLogicalLength = std::max(visible, offset + length);
    if (!length) {
      input->action = EcRmwAction::TruncateTail;
      input->targetLogicalLength = width + 2;
    }
    auto bytes = old.logical;
    bytes.resize(input->targetLogicalLength, '\0');
    bytes.replace(offset, length, patch);
    const auto expected = repair_test::makeData(width, {0, 11}, 2, bytes.size(), bytes);
    auto plan = EcRmwPlan::create(*input);
    ASSERT_OK(plan);
    auto auth = execution(*key, *plan);
    ASSERT_OK(auth);
    auto io = std::make_shared<MemoryIo>(*plan);
    io->sources = old.shards;
    io->missing = 2;
    auto sealed = blockingWait(EcRmwExecution::run(*auth, patch, io));
    ASSERT_OK(sealed);
    EXPECT_EQ(io->reads, 12u);
    EXPECT_EQ(io->output, expected.shards);
    EXPECT_EQ(sealed->commitment.logicalSha256, expected.input.logicalSha256);
    // A stale logical commitment must fail even for a complete overwrite.
    input->sourceLogicalSha256.back() ^= 1;
    auto stale = EcRmwPlan::create(*input);
    ASSERT_OK(stale);
    auto staleAuth = execution(*key, *stale);
    ASSERT_OK(staleAuth);
    auto failed = std::make_shared<MemoryIo>(*stale);
    failed->sources = old.shards;
    ASSERT_ERROR(blockingWait(EcRmwExecution::run(*staleAuth, patch, failed)), StatusCode::kDataCorruption);
    EXPECT_EQ(failed->binds, 0u);
    EXPECT_EQ(failed->writes, 0u);
  }
}

TEST(TestEcRmw, FullOverwriteStillRejectsNonzeroPhysicalPadding) {
  constexpr uint32_t width = 73;
  auto old = repair_test::makeData(width, {0, 11}, 2, width + 3);
  // Every descriptor and both parity equations are valid for the physical
  // bytes, and the prefix SHA matches. The first padding byte must be zero.
  const auto longer = old.logical + '!';
  old.shards = repair_test::makeData(width, {0, 11}, 2, longer.size(), longer).shards;
  const std::string patch(10 * width, 'x');
  auto input = rmwDataInput(old, patch, 0);
  ASSERT_OK(input);
  auto plan = EcRmwPlan::create(*input);
  ASSERT_OK(plan);
  auto key = AuthorizationTestAccess::key();
  auto auth = execution(*key, *plan);
  ASSERT_OK(auth);
  auto io = std::make_shared<MemoryIo>(*plan);
  io->sources = old.shards;
  ASSERT_ERROR(blockingWait(EcRmwExecution::run(*auth, patch, io)), StatusCode::kDataCorruption);
  EXPECT_EQ(io->binds, 0u);
  EXPECT_EQ(io->writes, 0u);
}

TEST(TestEcRmw, ExactPlanRightsPatchAndSparseTail) {
  const std::string patch = "replacement";
  auto p = zeroPlan(patch);
  p.lengthAtPlan = 1000;
  p.targetLogicalLength = 1000;
  auto plan = EcRmwPlan::create(p);
  ASSERT_OK(plan);
  auto truncated = p;
  truncated.targetLogicalLength = p.patchOffset + p.patchLength;
  EXPECT_FALSE(EcRmwPlan::create(truncated));
  auto reused = p;
  reused.targets[1].identity.allocation = reused.targets[0].identity.allocation;
  EXPECT_FALSE(EcRmwPlan::create(reused));
  auto key = AuthorizationTestAccess::key();
  auto upload = AuthorizationTestAccess::grant(*key, **plan, uint16_t(EcRmwRight::Upload));
  ASSERT_OK(upload);
  EXPECT_FALSE(EcRmwAuthorization::verify(*key,
                                          *upload,
                                          *plan,
                                          (*plan)->worker(),
                                          Uuid::from(91, 92),
                                          EcRmwRight::Execute,
                                          1000));
  auto other = (*plan)->worker();
  other.targetIncarnation = Uuid::from(999, 1);
  EXPECT_FALSE(EcRmwAuthorization::verify(*key, *upload, *plan, other, Uuid::from(91, 92), EcRmwRight::Upload, 1000));
  EXPECT_FALSE(EcRmwAuthorization::verify(*key,
                                          *upload,
                                          *plan,
                                          (*plan)->worker(),
                                          Uuid::from(91, 92),
                                          EcRmwRight::Upload,
                                          1100));
  const auto wire = EcRmwWireCodec::encode(EcRmwPlanWire{p});
  ASSERT_EQ(wire.size(), kEcRmwPlanWireBytes);
  auto decoded = EcRmwWireCodec::plan(wire);
  ASSERT_OK(decoded);
  auto roundtrip = EcRmwPlan::create(decoded->input);
  ASSERT_OK(roundtrip);
  EXPECT_EQ((*roundtrip)->digest(), (*plan)->digest());
  EXPECT_FALSE(EcRmwWireCodec::plan(wire + "x"));
  EXPECT_FALSE(EcRmwWireCodec::plan(std::string_view(wire).substr(1)));
  auto grantWire = EcRmwWireCodec::encode(*upload);
  ASSERT_EQ(grantWire.size(), kEcRmwGrantWireBytes);
  grantWire.back() ^= 1;
  auto corrupt = EcRmwWireCodec::grant(grantWire);
  ASSERT_OK(corrupt);
  EXPECT_FALSE(EcRmwAuthorization::verify(*key,
                                          *corrupt,
                                          *plan,
                                          (*plan)->worker(),
                                          Uuid::from(91, 92),
                                          EcRmwRight::Upload,
                                          1000));
  EcRmwInstallReq install;
  install.plan.input = p;
  install.grant = *upload;
  auto binary = serde::serialize(install);
  EcRmwInstallReq parsed;
  ASSERT_OK(serde::deserialize(parsed, binary));  // Zero omits source grants, not invalid nil credentials.
  auto buffer = EcRmwPatchBuffer::create(*plan);
  ASSERT_OK(buffer);
  ASSERT_OK((*buffer)->put(0, patch));
  ASSERT_OK((*buffer)->put(0, patch));
  EXPECT_FALSE((*buffer)->put(0, std::string(patch.size(), 'x')));
  auto bytes = (*buffer)->finish();
  ASSERT_OK(bytes);
  {
    // Record the maximum upload's storage, independently of process RSS.
    constexpr uint32_t maxPatch = kEcRmwMaxPatchBlocks * kEcRmwPatchBlockBytes;
    auto largest = zeroPlan(std::string(maxPatch, 'p'), kEcFragmentRpcMaxBytes);
    largest.patchOffset = 0;
    largest.targetLogicalLength = maxPatch;
    auto full = EcRmwPlan::create(largest);
    ASSERT_OK(full);
    ASSERT_EQ((*full)->patchBlocks(), kEcRmwMaxPatchBlocks);
    auto buffer = EcRmwPatchBuffer::create(*full);
    ASSERT_OK(buffer);
    const auto capacity = (*buffer)->capacity();
    EXPECT_GE(capacity, maxPatch);
    EXPECT_LT(capacity, EcRmwJobLease::kBytes);
    RecordProperty("maximum_patch_capacity_bytes", std::to_string(capacity));
  }
  auto auth = execution(*key, *plan);
  ASSERT_OK(auth);
  auto io = std::make_shared<MemoryIo>(*plan);
  auto result = blockingWait(EcRmwExecution::run(*auth, std::move(*bytes), io));
  ASSERT_OK(result);
  std::string expected(1000, '\0');
  expected.replace(3, patch.size(), patch);
  auto encoded = EcCodec::encode(expected, p.shardBytes);
  ASSERT_OK(encoded);
  EXPECT_EQ(io->output, *encoded);
  EXPECT_EQ(io->reads, 0);
  EXPECT_EQ(io->writes, 12);
}
TEST(TestEcRmw, DataRecoveryUsesParityAndKeepsReadOomDistinctFromMutationUnknown) {
  const std::string patch = "patch";
  auto p = zeroPlan(patch, 31);
  std::string source(301, 'o');
  auto encoded = EcCodec::encode(source, 31);
  ASSERT_OK(encoded);
  p.sourceKind = EcRmwSourceKind::Data;
  p.sourceRoot = Uuid::from(20, 1);
  p.sourcePin = Uuid::from(21, 1);
  p.sourceRevision = 1;
  p.sourceGeneration = 1;
  p.sourceLogicalLength = source.size();
  p.sourceLogicalSha256 = *sha256(source);
  p.lengthAtPlan = source.size();
  p.targetLogicalLength = source.size();
  p.targetRevision = 2;
  p.targetGeneration = 2;
  for (size_t i = 0; i < 12; ++i) {
    auto &f = p.sources[i];
    f.identity = p.targets[i].identity;
    f.endpoint = p.targets[i].endpoint;
    f.operationId = Uuid::from(22, 1);
    f.writerNamespace = p.clientNamespace;
    f.integrity = *computeEcIntegrity(f.identity, (*encoded)[i]);
    p.targets[i].identity.generation = 2;
    p.targets[i].identity.allocation = Uuid::from(500 + i, 1);
  }
  auto plan = EcRmwPlan::create(p);
  ASSERT_OK(plan);
  auto key = AuthorizationTestAccess::key();
  auto dataWire = EcRmwWireCodec::encode(EcRmwPlanWire{p});
  ASSERT_EQ(dataWire.size(), kEcRmwPlanWireBytes);
  auto dataDecoded = EcRmwWireCodec::plan(dataWire);
  ASSERT_OK(dataDecoded);
  auto dataPlan = EcRmwPlan::create(dataDecoded->input);
  ASSERT_OK(dataPlan);
  EXPECT_EQ((*dataPlan)->digest(), (*plan)->digest());

  auto auth = execution(*key, *plan);
  ASSERT_OK(auth);
  auto io = std::make_shared<MemoryIo>(*plan);
  io->sources = *encoded;
  io->missing = 2;
  auto result = blockingWait(EcRmwExecution::run(*auth, patch, io));
  ASSERT_OK(result);
  source.replace(3, patch.size(), patch);
  auto expected = EcCodec::encode(source, 31);
  ASSERT_OK(expected);
  EXPECT_EQ(io->output, *expected);
  EXPECT_EQ(io->reads, 12);
  auto tail = p;
  tail.action = EcRmwAction::TruncateTail;
  tail.patchOffset = 0;
  tail.patchLength = 0;
  tail.patchSha256 = *sha256({});
  tail.targetLogicalLength = 117;
  auto tailPlan = EcRmwPlan::create(tail);
  ASSERT_OK(tailPlan);
  auto tailAuth = execution(*key, *tailPlan);
  ASSERT_OK(tailAuth);
  auto tailIo = std::make_shared<MemoryIo>(*tailPlan);
  tailIo->sources = *encoded;
  tailIo->missing = 2;
  auto tailResult = blockingWait(EcRmwExecution::run(*tailAuth, {}, tailIo));
  ASSERT_OK(tailResult);
  auto tailBytes = EcCodec::encode(std::string(117, 'o'), 31);
  ASSERT_OK(tailBytes);
  EXPECT_EQ(tailIo->output, *tailBytes);
  auto stamp = AuthorizationTestAccess::computed(*key, **tailPlan, tailResult->commitment);
  ASSERT_OK(stamp);
  const auto stampWire = EcRmwWireCodec::encode(*stamp);
  ASSERT_EQ(stampWire.size(), kEcRmwComputedWireBytes);
  auto stampRead = EcRmwWireCodec::computed(stampWire);
  ASSERT_OK(stampRead);
  ASSERT_OK(EcRmwComputationAuthorization::verify(*key, *tailPlan, *stampRead));

  io->throwRead = true;
  auto readFailed = blockingWait(EcRmwExecution::run(*auth, patch, io));
  ASSERT_FALSE(readFailed);
  EXPECT_EQ(readFailed.error().code(), StatusCode::kNotEnoughMemory);
  io->throwRead = false;
  io->throwWrite = true;
  auto writeFailed = blockingWait(EcRmwExecution::run(*auth, patch, io));
  ASSERT_FALSE(writeFailed);
  EXPECT_EQ(writeFailed.error().code(), StorageCode::kEcSealOutcomeUnknown);
}
TEST(TestEcRmw, ShortSubmitAndStopJoinTheActualOwnedTask) {
  const std::string patch = "owned";
  auto plan = EcRmwPlan::create(zeroPlan(patch));
  ASSERT_OK(plan);
  auto key = AuthorizationTestAccess::key();
  auto grant = AuthorizationTestAccess::grant(*key, **plan);
  ASSERT_OK(grant);
  auto runtime = EcRmwRuntime::create(key, Uuid::from(91, 92), (*plan)->worker().nodeId, [] { return uint64_t(1000); });
  ASSERT_OK(runtime);
  auto io = std::make_shared<MemoryIo>(*plan);
  io->delay = true;
  auto entered = io->entered.get_future();
  auto cleanup = folly::makeGuard([&] {
    io->resume.post();
    auto joined = (*runtime)->stopAndJoin();
    EXPECT_TRUE(bool(joined)) << (joined ? "" : joined.error().describe());
  });
  ASSERT_OK(RuntimeTestAccess::install(**runtime, *plan, *grant, io));
  ASSERT_OK((*runtime)->put((*plan)->input().planId, *grant, 0, patch));
  ASSERT_OK((*runtime)->submit((*plan)->input().planId, *grant));
  ASSERT_EQ(entered.wait_for(std::chrono::seconds(2)), std::future_status::ready);
  auto running = (*runtime)->query((*plan)->input().planId, *grant);
  ASSERT_OK(running);
  EXPECT_EQ(running->state, EcRmwLocalState::Running);
  auto stopped = std::async(std::launch::async, [&] { return (*runtime)->stopAndJoin(); });
  EXPECT_EQ(stopped.wait_for(std::chrono::milliseconds(20)), std::future_status::timeout);
  io->resume.post();
  ASSERT_OK(stopped.get());
  auto done = (*runtime)->query((*plan)->input().planId, *grant);
  ASSERT_OK(done);
  EXPECT_EQ(done->state, EcRmwLocalState::Complete);
  EXPECT_EQ(done->error, StatusCode::kOK);
  ASSERT_TRUE(done->sealed);
  EXPECT_EQ(io->binds, 1);
  EXPECT_EQ(io->writes, 12);
  std::atomic<uint64_t> clock{1000};
  auto idle = EcRmwRuntime::create(key, Uuid::from(91, 92), (*plan)->worker().nodeId, [&] { return clock.load(); });
  ASSERT_OK(idle);
  auto closeIdle = folly::makeGuard([&] {
    auto joined = (*idle)->stopAndJoin();
    EXPECT_TRUE(bool(joined)) << (joined ? "" : joined.error().describe());
  });
  auto held = std::make_shared<MemoryIo>(*plan);
  std::weak_ptr<EcRmwIo> lifetime = held;
  ASSERT_OK(RuntimeTestAccess::install(**idle, *plan, *grant, held));
  held.reset();
  clock.store(1101);
  auto renewed = AuthorizationTestAccess::grant(*key, **plan, kEcRmwAllRights, 1101);
  ASSERT_OK(renewed);
  const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(2);
  for (;;) {
    auto observed = (*idle)->query((*plan)->input().planId, *renewed);
    ASSERT_OK(observed);
    if (observed->state == EcRmwLocalState::Complete) {
      EXPECT_NE(observed->error, StatusCode::kOK);
      break;
    }
    ASSERT_LT(std::chrono::steady_clock::now(), until);
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  EXPECT_TRUE(lifetime.expired());  // Receiving never submitted: old scope/lease no longer retained.
}

TEST(TestEcRmw, CompletionNotificationNeverSubstitutesForAValidatedObservation) {
  using namespace std::chrono_literals;
  const std::string patch = "observe";
  const auto plan = EcRmwPlan::create(zeroPlan(patch));
  ASSERT_OK(plan);
  const auto id = (*plan)->input().planId;
  auto key = AuthorizationTestAccess::key();
  auto grant = AuthorizationTestAccess::grant(*key, **plan);
  auto observe = AuthorizationTestAccess::grant(*key, **plan, uint16_t(EcRmwRight::Observe));
  auto execute = AuthorizationTestAccess::grant(*key, **plan, uint16_t(EcRmwRight::Execute));
  ASSERT_OK(grant);
  ASSERT_OK(observe);
  ASSERT_OK(execute);
  for (bool fail : {false, true}) {
    SCOPED_TRACE(fail);
    std::atomic<uint64_t> clock{1000};
    auto runtime = EcRmwRuntime::create(key, Uuid::from(91, 92), (*plan)->worker().nodeId, [&] { return clock.load(); });
    ASSERT_OK(runtime);
    auto io = std::make_shared<MemoryIo>(*plan);
    io->delay = true;
    io->throwWrite = fail;
    auto entered = io->entered.get_future();
    auto cleanup = folly::makeGuard([&] {
      io->resume.post();
      auto joined = (*runtime)->stopAndJoin();
      EXPECT_TRUE(bool(joined));
    });
    auto wait = [&] { return blockingWait((*runtime)->waitForCompletion(id, *observe)); };
    auto registration = [&]() -> std::optional<folly::CancellationToken> {
      const auto deadline = std::chrono::steady_clock::now() + 2s;
      do {
        if (auto token = RuntimeTestAccess::observer(**runtime)) return token;
        std::this_thread::sleep_for(100us);
      } while (std::chrono::steady_clock::now() < deadline);
      return {};
    };
    ASSERT_ERROR(wait(), StatusCode::kKVStoreNotFound);
    ASSERT_OK(RuntimeTestAccess::install(**runtime, *plan, *grant, io));
    auto receiving = wait();
    ASSERT_OK(receiving);
    EXPECT_EQ(receiving->state, EcRmwLocalState::Receiving);
    ASSERT_FALSE(RuntimeTestAccess::observer(**runtime));
    ASSERT_OK((*runtime)->put(id, *grant, 0, patch));
    ASSERT_OK((*runtime)->submit(id, *grant));
    ASSERT_EQ(entered.wait_for(2s), std::future_status::ready);
    ASSERT_ERROR(blockingWait((*runtime)->waitForCompletion(id, *execute)), StatusCode::kAuthenticationFail);
    ASSERT_FALSE(RuntimeTestAccess::observer(**runtime));

    // A timeout is a fresh Running observation. It cannot complete the job.
    auto timed = std::async(std::launch::async, wait);
    auto timer = registration();
    ASSERT_TRUE(timer);
    ASSERT_ERROR(wait(), StorageClientCode::kResourceBusy);
    auto concurrent = (*runtime)->query(id, *observe);
    ASSERT_OK(concurrent);
    EXPECT_EQ(concurrent->state, EcRmwLocalState::Running);
    auto observed = timed.get();
    ASSERT_OK(observed);
    EXPECT_EQ(observed->state, EcRmwLocalState::Running);
    EXPECT_FALSE(timer->isCancellationRequested());
    ASSERT_FALSE(RuntimeTestAccess::observer(**runtime));

    auto expires = std::async(std::launch::async, wait);
    ASSERT_TRUE(registration());
    clock.store(1100);
    ASSERT_ERROR(expires.get(), StatusCode::kAuthenticationFail);
    clock.store(1000);
    auto pending = std::async(std::launch::async, wait);
    auto token = registration();
    ASSERT_TRUE(token);
    io->resume.post();
    auto done = pending.get();
    ASSERT_OK(done);
    EXPECT_TRUE(token->isCancellationRequested());
    EXPECT_EQ(done->state, EcRmwLocalState::Complete);
    EXPECT_EQ(done->error, fail ? StorageCode::kEcSealOutcomeUnknown : StatusCode::kOK);
    EXPECT_EQ(done->sealed.has_value(), !fail);
    ASSERT_OK((*runtime)->stopAndJoin());
    auto replay = wait();
    ASSERT_OK(replay);
    EXPECT_EQ(replay->error, done->error);
    EXPECT_EQ(replay->state, EcRmwLocalState::Complete);
    EXPECT_EQ(io->binds, 1);
    EXPECT_EQ(io->writes, fail ? 2 : 12);
  }
}

TEST(TestEcRmw, ReceiverReplayPreservesRunningAndCompletedLegacyJob) {
  const std::string patch = "mixed-version";
  auto plan = EcRmwPlan::create(zeroPlan(patch, 31));
  ASSERT_OK(plan);
  const auto id = (*plan)->input().planId;
  const auto node = (*plan)->worker().nodeId;
  auto key = AuthorizationTestAccess::key();
  auto legacy = AuthorizationTestAccess::grant(*key, **plan);
  ASSERT_OK(legacy);

  std::array<uint8_t, 32> bytes{};
  bytes.fill(17);
  auto dataKey = std::make_shared<const EcCapabilityKey>(std::span<const uint8_t, 32>(bytes));
  auto receiver = EcReadAuthorizationRuntime::create(dataKey, node, 1000000,
                                                     [] { return std::optional<uint64_t>{1000000}; });
  ASSERT_OK(receiver);
  const EcStageClockReq request{node, Uuid::from(163, 1), 1000000};
  auto sample = (*receiver)->sampleStageClock(request);
  ASSERT_OK(sample);
  ASSERT_OK(verifyEcStageClockSample(*dataKey, *sample, request));
  auto fresh = AuthorizationTestAccess::receiverGrant(*key, **plan, sample->window,
                                                      kEcRmwAllRights, Uuid::from(163, 2));
  ASSERT_OK(fresh);
  auto instant = (*receiver)->sampleGrantTime();
  ASSERT_OK(instant);
  for (auto right : {EcRmwRight::Install, EcRmwRight::Upload, EcRmwRight::Execute, EcRmwRight::Observe}) {
    ASSERT_OK(EcRmwAuthorization::verify(*key, *fresh, *plan, (*plan)->worker(),
                                         fresh->claims.authority, right, *instant));
  }

  auto io = std::make_shared<MemoryIo>(*plan);
  auto replacement = std::make_shared<MemoryIo>(*plan);
  io->delay = true;
  auto entered = io->entered.get_future();
  std::atomic<size_t> wallCalls{0};
  auto runtime = EcRmwRuntime::create(key, legacy->claims.authority, node, [&] {
    ++wallCalls;
    return uint64_t{1000};
  }, *receiver);
  ASSERT_OK(runtime);
  auto cleanup = folly::makeGuard([&] {
    io->resume.post();
    EXPECT_TRUE(bool((*runtime)->stopAndJoin()));
  });
  ASSERT_OK(RuntimeTestAccess::install(**runtime, *plan, *legacy, io));
  ASSERT_OK((*runtime)->put(id, *legacy, 0, patch));
  ASSERT_OK((*runtime)->submit(id, *legacy));
  // The gate, not a timing interval, fixes the worker at its actual Bind call.
  // Both authorization clocks stay constant; this is not an expiry test.
  ASSERT_EQ(entered.wait_for(std::chrono::seconds(2)), std::future_status::ready);
  auto running = (*runtime)->query(id, *legacy);
  ASSERT_OK(running);
  ASSERT_EQ(running->state, EcRmwLocalState::Running);
  ASSERT_FALSE(running->sealed);
  EXPECT_EQ(io->binds, 1u);
  EXPECT_EQ(io->writes, 0u);

  const auto replay = [&] {
    const auto before = wallCalls.load();
    auto prepared = (*runtime)->prepareInstall(*plan, *fresh);
    ASSERT_OK(prepared);  // The new grant is authentic and locally unexpired.
    ASSERT_FALSE(prepared->needed);
    EXPECT_FALSE(prepared->renewal);
    // StorageOperator follows needed=false with Query. It must not turn a
    // mixed-version observation into replacement or a legacy-clock fallback.
    ASSERT_ERROR((*runtime)->query(id, *fresh), StatusCode::kAuthenticationFail);
    ASSERT_ERROR((*runtime)->put(id, *fresh, 0, patch), StatusCode::kAuthenticationFail);
    ASSERT_ERROR((*runtime)->submit(id, *fresh), StatusCode::kAuthenticationFail);
    // Also exercise the final install guard if an installer already passed
    // admission. The existing Running/successful job must still be retained.
    ASSERT_OK(RuntimeTestAccess::install(**runtime, *plan, *fresh, replacement));
    EXPECT_EQ(wallCalls.load(), before);
    EXPECT_EQ(replacement->reads, 0u);
    EXPECT_EQ(replacement->binds, 0u);
    EXPECT_EQ(replacement->writes, 0u);
  };
  ASSERT_NO_FATAL_FAILURE(replay());
  auto retained = (*runtime)->query(id, *legacy);
  ASSERT_OK(retained);
  EXPECT_EQ(retained->planId, running->planId);
  EXPECT_EQ(retained->planDigest, running->planDigest);
  EXPECT_EQ(retained->state, EcRmwLocalState::Running);
  EXPECT_EQ(retained->received, running->received);
  EXPECT_EQ(retained->error, running->error);
  EXPECT_FALSE(retained->sealed);
  EXPECT_EQ(io->binds, 1u);
  EXPECT_EQ(io->writes, 0u);

  io->resume.post();
  // Wait for actual completion. The deadline only bounds a broken worker;
  // neither a notification nor an observation timeout satisfies this loop.
  const auto watchdog = std::chrono::steady_clock::now() + std::chrono::seconds(2);
  auto done = (*runtime)->query(id, *legacy);
  ASSERT_OK(done);
  while (done->state != EcRmwLocalState::Complete) {
    ASSERT_LT(std::chrono::steady_clock::now(), watchdog);
    done = blockingWait((*runtime)->waitForCompletion(id, *legacy));
    ASSERT_OK(done);
  }
  ASSERT_EQ(done->error, StatusCode::kOK);
  ASSERT_TRUE(done->sealed);
  const auto output = io->output;
  ASSERT_NO_FATAL_FAILURE(replay());
  auto completed = (*runtime)->query(id, *legacy);
  ASSERT_OK(completed);
  EXPECT_EQ(completed->planId, done->planId);
  EXPECT_EQ(completed->planDigest, done->planDigest);
  EXPECT_EQ(completed->state, EcRmwLocalState::Complete);
  EXPECT_EQ(completed->received, done->received);
  EXPECT_EQ(completed->error, done->error);
  ASSERT_TRUE(completed->sealed);
  EXPECT_EQ(completed->sealed->commitment.planDigest, done->sealed->commitment.planDigest);
  EXPECT_EQ(completed->sealed->commitment.logicalSha256, done->sealed->commitment.logicalSha256);
  for (size_t n = 0; n < done->sealed->receipts.size(); ++n) {
    EXPECT_EQ(serde::serialize(completed->sealed->commitment.descriptors[n]),
              serde::serialize(done->sealed->commitment.descriptors[n]));
    EXPECT_EQ(serde::serialize(completed->sealed->receipts[n]), serde::serialize(done->sealed->receipts[n]));
  }
  ASSERT_OK((*runtime)->stopAndJoin());
  EXPECT_EQ(io->output, output);
  EXPECT_EQ(io->reads, 0u);
  EXPECT_EQ(io->binds, 1u);
  EXPECT_EQ(io->writes, 12u);
  EXPECT_EQ(replacement->reads, 0u);
  EXPECT_EQ(replacement->binds, 0u);
  EXPECT_EQ(replacement->writes, 0u);
}

TEST(TestEcRmw, TransportAffinityRejectsMutationsButKeepsQueryAndJoin) {
  using Policy = EcRmwRuntime::TransportPolicy;
  const std::string patch = "transport-owned";
  auto plan = EcRmwPlan::create(zeroPlan(patch));
  ASSERT_OK(plan);
  auto key = AuthorizationTestAccess::key();
  auto grant = AuthorizationTestAccess::grant(*key, **plan);
  ASSERT_OK(grant);
  auto runtime = EcRmwRuntime::create(key, Uuid::from(91, 92), (*plan)->worker().nodeId, [] { return uint64_t(1000); });
  ASSERT_OK(runtime);
  auto io = std::make_shared<MemoryIo>(*plan);
  io->delay = true;
  auto entered = io->entered.get_future();
  auto cleanup = folly::makeGuard([&] {
    io->resume.post();
    EXPECT_TRUE(bool((*runtime)->stopAndJoin()));
  });
  // Real Runtime worker/session state with memory IO, not an RDMA network test.
  ASSERT_OK(RuntimeTestAccess::install(**runtime, *plan, *grant, io, Policy::RdmaOnly));
  ASSERT_ERROR((*runtime)->prepareInstall(*plan, *grant, Policy::TcpOnly), StatusCode::kTokenMismatch);
  ASSERT_ERROR((*runtime)->put((*plan)->input().planId, *grant, 0, patch), StatusCode::kTokenMismatch);
  auto receiving = (*runtime)->query((*plan)->input().planId, *grant);
  ASSERT_OK(receiving);
  EXPECT_EQ(receiving->state, EcRmwLocalState::Receiving);
  EXPECT_EQ(receiving->received.count(), 0);
  ASSERT_OK((*runtime)->put((*plan)->input().planId, *grant, 0, patch, Policy::RdmaOnly));
  ASSERT_ERROR((*runtime)->submit((*plan)->input().planId, *grant), StatusCode::kTokenMismatch);
  ASSERT_OK((*runtime)->submit((*plan)->input().planId, *grant, Policy::RdmaOnly));
  ASSERT_EQ(entered.wait_for(std::chrono::seconds(2)), std::future_status::ready);
  ASSERT_ERROR((*runtime)->prepareInstall(*plan, *grant), StatusCode::kTokenMismatch);
  auto replay = (*runtime)->prepareInstall(*plan, *grant, Policy::RdmaOnly);
  ASSERT_OK(replay);
  EXPECT_FALSE(replay->needed);  // Matching replay observes; it cannot start another job.
  auto running = (*runtime)->query((*plan)->input().planId, *grant);
  ASSERT_OK(running);
  EXPECT_EQ(running->state, EcRmwLocalState::Running);
  auto stopped = std::async(std::launch::async, [&] { return (*runtime)->stopAndJoin(); });
  EXPECT_EQ(stopped.wait_for(std::chrono::milliseconds(20)), std::future_status::timeout);
  io->resume.post();
  ASSERT_OK(stopped.get());
  auto done = (*runtime)->query((*plan)->input().planId, *grant);
  ASSERT_OK(done);
  EXPECT_EQ(done->state, EcRmwLocalState::Complete);
  EXPECT_EQ(done->error, StatusCode::kOK);
  EXPECT_EQ(io->binds, 1);
  EXPECT_EQ(io->writes, 12);
}

TEST(TestEcRmw, TransportInstallReservationSurvivesAdmissionGap) {
  using Policy = EcRmwRuntime::TransportPolicy;
  const std::string patch = "reserved";
  auto first = EcRmwPlan::create(zeroPlan(patch));
  ASSERT_OK(first);
  auto input = zeroPlan(patch);
  input.planId = Uuid::from(205, 206);
  input.operationId = Uuid::from(211, 212);
  auto second = EcRmwPlan::create(input);
  ASSERT_OK(second);
  auto key = AuthorizationTestAccess::key();
  auto firstGrant = AuthorizationTestAccess::grant(*key, **first);
  auto secondGrant = AuthorizationTestAccess::grant(*key, **second);
  ASSERT_OK(firstGrant);
  ASSERT_OK(secondGrant);
  auto runtime = EcRmwRuntime::create(key, Uuid::from(91, 92), (*first)->worker().nodeId, [] { return uint64_t(1000); });
  ASSERT_OK(runtime);
  auto firstIo = std::make_shared<MemoryIo>(*first);
  auto secondIo = std::make_shared<MemoryIo>(*second);
  ASSERT_OK(RuntimeTestAccess::install(**runtime, *first, *firstGrant, firstIo));
  std::promise<Result<EcRmwRuntime::Preparation>> prepared;
  auto atGap = prepared.get_future();
  std::promise<void> resume;
  auto resumeFuture = resume.get_future();
  std::future<Result<Void>> late;
  bool unblocked = false;
  auto cleanup = folly::makeGuard([&] {
    if (!unblocked) resume.set_value();
    if (late.valid()) late.wait();
    EXPECT_TRUE(bool((*runtime)->stopAndJoin()));
  });
  // An actual concurrent installer pauses after Runtime has released its idle
  // Entry, at the production admission-await boundary (no synthetic result).
  late = std::async(std::launch::async, [&]() -> Result<Void> {
    auto wanted = (*runtime)->prepareInstall(*first, *firstGrant, Policy::TcpOnly);
    const bool continueInstall = wanted && wanted->needed;
    prepared.set_value(std::move(wanted));
    resumeFuture.wait();
    if (!continueInstall) return makeError(StatusCode::kInvalidArg);
    return RuntimeTestAccess::install(**runtime, *first, *firstGrant, firstIo);
  });
  ASSERT_EQ(atGap.wait_for(std::chrono::seconds(2)), std::future_status::ready);
  auto preparedFirst = atGap.get();
  ASSERT_OK(preparedFirst);
  ASSERT_TRUE(preparedFirst->needed);
  ASSERT_ERROR((*runtime)->query((*first)->input().planId, *firstGrant), StatusCode::kKVStoreNotFound);
  ASSERT_ERROR((*runtime)->prepareInstall(*first, *firstGrant, Policy::RdmaOnly), StatusCode::kTokenMismatch);
  auto preparedSecond = (*runtime)->prepareInstall(*second, *secondGrant, Policy::RdmaOnly);
  ASSERT_OK(preparedSecond);
  ASSERT_TRUE(preparedSecond->needed);
  ASSERT_OK(RuntimeTestAccess::install(**runtime, *second, *secondGrant, secondIo, Policy::RdmaOnly));
  resume.set_value();
  unblocked = true;
  ASSERT_ERROR(late.get(), StatusCode::kTokenMismatch);
  auto retained = (*runtime)->query((*second)->input().planId, *secondGrant);
  ASSERT_OK(retained);
  EXPECT_EQ(retained->state, EcRmwLocalState::Receiving);
  EXPECT_EQ(retained->received.count(), 0);
  ASSERT_ERROR((*runtime)->put((*second)->input().planId, *secondGrant, 0, patch), StatusCode::kTokenMismatch);
  ASSERT_OK((*runtime)->put((*second)->input().planId, *secondGrant, 0, patch, Policy::RdmaOnly));
  EXPECT_EQ(firstIo->binds, 0);
  EXPECT_EQ(secondIo->binds, 0);
}
}  // namespace
}  // namespace hf3fs::storage
