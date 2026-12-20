#include <functional>

#include "fbs/meta/EcReceiverRead.h"
#include "tests/GtestHelpers.h"

namespace hf3fs::meta {
namespace {
Uuid fixedId(uint8_t first) {
  Uuid id;
  for (size_t i = 0; i != 16; ++i) id.data[i] = first + i;
  return id;
}

class TestEcReceiverReadDescriptor : public ::testing::Test {
 protected:
  void SetUp() override {
    auto &m = description.manifest;
    auto &s = description.snapshot;
    m.object = {InodeId{1234}, fixedId(1)};
    m.stripe = 3;
    m.generation = 5;
    m.revision = 7;
    m.logicalLength = 1280;
    s.object = m.object;
    s.pin = fixedId(21);
    s.stripe = m.stripe;
    s.generation = m.generation;
    s.revision = m.revision;
    s.owner = {flat::Uid{123}, fixedId(41)};
    description.contentSha256.fill(0x42);
    for (size_t i = 0; i != 12; ++i) {
      auto &f = m.fragments[i];
      f.identity.object = m.object.incarnation;
      f.identity.stripe = m.stripe;
      f.identity.generation = m.generation;
      f.identity.shard = static_cast<uint16_t>(i);
      f.identity.allocation = fixedId(61 + i);
      f.operation = fixedId(81 + i);
      f.placement = {storage::ChainId{static_cast<uint32_t>(100 + i)},
                     storage::TargetId{200 + i},
                     flat::NodeId{static_cast<uint32_t>(300 + i)}};
      auto integrity = storage::computeEcIntegrity(f.identity, std::string(128, static_cast<char>('a' + i)));
      ASSERT_OK(integrity);
      f.integrity = *integrity;
      s.endpoints[i] = {f.identity, f.operation, {f.placement, fixedId(101 + i), fixedId(121 + i)}};
    }
    ASSERT_NO_FATAL_FAILURE(updateEndpoints(description));
    ASSERT_OK(validateEcReceiverReadDescriptor(description));
  }
  static void updateEndpoints(EcReceiverReadDescriptor &value) {
    std::array<storage::EcScopeEndpoint, 12> endpoints;
    for (size_t i = 0; i != endpoints.size(); ++i) endpoints[i] = value.snapshot.endpoints[i].endpoint.controlEndpoint();
    auto digest = storage::computeEcScopeEndpointDigest(endpoints);
    ASSERT_OK(digest);
    value.snapshot.endpointSetDigest = *digest;
  }
  EcTreeReadRecord tree() const {
    EcTreeReadRecord result;
    result.intent.owner = description.snapshot.owner;
    result.intent.session = fixedId(141);
    result.intent.request = fixedId(161);
    result.intent.range = fixedId(181);
    result.intent.selection.object = description.manifest.object;
    result.intent.selection.offset = 3 * 1280;
    result.intent.selection.length = 1280;
    result.intent.selection.pinCount = 1;
    result.intent.selection.pins[0] = {3, description.snapshot.pin};
    result.root.object = description.manifest.object;
    result.root.birth = fixedId(201);
    result.root.root = fixedId(221);
    result.root.visibleLength = 4 * 1280;
    result.shardBytes = 128;
    result.readableLength = 1280;
    result.stripeCount = 1;
    result.stripes[0].slot = {EcTreeSlotKind::Data, 3, 7, 5, 1280, description.contentSha256};
    result.stripes[0].snapshot = description.snapshot;
    return result;
  }
  EcReceiverReadDescriptor description;
};

TEST_F(TestEcReceiverReadDescriptor, CompleteDescriptionProducesTheSameDigestForEveryCandidate) {
  auto digest = digestEcReceiverReadDescriptor(description);
  auto bindings = ecReadPinBindings(description);
  ASSERT_OK(digest);
  ASSERT_OK(bindings);
  for (size_t i = 0; i != 12; ++i) {
    SCOPED_TRACE(i);
    const auto &b = (*bindings)[i];
    EXPECT_EQ(b.descriptorDigest, *digest);
    EXPECT_EQ(b.revision, description.manifest.revision);
    EXPECT_EQ(b.scopeId, description.snapshot.pin);
    EXPECT_EQ(b.ownerUid, description.snapshot.owner.uid);
    EXPECT_EQ(b.clientNamespace, description.snapshot.owner.client);
    EXPECT_EQ(b.identity.shard, i);
    EXPECT_EQ(b.fragmentOperationId, description.manifest.fragments[i].operation);
    EXPECT_EQ(b.engineUuid, description.snapshot.endpoints[i].endpoint.engineUuid);
    auto single = ecReadPinBindingAt(description, i);
    ASSERT_OK(single);
    EXPECT_EQ(serde::serialize(b), serde::serialize(*single));
  }
  ASSERT_ERROR(ecReadPinBindingAt(description, 12), StatusCode::kInvalidArg);
}

TEST_F(TestEcReceiverReadDescriptor, ApprovalIdentityIncludesUnselectedAllocationsAndContent) {
  auto original = digestEcReceiverReadDescriptor(description);
  ASSERT_OK(original);
  const std::array<std::function<void(EcReceiverReadDescriptor &)>, 7> changes{
      [](auto &d) { d.contentSha256[0] ^= 1; },
      [](auto &d) { --d.manifest.logicalLength; },
      [](auto &d) { d.snapshot.pin = fixedId(22); },
      [](auto &d) { d.snapshot.owner.uid = flat::Uid{124}; },
      [](auto &d) { d.snapshot.owner.client = fixedId(42); },
      [](auto &d) { ++d.manifest.revision; ++d.snapshot.revision; },
      [](auto &d) { d.manifest.fragments[11].operation = d.snapshot.endpoints[11].operation = fixedId(99); }};
  for (const auto &change : changes) {
    auto candidate = description;
    change(candidate);
    auto changed = digestEcReceiverReadDescriptor(candidate);
    ASSERT_OK(changed);
    EXPECT_NE(*changed, *original);
  }
  auto candidate = description;
  candidate.snapshot.endpoints[11].endpoint.engineUuid = fixedId(150);
  ASSERT_NO_FATAL_FAILURE(updateEndpoints(candidate));
  auto changed = digestEcReceiverReadDescriptor(candidate);
  ASSERT_OK(changed);
  EXPECT_NE(*changed, *original);
  auto before = ecReadPinBindingAt(description, 0);
  auto after = ecReadPinBindingAt(candidate, 0);
  ASSERT_OK(before);
  ASSERT_OK(after);
  EXPECT_NE(before->descriptorDigest, after->descriptorDigest);
  EXPECT_TRUE(serde::equals(before->identity, after->identity));
  candidate = description;
  auto &fragment = candidate.manifest.fragments[11];
  fragment.identity.allocation = fixedId(151);
  candidate.snapshot.endpoints[11].identity = fragment.identity;
  auto integrity = storage::computeEcIntegrity(fragment.identity, std::string(128, 'l'));
  ASSERT_OK(integrity);
  fragment.integrity = *integrity;
  changed = digestEcReceiverReadDescriptor(candidate);
  ASSERT_OK(changed);
  EXPECT_NE(*changed, *original);
}

TEST_F(TestEcReceiverReadDescriptor, RejectsMixedMappingsAndInconsistentIntegrity) {
  auto candidate = description;
  candidate.snapshot.endpoints[11].operation = fixedId(199);
  ASSERT_ERROR(validateEcReceiverReadDescriptor(candidate), StatusCode::kInvalidArg);
  candidate = description;
  candidate.snapshot.endpoints[11].endpoint.engineUuid = fixedId(199);
  ASSERT_ERROR(validateEcReceiverReadDescriptor(candidate), StatusCode::kInvalidArg);
  candidate = description;
  candidate.manifest.fragments[11].integrity.blocks[0].crc32c ^= 1;
  ASSERT_FALSE(validateEcReceiverReadDescriptor(candidate));
  candidate = description;
  candidate.contextDigest[0] = 1;
  ASSERT_ERROR(validateEcReceiverReadDescriptor(candidate), StatusCode::kInvalidArg);
  candidate = description;
  candidate.origin = storage::EcReadOrigin::TreeRange;
  ASSERT_ERROR(validateEcReceiverReadDescriptor(candidate), StatusCode::kInvalidArg);
}

TEST_F(TestEcReceiverReadDescriptor, TreeContextFixesAcceptedIntentAndRootWithoutRenewingClosingProgress) {
  auto record = tree();
  auto context = ecTreeReadContextDigest(record, 0);
  ASSERT_OK(context);
  auto treeDescription = description;
  treeDescription.origin = storage::EcReadOrigin::TreeRange;
  treeDescription.contextDigest = *context;
  ASSERT_OK(validateEcReceiverReadDescriptor(treeDescription));
  auto before = digestEcReceiverReadDescriptor(treeDescription);
  ASSERT_OK(before);
  for (const auto modify : {0, 1, 2}) {
    auto changed = record;
    if (modify == 0) changed.intent.request = fixedId(162);
    if (modify == 1) changed.intent.session = fixedId(142);
    if (modify == 2) changed.root.root = fixedId(222);
    auto other = ecTreeReadContextDigest(changed, 0);
    ASSERT_OK(other);
    EXPECT_NE(*other, *context);
  }
  // The digest is an identity commitment, not permission to issue after
  // Closing. The catalog performs that separate transactional state check.
  record.state = EcTreeReadState::Closing;
  record.closeAuthority = fixedId(17);
  record.revocations[0] = fixedId(18);
  auto closing = ecTreeReadContextDigest(record, 0);
  ASSERT_OK(closing);
  EXPECT_EQ(*closing, *context);
  ASSERT_ERROR(ecTreeReadContextDigest(record, 1), StatusCode::kInvalidArg);
  record.stripes[0].slot.kind = EcTreeSlotKind::Zero;
  ASSERT_ERROR(ecTreeReadContextDigest(record, 0), StatusCode::kInvalidArg);
}

TEST_F(TestEcReceiverReadDescriptor, ApprovalSubsetHasAnExplicitPhaseAndFixedExtent) {
  EcReadReceiverChallenges subset;
  storage::EcSha256 digest{};
  ASSERT_OK(validateEcReceiverReadSelection(EcReceiverReadPhase::Describe, digest, subset));
  ASSERT_ERROR(validateEcReceiverReadSelection(EcReceiverReadPhase::Authorize, digest, subset), StatusCode::kInvalidArg);
  digest[0] = 1;
  subset[11].emplace();
  ASSERT_OK(validateEcReceiverReadSelection(EcReceiverReadPhase::Authorize, digest, subset));
  ASSERT_ERROR(validateEcReceiverReadSelection(EcReceiverReadPhase::Describe, digest, subset), StatusCode::kInvalidArg);
  ASSERT_ERROR(validateEcReceiverReadSelection(static_cast<EcReceiverReadPhase>(3), digest, subset), StatusCode::kInvalidArg);
  EcReadReceiverChallenges decoded;
  auto wrongExtent = serde::serialize(Varint64{13});
  ASSERT_FALSE(serde::deserialize(decoded, wrongExtent));
}
}  // namespace
}  // namespace hf3fs::meta
