#include "fbs/meta/EcReceiverRead.h"

#include <cassert>
#include <openssl/evp.h>

#include "fbs/storage/EcStageValidationV2.h"

namespace hf3fs::meta {
namespace {
void number(std::string &out, uint64_t value, size_t width) {
  for (size_t i = width; i != 0; --i) out.push_back(static_cast<char>(value >> ((i - 1) * 8)));
}
void uuid(std::string &out, const Uuid &value) { out.append(value.asStringView()); }
void sha(std::string &out, const storage::EcSha256 &value) {
  out.append(reinterpret_cast<const char *>(value.data()), value.size());
}
void object(std::string &out, const EcObjectRef &value) {
  number(out, value.inode.u64(), 8);
  uuid(out, value.incarnation);
}
void owner(std::string &out, const EcOwner &value) {
  number(out, value.uid.toUnderType(), 4);
  uuid(out, value.client);
}
Result<storage::EcSha256> digest(std::string_view bytes) {
  storage::EcSha256 result{};
  unsigned int length = 0;
  if (EVP_Digest(bytes.data(), bytes.size(), result.data(), &length, EVP_sha256(), nullptr) != 1 ||
      length != result.size())
    return makeError(StatusCode::kIOError, "receiver read description digest failed");
  return result;
}
}  // namespace

Result<Void> validateEcReceiverReadDescriptor(const EcReceiverReadDescriptor &value) {
  const auto &m = value.manifest;
  const auto &s = value.snapshot;
  const auto length = m.fragments[0].integrity.wholeLength;
  if (value.version != kEcReceiverReadDescriptorVersion ||
      (value.origin != storage::EcReadOrigin::FlatPin && value.origin != storage::EcReadOrigin::TreeRange) ||
      ((value.origin == storage::EcReadOrigin::FlatPin) != (value.contextDigest == storage::EcSha256{})) ||
      m.version != kEcCatalogVersion || m.object.incarnation.is_nil() || m.object.inode.isTreeRoot() ||
      m.object.inode > InodeId::normalMax() || !m.generation || !m.revision || !m.logicalLength ||
      !length || length > storage::kEcFragmentRpcMaxBytes || m.logicalLength > uint64_t(length) * 10 ||
      s.version != kEcBindingCatalogVersion || s.object != m.object || s.pin.is_nil() || s.owner.client.is_nil() ||
      s.stripe != m.stripe || s.revision != m.revision || s.generation != m.generation)
    return makeError(StatusCode::kInvalidArg, "receiver read description has an invalid fixed shape");
  std::array<storage::EcScopeEndpoint, 12> endpoints;
  for (size_t i = 0; i != m.fragments.size(); ++i) {
    const auto &f = m.fragments[i];
    const auto &mapping = s.endpoints[i];
    RETURN_ON_ERROR(storage::validateEcIntegrity(f.identity, f.integrity));
    RETURN_ON_ERROR(storage::validateEcCombinedCrc32c(f.integrity));
    if (f.identity.object != m.object.incarnation || f.identity.stripe != m.stripe ||
        f.identity.generation != m.generation || f.identity.shard != i || f.operation.is_nil() ||
        f.integrity.wholeLength != length || !serde::equals(mapping.identity, f.identity) ||
        mapping.operation != f.operation || mapping.endpoint.placement != f.placement)
      return makeError(StatusCode::kInvalidArg, "receiver read mapping differs from its manifest");
    endpoints[i] = mapping.endpoint.controlEndpoint();
  }
  CHECK_RESULT(expected, storage::computeEcScopeEndpointDigest(endpoints));
  if (expected != s.endpointSetDigest)
    return makeError(StatusCode::kInvalidArg, "receiver read endpoint set differs");
  return Void{};
}

Result<storage::EcSha256> digestEcReceiverReadDescriptor(const EcReceiverReadDescriptor &value) {
  RETURN_ON_ERROR(validateEcReceiverReadDescriptor(value));
  const auto &m = value.manifest;
  const auto &s = value.snapshot;
  std::string bytes("3FSRRD01", 8);
  bytes.reserve(1979);
  number(bytes, value.version, 2);
  number(bytes, static_cast<uint8_t>(value.origin), 1);
  number(bytes, m.version, 2);
  object(bytes, m.object);
  number(bytes, m.stripe, 8);
  number(bytes, m.generation, 8);
  number(bytes, m.revision, 8);
  number(bytes, m.logicalLength, 8);
  number(bytes, s.version, 2);
  uuid(bytes, s.pin);
  owner(bytes, s.owner);
  sha(bytes, s.endpointSetDigest);
  sha(bytes, value.contentSha256);
  sha(bytes, value.contextDigest);
  for (size_t i = 0; i != m.fragments.size(); ++i) {
    const auto &f = m.fragments[i];
    number(bytes, f.identity.version, 2);
    uuid(bytes, f.identity.object);
    number(bytes, f.identity.stripe, 8);
    number(bytes, f.identity.generation, 8);
    number(bytes, f.identity.shard, 2);
    uuid(bytes, f.identity.allocation);
    uuid(bytes, f.operation);
    number(bytes, f.placement.chain.toUnderType(), 4);
    number(bytes, f.placement.target.toUnderType(), 8);
    number(bytes, f.placement.node.toUnderType(), 4);
    uuid(bytes, s.endpoints[i].endpoint.engineUuid);
    uuid(bytes, s.endpoints[i].endpoint.targetIncarnation);
    CHECK_RESULT(integrity, storage::digestEcIntegrityV2(f.identity, f.integrity));
    sha(bytes, integrity);
  }
  assert(bytes.size() == 1979);
  return digest(bytes);
}

namespace {
Result<storage::EcReadPinBinding> bindingAt(const EcReceiverReadDescriptor &value,
                                           size_t index,
                                           const storage::EcSha256 &description) {
  const auto &f = value.manifest.fragments[index];
  const auto &s = value.snapshot;
  CHECK_RESULT(integrity, storage::digestEcIntegrityV2(f.identity, f.integrity));
  storage::EcReadPinBinding binding;
  binding.engineUuid = s.endpoints[index].endpoint.engineUuid;
  binding.targetIncarnation = s.endpoints[index].endpoint.targetIncarnation;
  binding.identity = f.identity;
  binding.fragmentOperationId = f.operation;
  binding.chainId = f.placement.chain;
  binding.targetId = f.placement.target;
  binding.nodeId = f.placement.node;
  binding.expectedLength = f.integrity.wholeLength;
  binding.expectedCrc32c = f.integrity.wholeCrc32c;
  binding.integrityDigest = integrity;
  binding.ownerUid = s.owner.uid;
  binding.clientNamespace = s.owner.client;
  binding.scopeObject = s.object.incarnation;
  binding.scopeKind = storage::EcGrantScope::ReadPin;
  binding.scopeId = s.pin;
  binding.origin = value.origin;
  binding.revision = s.revision;
  binding.descriptorDigest = description;
  RETURN_ON_ERROR(storage::validateEcReadPinBinding(binding));
  return binding;
}
}  // namespace

Result<storage::EcReadPinBinding> ecReadPinBindingAt(const EcReceiverReadDescriptor &value, size_t index) {
  if (index >= value.manifest.fragments.size()) return makeError(StatusCode::kInvalidArg);
  CHECK_RESULT(description, digestEcReceiverReadDescriptor(value));
  return bindingAt(value, index, description);
}

Result<std::array<storage::EcReadPinBinding, 12>> ecReadPinBindings(const EcReceiverReadDescriptor &value) {
  CHECK_RESULT(description, digestEcReceiverReadDescriptor(value));
  std::array<storage::EcReadPinBinding, 12> result;
  for (size_t i = 0; i != result.size(); ++i) {
    CHECK_RESULT(binding, bindingAt(value, i, description));
    result[i] = std::move(binding);
  }
  return result;
}

Result<storage::EcSha256> ecTreeReadContextDigest(const EcTreeReadRecord &record, size_t stripeIndex) {
  const auto &intent = record.intent;
  const auto &selection = intent.selection;
  const auto &root = record.root;
  RETURN_ON_ERROR(selection.valid());
  if (record.version != kEcFileTreeVersion || intent.version != kEcFileTreeVersion ||
      intent.owner.client.is_nil() || intent.session.is_nil() || intent.request.is_nil() || intent.range.is_nil() ||
      root.version != kEcFileTreeVersion || root.object != selection.object || root.birth.is_nil() ||
      !root.sequence || !root.epoch || !record.shardBytes || record.stripeCount > selection.pinCount ||
      record.stripeCount > record.stripes.size() || stripeIndex >= record.stripeCount ||
      record.readableLength > selection.length)
    return makeError(StatusCode::kInvalidArg, "invalid fixed tree read context");
  const auto &stripe = record.stripes[stripeIndex];
  const auto &slot = stripe.slot;
  if (slot.kind != EcTreeSlotKind::Data || !stripe.snapshot || !slot.revision || !slot.generation ||
      !slot.logicalLength || slot.stripe != selection.pins[stripeIndex].stripe ||
      stripe.snapshot->object != root.object || stripe.snapshot->pin != selection.pins[stripeIndex].pin ||
      stripe.snapshot->stripe != slot.stripe || stripe.snapshot->revision != slot.revision ||
      stripe.snapshot->generation != slot.generation || stripe.snapshot->owner.uid != intent.owner.uid ||
      stripe.snapshot->owner.client != intent.owner.client)
    return makeError(StatusCode::kInvalidArg, "tree read context lost its selected Data source");
  std::string bytes("3FSRRT01", 8);
  number(bytes, record.version, 2);
  number(bytes, intent.version, 2);
  owner(bytes, intent.owner);
  uuid(bytes, intent.session);
  uuid(bytes, intent.request);
  uuid(bytes, intent.range);
  object(bytes, selection.object);
  number(bytes, selection.offset, 8);
  number(bytes, selection.length, 8);
  number(bytes, selection.pinCount, 2);
  for (const auto &pin : selection.pins) {
    number(bytes, pin.stripe, 8);
    uuid(bytes, pin.pin);
  }
  number(bytes, root.version, 2);
  object(bytes, root.object);
  uuid(bytes, root.birth);
  uuid(bytes, root.root);
  number(bytes, root.visibleLength, 8);
  number(bytes, root.sequence, 8);
  number(bytes, root.epoch, 8);
  number(bytes, record.shardBytes, 4);
  number(bytes, record.readableLength, 8);
  number(bytes, record.stripeCount, 2);
  number(bytes, stripeIndex, 1);
  number(bytes, static_cast<uint8_t>(slot.kind), 1);
  number(bytes, slot.stripe, 8);
  number(bytes, slot.revision, 8);
  number(bytes, slot.generation, 8);
  number(bytes, slot.logicalLength, 8);
  sha(bytes, slot.contentSha256);
  return digest(bytes);
}

Result<Void> validateEcReceiverReadSelection(EcReceiverReadPhase phase,
                                            const storage::EcSha256 &description,
                                            const EcReadReceiverChallenges &challenges) {
  size_t count = 0;
  for (const auto &challenge : challenges) count += challenge.has_value();
  if (phase == EcReceiverReadPhase::Describe) {
    if (count || description != storage::EcSha256{})
      return makeError(StatusCode::kInvalidArg, "Describe cannot carry approval inputs");
  } else if (phase == EcReceiverReadPhase::Authorize) {
    if (!count || description == storage::EcSha256{})
      return makeError(StatusCode::kInvalidArg, "Authorize requires a fixed description and candidate subset");
  } else {
    return makeError(StatusCode::kInvalidArg, "unknown receiver read phase");
  }
  return Void{};
}
}  // namespace hf3fs::meta
