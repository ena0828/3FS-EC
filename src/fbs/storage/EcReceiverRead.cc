#include "EcReceiverRead.h"

#include <algorithm>
#include <cassert>
#include <cstring>

#include "fbs/storage/EcAuthorizationCrypto.h"
#include "fbs/storage/EcStageResultV2.h"

namespace hf3fs::storage {
namespace {
constexpr std::string_view kBindingDomain = "3FSRRB01";
constexpr std::string_view kChallengeDomain = "3FSRRQ01";
constexpr std::string_view kApprovalDomain = "3FSRRA01";
using Access = ec_authorization_detail::Access;

template <size_t N>
class Writer {
 public:
  void number(uint64_t value, size_t width) {
    assert(width <= 8 && offset_ + width <= N);
    for (size_t n = width; n; --n) bytes_[offset_++] = static_cast<uint8_t>(value >> ((n - 1) * 8));
  }
  void raw(std::span<const uint8_t> value) {
    assert(offset_ + value.size() <= N);
    std::copy(value.begin(), value.end(), bytes_.begin() + offset_);
    offset_ += value.size();
  }
  void domain(std::string_view value) { raw({reinterpret_cast<const uint8_t *>(value.data()), value.size()}); }
  void uuid(const Uuid &value) { raw({value.data, 16}); }
  std::array<uint8_t, N> finish() {
    assert(offset_ == N);
    return bytes_;
  }

 private:
  std::array<uint8_t, N> bytes_{};
  size_t offset_ = 0;
};
template <size_t N>
void writeBinding(Writer<N> &out, const EcReadPinBinding &b, std::string_view domain, uint16_t version) {
  out.domain(domain);
  out.number(version, 2);
  out.number(static_cast<uint8_t>(b.origin), 1);
  out.number(1, 1);  // This protocol has exactly one right: ReadBlock.
  out.number(b.identity.version, 2);
  out.uuid(b.identity.object);
  out.number(b.identity.stripe, 8);
  out.number(b.identity.generation, 8);
  out.number(b.identity.shard, 2);
  out.uuid(b.identity.allocation);
  out.uuid(b.fragmentOperationId);
  out.number(b.chainId.toUnderType(), 4);
  out.number(b.targetId.toUnderType(), 8);
  out.number(b.nodeId.toUnderType(), 4);
  out.number(b.expectedLength, 4);
  out.number(b.expectedCrc32c, 4);
  out.uuid(b.engineUuid);
  out.uuid(b.targetIncarnation);
  out.raw(b.integrityDigest);
  out.number(b.ownerUid.toUnderType(), 4);
  out.uuid(b.clientNamespace);
  out.uuid(b.scopeObject);
  out.number(static_cast<uint8_t>(b.scopeKind), 1);
  out.uuid(b.scopeId);
  out.number(b.revision, 8);
  out.raw(b.descriptorDigest);
}
Result<Void> validateClaims(const EcReadReceiverClaims &c, uint64_t maximum) {
  RETURN_ON_ERROR(validateEcReadPinBinding(c));
  if (c.version != kEcReceiverReadVersion || c.runtime.is_nil() || c.nonce.is_nil() || !maximum ||
      maximum > kEcReceiverReadMaxLifetimeMicros || c.expiresBootMicros <= c.issuedBootMicros ||
      c.expiresBootMicros - c.issuedBootMicros > maximum)
    return makeError(StatusCode::kInvalidArg, "invalid receiver read version, runtime or bounded lifetime");
  return Void{};
}
Result<EcReadReceiverClaims> decode(std::string_view bytes, bool bindingOnly) {
  const auto size = bindingOnly ? kEcReadPinBindingBytes : kEcReadReceiverClaimsBytes;
  const auto domain = bindingOnly ? kBindingDomain : kChallengeDomain;
  if (bytes.size() != size || bytes.substr(0, 8) != domain ||
      bytes.substr(size - 11) != std::string_view("\0\0\0\0\0\0\0\0\0\0\0", 11))
    return makeError(StatusCode::kInvalidFormat, "receiver read extent, domain or reserved bytes differ");
  size_t offset = 8;
  const auto number = [&](size_t width) {
    uint64_t result = 0;
    for (size_t n = 0; n < width; ++n) result = (result << 8) | static_cast<uint8_t>(bytes[offset++]);
    return result;
  };
  const auto uuid = [&]() {
    Uuid result;
    std::memcpy(result.data, bytes.data() + offset, 16);
    offset += 16;
    return result;
  };
  const auto digest = [&]() {
    EcSha256 result;
    std::memcpy(result.data(), bytes.data() + offset, result.size());
    offset += result.size();
    return result;
  };
  EcReadReceiverClaims c;
  c.version = number(2);
  c.origin = static_cast<EcReadOrigin>(number(1));
  if (number(1) != 1 || c.version != kEcReceiverReadVersion)
    return makeError(StatusCode::kInvalidFormat, "receiver read version or right differs");
  c.identity.version = number(2);
  c.identity.object = uuid();
  c.identity.stripe = number(8);
  c.identity.generation = number(8);
  c.identity.shard = number(2);
  c.identity.allocation = uuid();
  c.fragmentOperationId = uuid();
  c.chainId = ChainId(number(4));
  c.targetId = TargetId(number(8));
  c.nodeId = NodeId(number(4));
  c.expectedLength = number(4);
  c.expectedCrc32c = number(4);
  c.engineUuid = uuid();
  c.targetIncarnation = uuid();
  c.integrityDigest = digest();
  c.ownerUid = flat::Uid(number(4));
  c.clientNamespace = uuid();
  c.scopeObject = uuid();
  c.scopeKind = static_cast<EcGrantScope>(number(1));
  c.scopeId = uuid();
  c.revision = number(8);
  c.descriptorDigest = digest();
  if (bindingOnly) {
    RETURN_ON_ERROR(validateEcReadPinBinding(c));
  } else {
    c.runtime = uuid();
    c.nonce = uuid();
    c.issuedBootMicros = number(8);
    c.expiresBootMicros = number(8);
    RETURN_ON_ERROR(validateClaims(c, kEcReceiverReadMaxLifetimeMicros));
  }
  assert(offset + 11 == size);
  return c;
}
std::array<uint8_t, kEcReadReceiverChallengeBytes> approvalBytes(const EcReadReceiverChallenge &challenge) {
  const auto wire = ec_receiver_read_detail::Codec::encode(challenge);
  auto out = wire;
  std::copy(kApprovalDomain.begin(), kApprovalDomain.end(), out.begin());
  return out;
}
}  // namespace

Result<Void> validateEcReadPinBinding(const EcReadPinBinding &b) {
  RETURN_ON_ERROR(b.identity.validate());
  if ((b.origin != EcReadOrigin::FlatPin && b.origin != EcReadOrigin::TreeRange) || !b.revision ||
      b.engineUuid.is_nil() || b.targetIncarnation.is_nil() || b.identity.shard >= 12 ||
      b.fragmentOperationId.is_nil() || b.chainId == ChainId{} || b.targetId == TargetId{} || b.nodeId == NodeId{} ||
      !b.expectedLength || b.expectedLength > kEcFragmentRpcMaxBytes || b.integrityDigest == EcSha256{} ||
      b.descriptorDigest == EcSha256{} || b.clientNamespace.is_nil() || b.scopeObject != b.identity.object ||
      b.scopeKind != EcGrantScope::ReadPin || b.scopeId.is_nil())
    return makeError(StatusCode::kInvalidArg, "invalid receiver read pin, instance, origin or integrity binding");
  return Void{};
}
Result<Void> VerifiedEcReceiverRead::checkLifetime(const Uuid &actualRuntime, uint64_t now) const {
  if (actualRuntime.is_nil() || claims_.runtime != actualRuntime)
    return makeError(StorageCode::kEcReadRuntimeChanged, "receiver read runtime changed");
  if (now < claims_.issuedBootMicros)
    return makeError(StatusCode::kAuthenticationFail, "receiver read precedes its own challenge");
  if (now >= claims_.expiresBootMicros)
    return makeError(StorageCode::kEcReadReceiverExpired, "receiver read has expired");
  return Void{};
}
Result<Void> validateEcReadReceiverChallengeBinding(const EcReadReceiverChallenge &challenge,
                                                    const EcReadPinBinding &expected,
                                                    uint64_t maximum) {
  RETURN_ON_ERROR(validateClaims(challenge.claims, maximum));
  RETURN_ON_ERROR(validateEcReadPinBinding(expected));
  using Codec = ec_receiver_read_detail::Codec;
  if (Codec::encode(static_cast<const EcReadPinBinding &>(challenge.claims)) != Codec::encode(expected))
    return makeError(StatusCode::kTokenMismatch, "receiver challenge differs from the fixed read binding");
  return Void{};
}
Result<Void> validateEcReadPinRequest(const EcReadPinBinding &b, const EcFragmentAccessV2 &r, uint32_t block) {
  RETURN_ON_ERROR(validateEcReadPinBinding(b));
  CHECK_RESULT(digest, digestEcIntegrityV2(r.identity, r.integrity));
  if (r.version != kEcGrantVersionV2 || !serde::equals(r.identity, b.identity) ||
      r.operationId != b.fragmentOperationId || r.vChainId.chainId != b.chainId || r.targetId != b.targetId ||
      r.integrity.wholeLength != b.expectedLength || r.integrity.wholeCrc32c != b.expectedCrc32c ||
      digest != b.integrityDigest || block >= r.integrity.blockCount)
    return makeError(StatusCode::kTokenMismatch, "receiver read request differs from its fixed binding");
  return Void{};
}
Result<Void> validateEcReceiverReadBlock(const EcReadBlockResultV2 &result,
                                         const EcFragmentAccessV2 &request,
                                         uint32_t block,
                                         const EcReadPinBinding &binding) {
  RETURN_ON_ERROR(validateEcReadPinRequest(binding, request, block));
  const auto &receipt = result.receipt;
  if (receipt.version != kEcGrantVersionV2 || !serde::equals(receipt.identity, request.identity) ||
      receipt.operationId != request.operationId || receipt.vChainId != request.vChainId ||
      receipt.targetId != request.targetId || receipt.engineUuid != binding.engineUuid ||
      receipt.targetIncarnation != binding.targetIncarnation || receipt.length != request.integrity.wholeLength ||
      receipt.crc32c != request.integrity.wholeCrc32c || receipt.integrityRoot != request.integrity.root ||
      result.blockIndex != block || result.payload.data.size() > kEcIntegrityBlockBytes)
    return makeError(StorageClientCode::kProtocolMismatch, "receiver read response differs from its request");
  return verifyEcIntegrityBlock(request.identity, request.integrity, block, result.payload.data);
}

namespace ec_receiver_read_detail {
std::array<uint8_t, kEcReadPinBindingBytes> Codec::encode(const EcReadPinBinding &binding) {
  Writer<kEcReadPinBindingBytes> out;
  writeBinding(out, binding, kBindingDomain, kEcReceiverReadVersion);
  for (size_t n = 0; n < 11; ++n) out.number(0, 1);
  return out.finish();
}
std::array<uint8_t, kEcReadReceiverClaimsBytes> Codec::encodeClaims(const EcReadReceiverClaims &claims, bool approval) {
  Writer<kEcReadReceiverClaimsBytes> out;
  writeBinding(out, claims, approval ? kApprovalDomain : kChallengeDomain, claims.version);
  out.uuid(claims.runtime);
  out.uuid(claims.nonce);
  out.number(claims.issuedBootMicros, 8);
  out.number(claims.expiresBootMicros, 8);
  for (size_t n = 0; n < 11; ++n) out.number(0, 1);
  return out.finish();
}
std::array<uint8_t, kEcReadReceiverChallengeBytes> Codec::encode(const EcReadReceiverChallenge &value) {
  Writer<kEcReadReceiverChallengeBytes> out;
  out.raw(encodeClaims(value.claims));
  out.raw(value.signature_);
  return out.finish();
}
std::array<uint8_t, kEcReceiverReadCapabilityBytes> Codec::encode(const EcReceiverReadCapability &value) {
  Writer<kEcReceiverReadCapabilityBytes> out;
  out.raw(encode(value.challenge));
  out.raw(value.approval_);
  return out.finish();
}
Result<EcReadPinBinding> Codec::decodeBinding(std::string_view bytes) {
  CHECK_RESULT(claims, decode(bytes, true));
  return static_cast<EcReadPinBinding>(claims);
}
Result<EcReadReceiverChallenge> Codec::decodeChallenge(std::string_view bytes) {
  if (bytes.size() != kEcReadReceiverChallengeBytes) return makeError(StatusCode::kInvalidFormat);
  CHECK_RESULT(claims, decode(bytes.substr(0, kEcReadReceiverClaimsBytes), false));
  EcReadReceiverChallenge out;
  out.claims = std::move(claims);
  std::memcpy(out.signature_.data(), bytes.data() + kEcReadReceiverClaimsBytes, out.signature_.size());
  return out;
}
Result<EcReceiverReadCapability> Codec::decodeCapability(std::string_view bytes) {
  if (bytes.size() != kEcReceiverReadCapabilityBytes) return makeError(StatusCode::kInvalidFormat);
  CHECK_RESULT(challenge, decodeChallenge(bytes.substr(0, kEcReadReceiverChallengeBytes)));
  EcReceiverReadCapability out;
  out.challenge = std::move(challenge);
  std::memcpy(out.approval_.data(), bytes.data() + kEcReadReceiverChallengeBytes, out.approval_.size());
  return out;
}
Result<EcReadReceiverChallenge> Codec::signChallenge(const EcCapabilityKey &key,
                                                     const EcReadReceiverClaims &claims,
                                                     uint64_t maximum) {
  RETURN_ON_ERROR(validateClaims(claims, maximum));
  CHECK_RESULT(mac, Access::authenticate(key, encodeClaims(claims)));
  EcReadReceiverChallenge out;
  out.claims = claims;
  out.signature_ = mac;
  return out;
}
Result<VerifiedEcReadReceiverChallenge> Codec::verifyChallenge(const EcCapabilityKey &key,
                                                               const EcReadReceiverChallenge &challenge,
                                                               const EcReadPinBinding &expected,
                                                               uint64_t maximum) {
  RETURN_ON_ERROR(validateClaims(challenge.claims, maximum));
  CHECK_RESULT(mac, Access::authenticate(key, encodeClaims(challenge.claims)));
  if (!Access::constantTimeEqual(mac, challenge.signature_)) return makeError(StatusCode::kAuthenticationFail);
  RETURN_ON_ERROR(validateEcReadReceiverChallengeBinding(challenge, expected, maximum));
  return VerifiedEcReadReceiverChallenge(challenge, &key);
}
Result<EcReceiverReadCapability> Codec::approve(const EcCapabilityKey &key,
                                                const VerifiedEcReadReceiverChallenge &verified,
                                                uint64_t maximum) {
  if (verified.key_ != &key) return makeError(StatusCode::kAuthenticationFail, "receiver challenge key changed");
  // Reauthenticate the original bytes as well: a retained verified value must
  // not rely on a key object's address remaining unique across lifetimes.
  RETURN_ON_ERROR(verifyChallenge(key, verified.challenge_, verified.challenge_.claims, maximum));
  CHECK_RESULT(mac, Access::authenticate(key, approvalBytes(verified.challenge_)));
  EcReceiverReadCapability out;
  out.challenge = verified.challenge_;
  out.approval_ = mac;
  return out;
}
Result<VerifiedEcReceiverRead> Codec::verify(const EcCapabilityKey &key,
                                             const EcReceiverReadCapability &capability,
                                             const EcReadPinBinding &expected,
                                             const Uuid &runtime,
                                             uint64_t now,
                                             uint64_t maximum) {
  RETURN_ON_ERROR(verifyChallenge(key, capability.challenge, expected, maximum));
  CHECK_RESULT(mac, Access::authenticate(key, approvalBytes(capability.challenge)));
  if (!Access::constantTimeEqual(mac, capability.approval_)) return makeError(StatusCode::kAuthenticationFail);
  VerifiedEcReceiverRead out(capability.challenge.claims, &key);
  RETURN_ON_ERROR(out.checkLifetime(runtime, now));
  return out;
}
}  // namespace ec_receiver_read_detail

Result<EcReadReceiverChallenge> signEcReadReceiverChallenge(const EcCapabilityKey &key,
                                                            const EcReadReceiverClaims &c,
                                                            uint64_t maximum) {
  return ec_receiver_read_detail::Codec::signChallenge(key, c, maximum);
}
Result<VerifiedEcReadReceiverChallenge> verifyEcReadReceiverChallenge(const EcCapabilityKey &key,
                                                                      const EcReadReceiverChallenge &c,
                                                                      const EcReadPinBinding &expected,
                                                                      uint64_t maximum) {
  return ec_receiver_read_detail::Codec::verifyChallenge(key, c, expected, maximum);
}
Result<EcReceiverReadCapability> signEcReceiverReadCapability(const EcCapabilityKey &key,
                                                              const VerifiedEcReadReceiverChallenge &c,
                                                              uint64_t maximum) {
  return ec_receiver_read_detail::Codec::approve(key, c, maximum);
}
Result<VerifiedEcReceiverRead> verifyEcReceiverReadCapability(const EcCapabilityKey &key,
                                                              const EcReceiverReadCapability &c,
                                                              const EcReadPinBinding &expected,
                                                              const Uuid &runtime,
                                                              uint64_t now,
                                                              uint64_t maximum) {
  return ec_receiver_read_detail::Codec::verify(key, c, expected, runtime, now, maximum);
}
}  // namespace hf3fs::storage
