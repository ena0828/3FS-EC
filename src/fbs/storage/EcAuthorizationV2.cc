#include "fbs/storage/EcAuthorizationV2.h"

#include <algorithm>
#include <cassert>
#include <cstring>
#include <openssl/evp.h>

#include "fbs/storage/EcAuthorizationCrypto.h"
#include "fbs/storage/EcStageClock.h"

namespace hf3fs::storage {
namespace {
constexpr std::string_view kGrantDomain("3FSECG\0\2", 8);
constexpr std::string_view kReceiverDomain("3FSECG\0\3", 8);
constexpr std::string_view kStageClockDomain = "3FSSCW01";
constexpr std::string_view kIntegrityDomain("3FSECI\0\2", 8);

template <size_t Size>
class CanonicalWriter {
 public:
  void integer(uint64_t value, size_t width) {
    assert(width <= 8 && offset + width <= Size);
    for (size_t i = width; i != 0; --i) bytes[offset++] = static_cast<uint8_t>(value >> ((i - 1) * 8));
  }
  void raw(std::span<const uint8_t> value) {
    assert(offset + value.size() <= Size);
    std::copy(value.begin(), value.end(), bytes.begin() + offset);
    offset += value.size();
  }
  void uuid(const Uuid &value) { raw(std::span<const uint8_t>(value.data, 16)); }
  void domain(std::string_view value) { raw({reinterpret_cast<const uint8_t *>(value.data()), value.size()}); }
  std::array<uint8_t, Size> finish() {
    assert(offset == Size);
    return bytes;
  }

 private:
  std::array<uint8_t, Size> bytes{};
  size_t offset = 0;
};

struct Reader {
  std::string_view bytes;
  size_t offset;
  uint64_t integer(size_t width) {
    assert(width <= 8 && offset + width <= bytes.size());
    uint64_t value = 0;
    for (size_t i = 0; i != width; ++i) value = (value << 8) | static_cast<uint8_t>(bytes[offset++]);
    return value;
  }
  Uuid uuid() {
    assert(offset + 16 <= bytes.size());
    Uuid value;
    std::memcpy(value.data, bytes.data() + offset, 16);
    offset += 16;
    return value;
  }
};

bool oneRight(EcGrantRightV2 right) {
  switch (right) {
    case EcGrantRightV2::ReadBlock:
    case EcGrantRightV2::Begin:
    case EcGrantRightV2::Append:
    case EcGrantRightV2::Query:
    case EcGrantRightV2::Reconcile:
    case EcGrantRightV2::Seal:
      return true;
  }
  return false;
}

Result<Void> validateBinding(const EcGrantBindingV2 &binding) {
  RETURN_ON_ERROR(binding.identity.validate());
  if (binding.engineUuid.is_nil() || binding.targetIncarnation.is_nil() || binding.identity.shard >= 12 ||
      binding.fragmentOperationId.is_nil() || binding.chainId == ChainId{} || binding.targetId == TargetId{} ||
      binding.nodeId == NodeId{} || binding.expectedLength > kEcFragmentRpcMaxBytes ||
      (binding.expectedLength == 0 && binding.expectedCrc32c != 0) || binding.integrityDigest == EcSha256{} ||
      binding.clientNamespace.is_nil() || binding.scopeObject != binding.identity.object || binding.scopeId.is_nil() ||
      (binding.scopeKind != EcGrantScope::ReadPin && binding.scopeKind != EcGrantScope::WriteOperation)) {
    return makeError(StatusCode::kInvalidArg, "invalid V2 EC instance, fragment, scope, integrity or extent");
  }
  return Void{};
}

bool validTime(const EcGrantClaimsV2 &claims, uint64_t maximum) {
  if (!maximum || maximum > kEcGrantMaxTtlSeconds) return false;
  const auto &w = claims.receiver;
  if (claims.version == kEcReceiverGrantVersion) {
    return !claims.issuedAtSeconds && !claims.expiresAtSeconds && !w.runtime.is_nil() &&
           w.expiresBootMicros > w.issuedBootMicros &&
           w.expiresBootMicros - w.issuedBootMicros <= maximum * 1000000;
  }
  return claims.version == kEcGrantVersionV2 && w == EcDataWindow{} &&
         claims.expiresAtSeconds > claims.issuedAtSeconds &&
         claims.expiresAtSeconds - claims.issuedAtSeconds <= maximum;
}

Result<Void> validateClaims(const EcGrantClaimsV2 &claims, uint64_t maxTtlSeconds) {
  RETURN_ON_ERROR(validateBinding(claims));
  if (claims.grantId.is_nil() || claims.rights == 0 ||
      (claims.rights & ~kEcGrantAllRightsV2) != 0 ||
      (claims.scopeKind == EcGrantScope::ReadPin &&
       claims.rights != static_cast<uint16_t>(EcGrantRightV2::ReadBlock)) ||
      !validTime(claims, maxTtlSeconds)) {
    return makeError(StatusCode::kInvalidArg, "invalid V2 EC rights, version or bounded lifetime");
  }
  return Void{};
}

Result<Void> checkTime(const EcGrantClaimsV2 &claims, EcGrantTime t) {
  if (claims.version == kEcReceiverGrantVersion) {
    const auto &w = claims.receiver;
    if (!t.isReceiver || t.runtime != w.runtime || t.now < w.issuedBootMicros || t.now >= w.expiresBootMicros)
      return makeError(StatusCode::kAuthenticationFail, "EC grant outside its receiving runtime or window");
    return Void{};
  }
  if (t.isReceiver) return makeError(StatusCode::kAuthenticationFail, "wrong EC grant clock domain");
  const auto nowSeconds = t.now;
  if (nowSeconds < claims.issuedAtSeconds) {
    return makeError(StatusCode::kAuthenticationFail, "V2 EC grant is not yet valid at the sampled time");
  }
  if (nowSeconds >= claims.expiresAtSeconds) {
    return makeError(StatusCode::kAuthenticationFail, "V2 EC grant has expired at the sampled time");
  }
  return Void{};
}
}  // namespace

bool ecValidDataGrantTime(const EcGrantClaimsV2 &claims) { return validTime(claims, kEcGrantMaxTtlSeconds); }

namespace ec_authorization_v2_detail {
// No native struct layout or Serde framing is part of this MAC input. The last
// three bytes are reserved zeros; decoders reject noncanonical alternatives.
template <size_t Size>
std::array<uint8_t, Size> encode(const EcGrantClaimsV2 &claims) {
  static_assert(Size == kEcGrantCanonicalBytesV2 || Size == kEcReceiverGrantBytes);
  CanonicalWriter<Size> out;
  out.domain(Size == kEcReceiverGrantBytes ? kReceiverDomain : kGrantDomain);
  out.integer(claims.version, 2);
  out.integer(claims.identity.version, 2);
  out.uuid(claims.identity.object);
  out.integer(claims.identity.stripe, 8);
  out.integer(claims.identity.generation, 8);
  out.integer(claims.identity.shard, 2);
  out.uuid(claims.identity.allocation);
  out.uuid(claims.fragmentOperationId);
  out.integer(claims.chainId.toUnderType(), 4);
  out.integer(claims.targetId.toUnderType(), 8);
  out.integer(claims.nodeId.toUnderType(), 4);
  out.integer(claims.expectedLength, 4);
  out.integer(claims.expectedCrc32c, 4);
  out.uuid(claims.engineUuid);
  out.uuid(claims.targetIncarnation);
  out.raw(claims.integrityDigest);
  out.integer(claims.rights, 2);
  out.uuid(claims.grantId);
  out.integer(claims.ownerUid.toUnderType(), 4);
  out.uuid(claims.clientNamespace);
  out.uuid(claims.scopeObject);
  out.integer(static_cast<uint8_t>(claims.scopeKind), 1);
  out.uuid(claims.scopeId);
  if constexpr (Size == kEcReceiverGrantBytes) {
    out.uuid(claims.receiver.runtime);
    out.integer(claims.receiver.issuedBootMicros, 8);
    out.integer(claims.receiver.expiresBootMicros, 8);
    out.integer(claims.issuedAtSeconds || claims.expiresAtSeconds, 3);
  } else {
    out.integer(claims.issuedAtSeconds, 8);
    out.integer(claims.expiresAtSeconds, 8);
    out.integer(!(claims.receiver == EcDataWindow{}), 3);
  }
  return out.finish();
}

std::array<uint8_t, kEcGrantCanonicalBytesV2> encodeClaims(const EcGrantClaimsV2 &claims) {
  return encode<kEcGrantCanonicalBytesV2>(claims);
}
std::array<uint8_t, kEcReceiverGrantBytes> encodeReceiverClaims(const EcGrantClaimsV2 &claims) {
  return encode<kEcReceiverGrantBytes>(claims);
}

Result<EcGrantClaimsV2> decodeClaims(std::string_view bytes) {
  const bool receiver = bytes.size() == kEcReceiverGrantBytes;
  if ((!receiver && bytes.size() != kEcGrantCanonicalBytesV2) ||
      bytes.substr(0, kGrantDomain.size()) != (receiver ? kReceiverDomain : kGrantDomain) ||
      bytes.substr(bytes.size() - 3) != std::string_view("\0\0\0", 3)) {
    return makeError(StatusCode::kInvalidFormat, "V2 EC capability extent, domain or reserved bytes differ");
  }
  Reader reader{bytes, kGrantDomain.size()};
  const auto integer = [&](size_t width) { return reader.integer(width); };
  const auto uuid = [&]() { return reader.uuid(); };
  EcGrantClaimsV2 claims;
  claims.version = integer(2);
  if (claims.version != (receiver ? kEcReceiverGrantVersion : kEcGrantVersionV2))
    return makeError(StatusCode::kInvalidFormat, "EC grant version does not match its frame");
  claims.identity.version = integer(2);
  claims.identity.object = uuid();
  claims.identity.stripe = integer(8);
  claims.identity.generation = integer(8);
  claims.identity.shard = integer(2);
  claims.identity.allocation = uuid();
  claims.fragmentOperationId = uuid();
  claims.chainId = ChainId(integer(4));
  claims.targetId = TargetId(integer(8));
  claims.nodeId = NodeId(integer(4));
  claims.expectedLength = integer(4);
  claims.expectedCrc32c = integer(4);
  claims.engineUuid = uuid();
  claims.targetIncarnation = uuid();
  std::memcpy(claims.integrityDigest.data(), bytes.data() + reader.offset, 32);
  reader.offset += 32;
  claims.rights = integer(2);
  claims.grantId = uuid();
  claims.ownerUid = flat::Uid(integer(4));
  claims.clientNamespace = uuid();
  claims.scopeObject = uuid();
  claims.scopeKind = static_cast<EcGrantScope>(integer(1));
  claims.scopeId = uuid();
  if (receiver) {
    claims.receiver.runtime = uuid();
    claims.receiver.issuedBootMicros = integer(8);
    claims.receiver.expiresBootMicros = integer(8);
  } else {
    claims.issuedAtSeconds = integer(8);
    claims.expiresAtSeconds = integer(8);
  }
  assert(reader.offset + 3 == bytes.size());
  RETURN_ON_ERROR(validateClaims(claims, kEcGrantMaxTtlSeconds));
  return claims;
}

struct Access {
  static void setSignature(EcCapabilityV2 &grant, const EcSha256 &signature) { grant.signature_ = signature; }
  static bool matches(const EcCapabilityV2 &grant, const EcSha256 &signature) {
    return ec_authorization_detail::Access::constantTimeEqual(grant.signature_, signature);
  }
};
}  // namespace ec_authorization_v2_detail

Result<Void> validateEcStageClockRequest(const EcStageClockReq &r) {
  if (r.nodeId == NodeId{} || r.nonce.is_nil() || !r.lifetimeMicros || r.lifetimeMicros > kEcStageClockMaxMicros)
    return makeError(StatusCode::kInvalidArg, "invalid EC stage clock request");
  return Void{};
}

Result<Void> validateEcStageClockSample(const EcStageClockSample &sample, const EcStageClockReq &expected) {
  RETURN_ON_ERROR(validateEcStageClockRequest(expected));
  const auto &r = sample.request;
  const auto &w = sample.window;
  if (r.nodeId != expected.nodeId || r.nonce != expected.nonce || r.lifetimeMicros != expected.lifetimeMicros ||
      w.runtime.is_nil() || w.expiresBootMicros <= w.issuedBootMicros ||
      w.expiresBootMicros - w.issuedBootMicros > r.lifetimeMicros)
    return makeError(StatusCode::kAuthenticationFail, "different EC stage clock request or invalid receiver window");
  return Void{};
}

namespace ec_stage_clock_detail {
using Crypto = ec_authorization_detail::Access;
std::array<uint8_t, EcStageClockSample::kFrameBytes> Codec::encode(const EcStageClockSample &sample) {
  CanonicalWriter<EcStageClockSample::kFrameBytes> out;
  out.domain(kStageClockDomain);
  out.integer(sample.request.nodeId.toUnderType(), 4);
  out.uuid(sample.request.nonce);
  out.integer(sample.request.lifetimeMicros, 8);
  out.uuid(sample.window.runtime);
  out.integer(sample.window.issuedBootMicros, 8);
  out.integer(sample.window.expiresBootMicros, 8);
  out.raw(sample.signature_);
  return out.finish();
}

Result<EcStageClockSample> Codec::decode(std::string_view bytes) {
  if (bytes.size() != EcStageClockSample::kFrameBytes || bytes.substr(0, kStageClockDomain.size()) != kStageClockDomain)
    return makeError(StatusCode::kInvalidFormat, "wrong EC stage clock domain or extent");
  Reader r{bytes, kStageClockDomain.size()};
  EcStageClockSample sample;
  sample.request.nodeId = NodeId(r.integer(4));
  sample.request.nonce = r.uuid();
  sample.request.lifetimeMicros = r.integer(8);
  sample.window.runtime = r.uuid();
  sample.window.issuedBootMicros = r.integer(8);
  sample.window.expiresBootMicros = r.integer(8);
  if (r.offset + sample.signature_.size() != bytes.size() || !validateEcStageClockSample(sample, sample.request))
    return makeError(StatusCode::kInvalidFormat, "invalid EC stage clock frame");
  std::memcpy(sample.signature_.data(), bytes.data() + r.offset, sample.signature_.size());
  return sample;
}

Result<EcStageClockSample> Codec::sign(const EcCapabilityKey &key, const EcStageClockReq &request,
                                       const EcDataWindow &window) {
  EcStageClockSample sample;
  sample.request = request;
  sample.window = window;
  RETURN_ON_ERROR(validateEcStageClockSample(sample, request));
  const auto bytes = encode(sample);
  CHECK_RESULT(signature, Crypto::authenticate(key, {bytes.data(), bytes.size() - sample.signature_.size()}));
  sample.signature_ = signature;
  return sample;
}

Result<VerifiedEcStageClock> Codec::verify(const EcCapabilityKey &key, const EcStageClockSample &sample,
                                           const EcStageClockReq &expected) {
  RETURN_ON_ERROR(validateEcStageClockSample(sample, expected));
  CHECK_RESULT(original, sign(key, expected, sample.window));
  if (!Crypto::constantTimeEqual(original.signature_, sample.signature_))
    return makeError(StatusCode::kAuthenticationFail, "invalid EC stage clock authentication");
  return VerifiedEcStageClock(key, sample);
}
}  // namespace ec_stage_clock_detail

Result<EcStageClockSample> signEcStageClockSample(const EcCapabilityKey &key, const EcStageClockReq &request,
                                                  const EcDataWindow &window) {
  return ec_stage_clock_detail::Codec::sign(key, request, window);
}

Result<VerifiedEcStageClock> verifyEcStageClockSample(const EcCapabilityKey &key, const EcStageClockSample &sample,
                                                       const EcStageClockReq &expected) {
  return ec_stage_clock_detail::Codec::verify(key, sample, expected);
}

Result<EcSha256> digestEcIntegrityV2(const EcFragmentIdentity &identity, const EcIntegrityDescriptor &descriptor) {
  RETURN_ON_ERROR(validateEcIntegrity(identity, descriptor));
  CanonicalWriter<kEcIntegrityCanonicalBytesV2> out;
  out.domain(kIntegrityDomain);
  out.integer(descriptor.version, 2);
  out.integer(descriptor.codecId, 2);
  out.integer(descriptor.matrixVersion, 2);
  out.integer(descriptor.dataShards, 2);
  out.integer(descriptor.parityShards, 2);
  out.integer(descriptor.fieldPolynomial, 2);
  out.integer(descriptor.blockBytes, 4);
  out.integer(descriptor.wholeLength, 4);
  out.integer(descriptor.wholeCrc32c, 4);
  out.integer(descriptor.blockCount, 2);
  for (const auto &block : descriptor.blocks) {
    out.integer(block.validLength, 4);
    out.integer(block.crc32c, 4);
    out.raw(block.sha256);
  }
  out.raw(descriptor.root);
  const auto bytes = out.finish();
  EcSha256 digest{};
  unsigned int length = 0;
  if (EVP_Digest(bytes.data(), bytes.size(), digest.data(), &length, EVP_sha256(), nullptr) != 1 ||
      length != digest.size()) {
    return makeError(StatusCode::kIOError, "V2 EC descriptor SHA-256 calculation failed");
  }
  return digest;
}

std::string EcCapabilityV2::serdeToReadable() const {
  return fmt::format("EcCapabilityV2(grant={}, signature=REDACTED)", claims.grantId);
}

Result<EcCapabilityV2> signEcGrantV2(const EcCapabilityKey &key,
                                     const EcGrantClaimsV2 &claims,
                                     uint64_t nowSeconds,
                                     uint64_t maxTtlSeconds) {
  if (claims.version != kEcGrantVersionV2)
    return makeError(StatusCode::kInvalidArg, "legacy EC issuer requires a wall-clock grant");
  RETURN_ON_ERROR(validateClaims(claims, maxTtlSeconds));
  RETURN_ON_ERROR(checkTime(claims, nowSeconds));
  CHECK_RESULT(signature,
               ec_authorization_detail::Access::authenticate(key, ec_authorization_v2_detail::encodeClaims(claims)));
  EcCapabilityV2 grant;
  grant.claims = claims;
  ec_authorization_v2_detail::Access::setSignature(grant, signature);
  return grant;
}

namespace {
Result<EcCapabilityV2> signReceiverGrant(const EcCapabilityKey &key,
                                         const VerifiedEcStageClock &sample,
                                         const EcGrantBindingV2 &binding,
                                         uint16_t rights,
                                         uint64_t maxTtlSeconds) {
  if (sample.keyIdentity() != &key || sample.node() != binding.nodeId)
    return makeError(StatusCode::kAuthenticationFail, "different EC data role or node");
  // The caller may have reloaded a different key at the same address.
  RETURN_ON_ERROR(verifyEcStageClockSample(key, sample.sample(), sample.sample().request));
  EcCapabilityV2 grant;
  auto &claims = grant.claims;
  static_cast<EcGrantBindingV2 &>(claims) = binding;
  claims.version = kEcReceiverGrantVersion;
  claims.rights = rights;
  claims.grantId = Uuid::random();
  claims.receiver = sample.window();
  RETURN_ON_ERROR(validateClaims(claims, maxTtlSeconds));
  CHECK_RESULT(signature,
               ec_authorization_detail::Access::authenticate(key, ec_authorization_v2_detail::encodeReceiverClaims(claims)));
  ec_authorization_v2_detail::Access::setSignature(grant, signature);
  return grant;
}
}  // namespace

Result<EcCapabilityV2> signEcStageGrant(const EcCapabilityKey &key,
                                      const VerifiedEcStageClock &sample,
                                      const EcGrantBindingV2 &binding,
                                      uint16_t rights,
                                      uint64_t maxTtlSeconds) {
  if (binding.scopeKind != EcGrantScope::WriteOperation)
    return makeError(StatusCode::kAuthenticationFail, "stage issuer requires an EC write-operation scope");
  return signReceiverGrant(key, sample, binding, rights, maxTtlSeconds);
}

Result<EcCapabilityV2> signEcFileSourceReadGrant(const EcCapabilityKey &key,
                                               const VerifiedEcStageClock &sample,
                                               const EcGrantBindingV2 &binding,
                                               const Uuid &sourcePin,
                                               uint64_t maxTtlSeconds) {
  if (sourcePin.is_nil() || binding.scopeKind != EcGrantScope::ReadPin || binding.scopeId != sourcePin)
    return makeError(StatusCode::kAuthenticationFail, "file source read differs from its fixed source pin");
  return signReceiverGrant(key, sample, binding, static_cast<uint16_t>(EcGrantRightV2::ReadBlock), maxTtlSeconds);
}

Result<Void> VerifiedEcGrantV2::checkLifetime(EcGrantTime time) const {
  return checkTime(claims_, time);
}

namespace {
Result<Void> authenticateBinding(const EcCapabilityKey &key, const EcCapabilityV2 &grant,
                                 const EcGrantBindingV2 &expected, EcGrantRightV2 requiredRight,
                                 uint64_t maxTtlSeconds) {
  RETURN_ON_ERROR(validateClaims(grant.claims, maxTtlSeconds));
  RETURN_ON_ERROR(validateBinding(expected));
  if (!oneRight(requiredRight))
    return makeError(StatusCode::kInvalidArg, "V2 EC verification requires one known right");
  const auto authenticate = [&](auto encode) -> Result<Void> {
    const auto canonical = encode(grant.claims);
    CHECK_RESULT(signature, ec_authorization_detail::Access::authenticate(key, canonical));
    if (!ec_authorization_v2_detail::Access::matches(grant, signature))
      return makeError(StatusCode::kAuthenticationFail, "V2 EC capability authentication failed");
    auto checked = grant.claims;
    static_cast<EcGrantBindingV2 &>(checked) = expected;
    if (encode(checked) != canonical || !(grant.claims.rights & static_cast<uint16_t>(requiredRight)))
      return makeError(StatusCode::kAuthenticationFail, "V2 EC capability does not authorize this request");
    return Void{};
  };
  if (grant.claims.version == kEcReceiverGrantVersion) {
    RETURN_ON_ERROR(authenticate(ec_authorization_v2_detail::encodeReceiverClaims));
  } else {
    RETURN_ON_ERROR(authenticate(ec_authorization_v2_detail::encodeClaims));
  }
  return Void{};
}
}  // namespace

Result<Void> authenticateEcRmwData(const EcCapabilityKey &key, const EcCapabilityV2 &grant,
                                   const EcGrantBindingV2 &expected) {
  const bool source = expected.scopeKind == EcGrantScope::ReadPin;
  if ((!source && expected.scopeKind != EcGrantScope::WriteOperation) ||
      grant.claims.version != kEcReceiverGrantVersion ||
      grant.claims.rights != (source ? uint16_t(EcGrantRightV2::ReadBlock) : kEcGrantAllRightsV2))
    return makeError(StatusCode::kAuthenticationFail);
  return authenticateBinding(key, grant, expected, source ? EcGrantRightV2::ReadBlock : EcGrantRightV2::Begin,
                             kEcGrantMaxTtlSeconds);
}

Result<VerifiedEcGrantV2> verifyEcGrantV2(const EcCapabilityKey &key,
                                          const EcCapabilityV2 &grant,
                                          const EcGrantBindingV2 &expected,
                                          EcGrantRightV2 requiredRight,
                                          EcGrantTime time,
                                          uint64_t maxTtlSeconds) {
  RETURN_ON_ERROR(authenticateBinding(key, grant, expected, requiredRight, maxTtlSeconds));
  RETURN_ON_ERROR(checkTime(grant.claims, time));
  return VerifiedEcGrantV2(grant.claims, requiredRight);
}
}  // namespace hf3fs::storage
