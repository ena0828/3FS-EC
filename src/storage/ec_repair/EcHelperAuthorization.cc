#include "EcHelperAuthorization.h"

#include <algorithm>
#include <openssl/evp.h>

#include "fbs/storage/EcAuthorizationCrypto.h"
#include "fbs/storage/EcHelperClock.h"
#include "fbs/storage/EcHelperDirect.h"
#include "fbs/storage/EcStageClock.h"

namespace hf3fs::storage {
namespace {
void integer(std::string &out, uint64_t value, size_t width) {
  for (size_t i = width; i != 0; --i) out.push_back(static_cast<char>(value >> ((i - 1) * 8)));
}
void hash(std::string &out, const EcSha256 &value) {
  out.append(reinterpret_cast<const char *>(value.data()), value.size());
}
void endpoint(std::string &out, const EcScopeEndpoint &value) {
  integer(out, value.nodeId.toUnderType(), 4);
  integer(out, value.chainId.toUnderType(), 4);
  integer(out, value.targetId.toUnderType(), 8);
  out.append(value.engineUuid.asStringView());
  out.append(value.targetIncarnation.asStringView());
}
bool sameEndpoint(const EcScopeEndpoint &a, const EcScopeEndpoint &b) {
  return a.nodeId == b.nodeId && a.chainId == b.chainId && a.targetId == b.targetId && a.engineUuid == b.engineUuid &&
         a.targetIncarnation == b.targetIncarnation;
}
std::span<const uint8_t> bytes(std::string_view value) {
  return {reinterpret_cast<const uint8_t *>(value.data()), value.size()};
}
template <class T>
void field(std::string &out, const T &value) {
  const auto encoded = serde::serialize(value);
  integer(out, encoded.size(), 8);
  out.append(encoded);
}
Result<EcSha256> sha256(std::string_view value) {
  EcSha256 result{};
  unsigned int size = 0;
  if (EVP_Digest(value.data(), value.size(), result.data(), &size, EVP_sha256(), nullptr) != 1 ||
      size != result.size())
    return makeError(StatusCode::kIOError, "helper context SHA-256 failed");
  return result;
}
Result<Void> time(uint64_t issued, uint64_t expires, uint64_t now) {
  if (issued > now || expires <= now || expires <= issued || expires - issued > kEcHelperMaxTtlSeconds) {
    return makeError(StatusCode::kAuthenticationFail, "helper authority expired or has invalid lifetime");
  }
  return Void{};
}
std::string canonical(const EcHelperClaims &claims) {
  const bool receiver = claims.version == kEcReceiverHelperVersion;
  std::string out(receiver ? "3FSECHG3" : "3FSECHG1", 8);
  integer(out, claims.version, 2);
  integer(out, claims.rights, 2);
  hash(out, claims.planDigest);
  endpoint(out, claims.recipient);
  integer(out, claims.helperPosition, 1);
  integer(out, claims.blockMask, 2);
  out.append(claims.grantId.asStringView());
  if (receiver) {
    out.append(claims.receiver.runtime.asStringView());
    integer(out, claims.receiver.issuedBootMicros, 8);
    integer(out, claims.receiver.expiresBootMicros, 8);
    hash(out, claims.batchDigest);
  } else {
    integer(out, claims.issuedAtSeconds, 8);
    integer(out, claims.expiresAtSeconds, 8);
  }
  return out;
}
std::string canonical(const EcHelperStamp &value, const EcRepairPlan &plan, const EcSha256 *context = nullptr) {
  std::string out(context ? "3FSECHS3" : "3FSECHS1", 8);
  integer(out, value.version, 2);
  hash(out, plan.digest());
  if (context) hash(out, *context);
  hash(out, value.packetDigest);
  integer(out, value.senderPosition, 1);
  integer(out, value.recipientPosition, 1);
  integer(out, value.issuedAtSeconds, 8);
  integer(out, value.expiresAtSeconds, 8);
  return out;
}
Result<Void> shape(const EcHelperClaims &claims, EcGrantTime now) {
  if (claims.version == kEcReceiverHelperVersion) {
    const auto &w = claims.receiver;
    if (claims.issuedAtSeconds || claims.expiresAtSeconds || w.runtime.is_nil() ||
        claims.batchDigest == EcSha256{} || w.expiresBootMicros <= w.issuedBootMicros ||
        w.expiresBootMicros - w.issuedBootMicros > kEcHelperMaxTtlSeconds * 1000000 ||
        !now.isReceiver || now.runtime != w.runtime || now.now < w.issuedBootMicros || now.now >= w.expiresBootMicros)
      return makeError(StatusCode::kAuthenticationFail, "helper authority differs from its receiver window");
  } else {
    if (claims.version != kEcHelperVersion || now.isReceiver || claims.receiver != EcDataWindow{} ||
        claims.batchDigest != EcSha256{})
      return makeError(StatusCode::kAuthenticationFail, "helper authority has mixed clock domains");
    RETURN_ON_ERROR(time(claims.issuedAtSeconds, claims.expiresAtSeconds, now.now));
  }
  if (claims.helperPosition >= 10 || claims.blockMask == 0 ||
      claims.rights == 0 || (claims.rights & ~kEcHelperAllRights) || claims.grantId.is_nil() ||
      claims.recipient.nodeId == NodeId{} || claims.recipient.chainId == ChainId{} ||
      claims.recipient.targetId == TargetId{} || claims.recipient.engineUuid.is_nil() ||
      claims.recipient.targetIncarnation.is_nil()) {
    return makeError(StatusCode::kAuthenticationFail, "invalid helper authority shape");
  }
  return Void{};
}
Result<Void> sourceBinding(const EcRepairPlan &plan, size_t position, const EcCapabilityV2 &grant) {
  const auto &p = plan.input();
  const auto &source = p.sources[position];
  const auto &c = grant.claims;
  CHECK_RESULT(integrity, digestEcIntegrityV2(source.identity, source.integrity));
  if (c.version != kEcReceiverGrantVersion || !ecValidDataGrantTime(c) || c.grantId.is_nil() ||
      c.rights != uint16_t(EcGrantRightV2::ReadBlock) || !serde::equals(c.identity, source.identity) ||
      c.fragmentOperationId != source.operationId || c.engineUuid != source.endpoint.engineUuid ||
      c.targetIncarnation != source.endpoint.targetIncarnation || c.nodeId != source.endpoint.nodeId ||
      c.chainId != source.endpoint.chainId || c.targetId != source.endpoint.targetId ||
      c.expectedLength != source.integrity.wholeLength || c.expectedCrc32c != source.integrity.wholeCrc32c ||
      c.integrityDigest != integrity || c.ownerUid != p.ownerUid || c.clientNamespace != p.clientNamespace ||
      c.scopeObject != source.identity.object || c.scopeKind != EcGrantScope::WriteOperation || c.scopeId != p.operationId)
    return makeError(StatusCode::kAuthenticationFail, "helper source authority differs from the fixed receiver batch");
  return Void{};
}
Result<Void> stampClock(const EcHelperStamp &stamp, uint64_t now, bool clocked, const EcSha256 *context) {
  if (context) {
    if (!clocked || now || *context == EcSha256{} || stamp.version != kEcReceiverHelperVersion ||
        stamp.issuedAtSeconds || stamp.expiresAtSeconds)
      return makeError(StatusCode::kAuthenticationFail, "receiver computation stamp has mixed context or time");
    return Void{};
  }
  if (stamp.version != (clocked ? kEcHelperClockedStampVersion : kEcHelperVersion))
    return makeError(StatusCode::kAuthenticationFail, "helper computation stamp has wrong protocol version");
  return time(stamp.issuedAtSeconds, stamp.expiresAtSeconds, now);
}
}  // namespace

namespace ec_helper_detail {
struct Access {
  static Result<EcSha256> mac(const EcHelperKey &key, std::string_view value) {
    return ec_authorization_detail::Access::authenticate(*key.key_, bytes(value));
  }
  static void set(EcHelperCapability &value, const EcSha256 &signature) { value.signature_ = signature; }
  static void set(EcHelperStamp &value, const EcSha256 &signature) { value.signature_ = signature; }
  static bool matches(const EcHelperCapability &value, const EcSha256 &signature) {
    return ec_authorization_detail::Access::constantTimeEqual(value.signature_, signature);
  }
  static bool matches(const EcHelperStamp &value, const EcSha256 &signature) {
    return ec_authorization_detail::Access::constantTimeEqual(value.signature_, signature);
  }
  static bool empty(const EcHelperStamp &value) {
    const EcSha256 zero{};
    return value.packetDigest == zero && value.senderPosition == 0 && value.recipientPosition == 0 &&
           value.issuedAtSeconds == 0 && value.expiresAtSeconds == 0 && value.signature_ == zero &&
           value.version == kEcHelperVersion;
  }
};
}  // namespace ec_helper_detail

Result<std::unique_ptr<EcHelperKey>> EcHelperKey::loadFile(const std::filesystem::path &path) {
  CHECK_RESULT(key, EcCapabilityKey::loadFile(path));
  return std::unique_ptr<EcHelperKey>(new EcHelperKey(std::move(key)));
}

Result<EcSha256> digestEcHelperBatch(const EcRepairPlan &plan, const std::array<EcCapabilityV2, 10> &reads,
                                     const EcHelperDirectDelegation *delegation) {
  std::string out("3FSECHB3", 8);
  hash(out, plan.digest());
  integer(out, delegation ? 1 : 0, 1);
  for (size_t i = 0; i != reads.size(); ++i) {
    RETURN_ON_ERROR(sourceBinding(plan, i, reads[i]));
    field(out, reads[i]);
  }
  // Include the complete signed delegation and both fixed target slots. Its
  // independent direct validator checks their roles and canonical absence.
  if (delegation) field(out, *delegation);
  return sha256(out);
}

Result<Void> validateEcHelperBatch(const EcRepairPlan &plan, const std::array<EcHelperCapability, 10> &helpers,
                                   const std::array<EcCapabilityV2, 10> &reads,
                                   const EcHelperDirectDelegation *delegation) {
  CHECK_RESULT(batch, digestEcHelperBatch(plan, reads, delegation));
  for (size_t i = 0; i != helpers.size(); ++i) {
    const auto &h = helpers[i].claims;
    const auto &d = reads[i].claims;
    if (h.version != kEcReceiverHelperVersion)
      return makeError(StatusCode::kAuthenticationFail, "receiver helper batch contains legacy authority");
    RETURN_ON_ERROR(shape(h, EcGrantTime::receiver(h.receiver.runtime, h.receiver.issuedBootMicros)));
    const auto rights = i == 9 ? uint16_t(EcHelperRight::Compute) : kEcHelperAllRights;
    if (h.planDigest != plan.digest() || h.helperPosition != i || h.rights != rights ||
        !sameEndpoint(h.recipient, plan.input().sources[i].endpoint) || h.batchDigest != batch ||
        (uint32_t(h.blockMask) >> plan.blockCount()) != 0 ||
        h.receiver.runtime != d.receiver.runtime || h.receiver.issuedBootMicros != d.receiver.issuedBootMicros ||
        h.receiver.expiresBootMicros > d.receiver.expiresBootMicros)
      return makeError(StatusCode::kAuthenticationFail, "helper and source authority do not share their fixed batch");
  }
  return Void{};
}

Result<EcSha256> digestEcHelperReturnContext(const EcRepairPlan &plan, const EcHelperHopReq &request) {
  if (serde::serialize(plan.input()) != serde::serialize(request.plan) || request.deadlineUnixMillis ||
      request.packet.planDigest != plan.digest() || request.packet.blockIndex >= plan.blockCount() ||
      request.packet.targetCount != plan.input().targetCount)
    return makeError(StatusCode::kAuthenticationFail, "receiver return request differs from its fixed plan");
  RETURN_ON_ERROR(validateEcHelperBatch(plan, request.helpers, request.reads, nullptr));
  std::string out("3FSECHR3", 8);
  integer(out, kEcReceiverHelperVersion, 2);
  hash(out, plan.digest());
  integer(out, 0, 1);  // Return delivery, distinct from direct delivery.
  for (const auto &grant : request.helpers) field(out, grant);
  for (const auto &grant : request.reads) field(out, grant);
  for (size_t i = 0; i != request.routeVersions.size(); ++i) {
    if (request.routeVersions[i] == ChainVer{} ||
        !(request.helpers[i].claims.blockMask & (uint16_t{1} << request.packet.blockIndex)))
      return makeError(StatusCode::kAuthenticationFail, "receiver return route or selected block is invalid");
    integer(out, request.routeVersions[i].toUnderType(), 4);
  }
  integer(out, request.packet.blockIndex, 4);
  return sha256(out);
}

Result<Void> verifyEcClockSampleGrant(const EcHelperKey &key, const EcHelperCapability &grant,
                                      const EcHelperClockBinding &binding, NodeId localNode, EcGrantTime now) {
  const auto &claims = grant.claims;
  const bool nextTick = claims.version == kEcHelperVersion && !now.isReceiver &&
                        claims.issuedAtSeconds > now.now && claims.issuedAtSeconds - now.now == 1;
  RETURN_ON_ERROR(shape(claims, nextTick ? EcGrantTime(claims.issuedAtSeconds) : now));
  if (claims.recipient.nodeId != localNode || claims.planDigest != binding.planDigest ||
      claims.helperPosition != binding.position || binding.block >= 16 ||
      !(claims.blockMask & (uint16_t{1} << binding.block)) ||
      !(claims.rights & uint16_t(EcHelperRight::Compute)))
    return makeError(StatusCode::kAuthenticationFail, "clock sample differs from the authorized helper");
  CHECK_RESULT(signature, ec_helper_detail::Access::mac(key, canonical(claims)));
  if (!ec_helper_detail::Access::matches(grant, signature)) return makeError(StatusCode::kAuthenticationFail);
  if (!binding.valid()) return makeError(StatusCode::kInvalidArg);
  // Verification at the signed start can only refuse this proposal. Only a
  // fresh call that passes at the actual receiver time can allocate a ticket.
  if (nextTick) return makeError(StorageCode::kEcGrantAwaitingActivation);
  return Void{};
}

Result<EcHelperClaims> makeEcHelperClaims(const EcRepairPlan &plan,
                                          uint8_t position,
                                          uint16_t mask,
                                          uint64_t now,
                                          uint64_t ttl) {
  if (position >= 10 || ttl == 0 || ttl > kEcHelperMaxTtlSeconds || now > UINT64_MAX - ttl || mask == 0 ||
      (uint32_t(mask) >> plan.blockCount()) != 0) {
    return makeError(StatusCode::kInvalidArg, "helper claim position, blocks or lifetime is invalid");
  }
  EcHelperClaims value;
  value.rights = position == 9 ? uint16_t(EcHelperRight::Compute) : kEcHelperAllRights;
  value.planDigest = plan.digest();
  value.recipient = plan.input().sources[position].endpoint;
  value.helperPosition = position;
  value.blockMask = mask;
  value.grantId = Uuid::random();
  value.issuedAtSeconds = now;
  value.expiresAtSeconds = now + ttl;
  return value;
}

Result<EcHelperCapability> signEcHelperGrant(const EcHelperKey &key, const EcHelperClaims &claims, uint64_t now) {
  if (claims.version != kEcHelperVersion)
    return makeError(StatusCode::kAuthenticationFail, "legacy helper issuer requires wall-clock claims");
  RETURN_ON_ERROR(shape(claims, now));
  CHECK_RESULT(signature, ec_helper_detail::Access::mac(key, canonical(claims)));
  EcHelperCapability result;
  result.claims = claims;
  ec_helper_detail::Access::set(result, signature);
  return result;
}

Result<EcHelperCapability> signEcReceiverHelperGrant(const EcHelperKey &key, const EcRepairPlan &plan,
                                                     uint8_t position, uint16_t mask,
                                                     const VerifiedEcStageClock &sample, uint64_t ttl,
                                                     const EcSha256 &batch) {
  CHECK_RESULT(claims, makeEcHelperClaims(plan, position, mask, 0, ttl));
  RETURN_ON_ERROR(validateEcStageClockSample(sample.sample(), sample.sample().request));
  if (sample.node() != claims.recipient.nodeId || batch == EcSha256{})
    return makeError(StatusCode::kAuthenticationFail, "helper clock sample belongs to another node or empty batch");
  claims.version = kEcReceiverHelperVersion;
  claims.issuedAtSeconds = claims.expiresAtSeconds = 0;
  claims.receiver = sample.window();
  const auto span = std::min(claims.receiver.expiresBootMicros - claims.receiver.issuedBootMicros, ttl * 1000000);
  // span never exceeds the already checked sample window, so this addition
  // cannot overflow and never renews the original receiver start time.
  claims.receiver.expiresBootMicros = claims.receiver.issuedBootMicros + span;
  claims.batchDigest = batch;
  RETURN_ON_ERROR(shape(claims, EcGrantTime::receiver(claims.receiver.runtime, claims.receiver.issuedBootMicros)));
  CHECK_RESULT(signature, ec_helper_detail::Access::mac(key, canonical(claims)));
  EcHelperCapability result;
  result.claims = std::move(claims);
  ec_helper_detail::Access::set(result, signature);
  return result;
}

Result<Void> verifyEcHelperGrant(const EcHelperKey &key,
                                 const EcHelperCapability &grant,
                                 const EcRepairPlan &plan,
                                 const EcScopeEndpoint &actual,
                                 uint8_t position,
                                 uint32_t block,
                                 EcGrantTime now) {
  const auto &claims = grant.claims;
  RETURN_ON_ERROR(shape(claims, now));
  const auto rights = position == 9 ? uint16_t(EcHelperRight::Compute) : kEcHelperAllRights;
  if (position >= 10 || block >= plan.blockCount() || claims.helperPosition != position ||
      claims.planDigest != plan.digest() || !sameEndpoint(actual, plan.input().sources[position].endpoint) ||
      !sameEndpoint(claims.recipient, actual) || (claims.rights & rights) != rights ||
      !(claims.blockMask & (uint16_t{1} << block)) || (uint32_t(claims.blockMask) >> plan.blockCount()) != 0) {
    return makeError(StatusCode::kAuthenticationFail,
                     "helper authority does not bind this plan, hop, instance or block");
  }
  CHECK_RESULT(signature, ec_helper_detail::Access::mac(key, canonical(claims)));
  if (!ec_helper_detail::Access::matches(grant, signature))
    return makeError(StatusCode::kAuthenticationFail, "helper MAC mismatch");
  return Void{};
}

EcHelperPacket helperPacket(EcRepairBlock block) {
  EcHelperPacket result;
  result.planDigest = block.planDigest;
  result.blockIndex = block.blockIndex;
  result.contributorMask = block.contributorMask;
  result.nextHelper = block.nextHelper;
  result.targetCount = block.targetCount;
  for (size_t i = 0; i != 2; ++i) result.outputs[i].data = std::move(block.outputs[i]);
  return result;
}
EcRepairBlock repairBlock(EcHelperPacket packet) {
  EcRepairBlock result;
  result.planDigest = packet.planDigest;
  result.blockIndex = packet.blockIndex;
  result.contributorMask = packet.contributorMask;
  result.nextHelper = packet.nextHelper;
  result.targetCount = packet.targetCount;
  for (size_t i = 0; i != 2; ++i) result.outputs[i] = std::move(packet.outputs[i].data);
  return result;
}

namespace ec_helper_detail {
template <class Stamp>
Result<EcSha256> clockMac(const EcHelperKey &key, const EcHelperClockConfirmation &confirmation,
                          const Stamp &predecessor, std::string_view domain) {
  std::string input(domain);
  input.append(serde::serialize(confirmation));
  input.append(serde::serialize(predecessor));
  return Access::mac(key, input);
}
Result<EcSha256> clockForwardMac(const EcHelperKey &key, const EcHelperClockConfirmation &confirmation,
                                const EcHelperStamp &predecessor) {
  return clockMac(key, confirmation, predecessor, "3FSEC-CLOCK-RETURN-1");
}
Result<EcSha256> clockForwardMac(const EcHelperKey &key, const EcHelperClockConfirmation &confirmation,
                                const EcHelperDirectStamp &predecessor) {
  return clockMac(key, confirmation, predecessor, "3FSEC-CLOCK-DIRECT-1");
}

Result<EcHelperStamp> stamp(const EcHelperKey &key,
                            const EcRepairPlan &plan,
                            const EcHelperPacket &packet,
                            uint64_t now,
                            uint64_t expires,
                            bool clocked,
                            const EcSha256 *receiverContext) {
  if (receiverContext) {
    if (!clocked || now || expires || *receiverContext == EcSha256{})
      return makeError(StatusCode::kAuthenticationFail, "receiver computation stamp requires a clocked context without wall time");
  } else {
    RETURN_ON_ERROR(time(now, expires, now));
  }
  if (packet.nextHelper == 0 || packet.nextHelper > 10) return makeError(StatusCode::kInvalidArg);
  CHECK_RESULT(digest, EcRepairBlockCore::digestPacket(plan, packet));
  EcHelperStamp result;
  result.version = receiverContext ? kEcReceiverHelperVersion :
                                    (clocked ? kEcHelperClockedStampVersion : kEcHelperVersion);
  result.packetDigest = digest;
  result.senderPosition = packet.nextHelper - 1;
  result.recipientPosition = packet.nextHelper == 10 ? 255 : packet.nextHelper;
  result.issuedAtSeconds = now;
  result.expiresAtSeconds = expires;
  CHECK_RESULT(signature, Access::mac(key, canonical(result, plan, receiverContext)));
  Access::set(result, signature);
  return result;
}
}  // namespace ec_helper_detail

Result<Void> verifyEcHelperPredecessor(const EcHelperKey &key,
                                       const EcRepairPlan &plan,
                                       const EcHelperPacket &packet,
                                       const EcHelperStamp &stamp,
                                       uint8_t recipient,
                                       uint64_t now,
                                       bool clocked,
                                       const EcSha256 *receiverContext) {
  if (receiverContext && (!clocked || now || *receiverContext == EcSha256{}))
    return makeError(StatusCode::kAuthenticationFail, "receiver predecessor requires a clocked context without wall time");
  RETURN_ON_ERROR(EcRepairBlockCore::validate(plan, packet, recipient));
  if (recipient == 0) {
    if (!ec_helper_detail::Access::empty(stamp))
      return makeError(StatusCode::kAuthenticationFail, "first helper stamp must be empty");
    return Void{};
  }
  if (recipient >= 10 || stamp.senderPosition != recipient - 1 ||
      stamp.recipientPosition != recipient)
    return makeError(StatusCode::kAuthenticationFail, "helper predecessor position mismatch");
  RETURN_ON_ERROR(stampClock(stamp, now, clocked, receiverContext));
  CHECK_RESULT(digest, EcRepairBlockCore::digestPacket(plan, packet));
  if (stamp.packetDigest != digest)
    return makeError(StatusCode::kAuthenticationFail, "helper packet differs from predecessor stamp");
  CHECK_RESULT(signature, ec_helper_detail::Access::mac(key, canonical(stamp, plan, receiverContext)));
  if (!ec_helper_detail::Access::matches(stamp, signature))
    return makeError(StatusCode::kAuthenticationFail, "helper predecessor MAC mismatch");
  return Void{};
}

Result<Void> verifyEcHelperFinal(const EcHelperKey &key,
                                 const EcRepairPlan &plan,
                                 const EcHelperHopResult &result,
                                 uint64_t now,
                                 bool clocked,
                                 const EcSha256 *receiverContext) {
  RETURN_ON_ERROR(EcRepairBlockCore::validateComplete(plan, result.packet));
  const auto &stamp = result.finalStamp;
  if (stamp.senderPosition != 9 || stamp.recipientPosition != 255) {
    return makeError(StatusCode::kAuthenticationFail, "helper final stamp has wrong endpoints");
  }
  RETURN_ON_ERROR(stampClock(stamp, now, clocked, receiverContext));
  CHECK_RESULT(digest, EcRepairBlockCore::digestPacket(plan, result.packet));
  if (stamp.packetDigest != digest)
    return makeError(StatusCode::kAuthenticationFail, "helper final packet digest mismatch");
  CHECK_RESULT(signature, ec_helper_detail::Access::mac(key, canonical(stamp, plan, receiverContext)));
  if (!ec_helper_detail::Access::matches(stamp, signature))
    return makeError(StatusCode::kAuthenticationFail, "helper final MAC mismatch");
  return Void{};
}

}  // namespace hf3fs::storage
