#include "storage/ec_repair/EcHelperDirectFrame.h"

#include <algorithm>
#include <openssl/evp.h>

#include "fbs/storage/EcAuthorizationCrypto.h"
#include "fbs/storage/EcStageValidationV2.h"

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
  return a.nodeId == b.nodeId && a.chainId == b.chainId && a.targetId == b.targetId &&
         a.engineUuid == b.engineUuid && a.targetIncarnation == b.targetIncarnation;
}
template <typename T>
bool same(const T &a, const T &b) {
  return serde::serialize(a) == serde::serialize(b);
}
template <typename T>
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
    return makeError(StatusCode::kIOError, "direct helper SHA-256 failed");
  return result;
}
Result<Void> lifetime(uint64_t issued, uint64_t expires) {
  if (expires <= issued || expires - issued > kEcHelperMaxTtlSeconds)
    return makeError(StatusCode::kAuthenticationFail, "direct helper lifetime is invalid");
  return Void{};
}
Result<Void> time(uint64_t issued, uint64_t expires, uint64_t now) {
  RETURN_ON_ERROR(lifetime(issued, expires));
  if (issued > now || expires <= now)
    return makeError(StatusCode::kAuthenticationFail, "direct helper authority is not currently valid");
  return Void{};
}
bool receiver(const EcHelperDirectDelegation &d) {
  return d.directGrant.claims.version == kEcReceiverHelperVersion;
}
Result<Void> windowShape(const EcDataWindow &window) {
  if (window.runtime.is_nil() || window.expiresBootMicros <= window.issuedBootMicros ||
      window.expiresBootMicros - window.issuedBootMicros > kEcHelperMaxTtlSeconds * uint64_t{1000000})
    return makeError(StatusCode::kAuthenticationFail, "invalid direct receiver window");
  return Void{};
}
Result<Void> windowTime(const EcDataWindow &window, EcGrantTime at) {
  if (!at.isReceiver || at.runtime != window.runtime || window.runtime.is_nil() ||
      at.now < window.issuedBootMicros || at.now >= window.expiresBootMicros)
    return makeError(StatusCode::kAuthenticationFail, "direct receiver authority is not currently valid");
  return Void{};
}
Result<Void> directShape(const EcHelperDirectClaims &c) {
  if (c.version == kEcReceiverHelperVersion) {
    if (c.issuedAtSeconds || c.expiresAtSeconds)
      return makeError(StatusCode::kAuthenticationFail, "receiver direct authority contains wall time");
    return windowShape(c.receiver);
  }
  if (c.version != kEcHelperDirectVersion || c.receiver != EcDataWindow{})
    return makeError(StatusCode::kAuthenticationFail, "invalid direct authority time domain");
  return lifetime(c.issuedAtSeconds, c.expiresAtSeconds);
}
Result<Void> directTime(const EcHelperDirectClaims &c, EcGrantTime at) {
  RETURN_ON_ERROR(directShape(c));
  if (c.version == kEcReceiverHelperVersion) return windowTime(c.receiver, at);
  if (at.isReceiver) return makeError(StatusCode::kAuthenticationFail, "legacy direct requires wall time");
  return time(c.issuedAtSeconds, c.expiresAtSeconds, at.now);
}
Result<Void> dataBinding(const EcRepairPlan &plan,
                         const EcRepairFragment &fragment,
                         const EcSha256 &integrity,
                         const EcCapabilityV2 &grant,
                         EcGrantRightV2 right, bool localWindow) {
  const auto &c = grant.claims;
  if (c.version != (localWindow ? kEcReceiverGrantVersion : kEcGrantVersionV2) ||
      !ecValidDataGrantTime(c) || c.rights != uint16_t(right) || c.grantId.is_nil() ||
      !same(c.identity, fragment.identity) || c.fragmentOperationId != fragment.operationId ||
      c.engineUuid != fragment.endpoint.engineUuid || c.targetIncarnation != fragment.endpoint.targetIncarnation ||
      c.nodeId != fragment.endpoint.nodeId || c.chainId != fragment.endpoint.chainId ||
      c.targetId != fragment.endpoint.targetId || c.expectedLength != fragment.integrity.wholeLength ||
      c.expectedCrc32c != fragment.integrity.wholeCrc32c || c.integrityDigest != integrity ||
      c.ownerUid != plan.input().ownerUid || c.clientNamespace != plan.input().clientNamespace ||
      c.scopeObject != fragment.identity.object || c.scopeKind != EcGrantScope::WriteOperation ||
      c.scopeId != plan.input().operationId)
    return makeError(StatusCode::kAuthenticationFail, "direct data authority differs from fixed plan or exact role");
  return localWindow ? Result<Void>(Void{}) : lifetime(c.issuedAtSeconds, c.expiresAtSeconds);
}
Result<Void> dataSlots(const EcRepairPlan &plan, const EcHelperDirectDelegation &d) {
  for (size_t i = 0; i != 2; ++i) {
    if (i < plan.input().targetCount) {
      const auto &target = plan.input().targets[i];
      // Both roles bind the same immutable target. Check their claims independently.
      CHECK_RESULT(integrity, digestEcIntegrityV2(target.identity, target.integrity));
      RETURN_ON_ERROR(dataBinding(plan, target, integrity, d.appendGrants[i], EcGrantRightV2::Append, receiver(d)));
      RETURN_ON_ERROR(dataBinding(plan, target, integrity, d.queryGrants[i], EcGrantRightV2::Query, receiver(d)));
    } else if (!same(d.appendGrants[i], EcCapabilityV2{}) || !same(d.queryGrants[i], EcCapabilityV2{})) {
      return makeError(StatusCode::kAuthenticationFail, "unused direct data authority must be empty");
    }
  }
  return Void{};
}
Result<EcSha256> delegationDigest(const EcHelperDirectDelegation &d) {
  std::string bytes(receiver(d) ? "3FSECDD3" : "3FSECDD1", 8);
  for (const auto &grant : d.appendGrants) field(bytes, grant);
  for (const auto &grant : d.queryGrants) field(bytes, grant);
  return sha256(bytes);
}
std::string canonical(const EcHelperDirectClaims &c) {
  const bool localWindow = c.version == kEcReceiverHelperVersion;
  std::string out(localWindow ? "3FSECDG3" : "3FSECDG1", 8);
  integer(out, c.version, 2);
  hash(out, c.planDigest);
  hash(out, c.delegationDigest);
  endpoint(out, c.lastHelper);
  integer(out, c.targetCount, 1);
  integer(out, c.maxBlocksInFlight, 1);
  integer(out, c.blockMask, 2);
  out.append(c.grantId.asStringView());
  integer(out, c.issuedAtSeconds, 8);
  integer(out, c.expiresAtSeconds, 8);
  if (localWindow) {
    out.append(c.receiver.runtime.asStringView());
    integer(out, c.receiver.issuedBootMicros, 8);
    integer(out, c.receiver.expiresBootMicros, 8);
  }
  return out;
}
std::string canonical(const EcHelperDirectStamp &s, std::string_view domain) {
  std::string out(domain);
  if (s.version == kEcReceiverHelperVersion) out.back() = '3';
  integer(out, s.version, 2);
  hash(out, s.contextDigest);
  hash(out, s.valueDigest);
  integer(out, s.senderPosition, 1);
  integer(out, s.recipientPosition, 1);
  integer(out, s.issuedAtSeconds, 8);
  integer(out, s.expiresAtSeconds, 8);
  return out;
}
ec_helper_direct_detail::InputWindow grantWindow(const EcRepairPlan &plan, const EcHelperDirectHopReq &request) {
  const auto &direct = request.delegation.directGrant.claims;
  ec_helper_direct_detail::InputWindow result{direct.issuedAtSeconds, direct.expiresAtSeconds};
  auto include = [&](const auto &grant) {
    result.issuedAtSeconds = std::max(result.issuedAtSeconds, grant.claims.issuedAtSeconds);
    result.expiresAtSeconds = std::min(result.expiresAtSeconds, grant.claims.expiresAtSeconds);
  };
  for (size_t i = 0; i != 10; ++i) {
    include(request.helpers[i]);
    include(request.reads[i]);
  }
  for (size_t i = 0; i != plan.input().targetCount; ++i) {
    include(request.delegation.appendGrants[i]);
    include(request.delegation.queryGrants[i]);
  }
  return result;
}
uint64_t expires(const EcRepairPlan &plan, const EcHelperDirectHopReq &request) {
  return grantWindow(plan, request).expiresAtSeconds;
}
Result<Void> requestTimes(const EcRepairPlan &plan, const EcHelperDirectHopReq &request, EcGrantTime at) {
  if (receiver(request.delegation)) {
    const auto position = request.packet.nextHelper;
    if (position >= request.helpers.size()) return makeError(StatusCode::kAuthenticationFail);
    const auto &h = request.helpers[position].claims;
    const auto &d = request.reads[position].claims;
    if (h.version != kEcReceiverHelperVersion || h.issuedAtSeconds || h.expiresAtSeconds ||
        d.version != kEcReceiverGrantVersion || !ecValidDataGrantTime(d))
      return makeError(StatusCode::kAuthenticationFail, "mixed direct receiver source authorities");
    RETURN_ON_ERROR(windowShape(h.receiver));
    RETURN_ON_ERROR(windowTime(h.receiver, at));
    RETURN_ON_ERROR(windowTime(d.receiver, at));
    if (position == 9) {
      if (request.delegation.directGrant.claims.receiver != h.receiver)
        return makeError(StatusCode::kAuthenticationFail, "direct authority differs from the last helper window");
      RETURN_ON_ERROR(directTime(request.delegation.directGrant.claims, at));
    }
    return Void{};
  }
  if (at.isReceiver) return makeError(StatusCode::kAuthenticationFail, "legacy direct requires wall time");
  const auto now = at.now;
  // Runtime enforces the finer millisecond/steady deadline, including after
  // waits. This second-resolution check must never extend the signed envelope.
  if (request.version == kEcHelperDirectVersion && request.deadlineUnixMillis / 1000 < now)
    return makeError(StorageClientCode::kTimeout, "direct helper deadline elapsed");
  for (size_t i = 0; i != 10; ++i) {
    if (request.helpers[i].claims.version != kEcHelperVersion ||
        request.helpers[i].claims.receiver != EcDataWindow{} || request.helpers[i].claims.batchDigest != EcSha256{} ||
        request.reads[i].claims.version != kEcGrantVersionV2 || !ecValidDataGrantTime(request.reads[i].claims))
      return makeError(StatusCode::kAuthenticationFail, "mixed legacy direct source authorities");
    RETURN_ON_ERROR(time(request.helpers[i].claims.issuedAtSeconds, request.helpers[i].claims.expiresAtSeconds, now));
    RETURN_ON_ERROR(time(request.reads[i].claims.issuedAtSeconds, request.reads[i].claims.expiresAtSeconds, now));
  }
  for (size_t i = 0; i != plan.input().targetCount; ++i) {
    RETURN_ON_ERROR(time(request.delegation.appendGrants[i].claims.issuedAtSeconds,
                         request.delegation.appendGrants[i].claims.expiresAtSeconds, now));
    RETURN_ON_ERROR(time(request.delegation.queryGrants[i].claims.issuedAtSeconds,
                         request.delegation.queryGrants[i].claims.expiresAtSeconds, now));
  }
  return Void{};
}
Result<EcSha256> digestContextFields(const EcRepairPlan &plan, const EcHelperDirectHopReq &r) {
  std::string out(receiver(r.delegation) ? "3FSECDC3" : "3FSECDC1", 8);
  integer(out, r.version, 2);
  hash(out, plan.digest());
  field(out, r.delegation);
  for (const auto &grant : r.helpers) field(out, grant);
  for (const auto &grant : r.reads) field(out, grant);
  for (auto route : r.sourceRouteVersions) integer(out, route.toUnderType(), 4);
  for (auto route : r.targetRouteVersions) integer(out, route.toUnderType(), 4);
  integer(out, r.activeTargetMask, 1);
  integer(out, r.packet.blockIndex, 4);
  integer(out, r.deadlineUnixMillis, 8);
  return sha256(out);
}

Result<EcSha256> resultDigest(const EcHelperDirectHopResult &r) {
  std::string out("3FSECDR1", 8);
  integer(out, r.version, 2);
  hash(out, r.planDigest);
  hash(out, r.contextDigest);
  integer(out, r.blockIndex, 4);
  integer(out, r.targetCount, 1);
  integer(out, r.activeTargetMask, 1);
  integer(out, r.appendedTargetMask, 1);
  for (const auto &state : r.states) field(out, state);
  return sha256(out);
}
Result<Void> resultFields(const EcRepairPlan &plan,
                           const EcHelperDirectHopReq &request,
                           const EcHelperDirectHopResult &result,
                           const EcSha256 &context) {
  if (result.version != kEcHelperDirectVersion || result.planDigest != plan.digest() ||
      result.contextDigest != context || result.blockIndex != request.packet.blockIndex ||
      result.targetCount != plan.input().targetCount || result.activeTargetMask != request.activeTargetMask ||
      result.appendedTargetMask != request.activeTargetMask)
    return makeError(StatusCode::kDataCorruption, "direct result differs from fixed request context");
  for (size_t i = 0; i != 2; ++i) {
    const auto &state = result.states[i];
    if (!(result.activeTargetMask & (uint8_t{1} << i))) {
      if (!same(state, EcStageStateV2{}))
        return makeError(StatusCode::kDataCorruption, "unused direct result state must be empty");
      continue;
    }
    const auto &target = plan.input().targets[i];
    EcFragmentAccessV2 access;
    access.identity = target.identity;
    access.operationId = target.operationId;
    access.vChainId = {target.endpoint.chainId, request.targetRouteVersions[i]};
    access.targetId = target.endpoint.targetId;
    access.integrity = target.integrity;
    RETURN_ON_ERROR(validateEcStageStateV2(state, access, request.delegation.appendGrants[i].claims));
    const auto end = request.packet.blockIndex * kEcIntegrityBlockBytes +
                     target.integrity.blocks[request.packet.blockIndex].validLength;
    if (state.state != 1 || state.pendingBlock || state.needsReconcile || state.prefixBytes < end)
      return makeError(StorageCode::kEcSealOutcomeUnknown, "direct Append state is not confirmed");
  }
  return Void{};
}
}  // namespace

namespace ec_helper_direct_detail {
InputWindow inputWindow(const EcRepairPlan &plan, const EcHelperDirectHopReq &request) {
  auto result = grantWindow(plan, request);
  if (request.packet.nextHelper) {
    result.issuedAtSeconds = std::max(result.issuedAtSeconds, request.predecessor.issuedAtSeconds);
    result.expiresAtSeconds = std::min(result.expiresAtSeconds, request.predecessor.expiresAtSeconds);
  }
  return result;
}

struct Access {
  static Result<EcSha256> mac(const EcHelperKey &key, std::string_view value) {
    return ec_authorization_detail::Access::authenticate(
        *key.key_, {reinterpret_cast<const uint8_t *>(value.data()), value.size()});
  }
  static void set(EcHelperDirectGrant &g, const EcSha256 &s) { g.signature_ = s; }
  static void set(EcHelperDirectStamp &g, const EcSha256 &s) { g.signature_ = s; }
  static bool matches(const EcHelperDirectGrant &g, const EcSha256 &s) {
    return ec_authorization_detail::Access::constantTimeEqual(g.signature_, s);
  }
  static bool matches(const EcHelperDirectStamp &g, const EcSha256 &s) {
    return ec_authorization_detail::Access::constantTimeEqual(g.signature_, s);
  }
  static bool empty(const EcHelperDirectStamp &s) { return same(s, EcHelperDirectStamp{}); }
};
}  // namespace ec_helper_direct_detail

Result<EcHelperDirectDelegation> issueEcHelperDirectDelegation(const EcHelperKey &key,
                                                              const EcRepairPlan &plan,
                                                              std::array<EcCapabilityV2, 2> appendGrants,
                                                              std::array<EcCapabilityV2, 2> queryGrants,
                                                              uint16_t blockMask,
                                                              uint64_t now,
                                                              uint64_t ttl) {
  if (!ttl || ttl > kEcHelperMaxTtlSeconds || now > UINT64_MAX - ttl || !blockMask ||
      (uint32_t(blockMask) >> plan.blockCount()) != 0)
    return makeError(StatusCode::kInvalidArg, "invalid direct blocks or issuance lifetime");
  EcHelperDirectDelegation d;
  d.appendGrants = std::move(appendGrants);
  d.queryGrants = std::move(queryGrants);
  RETURN_ON_ERROR(dataSlots(plan, d));
  auto &c = d.directGrant.claims;
  c.planDigest = plan.digest();
  CHECK_RESULT(digest, delegationDigest(d));
  c.delegationDigest = digest;
  c.lastHelper = plan.input().sources[9].endpoint;
  c.targetCount = plan.input().targetCount;
  c.maxBlocksInFlight = plan.input().maxBlocksInFlight;
  c.blockMask = blockMask;
  c.grantId = Uuid::random();
  c.issuedAtSeconds = now;
  c.expiresAtSeconds = now + ttl;
  for (size_t i = 0; i != c.targetCount; ++i) {
    for (const auto *grant : {&d.appendGrants[i], &d.queryGrants[i]}) {
      RETURN_ON_ERROR(time(grant->claims.issuedAtSeconds, grant->claims.expiresAtSeconds, now));
      c.expiresAtSeconds = std::min(c.expiresAtSeconds, grant->claims.expiresAtSeconds);
    }
  }
  CHECK_RESULT(signature, ec_helper_direct_detail::Access::mac(key, canonical(c)));
  ec_helper_direct_detail::Access::set(d.directGrant, signature);
  return d;
}

Result<EcHelperDirectDelegation> issueEcReceiverDirectDelegation(
    const EcHelperKey &key, const EcRepairPlan &plan, std::array<EcCapabilityV2, 2> appendGrants,
    std::array<EcCapabilityV2, 2> queryGrants, uint16_t blockMask,
    const VerifiedEcStageClock &last, uint64_t ttl) {
  if (!ttl || ttl > kEcHelperMaxTtlSeconds || !blockMask ||
      (uint32_t(blockMask) >> plan.blockCount()) != 0 || last.node() != plan.input().sources[9].endpoint.nodeId)
    return makeError(StatusCode::kInvalidArg, "invalid receiver direct blocks, node or lifetime");
  RETURN_ON_ERROR(validateEcStageClockSample(last.sample(), last.sample().request));
  EcHelperDirectDelegation d;
  d.appendGrants = std::move(appendGrants);
  d.queryGrants = std::move(queryGrants);
  auto &c = d.directGrant.claims;
  c.version = kEcReceiverHelperVersion;
  c.receiver = last.window();
  const auto duration = std::min(c.receiver.expiresBootMicros - c.receiver.issuedBootMicros, ttl * uint64_t{1000000});
  c.receiver.expiresBootMicros = c.receiver.issuedBootMicros + duration;
  RETURN_ON_ERROR(dataSlots(plan, d));
  c.planDigest = plan.digest();
  CHECK_RESULT(digest, delegationDigest(d));
  c.delegationDigest = digest;
  c.lastHelper = plan.input().sources[9].endpoint;
  c.targetCount = plan.input().targetCount;
  c.maxBlocksInFlight = plan.input().maxBlocksInFlight;
  c.blockMask = blockMask;
  c.grantId = Uuid::random();
  RETURN_ON_ERROR(directShape(c));
  CHECK_RESULT(signature, ec_helper_direct_detail::Access::mac(key, canonical(c)));
  ec_helper_direct_detail::Access::set(d.directGrant, signature);
  return d;
}

Result<Void> validateEcHelperDirectDelegation(const EcRepairPlan &plan,
                                              const EcHelperDirectDelegation &d,
                                              uint32_t block) {
  RETURN_ON_ERROR(dataSlots(plan, d));
  const auto &c = d.directGrant.claims;
  RETURN_ON_ERROR(directShape(c));
  if (c.planDigest != plan.digest() || c.grantId.is_nil() ||
      !sameEndpoint(c.lastHelper, plan.input().sources[9].endpoint) || c.targetCount != plan.input().targetCount ||
      c.maxBlocksInFlight != plan.input().maxBlocksInFlight || block >= plan.blockCount() || !c.blockMask ||
      (uint32_t(c.blockMask) >> plan.blockCount()) != 0 || !(c.blockMask & (uint16_t{1} << block)))
    return makeError(StatusCode::kAuthenticationFail, "direct authority differs from fixed plan, blocks or last hop");
  CHECK_RESULT(digest, delegationDigest(d));
  if (c.delegationDigest != digest)
    return makeError(StatusCode::kAuthenticationFail, "direct delegation commitment mismatch");
  if (receiver(d)) return Void{};
  for (size_t i = 0; i != c.targetCount; ++i) {
    for (const auto *grant : {&d.appendGrants[i], &d.queryGrants[i]}) {
      if (c.issuedAtSeconds < grant->claims.issuedAtSeconds || c.expiresAtSeconds > grant->claims.expiresAtSeconds)
        return makeError(StatusCode::kAuthenticationFail, "direct authority exceeds delegated data lifetime");
    }
  }
  return Void{};
}

namespace {
// Request validation already checks the delegation's structure and bindings.
// Each new frame authenticates the grant. Time is checked again after waits.
Result<Void> authenticateDirectGrant(const EcHelperKey &key, const EcHelperDirectGrant &grant) {
  RETURN_ON_ERROR(directShape(grant.claims));
  CHECK_RESULT(signature, ec_helper_direct_detail::Access::mac(key, canonical(grant.claims)));
  if (!ec_helper_direct_detail::Access::matches(grant, signature))
    return makeError(StatusCode::kAuthenticationFail, "direct authority MAC mismatch");
  return Void{};
}
}  // namespace

Result<Void> verifyEcHelperDirectDelegation(const EcHelperKey &key,
                                            const EcRepairPlan &plan,
                                            const EcHelperDirectDelegation &d,
                                            uint32_t block,
                                            EcGrantTime at) {
  RETURN_ON_ERROR(validateEcHelperDirectDelegation(plan, d, block));
  RETURN_ON_ERROR(directTime(d.directGrant.claims, at));
  return authenticateDirectGrant(key, d.directGrant);
}

Result<Void> validateEcHelperDirectRequest(const EcRepairPlan &plan, const EcHelperDirectHopReq &r) {
  const bool wallDeadline = r.version == kEcHelperDirectVersion && r.deadlineUnixMillis != 0;
  const bool sampledDeadline = r.version == kEcHelperClockedDirectVersion && r.deadlineUnixMillis == 0;
  if ((!wallDeadline && !sampledDeadline) || !same(r.plan, plan.input()) ||
      !r.activeTargetMask || (uint32_t(r.activeTargetMask) >> plan.input().targetCount) != 0 ||
      r.packet.nextHelper >= 10)
    return makeError(StatusCode::kInvalidArg, "invalid direct request identity, mask or hop");
  RETURN_ON_ERROR(validateEcHelperDirectDelegation(plan, r.delegation, r.packet.blockIndex));
  if (receiver(r.delegation)) {
    if (!sampledDeadline) return makeError(StatusCode::kInvalidArg, "receiver direct requires a clocked request");
    RETURN_ON_ERROR(validateEcHelperBatch(plan, r.helpers, r.reads, &r.delegation));
    for (const auto &helper : r.helpers) {
      if (!(helper.claims.blockMask & (uint16_t{1} << r.packet.blockIndex)))
        return makeError(StatusCode::kAuthenticationFail, "receiver direct batch excludes the selected block");
    }
    if (r.delegation.directGrant.claims.receiver != r.helpers[9].claims.receiver)
      return makeError(StatusCode::kAuthenticationFail, "direct and last helper windows differ");
  } else {
    for (size_t i = 0; i != r.helpers.size(); ++i) {
      if (r.helpers[i].claims.version != kEcHelperVersion || r.helpers[i].claims.receiver != EcDataWindow{} ||
          r.helpers[i].claims.batchDigest != EcSha256{} || r.reads[i].claims.version != kEcGrantVersionV2 ||
          !ecValidDataGrantTime(r.reads[i].claims))
        return makeError(StatusCode::kAuthenticationFail, "mixed legacy direct request authorities");
    }
  }
  RETURN_ON_ERROR(EcRepairBlockCore::validate(plan, r.packet, r.packet.nextHelper));
  for (size_t i = 0; i != 10; ++i) {
    if (r.sourceRouteVersions[i] == ChainVer{})
      return makeError(StatusCode::kInvalidArg, "direct source route is missing");
  }
  for (size_t i = 0; i != 2; ++i) {
    if ((r.targetRouteVersions[i] != ChainVer{}) != (i < plan.input().targetCount))
      return makeError(StatusCode::kInvalidArg, "direct target route is missing or unused");
  }
  return Void{};
}

Result<EcSha256> digestEcHelperDirectContext(const EcRepairPlan &plan, const EcHelperDirectHopReq &r) {
  RETURN_ON_ERROR(validateEcHelperDirectRequest(plan, r));
  return digestContextFields(plan, r);
}

Result<Void> ec_helper_direct_detail::verifyDirectGrantAndRequestTimes(const EcHelperKey &key,
                                                                      const EcRepairPlan &plan,
                                                                      const EcHelperDirectHopReq &request,
                                                                      EcGrantTime at) {
  RETURN_ON_ERROR(authenticateDirectGrant(key, request.delegation.directGrant));
  if (receiver(request.delegation)) {
    const auto position = request.packet.nextHelper;
    if (position >= plan.input().sources.size()) return makeError(StatusCode::kAuthenticationFail);
    RETURN_ON_ERROR(verifyEcHelperGrant(key, request.helpers[position], plan, plan.input().sources[position].endpoint,
                                      position, request.packet.blockIndex, at));
  } else {
    RETURN_ON_ERROR(directTime(request.delegation.directGrant.claims, at));
  }
  return requestTimes(plan, request, at);
}

Result<Void> ec_helper_direct_detail::recheckDirectInputTimes(const EcRepairPlan &plan,
                                                             const EcHelperDirectHopReq &request,
                                                             EcGrantTime at) {
  if (receiver(request.delegation)) return requestTimes(plan, request, at);
  const auto &grant = request.delegation.directGrant.claims;
  RETURN_ON_ERROR(directTime(grant, at));
  RETURN_ON_ERROR(requestTimes(plan, request, at));
  if (request.packet.nextHelper)
    RETURN_ON_ERROR(time(request.predecessor.issuedAtSeconds, request.predecessor.expiresAtSeconds, at.now));
  return Void{};
}

namespace {
Result<EcSha256> authenticateContext(const EcHelperKey &key,
                                     const EcRepairPlan &plan,
                                     const EcHelperDirectHopReq &r,
                                     const Result<Void> &requestCheck,
                                     EcGrantTime at) {
  RETURN_ON_ERROR(requestCheck);
  RETURN_ON_ERROR(ec_helper_direct_detail::verifyDirectGrantAndRequestTimes(key, plan, r, at));
  if (!r.packet.nextHelper) {
    if (!ec_helper_direct_detail::Access::empty(r.predecessor))
      return makeError(StatusCode::kAuthenticationFail, "first direct predecessor must be empty");
    return digestContextFields(plan, r);
  }
  const auto &s = r.predecessor;
  const bool localWindow = receiver(r.delegation);
  if (s.version != (localWindow ? kEcReceiverHelperVersion : kEcHelperDirectVersion) ||
      s.senderPosition != r.packet.nextHelper - 1 || s.recipientPosition != r.packet.nextHelper ||
      (localWindow ? (s.issuedAtSeconds || s.expiresAtSeconds) : s.expiresAtSeconds > expires(plan, r)))
    return makeError(StatusCode::kAuthenticationFail, "direct predecessor position or lifetime mismatch");
  if (!localWindow) RETURN_ON_ERROR(time(s.issuedAtSeconds, s.expiresAtSeconds, at.now));
  CHECK_RESULT(context, digestContextFields(plan, r));
  CHECK_RESULT(packet, EcRepairBlockCore::digestPacket(plan, r.packet));
  if (s.contextDigest != context || s.valueDigest != packet)
    return makeError(StatusCode::kAuthenticationFail, "direct predecessor context or packet mismatch");
  CHECK_RESULT(signature, ec_helper_direct_detail::Access::mac(key, canonical(s, "3FSECDP1")));
  if (!ec_helper_direct_detail::Access::matches(s, signature))
    return makeError(StatusCode::kAuthenticationFail, "direct predecessor MAC mismatch");
  return context;
}

Result<Void> validateResult(const EcRepairPlan &plan,
                            const EcHelperDirectHopReq &request,
                            const EcHelperDirectHopResult &result,
                            const EcSha256 &context) {
  RETURN_ON_ERROR(resultFields(plan, request, result, context));
  CHECK_RESULT(digest, resultDigest(result));
  const auto &stamp = result.finalStamp;
  const bool localWindow = receiver(request.delegation);
  if (stamp.version != (localWindow ? kEcReceiverHelperVersion : kEcHelperDirectVersion) ||
      stamp.senderPosition != 9 || stamp.recipientPosition != 255 ||
      stamp.contextDigest != result.contextDigest || stamp.valueDigest != digest ||
      (localWindow ? (stamp.issuedAtSeconds || stamp.expiresAtSeconds) : stamp.expiresAtSeconds > expires(plan, request)))
    return makeError(StatusCode::kDataCorruption, "direct final stamp fields differ from small result");
  if (!localWindow) RETURN_ON_ERROR(lifetime(stamp.issuedAtSeconds, stamp.expiresAtSeconds));
  if (serde::serialize(result).size() > kEcHelperDirectResultMaxBytes)
    return makeError(StatusCode::kInvalidFormat, "direct result exceeds its fixed envelope");
  return Void{};
}

Result<Void> verifyFinalStamp(const EcHelperKey &key, const EcHelperDirectHopResult &result, EcGrantTime at) {
  const auto &stamp = result.finalStamp;
  if (stamp.version == kEcReceiverHelperVersion) {
    if (!at.isReceiver || stamp.issuedAtSeconds || stamp.expiresAtSeconds)
      return makeError(StatusCode::kAuthenticationFail, "invalid receiver direct proof time domain");
  } else {
    if (at.isReceiver || stamp.version != kEcHelperDirectVersion) return makeError(StatusCode::kAuthenticationFail);
    RETURN_ON_ERROR(time(stamp.issuedAtSeconds, stamp.expiresAtSeconds, at.now));
  }
  CHECK_RESULT(signature, ec_helper_direct_detail::Access::mac(key, canonical(result.finalStamp, "3FSECDF1")));
  if (!ec_helper_direct_detail::Access::matches(result.finalStamp, signature))
    return makeError(StatusCode::kAuthenticationFail, "direct final result MAC mismatch");
  return Void{};
}
}  // namespace

Result<Void> verifyEcHelperDirectPredecessor(const EcHelperKey &key,
                                             const EcRepairPlan &plan,
                                             const EcHelperDirectHopReq &r,
                                             EcGrantTime at) {
  RETURN_ON_ERROR(authenticateContext(key, plan, r, validateEcHelperDirectRequest(plan, r), at));
  return Void{};
}

Result<Void> validateEcHelperDirectResult(const EcRepairPlan &plan,
                                         const EcHelperDirectHopReq &request,
                                         const EcHelperDirectHopResult &result) {
  CHECK_RESULT(context, digestEcHelperDirectContext(plan, request));
  return validateResult(plan, request, result, context);
}

Result<Void> verifyEcHelperDirectResult(const EcHelperKey &key,
                                       const EcRepairPlan &plan,
                                       const EcHelperDirectHopReq &request,
                                       const EcHelperDirectHopResult &result,
                                       EcGrantTime at) {
  RETURN_ON_ERROR(validateEcHelperDirectResult(plan, request, result));
  RETURN_ON_ERROR(ec_helper_direct_detail::verifyDirectGrantAndRequestTimes(key, plan, request, at));
  return verifyFinalStamp(key, result, at);
}

namespace ec_helper_direct_detail {
Result<Void> DirectFrame::authenticate(EcGrantTime at) {
  context_.reset();
  CHECK_RESULT(verified, authenticateContext(key_, plan_, request_, requestCheck_, at));
  context_ = verified;
  return Void{};
}

Result<Void> DirectFrame::current(EcGrantTime at) const {
  if (!context_) return makeError(StatusCode::kAuthenticationFail);
  return recheckDirectInputTimes(plan_, request_, at);
}

Result<Void> DirectFrame::verifyResult(const EcHelperDirectHopResult &result, EcGrantTime at) const {
  RETURN_ON_ERROR(current(at));
  RETURN_ON_ERROR(validateResult(plan_, request_, result, *context_));
  return verifyFinalStamp(key_, result, at);
}

Result<EcHelperDirectStamp> stamp(const EcHelperKey &key,
                                  const EcRepairPlan &plan,
                                  const EcHelperDirectHopReq &request,
                                  const EcHelperPacket &computed,
                                  EcGrantTime at) {
  DirectFrame frame(key, plan, request);
  RETURN_ON_ERROR(frame.authenticate(at));
  return frame.forward(computed, at);
}

Result<EcHelperDirectStamp> DirectFrame::forward(const EcHelperPacket &computed, EcGrantTime at) const {
  RETURN_ON_ERROR(current(at));
  if (request_.packet.nextHelper >= 9 || computed.nextHelper != request_.packet.nextHelper + 1 ||
      computed.blockIndex != request_.packet.blockIndex)
    return makeError(StatusCode::kInvalidArg, "direct predecessor must advance exactly one non-final helper");
  RETURN_ON_ERROR(EcRepairBlockCore::validate(plan_, computed, computed.nextHelper));
  EcHelperDirectStamp result;
  CHECK_RESULT(value, EcRepairBlockCore::digestPacket(plan_, computed));
  result.contextDigest = *context_;
  result.valueDigest = value;
  result.senderPosition = request_.packet.nextHelper;
  result.recipientPosition = computed.nextHelper;
  if (receiver(request_.delegation)) {
    // A fixed-context content proof, not a remote-clock assertion or a new
    // execution grant. Every receiver checks its own H/D and local budget.
    result.version = kEcReceiverHelperVersion;
  } else {
    result.issuedAtSeconds = at.now;
    result.expiresAtSeconds = expires(plan_, request_);
  }
  CHECK_RESULT(signature, Access::mac(key_, canonical(result, "3FSECDP1")));
  Access::set(result, signature);
  return result;
}

Result<EcHelperDirectHopResult> finish(const EcHelperKey &key,
                                      const EcRepairPlan &plan,
                                      const EcHelperDirectHopReq &request,
                                      const EcHelperPacket &complete,
                                      std::array<EcStageStateV2, 2> states,
                                      EcGrantTime at) {
  DirectFrame frame(key, plan, request);
  RETURN_ON_ERROR(frame.authenticate(at));
  return frame.complete(complete, std::move(states), at);
}

Result<EcHelperDirectHopResult> DirectFrame::complete(const EcHelperPacket &packet,
                                                       std::array<EcStageStateV2, 2> states,
                                                       EcGrantTime at) const {
  RETURN_ON_ERROR(current(at));
  if (request_.packet.nextHelper != 9 || packet.blockIndex != request_.packet.blockIndex)
    return makeError(StatusCode::kInvalidArg, "only the last direct helper may finish the requested block");
  RETURN_ON_ERROR(EcRepairBlockCore::validateComplete(plan_, packet));
  EcHelperDirectHopResult result;
  result.planDigest = plan_.digest();
  const auto &context = *context_;
  result.contextDigest = context;
  result.blockIndex = request_.packet.blockIndex;
  result.targetCount = plan_.input().targetCount;
  result.activeTargetMask = request_.activeTargetMask;
  result.appendedTargetMask = request_.activeTargetMask;
  result.states = std::move(states);
  RETURN_ON_ERROR(resultFields(plan_, request_, result, context));
  auto &stamp = result.finalStamp;
  stamp.contextDigest = context;
  CHECK_RESULT(value, resultDigest(result));
  stamp.valueDigest = value;
  stamp.senderPosition = 9;
  stamp.recipientPosition = 255;
  if (receiver(request_.delegation)) {
    stamp.version = kEcReceiverHelperVersion;
  } else {
    stamp.issuedAtSeconds = at.now;
    stamp.expiresAtSeconds = expires(plan_, request_);
  }
  CHECK_RESULT(signature, Access::mac(key_, canonical(stamp, "3FSECDF1")));
  Access::set(stamp, signature);
  RETURN_ON_ERROR(validateResult(plan_, request_, result, context));
  return result;
}
}  // namespace ec_helper_direct_detail
}  // namespace hf3fs::storage
