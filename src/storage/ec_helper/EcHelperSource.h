#pragma once

#include <algorithm>
#include <memory>

#include "fbs/storage/EcAuthorizedV2.h"
#include "fbs/storage/EcStageValidationV2.h"
#include "storage/ec_repair/EcHelperAuthorization.h"

namespace hf3fs::storage {

// Owned by one admitted hop. Only the immutable source request and its two
// credential bindings are reusable. Neither a source read nor permission to
// execute against a live target can be obtained from this object alone.
class EcHelperSource {
 public:
  static Result<EcHelperSource> verify(const EcRepairPlan &plan,
                                       uint8_t position,
                                       uint32_t block,
                                       ChainVer route,
                                       const EcHelperCapability &helper,
                                       const EcCapabilityV2 &grant,
                                       const EcHelperKey &helperKey,
                                       std::shared_ptr<const EcCapabilityKey> dataKey,
                                       const EcLocalTargetV2 &local,
                                       EcGrantTime now) {
    const auto &input = plan.input();
    if (position >= input.sources.size() || !dataKey) return makeError(StatusCode::kAuthenticationFail);
    const auto &source = input.sources[position];
    const auto &claims = grant.claims;
    if (claims.scopeKind != EcGrantScope::WriteOperation || claims.scopeId != input.operationId ||
        claims.scopeObject != source.identity.object || claims.ownerUid != input.ownerUid ||
        claims.clientNamespace != input.clientNamespace)
      return makeError(StatusCode::kAuthenticationFail, "helper read belongs to another operation or owner");

    const EcScopeEndpoint actual{local.nodeId, local.vChainId.chainId, local.targetId,
                                 local.engineUuid, local.targetIncarnation};
    RETURN_ON_ERROR(verifyEcHelperGrant(helperKey, helper, plan, actual, position, block, now));
    EcReadBlockV2Req read;
    read.request.identity = source.identity;
    read.request.operationId = source.operationId;
    read.request.vChainId = {source.endpoint.chainId, route};
    read.request.targetId = source.endpoint.targetId;
    read.request.integrity = source.integrity;
    read.blockIndex = block;
    read.grant = grant;
    RETURN_ON_ERROR(verifyEcRequestV2(*dataKey, read, local, now));
    if (now.isReceiver) {
      const auto &window = helper.claims.receiver;
      if (claims.rights != static_cast<uint16_t>(EcGrantRightV2::ReadBlock) ||
          window.runtime != claims.receiver.runtime ||
          window.issuedBootMicros != claims.receiver.issuedBootMicros ||
          window.expiresBootMicros > claims.receiver.expiresBootMicros)
        return makeError(StatusCode::kAuthenticationFail, "helper window not covered by its source grant");
      return EcHelperSource(std::move(read), plan.digest(), position, &helperKey, std::move(dataKey), local,
                            window.issuedBootMicros, window.expiresBootMicros);
    }
    return EcHelperSource(std::move(read), plan.digest(), position, &helperKey, std::move(dataKey), local,
                          std::max(helper.claims.issuedAtSeconds, claims.issuedAtSeconds),
                          std::min(helper.claims.expiresAtSeconds, claims.expiresAtSeconds));
  }

  const EcReadBlockV2Req &read() const { return read_; }
  uint64_t expires() const { return expires_; }

  // Bind the local receipt to this exact read. The core checks the packet
  // position and verifies the block length, CRC and SHA against the same
  // immutable plan before adding any bytes to either accumulator.
  Result<EcRepairBlock> advance(const EcRepairPlan &plan,
                                EcRepairBlock packet,
                                const EcReadBlockResultV2 &reply) const {
    RETURN_ON_ERROR(validateEcReceiptV2(reply.receipt, read_.request, read_.grant.claims));
    if (plan.digest() != planDigest_ || packet.blockIndex != read_.blockIndex ||
        reply.blockIndex != read_.blockIndex || reply.payload.data.size() > kEcIntegrityBlockBytes)
      return makeError(StorageClientCode::kProtocolMismatch, "helper read differs from the planned block");
    return EcRepairBlockCore::advance(plan, position_, std::move(packet), reply.payload.data);
  }

  // Call only after resolving the current route and checking the live engine
  // identity. The execution ticket and the enclosing deadline remain separate.
  Result<Void> recheck(const EcHelperKey *helperKey, const EcCapabilityKey *dataKey,
                       const EcLocalTargetV2 &current, EcGrantTime time) const {
    const auto &claims = read_.grant.claims;
    if (helperKey != helperKey_ || dataKey != dataKey_.get() ||
        time.isReceiver != (claims.version == kEcReceiverGrantVersion) ||
        (time.isReceiver && time.runtime != claims.receiver.runtime) || time.now < issued_ || time.now >= expires_)
      return makeError(StatusCode::kAuthenticationFail, "helper source credentials no longer active");
    if (current.vChainId != local_.vChainId || current.targetId != local_.targetId ||
        current.nodeId != local_.nodeId || current.engineUuid != local_.engineUuid ||
        current.targetIncarnation != local_.targetIncarnation)
      return makeError(StorageClientCode::kRoutingVersionMismatch, "helper source route or instance changed");
    return Void{};
  }

 private:
  EcHelperSource(EcReadBlockV2Req read, const EcSha256 &planDigest, uint8_t position, const EcHelperKey *helperKey,
                 std::shared_ptr<const EcCapabilityKey> dataKey, EcLocalTargetV2 local,
                 uint64_t issued, uint64_t expires)
      : read_(std::move(read)), planDigest_(planDigest), position_(position),
        helperKey_(helperKey), dataKey_(std::move(dataKey)), local_(local),
        issued_(issued), expires_(expires) {}

  EcReadBlockV2Req read_;
  EcSha256 planDigest_;
  uint8_t position_;
  const EcHelperKey *helperKey_;
  std::shared_ptr<const EcCapabilityKey> dataKey_;
  EcLocalTargetV2 local_;
  uint64_t issued_;
  uint64_t expires_;
};

}  // namespace hf3fs::storage
