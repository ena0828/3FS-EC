#include "EcStageValidationV2.h"

#include <folly/hash/Checksum.h>

namespace hf3fs::storage {
Result<Void> validateEcReceiptV2(const EcFragmentReceiptV2 &result,
                                 const EcFragmentAccessV2 &request,
                                 const EcGrantClaimsV2 &claims) {
  if (result.version != kEcGrantVersionV2 || !serde::equals(result.identity, request.identity) ||
      result.operationId != request.operationId || result.vChainId != request.vChainId ||
      result.targetId != request.targetId || result.engineUuid != claims.engineUuid ||
      result.targetIncarnation != claims.targetIncarnation || result.length != request.integrity.wholeLength ||
      result.crc32c != request.integrity.wholeCrc32c || result.integrityRoot != request.integrity.root) {
    return makeError(StorageClientCode::kProtocolMismatch, "V2 response does not identify the requested allocation");
  }
  return Void{};
}
Result<Void> validateEcStageStateV2(const EcStageStateV2 &result,
                                    const EcFragmentAccessV2 &request,
                                    const EcGrantClaimsV2 &claims) {
  RETURN_ON_ERROR(validateEcReceiptV2(result.receipt, request, claims));
  const auto length = request.integrity.wholeLength;
  if (result.state < 1 || result.state > 3 || result.revision == 0 || result.prefixBytes > length ||
      (result.prefixBytes != length && result.prefixBytes % kEcIntegrityBlockBytes != 0) ||
      (result.state == 2 && (result.prefixBytes != length || result.pendingBlock)) ||
      (result.pendingBlock && (result.prefixBytes == length || result.state != 1))) {
    return makeError(StorageClientCode::kProtocolMismatch, "V2 response contains an inconsistent stage state");
  }
  return Void{};
}
Result<Void> validateEcReadBlockV2(const EcReadBlockResultV2 &result, const EcReadBlockV2Req &request) {
  RETURN_ON_ERROR(validateEcReceiptV2(result.receipt, request.request, request.grant.claims));
  if (result.blockIndex != request.blockIndex || result.payload.data.size() > kEcIntegrityBlockBytes) {
    return makeError(StorageClientCode::kProtocolMismatch, "V2 response contains the wrong block");
  }
  return verifyEcIntegrityBlock(request.request.identity,
                                request.request.integrity,
                                result.blockIndex,
                                result.payload.data);
}
Result<Void> validateEcReadbackDescriptorV2(const EcFragmentIdentity &identity,
                                            const EcIntegrityDescriptor &descriptor) {
  RETURN_ON_ERROR(validateEcIntegrity(identity, descriptor));
  return validateEcCombinedCrc32c(descriptor);
}

Result<Void> validateEcCombinedCrc32c(const EcIntegrityDescriptor &descriptor) {
  if (descriptor.blockCount > descriptor.blocks.size()) return makeError(StatusCode::kInvalidArg);
  // Format 1 stores finalized Castagnoli CRCs. A one-block fragment needs
  // just one comparison. The finalized CRC of empty input is zero.
  uint32_t whole = descriptor.blockCount ? descriptor.blocks[0].crc32c : 0;
  for (size_t i = 1; i < descriptor.blockCount; ++i) {
    const auto &block = descriptor.blocks[i];
    whole = folly::crc32c_combine(whole, block.crc32c, block.validLength);
  }
  if (whole != descriptor.wholeCrc32c)
    return makeError(StatusCode::kDataCorruption, "EC whole CRC32C disagrees with its blocks");
  return Void{};
}

Result<Void> validateEcReadbackRequestV2(const EcReadbackV2Req &req) {
  const auto &c = req.grant.claims;
  const auto &access = req.request;
  if (c.scopeKind != EcGrantScope::WriteOperation || c.scopeId != access.operationId ||
      c.rights != uint16_t(EcGrantRightV2::ReadBlock) || !access.integrity.blockCount)
    return makeError(StatusCode::kInvalidArg, "readback requires a replacement read and a nonempty fragment");
  return validateEcReadbackDescriptorV2(access.identity, access.integrity);
}

Result<Void> validateEcReadbackV2(const EcReadbackResultV2 &result, const EcReadbackV2Req &req) {
  RETURN_ON_ERROR(validateEcReadbackRequestV2(req));
  RETURN_ON_ERROR(validateEcReceiptV2(result.receipt, req.request, req.grant.claims));
  // Compare all slots, including the canonical zero tail. A receipt alone
  // describes the request and does not show which blocks were read.
  if (result.blocks != req.request.integrity.blocks)
    return makeError(StatusCode::kDataCorruption, "replacement readback differs from the published blocks");
  return Void{};
}
}  // namespace hf3fs::storage
