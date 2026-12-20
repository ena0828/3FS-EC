#pragma once

#include "fbs/storage/EcReceiverRead.h"
#include "fbs/storage/EcStageResultV2.h"

namespace hf3fs::storage {
struct EcReadPinChallengeReq {
  SERDE_STRUCT_FIELD(tag, MessageTag{});
  SERDE_STRUCT_FIELD(binding, EcReadPinBinding{});
  SERDE_STRUCT_FIELD(vChainId, VersionedChainId{});
  SERDE_STRUCT_FIELD(requestedLifetimeMicros, uint64_t{});
};
struct EcReadPinChallengeRsp {
  SERDE_STRUCT_FIELD(tag, MessageTag{});
  SERDE_STRUCT_FIELD(result, Result<EcReadReceiverChallenge>{makeError(StatusCode::kInvalidArg)});
};
struct EcReadBlockBoundV2Req {
  SERDE_STRUCT_FIELD(request, EcFragmentAccessV2{});
  SERDE_STRUCT_FIELD(blockIndex, uint32_t{});
  SERDE_STRUCT_FIELD(grant, EcReceiverReadCapability{});
};
}  // namespace hf3fs::storage
