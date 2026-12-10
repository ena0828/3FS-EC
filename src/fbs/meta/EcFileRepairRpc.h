#pragma once
#include "EcFileRepair.h"
#include "fbs/storage/EcRmwRpc.h"
#include "fbs/storage/EcHelperDirect.h"

namespace hf3fs::meta {
enum class EcFileRepairAdvance : uint8_t { Prepare = 1, Publish = 2 };
struct EcFileRepairAccess {
  SERDE_STRUCT_FIELD(plan, storage::EcRepairPlanInput{});
  SERDE_STRUCT_FIELD(sources, EcV2AllocationBindings{});
  SERDE_STRUCT_FIELD(targets, EcV2AllocationBindings{});
  SERDE_STRUCT_FIELD(reads, (std::array<storage::EcCapabilityV2, 12>{}));
  SERDE_STRUCT_FIELD(pipelineReads, (std::array<storage::EcCapabilityV2, 10>{}));
  SERDE_STRUCT_FIELD(writes, (std::array<storage::EcCapabilityV2, 12>{}));
  SERDE_STRUCT_FIELD(helpers, (std::optional<std::array<storage::EcHelperCapability, 10>>{}));
};
// Separate response envelope: the original seven-field access and its wire bytes remain unchanged.
struct EcFileRepairDirectAccess {
  SERDE_STRUCT_FIELD(base, EcFileRepairAccess{});
  SERDE_STRUCT_FIELD(delegation, storage::EcHelperDirectDelegation{});
};
struct EcSharedFileRepairAccess {
  SERDE_STRUCT_FIELD(plan, storage::EcRepairPlanInput{});
  SERDE_STRUCT_FIELD(sourceReads, (std::array<storage::EcCapabilityV2, 10>{}));
  SERDE_STRUCT_FIELD(firstWrite, storage::EcCapabilityV2{});
  SERDE_STRUCT_FIELD(secondWrite, (std::optional<storage::EcCapabilityV2>{}));
};
struct EcSharedHelperRepairAccess {
  SERDE_STRUCT_FIELD(base, EcSharedFileRepairAccess{});
  SERDE_STRUCT_FIELD(helpers, (std::array<storage::EcHelperCapability, 10>{}));
  SERDE_STRUCT_FIELD(delegation, (std::optional<storage::EcHelperDirectDelegation>{}));
};
struct EcFileRepairProgress {
  SERDE_STRUCT_FIELD(record, (std::optional<EcFileRepairRecord>{}));
  SERDE_STRUCT_FIELD(outputDrained, false);
  SERDE_STRUCT_FIELD(outputClosing, false);
  SERDE_STRUCT_FIELD(sourceReleased, false);
};
}  // namespace hf3fs::meta
