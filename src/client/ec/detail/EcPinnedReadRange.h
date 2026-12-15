#pragma once

#include <atomic>
#include <cstdint>
#include <memory>

#include "fbs/meta/EcFileRange.h"

namespace hf3fs::client::ec::detail {
// The file manager observes these counters only after the stripe session joins,
// including late quorum reads. Payload totals count successfully verified blocks.
struct EcPinnedReadRange {
  uint32_t offset = 0, length = 0;
  std::atomic<uint32_t> storageCalls{}, verifiedPayloadBytes{};
  bool fellBack = false;
  uint16_t rangeQuorumColumns = 0;
  // Only a flat range needs to match a later Meta35 result against Meta43/44.
  std::unique_ptr<const meta::EcRangeStripe> flat;
  uint32_t flatShardBytes = 0;
};

}  // namespace hf3fs::client::ec::detail
