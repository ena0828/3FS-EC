#pragma once

#include <atomic>
#include <cstdint>
#include <memory>

#include "client/ec/EcFilePayload.h"
#include "fbs/meta/EcFileRange.h"
#include "fbs/meta/EcFileTreeRead.h"

namespace hf3fs::client::ec::detail {
// The file manager observes these counters only after the stripe session joins,
// including late quorum reads. Payload totals count successfully verified blocks.
struct EcPinnedReadRange {
  uint32_t offset = 0, length = 0;
  std::atomic<uint32_t> storageCalls{}, verifiedPayloadBytes{};
  bool fellBack = false;
  uint16_t rangeQuorumColumns = 0;
  // A tree session holds the private file allocation and its budget together.
  // Only the file reader can reclaim it, after local cleanup has completed.
  EcFilePayload staging;
  size_t stagingOffset = 0;
  uint32_t stagedBytes = 0;
  // Only a flat range needs to match a later Meta35 result against Meta43/44.
  std::unique_ptr<const meta::EcRangeStripe> flat;
  uint32_t flatShardBytes = 0;
  std::optional<meta::EcTreeReadRecord> receiverTree;
  size_t receiverStripe = 0;
};

}  // namespace hf3fs::client::ec::detail
