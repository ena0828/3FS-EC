#pragma once

#include <atomic>
#include <cstdint>

namespace hf3fs::client::ec::detail {
// The file manager observes these counters only after the stripe session joins,
// including late quorum reads. Payload totals count successfully verified blocks.
struct EcPinnedReadRange {
  uint32_t offset = 0, length = 0;
  std::atomic<uint32_t> storageCalls{}, verifiedPayloadBytes{};
  bool verifiedWholeStripe = false;
  bool fellBack = false;
  uint16_t rangeQuorumColumns = 0;
};

}  // namespace hf3fs::client::ec::detail
