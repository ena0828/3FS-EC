#pragma once

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <folly/CancellationToken.h>
#include <optional>

namespace hf3fs::storage {

// A steady projection can overstate the remaining time after suspend.
// Bound the wait before converting any unsigned boot duration to signed ticks.
inline std::chrono::microseconds ecHelperPrefixDelay(uint32_t round,
                                                    std::chrono::steady_clock::duration steadyLeft,
                                                    std::optional<uint64_t> bootLeftMicros) {
  using namespace std::chrono;
  if (steadyLeft <= steady_clock::duration::zero()) return microseconds::zero();
  const auto backoff = milliseconds(5 * (1 + std::min(round, 9u)));
  const auto delay = duration_cast<microseconds>(std::min<steady_clock::duration>(backoff, steadyLeft));
  if (bootLeftMicros && *bootLeftMicros < static_cast<uint64_t>(delay.count())) return microseconds(*bootLeftMicros);
  return delay;
}

// Keep the same token across timer expiry and the next Query. Replacing
// it on every retry could discard a cancellation during that Query.
struct EcHelperPrefixWait {
  std::optional<folly::CancellationToken> wake{std::in_place};
  bool subscribe = true;

  bool needsWatch() const { return subscribe; }
  bool shouldSleep() const { return wake && !wake->isCancellationRequested(); }

  // Keep the original timer slots. The first four add up to one maximum
  // backoff (5 + 10 + 15 + 20 ms). Always probe after that, on a notice,
  // or when either deadline leaves less than a full backoff.
  bool canDeferProbe(uint32_t nextRound,
                     std::chrono::steady_clock::duration steadyLeft,
                     std::optional<uint64_t> bootLeftMicros) const {
    return nextRound > 0 && nextRound < 4 && shouldSleep() && wake->canBeCancelled() &&
           steadyLeft >= std::chrono::milliseconds(50) && (!bootLeftMicros || *bootLeftMicros >= 50000);
  }

  void finishRound() {
    // Re-arm only after spending a hint. If the other target completes
    // before the next watch, the runtime latches that hint for us.
    subscribe = !shouldSleep();
    if (subscribe) wake.emplace();
  }
};

}  // namespace hf3fs::storage
