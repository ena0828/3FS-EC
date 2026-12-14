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

// The last hop subscribes once, on its first incomplete prefix observation.
// Keep the same token across timer expiry and the next Query. A notification
// during that Query cancels this token even though no timer is listening.
struct EcHelperPrefixWait {
  std::optional<folly::CancellationToken> wake{std::in_place};

  bool shouldSleep() const { return wake && !wake->isCancellationRequested(); }

  void finishRound() {
    // An early hint (nullopt) and cancellation during the query or sleep
    // each spend the one wakeup. Subsequent rounds use the normal backoff.
    if (!shouldSleep()) wake.emplace();
  }
};

}  // namespace hf3fs::storage
