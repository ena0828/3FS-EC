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

  void finishRound() {
    // Re-arm only after spending a hint. If the other target completes
    // before the next watch, the runtime latches that hint for us.
    subscribe = !shouldSleep();
    if (subscribe) wake.emplace();
  }
};

}  // namespace hf3fs::storage
