#pragma once

#include <folly/CancellationToken.h>
#include <optional>

namespace hf3fs::storage {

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
