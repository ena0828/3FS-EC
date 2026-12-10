#pragma once

#include <chrono>

#include "common/utils/Result.h"

namespace hf3fs::client::ec {
struct EcStripeControl;

namespace detail {
// Called by the synchronous pwrite client between worker status RPCs.
Result<Void> waitForEcPwritePoll(const EcStripeControl &control, std::chrono::steady_clock::time_point nextPoll);
}  // namespace detail
}  // namespace hf3fs::client::ec
