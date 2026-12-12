#pragma once

#include <chrono>
#include <cstdint>

#include "common/utils/Result.h"

namespace hf3fs::client::ec {
struct EcStripeControl;

namespace detail {
bool useEcRmwWait(const EcStripeControl &control, uint8_t state, std::chrono::steady_clock::time_point now);
// Called by the synchronous pwrite client between worker status RPCs.
Result<Void> waitForEcPwritePoll(const EcStripeControl &control, std::chrono::steady_clock::time_point nextPoll);
}  // namespace detail
}  // namespace hf3fs::client::ec
