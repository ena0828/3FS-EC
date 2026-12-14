#pragma once

#include <algorithm>
#include <chrono>
#include <functional>
#include <folly/experimental/coro/Sleep.h>
#include <folly/experimental/coro/WithCancellation.h>

#include "client/storage/EcRequestControl.h"
#include "common/utils/Result.h"
#include "storage/ec_scope/EcScopeLoadBudget.h"

namespace hf3fs::storage {
// A verified next-tick grant may delay admission before a scope loader
// is consulted. Only timer sleep is disjoint from the follower allowance.
// Verification, late wakeups and queueing still count against it.
struct EcRmwActivation {
  using Clock = std::chrono::steady_clock;
  Clock::duration slept{};

  void recordSleep(Clock::duration requested, Clock::duration elapsed) {
    slept += std::min(requested, elapsed);
  }

  EcScopeLoadBudget scopeBudget(uint32_t limitMs, Clock::time_point received, Clock::time_point deadline) const {
    return {limitMs, received + slept, deadline};
  }
};

// The RMW worker can observe its own authorization clock during install
// and after Meta binds the output. Call only for authenticated next-tick
// grants. A clock advance just wakes the caller, which must recheck all
// grants and live fences before admitting the operation.
inline CoTryTask<EcRmwActivation> waitForRmwActivation(const client::EcRequestControl &control,
                                                       const std::function<uint64_t()> &authorizationNow,
                                                       uint64_t sampled) {
  using namespace std::chrono_literals;
  using Clock = std::chrono::steady_clock;
  EcRmwActivation activation;
  const auto limit = std::min(control.deadline, Clock::now() + 1s);
  auto delay = 8ms;
  for (;;) {
    if (control.cancellation.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
    const auto actual = authorizationNow();
    const auto now = Clock::now();
    if (now >= control.deadline) co_return makeError(StorageClientCode::kTimeout);
    if (actual > sampled) co_return activation;
    if (actual < sampled || now >= limit) co_return makeError(StatusCode::kAuthenticationFail);
    const auto left = limit - now;
    const auto nap = std::min<Clock::duration>({delay, std::max<Clock::duration>(1ms, left / 2), left});
    try {
      const auto sleep = std::chrono::ceil<std::chrono::microseconds>(nap);
      const auto before = Clock::now();
      co_await folly::coro::co_withCancellation(control.cancellation, folly::coro::sleep(sleep));
      activation.recordSleep(nap, Clock::now() - before);
    } catch (const OperationCancelled &) {
      co_return makeError(StorageClientCode::kRequestCanceled);
    }
    delay = std::min(2 * delay, 32ms);
  }
}
}  // namespace hf3fs::storage
