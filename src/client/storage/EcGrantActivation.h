#pragma once

#include <folly/experimental/coro/Sleep.h>
#include <folly/experimental/coro/WithCancellation.h>

#include "client/storage/EcRequestControl.h"
#include "common/utils/Result.h"
#include "fbs/storage/EcGrantDelay.h"

namespace hf3fs::storage::client {
inline bool nextGrantTick(uint64_t issued, uint64_t now) { return issued > now && issued - now == 1; }

// Only a delay. The caller must still validate its exact request against the
// actual current time and recheck its live fences before acquiring authority.
inline CoTryTask<Void> waitOneGrantTick(const EcRequestControl &control,
                                        std::chrono::milliseconds tick = std::chrono::seconds(1)) {
  using Clock = std::chrono::steady_clock;
  if (tick <= tick.zero() || tick > std::chrono::seconds(1)) co_return makeError(StatusCode::kInvalidArg);
  if (control.cancellation.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
  const auto now = Clock::now();
  if (control.deadline <= now || control.deadline - now <= tick) co_return makeError(StorageClientCode::kTimeout);
  try {
    co_await folly::coro::co_withCancellation(control.cancellation, folly::coro::sleep(tick));
  } catch (const OperationCancelled &) {
    co_return makeError(StorageClientCode::kRequestCanceled);
  }
  if (control.cancellation.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
  if (Clock::now() >= control.deadline) co_return makeError(StorageClientCode::kTimeout);
  co_return Void{};
}
}  // namespace hf3fs::storage::client
