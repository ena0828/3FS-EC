#pragma once

#include <functional>

#include "client/storage/EcHelperClockExchange.h"
#include "fbs/storage/EcHelperDeadline.h"

namespace hf3fs::storage {

namespace ec_helper_detail {
// The receiver can observe its own authorization clock without another RPC.
inline CoTryTask<uint64_t> observeProofClock(const EcHelperDeadline &budget, uint64_t start, uint64_t issued,
                                            const std::function<uint64_t()> &clock, CancellationToken cancel) {
  using namespace std::chrono_literals;
  using Steady = EcHelperDeadline::Clock;
  SemaphoreGuard slot(client::ecHelperClockActivationWaiters());
  bool waiting = false;
  auto backoff = 8ms;
  for (;;) {
    if (cancel.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
    const auto actual = clock();
    const auto boot = ecHelperBootMicros();
    const auto steady = Steady::now();
    if (!boot || *boot < start || *boot >= *budget.bootDeadlineMicros || steady >= budget.localDeadline)
      co_return makeError(StorageClientCode::kTimeout);
    const auto elapsed = *boot - start;
    if ((actual < issued && issued - actual > 1) || elapsed >= 1'000'000)
      co_return makeError(StatusCode::kAuthenticationFail, "helper proof did not become active");
    if (actual >= issued) co_return actual;
    if (!waiting) {
      if (!slot.tryWait()) co_return makeError(StorageClientCode::kResourceBusy);
      waiting = true;
    }
    const auto remaining = std::min<Steady::duration>(
        budget.localDeadline - steady,
        std::chrono::microseconds(std::min(*budget.bootDeadlineMicros - *boot, 1'000'000 - elapsed)));
    // Near either deadline, sample again before consuming the whole remainder.
    const auto nap = std::min<Steady::duration>({backoff, std::max<Steady::duration>(1ms, remaining / 2), remaining});
    try {
      const auto sleep = std::chrono::ceil<std::chrono::microseconds>(nap);
      co_await folly::coro::co_withCancellation(cancel, folly::coro::sleep(sleep));
    } catch (const OperationCancelled &) {
      co_return makeError(StorageClientCode::kRequestCanceled);
    }
    backoff = std::min(2 * backoff, 32ms);
  }
}
}  // namespace ec_helper_detail

// verify(proofTime, actualTime) checks the immutable predecessor or result.
// Only the proof may be probed at issuance. Other credentials and live fences
// always use the receiver's actual clock. This function never redispatches work.
template <class Verify, class CheckLive>
CoTryTask<Void> verifyEcHelperProofWhenActive(const EcHelperDeadline &budget, uint64_t issued,
                                              const std::function<uint64_t()> &clock, Verify verify,
                                              CheckLive checkLive, CancellationToken cancel = {}) {
  const auto now = clock();
  if (!budget.bootDeadlineMicros || !client::nextGrantTick(issued, now)) co_return verify(now, now);
  if (cancel.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
  if (budget.expired()) co_return makeError(StorageClientCode::kTimeout);
  const auto start = ecHelperBootMicros();
  if (!start) co_return makeError(StorageClientCode::kTimeout);
  CO_RETURN_ON_ERROR(checkLive(now));
  CO_RETURN_ON_ERROR(verify(issued, now));
  auto actual = co_await ec_helper_detail::observeProofClock(budget, *start, issued, clock, cancel);
  CO_RETURN_ON_ERROR(actual);
  CO_RETURN_ON_ERROR(checkLive(*actual));
  CO_RETURN_ON_ERROR(verify(*actual, *actual));
  if (cancel.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
  if (budget.expired()) co_return makeError(StorageClientCode::kTimeout);
  co_return Void{};
}

}  // namespace hf3fs::storage
