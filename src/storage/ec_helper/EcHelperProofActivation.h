#pragma once

#include <functional>

#include "client/storage/EcHelperClockExchange.h"
#include "fbs/storage/EcHelperDeadline.h"
#include "storage/ec_scope/EcScopeLoadBudget.h"

namespace hf3fs::storage {

// Only a verified predecessor's clock sleeps are disjoint from the extra
// cold-loader wait. Queueing, verification and late wakeups still count.
// Both waits consume the same operation lifetime.
struct EcHelperProofActivation {
  using Clock = EcHelperDeadline::Clock;
  Clock::duration slept{};

  Result<uint32_t> scopeWait(const EcHelperDeadline &budget, uint32_t limitMs,
                             uint64_t expires, uint64_t authNow) const {
    const auto now = Clock::now();
    const auto pause = budget.bootDeadlineMicros ? std::min(slept, now - budget.receivedAt) : Clock::duration{};
    const EcScopeLoadBudget load{limitMs, budget.receivedAt + pause, budget.localDeadline};
    auto wait = load.remaining(now, expires, authNow);
    RETURN_ON_ERROR(wait);
    if (!budget.bootDeadlineMicros) return wait;
    const auto left = client::ecHelperClockRemainingMicros(*budget.bootDeadlineMicros);
    if (!left) return makeError(StorageClientCode::kTimeout);
    return static_cast<uint32_t>(std::min<uint64_t>(*wait, left / 1000));
  }
};

namespace ec_helper_detail {
// The caller owns the authenticated, immutable result. Route and ticket
// checks may wait on locks. Take one authorization sample after both, then
// check the source, predecessor and final stamp at that same instant.
template <class Stamp, class CheckFences, class CheckAt>
Result<Void> recheckFinalHandoff(const Stamp &stamp, const EcHelperDeadline &budget,
                                 const std::function<uint64_t()> &clock, const CheckFences &checkFences,
                                 const CheckAt &checkAt) {
  RETURN_ON_ERROR(checkFences());
  const auto now = clock();
  if (budget.expired()) return makeError(StorageClientCode::kTimeout);
  RETURN_ON_ERROR(checkAt(now));
  if (now < stamp.issuedAtSeconds || now >= stamp.expiresAtSeconds)
    return makeError(StatusCode::kAuthenticationFail, "helper final proof is outside its lifetime");
  return Void{};
}

// The receiver can observe its own authorization clock without another RPC.
inline CoTryTask<uint64_t> observeProofClock(const EcHelperDeadline &budget, uint64_t start, uint64_t issued,
                                            const std::function<uint64_t()> &clock, CancellationToken cancel,
                                            EcHelperProofActivation &activation) {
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
      const auto before = Steady::now();
      co_await folly::coro::co_withCancellation(cancel, folly::coro::sleep(sleep));
      activation.slept += std::min(nap, Steady::now() - before);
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
CoTryTask<EcHelperProofActivation> verifyEcHelperProofWhenActive(
    const EcHelperDeadline &budget, uint64_t issued, const std::function<uint64_t()> &clock, Verify verify,
    CheckLive checkLive, CancellationToken cancel = {}) {
  EcHelperProofActivation activation;
  const auto now = clock();
  if (!budget.bootDeadlineMicros || !client::nextGrantTick(issued, now)) {
    CO_RETURN_ON_ERROR(verify(now, now));
    co_return activation;
  }
  if (cancel.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
  if (budget.expired()) co_return makeError(StorageClientCode::kTimeout);
  const auto start = ecHelperBootMicros();
  if (!start) co_return makeError(StorageClientCode::kTimeout);
  CO_RETURN_ON_ERROR(checkLive(now));
  CO_RETURN_ON_ERROR(verify(issued, now));
  auto actual = co_await ec_helper_detail::observeProofClock(budget, *start, issued, clock, cancel, activation);
  CO_RETURN_ON_ERROR(actual);
  CO_RETURN_ON_ERROR(checkLive(*actual));
  CO_RETURN_ON_ERROR(verify(*actual, *actual));
  if (cancel.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
  if (budget.expired()) co_return makeError(StorageClientCode::kTimeout);
  co_return activation;
}

}  // namespace hf3fs::storage
