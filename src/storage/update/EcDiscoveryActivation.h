#pragma once

#include <chrono>
#include <folly/ScopeGuard.h>
#include <folly/experimental/coro/Sleep.h>

#include "common/utils/Coroutine.h"
#include "common/utils/Semaphore.h"
#include "storage/update/EcWorkerSession.h"

namespace hf3fs::storage {

inline bool ecIssuedNextSecond(uint64_t issued, uint64_t now) {
  return issued > now && issued - now == 1;
}

// Callers hold a session and a budget slot. A timer can only delay admission,
// never establish validity. Always resample the receiver's clock afterwards.
inline CoTryTask<Void> waitForEcActivationTick(uint64_t now) {
  // Clock may be a substituted seconds-only source. Do not infer its
  // subsecond phase from a different sample.
  using namespace std::chrono;
  const auto phase = system_clock::now();
  const auto tick = floor<seconds>(phase);
  const auto delay = tick.time_since_epoch().count() >= 0 && static_cast<uint64_t>(tick.time_since_epoch().count()) == now
                         ? ceil<milliseconds>(seconds(1) - (phase - tick))
                         : milliseconds(1000);
  auto slept = co_await folly::coro::co_awaitTry(folly::coro::sleep(delay));
  if (slept.hasException<folly::OperationCancelled>()) co_return makeError(StorageClientCode::kRequestCanceled);
  if (slept.hasException()) co_return makeError(StatusCode::kIOError, "EC activation timer failed");
  co_return Void{};
}

// Read-only discovery only. No target lookup or observation may run until
// the request has passed a fresh check using the receiver's own clock.
template <typename Clock, typename Verify>
CoTryTask<Void> awaitEcDiscoveryActivation(uint64_t issued,
                                           const Clock &clock,
                                           Verify verify,
                                           EcWorkerSessions &sessions,
                                           Semaphore &budget) {
  const auto now = clock();
  auto valid = verify(now);
  if (valid || !ecIssuedNextSecond(issued, now)) co_return valid;
  // A prospective check admits only this request to the bounded timer.
  CO_RETURN_ON_ERROR(verify(issued));
  auto session = sessions.acquire();
  CO_RETURN_ON_ERROR(session);
  if (!budget.try_wait()) co_return makeError(StorageClientCode::kResourceBusy);
  auto release = folly::makeGuard([&budget] { budget.signal(); });
  CO_RETURN_ON_ERROR(co_await waitForEcActivationTick(now));
  co_return verify(clock());
}

}  // namespace hf3fs::storage
