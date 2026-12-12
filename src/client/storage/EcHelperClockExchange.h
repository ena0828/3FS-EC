#pragma once

#include <chrono>
#include <limits>

#include "client/storage/EcGrantActivation.h"
#include "common/utils/SemaphoreGuard.h"
#include "fbs/storage/EcHelperClock.h"

namespace hf3fs::storage::client {

inline uint64_t ecHelperOriginBootDeadline(std::chrono::steady_clock::time_point deadline) {
  const auto boot = ecHelperBootMicros();
  const auto now = std::chrono::steady_clock::now();
  if (!boot || deadline <= now) return 0;
  const auto left = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(deadline - now).count());
  if (!left || *boot > std::numeric_limits<uint64_t>::max() - left) return 0;
  return *boot + left;
}

inline uint64_t ecHelperClockRemainingMicros(uint64_t deadline) {
  const auto now = ecHelperBootMicros();
  // The clock sample was rounded down. Reserve that last fractional tick when
  // promising a whole number of microseconds to a separately clocked receiver.
  return now && *now < deadline ? deadline - *now - 1 : 0;
}

// Shared across all callers in the process, including Storage forwarding.
// Forwarders may still own their upstream call and two 64 KiB accumulators.
inline Semaphore &ecHelperClockActivationWaiters() {
  static Semaphore waiters{8, 8};
  return waiters;
}

// The confirmation can be released only after the same peer samples its clock
// and the sender still has the whole proposed budget. Transit on the execution
// leg consumes the receiver's fixed interval, even if the sender is suspended.
template <class Prepare>
CoTryTask<EcHelperClockConfirmation> prepareEcHelperClockExchange(
    uint64_t bootDeadlineMicros, const EcSha256 &digest, uint32_t block, uint8_t position,
    uint8_t mode, const EcHelperCapability &grant, Prepare prepare, CancellationToken cancellation = {}) {
  uint64_t reserve = 0;
  for (unsigned attempt = 0; attempt < 2; ++attempt) {
    if (cancellation.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
    const auto before = ecHelperClockRemainingMicros(bootDeadlineMicros);
    if (before <= reserve) break;
    auto binding = makeEcHelperClockBinding(digest, block, position, mode, before - reserve);
    CO_RETURN_ON_ERROR(binding);
    EcHelperClockPrepareReq request{*binding, grant};
    auto response = co_await prepare(request);
    CO_RETURN_ON_ERROR(response);
    if (!response->result && response->result.error().code() == StorageCode::kEcGrantAwaitingActivation) {
      if (cancellation.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
      if (attempt != 0) co_return makeError(StatusCode::kAuthenticationFail, "helper grant is not active");
      using Clock = std::chrono::steady_clock;
      const auto waitStart = Clock::now();
      const auto remaining = std::min(kEcHelperClockMaxMicros, ecHelperClockRemainingMicros(bootDeadlineMicros));
      const auto delay = *ecGrantDelay(response->result.error());
      if (remaining <= static_cast<uint64_t>(delay.count()) * 1000) co_return makeError(StorageClientCode::kTimeout);
      const auto interval = std::chrono::microseconds(remaining);
      if (waitStart > Clock::time_point::max() - interval) co_return makeError(StorageClientCode::kTimeout);
      SemaphoreGuard slot(ecHelperClockActivationWaiters());
      if (!slot.tryWait()) co_return makeError(StorageClientCode::kResourceBusy);
      const EcRequestControl control{waitStart + interval, cancellation};
      CO_RETURN_ON_ERROR(co_await waitOneGrantTick(control, delay));
      // The receiver refused before sampling. Repropose once with a fresh nonce
      // and the remaining original BOOTTIME budget; no execute has been sent.
      continue;
    }
    CO_RETURN_ON_ERROR(response->result);
    const auto &reply = *response->result;
    if (reply.binding != *binding || reply.ticket.is_nil()) co_return makeError(StatusCode::kTokenMismatch);
    const auto after = ecHelperClockRemainingMicros(bootDeadlineMicros);
    if (after > before) co_return makeError(StatusCode::kIOError, "helper sender boot clock regressed");
    if (ecHelperClockCanConfirm(*binding, reply, after)) co_return std::move(*response->result);
    // A well-formed reply arrived too late for this proposal. No execute has
    // been sent. One fresh nonce may reserve twice the observed preparation time.
    const auto spent = before - after;
    if (!spent || spent >= after / 2) break;
    reserve = spent * 2;
  }
  co_return makeError(StorageClientCode::kTimeout, "helper clock grant cannot be confirmed");
}

}  // namespace hf3fs::storage::client
