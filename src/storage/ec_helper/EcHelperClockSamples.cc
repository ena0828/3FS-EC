#include "EcHelperClockSamples.h"

#include <limits>
#include <new>

namespace hf3fs::storage {
namespace {

// At opposite rate limits this interval expires no later than the sender's.
// Both the prepared ceiling and the final interval use the same rounding.
constexpr uint64_t receiverDuration(uint64_t budget) {
  constexpr uint64_t scale = 1'000'000;
  constexpr auto rateError = EcHelperClockSamples::kRateErrorPpm;
  return budget * (scale - rateError) / (scale + rateError);
}

Result<std::string> helperAuthority(const EcHelperCapability &grant) {
  if (grant.claims.version == kEcHelperVersion) return std::string{};
  if (grant.claims.version != kEcReceiverHelperVersion) return makeError(StatusCode::kAuthenticationFail);
  try {
    auto bytes = serde::serialize(grant);
    if (bytes.empty() || bytes.size() > EcHelperClockSamples::kMaximumAuthorityBytes)
      return makeError(StatusCode::kInvalidFormat, "helper authority exceeds the bounded ticket record");
    return bytes;
  } catch (const std::bad_alloc &) {
    return makeError(StatusCode::kNotEnoughMemory);
  }
}

}  // namespace

Result<uint64_t> EcHelperClockSamples::nowLocked() {
  const auto now = clock_();
  if (!now) return makeError(StatusCode::kIOError, "EC helper boot clock unavailable");
  // Read under the table lock: two contending threads can acquire it in the
  // opposite order to their arrival. A real regression invalidates this runtime.
  if (*now < lastSample_) clockRegressed_ = true;
  if (clockRegressed_) return makeError(StatusCode::kIOError, "EC helper boot clock regressed");
  lastSample_ = *now;
  return *now;
}

void EcHelperClockSamples::removeExpiredLocked(uint64_t now) {
  auto &expiry = samples_.get<ByExpiry>();
  // The earliest deadline comes first. Freeing one slot already permits a
  // new proposal even if many outstanding proposals expired simultaneously.
  for (size_t removed = 0; removed < 8 && !expiry.empty() && expiry.begin()->deadline <= now; ++removed) {
    expiry.erase(expiry.begin());
  }
}

Result<EcHelperClockConfirmation> EcHelperClockSamples::prepare(const EcHelperClockBinding &binding) {
  return prepareBound(binding, {});
}

Result<EcHelperClockConfirmation> EcHelperClockSamples::prepare(const EcHelperClockBinding &binding,
                                                               const EcHelperCapability &grant) {
  CHECK_RESULT(authority, helperAuthority(grant));
  return prepareBound(binding, std::move(authority));
}

Result<EcHelperClockConfirmation> EcHelperClockSamples::prepareBound(const EcHelperClockBinding &binding,
                                                                    std::string authority) {
  if (!binding.valid()) return makeError(StatusCode::kInvalidArg);
  std::lock_guard lock(mutex_);
  CHECK_RESULT(now, nowLocked());
  removeExpiredLocked(now);
  auto &nonces = samples_.get<ByNonce>();
  const auto previous = nonces.find(binding.nonce);
  if (previous != nonces.end()) {
    if (previous->deadline > now) {
      if (previous->confirmation.binding != binding || previous->authority != authority)
        return makeError(StatusCode::kAuthenticationFail);
      return previous->confirmation;
    }
    nonces.erase(previous);
  }
  if (samples_.size() >= capacity_) return makeError(StorageClientCode::kResourceBusy);
  const auto duration = receiverDuration(binding.budgetMicros);
  if (!duration || now > std::numeric_limits<uint64_t>::max() - duration) return makeError(StorageClientCode::kTimeout);
  CHECK_RESULT(ticket, ec_helper_clock_detail::randomId());
  EcHelperClockConfirmation confirmation{binding, ticket};
  try {
    if (!samples_.insert(Sample{confirmation, now + duration, std::move(authority)}).second)
      return makeError(StatusCode::kIOError, "EC helper clock ticket collision");
  } catch (const std::bad_alloc &) {
    return makeError(StatusCode::kNotEnoughMemory);
  }
  return confirmation;
}

Result<uint64_t> EcHelperClockSamples::consume(const EcHelperClockBinding &expected, const Uuid &ticket) {
  return consumeBound(expected, ticket, {});
}

Result<uint64_t> EcHelperClockSamples::consume(const EcHelperClockBinding &expected, const Uuid &ticket,
                                             const EcHelperCapability &grant) {
  CHECK_RESULT(authority, helperAuthority(grant));
  return consumeBound(expected, ticket, authority);
}

Result<uint64_t> EcHelperClockSamples::consumeBound(const EcHelperClockBinding &expected, const Uuid &ticket,
                                                  std::string_view authority) {
  if (!expected.valid() || ticket.is_nil()) return makeError(StatusCode::kInvalidArg);
  std::lock_guard lock(mutex_);
  CHECK_RESULT(now, nowLocked());
  const auto found = samples_.find(ticket);
  if (found == samples_.end()) return makeError(StatusCode::kAuthenticationFail);
  // A mismatching H must neither consume the original ticket nor change its
  // anchor. The same applies when switching between legacy and V3 entrypoints.
  if (found->authority != authority) return makeError(StatusCode::kAuthenticationFail);
  const auto &proposal = found->confirmation.binding;
  auto deadline = found->deadline;
  if (proposal != expected) {
    if (!ecHelperClockAllowsShortening(proposal.mode) || expected.budgetMicros >= proposal.budgetMicros)
      return makeError(StatusCode::kAuthenticationFail);
    auto narrowed = proposal;
    narrowed.budgetMicros = expected.budgetMicros;
    if (narrowed != expected) return makeError(StatusCode::kAuthenticationFail);
    // Recover the original sample, never restart the interval at consume().
    // prepare() checked the addition for the larger of the two durations.
    deadline = deadline - receiverDuration(proposal.budgetMicros) + receiverDuration(expected.budgetMicros);
  }
  samples_.erase(found);
  if (now >= deadline) return makeError(StorageClientCode::kTimeout);
  return deadline;
}

}  // namespace hf3fs::storage
