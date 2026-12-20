#pragma once

#include "storage/ec_helper/EcHelperProofActivation.h"
#include "storage/ec_helper/EcHelperSource.h"
#include "storage/ec_scope/EcReadAuthorizationRuntime.h"

namespace hf3fs::storage {

// Lives in the owning coroutine. Only the monotonic fence, without a key or
// callback, may survive that frame in a transport queue.
class EcHelperHopClock final {
 public:
  EcHelperHopClock(const EcHelperCapability &helper, const std::shared_ptr<EcReadAuthorizationRuntime> &runtime,
                   const std::function<uint64_t()> &wall)
      : receiver_(helper.claims.version == kEcReceiverHelperVersion), runtime_(runtime), wall_(wall) {}

  bool receiver() const { return receiver_; }
  std::shared_ptr<EcReceiverClockFence> fence() const {
    return receiver_ && runtime_ ? runtime_->sendFence() : nullptr;
  }
  Result<EcGrantTime> sample(std::optional<uint64_t> legacy = std::nullopt) const {
    if (!receiver_) return EcGrantTime(legacy ? *legacy : wall_());
    if (!runtime_ || legacy) return makeError(StatusCode::kAuthenticationFail);
    return runtime_->sampleGrantTime();
  }

  // Only after local H and D authentication. Both windows originate on
  // this runtime. Never combine the absolute cutoffs of two different hops.
  Result<Void> constrain(EcHelperDeadline &budget, const EcHelperSource &source, const EcCapabilityKey *key) const {
    if (!receiver_) return Void{};
    const auto &data = source.read().grant.claims.receiver;
    if (!runtime_ || runtime_->keyIdentity() != key || data.runtime != runtime_->runtime() ||
        data.expiresBootMicros <= data.issuedBootMicros ||
        data.expiresBootMicros - data.issuedBootMicros > runtime_->stageMaximumMicros() || !budget.bootDeadlineMicros)
      return makeError(StatusCode::kAuthenticationFail);
    const auto end = std::min(*budget.bootDeadlineMicros, source.expires());
    const auto capped = EcHelperDeadline::fromBootDeadline(end);
    if (!capped) return makeError(StorageClientCode::kTimeout);
    budget.bootDeadlineMicros = end;
    budget.localDeadline = std::min(budget.localDeadline, capped->localDeadline);
    return Void{};
  }

  Result<uint32_t> scopeWait(const EcHelperDeadline &budget, uint32_t limit, const EcHelperProofActivation &activation,
                             uint64_t legacyExpires) const {
    if (!receiver_) return activation.scopeWait(budget, limit, legacyExpires, wall_());
    CHECK_RESULT(time, sample());
    if (!budget.bootDeadlineMicros || time.now >= *budget.bootDeadlineMicros)
      return makeError(StorageClientCode::kTimeout);
    const EcScopeLoadBudget load{limit, budget.receivedAt, budget.localDeadline};
    return load.remainingReceiver(EcScopeLoadBudget::Clock::now(), *budget.bootDeadlineMicros - time.now - 1);
  }

 private:
  bool receiver_;
  std::shared_ptr<EcReadAuthorizationRuntime> runtime_;
  const std::function<uint64_t()> &wall_;
};

}  // namespace hf3fs::storage
