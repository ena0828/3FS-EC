#pragma once

#include <algorithm>
#include <atomic>
#include <chrono>
#include <memory>
#include <optional>

#include "client/storage/EcRequestControl.h"
#include "common/net/RequestOptions.h"
#include "fbs/storage/EcHelperDeadline.h"
#include "fbs/storage/EcReceiverClockFence.h"

namespace hf3fs::storage::client {

// The network may hold this snapshot while a reply or timer retires the
// caller. Retain only the token and clocks, never a request or observation.
class EcQueuedSend final : public net::FirstWriteBudget {
 public:
  explicit EcQueuedSend(const EcRequestControl &control, const EcHelperDeadline *legacy = nullptr)
      : deadline_(control.deadline),
        cancellation_(control.cancellation),
        boot_(control.helperBootDeadlineMicros),
        worker_(control.workerWindow),
        receiver_(control.workerReceiver) {
    if (legacy) legacy_ = *legacy;
  }
  EcQueuedSend(const EcHelperDeadline &budget, EcWorkerWindow worker,
               std::shared_ptr<const std::atomic<uint64_t>> clock = {})
      : deadline_(budget.localDeadline),
        boot_(budget.bootDeadlineMicros),
        worker_(worker),
        clock_(std::move(clock)) {
    if (!boot_) legacy_ = budget;
  }
  // The caller has capped both deadlines at the local H/D cutoff.
  EcQueuedSend(const EcHelperDeadline &budget, std::shared_ptr<EcReceiverClockFence> fence)
      : deadline_(budget.localDeadline), boot_(budget.bootDeadlineMicros), receiver_(std::move(fence)) {
    if (!receiver_ || !boot_) deadline_ = {};
  }

  Result<Duration> remaining() const noexcept override {
    using namespace std::chrono;
    const auto now = steady_clock::now();
    if (now >= deadline_) return makeError(RPCCode::kTimeout);
    if (receiver_ && (worker_ || legacy_ || !boot_)) return makeError(StatusCode::kInvalidArg);
    auto left = Duration(deadline_ - now);
    if (receiver_) {
      const auto sample = receiver_->observe(ecHelperBootMicros);
      if (!sample || !boot_ || *sample >= *boot_ || *boot_ - *sample <= 1) return makeError(RPCCode::kTimeout);
      const auto boot = *boot_ - *sample - 1;
      if (boot <= static_cast<uint64_t>(left.asUs().count())) left = Duration(microseconds(boot));
    } else if (boot_) {
      const auto boot = ecHelperClockRemainingMicros(*boot_);
      if (!boot) return makeError(RPCCode::kTimeout);
      if (boot <= static_cast<uint64_t>(left.asUs().count())) left = Duration(microseconds(boot));
    }
    if (legacy_) {
      const auto wall = EcHelperDeadline::wallMillis();
      if (!legacy_->canForward(now, wall)) return makeError(RPCCode::kTimeout);
      left = std::min(left, Duration(milliseconds(legacy_->localWallDeadline - wall)));
    }
    if (cancellation_.isCancellationRequested()) return makeError(StorageClientCode::kRequestCanceled);
    if (worker_ && !(clock_ ? worker_->contains(clock_->load(std::memory_order_relaxed)) : worker_->active()))
      return makeError(StatusCode::kAuthenticationFail);
    return left;
  }

 private:
  std::chrono::steady_clock::time_point deadline_;
  CancellationToken cancellation_;
  std::optional<uint64_t> boot_;
  std::optional<EcHelperDeadline> legacy_;
  std::optional<EcWorkerWindow> worker_;
  // Simulated clock domains publish a scalar. Never run their callbacks in
  // the network worker. Production samples the local wall clock directly.
  std::shared_ptr<const std::atomic<uint64_t>> clock_;
  std::shared_ptr<EcReceiverClockFence> receiver_;
};

}  // namespace hf3fs::storage::client
