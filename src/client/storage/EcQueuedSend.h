#pragma once

#include <algorithm>
#include <chrono>
#include <optional>

#include "client/storage/EcRequestControl.h"
#include "common/net/RequestOptions.h"
#include "fbs/storage/EcHelperDeadline.h"

namespace hf3fs::storage::client {

// The network may hold this snapshot while a reply or timer retires the
// caller. Retain only the token and clocks, never a request or observation.
class EcQueuedSend final : public net::FirstWriteBudget {
 public:
  explicit EcQueuedSend(const EcRequestControl &control, const EcHelperDeadline *legacy = nullptr)
      : deadline_(control.deadline),
        cancellation_(control.cancellation),
        boot_(control.helperBootDeadlineMicros),
        worker_(control.workerWindow) {
    if (legacy) legacy_ = *legacy;
  }
  explicit EcQueuedSend(const EcHelperDeadline &budget)
      : deadline_(budget.localDeadline),
        boot_(budget.bootDeadlineMicros) {
    if (!boot_) legacy_ = budget;
  }

  Result<Duration> remaining() const noexcept override {
    using namespace std::chrono;
    const auto now = steady_clock::now();
    if (now >= deadline_) return makeError(RPCCode::kTimeout);
    auto left = Duration(deadline_ - now);
    if (boot_) {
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
    if (worker_ && !worker_->active()) return makeError(StatusCode::kAuthenticationFail);
    return left;
  }

 private:
  std::chrono::steady_clock::time_point deadline_;
  CancellationToken cancellation_;
  std::optional<uint64_t> boot_;
  std::optional<EcHelperDeadline> legacy_;
  std::optional<EcWorkerWindow> worker_;
};

}  // namespace hf3fs::storage::client
