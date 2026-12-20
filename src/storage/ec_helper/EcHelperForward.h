#pragma once

#include <algorithm>
#include <chrono>

#include "client/storage/EcHelperClockExchange.h"
#include "client/storage/EcQueuedSend.h"
#include "common/net/RequestOptions.h"
#include "common/utils/Address.h"
#include "fbs/storage/EcHelperDeadline.h"

namespace hf3fs::storage::ec_helper_detail {

// fromBootDeadline takes its steady sample first. A pause between clock
// samples can leave the steady cutoff earlier. Suspend can do the reverse.
// Neither preparing a fresh ticket nor retrying a probe can restore that time.
inline uint64_t forwardBootDeadline(const EcHelperDeadline &budget) {
  if (!budget.bootDeadlineMicros) return 0;
  return std::min(*budget.bootDeadlineMicros, client::ecHelperOriginBootDeadline(budget.localDeadline));
}

// Sample again after each check and each await. These options apply only to
// the next send, including the prepare and execute legs of one exchange.
inline Result<net::UserRequestOptions> requestOptions(
    const EcHelperDeadline &budget, net::Address::Type type, client::EcWorkerWindow window,
    std::shared_ptr<const std::atomic<uint64_t>> clock = {},
    std::shared_ptr<EcReceiverClockFence> receiver = {}) {
  if (type != net::Address::TCP && type != net::Address::RDMA) return makeError(StatusCode::kInvalidArg);
  using Clock = EcHelperDeadline::Clock;
  const auto remaining = budget.localDeadline - Clock::now();
  if (remaining <= Clock::duration::zero()) return makeError(StorageClientCode::kTimeout);
  net::UserRequestOptions options;
  options.timeout = Duration(remaining);
  if (budget.bootDeadlineMicros) {
    const auto left = client::ecHelperClockRemainingMicros(*budget.bootDeadlineMicros);
    if (!left) return makeError(StorageClientCode::kTimeout);
    options.timeout = std::min(*options.timeout, Duration(std::chrono::microseconds(left)));
  } else {
    const auto wall = EcHelperDeadline::wallMillis();
    if (wall >= budget.localWallDeadline) return makeError(StorageClientCode::kTimeout);
    const auto left = std::min(budget.localWallDeadline - wall, EcHelperDeadline::kMaximumMillis);
    options.timeout = std::min(*options.timeout, Duration(std::chrono::milliseconds(left)));
  }
  options.sendRetryTimes = 0;
  if (receiver) {
    if (!budget.bootDeadlineMicros || !receiver->active()) return makeError(StorageClientCode::kTimeout);
    options.firstWrite = std::make_shared<client::EcQueuedSend>(budget, std::move(receiver));
  } else {
    options.firstWrite = std::make_shared<client::EcQueuedSend>(budget, window, std::move(clock));
  }
  options.requireRdma = type == net::Address::RDMA;
  return options;
}

}  // namespace hf3fs::storage::ec_helper_detail
