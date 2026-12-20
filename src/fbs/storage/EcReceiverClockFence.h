#pragma once

#include <atomic>

#include "fbs/storage/EcBootClock.h"

namespace hf3fs::storage {

// Shared by the receiver and queued first writes. Never let the network
// retain a service, user-supplied clock, authorization key or coroutine.
class EcReceiverClockFence final {
 public:
  void close() { latest_.store(closed); }
  bool active() const { return latest_.load() != closed; }

  template <typename Sample>
  std::optional<uint64_t> observe(Sample &&sample) {
    auto before = latest_.load();
    if (before == closed) return std::nullopt;
    const auto now = sample();
    if (!now || *now < before || *now == closed) {
      close();
      return std::nullopt;
    }
    // Another read can finish inside this sample. This is not a rollback.
    // Use the stricter reading and never overwrite a concurrent close.
    while (before < *now && !latest_.compare_exchange_weak(before, *now)) {}
    const auto observed = latest_.load();
    if (observed == closed) return std::nullopt;
    return observed;
  }

 private:
  static constexpr uint64_t closed = std::numeric_limits<uint64_t>::max();
  std::atomic<uint64_t> latest_{0};
};
}  // namespace hf3fs::storage
