#pragma once

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <limits>
#include <optional>

namespace hf3fs::storage {

// The absolute deadline on the wire is immutable across all helper hops.
// The receiver subtracts the deployment's clock uncertainty before converting
// to a local monotonic deadline. The bound must cover backward steps in transit.
struct EcHelperDeadline {
  using Clock = std::chrono::steady_clock;
  static constexpr uint64_t kMaximumMillis = 60000;

  Clock::time_point receivedAt;
  Clock::time_point localDeadline;
  uint64_t localWallDeadline;

  static uint64_t wallMillis() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch()).count();
  }

  static uint64_t forSend(Clock::time_point deadline) {
    // Read wall time first: a pause between samples must shorten the budget.
    const auto wall = wallMillis();
    const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
    if (remaining <= 0) return 0;
    const auto budget = std::min<uint64_t>(remaining, kMaximumMillis);
    return wall > std::numeric_limits<uint64_t>::max() - budget ? 0 : wall + budget;
  }

  static std::optional<EcHelperDeadline> fromSamples(uint64_t wire, uint32_t uncertaintyMs,
                                                      Clock::time_point arrival, uint64_t wall) {
    if (wire <= uncertaintyMs) return std::nullopt;
    const uint64_t end = wire - uncertaintyMs;
    if (end <= wall || end - wall > kMaximumMillis) return std::nullopt;
    return EcHelperDeadline{arrival, arrival + std::chrono::milliseconds(end - wall), end};
  }

  static std::optional<EcHelperDeadline> receive(uint64_t wire, uint32_t uncertaintyMs) {
    // Capture the monotonic anchor before the wall sample and executor enqueue.
    const auto arrival = Clock::now();
    return fromSamples(wire, uncertaintyMs, arrival, wallMillis());
  }

  bool expired(Clock::time_point now, uint64_t wall) const {
    return now >= localDeadline || wall >= localWallDeadline;
  }
  bool expired() const { return expired(Clock::now(), wallMillis()); }
};

}  // namespace hf3fs::storage
