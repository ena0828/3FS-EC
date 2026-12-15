#pragma once

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <limits>
#include <optional>

#include "fbs/storage/EcBootClock.h"

namespace hf3fs::storage {

// Legacy requests carry one immutable wall-clock deadline. Clocked requests
// use the receiver's own boot clock and a steady projection for local waits.
struct EcHelperDeadline {
  using Clock = std::chrono::steady_clock;
  static constexpr uint64_t kMaximumMillis = 60000;

  Clock::time_point receivedAt;
  Clock::time_point localDeadline;
  uint64_t localWallDeadline;
  Clock::time_point wallSampledBy;
  uint64_t receivedWall;
  // Set only after this Storage has consumed its own single-use clock sample.
  std::optional<uint64_t> bootDeadlineMicros{};

  static std::optional<EcHelperDeadline> fromBootDeadline(uint64_t end) {
    const auto arrival = Clock::now();
    const auto boot = ecHelperBootMicros();
    if (!boot || end <= *boot || end - *boot > kMaximumMillis * 1000) return std::nullopt;
    // The steady projection bounds timers that use steady_clock. The boot clock
    // remains authoritative across system suspend and is checked at admission.
    return EcHelperDeadline{arrival, arrival + std::chrono::microseconds(end - *boot), 0, arrival, 0, end};
  }

  static uint64_t wallMillis() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch()).count();
  }

  static uint64_t forSend(Clock::time_point deadline, std::optional<uint64_t> bootEnd = std::nullopt) {
    // Read wall time first: a pause between samples must shorten the budget.
    const auto wall = wallMillis();
    const auto now = Clock::now();
    if (deadline <= now) return 0;
    const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
    auto budget = std::min<uint64_t>(remaining, kMaximumMillis);
    // Bind the legacy wire field before computing the direct context digest.
    // Only the floor of the remaining interval may cross the clock boundary.
    if (bootEnd) budget = std::min(budget, ecHelperClockRemainingMicros(*bootEnd) / 1000);
    return !budget || wall > std::numeric_limits<uint64_t>::max() - budget ? 0 : wall + budget;
  }

  static std::optional<EcHelperDeadline> fromSamples(uint64_t wire, uint32_t uncertaintyMs,
                                                      Clock::time_point arrival, uint64_t wall,
                                                      Clock::time_point sampledBy) {
    if (wire <= uncertaintyMs) return std::nullopt;
    const uint64_t end = wire - uncertaintyMs;
    if (sampledBy < arrival || end <= wall || end - wall > kMaximumMillis) return std::nullopt;
    return EcHelperDeadline{arrival, arrival + std::chrono::milliseconds(end - wall), end, sampledBy, wall};
  }

  static std::optional<EcHelperDeadline> fromSamples(uint64_t wire, uint32_t uncertaintyMs,
                                                      Clock::time_point arrival, uint64_t wall) {
    return fromSamples(wire, uncertaintyMs, arrival, wall, arrival);
  }

  static std::optional<EcHelperDeadline> receive(uint64_t wire, uint32_t uncertaintyMs) {
    // Capture the monotonic anchor before the wall sample and executor enqueue.
    const auto arrival = Clock::now();
    const auto wall = wallMillis();
    return fromSamples(wire, uncertaintyMs, arrival, wall, Clock::now());
  }

  bool expired(Clock::time_point now, uint64_t wall) const {
    return now >= localDeadline || wall >= localWallDeadline;
  }
  bool expired() const {
    if (bootDeadlineMicros) {
      const auto boot = ecHelperBootMicros();
      return !boot || *boot >= *bootDeadlineMicros || Clock::now() >= localDeadline;
    }
    return expired(Clock::now(), wallMillis());
  }

  // An unchanged wire deadline must not regain a whole millisecond during
  // local processing. Use the inner pair of monotonic samples so preemption
  // between either pair of clock reads cannot look like a wall-clock step.
  bool canForward(Clock::time_point beforeWall, uint64_t wall) const {
    if (expired(beforeWall, wall) || beforeWall < wallSampledBy || wall < receivedWall) return false;
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(beforeWall - wallSampledBy);
    return static_cast<uint64_t>(elapsed.count()) <= wall - receivedWall;
  }
  bool canForward() const {
    if (bootDeadlineMicros) return !expired();
    const auto beforeWall = Clock::now();
    return canForward(beforeWall, wallMillis());
  }
};

}  // namespace hf3fs::storage
