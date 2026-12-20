#pragma once

#include <cstdint>
#include <limits>
#include <optional>
#include <time.h>

namespace hf3fs::storage {

// Only the originating runtime may compare this boot-relative absolute value.
// A peer may authenticate and return an unchanged challenge containing it;
// it must never subtract its own clock from that remote value. Helper RPCs
// continue to exchange remaining durations rather than absolute boot times.
inline std::optional<uint64_t> ecHelperBootMicros() {
  timespec value{};
  if (::clock_gettime(CLOCK_BOOTTIME, &value) != 0 || value.tv_sec < 0 ||
      value.tv_nsec < 0 || value.tv_nsec >= 1000000000L) return std::nullopt;
  const auto micros = static_cast<uint64_t>(value.tv_nsec) / 1000;
  const auto seconds = static_cast<uint64_t>(value.tv_sec);
  if (seconds > (std::numeric_limits<uint64_t>::max() - micros) / 1000000) return std::nullopt;
  return seconds * 1000000 + micros;
}

inline uint64_t ecHelperClockRemainingMicros(uint64_t deadline) {
  const auto now = ecHelperBootMicros();
  // The sample was rounded down. Reserve the last fractional tick when
  // promising whole microseconds to a separately clocked receiver.
  return now && *now < deadline ? deadline - *now - 1 : 0;
}

}  // namespace hf3fs::storage
