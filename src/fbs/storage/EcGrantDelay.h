#pragma once

#include <algorithm>
#include <charconv>
#include <chrono>
#include <optional>

#include "common/utils/Status.h"

namespace hf3fs::storage {

// Only a correlated pre-admission refusal can invite a second attempt.
// The optional, versioned hint in Status.message is relative to the receiver's
// second boundary. It never authorizes work or changes the original deadline.
inline constexpr std::string_view kEcGrantDelayPrefix = "ec-v1-retry-ms=";

inline Status ecGrantRefusal(uint64_t sampledSecond,
                             std::chrono::system_clock::time_point phase = std::chrono::system_clock::now()) {
  using namespace std::chrono_literals;
  const auto second = std::chrono::floor<std::chrono::seconds>(phase);
  const auto count = second.time_since_epoch().count();
  if (count < 0 || static_cast<uint64_t>(count) != sampledSecond)
    return Status(StorageCode::kEcGrantAwaitingActivation);
  const auto left = std::chrono::ceil<std::chrono::milliseconds>(1s - (phase - second));
  const auto delay = std::min(1000ms, left + 2ms);
  return Status(StorageCode::kEcGrantAwaitingActivation, fmt::format("{}{}", kEcGrantDelayPrefix, delay.count()));
}

inline std::optional<std::chrono::milliseconds> ecGrantDelay(const Status &status) {
  using namespace std::chrono_literals;
  if (status.code() != StorageCode::kEcGrantAwaitingActivation) return std::nullopt;
  auto msg = status.message();
  if (!msg.starts_with(kEcGrantDelayPrefix)) return 1000ms;
  msg.remove_prefix(kEcGrantDelayPrefix.size());
  if (msg.empty() || msg.size() > 4 || msg.front() == '0') return 1000ms;
  uint32_t delay{};
  const auto end = msg.data() + msg.size();
  const auto parsed = std::from_chars(msg.data(), end, delay);
  if (parsed.ec != std::errc{} || parsed.ptr != end || delay < 3 || delay > 1000) return 1000ms;
  return std::chrono::milliseconds(delay);
}

}  // namespace hf3fs::storage
