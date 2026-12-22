#pragma once

#include <cstdint>

namespace hf3fs::client::ec::detail {
inline constexpr uint64_t kReadJournalMaxStates = 4096;

// A legacy retry may need begin, issue, first snapshot, completion and a
// late error. Reserve cleanup separately so a read cannot spend those slots.
inline constexpr uint64_t kReadAttemptStates = 5;
inline constexpr uint64_t kTreeRetirementStates = 6;  // Begin, Active, issue, Closing, Released, finish.
constexpr uint64_t flatReleaseStates(uint64_t slots) {
  return 3 + slots;  // Begin, query observation, one proof per pin, finish.
}
constexpr bool hasReadJournalSpace(uint64_t lastSequence, uint64_t cleanupStates) {
  return cleanupStates <= kReadJournalMaxStates - kReadAttemptStates &&
         lastSequence < kReadJournalMaxStates - kReadAttemptStates - cleanupStates;
}
}  // namespace hf3fs::client::ec::detail
