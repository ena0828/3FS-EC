#pragma once

#include <array>
#include <atomic>
#include <folly/experimental/coro/Collect.h>
#include <optional>
#include <vector>

#include "common/utils/Coroutine.h"
#include "fbs/storage/EcStageProgress.h"

namespace hf3fs::client::ec::detail {

inline constexpr uint32_t kMaxHealthyCopyWindow = 4;

// Older engines can return the in-memory slot from Begin even though Query
// saw the immediately following RocksDB write. Never install that older slot.
// It only permits a barrier followed by a fresh writer check at the barrier.
inline bool isUnconfirmedCopyPredecessor(const storage::EcStageProgress &probe,
                                         bool probeUnconfirmed,
                                         const storage::EcStageStateV2 &begin) {
  if (!probeUnconfirmed || !begin.needsReconcile || begin.state != 1 ||
      (probe.state != 1 && probe.state != 2) || probe.revision <= 1 || begin.revision != probe.revision - 1)
    return false;
  const auto blocks = probe.nextBlock();
  if (probe.pending || probe.state == 2) {
    // Intent and Seal both follow a completed prefix, without adding bytes.
    return probe.revision == 2 + 2 * blocks && !begin.pendingBlock && begin.prefixBytes == probe.prefix;
  }
  // A completed block consumes exactly the preceding intent, including
  // when the newly committed block is the short tail.
  return blocks && probe.revision == 1 + 2 * blocks && begin.pendingBlock &&
         begin.prefixBytes == (blocks - 1) * storage::kEcIntegrityBlockBytes;
}

// Each slot owns its fixed allocation. Only different slots may overlap.
template <typename Copy>
CoTryTask<Void> copyHealthyShards(uint16_t replacementMask, uint32_t window, Copy copy) {
  if (window == 0 || window > kMaxHealthyCopyWindow) co_return makeError(StatusCode::kInvalidArg);
  constexpr size_t shards = 12;
  if (window == 1) {
    for (size_t slot = 0; slot < shards; ++slot)
      if (!(replacementMask & (1u << slot))) {
        try {
          auto result = co_await copy(slot);
          if (!result) co_return makeError(std::move(result.error()));
        } catch (...) {
          // As with concurrent copies, a transport may have written the
          // fragment before raising. Reuse its allocation on retry.
          co_return makeError(StorageCode::kEcSealOutcomeUnknown);
        }
      }
    co_return Void{};
  }

  std::atomic<bool> stopped{false};
  std::array<std::optional<Status>, shards> errors;
  auto worker = [&](size_t slot) -> CoTask<void> {
    if (stopped.load()) co_return;
    try {
      auto result = co_await copy(slot);
      if (result) co_return;
      errors[slot] = std::move(result.error());
    } catch (...) {
      // A throwing operation may have sent its write before losing the reply.
      errors[slot].emplace(StorageCode::kEcSealOutcomeUnknown);
    }
    stopped.store(true);
  };
  std::vector<CoTask<void>> pending;
  pending.reserve(shards);
  for (size_t slot = 0; slot < shards; ++slot)
    if (!(replacementMask & (1u << slot))) pending.push_back(worker(slot));
  co_await folly::coro::co_withCancellation(
      CancellationToken{}, folly::coro::collectAllWindowed(std::move(pending), window));
  // Prefer an uncertain storage outcome even when a peer has a definite error.
  // All scopes and all operations admitted before failure have joined here.
  for (auto &error : errors)
    if (error && error->code() == StorageCode::kEcSealOutcomeUnknown) co_return makeError(std::move(*error));
  for (auto &error : errors)
    if (error) co_return makeError(std::move(*error));
  co_return Void{};
}
}  // namespace hf3fs::client::ec::detail
