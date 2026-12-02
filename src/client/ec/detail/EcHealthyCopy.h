#pragma once

#include <array>
#include <atomic>
#include <folly/experimental/coro/Collect.h>
#include <optional>
#include <vector>

#include "common/utils/Coroutine.h"

namespace hf3fs::client::ec::detail {

inline constexpr uint32_t kMaxHealthyCopyWindow = 4;

// Each slot owns its fixed allocation. Only different slots may overlap.
template <typename Copy>
CoTryTask<Void> copyHealthyShards(uint16_t replacementMask, uint32_t window, Copy copy) {
  if (window == 0 || window > kMaxHealthyCopyWindow) co_return makeError(StatusCode::kInvalidArg);
  constexpr size_t shards = 12;
  if (window == 1) {
    for (size_t slot = 0; slot < shards; ++slot)
      if (!(replacementMask & (1u << slot))) {
        CO_RETURN_ON_ERROR(co_await copy(slot));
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
