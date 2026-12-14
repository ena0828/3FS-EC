#pragma once

#include <algorithm>
#include <folly/experimental/coro/Collect.h>
#include <vector>

#include "common/utils/Coroutine.h"

namespace hf3fs::meta::server {

// The operation owns no outstanding work when this returns. Callers keep the
// issuance snapshot and per-item buffers alive until the whole batch joins.
template <typename Operation>
CoTryTask<Void> forEachPublicationItem(size_t count, Operation operation) {
  constexpr size_t window = 4;
  for (size_t first = 0; first < count; first += window) {
    std::vector<CoTryTask<Void>> batch;
    const size_t end = std::min(first + window, count);
    batch.reserve(end - first);
    for (size_t i = first; i < end; ++i) batch.push_back(operation(i));
    auto results = co_await folly::coro::co_withCancellation(
        CancellationToken{}, folly::coro::collectAllTryRange(std::move(batch)));
    // An ambiguous seal or a throwing RPC must survive a peer's definite failure.
    // The enclosing verifier classifies exceptions according to the dispatch boundary.
    for (auto &item : results) {
      auto &result = item.value();
      if (!result && result.error().code() == StorageCode::kEcSealOutcomeUnknown)
        co_return makeError(std::move(result.error()));
    }
    for (auto &item : results) {
      auto &result = item.value();
      if (!result) co_return makeError(std::move(result.error()));
    }
  }
  co_return Void{};
}

}  // namespace hf3fs::meta::server
