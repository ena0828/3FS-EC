#pragma once

#include <algorithm>
#include <folly/experimental/coro/Collect.h>
#include <vector>

#include "common/utils/Coroutine.h"

namespace hf3fs::meta::server {

enum class PublicationRetry { None, ResumeBusyReads };

// The operation owns no outstanding work when this returns. Callers keep the
// issuance snapshot and per-item buffers alive until the whole batch joins.
template <PublicationRetry retry = PublicationRetry::None, typename Operation>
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
    if constexpr (retry == PublicationRetry::ResumeBusyReads) {
      // A batch can exceed the receiver's free slots. Only partial progress
      // with pure admission refusals justifies trying a smaller window.
      size_t busy = 0;
      for (auto &item : results) {
        auto &result = item.value();
        if (result) continue;
        if (result.error().code() != StorageClientCode::kResourceBusy)
          co_return makeError(std::move(result.error()));
        ++busy;
      }
      if (!busy) continue;
      if (busy == results.size()) co_return makeError(std::move(results.front().value().error()));
      // Finish this batch and all remaining reads one at a time. Never
      // restart a completed row or retry another rejection.
      for (size_t i = first; i < count; ++i) {
        if (i < end && results[i - first].value()) continue;
        auto result = co_await folly::coro::co_withCancellation(CancellationToken{}, operation(i));
        if (!result) co_return makeError(std::move(result.error()));
      }
      co_return Void{};
    } else {
      for (auto &item : results) {
        auto &result = item.value();
        if (!result) co_return makeError(std::move(result.error()));
      }
    }
  }
  co_return Void{};
}

}  // namespace hf3fs::meta::server
