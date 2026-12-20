#pragma once

#include <chrono>
#include <exception>
#include <folly/small_vector.h>
#include <new>
#include <optional>
#include <span>
#include <utility>

#include "meta/components/EcDrainExchange.h"
#include "meta/store/EcTerminalEvidence.h"
#include "meta/store/EcTreeSourcePinCatalog.h"
#include "meta/store/detail/EcSourceEvidenceTxn.h"
#include "meta/store/detail/EcTreeSourceAck.h"

namespace hf3fs::meta::server::ec_tree_detail {

// Only after the owning mutation closes its output and starts closing this
// source. No transaction crosses a storage RPC. The caller still has to
// finishRelease in a fresh transaction using the same pin and control key.
inline CoTryTask<Void> drainMutationSource(kv::IKVEngine &db,
                                          EcFileTreeTxnBudget::Profile profile,
                                          storage::client::StorageClient &client,
                                          const storage::EcScopeControlKey &key,
                                          const EcTreeSourcePinIntent &pin,
                                          EcV2DrainRecord source,
                                          uint64_t (*clock)(),
                                          const storage::client::EcRequestControl &control,
                                          uint32_t batch,
                                          EcDrainAuthorization authorization = EcDrainAuthorization::Certificate) {
  using Tx = EcFileTreeTxnBudget;
  if (!batch || batch > EcIndexedDrainAck::kMaxBatch) co_return makeError(StatusCode::kInvalidConfig);
  if (source.identity.endpoints.count > source.observations.size()) co_return makeError(StatusCode::kDataCorruption);
  SourceEvidenceTransaction receipts(db, profile);
  if (!ecAllTerminal(source)) {
    auto retired = co_await receipts.record([&](Tx &tx) {
      return recordSourceRetirements(tx, pin, source.identity, key);
    });
    CO_RETURN_ON_ERROR(retired);
    source = std::move(*retired);
  }
  if (ecAllTerminal(source)) co_return Void{};
  folly::small_vector<EcIndexedDrainAck, 1> pending;
  try {
    pending.reserve(batch);
  } catch (const std::bad_alloc &) {
    co_return makeError(StatusCode::kNotEnoughMemory);
  }
  auto flush = [&]() -> CoTryTask<Void> {
    const std::span<const EcIndexedDrainAck> replies(pending.data(), pending.size());
    // Keep the same signed replies alive through a possible point-read retry.
    // A commit failure leaves the original Closing record for the next caller.
    auto saved = co_await folly::coro::co_withCancellation(
        {}, receipts.record([&, replies](Tx &tx) { return recordSourceAcks(tx, pin, key, replies, nullptr); }));
    CO_RETURN_ON_ERROR(saved);
    // A concurrent closer may already have supplied later evidence.
    // Skip only entries confirmed in the same committed source record.
    source = std::move(*saved);
    pending.clear();
    co_return Void{};
  };
  EcDrainRound round(authorization);
  std::optional<Status> stopped;
  std::exception_ptr exception;
  for (size_t n = 0; n < source.identity.endpoints.count; ++n) {
    if (ecTerminalAt(source, n)) continue;
    // Finish the verified prefix even if the next exchange cannot start.
    try {
      if (control.cancellation.isCancellationRequested()) {
        stopped.emplace(StorageClientCode::kRequestCanceled);
        break;
      }
      if (std::chrono::steady_clock::now() >= control.deadline) {
        stopped.emplace(StorageClientCode::kTimeout);
        break;
      }
      auto observation = co_await round.revoke(client, source, n, key, clock, control);
      if (!observation) {
        stopped.emplace(std::move(observation.error()));
        break;
      }
      if (observation->ack.claims.state != storage::EcScopeControlState::Drained) {
        stopped.emplace(StorageClientCode::kResourceBusy, "source drain pending; retain the original revocations");
        break;
      }
      pending.push_back({n, std::move(*observation)});
    } catch (...) {
      exception = std::current_exception();
      break;
    }
    if (pending.size() == batch) {
      CO_RETURN_ON_ERROR(co_await flush());
    }
  }
  // Never issue a second commit to resolve an ambiguous or failed first one.
  if (!pending.empty()) {
    CO_RETURN_ON_ERROR(co_await flush());
  }
  if (exception) std::rethrow_exception(exception);
  if (stopped) co_return makeError(std::move(*stopped));
  co_return Void{};
}

}  // namespace hf3fs::meta::server::ec_tree_detail
