#pragma once

#include <chrono>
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
                                          const storage::client::EcRequestControl &control) {
  using Tx = EcFileTreeTxnBudget;
  SourceEvidenceTransaction receipts(db, profile);
  if (!ecAllTerminal(source)) {
    auto retired = co_await receipts.record([&](Tx &tx) {
      return recordSourceRetirements(tx, pin, source.identity, key);
    });
    CO_RETURN_ON_ERROR(retired);
    source = std::move(*retired);
  }
  EcDrainRound round;
  for (size_t n = 0; n < source.identity.endpoints.count; ++n) {
    if (ecTerminalAt(source, n)) continue;
    if (control.cancellation.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
    if (std::chrono::steady_clock::now() >= control.deadline) co_return makeError(StorageClientCode::kTimeout);
    auto observation = co_await round.revoke(client, source, n, key, clock, control);
    CO_RETURN_ON_ERROR(observation);
    if (observation->ack.claims.state != storage::EcScopeControlState::Drained)
      co_return makeError(StorageClientCode::kResourceBusy, "source drain pending; retain the original revocations");
    auto stored = co_await receipts.record([&](Tx &tx) {
      return EcTreeSourcePinCatalog::recordAck(tx, pin, n, key, observation->request, observation->ack);
    });
    CO_RETURN_ON_ERROR(stored);
  }
  co_return Void{};
}

}  // namespace hf3fs::meta::server::ec_tree_detail
