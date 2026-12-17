#pragma once

#include <optional>
#include <span>

#include "fbs/meta/EcFileTreeRead.h"
#include "meta/store/EcTreeSourcePinCatalog.h"

namespace hf3fs::meta::server::ec_tree_detail {
struct ReadRangeBinding {
  const EcTreeReadRecord &record;
  size_t stripe;
  const EcV2DrainIdentity *verifiedIdentity;
};

EcV2DrainIdentity sourceDrainIdentity(const EcTreeSourcePinIntent &,
                                      const EcV2OperationEndpoints &,
                                      const Uuid &authority,
                                      const Uuid &revocation);

// Only a comparison value. It neither proves that T0 committed nor supplies
// any endpoint progress. Reload the pin before issuing a storage request.
Result<EcV2DrainIdentity> closingIdentity(const EcTreeReadRecord &, size_t stripe);

// All Data pins in a range must be releasable together. Read their evidence
// with conflict tracking before a first receipt can bind a new source.
CoTryTask<Void> verifyRangePeers(EcFileTreeTxnBudget &,
                                 const EcTreeReadRecord &,
                                 std::optional<size_t> current,
                                 const storage::EcScopeControlKey &);

// Reload the protected source in the write transaction. A range owner also
// binds its persisted closing identity before the signed receipt can be stored.
CoTryTask<EcV2DrainRecord> recordSourceAcks(EcFileTreeTxnBudget &,
                                           const EcTreeSourcePinIntent &,
                                           const storage::EcScopeControlKey &,
                                           std::span<const EcIndexedDrainAck>,
                                           const ReadRangeBinding *range);

// Retirement certificates already live in the catalog. Reference all
// available ones for this exact Closing source before contacting Storage.
// Live ACKs require signed observations, stored separately from retirements.
CoTryTask<EcV2DrainRecord> recordSourceRetirements(EcFileTreeTxnBudget &,
                                                  const EcTreeSourcePinIntent &,
                                                  const EcV2DrainIdentity &expected,
                                                  const storage::EcScopeControlKey &,
                                                  const ReadRangeBinding *range = nullptr);
CoTryTask<EcV2DrainRecord> recordRangeRetirements(EcFileTreeTxnBudget &,
                                                 const EcTreeReadIntent &,
                                                 size_t stripe,
                                                 const EcV2DrainIdentity &expected,
                                                 const storage::EcScopeControlKey &);
}  // namespace hf3fs::meta::server::ec_tree_detail
