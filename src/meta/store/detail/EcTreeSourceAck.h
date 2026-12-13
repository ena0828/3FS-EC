#pragma once

#include "fbs/meta/EcFileTreeRead.h"
#include "meta/store/EcTreeSourcePinCatalog.h"

namespace hf3fs::meta::server::ec_tree_detail {
struct ReadRangeAckBinding {
  const Uuid &authority;
  const Uuid &revocation;
  const EcV2DrainIdentity *verifiedIdentity;
};

// Reload the protected source in the write transaction. A range owner also
// binds its persisted closing identity before the signed receipt can be stored.
CoTryTask<EcV2DrainRecord> recordSourceAck(EcFileTreeTxnBudget &,
                                          const EcTreeSourcePinIntent &,
                                          size_t index,
                                          const storage::EcScopeControlKey &,
                                          const storage::EcScopeControlRequest &,
                                          const storage::EcScopeControlAck &,
                                          const ReadRangeAckBinding *range);

// Retirement certificates already live in the catalog. Reference all
// available ones for this exact Closing source before contacting Storage.
// Live ACKs still require their own independent durable transactions.
CoTryTask<EcV2DrainRecord> recordSourceRetirements(EcFileTreeTxnBudget &,
                                                  const EcTreeSourcePinIntent &,
                                                  const EcV2DrainIdentity &expected,
                                                  const storage::EcScopeControlKey &);
CoTryTask<EcV2DrainRecord> recordRangeRetirements(EcFileTreeTxnBudget &,
                                                 const EcTreeReadIntent &,
                                                 size_t stripe,
                                                 const EcV2DrainIdentity &expected,
                                                 const storage::EcScopeControlKey &);
}  // namespace hf3fs::meta::server::ec_tree_detail
