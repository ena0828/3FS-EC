#pragma once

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
}  // namespace hf3fs::meta::server::ec_tree_detail
