#pragma once

#include <set>

#include "meta/store/EcFileTreeTxnBudget.h"
#include "meta/store/EcV2LifecycleUtils.h"
#include "meta/store/detail/EcFileTreeKeys.h"

namespace hf3fs::meta::server::ec_execution_detail {
// The final twelve-slot placement must meet the birth policy, including when
// its members come from two individually valid placement pools.
class PlacementDomains {
 public:
  Result<Void> add(const EcV2PhysicalEndpoint &ep, bool allowColocated) {
    RETURN_ON_ERROR(ec_v2_lifecycle::endpointValid(ep));
    if (!chains_.insert(ep.placement.chain).second || !targets_.insert(ep.placement.target).second ||
        (!allowColocated && !nodes_.insert(ep.placement.node).second))
      return makeError(StatusCode::kInvalidArg, "RMW placement violates fixed distinct fault domains");
    return Void{};
  }

 private:
  std::set<storage::ChainId> chains_;
  std::set<storage::TargetId> targets_;
  std::set<flat::NodeId> nodes_;
};

inline CoTryTask<Void> requireFresh(EcFileTreeTxnBudget &txn, const storage::EcFragmentIdentity &id) {
  using kv::KeyPrefix;
  for (auto prefix : {KeyPrefix::EcFileExecutionAllocation,
                      KeyPrefix::EcV2Allocation,
                      KeyPrefix::EcFragmentRef,
                      KeyPrefix::EcGcClaim,
                      KeyPrefix::EcGcAllocation,
                      KeyPrefix::EcTreeAllocationHold,
                      KeyPrefix::EcTreeSourceAllocation}) {
    auto key = ec_tree_detail::allocationKey(prefix, id);
    CO_RETURN_ON_ERROR(key);
    auto prior = co_await txn.get(*key);
    CO_RETURN_ON_ERROR(prior);
    if (*prior) co_return makeError(StatusCode::kTokenDuplicated, "new EC allocation collides with permanent history");
  }
  co_return Void{};
}
}  // namespace hf3fs::meta::server::ec_execution_detail
