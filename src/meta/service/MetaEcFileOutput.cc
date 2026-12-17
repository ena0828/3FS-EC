#include <new>

#include "meta/components/EcV2Coordinator.h"
#include "meta/service/MetaOperator.h"
#include "meta/store/EcFileExecutionCatalog.h"
#include "meta/store/EcSharedRepairCatalog.h"

namespace hf3fs::meta::server {
CoTryTask<QueryEcFileOutputRsp> MetaOperator::queryEcFileOutput(QueryEcFileOutputReq req) {
  if (!config_.enable_ec_catalog() || !config_.enable_ec_v2() || !config_.enable_ec_rmw())
    co_return makeError(StatusCode::kNotImplemented, "file output observation is disabled");
  if (!config_.authenticate()) co_return makeError(StatusCode::kAuthenticationFail);
  CO_RETURN_ON_ERROR(req.valid());
  CO_RETURN_ON_ERROR(co_await authenticate(req.user));
  if (!req.user.isRoot()) co_return makeError(MetaCode::kNoPermission, "file output observation requires root");
  if (stop_) co_return makeError(StorageClientCode::kRequestCanceled);
  auto control = ecV2Coordinator_->controlKeyForObservation();
  CO_RETURN_ON_ERROR(control);
  try {
    auto raw = kvEngine_->createReadWriteTransaction();
    if (!raw) co_return makeError(StatusCode::kKVStoreNotFound);
    EcFileTreeTxnBudget txn(*raw, EcFileTreeTxnBudget::Profile::Repair);
    auto observation = co_await EcFileExecutionCatalog::observeOutput(txn, req.identity, **control);
    CO_RETURN_ON_ERROR(observation);
    QueryEcFileOutputRsp out;
    out.requestId = req.uuid;
    out.clientNamespace = req.client.uuid;
    out.observation = std::move(*observation);
    // No mutation, issuance, Storage RPC, result cache, or commit. FDB reads in
    // this transaction observe one version; failing any check returns no DTO.
    co_return out;
  } catch (const std::bad_alloc &) {
    co_return makeError(StatusCode::kNotEnoughMemory);
  } catch (...) {
    co_return makeError(StatusCode::kIOError);
  }
}
CoTryTask<QueryEcSharedRepairOutputsRsp> MetaOperator::queryEcSharedRepairOutputs(QueryEcSharedRepairOutputsReq req) {
  if (!config_.enable_ec_catalog() || !config_.enable_ec_v2() || !config_.enable_ec_rmw())
    co_return makeError(StatusCode::kNotImplemented);
  if (!config_.authenticate()) co_return makeError(StatusCode::kAuthenticationFail);
  CO_RETURN_ON_ERROR(req.valid());
  CO_RETURN_ON_ERROR(co_await authenticate(req.user));
  if (!req.user.isRoot()) co_return makeError(MetaCode::kNoPermission, "shared output observation requires root");
  if (stop_) co_return makeError(StorageClientCode::kRequestCanceled);
  auto control = ecV2Coordinator_->controlKeyForObservation();
  CO_RETURN_ON_ERROR(control);
  try {
    auto raw = kvEngine_->createReadWriteTransaction();
    if (!raw) co_return makeError(StatusCode::kKVStoreNotFound);
    EcFileTreeTxnBudget tx(*raw, EcFileTreeTxnBudget::Profile::Repair);
    const auto &id = req.identity;
    auto shared = co_await EcSharedRepairCatalog::observe(tx, id, **control);
    CO_RETURN_ON_ERROR(shared);
    QueryEcSharedRepairOutputsRsp out;
    out.requestId = req.uuid;
    out.clientNamespace = req.client.uuid;
    auto &obs = out.observation;
    obs.identity = id;
    obs.state = shared->state;
    obs.plan = shared->repair.intent.selection.planId;
    obs.planDigest = shared->plan->digest();
    obs.issuanceSequence = shared->issuanceSequence;
    obs.replacementMask = shared->repair.intent.replacementMask;
    const auto targets = shared->plan->targets();
    if (targets.empty() || targets.size() > 2) co_return makeError(StatusCode::kDataCorruption);
    for (size_t i = 0; i != targets.size(); ++i) {
      const auto &a = shared->layout.allocations[targets[i]];
      if (a.fragment.operation != id.child || a.fragment.identity.shard != targets[i])
        co_return makeError(StatusCode::kDataCorruption);
      if (i == 0) obs.first = a.fragment.identity;
      else obs.second = a.fragment.identity;
    }
    CO_RETURN_ON_ERROR(obs.valid());
    co_return out;
  } catch (const std::bad_alloc &) {
    co_return makeError(StatusCode::kNotEnoughMemory);
  } catch (...) {
    co_return makeError(StatusCode::kIOError);
  }
}
}  // namespace hf3fs::meta::server
