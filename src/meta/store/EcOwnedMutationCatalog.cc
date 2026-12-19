#include "meta/store/EcOwnedMutationCatalog.h"

#include "fbs/meta/EcV2Gc.h"
#include "meta/store/EcFileAccess.h"
#include "meta/store/EcTerminalEvidence.h"
#include "meta/store/EcV2LifecycleUtils.h"
#include "meta/store/EcV2MutationObservation.h"
#include "meta/store/EcV2PublishedCatalog.h"

namespace hf3fs::meta::server {
CoTryTask<EcV2MutationObservation> EcV2MutationObservation::read(kv::IReadWriteTransaction &txn,
                                                               const EcObjectRef &ref,
                                                               const Uuid &operation,
                                                               const EcOwner &owner,
                                                               const storage::EcScopeControlKey &key) {
  // Absence means only that this transaction did not observe Begin.
  auto op = co_await EcCatalog::getOperation(txn, ref, operation);
  CO_RETURN_ON_ERROR(op);
  CO_RETURN_ON_ERROR(ec_v2_lifecycle::ownerMatches(op->owner, owner));
  auto file = co_await EcCatalog::getObject(txn, ref);
  CO_RETURN_ON_ERROR(file);
  auto reserved = co_await EcV2ReservationCatalog::get(txn, ref, operation, owner);
  if (!reserved && reserved.error().code() == StatusCode::kNotImplemented) {
    auto mode = co_await EcV2BindingCatalog::requireV2Mode(txn, ref);
    CO_RETURN_ON_ERROR(mode);
    if (mode->mode == kEcGcTrackedObjectMode)
      co_return makeError(StatusCode::kDataCorruption, "mode-3 mutation lost its permanent reservation");
  }
  CO_RETURN_ON_ERROR(reserved);
  auto closing = co_await EcV2DrainCatalog::get(txn, ref, storage::EcGrantScope::WriteOperation, operation, owner);
  CO_RETURN_ON_ERROR(closing);

  EcV2MutationObservation view;
  view.record = std::move(*op);
  view.object = std::move(*file);
  view.reservation = std::move(*reserved);
  view.drain = std::move(*closing);
  CO_RETURN_ON_ERROR(co_await view.readBindings(txn));
  const auto state = view.record.state;
  if (view.drain) {
    const auto &record = *view.drain;
    const auto &id = record.identity;
    CO_RETURN_ON_ERROR(co_await verifyEcPresentEvidence(txn, record, key));
    auto &progress = view.progress.emplace();
    progress.state = record.state;
    progress.revocation = id.revocationId;
    progress.expectedEndpoints = id.endpoints.count;
    for (size_t i = 0; i < id.endpoints.count; ++i) {
      progress.acknowledgedEndpoints += record.observations[i].has_value();
      progress.retiredEndpoints += record.retirements[i].has_value();
    }
    if (state != EcOperationState::Preparing && progress.terminalEndpoints() != progress.expectedEndpoints)
      co_return makeError(StatusCode::kDataCorruption, "terminal mutation has incomplete durable drain evidence");
  } else if (state != EcOperationState::Preparing) {
    co_return makeError(StatusCode::kDataCorruption, "terminal mutation has no durable drain record");
  }

  if (state == EcOperationState::Published) {
    // Get the original revision, even if it has since been replaced or retired.
    const auto &candidate = view.record.candidate;
    auto content = co_await EcV2PublishedCatalog::get(txn, ref, candidate.stripe, candidate.revision);
    if (!content && content.error().code() == StatusCode::kNotImplemented)
      co_return makeError(StatusCode::kDataCorruption, "Published mutation lost its historical content evidence");
    CO_RETURN_ON_ERROR(content);
    if (content->operation != operation || !serde::equals(content->owner, owner) ||
        content->contentSha256 != view.reservation.contentSha256 || content->generation != candidate.generation ||
        content->logicalLength != candidate.logicalLength)
      co_return makeError(StatusCode::kDataCorruption, "Published content does not bind this exact mutation");
  }
  co_return view;
}

CoTryTask<EcOwnedMutationRsp> EcOwnedMutationCatalog::query(kv::IReadWriteTransaction &txn,
                                                            const QueryEcOwnedMutationV2Req &req,
                                                            const storage::EcScopeControlKey &key) {
  CO_RETURN_ON_ERROR(req.valid());
  CO_RETURN_ON_ERROR(co_await requireTrackedEcFile(txn, req.object));
  const EcOwner owner{req.user.uid, req.client.uuid};
  auto view = co_await EcV2MutationObservation::read(txn, req.object, req.operation, owner, key);
  CO_RETURN_ON_ERROR(view);
  EcOwnedMutationRsp rsp;
  rsp.requestId = req.uuid;
  rsp.clientNamespace = req.client.uuid;
  rsp.record = std::move(view->record);
  rsp.contentSha256 = view->reservation.contentSha256;
  rsp.shardBytes = view->object.shardBytes;
  rsp.drain = std::move(view->progress);
  rsp.publishedContentConfirmed = rsp.record.state == EcOperationState::Published;
  co_return rsp;
}
}  // namespace hf3fs::meta::server
