#include <algorithm>
#include <folly/ScopeGuard.h>
#include <folly/experimental/coro/WithCancellation.h>

#include "fbs/storage/EcStageResultV2.h"
#include "fbs/storage/EcStageValidationV2.h"
#include "fbs/storage/EcGrantDelay.h"
#include "storage/ec_helper/EcHelperSource.h"
#include "storage/ec_scope/EcScopeLoadBudget.h"
#include "storage/service/Components.h"
#include "storage/service/StorageOperator.h"
#include "storage/update/EcAdmissionJob.h"
#include "storage/update/EcStageJob.h"

namespace hf3fs::storage {
namespace {
Uuid uuid(const std::array<uint8_t, 16> &bytes) {
  Uuid result = Uuid::zero();
  std::copy(bytes.begin(), bytes.end(), std::begin(result.data));
  return result;
}
std::array<uint8_t, 16> bytes(const Uuid &value) {
  std::array<uint8_t, 16> result{};
  std::copy(std::begin(value.data), std::end(value.data), result.begin());
  return result;
}
EcScopeBinding scopeBinding(const EcGrantClaimsV2 &claims, const EcScopeTargetIdentity &target) {
  EcScopeBinding result{};
  result.target = target;
  result.object = bytes(claims.scopeObject);
  result.kind = claims.scopeKind == EcGrantScope::ReadPin ? 1 : 2;
  result.scope = bytes(claims.scopeId);
  result.owner_uid = claims.ownerUid;
  result.client_namespace = bytes(claims.clientNamespace);
  return result;
}
EcStageRequest stageInput(const EcFragmentAccessV2 &request, EcStageOperation operation) {
  EcStageRequest input;
  input.operation = operation;
  input.identity = request.identity;
  input.vChainId = request.vChainId;
  input.targetId = request.targetId;
  input.operationId = request.operationId;
  input.integrity = request.integrity;
  return input;
}
EcFragmentReceiptV2 receipt(const EcFragmentAccessV2 &request, const EcScopeTargetIdentity &target) {
  EcFragmentReceiptV2 result;
  result.identity = request.identity;
  result.operationId = request.operationId;
  result.engineUuid = uuid(target.engine);
  result.targetIncarnation = uuid(target.incarnation);
  result.vChainId = request.vChainId;
  result.targetId = request.targetId;
  result.length = request.integrity.wholeLength;
  result.crc32c = request.integrity.wholeCrc32c;
  result.integrityRoot = request.integrity.root;
  return result;
}
}  // namespace

CoTryTask<EcStageClockRsp> StorageOperator::sampleEcStageClock(const EcStageClockReq &request) {
  EcStageClockRsp response;
  response.result = [&]() -> Result<EcStageClockSample> {
    const auto runtime = ecReadAuthorization_;
    if (!runtime || components_.getEcCapabilityKey() != runtime->keyIdentity())
      return makeError(StatusCode::kAuthenticationFail, "stage clock authority is unavailable");
    if (request.nodeId != components_.appInfo.nodeId)
      return makeError(StatusCode::kTokenMismatch, "stage clock sample belongs to another node");
    CHECK_RESULT(sample, runtime->sampleStageClock(request));
    if (ecReadAuthorization_ != runtime || components_.getEcCapabilityKey() != runtime->keyIdentity() ||
        request.nodeId != components_.appInfo.nodeId)
      return makeError(StatusCode::kAuthenticationFail, "stage clock authority changed before delivery");
    return sample;
  }();
  co_return response;
}

EcScopeBinding StorageOperator::helperBinding(const EcHelperSource &source, const EcScopeTargetIdentity &target) {
  return scopeBinding(source.read().grant.claims, target);
}

// The enclosing hop has authenticated this exact, immutable V2 read and
// holds a ticket on its prepared scope. Re-admit the disk job independently
// under the same close/retire fences. tryAdmit does no I/O and refuses a
// cold or closing gate. No second scope load or admission queue is needed.
CoTryTask<EcReadBlockResultV2> StorageOperator::readEcHelperSource(const EcHelperSource &source,
                                                                 const TargetPtr &target,
                                                                 const EcHelperDeadline &budget,
                                                                 std::function<Result<Void>()> checkHop) {
  const auto checkAccess = [&]() -> Result<Void> {
    RETURN_ON_ERROR(checkHop());
    if (budget.expired()) return makeError(StorageClientCode::kTimeout);
    return Void{};
  };
  CO_RETURN_ON_ERROR(checkAccess());
  if (!ecFragmentSemaphore_.try_wait()) co_return makeError(StorageClientCode::kResourceBusy);
  auto release = folly::makeGuard([this] { ecFragmentSemaphore_.signal(); });
  auto session = updateWorker_.acquireEcSession();
  CO_RETURN_ON_ERROR(session);
  auto scope = target->storageTarget->ecScopeState();
  CO_RETURN_ON_ERROR(scope);
  auto ticket = scope->first->tryAdmit(helperBinding(source, scope->second));
  CO_RETURN_ON_ERROR(ticket);
  CO_RETURN_ON_ERROR(checkAccess());
  const auto &wire = source.read();
  auto input = stageInput(wire.request, EcStageOperation::ReadBlock);
  input.blockIndex = static_cast<uint8_t>(wire.blockIndex);
  try {
    // checkAccess runs on the worker before I/O and again in takeResult.
    // Keep the hop, its deadline and both tickets alive even on cancellation.
    EcStageJob job(std::move(*ticket), *session, std::move(input), target->storageTarget, checkAccess);
    co_await folly::coro::co_withCancellation(folly::CancellationToken{}, updateWorker_.enqueue(&job));
    co_await folly::coro::co_withCancellation(folly::CancellationToken{}, job.complete());
    auto result = job.takeResult();
    CO_RETURN_ON_ERROR(result);
    co_return EcReadBlockResultV2{receipt(wire.request, scope->second), wire.blockIndex, {std::move(result->data)}};
  } catch (...) {
    co_return makeError(StatusCode::kNotEnoughMemory);
  }
}

template <typename Request>
CoTryTask<StorageOperator::EcStageExecution> StorageOperator::executeEcStageV2(const Request &wire,
                                                                               EcStageOperation operation) {
  const EcScopeLoadBudget loadBudget{config_.ec_scope_load_wait_ms(), EcScopeLoadBudget::Clock::now(), std::nullopt};
  const auto &request = wire.request;
  const bool changesContent = operation == EcStageOperation::Begin || operation == EcStageOperation::Append ||
                              operation == EcStageOperation::Seal;
  const bool allocates = operation == EcStageOperation::Begin;
  if (changesContent && config_.read_only()) co_return makeError(StatusCode::kReadOnlyMode);
  auto selected = ecTarget(request.vChainId, request.targetId, allocates);
  CO_RETURN_ON_ERROR(selected);
  auto target = *selected;
  if (!target->storageTarget->usesEcStagingEngine()) {
    co_return makeError(StorageCode::kTargetStateInvalid, "V2 data methods require a fully restored staging target");
  }
  const auto key = components_.sharedEcCapabilityKey();
  if (!key) co_return makeError(StatusCode::kAuthenticationFail, "V2 data capability key is not configured");
  const bool receiverGrant = wire.grant.claims.version == kEcReceiverGrantVersion;
  const auto runtime = receiverGrant ? ecReadAuthorization_ : nullptr;
  if (receiverGrant && (!runtime || runtime->keyIdentity() != key.get()))
    co_return makeError(StatusCode::kAuthenticationFail, "receiver stage authority is unavailable");
  auto scope = target->storageTarget->ecScopeState();
  CO_RETURN_ON_ERROR(scope);
  const auto identity = scope->second;
  const auto liveTarget = [&, target, identity]() -> Result<EcLocalTargetV2> {
    if (changesContent && config_.read_only()) return makeError(StatusCode::kReadOnlyMode);
    RETURN_ON_ERROR(validateEcTarget(target, allocates));
    if (!target->storageTarget->usesEcStagingEngine()) {
      return makeError(StorageCode::kTargetStateInvalid, "V2 target changed during data operation");
    }
    RETURN_ON_ERROR(target->storageTarget->checkEcScopeTarget(identity));
    EcLocalTargetV2 local;
    local.engineUuid = uuid(identity.engine);
    local.targetIncarnation = uuid(identity.incarnation);
    local.vChainId = target->vChainId;
    local.targetId = target->targetId;
    local.nodeId = components_.appInfo.nodeId;
    return local;
  };
  const auto validateAt = [&](EcGrantTime now) -> Result<VerifiedEcGrantV2> {
    CHECK_RESULT(local, liveTarget());
    return verifyEcRequestV2(*key, wire, local, now);
  };
  const auto verified = [&]() -> Result<VerifiedEcGrantV2> {
    if (receiverGrant) {
      CHECK_RESULT(now, runtime->sampleGrantTime());
      CHECK_RESULT(accepted, validateAt(now));
      RETURN_ON_ERROR(runtime->recheck(accepted));
      return accepted;
    }
    const auto now = ecAuthorizationNow_();
    const auto issued = wire.grant.claims.issuedAtSeconds;
    if (issued > now && issued - now == 1) {
      auto atIssue = validateAt(issued);
      // No V2 data admission, durable job or queue item exists. Checking at
      // the signed start time can only produce a refusal. Keep this legacy
      // adjacent-second policy entirely separate from receiver time.
      if (atIssue) return makeError(ecGrantRefusalAfterCheck(now, ecAuthorizationNow_));
      if (atIssue.error().code() == StatusCode::kAuthenticationFail) return makeError(atIssue.error());
      // A malformed block or changed route retains the original check order.
    }
    return validateAt(now);
  }();
  CO_RETURN_ON_ERROR(verified);
  // Reject instead of waiting with additional owned payloads. The generic
  // receiver and the disk queue retain independent bounded-resource limits.
  if (!ecFragmentSemaphore_.try_wait()) co_return makeError(StorageClientCode::kResourceBusy);
  auto releaseBudget = folly::makeGuard([this] { ecFragmentSemaphore_.signal(); });
  auto session = updateWorker_.acquireEcSession();
  CO_RETURN_ON_ERROR(session);
  try {
    // Snapshot precisely the authenticated fields before the first suspension.
    // Only the bounded job owns a payload copy. Never consult the borrowed wire
    // again, even when returning a receipt after the worker has finished.
    const auto confirmed = receipt(request, identity);
    auto input = stageInput(request, operation);
    if constexpr (std::is_same_v<Request, EcBeginStageV2Req>) {
      auto derived = deriveEcStageSpecV2(*verified);
      CO_RETURN_ON_ERROR(derived);
      input.writerNamespace = verified->claims().clientNamespace;
    }
    if constexpr (std::is_same_v<Request, EcReadBlockV2Req> || std::is_same_v<Request, EcAppendStageV2Req>) {
      // verifyEcRequestV2 rejected blockIndex >= the fixed sixteen-slot bound.
      input.blockIndex = static_cast<uint8_t>(wire.blockIndex);
    }
    if constexpr (std::is_same_v<Request, EcAppendStageV2Req>) input.payload = wire.payload.data;
    const auto blockIndex = input.blockIndex;
    // Only immutable request validation is reusable. The route version is
    // matched separately because the grant binds the chain ID, not its version.
    // Also recheck both time bounds at every admission, execution and reply.
    const auto validateAccess = [&]() -> Result<Void> {
      const auto wall = receiverGrant ? 0 : ecAuthorizationNow_();
      CHECK_RESULT(local, liveTarget());
      if (components_.getEcCapabilityKey() != key.get())
        return makeError(StatusCode::kAuthenticationFail, "V2 EC capability key changed during admission");
      if (!receiverGrant) return recheckEcPlacementV2(*verified, confirmed.vChainId, local, wall);
      if (ecReadAuthorization_ != runtime)
        return makeError(StatusCode::kAuthenticationFail, "receiver stage runtime changed during admission");
      // Target and policy lookups may take time. Sample the receiver after
      // them so that waiting on a target cannot conceal an expired window.
      CHECK_RESULT(sampled, runtime->sampleGrantTime());
      return recheckEcPlacementV2(*verified, confirmed.vChainId, local, sampled);
    };
    EcAdmissionJob admission(scopeBinding(verified->claims(), identity),
                             scope->first,
                             *session,
                             target->storageTarget,
                             validateAccess,
                             [&]() -> Result<uint32_t> {
                               if (receiverGrant) {
                                 CHECK_RESULT(remaining, runtime->remainingMicros(*verified));
                                 return loadBudget.remainingReceiver(EcScopeLoadBudget::Clock::now(), remaining);
                               }
                               return loadBudget.remaining(EcScopeLoadBudget::Clock::now(),
                                                           verified->claims().expiresAtSeconds,
                                                           ecAuthorizationNow_());
                             });
    // Submitted work is drained under an explicit empty token; queue-full work
    // is completed as ResourceBusy before any disk worker takes ownership.
    // Network timeout never ends ownership of a submitted borrowed job.
    co_await folly::coro::co_withCancellation(folly::CancellationToken{}, updateWorker_.enqueue(&admission));
    co_await folly::coro::co_withCancellation(folly::CancellationToken{}, admission.complete());
    auto ticket = admission.takeTicket();
    CO_RETURN_ON_ERROR(ticket);
    CO_RETURN_ON_ERROR(validateAccess());
    EcStageJob job(std::move(*ticket), *session, std::move(input), target->storageTarget, validateAccess);
    co_await folly::coro::co_withCancellation(folly::CancellationToken{}, updateWorker_.enqueue(&job));
    co_await folly::coro::co_withCancellation(folly::CancellationToken{}, job.complete());
    auto result = job.takeResult();
    CO_RETURN_ON_ERROR(result);
    co_return EcStageExecution{std::move(*result), confirmed, blockIndex,
                               receiverGrant ? std::make_optional(*verified) : std::nullopt};
  } catch (...) {
    // Borrowed jobs retain their owning frame, ticket and payload until the
    // actual worker completes, even if creating complete() itself throws.
    const bool durable = operation != EcStageOperation::ReadBlock && operation != EcStageOperation::Query;
    co_return makeError(durable ? StorageCode::kEcSealOutcomeUnknown : StatusCode::kNotEnoughMemory);
  }
}

CoTryTask<EcReadBlockV2Rsp> StorageOperator::readEcBlockV2(const EcReadBlockV2Req &request) {
  EcReadBlockV2Rsp response;
  response.tag = request.request.tag;
  auto executed = co_await executeEcStageV2(request, EcStageOperation::ReadBlock);
  if (!executed) {
    response.result = makeError(executed.error());
    co_return response;
  }
  response.result =
      EcReadBlockResultV2{executed->receipt, executed->blockIndex, {std::move(executed->result.data)}};
  co_return response;
}

CoTryTask<EcReadbackV2Rsp> StorageOperator::readbackEcReplacementV2(const EcReadbackV2Req &request) {
  EcReadbackV2Rsp response;
  response.tag = request.request.tag;
  auto readback = [&]() -> CoTryTask<EcReadbackResultV2> {
    CO_RETURN_ON_ERROR(validateEcReadbackRequestV2(request));
    EcReadBlockV2Req read{request.request, 0, request.grant};
    const bool receiverGrant = read.grant.claims.version == kEcReceiverGrantVersion;
    const auto runtime = receiverGrant ? ecReadAuthorization_ : nullptr;
    const auto key = receiverGrant ? components_.sharedEcCapabilityKey() : nullptr;
    EcReadbackResultV2 result;
    // Exactly the normal block execution path. Each iteration re-enters
    // admission, rechecks the live target/scope and joins the disk worker.
    // At most one 64 KiB block is retained, even at the maximum fragment size.
    for (uint32_t i = 0; i < read.request.integrity.blockCount; ++i) {
      read.blockIndex = i;
      auto executed = co_await executeEcStageV2(read, EcStageOperation::ReadBlock);
      // The client may delay and resubmit only a refusal before the first
      // admission. A later clock regression cannot restart this measurement.
      if (i && !executed && executed.error().code() == StorageCode::kEcGrantAwaitingActivation)
        co_return makeError(StatusCode::kAuthenticationFail);
      CO_RETURN_ON_ERROR(executed);
      result.receipt = executed->receipt;
      CO_RETURN_ON_ERROR(validateEcReceiptV2(result.receipt, read.request, read.grant.claims));
      auto block = measureEcIntegrityBlock(read.request.identity, read.request.integrity, i, executed->result.data);
      CO_RETURN_ON_ERROR(block);
      result.blocks[i] = *block;
      if (receiverGrant) {
        // The owned read and immutable verification result survive every
        // suspension. Measuring the final block must not conceal expiry or a
        // stop observed after the worker's own postcheck.
        if (!runtime || !key || !executed->receiverGrant || ecReadAuthorization_ != runtime ||
            key.get() != runtime->keyIdentity() || components_.getEcCapabilityKey() != key.get())
          co_return makeError(StatusCode::kAuthenticationFail, "receiver readback authority changed before delivery");
        CO_RETURN_ON_ERROR(runtime->recheck(*executed->receiverGrant));
      }
    }
    co_return result;
  };
  response.result = co_await readback();
  co_return response;
}

template <typename Request>
CoTryTask<EcStageV2Rsp> StorageOperator::stageStateV2(const Request &request, EcStageOperation operation) {
  EcStageV2Rsp response;
  response.tag = request.request.tag;
  auto executed = co_await executeEcStageV2(request, operation);
  if (!executed) {
    response.result = makeError(executed.error());
    co_return response;
  }
  if (!executed->result.state || executed->result.sealed || !executed->result.data.empty()) {
    response.result =
        makeError(StorageCode::kEcSealOutcomeUnknown, "stage worker returned an unexpected response kind");
    co_return response;
  }
  const auto &state = *executed->result.state;
  EcStageStateV2 result;
  result.receipt = executed->receipt;
  result.state = state.state;
  result.prefixBytes = state.prefix_bytes;
  result.pendingBlock = state.pending_block;
  result.revision = state.revision;
  result.needsReconcile = state.needs_reconcile;
  response.result = std::move(result);
  co_return response;
}
CoTryTask<EcStageV2Rsp> StorageOperator::beginEcStageV2(const EcBeginStageV2Req &request) {
  return stageStateV2(request, EcStageOperation::Begin);
}
CoTryTask<EcStageV2Rsp> StorageOperator::appendEcStageV2(const EcAppendStageV2Req &request) {
  return stageStateV2(request, EcStageOperation::Append);
}
CoTryTask<EcStageV2Rsp> StorageOperator::queryEcStageV2(const EcQueryStageV2Req &request) {
  return stageStateV2(request, EcStageOperation::Query);
}
CoTryTask<EcStageV2Rsp> StorageOperator::reconcileEcStageV2(const EcReconcileStageV2Req &request) {
  return stageStateV2(request, EcStageOperation::Reconcile);
}
CoTryTask<EcSealStageV2Rsp> StorageOperator::sealEcStageV2(const EcSealStageV2Req &request) {
  EcSealStageV2Rsp response;
  response.tag = request.request.tag;
  auto executed = co_await executeEcStageV2(request, EcStageOperation::Seal);
  if (!executed) {
    response.result = makeError(executed.error());
    co_return response;
  }
  if (!executed->result.sealed || executed->result.state || !executed->result.data.empty()) {
    response.result = makeError(StorageCode::kEcSealOutcomeUnknown, "seal worker returned no confirmed receipt");
    co_return response;
  }
  response.result = executed->receipt;
  co_return response;
}
}  // namespace hf3fs::storage
