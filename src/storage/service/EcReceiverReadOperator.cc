#include "storage/service/StorageOperator.h"

#include <algorithm>
#include <folly/ScopeGuard.h>
#include <folly/experimental/coro/WithCancellation.h>

#include "storage/ec_scope/EcScopeLoadBudget.h"
#include "storage/service/Components.h"
#include "storage/update/EcAdmissionJob.h"
#include "storage/update/EcStageJob.h"

namespace hf3fs::storage {
namespace {
Result<Void> matchesLocalReadTarget(const EcReadPinBinding &binding,
                                   const EcScopeTargetIdentity &identity,
                                   NodeId node, VersionedChainId route, TargetId target) {
  if (binding.nodeId != node || binding.chainId != route.chainId || binding.targetId != target ||
      !std::equal(identity.engine.begin(), identity.engine.end(), binding.engineUuid.data) ||
      !std::equal(identity.incarnation.begin(), identity.incarnation.end(), binding.targetIncarnation.data))
    return makeError(StatusCode::kAuthenticationFail, "receiver read does not name this loaded target");
  return Void{};
}
EcScopeBinding readScope(const EcReadPinBinding &binding, const EcScopeTargetIdentity &target) {
  EcScopeBinding result{};
  result.target = target;
  std::copy_n(binding.scopeObject.data, 16, result.object.begin());
  result.kind = 1;
  std::copy_n(binding.scopeId.data, 16, result.scope.begin());
  result.owner_uid = binding.ownerUid;
  std::copy_n(binding.clientNamespace.data, 16, result.client_namespace.begin());
  return result;
}
EcFragmentReceiptV2 readReceipt(const EcFragmentAccessV2 &request, const EcReadPinBinding &binding) {
  EcFragmentReceiptV2 result;
  result.identity = request.identity;
  result.operationId = request.operationId;
  result.engineUuid = binding.engineUuid;
  result.targetIncarnation = binding.targetIncarnation;
  result.vChainId = request.vChainId;
  result.targetId = request.targetId;
  result.length = request.integrity.wholeLength;
  result.crc32c = request.integrity.wholeCrc32c;
  result.integrityRoot = request.integrity.root;
  return result;
}
}  // namespace

CoTryTask<EcReadPinChallengeRsp> StorageOperator::challengeEcReadPin(const EcReadPinChallengeReq &request) {
  EcReadPinChallengeRsp response;
  response.tag = request.tag;
  response.result = [&]() -> Result<EcReadReceiverChallenge> {
    RETURN_ON_ERROR(validateEcReadPinBinding(request.binding));
    const auto runtime = ecReadAuthorization_;
    if (!runtime || components_.getEcCapabilityKey() != runtime->keyIdentity())
      return makeError(StatusCode::kAuthenticationFail, "receiver read authority is unavailable");
    CHECK_RESULT(target, ecTarget(request.vChainId, request.binding.targetId, false));
    if (!target->storageTarget->usesEcStagingEngine())
      return makeError(StorageCode::kTargetStateInvalid, "receiver challenge requires a restored V2 target");
    // ecScopeState observes the loaded instance only: no scope is prepared,
    // admitted or read while producing this nonauthorizing challenge.
    CHECK_RESULT(scope, target->storageTarget->ecScopeState());
    RETURN_ON_ERROR(matchesLocalReadTarget(request.binding, scope.second, components_.appInfo.nodeId,
                                          target->vChainId, target->targetId));
    RETURN_ON_ERROR(target->storageTarget->checkEcScopeTarget(scope.second));
    return runtime->challenge(request.binding, request.requestedLifetimeMicros);
  }();
  co_return response;
}

CoTryTask<EcReadBlockResultV2> StorageOperator::executeEcReceiverRead(const EcReadBlockBoundV2Req &wire) {
  const EcScopeLoadBudget loadBudget{config_.ec_scope_load_wait_ms(), EcScopeLoadBudget::Clock::now(), std::nullopt};
  const auto runtime = ecReadAuthorization_;
  if (!runtime || components_.getEcCapabilityKey() != runtime->keyIdentity())
    co_return makeError(StatusCode::kAuthenticationFail, "receiver read authority is unavailable");
  const auto &request = wire.request;
  const auto &binding = static_cast<const EcReadPinBinding &>(wire.grant.challenge.claims);
  CO_RETURN_ON_ERROR(validateEcReadPinRequest(binding, request, wire.blockIndex));
  auto selected = ecTarget(request.vChainId, request.targetId, false);
  CO_RETURN_ON_ERROR(selected);
  const auto target = *selected;
  if (!target->storageTarget->usesEcStagingEngine())
    co_return makeError(StorageCode::kTargetStateInvalid, "receiver read requires a restored V2 target");
  auto scope = target->storageTarget->ecScopeState();
  CO_RETURN_ON_ERROR(scope);
  const auto identity = scope->second;
  CO_RETURN_ON_ERROR(matchesLocalReadTarget(binding, identity, components_.appInfo.nodeId,
                                          target->vChainId, target->targetId));
  auto verified = runtime->verify(wire.grant, binding);
  CO_RETURN_ON_ERROR(verified);
  if (!ecFragmentSemaphore_.try_wait()) co_return makeError(StorageClientCode::kResourceBusy);
  auto releaseBudget = folly::makeGuard([this] { ecFragmentSemaphore_.signal(); });
  auto session = updateWorker_.acquireEcSession();
  CO_RETURN_ON_ERROR(session);
  try {
    // Own every field used after suspension; a caller may reuse its wire once
    // its transport has cancelled, while the actual disk work is still alive.
    const auto confirmed = readReceipt(request, binding);
    const auto admittedScope = readScope(binding, identity);
    EcStageRequest input;
    input.operation = EcStageOperation::ReadBlock;
    input.identity = request.identity;
    input.operationId = request.operationId;
    input.vChainId = request.vChainId;
    input.targetId = request.targetId;
    input.integrity = request.integrity;
    input.blockIndex = static_cast<uint8_t>(wire.blockIndex);
    const auto blockIndex = wire.blockIndex;
    const auto validateAccess = [this, runtime, target, identity, verified = *verified]() -> Result<Void> {
      if (ecReadAuthorization_ != runtime || components_.getEcCapabilityKey() != runtime->keyIdentity())
        return makeError(StatusCode::kAuthenticationFail, "receiver read key or runtime changed during admission");
      RETURN_ON_ERROR(runtime->recheck(verified));
      RETURN_ON_ERROR(validateEcTarget(target, false));
      if (!target->storageTarget->usesEcStagingEngine()) return makeError(StorageCode::kTargetStateInvalid);
      RETURN_ON_ERROR(target->storageTarget->checkEcScopeTarget(identity));
      return matchesLocalReadTarget(verified.binding(), identity, components_.appInfo.nodeId,
                                    target->vChainId, target->targetId);
    };
    const auto waitBudget = [runtime, loadBudget, verified = *verified]() -> Result<uint32_t> {
      CHECK_RESULT(remaining, runtime->remainingMicros(verified));
      return loadBudget.remainingReceiver(EcScopeLoadBudget::Clock::now(), remaining);
    };
    EcAdmissionJob admission(admittedScope, scope->first, *session, target->storageTarget, validateAccess, waitBudget);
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
    co_return EcReadBlockResultV2{confirmed, blockIndex, {std::move(result->data)}};
  } catch (...) {
    co_return makeError(StatusCode::kNotEnoughMemory);
  }
}

CoTryTask<EcReadBlockV2Rsp> StorageOperator::readEcBlockBoundV2(const EcReadBlockBoundV2Req &request) {
  EcReadBlockV2Rsp response;
  response.tag = request.request.tag;
  response.result = co_await executeEcReceiverRead(request);
  co_return response;
}
}  // namespace hf3fs::storage
