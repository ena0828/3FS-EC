#include <folly/experimental/coro/WithCancellation.h>

#include "storage/service/Components.h"
#include "storage/service/StorageOperator.h"

namespace hf3fs::storage {
CoTryTask<EcGcProbeChallengeRsp> StorageOperator::challengeEcGcProbe(const EcGcProbeRequest &request) {
  EcGcProbeChallengeRsp response;
  switch (request.kind) {
    case EcGcProbeKind::Target:
      response.result = ecDiscovery_ ? ecDiscovery_->challengeProbe(request)
                                    : Result<EcGcProbeChallenge>{makeError(StatusCode::kAuthenticationFail)};
      break;
    case EcGcProbeKind::Gc:
      response.result = ecGc_ ? ecGc_->challengeProbe(request)
                              : Result<EcGcProbeChallenge>{makeError(StatusCode::kAuthenticationFail)};
      break;
    case EcGcProbeKind::Absent:
      response.result = ecGcAbsent_ ? ecGcAbsent_->challengeProbe(request)
                                    : Result<EcGcProbeChallenge>{makeError(StatusCode::kAuthenticationFail)};
      break;
    default:
      response.result = makeError(StatusCode::kInvalidArg);
      break;
  }
  co_return response;
}

CoTryTask<EcGcProbeObservationRsp> StorageOperator::observeEcGcProbe(const EcGcProbeConfirmation &confirmation) {
  EcGcProbeObservationRsp response;
  const auto &request = confirmation.challenge.request;
  const auto observe = [&](auto &executor) -> Result<EcGcProbeObservation> {
    if (!executor) return makeError(StatusCode::kAuthenticationFail);
    // Authenticate the confirmation before exposing whether a target exists.
    RETURN_ON_ERROR(executor->validateProbe(confirmation));
    auto found = components_.targetMap.getByTargetId(request.targetId);
    if (!found || !(*found)->storageTarget) return makeError(StorageCode::kTargetStateInvalid);
    auto actual = (*found)->storageTarget;
    return executor->observeProbe(confirmation, actual, [&]() -> Result<Void> {
      auto current = components_.targetMap.getByTargetId(request.targetId);
      if (!current || (*current)->storageTarget != actual)
        return makeError(StorageCode::kTargetStateInvalid, "loaded GC target changed during probe observation");
      return Void{};
    });
  };
  switch (request.kind) {
    case EcGcProbeKind::Target: {
      if (!ecDiscovery_) {
        response.result = makeError(StatusCode::kAuthenticationFail);
        break;
      }
      auto valid = ecDiscovery_->validateProbe(confirmation);
      if (!valid) {
        response.result = makeError(valid.error());
        break;
      }
      auto found = components_.targetMap.getByTargetId(request.targetId);
      if (!found || !(*found)->storageTarget) {
        response.result = makeError(StorageCode::kTargetStateInvalid);
        break;
      }
      auto actual = (*found)->storageTarget;
      response.result = co_await folly::coro::co_withCancellation(
          {}, ecDiscovery_->observeProbe(confirmation, actual));
      if (response.result) {
        auto current = components_.targetMap.getByTargetId(request.targetId);
        if (!current || (*current)->storageTarget != actual) {
          response.result = makeError(StorageCode::kTargetStateInvalid, "loaded EC target changed during discovery");
        } else if (auto check = ecDiscovery_->validateProbe(confirmation); !check) {
          response.result = makeError(check.error());
        }
      }
      break;
    }
    case EcGcProbeKind::Gc:
      response.result = observe(ecGc_);
      break;
    case EcGcProbeKind::Absent:
      response.result = observe(ecGcAbsent_);
      break;
    default:
      response.result = makeError(StatusCode::kInvalidArg);
      break;
  }
  co_return response;
}

CoTryTask<EcGcDiscoveryRsp> StorageOperator::getEcGcCapability(const EcGcDiscoveryRequest &request) {
  EcGcDiscoveryRsp response;
  if (!ecGc_) {
    response.result =
        makeError(StatusCode::kAuthenticationFail, "GC capability discovery requires initialized G authority");
    co_return response;
  }
  auto valid = co_await ecGc_->awaitDiscoveryRequest(request);
  if (!valid) {
    response.result = makeError(std::move(valid.error()));
    co_return response;
  }
  auto found = components_.targetMap.getByTargetId(request.claims.targetId);
  if (!found || !(*found)->storageTarget) {
    response.result = makeError(StorageCode::kTargetStateInvalid);
    co_return response;
  }
  auto actual = (*found)->storageTarget;
  // The synchronous callback runs within the same GC session. No DB lookup,
  // identity creation or synthetic capability flag enters this read path.
  response.result = ecGc_->observeCapabilities(request, actual, [&]() -> Result<Void> {
    auto current = components_.targetMap.getByTargetId(request.claims.targetId);
    if (!current || (*current)->storageTarget != actual)
      return makeError(StorageCode::kTargetStateInvalid, "loaded GC target changed during capability observation");
    return Void{};
  });
  co_return response;
}
CoTryTask<EcGcAbsentDiscoveryRsp> StorageOperator::getEcGcAbsentCapability(const EcGcAbsentDiscoveryRequest &request) {
  EcGcAbsentDiscoveryRsp response;
  if (!ecGcAbsent_) {
    response.result =
        makeError(StatusCode::kAuthenticationFail, "GC capability discovery requires initialized G authority");
    co_return response;
  }
  auto valid = co_await ecGcAbsent_->awaitDiscoveryRequest(request);
  if (!valid) {
    response.result = makeError(std::move(valid.error()));
    co_return response;
  }
  auto found = components_.targetMap.getByTargetId(request.claims.targetId);
  if (!found || !(*found)->storageTarget) {
    response.result = makeError(StorageCode::kTargetStateInvalid);
    co_return response;
  }
  auto actual = (*found)->storageTarget;
  // The synchronous callback runs within the same GC session. No DB lookup,
  // identity creation or synthetic capability flag enters this read path.
  response.result = ecGcAbsent_->observeCapabilities(request, actual, [&]() -> Result<Void> {
    auto current = components_.targetMap.getByTargetId(request.claims.targetId);
    if (!current || (*current)->storageTarget != actual)
      return makeError(StorageCode::kTargetStateInvalid, "loaded GC target changed during capability observation");
    return Void{};
  });
  co_return response;
}
}  // namespace hf3fs::storage
