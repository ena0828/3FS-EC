#pragma once

#include <folly/Function.h>

#include "fbs/storage/EcGcProbe.h"

namespace hf3fs::storage::ec_gc_probe_execution_detail {
// Synchronous only: the caller retains its session, budget and target for
// this entire call. FunctionRef borrows the callbacks without allocating or
// retaining them. Actual-target access and signing remain private executor
// operations; this helper has no key, runtime or independent signing factory.
inline Result<EcGcProbeObservation> observeLoaded(
    folly::FunctionRef<Result<Void>()> validateRequest,
    folly::FunctionRef<Result<Void>()> validateLoadedTarget,
    folly::FunctionRef<bool()> readOnly,
    folly::FunctionRef<Result<EcGcLocalTarget>()> loadActual,
    folly::FunctionRef<Result<EcGcProbeObservation>(const EcGcLocalTarget &, bool)> observe) {
  RETURN_ON_ERROR(validateRequest());
  RETURN_ON_ERROR(validateLoadedTarget());
  const bool policy = readOnly();
  CHECK_RESULT(actual, loadActual());
  CHECK_RESULT(observed, observe(actual, policy));
  CHECK_RESULT(after, loadActual());
  const auto &a = actual.endpoint;
  const auto &b = after.endpoint;
  if (a.nodeId != b.nodeId || a.chainId != b.chainId || a.targetId != b.targetId || a.engineUuid != b.engineUuid ||
      a.targetIncarnation != b.targetIncarnation || !after.enabled || after.dataProtocol != 2 ||
      after.diskFormat != 3 || after.gcProtocol != kEcGcSupportedProtocol)
    return makeError(StorageCode::kTargetStateInvalid);
  RETURN_ON_ERROR(validateLoadedTarget());
  if (readOnly() != policy) return makeError(StorageClientCode::kResourceBusy, "GC admission policy changed");
  // Recheck the same receiver deadline and closing gate after every fence.
  RETURN_ON_ERROR(validateRequest());
  return observed;
}
}  // namespace hf3fs::storage::ec_gc_probe_execution_detail
