#include "EcReadAuthorizationRuntime.h"

#include <algorithm>
#include <limits>
#include <new>

namespace hf3fs::storage {
EcReadAuthorizationRuntime::EcReadAuthorizationRuntime(std::shared_ptr<const EcCapabilityKey> key,
                                                       NodeId node,
                                                       uint64_t maximum,
                                                       Clock clock,
                                                       uint64_t stageMaximum)
    : key_(std::move(key)), node_(node), maximum_(maximum), stageMaximum_(stageMaximum), clock_(std::move(clock)) {}
Result<std::shared_ptr<EcReadAuthorizationRuntime>> EcReadAuthorizationRuntime::create(
    std::shared_ptr<const EcCapabilityKey> key, NodeId node, uint64_t maximum, Clock clock,
    std::optional<uint64_t> stageLifetimeMicros) {
  const auto stageMaximum = stageLifetimeMicros.value_or(maximum);
  if (!key || node == NodeId{} || !maximum || maximum > kEcReceiverReadMaxLifetimeMicros || !clock ||
      !stageMaximum || stageMaximum > kEcStageClockMaxMicros)
    return makeError(StatusCode::kInvalidConfig, "receiver requires a key, node, clock and bounded lifetimes");
  try {
    auto out = std::shared_ptr<EcReadAuthorizationRuntime>(
        new EcReadAuthorizationRuntime(std::move(key), node, maximum, std::move(clock), stageMaximum));
    std::lock_guard lock(out->mutex_);
    RETURN_ON_ERROR(out->sampleLocked());
    if (out->runtime_.is_nil()) return makeError(StatusCode::kInvalidConfig, "receiver runtime identity is empty");
    return out;
  } catch (const std::bad_alloc &) {
    return makeError(StatusCode::kNotEnoughMemory);
  } catch (...) {
    return makeError(StorageCode::kEcReadClockInvalid, "receiver runtime initialization failed");
  }
}
Result<uint64_t> EcReadAuthorizationRuntime::sampleLocked() {
  if (stopped_) return makeError(StorageClientCode::kRequestCanceled, "receiver read runtime stopped");
  if (failed_) return makeError(StorageCode::kEcReadClockInvalid, "receiver read clock is invalid");
  std::optional<uint64_t> now;
  try {
    now = clock_();
  } catch (...) {
    failed_ = true;
    return makeError(StorageCode::kEcReadClockInvalid, "receiver read clock failed");
  }
  if (!now || (previous_ && *now < *previous_)) {
    failed_ = true;
    return makeError(StorageCode::kEcReadClockInvalid, "receiver read clock failed or moved backwards");
  }
  previous_ = *now;
  return *now;
}
Result<EcReadReceiverChallenge> EcReadAuthorizationRuntime::challenge(const EcReadPinBinding &binding,
                                                                      uint64_t requested) {
  RETURN_ON_ERROR(validateEcReadPinBinding(binding));
  if (binding.nodeId != node_)
    return makeError(StatusCode::kTokenMismatch, "receiver challenge belongs to another node");
  if (!requested || requested > kEcReceiverReadMaxLifetimeMicros) return makeError(StatusCode::kInvalidArg);
  std::lock_guard lock(mutex_);
  CHECK_RESULT(now, sampleLocked());
  const auto span = std::min(requested, maximum_);
  if (now > std::numeric_limits<uint64_t>::max() - span) {
    failed_ = true;
    return makeError(StorageCode::kEcReadClockInvalid);
  }
  EcReadReceiverClaims claims;
  static_cast<EcReadPinBinding &>(claims) = binding;
  claims.runtime = runtime_;
  claims.nonce = Uuid::random();
  claims.issuedBootMicros = now;
  claims.expiresBootMicros = now + span;
  return signEcReadReceiverChallenge(*key_, claims, maximum_);
}
Result<VerifiedEcReceiverRead> EcReadAuthorizationRuntime::verify(const EcReceiverReadCapability &capability,
                                                                  const EcReadPinBinding &expected) {
  if (expected.nodeId != node_) return makeError(StatusCode::kTokenMismatch, "receiver read belongs to another node");
  uint64_t now;
  {
    std::lock_guard lock(mutex_);
    CHECK_RESULT(value, sampleLocked());
    now = value;
  }
  CHECK_RESULT(verified, verifyEcReceiverReadCapability(*key_, capability, expected, runtime_, now, maximum_));
  // Authentication can take time. Recheck the same runtime/cutoff after it,
  // including a stop or clock failure observed by a concurrent request.
  RETURN_ON_ERROR(recheck(verified));
  return verified;
}
Result<Void> EcReadAuthorizationRuntime::recheck(const VerifiedEcReceiverRead &verified) {
  RETURN_ON_ERROR(remainingMicros(verified));
  return Void{};
}
Result<uint64_t> EcReadAuthorizationRuntime::remainingMicros(const VerifiedEcReceiverRead &verified) {
  if (verified.key_ != key_.get()) return makeError(StatusCode::kAuthenticationFail, "receiver read key changed");
  std::lock_guard lock(mutex_);
  CHECK_RESULT(now, sampleLocked());
  RETURN_ON_ERROR(verified.checkLifetime(runtime_, now));
  // BOOTTIME was rounded down to microseconds. Reserve its last fractional
  // tick when supplying a duration to a separately timed scope wait.
  return verified.claims().expiresBootMicros - now - 1;
}
Result<EcStageClockSample> EcReadAuthorizationRuntime::sampleStageClock(const EcStageClockReq &request) {
  RETURN_ON_ERROR(validateEcStageClockRequest(request));
  if (request.nodeId != node_)
    return makeError(StatusCode::kTokenMismatch, "stage clock sample belongs to another node");
  std::lock_guard lock(mutex_);
  CHECK_RESULT(now, sampleLocked());
  const auto span = std::min(request.lifetimeMicros, stageMaximum_);
  if (now > std::numeric_limits<uint64_t>::max() - span) {
    failed_ = true;
    return makeError(StorageCode::kEcReadClockInvalid);
  }
  const EcDataWindow window{runtime_, now, now + span};
  CHECK_RESULT(sample, signEcStageClockSample(*key_, request, window));
  // Signing cannot restart the window. Also observe a clock failure during
  // that work before delivering even this non-authorizing sample.
  CHECK_RESULT(finished, sampleLocked());
  if (finished >= window.expiresBootMicros)
    return makeError(StorageCode::kEcReadReceiverExpired, "stage clock sample expired before delivery");
  return sample;
}
Result<EcGrantTime> EcReadAuthorizationRuntime::sampleGrantTime() {
  std::lock_guard lock(mutex_);
  CHECK_RESULT(now, sampleLocked());
  return EcGrantTime::receiver(runtime_, now);
}
Result<Void> EcReadAuthorizationRuntime::recheck(const VerifiedEcGrantV2 &verified) {
  RETURN_ON_ERROR(remainingMicros(verified));
  return Void{};
}
Result<uint64_t> EcReadAuthorizationRuntime::remainingMicros(const VerifiedEcGrantV2 &verified) {
  const auto &claims = verified.claims();
  const auto &window = claims.receiver;
  if (claims.version != kEcReceiverGrantVersion || claims.nodeId != node_ ||
      window.expiresBootMicros <= window.issuedBootMicros ||
      window.expiresBootMicros - window.issuedBootMicros > stageMaximum_)
    return makeError(StatusCode::kAuthenticationFail, "stage grant exceeds this receiver's window");
  std::lock_guard lock(mutex_);
  CHECK_RESULT(now, sampleLocked());
  RETURN_ON_ERROR(verified.checkLifetime(EcGrantTime::receiver(runtime_, now)));
  // Match the read-pin wait budget: do not lend the final fractional tick to
  // a separately timed scope loader, or project BOOTTIME onto a wall clock.
  return window.expiresBootMicros - now - 1;
}
void EcReadAuthorizationRuntime::stop() {
  std::lock_guard lock(mutex_);
  stopped_ = true;
}
}  // namespace hf3fs::storage
