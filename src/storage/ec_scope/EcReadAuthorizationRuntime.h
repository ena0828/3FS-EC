#pragma once

#include <functional>
#include <memory>
#include <mutex>
#include <optional>

#include "fbs/storage/EcBootClock.h"
#include "fbs/storage/EcReceiverClockFence.h"
#include "fbs/storage/EcReceiverRead.h"
#include "fbs/storage/EcStageClock.h"

namespace hf3fs::storage {
// One runtime identity per authorization service lifetime. It owns no task,
// ticket or per-challenge table. The Storage caller must retain this object and
// join every submitted admission/data job before destroying its own state.
class EcReadAuthorizationRuntime final {
 public:
  using Clock = std::function<std::optional<uint64_t>()>;
  static Result<std::shared_ptr<EcReadAuthorizationRuntime>> create(
      std::shared_ptr<const EcCapabilityKey>,
      NodeId localNode,
      uint64_t maxLifetimeMicros = kEcReceiverReadDefaultLifetimeMicros,
      Clock = ecHelperBootMicros,
      std::optional<uint64_t> stageLifetimeMicros = std::nullopt);

  // The caller has checked this binding against its actual loaded target;
  // this function checks node identity but never opens or admits a scope.
  Result<EcReadReceiverChallenge> challenge(const EcReadPinBinding &, uint64_t requestedLifetimeMicros);
  Result<VerifiedEcReceiverRead> verify(const EcReceiverReadCapability &, const EcReadPinBinding &expected);
  Result<Void> recheck(const VerifiedEcReceiverRead &);
  // Conservative whole microseconds after the sampled instant. A successful
  // zero means the last fractional tick remains; only expiry is an error.
  Result<uint64_t> remainingMicros(const VerifiedEcReceiverRead &);
  // A clock sample is not data authority: no target or scope is opened. Stage
  // grants share this runtime's identity and failure latch, with an independent
  // maximum so a short pin policy cannot silently shorten a long write.
  Result<EcStageClockSample> sampleStageClock(const EcStageClockReq &);
  Result<EcGrantTime> sampleGrantTime();
  // The stage caller separately retains and rechecks the authenticating key,
  // live target and original request. These checks cover receiver lifetime.
  Result<Void> recheck(const VerifiedEcGrantV2 &);
  Result<uint64_t> remainingMicros(const VerifiedEcGrantV2 &);
  void stop();
  const EcCapabilityKey *keyIdentity() const noexcept { return key_.get(); }
  const Uuid &runtime() const noexcept { return runtime_; }
  uint64_t stageMaximumMicros() const noexcept { return stageMaximum_; }
  std::shared_ptr<EcReceiverClockFence> sendFence() const { return fence_; }

 private:
  EcReadAuthorizationRuntime(std::shared_ptr<const EcCapabilityKey>, NodeId, uint64_t, Clock, uint64_t);
  Result<uint64_t> sampleLocked();
  std::shared_ptr<const EcCapabilityKey> key_;
  NodeId node_;
  uint64_t maximum_;
  uint64_t stageMaximum_;
  Clock clock_;
  Uuid runtime_ = Uuid::random();
  std::mutex mutex_;
  std::shared_ptr<EcReceiverClockFence> fence_ = std::make_shared<EcReceiverClockFence>();
  bool stopped_ = false;
};
}  // namespace hf3fs::storage
