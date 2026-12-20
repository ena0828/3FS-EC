#pragma once

#include <functional>
#include <memory>
#include <mutex>
#include <optional>

#include "fbs/storage/EcBootClock.h"
#include "fbs/storage/EcReceiverRead.h"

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
      Clock = ecHelperBootMicros);

  // The caller has checked this binding against its actual loaded target;
  // this function checks node identity but never opens or admits a scope.
  Result<EcReadReceiverChallenge> challenge(const EcReadPinBinding &, uint64_t requestedLifetimeMicros);
  Result<VerifiedEcReceiverRead> verify(const EcReceiverReadCapability &, const EcReadPinBinding &expected);
  Result<Void> recheck(const VerifiedEcReceiverRead &);
  // Conservative whole microseconds after the sampled instant. A successful
  // zero means the last fractional tick remains; only expiry is an error.
  Result<uint64_t> remainingMicros(const VerifiedEcReceiverRead &);
  void stop();
  const EcCapabilityKey *keyIdentity() const noexcept { return key_.get(); }
  const Uuid &runtime() const noexcept { return runtime_; }

 private:
  EcReadAuthorizationRuntime(std::shared_ptr<const EcCapabilityKey>, NodeId, uint64_t, Clock);
  Result<uint64_t> sampleLocked();
  std::shared_ptr<const EcCapabilityKey> key_;
  NodeId node_;
  uint64_t maximum_;
  Clock clock_;
  Uuid runtime_ = Uuid::random();
  std::mutex mutex_;
  std::optional<uint64_t> previous_;
  bool failed_ = false;
  bool stopped_ = false;
};
}  // namespace hf3fs::storage
