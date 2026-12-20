#pragma once

#include "EcRmwAuthorization.h"
#include "storage/ec_scope/EcReadAuthorizationRuntime.h"

namespace hf3fs::storage {

// Missing, stopped or regressing receivers yield an invalid receiver
// sample. Never select a different clock on an authorization failure.
inline EcGrantTime ecRmwNow(const EcRmwGrant &grant,
                             const std::shared_ptr<EcReadAuthorizationRuntime> &receiver,
                             const std::function<uint64_t()> &wall) {
  if (grant.claims.version == 1) return EcGrantTime(wall());
  if (grant.claims.version == kEcRmwReceiverVersion && receiver) {
    auto sample = receiver->sampleGrantTime();
    if (sample) return *sample;
  }
  return EcGrantTime::receiver(Uuid::zero(), 0);
}

}  // namespace hf3fs::storage
