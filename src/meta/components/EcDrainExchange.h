#pragma once

#include <chrono>
#include <functional>
#include <optional>
#include <vector>

#include "client/storage/EcRequestControl.h"
#include "fbs/meta/EcV2Lifecycle.h"

namespace hf3fs::storage::client {
class StorageClient;
}

namespace hf3fs::meta::server {
// One sequential pass over one committed Closing record. The first admitted
// exchange signs the pending controls together. Waiting for one clock to
// catch up then also ages the other requests, without borrowing future time.
class EcDrainRound {
 public:
  EcDrainRound() = default;
  EcDrainRound(const EcDrainRound &) = delete;
  EcDrainRound &operator=(const EcDrainRound &) = delete;

  Result<storage::EcScopeControlRequest> take(const EcV2DrainRecord &,
                                              size_t index,
                                              const storage::EcScopeControlKey &,
                                              storage::EcScopeControlAction,
                                              const std::function<uint64_t()> &clock);
  Result<Void> checkLifetime(uint64_t now);
  CoTryTask<EcV2DrainObservation> revoke(storage::client::StorageClient &,
                                        const EcV2DrainRecord &,
                                        size_t index,
                                        const storage::EcScopeControlKey &,
                                        std::function<uint64_t()> clock,
                                        storage::client::EcRequestControl);

 private:
  std::optional<EcV2DrainIdentity> identity_;
  uint64_t lastWall_ = 0;
  std::chrono::steady_clock::time_point expiry_{};
  std::vector<std::optional<storage::EcScopeControlRequest>> pending_;
};

// Issue a fresh nonce. Both deliveries within this invocation use the same
// signed request and the same absolute deadline.
CoTryTask<EcV2DrainObservation> exchangeEcDrain(storage::client::StorageClient &client,
                                               const EcV2DrainRecord &record,
                                               size_t index,
                                               const storage::EcScopeControlKey &key,
                                               std::function<uint64_t()> clock,
                                               storage::client::EcRequestControl control,
                                               storage::EcScopeControlAction action = storage::EcScopeControlAction::Revoke);
}  // namespace hf3fs::meta::server
