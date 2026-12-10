#pragma once

#include <functional>

#include "client/storage/EcRequestControl.h"
#include "fbs/meta/EcV2Lifecycle.h"

namespace hf3fs::storage::client {
class StorageClient;
}

namespace hf3fs::meta::server {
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
