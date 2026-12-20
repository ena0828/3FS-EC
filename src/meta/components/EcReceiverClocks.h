#pragma once

#include <set>
#include <vector>

#include "client/storage/EcRequestControl.h"
#include "fbs/storage/EcStageClock.h"

namespace hf3fs::storage::client {
class StorageClient;
}

namespace hf3fs::meta::server {
// A request-local collection, with no grants and no transaction state. The
// owner must validate the exact committed operation before using any sample.
class EcReceiverClocks {
 public:
  static CoTryTask<EcReceiverClocks> collect(storage::client::StorageClient &, const storage::EcCapabilityKey &,
                                            std::set<storage::NodeId>, uint64_t ttlSeconds,
                                            storage::client::EcRequestControl);
  Result<Void> check() const;
  const storage::VerifiedEcStageClock *find(storage::NodeId) const;

 private:
  CancellationToken cancellation_;
  std::chrono::steady_clock::time_point deadline_{};
  uint64_t started_ = 0;
  uint64_t lifetime_ = 0;
  std::vector<storage::VerifiedEcStageClock> samples_;
};
}  // namespace hf3fs::meta::server
