#pragma once

#include <array>
#include <optional>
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
  // The worker is mandatory. Count usable source fragments, not nodes.
  // Only old-source reachability failures may be treated as erasures.
  using SourceNodes = std::array<storage::NodeId, 12>;
  static CoTryTask<EcReceiverClocks> collectWorker(storage::client::StorageClient &, const storage::EcCapabilityKey &,
                                                  storage::NodeId worker, SourceNodes, uint64_t ttlSeconds,
                                                  storage::client::EcRequestControl);
  static CoTryTask<EcReceiverClocks> collectRead(storage::client::StorageClient &, const storage::EcCapabilityKey &,
                                                SourceNodes, uint64_t ttlSeconds, storage::client::EcRequestControl);
  Result<storage::EcGrantTime> limitToWorker(storage::NodeId, const storage::EcDataWindow &);
  Result<Void> check() const;
  const storage::VerifiedEcStageClock *find(storage::NodeId) const;

 private:
  static CoTryTask<EcReceiverClocks> collectImpl(storage::client::StorageClient &, const storage::EcCapabilityKey &,
                                                std::set<storage::NodeId>, uint64_t ttlSeconds,
                                                storage::client::EcRequestControl, std::optional<SourceNodes>);
  CancellationToken cancellation_;
  std::chrono::steady_clock::time_point deadline_{};
  uint64_t started_ = 0;
  uint64_t lifetime_ = 0;
  std::vector<storage::VerifiedEcStageClock> samples_;
};
}  // namespace hf3fs::meta::server
