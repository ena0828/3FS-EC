#pragma once

#include <atomic>
#include <folly/CancellationToken.h>
#include <folly/executors/CPUThreadPoolExecutor.h>
#include <mutex>
#include <optional>
#include <unordered_map>
#include <vector>

#include "client/storage/StorageMessenger.h"
#include "common/utils/Semaphore.h"
#include "storage/ec_helper/EcHelperClockSamples.h"
#include "storage/ec_repair/EcHelperAuthorization.h"
#include "storage/update/EcWorkerSession.h"

namespace hf3fs::storage {

// Independent helper admission/CPU/transport resources. Never wait for data
// admission or drain while occupying a disk worker or the control executor.
class EcHelperRuntime {
 public:
  static Result<std::unique_ptr<EcHelperRuntime>> create(const net::Client::Config &config,
                                                         std::unique_ptr<EcHelperKey> key);
  ~EcHelperRuntime();
  void stopAndJoin();  // Call outside this executor and the network proc pool.
  Result<Void> enterBlock(const std::string &planAndHop, uint16_t blockBit, uint8_t limit);
  void leaveBlock(const std::string &planAndHop, uint16_t blockBit) noexcept;
  // An empty optional means the hint arrived before this wait. An empty
  // token keeps the ordinary backoff after the single hint has been spent.
  std::optional<folly::CancellationToken> watchPredecessor(const std::string &planAndHop, uint32_t block);
  void notifySuccessor(const std::string &planAndHop, uint32_t block);

  const std::unique_ptr<const EcHelperKey> key;
  EcHelperClockSamples clockSamples;
  Semaphore budget{64, 64};
  std::shared_ptr<EcWorkerSessions> sessions = std::make_shared<EcWorkerSessions>();
  folly::CPUThreadPoolExecutor executor{2};
  client::StorageMessenger messenger;

 private:
  explicit EcHelperRuntime(const net::Client::Config &config, std::unique_ptr<EcHelperKey> value)
      : key(std::move(value)),
        messenger(config) {}
  std::atomic_flag stopped_{};
  std::mutex windowMutex_;
  struct Window {
    uint16_t blocks;
    uint16_t notified = 0, consumed = 0;
    struct Waiter {
      uint16_t bit;
      folly::CancellationSource timer;
    };
    // At most one entry per admitted block. An in-order window allocates none.
    std::vector<Waiter> waiters{};
  };
  std::unordered_map<std::string, Window> activeBlocks_;
};

}  // namespace hf3fs::storage
