#pragma once

#include <array>
#include <atomic>
#include <folly/CancellationToken.h>
#include <folly/executors/CPUThreadPoolExecutor.h>
#include <mutex>
#include <optional>
#include <unordered_map>
#include <vector>

#include "client/storage/StorageMessenger.h"
#include "common/utils/DynamicCoroutinesPool.h"
#include "common/utils/Semaphore.h"
#include "fbs/storage/EcIntegrity.h"
#include "storage/ec_helper/EcHelperClockSamples.h"
#include "storage/ec_repair/EcHelperAuthorization.h"
#include "storage/update/EcWorkerSession.h"

namespace hf3fs::storage {

// Independent helper admission/CPU/transport resources. Never wait for data
// admission or drain while occupying a disk worker or the control executor.
class EcHelperRuntime {
 public:
  static constexpr uint32_t kMaxAdmitted = 64;
  static Result<std::unique_ptr<EcHelperRuntime>> create(const net::Client::Config &config,
                                                         std::unique_ptr<EcHelperKey> key);
  ~EcHelperRuntime();
  void stopAndJoin();  // Call outside this executor and the network proc pool.
  DynamicCoroutinesPool *dispatchPool() const { return dispatchPool_.get(); }
  Result<Void> enterBlock(const std::string &planAndHop, uint16_t blockBit, uint8_t limit);
  void leaveBlock(const std::string &planAndHop, uint16_t blockBit) noexcept;
  // The successor watches its fixed active mask throughout one admission.
  // nullopt means a hint arrived early. An inert token keeps the ordinary
  // backoff after all selected targets have spent their one hint each.
  std::optional<folly::CancellationToken> watchPredecessor(const std::string &planAndHop,
                                                          uint32_t block,
                                                          uint8_t activeTargetMask);
  // Both subscriptions must still cover this target in the same window.
  // This is a scheduling hint only. No remote progress is cached here.
  bool adjacentPrefixWaiters(const std::string &planAndHop, uint32_t block, uint8_t targetBit);
  void notifySuccessor(const std::string &planAndHop, uint32_t block, uint8_t completedTargetMask);

  const std::unique_ptr<const EcHelperKey> key;
  EcHelperClockSamples clockSamples;
  Semaphore budget{kMaxAdmitted, kMaxAdmitted};
  std::shared_ptr<EcWorkerSessions> sessions = std::make_shared<EcWorkerSessions>();
  folly::CPUThreadPoolExecutor executor{2};
  client::StorageMessenger messenger;

 private:
  explicit EcHelperRuntime(const net::Client::Config &config, std::unique_ptr<EcHelperKey> value)
      : key(std::move(value)),
        messenger(config) {}
  std::atomic_flag stopped_{};
  DynamicCoroutinesPool::Config dispatchConfig_;
  std::unique_ptr<DynamicCoroutinesPool> dispatchPool_;
  std::mutex windowMutex_;
  struct Window {
    uint16_t blocks;
    // Indexed by successor. Its predecessor may leave and retry a different
    // subset while the successor is still waiting for the same prefix.
    std::array<uint8_t, kEcIntegrityMaxBlocks> notified{}, consumed{};
    struct Waiter {
      uint16_t bit;
      uint8_t targets;
      folly::CancellationSource timer;
    };
    // At most one entry per admitted block. An in-order window allocates none.
    std::vector<Waiter> waiters{};
  };
  std::unordered_map<std::string, Window> activeBlocks_;
};

}  // namespace hf3fs::storage
