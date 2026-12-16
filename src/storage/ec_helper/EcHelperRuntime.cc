#include "EcHelperRuntime.h"

#include <algorithm>
#include <bit>

#include "common/utils/LogCommands.h"

namespace hf3fs::storage {

Result<std::unique_ptr<EcHelperRuntime>> EcHelperRuntime::create(const net::Client::Config &config,
                                                                 std::unique_ptr<EcHelperKey> key) {
  if (!key) return makeError(StatusCode::kInvalidConfig, "helper key is missing");
  auto result = std::unique_ptr<EcHelperRuntime>(new EcHelperRuntime(config, std::move(key)));
  RETURN_ON_ERROR(result->messenger.start("EcHelper"));
  // Each admitted RPC can await a child on this very server. Leave room
  // for one child per parent to reach the nonblocking admission check.
  // Clock probes, storage I/O and revocation never use these frames.
  auto &dispatch = result->dispatchConfig_;
  dispatch.set_threads_num(2);
  dispatch.set_coroutines_num(2 * kMaxAdmitted);
  dispatch.set_queue_size(4096);  // default Processor::max_processing_requests_num
  result->dispatchPool_ = std::make_unique<DynamicCoroutinesPool>(dispatch, "EcHelperRpc");
  RETURN_ON_ERROR(result->dispatchPool_->start());
  return result;
}
EcHelperRuntime::~EcHelperRuntime() { stopAndJoin(); }
void EcHelperRuntime::stopAndJoin() {
  if (stopped_.test_and_set()) return;
  sessions->closeAndWait();
  if (dispatchPool_) {
    LOG_COMMAND(INFO, "Stop helper RPC dispatch", dispatchPool_->stopAndJoin());
  }
  executor.join();
  messenger.stopAndJoin();
}
Result<Void> EcHelperRuntime::enterBlock(const std::string &key, uint16_t bit, uint8_t limit) {
  if (key.size() != 33 || std::popcount(bit) != 1 || limit == 0 || limit > 4) return makeError(StatusCode::kInvalidArg);
  std::lock_guard lock(windowMutex_);
  auto it = activeBlocks_.find(key);
  if (it != activeBlocks_.end() && ((it->second.blocks & bit) || std::popcount(it->second.blocks) >= limit)) {
    return makeError(StorageClientCode::kResourceBusy, "helper plan window or duplicate block is still active");
  }
  // Global runtime admission allows at most 64 live entries. Never wait for
  // admission here. Direct delivery's bounded prefix waits yield the executor
  // outside this mutex; they never occupy a disk-worker resource.
  if (it == activeBlocks_.end()) {
    if (activeBlocks_.size() >= kMaxAdmitted) return makeError(StorageClientCode::kResourceBusy);
    activeBlocks_.emplace(key, Window{bit});
  } else
    it->second.blocks |= bit;
  return Void{};
}
void EcHelperRuntime::leaveBlock(const std::string &key, uint16_t bit) noexcept {
  std::lock_guard lock(windowMutex_);
  auto it = activeBlocks_.find(key);
  if (it == activeBlocks_.end() || !(it->second.blocks & bit)) std::terminate();
  auto &window = it->second;
  std::erase_if(window.waiters, [bit](const auto &waiter) { return waiter.bit == bit; });
  const auto block = std::countr_zero(bit);
  window.notified[block] = window.consumed[block] = 0;
  window.blocks &= ~bit;
  if (!window.blocks) activeBlocks_.erase(it);
}

std::optional<folly::CancellationToken> EcHelperRuntime::watchPredecessor(const std::string &key,
                                                                       uint32_t block,
                                                                       uint8_t activeTargetMask) {
  if (!block || block >= kEcIntegrityMaxBlocks || !activeTargetMask || activeTargetMask > 3)
    return folly::CancellationToken{};
  std::lock_guard lock(windowMutex_);
  const auto bit = uint16_t(1u << block);
  auto found = activeBlocks_.find(key);
  if (found == activeBlocks_.end() || !(found->second.blocks & bit)) return folly::CancellationToken{};
  auto &window = found->second;
  const auto remaining = uint8_t(activeTargetMask & ~window.consumed[block]);
  if (!remaining) return folly::CancellationToken{};
  if (window.notified[block] & remaining) {
    // Coalesce all notices that beat this subscription into one recheck.
    window.consumed[block] |= window.notified[block] & remaining;
    return std::nullopt;
  }
  auto it = std::find_if(window.waiters.begin(), window.waiters.end(), [bit](const auto &w) { return w.bit == bit; });
  if (it != window.waiters.end()) return it->timer.getToken();
  return window.waiters.emplace_back(Window::Waiter{bit, remaining, {}}).timer.getToken();
}

bool EcHelperRuntime::adjacentPrefixWaiters(const std::string &key, uint32_t block, uint8_t targetBit) {
  if (block < 2 || block >= kEcIntegrityMaxBlocks || (targetBit != 1 && targetBit != 2)) return false;
  std::lock_guard lock(windowMutex_);
  const auto found = activeBlocks_.find(key);
  if (found == activeBlocks_.end()) return false;
  const auto pair = uint16_t(3u << (block - 1));
  uint16_t watching = 0;
  for (const auto &waiter : found->second.waiters) {
    if (waiter.targets & targetBit) watching |= waiter.bit;
  }
  return (watching & pair) == pair;
}

void EcHelperRuntime::notifySuccessor(const std::string &key, uint32_t block, uint8_t completedTargetMask) {
  if (block >= kEcIntegrityMaxBlocks - 1 || !completedTargetMask || completedTargetMask > 3) return;
  std::optional<folly::CancellationSource> wake;
  {
    std::lock_guard lock(windowMutex_);
    auto found = activeBlocks_.find(key);
    if (found == activeBlocks_.end() || !(found->second.blocks & uint16_t(1u << block))) return;
    auto &window = found->second;
    const auto next = block + 1;
    const auto bit = uint16_t(1u << next);
    if (!(window.blocks & bit)) return;
    const auto fresh = uint8_t(completedTargetMask & ~window.notified[next]);
    if (!fresh) return;
    window.notified[next] |= fresh;
    auto it = std::find_if(window.waiters.begin(), window.waiters.end(), [bit](const auto &w) { return w.bit == bit; });
    if (it != window.waiters.end() && (it->targets & fresh)) {
      window.consumed[next] |= it->targets & fresh;
      wake.emplace(std::move(it->timer));
      window.waiters.erase(it);
    }
  }
  // Cancellation here wakes only a timer. Its callback may resume the
  // observer inline; the observer must be free to reacquire the window lock.
  if (wake) wake->requestCancellation();
}

}  // namespace hf3fs::storage
