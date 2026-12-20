#pragma once

#include "storage/service/StorageOperator.h"

namespace hf3fs::storage {
class StorageEcStageAuthorizationTestAccess {
 public:
  static void clock(StorageOperator &op, std::function<uint64_t()> now) {
    auto tick = std::make_shared<std::atomic<uint64_t>>(0);
    op.ecHelperQueueClock_ = tick;
    op.ecAuthorizationNow_ = [tick, now = std::move(now)] {
      const auto sample = now();
      tick->store(sample, std::memory_order_relaxed);
      return sample;
    };
  }
  static Semaphore &fragmentBudget(StorageOperator &op) { return op.ecFragmentSemaphore_; }
  // Test setup only: callers must have joined every request before replacing
  // the runtime. Production owns one runtime through stopAndJoin.
  static void receiverRuntime(StorageOperator &op, std::shared_ptr<EcReadAuthorizationRuntime> runtime) {
    if (op.ecReadAuthorization_) op.ecReadAuthorization_->stop();
    op.ecReadAuthorization_ = std::move(runtime);
  }
  static UpdateWorker &worker(StorageOperator &op) { return op.updateWorker_; }
  static bool onUpdateWorker(StorageOperator &op) { return op.updateWorker_.isCurrentWorkerThread(); }
  static size_t queued(StorageOperator &op, size_t disk) {
    return op.updateWorker_.queueVec_.at(disk)->size();
  }
};
}  // namespace hf3fs::storage
