#pragma once

#include "storage/service/StorageOperator.h"

namespace hf3fs::storage {
class StorageEcStageAuthorizationTestAccess {
 public:
  static void clock(StorageOperator &op, std::function<uint64_t()> now) { op.ecAuthorizationNow_ = std::move(now); }
  static Semaphore &fragmentBudget(StorageOperator &op) { return op.ecFragmentSemaphore_; }
  static UpdateWorker &worker(StorageOperator &op) { return op.updateWorker_; }
  static bool onUpdateWorker(StorageOperator &op) { return op.updateWorker_.isCurrentWorkerThread(); }
  static size_t queued(StorageOperator &op, size_t disk) {
    return op.updateWorker_.queueVec_.at(disk)->size();
  }
};
}  // namespace hf3fs::storage
