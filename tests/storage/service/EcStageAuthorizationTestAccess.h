#pragma once

#include "storage/service/StorageOperator.h"

namespace hf3fs::storage {
class StorageEcStageAuthorizationTestAccess {
 public:
  static void clock(StorageOperator &op, std::function<uint64_t()> now) { op.ecAuthorizationNow_ = std::move(now); }
  static Semaphore &fragmentBudget(StorageOperator &op) { return op.ecFragmentSemaphore_; }
};
}  // namespace hf3fs::storage
