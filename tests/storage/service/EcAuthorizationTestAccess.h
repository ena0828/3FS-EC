#pragma once

#include "storage/service/StorageOperator.h"

namespace hf3fs::storage {
// Local clock injection for tests of admission, worker, and completion checks.
class StorageEcAuthorizationTestAccess {
 public:
  static void clock(StorageOperator &op, std::function<uint64_t()> now) { op.ecAuthorizationNow_ = std::move(now); }
};
}  // namespace hf3fs::storage
