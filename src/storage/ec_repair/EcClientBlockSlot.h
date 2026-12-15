#pragma once

#include <mutex>
#include <string_view>

#include "EcRepairPlan.h"

namespace hf3fs::storage::ec_client_detail {

// One in-process block. The caller initializes it under mutex before issuing
// reads. Only the worker observing all ten contributions may hand it off.
struct BlockSlot {
  std::mutex mutex;
  Result<EcRepairBlock> block = makeError(StorageClientCode::kNotInitialized);

  // Synchronous: the worker owns the immutable source bytes throughout.
  // Returns the contribution count at commit, never a reusable verification.
  Result<uint8_t> accumulate(const EcRepairPlan &plan,
                             uint32_t index,
                             uint8_t position,
                             std::string_view bytes);
};

}  // namespace hf3fs::storage::ec_client_detail
