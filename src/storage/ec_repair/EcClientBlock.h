#pragma once

#include "EcRepairPlan.h"

namespace hf3fs::storage {

// Local client accumulators may traverse plan positions cyclically. Forwarded
// helper packets must use EcRepairBlockCore::advance and its canonical prefix.
Result<EcRepairBlock> advanceClientBlock(const EcRepairPlan &plan,
                                        uint8_t firstSource,
                                        uint8_t step,
                                        EcRepairBlock incoming,
                                        std::string_view localBlock);

}  // namespace hf3fs::storage
