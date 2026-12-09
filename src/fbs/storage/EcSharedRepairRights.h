#pragma once

#include "fbs/storage/EcAuthorizationV2.h"

namespace hf3fs::storage {
inline constexpr uint16_t kEcSharedRepairTargetRights =
    uint16_t(EcGrantRightV2::Begin) | uint16_t(EcGrantRightV2::Append) | uint16_t(EcGrantRightV2::Query) |
    uint16_t(EcGrantRightV2::Reconcile) | uint16_t(EcGrantRightV2::Seal);
}  // namespace hf3fs::storage
