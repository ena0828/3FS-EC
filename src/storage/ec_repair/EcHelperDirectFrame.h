#pragma once

#include <optional>

#include "storage/ec_repair/EcHelperDirectAuthorization.h"

namespace hf3fs::storage {
class StorageOperator;

namespace ec_helper_direct_detail {
// One invocation owns a const request until every child has joined. Only its
// operator and the synchronous checked entry points may bind this view. Never
// cache it by plan, source or block: a retry has to authenticate a new frame.
class DirectFrame final {
  friend class ::hf3fs::storage::StorageOperator;
  friend Result<EcHelperDirectStamp> stamp(const EcHelperKey &, const EcRepairPlan &, const EcHelperDirectHopReq &,
                                            const EcHelperPacket &, uint64_t);
  friend Result<EcHelperDirectHopResult> finish(const EcHelperKey &, const EcRepairPlan &, const EcHelperDirectHopReq &,
                                                const EcHelperPacket &, std::array<EcStageStateV2, 2>, uint64_t);

  DirectFrame(const EcHelperKey &key, const EcRepairPlan &plan, const EcHelperDirectHopReq &request)
      : key_(key), plan_(plan), request_(request) {}
  DirectFrame(const DirectFrame &) = delete;
  DirectFrame &operator=(const DirectFrame &) = delete;

  Result<Void> authenticate(uint64_t now);
  Result<Void> current(uint64_t now) const;
  Result<EcHelperDirectStamp> forward(const EcHelperPacket &computed, uint64_t now) const;
  Result<EcHelperDirectHopResult> complete(const EcHelperPacket &computed,
                                           std::array<EcStageStateV2, 2> states,
                                           uint64_t now) const;
  Result<Void> verifyResult(const EcHelperDirectHopResult &result, uint64_t now) const;

  const EcHelperKey &key_;
  const EcRepairPlan &plan_;
  const EcHelperDirectHopReq &request_;
  std::optional<EcSha256> context_;
};
}  // namespace ec_helper_direct_detail
}  // namespace hf3fs::storage
