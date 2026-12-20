#pragma once

#include <optional>

#include "storage/ec_repair/EcHelperDirectAuthorization.h"

namespace hf3fs::storage {
class StorageOperator;

namespace ec_helper_direct_detail {
// One invocation owns the request until every child has joined. After the
// last authenticate(), only the operator may consume its private packet
// outputs. All subsequent checks use immutable request metadata and the
// computed packet or result. A retry must authenticate a new frame.
class DirectFrame final {
  friend class ::hf3fs::storage::StorageOperator;
  friend Result<EcHelperDirectStamp> stamp(const EcHelperKey &, const EcRepairPlan &, const EcHelperDirectHopReq &,
                                            const EcHelperPacket &, EcGrantTime);
  friend Result<EcHelperDirectHopResult> finish(const EcHelperKey &, const EcRepairPlan &, const EcHelperDirectHopReq &,
                                                const EcHelperPacket &, std::array<EcStageStateV2, 2>, EcGrantTime);

  DirectFrame(const EcHelperKey &key, const EcRepairPlan &plan, const EcHelperDirectHopReq &request)
      : key_(key), plan_(plan), request_(request), requestCheck_(validateEcHelperDirectRequest(plan, request)) {}
  DirectFrame(const DirectFrame &) = delete;
  DirectFrame &operator=(const DirectFrame &) = delete;

  const Result<Void> &requestCheck() const { return requestCheck_; }
  Result<Void> authenticate(EcGrantTime time);
  Result<Void> current(EcGrantTime time) const;
  Result<EcHelperDirectStamp> forward(const EcHelperPacket &computed, EcGrantTime time) const;
  Result<EcHelperDirectHopResult> complete(const EcHelperPacket &computed,
                                           std::array<EcStageStateV2, 2> states,
                                           EcGrantTime time) const;
  Result<Void> verifyResult(const EcHelperDirectHopResult &result, EcGrantTime time) const;

  const EcHelperKey &key_;
  const EcRepairPlan &plan_;
  const EcHelperDirectHopReq &request_;
  // The frame's owner keeps the same input intact through authentication.
  // This receipt covers structure and commitments only, never a live grant.
  const Result<Void> requestCheck_;
  std::optional<EcSha256> context_;
};
}  // namespace ec_helper_direct_detail
}  // namespace hf3fs::storage
