#pragma once

#include "fbs/meta/EcV2Grants.h"
#include "meta/store/EcCatalog.h"

namespace hf3fs::meta::server {
// One transactional view for the lifecycle and the owner's recovery query.
// The caller checks file access or eligibility for owner recovery first.
// This read never issues grants and never infers a binding from a counter.
struct EcV2MutationObservation {
  EcOperationRecord record;
  EcObjectRecord object;
  EcV2Reservation reservation;
  std::optional<EcV2AllocationBindings> allocations;
  std::optional<EcV2DrainRecord> drain;
  std::optional<EcV2DrainProgress> progress;

  static CoTryTask<EcV2MutationObservation> read(kv::IReadWriteTransaction &,
                                                const EcObjectRef &,
                                                const Uuid &operation,
                                                const EcOwner &,
                                                const storage::EcScopeControlKey &);

 private:
  CoTryTask<Void> readBindings(kv::IReadWriteTransaction &);
  Result<Void> checkDrain(const std::optional<EcV2OperationBinding> &) const;
};
}  // namespace hf3fs::meta::server
