#pragma once

#include <limits>

#include "fbs/meta/Ec.h"

namespace hf3fs::meta::server::ec_manifest_ref {
// One reference per installed manifest until that historical revision retires.
// The transaction owner separately checks publication authority, pin state,
// exact physical bindings, and the independent tree/execution/GC holds.
inline Result<Void> retainShared(EcFragmentRefRecord &record, const EcFragment &fragment) {
  if (record.version != kEcCatalogVersion || record.fragment != fragment || !record.owner.is_nil() ||
      record.gcCandidate || !record.references || record.references == std::numeric_limits<uint64_t>::max())
    return makeError(StatusCode::kTokenStale, "cannot retain this historical fragment");
  ++record.references;
  return Void{};
}

inline Result<Void> release(EcFragmentRefRecord &record, const EcFragment &fragment) {
  if (record.version != kEcCatalogVersion || record.fragment != fragment || !record.owner.is_nil() ||
      record.gcCandidate || !record.references)
    return makeError(StatusCode::kDataCorruption, "inconsistent historical fragment reference");
  --record.references;
  record.gcCandidate = record.references == 0;
  return Void{};
}
}  // namespace hf3fs::meta::server::ec_manifest_ref
