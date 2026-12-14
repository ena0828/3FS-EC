#pragma once

#include "fbs/storage/EcStageResultV2.h"

namespace hf3fs::storage {
// Use one tracker per allocation, after validating the response identity.
// An intent, a completed block and a terminal transition each advance the
// durable revision. Reopening may change needsReconcile without changing it.
struct EcStageProgress {
  static bool confirmedEmpty(const EcStageStateV2 &s) {
    return s.state == 1 && s.revision == 1 && !s.prefixBytes && !s.pendingBlock && !s.needsReconcile;
  }

  uint64_t revision = 0;
  uint32_t prefix = 0;
  uint8_t state = 0;
  bool pending = false;

  // A validated prefix ends at a block boundary or at the exact fragment
  // length. Count a completed short final block even before Seal succeeds.
  uint32_t nextBlock() const {
    return prefix / kEcIntegrityBlockBytes + (prefix % kEcIntegrityBlockBytes != 0);
  }

  // A repeated Begin must attest to exactly the reconciled writer state.
  // An intervening revision needs another barrier, even if no bytes changed.
  bool confirms(const EcStageStateV2 &next) const {
    return revision != 0 && !next.needsReconcile && sameProgress(next);
  }

  bool observe(const EcStageStateV2 &next) {
    if (next.revision < revision || next.prefixBytes < prefix) return false;
    if (next.revision == revision) return sameProgress(next);
    if (revision && state != 1) return false;
    if (pending && next.state == 1 && !next.pendingBlock && next.prefixBytes == prefix) return false;
    *this = {next.revision, next.prefixBytes, next.state, next.pendingBlock};
    return true;
  }

 private:
  bool sameProgress(const EcStageStateV2 &next) const {
    return next.revision == revision && next.prefixBytes == prefix && next.state == state &&
           next.pendingBlock == pending;
  }
};
}  // namespace hf3fs::storage
