#pragma once

#include "fbs/storage/EcRmwRpc.h"

namespace hf3fs::storage::client {

// Volatile observations never prove publication. Within one execution an
// accepted Submit cannot return to Receiving. A fresh install can reset the
// upload bitmap, so the count is bounded, not cumulative, while Receiving.
inline bool validEcRmwProgress(const EcRmwStatus &reply, size_t blocks, uint8_t minimumState) {
  if (minimumState < 1 || reply.state < minimumState || reply.state > 4 || blocks > kEcRmwMaxPatchBlocks ||
      reply.receivedBlocks > blocks)
    return false;
  // Revocation or expiry can finish an idle upload with a partial bitmap.
  if (reply.executionError) return reply.state == 4;
  return reply.state == 1 || reply.receivedBlocks == blocks;
}

}  // namespace hf3fs::storage::client
