#pragma once

#include <utility>

#include "fbs/storage/EcHelperDirect.h"

namespace hf3fs::storage {

inline EcHelperDirectHopReq makeForwardedEcHelperDirectRequest(const EcHelperDirectHopReq &incoming,
                                                               EcHelperPacket &&packet,
                                                               EcHelperDirectStamp &&stamp) {
  // Keep the authenticated request metadata for later checks. Its original
  // accumulators may already have moved into the computed packet.
  const auto &[version, plan, helpers, reads, sourceRoutes, targetRoutes, delegation, activeTargetMask,
               incomingPacket, incomingPredecessor, deadline] = incoming;
  return {.version = version,
          .plan = plan,
          .helpers = helpers,
          .reads = reads,
          .sourceRouteVersions = sourceRoutes,
          .targetRouteVersions = targetRoutes,
          .delegation = delegation,
          .activeTargetMask = activeTargetMask,
          .packet = std::move(packet),
          .predecessor = std::move(stamp),
          .deadlineUnixMillis = deadline};
}

}  // namespace hf3fs::storage
