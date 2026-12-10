#pragma once

#include <utility>

#include "fbs/storage/EcHelperDirect.h"

namespace hf3fs::storage {

inline EcHelperDirectHopReq makeForwardedEcHelperDirectRequest(const EcHelperDirectHopReq &incoming,
                                                               EcHelperPacket &&packet,
                                                               EcHelperDirectStamp &&stamp) {
  // A new wire member must be accounted for here. Keep the incoming packet
  // available for checks after forwarding without copying its accumulators.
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
