#pragma once

#include <optional>

#include "fbs/mgmtd/RoutingInfo.h"

namespace hf3fs::client {

// A fixed EC fragment has exactly one owner. The caller retains the routing
// snapshot while using this view and copies only the version or the address
// across an RPC. A consistent but offline owner is useful to the read planner.
struct EcStorageRoute {
  flat::ChainVersion version;
  flat::PublicTargetState state;
  const flat::NodeInfo &owner;

  static std::optional<EcStorageRoute> find(const flat::RoutingInfo &table,
                                            flat::ChainId chainId,
                                            flat::TargetId targetId,
                                            flat::NodeId nodeId) {
    const auto *chain = table.getChain(chainId);
    const auto *target = table.getTarget(targetId);
    const auto *node = table.getNode(nodeId);
    // A lookup verifies the map key, not the identity inside the record.
    if (!chain || chain->chainId != chainId || chain->chainVersion == flat::ChainVersion{} ||
        chain->targets.size() != 1 || chain->targets.front().targetId != targetId ||
        !target || target->targetId != targetId || target->chainId != chainId || target->nodeId != nodeId ||
        target->publicState != chain->targets.front().publicState || !node || node->app.nodeId != nodeId ||
        node->type != flat::NodeType::STORAGE)
      return std::nullopt;
    return EcStorageRoute{chain->chainVersion, target->publicState, *node};
  }

  bool serving() const {
    return state == flat::PublicTargetState::SERVING && owner.status == flat::NodeStatus::HEARTBEAT_CONNECTED;
  }

  std::optional<net::Address> address(net::Address::Type transport) const {
    if (!serving()) return std::nullopt;
    for (const auto &group : owner.app.serviceGroups) {
      if (!group.services.contains("StorageSerde")) continue;
      for (const auto &candidate : group.endpoints)
        if (candidate.type == transport) return candidate;
    }
    return std::nullopt;
  }
};

}  // namespace hf3fs::client
