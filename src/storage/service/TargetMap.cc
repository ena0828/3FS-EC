#include "storage/service/TargetMap.h"

#include <algorithm>

#include "common/monitor/Recorder.h"
#include "common/utils/RobinHood.h"
#include "fbs/mgmtd/MgmtdTypes.h"

namespace hf3fs::storage {
namespace {

monitor::OperationRecorder updateRoutingRecorder{"storage.update_routing"};

enum class RecoveryRole { Candidate, Leader, Replicated, Receiver, Standby, Invalid };

// Use both views of the chain. A shutdown can mark more than one
// LASTSRV, but only one serving head may commit a prefix on its own.
RecoveryRole recoveryRole(const Target &local, const flat::RoutingInfo &routing) {
  using PS = flat::PublicTargetState;
  using Role = RecoveryRole;
  const auto *chain = routing.getChain(local.chainId);
  if (!chain || chain->targets.empty() || chain->chainId != local.vChainId.chainId ||
      chain->chainVersion != local.vChainId.chainVer)
    return Role::Invalid;

  robin_hood::unordered_set<TargetId> members;
  size_t serving = 0;
  size_t candidates = 0;
  for (const auto &member : chain->targets) {
    const auto *info = routing.getTarget(member.targetId);
    if (!info || info->targetId != member.targetId || info->chainId != chain->chainId ||
        info->publicState != member.publicState || !members.insert(member.targetId).second)
      return Role::Invalid;
    const auto index = members.size() - 1;
    switch (member.publicState) {
      case PS::SERVING:
        if (index != serving) return Role::Invalid;
        ++serving;
        break;
      case PS::LASTSRV:
        if (index != candidates) return Role::Invalid;
        ++candidates;
        break;
      case PS::SYNCING:
        if (!serving || index != serving) return Role::Invalid;
        break;
      case PS::WAITING:
      case PS::OFFLINE:
        break;
      default:
        return Role::Invalid;
    }
  }
  if (!members.contains(local.targetId)) return Role::Invalid;
  switch (local.publicState) {
    case PS::LASTSRV:
      return Role::Candidate;
    case PS::SERVING:
      return serving == 1 ? Role::Leader : Role::Replicated;
    case PS::SYNCING:
      return Role::Receiver;
    case PS::WAITING:
    case PS::OFFLINE:
      return Role::Standby;
    default:
      return Role::Invalid;
  }
}

}  // namespace

Result<net::Address> Target::getSuccessorAddr() const {
  if (UNLIKELY(!successor.has_value())) {
    return makeError(StorageCode::kNoSuccessorTarget);
  }
  auto &serviceGroups = successor->nodeInfo.app.serviceGroups;
  if (UNLIKELY(serviceGroups.empty())) {
    auto msg = fmt::format("target {} successor service groups is empty", *this);
    XLOG(ERR, msg);
    return makeError(StorageCode::kNoSuccessorAddr, std::move(msg));
  }
  auto &endpoints = serviceGroups.front().endpoints;
  if (UNLIKELY(endpoints.empty())) {
    auto msg = fmt::format("target {} successor service endpoints is empty", *this);
    XLOG(ERR, msg);
    return makeError(StorageCode::kNoSuccessorAddr, std::move(msg));
  }
  return endpoints.front();
}

Result<TargetId> TargetMap::getTargetId(ChainId chainId) const {
  auto chainToTargetIt = chainToTarget_.find(chainId);
  if (UNLIKELY(chainToTargetIt == chainToTarget_.end())) {
    auto msg = fmt::format("chain {} not found", chainId);
    XLOG(ERR, msg);
    return makeError(StorageClientCode::kRoutingError, std::move(msg));
  }
  return chainToTargetIt->second;
}

Result<const Target *> TargetMap::getTarget(TargetId targetId) const {
  auto targetsIt = targets_.find(targetId);
  if (UNLIKELY(targetsIt == targets_.end())) {
    auto msg = fmt::format("target {} not found", targetId);
    XLOG(ERR, msg);
    return makeError(StorageClientCode::kRoutingError, std::move(msg));
  }
  return &targetsIt->second;
}

Result<const Target *> TargetMap::getByChainId(VersionedChainId vChainId, bool allowOutdatedChainVer) const {
  CHECK_RESULT(targetId, getTargetId(vChainId.chainId));
  CHECK_RESULT(target, getTarget(targetId));
  if (target->ecOnly && (target->chainMemberCount != 1 || target->chainId != vChainId.chainId)) {
    return makeError(StorageClientCode::kRoutingError, "EC target requires its fixed chain and exactly one member");
  }
  if (target->vChainId != vChainId && !allowOutdatedChainVer) {
    auto msg = fmt::format("chain {} version mismatch request {} != local {}",
                           vChainId.chainId,
                           vChainId.chainVer,
                           target->vChainId.chainVer);
    XLOG(ERR, msg);
    return makeError(StorageClientCode::kRoutingVersionMismatch, std::move(msg));
  }
  const bool replica = target->useChunkEngine && !target->ecOnly;
  const auto recovery = pendingResets_.find(targetId);
  const bool withheld = recovery != pendingResets_.end() && recovery->second.next != Next::Receiving &&
                        recovery->second.next != Next::Synced;
  if (target->localState == flat::LocalTargetState::OFFLINE || withheld ||
      (replica && target->publicState != flat::PublicTargetState::SERVING &&
       target->publicState != flat::PublicTargetState::SYNCING)) {
    auto msg = fmt::format("chain {} target {} is offline", vChainId.chainId, target->targetId);
    XLOG(ERR, msg);
    return makeError(StorageCode::kTargetOffline, std::move(msg));
  }
  if (target->storageTarget == nullptr) {
    auto msg = fmt::format("chain {} target {} is offline", vChainId.chainId, target->targetId);
    XLOG(CRITICAL, msg);
    return makeError(StorageCode::kTargetOffline, std::move(msg));
  }
  return target;
}

bool TargetMap::prefixInUse(ChainId chain, TargetId except, bool useChunkEngine) const {
  if (chain == ChainId{}) return false;
  for (const auto &[id, existing] : targets_) {
    if (id == except || !(existing.useChunkEngine || useChunkEngine)) continue;
    const auto chainId = existing.storageTarget ? existing.storageTarget->chainId() : existing.chainId;
    if (chain == chainId) return true;
  }
  return false;
}

Result<Void> TargetMap::addStorageTarget(const std::shared_ptr<StorageTarget> &storageTarget) {
  auto targetId = storageTarget->targetId();
  if (!targets_.empty() && targets_.begin()->second.ecOnly != storageTarget->ecOnly())
    return makeError(StorageCode::kTargetStateInvalid, "EC and legacy targets cannot share a target map");
  if (prefixInUse(storageTarget->chainId(), targetId, storageTarget->useChunkEngine()))
    return makeError(StorageCode::kTargetStateInvalid, "chain prefix is already owned by another physical target");
  Target target;
  target.storageTarget = storageTarget;
  target.targetId = targetId;
  target.chainId = storageTarget->chainId();
  target.path = storageTarget->path();
  target.localState = flat::LocalTargetState::ONLINE;
  target.diskIndex = storageTarget->diskIndex();
  target.useChunkEngine = storageTarget->useChunkEngine();
  target.ecOnly = storageTarget->ecOnly();
  if (storageTarget->retiringReplica_) {
    target.offlineUponUserRequest = true;
    target.localState = flat::LocalTargetState::OFFLINE;
    target.weakStorageTarget = storageTarget->aliveWeakPtr();
    target.storageTarget.reset();
  }
  auto [it, succ] = targets_.emplace(targetId, target);
  if (UNLIKELY(!succ)) {
    if (it->second.ecOnly != target.ecOnly ||
        (target.ecOnly && (it->second.chainId != target.chainId || it->second.path != target.path))) {
      return makeError(StorageCode::kTargetStateInvalid, "physical target mode or EC identity cannot change");
    }
    if (it->second.localState == flat::LocalTargetState::OFFLINE) {
      const auto &old = it->second;
      if (old.useChunkEngine && !old.ecOnly) {
        if (old.unrecoverableOffline() || old.storageTarget || !old.weakStorageTarget.expired() ||
            !target.useChunkEngine || old.chainId != target.chainId || old.diskIndex != target.diskIndex ||
            old.path != target.path)
          return makeError(StorageCode::kTargetStateInvalid, "offline replica is still in use or its identity changed");
        if (recoveryPending(targetId)) {
          storageTarget->pausePrepares();
          target.localState = flat::LocalTargetState::OFFLINE;
        }
      }
      it->second = std::move(target);
      return Void{};
    }
    auto msg = fmt::format("target {} already exists", targetId);
    XLOG(ERR, msg);
    return makeError(StorageCode::kTargetStateInvalid, std::move(msg));
  }
  return Void{};
}

Result<Target *> TargetMap::getMutableTarget(TargetId targetId) {
  auto targetsIt = targets_.find(targetId);
  if (UNLIKELY(targetsIt == targets_.end())) {
    auto msg = fmt::format("target {} not found", targetId);
    return makeError(StorageClientCode::kRoutingError, std::move(msg));
  }
  return &targetsIt->second;
}

Result<Void> TargetMap::syncReceiveDone(VersionedChainId chainId) {
  CHECK_RESULT(constTarget, getByChainId(chainId, false));
  if (constTarget->ecOnly) {
    return makeError(StatusCode::kInvalidArg, "CRAQ sync completion is forbidden on an EC target");
  }
  if (constTarget->useChunkEngine && constTarget->publicState != flat::PublicTargetState::SYNCING)
    return makeError(StorageCode::kTargetStateInvalid, "sync completion requires a syncing replica");
  auto targetId = constTarget->targetId;
  CHECK_RESULT(target, getMutableTarget(targetId));
  if (target->useChunkEngine) {
    auto it = pendingResets_.find(targetId);
    if (it == pendingResets_.end() || it->second.version != chainId)
      return makeError(StorageCode::kTargetStateInvalid, "no matching recovery sync");
    if (it->second.next == Next::Synced) return Void{};
    RETURN_ON_ERROR(target->storageTarget->finishRecoverySync(chainId.chainVer));
    it->second.next = Next::Synced;
  }
  XLOGF(WARNING,
        "chain {} target {} sync receive done {} -> UPTODATE",
        chainId,
        targetId,
        magic_enum::enum_name(target->localState));
  target->localState = flat::LocalTargetState::UPTODATE;
  return Void{};
}

bool TargetMap::needsRecoveryRetry() const {
  for (const auto &[id, pending] : pendingResets_) {
    const auto &target = targets_.at(id);
    if (target.storageTarget && target.localState == flat::LocalTargetState::OFFLINE &&
        (pending.next == Next::RetryGrant || pending.next == Next::AwaitSync || pending.next == Next::ElectionResult))
      return true;
  }
  return false;
}

void TargetMap::cancelRecovery(Target &target) {
  pendingResets_.erase(target.targetId);
  if (target.useChunkEngine && !target.ecOnly && target.storageTarget) {
    target.storageTarget->pausePrepares();
    // A previous map update may have bound this shared target before
    // failing on a different chain. Preserve the actual disk owner.
    target.chainId = target.storageTarget->chainId();
    target.weakStorageTarget = target.storageTarget->aliveWeakPtr();
    target.storageTarget.reset();
  }
}

void TargetMap::recoverLastReplica(Target &target, const flat::RoutingInfo &routing) {
  using LS = flat::LocalTargetState;
  using PS = flat::PublicTargetState;
  using Role = RecoveryRole;
  const auto id = target.targetId;
  const auto it = pendingResets_.find(id);
  if (it == pendingResets_.end() && (target.publicState == PS::SERVING || target.publicState == PS::INVALID)) return;

  const auto version = target.vChainId;
  const auto role = recoveryRole(target, routing);
  const auto *prior = it == pendingResets_.end() ? nullptr : &it->second;
  const bool same = prior && version == prior->version;
  const bool newer = prior && version.chainId == prior->version.chainId && version.chainVer > prior->version.chainVer;
  auto &store = target.storageTarget;
  auto withhold = [&](Next next) {
    if (store) store->pausePrepares();
    const auto observed = !prior || newer ? version : prior->version;
    if (!prior || prior->next != next)
      XLOGF(WARNING, "replica {} withheld at {}, awaiting {}", id, version, magic_enum::enum_name(next));
    pendingResets_[id] = PendingReset{observed, next};
    target.localState = LS::OFFLINE;
    target.isHead = target.isTail = false;
    target.successor.reset();
  };

  // A wrapper reload still shares the same engine and cannot repair a
  // log mismatch or settle an ambiguous storage error.
  if (prior && prior->next == Next::Reopen) return withhold(Next::Reopen);
  if (same && (prior->next == Next::Receiving || prior->next == Next::Synced) && role == Role::Receiver && store)
    return;
  if (newer && prior->next == Next::Synced && store && (role == Role::Replicated || role == Role::Leader)) {
    store->resumePrepares(version.chainVer);
    pendingResets_.erase(id);
    return;
  }

  if (role == Role::Candidate && (!prior || newer || (same && prior->next == Next::ElectionResult))) {
    // Record the nomination even if the retired wrapper is still draining.
    pendingResets_[id] = PendingReset{version, Next::ElectionResult};
    if (store) {
      store->pausePrepares();
      target.localState = LS::ONLINE;
    }
    return;
  }

  const bool rejoin = !prior || newer || (same && prior->next == Next::AwaitSync);
  if (role == Role::Standby && rejoin) {
    // Stay eligible for a nomination or synchronization. A direct
    // promotion which skipped both observations cannot publish data.
    pendingResets_[id] = PendingReset{version, Next::AwaitSync};
    if (store) {
      store->pausePrepares();
      target.localState = LS::ONLINE;
    }
    return;
  }

  const bool granted = (newer && prior->next == Next::ElectionResult) || (same && prior->next == Next::RetryGrant);
  const bool commit = role == Role::Leader && granted;
  if (!commit && !(role == Role::Receiver && rejoin)) return withhold(Next::NewElection);
  const auto retry = commit ? Next::RetryGrant : Next::AwaitSync;
  if (!store || !store->pausePrepares()) return withhold(retry);
  // Never hold the admission lock during storage I/O. The Rust owner
  // remains live until a prepared job commits or abandons its update.
  const auto grant = commit ? std::optional{version.chainVer} : std::nullopt;
  auto ready = ChunkEngine::recoverPrefix(*store->engine_, target.chainId, grant);
  if (!ready) {
    XLOGF(ERR, "target {} requires engine recovery: {}", id, ready.error());
    return withhold(Next::Reopen);
  }
  if (*ready == chunk_engine::RawPrefixRecovery::Busy) return withhold(retry);
  // An old log identifies the chunk but cannot distinguish Put from Remove.
  // A new predecessor may reconcile it. A timed retry cannot decide it.
  if (*ready != chunk_engine::RawPrefixRecovery::Ready) return withhold(Next::NewElection);
  store->resumePrepares(version.chainVer, !commit);
  if (commit) {
    pendingResets_.erase(id);
    target.localState = LS::UPTODATE;
  } else {
    pendingResets_[id] = PendingReset{version, Next::Receiving};
    target.localState = LS::ONLINE;
  }
}

Result<Void> TargetMap::updateRouting(std::shared_ptr<hf3fs::client::RoutingInfo> r,
                                      RoutingMode mode,
                                      const PendingCreates &creating) {
  const bool log = mode == RoutingMode::Apply;
  auto recordGuard = updateRoutingRecorder.record();

  if (UNLIKELY(r == nullptr)) {
    XLOGF(ERR, "routing info is empty");
    return makeError(StorageClientCode::kRoutingError, "routing info is empty");
  }
  auto &routingInfo = r->raw();
  if (routingInfoVersion_ > routingInfo->routingInfoVersion) {
    auto msg = fmt::format("routing info expired! {} > {}", routingInfoVersion_, routingInfo->routingInfoVersion);
    XLOG(ERR, msg);
    return makeError(StorageClientCode::kRoutingError, std::move(msg));
  }
  XLOGF(INFO, "routing info updated, {} -> {}", routingInfoVersion_, routingInfo->routingInfoVersion);

  // 1. reset current state.
  routingInfoVersion_ = routingInfo->routingInfoVersion;
  chainToTarget_.clear();
  syncingChains_.clear();
  robin_hood::unordered_set<TargetId> headTargets;
  robin_hood::unordered_set<TargetId> tailTargets;
  robin_hood::unordered_set<TargetId> lastSrvTargets;
  std::vector<std::shared_ptr<StorageTarget>> retired;
  for (auto &[targetId, target] : targets_) {
    if (target.isHead) {
      headTargets.insert(target.targetId);
    }
    if (target.isTail) {
      tailTargets.insert(target.targetId);
    }
    if (target.publicState == flat::PublicTargetState::LASTSRV) {
      lastSrvTargets.insert(target.targetId);
    }
    target.isHead = false;
    target.isTail = false;
    target.vChainId = VersionedChainId{};
    target.publicState = flat::PublicTargetState::INVALID;
    target.successor = std::nullopt;
    target.chainMemberCount = 0;
  }
  bool invalidRoutingInfo = false;
  auto invalidRoutingInfoLogGuard = folly::makeGuard([&] {
    if (invalidRoutingInfo) {
      XLOGF(CRITICAL, "invalid routing info: {}", *routingInfo);
    }
  });

  // 2. iterate routing info.
  for (auto &[id, chain] : routingInfo->chains) {
    // 3. find target in chain.
    auto it = std::find_if(chain.targets.begin(), chain.targets.end(), [&](const flat::ChainTargetInfo &targetInfo) {
      return bool(getMutableTarget(targetInfo.targetId));
    });
    if (it == chain.targets.end()) {
      continue;
    }

    // 4. find target info.
    auto targetId = it->targetId;
    auto targetInfo = routingInfo->getTarget(targetId);
    if (UNLIKELY(!targetInfo)) {
      auto msg = fmt::format("targetInfo id {} not found", targetId);
      XLOG(ERR, msg);
      return makeError(StorageClientCode::kRoutingError, std::move(msg));
    }

    // 5. update local target.
    CHECK_RESULT(target, getMutableTarget(targetId));
    target->chainMemberCount = chain.targets.size();
    bool targetIsServing = targetInfo->publicState == flat::PublicTargetState::SERVING ||
                           targetInfo->publicState == flat::PublicTargetState::SYNCING;
    auto previousLocalState = target->localState;
    target->isHead = (targetIsServing && it == chain.targets.begin());
    target->vChainId = VersionedChainId{chain.chainId, chain.chainVersion};
    if (target->storageTarget != nullptr) {
      if (target->storageTarget->chainId() == ChainId{} ||
          target->storageTarget->bindingNeedsSync_.load(std::memory_order_acquire)) {
        if (creating.contains(chain.chainId) || prefixInUse(chain.chainId, targetId, target->useChunkEngine))
          return makeError(StorageCode::kTargetStateInvalid, "cannot bind a physical prefix already in use");
        if (mode == RoutingMode::Apply)
          RETURN_AND_LOG_ON_ERROR(target->storageTarget->setChainId(chain.chainId));
      }
      if (target->storageTarget->chainId() != ChainId{} && target->storageTarget->chainId() != chain.chainId) {
        auto msg = fmt::format("target.chain != routing.chain, target {}, chain {}", *target, chain);
        XLOG(ERR, msg);
        if (!target->ecOnly) {
          return makeError(StorageClientCode::kRoutingError, std::move(msg));
        }
        // Retain the immutable physical chain id but publish this routing
        // snapshot. Neither the old nor the incompatible new chain may write.
      }
      target->chainId = target->storageTarget->chainId();
    }
    target->localState = updateLocalState(targetId, previousLocalState, targetInfo->publicState);
    target->publicState = targetInfo->publicState;
    auto [chainToTargetIt, succ] = chainToTarget_.emplace(chain.chainId, targetId);
    if (!succ) {
      auto msg = fmt::format("chain {} map to 2 targets {}, {}", chain.chainId, chainToTargetIt->second, targetId);
      XLOG(ERR, msg);
      return makeError(StorageClientCode::kRoutingError, std::move(msg));
    }

    if (previousLocalState != flat::LocalTargetState::OFFLINE &&
        target->localState == flat::LocalTargetState::OFFLINE) {
      target->weakStorageTarget = target->storageTarget->aliveWeakPtr();
      if (target->useChunkEngine && !target->ecOnly) retired.push_back(target->storageTarget);
      target->storageTarget = nullptr;
      continue;
    }

    if (target->useChunkEngine && !target->ecOnly && target->unrecoverableOffline()) {
      // Keep the assignment for force validation but never schedule this
      // retired replica as a source of synchronization traffic.
      target->isHead = false;
      continue;
    }

    // 6. update successor.
    if (target->ecOnly) {
      // Publish even incompatible routing so an old writable snapshot cannot
      // remain authoritative. EC lookup then rejects multiple chain members.
      target->isHead = targetIsServing && target->chainMemberCount == 1;
      target->isTail = target->isHead;
      continue;
    }
    while (targetIsServing && ++it != chain.targets.end()) {
      auto targetInfo = routingInfo->getTarget(it->targetId);
      if (UNLIKELY(!targetInfo)) {
        auto msg = fmt::format("successor {} not found", it->targetId);
        XLOG(ERR, msg);
        return makeError(StorageClientCode::kRoutingError, std::move(msg));
      }
      if (targetInfo->publicState == flat::PublicTargetState::SERVING) {
        target->successor = Successor{{}, *targetInfo};
      } else if (targetInfo->publicState == flat::PublicTargetState::SYNCING) {
        target->successor = Successor{{}, *targetInfo};
        syncingChains_.push_back(VersionedChainId{chain.chainId, chain.chainVersion});
      }

      if (target->successor) {
        if (!targetInfo->nodeId.has_value()) {
          XLOGF(WARNING, "target {} node id is nullopt", it->targetId);
          break;
        }
        auto node = routingInfo->getNode(*targetInfo->nodeId);
        if (!node) {
          XLOGF(WARNING, "node {} not found", targetInfo->nodeId);
          break;
        }
        target->successor->nodeInfo = *node;
        if (UNLIKELY(target->successor->nodeInfo.app.serviceGroups.empty())) {
          XLOGF(CRITICAL, "successor invalid! chain {}, successor {}, node {}", chain.chainId, *targetInfo, *node);
          invalidRoutingInfo = true;
        }
      }
      break;
    }
    target->isTail = (targetIsServing && !target->successor.has_value());

    if (headTargets.contains(targetId) ^ target->isHead) {
      if (target->isHead) {
        XLOGF_IF(WARNING, log, "target {} becomes head", targetId);
      } else {
        XLOGF_IF(WARNING, log, "target {} is no longer head", targetId);
      }
    }
    if (tailTargets.contains(targetId) ^ target->isTail) {
      if (target->isTail) {
        XLOGF_IF(WARNING, log, "target {} becomes tail", targetId);
      } else {
        XLOGF_IF(WARNING, log, "target {} is no longer tail", targetId);
      }
    }
  }

  // Startup probes use a shallow copy. They must not change the shared
  // engine or pause the physical target's write path.
  if (mode == RoutingMode::Preview) {
    recordGuard.succ();
    return Void{};
  }
  for (const auto &old : retired) old->pausePrepares();
  for (auto &[targetId, target] : targets_) {
    if (target.ecOnly) continue;
    if (target.useChunkEngine) {
      if (!target.unrecoverableOffline()) recoverLastReplica(target, *routingInfo);
    } else if (target.storageTarget && lastSrvTargets.contains(targetId) &&
               (target.publicState == flat::PublicTargetState::SERVING ||
                target.publicState == flat::PublicTargetState::SYNCING ||
                target.publicState == flat::PublicTargetState::WAITING)) {
      target.storageTarget->resetUncommitted(target.vChainId.chainVer);
    }
  }
  if (!pendingResets_.empty()) {
    std::erase_if(syncingChains_, [&](const auto &chain) { return recoveryPending(chainToTarget_.at(chain.chainId)); });
  }

  recordGuard.succ();
  return Void{};
}

Result<Void> TargetMap::removeTarget(TargetId targetId) {
  CHECK_RESULT(target, getTarget(targetId));
  if (target->ecOnly) {
    return makeError(StatusCode::kInvalidArg, "EC target removal requires a dedicated fenced reclamation protocol");
  }
  if (recoveryPending(targetId))
    return makeError(StorageCode::kTargetStateInvalid, "last replica recovery is still pending");
  const auto route = chainToTarget_.find(target->vChainId.chainId);
  if (route != chainToTarget_.end() && route->second == targetId) {
    chainToTarget_.erase(target->vChainId.chainId);
    std::erase(syncingChains_, target->vChainId);
  }
  auto succ = targets_.erase(targetId);
  if (succ != 1) {
    auto msg = fmt::format("target {} not found", targetId);
    return makeError(StorageClientCode::kRoutingError, std::move(msg));
  }
  return Void{};
}

Result<Void> TargetMap::offlineTarget(TargetId targetId) {
  CHECK_RESULT(target, getMutableTarget(targetId));
  if (target->unrecoverableOffline()) {
    return makeError(StorageCode::kTargetOffline, fmt::format("target is already offline, {}.", *target));
  }

  target->offlineUponUserRequest = true;
  target->localState = flat::LocalTargetState::OFFLINE;
  cancelRecovery(*target);
  return Void{};
}

Result<Void> TargetMap::offlineTargets(const Path &path) {
  for (auto &[targetId, target] : targets_) {
    if (path == target.path.parent_path() && !target.unrecoverableOffline()) {
      target.diskError = true;
      target.localState = flat::LocalTargetState::OFFLINE;
      cancelRecovery(target);
      XLOGF(WARNING, "offline target {} because of disk error", target.path);
    }
  }
  return Void{};
}

Result<Void> TargetMap::updateDiskState(const Path &path, bool lowSpace, bool rejectCreateChunk) {
  for (auto &[targetId, target] : targets_) {
    if (path == target.path.parent_path() && !target.unrecoverableOffline()) {
      target.lowSpace = lowSpace;
      auto old = std::exchange(target.rejectCreateChunk, rejectCreateChunk);
      if (old != rejectCreateChunk) {
        XLOGF(WARNING, "target {} reject create chunk {} -> {}", target.path, old, rejectCreateChunk);
      }
    }
  }
  return Void{};
}

hf3fs::flat::LocalTargetState TargetMap::updateLocalState(TargetId targetId,
                                                          hf3fs::flat::LocalTargetState localState,
                                                          hf3fs::flat::PublicTargetState publicState) {
  if (localState == hf3fs::flat::LocalTargetState::UPTODATE &&
      (publicState == hf3fs::flat::PublicTargetState::OFFLINE ||
       publicState == hf3fs::flat::PublicTargetState::LASTSRV ||
       publicState == hf3fs::flat::PublicTargetState::WAITING)) {
    XLOGF(CRITICAL,
          "move to offline state (shutdown), local target: {}, local state: {} -> OFFLINE, public state: {}",
          targetId,
          magic_enum::enum_name(localState),
          magic_enum::enum_name(publicState));
    return hf3fs::flat::LocalTargetState::OFFLINE;
  } else if (localState == hf3fs::flat::LocalTargetState::ONLINE &&
             publicState == hf3fs::flat::PublicTargetState::SERVING) {
    XLOGF(INFO,
          "move to up-to-date state, local target: {}, local state: {} -> UPTODATE, public state: {}",
          targetId,
          magic_enum::enum_name(localState),
          magic_enum::enum_name(publicState));
    return hf3fs::flat::LocalTargetState::UPTODATE;
  }
  return localState;
}

Result<std::shared_ptr<const Target>> AtomicallyTargetMap::getByChainId(
    VersionedChainId vChainId,
    bool allowOutdatedChainVer /* = false */) const {
  auto map = snapshot();
  auto result = map->getByChainId(vChainId, allowOutdatedChainVer);
  RETURN_ON_ERROR(result);
  return std::shared_ptr<const Target>(std::move(map), *result);
}

Result<std::shared_ptr<const Target>> AtomicallyTargetMap::getByTargetId(TargetId targetId) const {
  auto map = snapshot();
  auto result = map->getTarget(targetId);
  RETURN_ON_ERROR(result);
  return std::shared_ptr<const Target>(std::move(map), *result);
}

Result<Void> AtomicallyTargetMap::updateTargetMap(auto &&updateFunc) {
  auto lock = std::unique_lock(mutex_);
  auto map = snapshot();
  while (true) {
    auto newMap = map->clone();
    RETURN_AND_LOG_ON_ERROR(updateFunc(newMap));
    if (targetMap_.compare_exchange_strong(map, std::move(newMap))) {
      break;
    }
  }
  updateCallback_(*snapshot());
  return Void{};
};

Result<bool> AtomicallyTargetMap::reservePrefix(const CreateTargetReq &req) {
  auto lock = std::unique_lock(mutex_);
  // The caller also holds the target id lock. Only the same physical
  // owner may resume after an error between config install and map publish.
  if (const auto it = interruptedCreates_.find(req.targetId); it != interruptedCreates_.end()) {
    if (!req.onlyChunkEngine || req.addChunkSize || it->second.first != req.chainId ||
        it->second.second != req.diskIndex || snapshot()->prefixInUse(req.chainId, req.targetId, true)) {
      return makeError(StorageCode::kStorageInitFailed, "another physical binding is incomplete");
    }
    return true;
  }
  if (snapshot()->prefixInUse(req.chainId, req.targetId, req.onlyChunkEngine) ||
      !creating_.emplace(req.chainId, req.targetId).second)
    return makeError(StorageCode::kStorageInitFailed, "another physical target owns this prefix");
  return false;
}

void AtomicallyTargetMap::finishCreate(const CreateTargetReq &req, bool incomplete) {
  auto lock = std::unique_lock(mutex_);
  if (incomplete) {
    interruptedCreates_.emplace(req.targetId, std::make_pair(req.chainId, req.diskIndex));
    return;
  }
  interruptedCreates_.erase(req.targetId);
  creating_.erase(req.chainId);
}

Result<Void> AtomicallyTargetMap::addStorageTarget(std::shared_ptr<StorageTarget> storageTarget) {
  return updateTargetMap([&](std::shared_ptr<TargetMap> &newMap) -> Result<Void> {
    auto it = creating_.find(storageTarget->chainId());
    if (it != creating_.end() && it->second != storageTarget->targetId())
      return makeError(StorageCode::kTargetStateInvalid, "chain prefix is being created");
    return newMap->addStorageTarget(storageTarget);
  });
}

Result<Void> AtomicallyTargetMap::syncReceiveDone(VersionedChainId vChainId) {
  return updateTargetMap([&](std::shared_ptr<TargetMap> &newMap) { return newMap->syncReceiveDone(vChainId); });
}

Result<Void> AtomicallyTargetMap::updateRouting(std::shared_ptr<hf3fs::client::RoutingInfo> r) {
  return updateTargetMap([&](std::shared_ptr<TargetMap> &newMap) {
    return newMap->updateRouting(r, TargetMap::RoutingMode::Apply, creating_);
  });
}

Result<Void> AtomicallyTargetMap::removeTarget(TargetId targetId) {
  return updateTargetMap([&](std::shared_ptr<TargetMap> &newMap) { return newMap->removeTarget(targetId); });
}

Result<Void> AtomicallyTargetMap::offlineTarget(TargetId targetId) {
  return updateTargetMap([&](std::shared_ptr<TargetMap> &newMap) { return newMap->offlineTarget(targetId); });
}

Result<Void> AtomicallyTargetMap::offlineTargets(const Path &path) {
  return updateTargetMap([&](std::shared_ptr<TargetMap> &newMap) { return newMap->offlineTargets(path); });
}

Result<Void> AtomicallyTargetMap::updateDiskState(const Path &path, bool lowSpace, bool rejectCreateChunk) {
  return updateTargetMap(
      [&](std::shared_ptr<TargetMap> &newMap) { return newMap->updateDiskState(path, lowSpace, rejectCreateChunk); });
}

void AtomicallyTargetMap::updateTargetUsedSize() {
  auto lock = std::unique_lock(mutex_);
  updateCallback_(*snapshot());
}

}  // namespace hf3fs::storage
