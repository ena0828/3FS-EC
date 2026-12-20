#include "EcRmwPlanIssuer.h"

#include <bit>
#include <folly/logging/xlog.h>
#include <limits>

#include "meta/store/EcFileRepairCatalog.h"
#include "fbs/storage/EcSharedRepairRights.h"

namespace hf3fs::meta::server {
using namespace storage;
namespace {
void logBindCommitFailure(const Uuid &child, size_t attempt, status_code_t code) noexcept {
  try {
    XLOGF(WARN, "EC_RMW_BIND stage=commit child={} attempt={} code={}", child.toHexString(), attempt, code);
  } catch (...) {
    // Diagnostics must never replace the original transaction outcome.
  }
}
}  // namespace
Result<std::shared_ptr<EcRmwPlanIssuer>> EcRmwPlanIssuer::create(Config c,
                                                                 std::shared_ptr<kv::IKVEngine> db,
                                                                 std::shared_ptr<const EcRmwKey> rmw,
                                                                 std::shared_ptr<const EcCapabilityKey> data) {
  if (!db || !rmw || !data || !c.now || c.authority.is_nil() || !c.ttlSeconds || c.ttlSeconds > 300 ||
      !rmw->fileIdentity() || !data->fileIdentity() || *rmw->fileIdentity() == *data->fileIdentity())
    return makeError(StatusCode::kInvalidConfig, "RMW issuer requires distinct actually-loaded role keys");
  return std::shared_ptr<EcRmwPlanIssuer>(
      new EcRmwPlanIssuer(std::move(c), std::move(db), std::move(rmw), std::move(data)));
}
CoTryTask<EcRmwIssuedExecution> EcRmwPlanIssuer::issue(EcObjectRef object, EcOwner owner, Uuid child) const {
  if (config_.sharedClockClient) co_return makeError(StatusCode::kTokenMismatch, "receiver projection required");
  auto raw = db_->createReadWriteTransaction();
  if (!raw) co_return makeError(StatusCode::kKVStoreNotFound);
  EcFileTreeTxnBudget txn(*raw, EcFileTreeTxnBudget::Profile::Rmw);
  auto observed = co_await EcFileExecutionCatalog::reserveIssuance(txn, owner, object, child);
  if (!observed) co_return makeError(std::move(observed.error()));
  std::optional<std::array<uint8_t, 10>> selected;
  uint16_t directMask = 0;
  if (observed->record.ownerKind == EcFileExecutionOwner::Repair) {
    auto repair = co_await EcFileRepairCatalog::byChild(txn, owner, object, child);
    CO_RETURN_ON_ERROR(repair);
    selected = repair->intent.selection.sourceOrder;
    if (repair->intent.mode == EcFileRepairMode::HelperChainDirect) directMask = repair->intent.replacementMask;
  }
  auto committed = co_await txn.commit();
  if (!committed) co_return makeError(std::move(committed.error()));
  auto result = sign(std::move(*observed), directMask);
  CO_RETURN_ON_ERROR(result);
  if (selected) {
    result->repairReads.emplace();
    const auto &plan = *result->observed.plan;
    const auto now = config_.now();
    if (now > UINT64_MAX - config_.ttlSeconds) co_return makeError(StatusCode::kInvalidArg);
    for (size_t n = 0; n < 10; ++n) {
      auto grant = dataGrant(plan.input().sources[(*selected)[n]],
                             plan,
                             EcGrantScope::WriteOperation,
                             child,
                             uint16_t(EcGrantRightV2::ReadBlock),
                             now);
      CO_RETURN_ON_ERROR(grant);
      (*result->repairReads)[n] = std::move(*grant);
    }
  }
  co_return std::move(*result);
}
CoTryTask<EcRmwIssuedExecution> EcRmwPlanIssuer::issueWorker(
    const EcFileExecutionObservation &prior, EcObjectRef object, EcOwner owner, Uuid child,
    storage::client::EcRequestControl control) const {
  if (!prior.plan || prior.record.ownerKind == EcFileExecutionOwner::Repair ||
      prior.record.child.intent.object != object || prior.record.child.intent.child != child ||
      prior.record.child.owner.uid != owner.uid || prior.record.child.owner.client != owner.client)
    co_return makeError(StatusCode::kTokenMismatch);
  if (!config_.sharedClockClient) co_return co_await issue(object, owner, child);
  if (prior.record.drain || (prior.record.state != EcFileExecutionState::Reserved &&
                             prior.record.state != EcFileExecutionState::Bound))
    co_return makeError(StatusCode::kTokenStale);
  const auto &p = prior.plan->input();
  const auto worker = prior.plan->worker().nodeId;
  const auto sample = [&]() -> CoTryTask<EcReceiverClocks> {
    if (p.sourceKind == EcRmwSourceKind::Zero) {
      std::set<storage::NodeId> nodes{worker};
      co_return co_await EcReceiverClocks::collect(*config_.sharedClockClient, *data_, std::move(nodes),
                                                   config_.ttlSeconds, control);
    }
    EcReceiverClocks::SourceNodes old;
    for (size_t i = 0; i < old.size(); ++i) old[i] = p.sources[i].endpoint.nodeId;
    co_return co_await EcReceiverClocks::collectWorker(*config_.sharedClockClient, *data_, worker, old,
                                                       config_.ttlSeconds, control);
  };
  auto clocks = co_await sample();
  CO_RETURN_ON_ERROR(clocks);
  auto raw = db_->createReadWriteTransaction();
  if (!raw) co_return makeError(StatusCode::kKVStoreNotFound);
  EcFileTreeTxnBudget txn(*raw, EcFileTreeTxnBudget::Profile::Rmw);
  auto current = co_await EcFileExecutionCatalog::reserveIssuance(txn, owner, object, child);
  CO_RETURN_ON_ERROR(current);
  if (!current->plan || current->plan->digest() != prior.plan->digest() ||
      current->record.ownerKind != prior.record.ownerKind || current->record.drain)
    co_return makeError(StatusCode::kTokenMismatch);
  CO_RETURN_ON_ERROR(clocks->check());
  CO_RETURN_ON_ERROR(co_await txn.commit());
  CO_RETURN_ON_ERROR(clocks->check());
  co_return sign(std::move(*current), 0, &*clocks);
}

CoTryTask<EcRmwIssuedExecution> EcRmwPlanIssuer::bind(EcObjectRef object,
                                                      EcOwner owner,
                                                      Uuid child,
                                                      EcRmwGrant execution,
                                                      EcRmwComputedCommitment computed,
                                                      storage::client::EcRequestControl control) const {
  std::optional<EcReceiverClocks> clocks;
  std::optional<EcGrantTime> workerTime;
  const auto grantId = config_.sharedClockClient ? execution.claims.grantId : Uuid::zero();
  if (config_.sharedClockClient) {
    std::set<storage::NodeId> nodes;
    {
      auto preview = db_->createReadWriteTransaction();
      if (!preview) co_return makeError(StatusCode::kKVStoreNotFound);
      EcFileTreeTxnBudget tx(*preview, EcFileTreeTxnBudget::Profile::Rmw);
      auto view = co_await EcFileExecutionCatalog::get(tx, owner, object, child);
      CO_RETURN_ON_ERROR(view);
      if (!view->plan || view->record.ownerKind == EcFileExecutionOwner::Repair || !view->record.issuanceSequence)
        co_return makeError(StatusCode::kTokenMismatch);
      CO_RETURN_ON_ERROR(EcRmwAuthorization::authenticateExecution(*rmw_, execution, view->plan, config_.authority));
      CO_RETURN_ON_ERROR(EcRmwComputationAuthorization::verify(*rmw_, view->plan, computed, grantId));
      if (view->record.drain || (view->record.state != EcFileExecutionState::Reserved &&
                                 view->record.state != EcFileExecutionState::Bound))
        co_return makeError(StatusCode::kTokenStale);
      for (const auto &target : view->plan->input().targets) nodes.insert(target.endpoint.nodeId);
    }
    // The worker is itself a target. Reuse its fresh nonce-bound sample
    // to check the original execution window, even on a different Meta.
    auto fresh = co_await EcReceiverClocks::collect(*config_.sharedClockClient, *data_, std::move(nodes),
                                                   config_.ttlSeconds, std::move(control));
    CO_RETURN_ON_ERROR(fresh);
    clocks.emplace(std::move(*fresh));
    auto instant = clocks->limitToWorker(execution.claims.worker.nodeId, execution.claims.receiver);
    CO_RETURN_ON_ERROR(instant);
    workerTime.emplace(*instant);
  }
  // Only a definitively uncommitted conflict may replay this exact binding.
  // Each fresh transaction rechecks the live owner, plan, grant and issuance gate.
  constexpr size_t kMaxAttempts = 4;
  for (size_t attempt = 1;; ++attempt) {
    auto raw = db_->createReadWriteTransaction();
    if (!raw) co_return makeError(StatusCode::kKVStoreNotFound);
    EcFileTreeTxnBudget txn(*raw, EcFileTreeTxnBudget::Profile::Rmw);
    auto current = co_await EcFileExecutionCatalog::get(txn, owner, object, child);
    if (!current) co_return makeError(std::move(current.error()));
    auto allowed = EcRmwAuthorization::verify(*rmw_,
                                              execution,
                                              current->plan,
                                              current->plan->worker(),
                                              config_.authority,
                                              EcRmwRight::Execute,
                                              workerTime ? *workerTime : EcGrantTime(config_.now()));
    if (!allowed) co_return makeError(std::move(allowed.error()));
    auto verified = EcRmwComputationAuthorization::verify(*rmw_, current->plan, computed, grantId);
    if (!verified) co_return makeError(std::move(verified.error()));
    auto bound = co_await EcFileExecutionCatalog::bindOutput(txn, owner, object, child, *verified);
    if (!bound) co_return makeError(std::move(bound.error()));
    // bindOutput already performs the one ECFE/ECSP issuance increment.
    if (clocks) CO_RETURN_ON_ERROR(clocks->check());
    auto committed = co_await txn.commit();
    if (!committed) {
      const auto code = committed.error().code();
      logBindCommitFailure(child, attempt, code);
      if (code == TransactionCode::kConflict && attempt < kMaxAttempts) continue;
      co_return makeError(std::move(committed.error()));
    }
    if (!clocks) co_return sign(std::move(*bound));
    CO_RETURN_ON_ERROR(clocks->check());
    EcRmwIssuedExecution issued;
    CO_RETURN_ON_ERROR(signTargets(issued, *bound, 0, kEcGrantAllRightsV2, 0, &*clocks));
    CO_RETURN_ON_ERROR(clocks->check());
    issued.observed = std::move(*bound);
    co_return issued;
  }
}
Result<EcCapabilityV2> EcRmwPlanIssuer::dataGrant(const EcRepairFragment &f,
                                                  const EcRmwPlan &plan,
                                                  EcGrantScope kind,
                                                  const Uuid &scope,
                                                  uint16_t rights,
                                                  uint64_t now, const EcReceiverClocks *clocks) const {
  const auto &p = plan.input();
  return dataGrant(f, EcOwner{p.ownerUid, p.clientNamespace}, p.object, kind, scope, rights, now, clocks);
}
Result<EcCapabilityV2> EcRmwPlanIssuer::dataGrant(const EcRepairFragment &f, const EcOwner &owner,
                                                  const Uuid &object, EcGrantScope kind, const Uuid &scope,
                                                  uint16_t rights, uint64_t now, const EcReceiverClocks *clocks) const {
  if (now > UINT64_MAX - config_.ttlSeconds) return makeError(StatusCode::kInvalidArg);
  EcGrantClaimsV2 c;
  c.engineUuid = f.endpoint.engineUuid;
  c.targetIncarnation = f.endpoint.targetIncarnation;
  c.identity = f.identity;
  c.fragmentOperationId = f.operationId;
  c.chainId = f.endpoint.chainId;
  c.targetId = f.endpoint.targetId;
  c.nodeId = f.endpoint.nodeId;
  c.expectedLength = f.integrity.wholeLength;
  c.expectedCrc32c = f.integrity.wholeCrc32c;
  CHECK_RESULT(digest, digestEcIntegrityV2(f.identity, f.integrity));
  c.integrityDigest = digest;
  c.ownerUid = owner.uid;
  c.clientNamespace = owner.client;
  c.scopeObject = object;
  c.scopeKind = kind;
  c.scopeId = scope;
  if (clocks) {
    const auto *sample = clocks->find(c.nodeId);
    if (!sample) return makeError(StatusCode::kTokenMismatch, "missing committed storage receiver");
    if (kind == EcGrantScope::ReadPin) {
      if (rights != uint16_t(EcGrantRightV2::ReadBlock)) return makeError(StatusCode::kTokenMismatch);
      return signEcFileSourceReadGrant(*data_, *sample, c, scope, config_.ttlSeconds);
    }
    return signEcStageGrant(*data_, *sample, c, rights, config_.ttlSeconds);
  }
  c.rights = rights;
  c.grantId = Uuid::random();
  c.issuedAtSeconds = now;
  c.expiresAtSeconds = now + config_.ttlSeconds;
  return signEcGrantV2(*data_, c, now, config_.ttlSeconds);
}
CoTryTask<EcSharedRepairObservation> EcRmwPlanIssuer::reserveShared(EcObjectRef object, EcOwner owner, Uuid child,
    std::array<EcRepairLayoutProposal, 2> proposals, storage::client::EcRequestControl control,
    std::optional<EcReceiverClocks> &clocks, const EcSharedRepairObservation *verification) const {
  EcSha256 planDigest{}, layoutDigest{};
  if (config_.sharedClockClient) {
    if (control.cancellation.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
    if (std::chrono::steady_clock::now() >= control.deadline) co_return makeError(MetaCode::kOperationTimeout);
    std::set<storage::NodeId> nodes;
    const auto project = [&](const EcSharedRepairObservation &view) -> Result<Void> {
      if (!view.plan || view.authority != config_.authority || view.drain ||
          view.state != EcSharedRepairState::Issued || view.repair.intent.object != object ||
          view.repair.intent.child != child || view.repair.intent.owner.uid != owner.uid ||
          view.repair.intent.owner.client != owner.client)
        return makeError(StatusCode::kTokenMismatch, "unexpected shared repair projection");
      planDigest = view.plan->digest();
      layoutDigest = view.layout.digest;
      const auto &p = view.plan->input();
      if (!verification) {
        for (const auto &source : p.sources) nodes.insert(source.endpoint.nodeId);
      }
      for (size_t i = 0; i != p.targetCount; ++i) nodes.insert(p.targets[i].endpoint.nodeId);
      return Void{};
    };
    if (verification) {
      // The verifier already read this exact committed execution. It needs
      // only the replacement targets, never a new source read grant.
      CO_RETURN_ON_ERROR(project(*verification));
    } else {
      auto preview = db_->createReadWriteTransaction();
      if (!preview) co_return makeError(StatusCode::kKVStoreNotFound);
      EcFileTreeTxnBudget tx(*preview, EcFileTreeTxnBudget::Profile::Repair);
      auto view = co_await EcSharedRepairCatalog::prepareIssuance(
          tx, owner, object, child, config_.authority, proposals, EcSharedRepairCatalog::Purpose::Inspect);
      CO_RETURN_ON_ERROR(view);
      CO_RETURN_ON_ERROR(project(*view));
      // Read-only. Destroy the view and transaction before any network wait.
    }
    auto collected = co_await EcReceiverClocks::collect(
        *config_.sharedClockClient, *data_, std::move(nodes), config_.ttlSeconds, std::move(control));
    CO_RETURN_ON_ERROR(collected);
    clocks.emplace(std::move(*collected));
  }
  auto inner = db_->createReadWriteTransaction();
  if (!inner) co_return makeError(StatusCode::kKVStoreNotFound);
  EcFileTreeTxnBudget tx(*inner, EcFileTreeTxnBudget::Profile::Repair);
  auto o = co_await EcSharedRepairCatalog::reserveIssuance(tx, owner, object, child, config_.authority, proposals);
  CO_RETURN_ON_ERROR(o);
  if (clocks) {
    // The layout digest includes the intent, both entire binding sets and
    // manifests. The plan additionally fixes source order and participants.
    if (!o->plan || o->plan->digest() != planDigest || o->layout.digest != layoutDigest)
      co_return makeError(StatusCode::kTokenMismatch, "shared repair changed during clock collection");
    CO_RETURN_ON_ERROR(clocks->check());
  }
  CO_RETURN_ON_ERROR(co_await tx.commit());
  if (clocks) CO_RETURN_ON_ERROR(clocks->check());
  co_return std::move(*o);
}
CoTryTask<EcSharedRepairAccess> EcRmwPlanIssuer::issueSharedRepair(EcObjectRef object, EcOwner owner, Uuid child,
    std::array<EcRepairLayoutProposal, 2> proposals, storage::client::EcRequestControl control) const {
  EcSharedRepairAccess out;
  auto o = co_await reserveShared(object, owner, child, std::move(proposals), std::move(control), out.clocks);
  CO_RETURN_ON_ERROR(o);
  const auto &p = o->plan->input();
  const auto *clocks = out.clocks ? &*out.clocks : nullptr;
  const auto now = clocks ? 0 : config_.now();
  const auto &intent = o->repair.intent;
  const bool helper = intent.version == kEcSharedHelperRepairVersion;
  const auto sourceScope = helper ? EcGrantScope::WriteOperation : EcGrantScope::ReadPin;
  const auto &sourceId = helper ? child : intent.sourcePin;
  if (helper && intent.mode == EcFileRepairMode::HelperChainDirect) out.direct.emplace();
  for (size_t n = 0; n < p.sources.size(); ++n) {
    auto g = dataGrant(p.sources[n], owner, object.incarnation, sourceScope, sourceId,
                       uint16_t(EcGrantRightV2::ReadBlock), now, clocks);
    CO_RETURN_ON_ERROR(g);
    out.reads[n] = std::move(*g);
  }
  for (size_t n = 0; n < p.targetCount; ++n) {
    auto g = dataGrant(p.targets[n], owner, object.incarnation, EcGrantScope::WriteOperation, child,
                       kEcSharedRepairTargetRights, now, clocks);
    CO_RETURN_ON_ERROR(g);
    out.writes.push_back(std::move(*g));
    if (out.direct) {
      auto append = dataGrant(p.targets[n], owner, object.incarnation, EcGrantScope::WriteOperation, child,
                              uint16_t(EcGrantRightV2::Append), now, clocks);
      CO_RETURN_ON_ERROR(append);
      out.direct->appends[n] = std::move(*append);
      auto query = dataGrant(p.targets[n], owner, object.incarnation, EcGrantScope::WriteOperation, child,
                             uint16_t(EcGrantRightV2::Query), now, clocks);
      CO_RETURN_ON_ERROR(query);
      out.direct->queries[n] = std::move(*query);
    }
  }
  if (clocks) CO_RETURN_ON_ERROR(clocks->check());
  out.observed = std::move(*o);
  co_return out;
}
CoTryTask<EcSharedRepairVerificationAccess> EcRmwPlanIssuer::issueSharedRepairVerification(
    const EcSharedRepairObservation &current, storage::client::EcRequestControl control) const {
  // Empty proposals cannot create a new execution. Only a committed v2
  // selection can acquire verification authority for its exact targets.
  const auto &intent = current.repair.intent;
  const auto &object = intent.object;
  const auto &owner = intent.owner;
  const auto &child = intent.child;
  std::optional<EcReceiverClocks> samples;
  auto o = co_await reserveShared(object, owner, child, {}, std::move(control), samples, &current);
  CO_RETURN_ON_ERROR(o);
  EcSharedRepairVerificationAccess out;
  const auto &p = o->plan->input();
  const auto *clocks = samples ? &*samples : nullptr;
  const auto now = clocks ? 0 : config_.now();
  for (size_t n = 0; n < p.targetCount; ++n) {
    auto read = dataGrant(p.targets[n], owner, object.incarnation, EcGrantScope::WriteOperation, child,
                          uint16_t(EcGrantRightV2::ReadBlock), now, clocks);
    CO_RETURN_ON_ERROR(read);
    out.reads.push_back(std::move(*read));
    auto seal = dataGrant(p.targets[n], owner, object.incarnation, EcGrantScope::WriteOperation, child,
                          uint16_t(EcGrantRightV2::Seal), now, clocks);
    CO_RETURN_ON_ERROR(seal);
    out.seals.push_back(std::move(*seal));
  }
  if (clocks) CO_RETURN_ON_ERROR(clocks->check());
  out.observed = std::move(*o);
  co_return out;
}
Result<EcRmwIssuedExecution> EcRmwPlanIssuer::signFullRepair(
    EcFileExecutionObservation observation, const EcFileRepairIntent &intent, const EcReceiverClocks &clocks) const {
  RETURN_ON_ERROR(validateEcFileRepairIntent(intent));
  const auto &record = observation.record;
  if (!config_.sharedClockClient || intent.version != 1 || !observation.plan ||
      record.ownerKind != EcFileExecutionOwner::Repair || record.state != EcFileExecutionState::Bound ||
      !record.issuanceSequence || !record.allocations || record.drain || record.planDigest != observation.plan->digest())
    return makeError(StatusCode::kTokenStale);
  const auto &plan = *observation.plan;
  const auto &p = plan.input();
  if (p.action != EcRmwAction::Repair || p.sourceKind != EcRmwSourceKind::Data ||
      p.inode != intent.object.inode.u64() || p.object != intent.object.incarnation || p.ownerUid != intent.owner.uid ||
      p.clientNamespace != intent.owner.client || p.operationId != intent.child || p.parentId != intent.operation ||
      p.sessionId != intent.session || p.planId != intent.selection.planId || p.sourcePin != intent.sourcePin ||
      p.stripe != intent.stripe || p.sourceRoot != intent.expectedRoot || p.sourceSequence != intent.expectedSequence ||
      p.fenceEpoch != intent.expectedEpoch || p.sourceLogicalSha256 != record.contentSha256)
    return makeError(StatusCode::kTokenMismatch);
  RETURN_ON_ERROR(clocks.check());
  EcRmwIssuedExecution issued;
  auto &reads = issued.reads.emplace();
  for (size_t i = 0; i < reads.size(); ++i) {
    if (intent.replacementMask & (uint16_t{1} << i)) continue;
    CHECK_RESULT(read, dataGrant(p.sources[i], plan, EcGrantScope::ReadPin, p.sourcePin,
                                 uint16_t(EcGrantRightV2::ReadBlock), 0, &clocks));
    reads[i] = std::move(read);
  }
  auto &pipeline = issued.repairReads.emplace();
  uint16_t excluded = intent.replacementMask;
  for (size_t i = 0; i < pipeline.size(); ++i) {
    const auto index = intent.selection.sourceOrder[i];
    if (index >= reads.size() || (excluded & (uint16_t{1} << index))) return makeError(StatusCode::kTokenMismatch);
    excluded |= uint16_t{1} << index;
    CHECK_RESULT(read, dataGrant(p.sources[index], plan, EcGrantScope::WriteOperation, intent.child,
                                 uint16_t(EcGrantRightV2::ReadBlock), 0, &clocks));
    pipeline[i] = std::move(read);
  }
  const uint16_t direct = intent.mode == EcFileRepairMode::HelperChainDirect ? intent.replacementMask : 0;
  RETURN_ON_ERROR(signTargets(issued, observation, direct, kEcGrantAllRightsV2, 0, &clocks));
  RETURN_ON_ERROR(clocks.check());
  issued.observed = std::move(observation);
  return issued;
}

CoTryTask<EcRmwIssuedExecution> EcRmwPlanIssuer::issuePublication(
    const EcFileExecutionObservation &prior, EcObjectRef object, EcOwner owner, Uuid child,
    storage::client::EcRequestControl control) const {
  if (!config_.sharedClockClient) co_return co_await issue(object, owner, child);
  if (prior.record.state != EcFileExecutionState::Bound || !prior.record.allocations || !prior.plan ||
      prior.record.drain || prior.record.child.intent.object != object || prior.record.child.intent.child != child ||
      prior.record.child.owner.uid != owner.uid || prior.record.child.owner.client != owner.client)
    co_return makeError(StatusCode::kTokenMismatch);
  // Read back and seal the new generation even if the original sources
  // are no longer reachable. No worker, patch or old-source authority.
  std::set<storage::NodeId> nodes;
  for (const auto &a : *prior.record.allocations) nodes.insert(a.fragment.placement.node);
  auto clocks = co_await EcReceiverClocks::collect(
      *config_.sharedClockClient, *data_, std::move(nodes), config_.ttlSeconds, std::move(control));
  CO_RETURN_ON_ERROR(clocks);
  auto raw = db_->createReadWriteTransaction();
  if (!raw) co_return makeError(StatusCode::kKVStoreNotFound);
  EcFileTreeTxnBudget txn(*raw, EcFileTreeTxnBudget::Profile::Rmw);
  auto result = co_await EcFileExecutionCatalog::reserveIssuance(txn, owner, object, child);
  CO_RETURN_ON_ERROR(result);
  if (!result->plan || result->plan->digest() != prior.plan->digest() ||
      result->record.ownerKind != prior.record.ownerKind || result->record.state != EcFileExecutionState::Bound ||
      result->record.allocations != prior.record.allocations || result->record.drain ||
      result->record.contentSha256 != prior.record.contentSha256)
    co_return makeError(StatusCode::kTokenMismatch);
  CO_RETURN_ON_ERROR(clocks->check());
  CO_RETURN_ON_ERROR(co_await txn.commit());
  CO_RETURN_ON_ERROR(clocks->check());
  EcRmwIssuedExecution issued;
  constexpr uint16_t verifyRights = uint16_t(EcGrantRightV2::ReadBlock) | uint16_t(EcGrantRightV2::Seal);
  CO_RETURN_ON_ERROR(signTargets(issued, *result, 0, verifyRights, 0, &*clocks));
  CO_RETURN_ON_ERROR(clocks->check());
  issued.observed = std::move(*result);
  co_return issued;
}

Result<EcRmwIssuedExecution> EcRmwPlanIssuer::sign(EcFileExecutionObservation observation, uint16_t directMask,
                                                   const EcReceiverClocks *clocks) const {
  if (!observation.plan || observation.record.issuanceSequence == 0 ||
      (observation.record.state != EcFileExecutionState::Reserved &&
       observation.record.state != EcFileExecutionState::Bound))
    return makeError(StatusCode::kTokenStale);
  const auto now = clocks ? 0 : config_.now();
  if (now > std::numeric_limits<uint64_t>::max() - config_.ttlSeconds) return makeError(StatusCode::kInvalidArg);
  const auto &plan = *observation.plan;
  const auto &p = plan.input();
  EcRmwIssuedExecution issued;
  EcRmwGrantClaims c;
  c.authority = config_.authority;
  c.planDigest = plan.digest();
  c.worker = plan.worker();
  c.grantId = Uuid::random();
  EcGrantTime instant(now);
  if (clocks) {
    const auto *sample = clocks->find(c.worker.nodeId);
    if (!sample || sample->keyIdentity() != data_.get() || p.action == EcRmwAction::Repair || directMask)
      return makeError(StatusCode::kTokenMismatch);
    c.version = kEcRmwReceiverVersion;
    c.receiver = sample->window();
    instant = EcGrantTime::receiver(c.receiver.runtime, c.receiver.issuedBootMicros);
  } else {
    c.issuedAtSeconds = now;
    c.expiresAtSeconds = now + config_.ttlSeconds;
  }
  c.rights = kEcRmwAllRights;
  CHECK_RESULT(internal, EcRmwAuthorization::sign(*rmw_, c, instant));
  issued.install = std::move(internal);
  c.rights = uint16_t(EcRmwRight::Upload) | uint16_t(EcRmwRight::Execute) | uint16_t(EcRmwRight::Observe);
  c.grantId = Uuid::random();
  CHECK_RESULT(clientGrant, EcRmwAuthorization::sign(*rmw_, c, instant));
  issued.client = std::move(clientGrant);
  if (p.sourceKind == EcRmwSourceKind::Data) {
    issued.reads.emplace();
    size_t count = 0;
    for (size_t i = 0; i < 12; ++i) {
      if (clocks && !clocks->find(p.sources[i].endpoint.nodeId)) continue;
      CHECK_RESULT(grant, dataGrant(p.sources[i], plan, EcGrantScope::ReadPin, p.sourcePin,
                                    uint16_t(EcGrantRightV2::ReadBlock), now, clocks));
      (*issued.reads)[i] = std::move(grant);
      ++count;
    }
    if (count < 10) return makeError(StatusCode::kTokenMismatch);
  }
  if (clocks) {
    RETURN_ON_ERROR(clocks->check());
  } else {
    RETURN_ON_ERROR(signTargets(issued, observation, directMask, kEcGrantAllRightsV2, now, nullptr));
  }
  issued.observed = std::move(observation);
  return issued;
}

Result<Void> EcRmwPlanIssuer::signTargets(EcRmwIssuedExecution &issued,
                                          const EcFileExecutionObservation &observation, uint16_t directMask,
                                          uint16_t rights, uint64_t now, const EcReceiverClocks *clocks) const {
  const auto &plan = *observation.plan;
  const auto &p = plan.input();
  if (directMask) {
    if ((directMask & ~uint16_t{4095}) || std::popcount(directMask) > 2 ||
        observation.record.ownerKind != EcFileExecutionOwner::Repair || !observation.record.allocations)
      return makeError(StatusCode::kDataCorruption);
    issued.repairAppends.emplace();
    issued.repairQueries.emplace();
  }
  if (observation.record.allocations) {
    issued.writes.emplace();
    size_t selectedTarget = 0;
    for (size_t i = 0; i < 12; ++i) {
      const auto &a = (*observation.record.allocations)[i];
      EcRepairFragment f;
      f.identity = a.fragment.identity;
      f.operationId = a.fragment.operation;
      f.writerNamespace = a.writer.client;
      f.endpoint = a.endpoint().controlEndpoint();
      f.integrity = a.fragment.integrity;
      CHECK_RESULT(grant, dataGrant(f, plan, EcGrantScope::WriteOperation, p.operationId, rights, now, clocks));
      (*issued.writes)[i] = std::move(grant);
      if (directMask & (uint16_t{1} << i)) {
        // Each is a new MAC over exact rights, never a changed full-rights grant.
        CHECK_RESULT(append, dataGrant(f, plan, EcGrantScope::WriteOperation, p.operationId,
                                      uint16_t(EcGrantRightV2::Append), now, clocks));
        CHECK_RESULT(query, dataGrant(f, plan, EcGrantScope::WriteOperation, p.operationId,
                                     uint16_t(EcGrantRightV2::Query), now, clocks));
        (*issued.repairAppends)[selectedTarget] = std::move(append);
        (*issued.repairQueries)[selectedTarget++] = std::move(query);
      }
    }
  }
  return Void{};
}
}  // namespace hf3fs::meta::server
