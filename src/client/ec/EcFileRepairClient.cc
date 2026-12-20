#include "EcFileRepairClient.h"

#include <array>
#include <bit>
#include <folly/experimental/coro/BlockingWait.h>
#include <optional>
#include <set>

#include "EcBlockRead.h"
#include "detail/EcHealthyCopy.h"
#include "detail/EcStripeClientCore.h"
#include "fbs/storage/EcStageProgress.h"
#include "fbs/storage/EcStageValidationV2.h"
#include "storage/ec_repair/EcHelperDirectAuthorization.h"

namespace hf3fs::client::ec {
namespace {
using folly::coro::blockingWait;
using namespace storage;
// End the observation before returning the original Result.
template <typename F>
auto observeResult(EcRepairObservation *observation, EcRepairPoint point, F &&call, bool rpc = false) {
  EcRepairObservation::Scope metric(observation, point);
  if (rpc) metric.noteInvocation();
  auto result = call();
  if (result) metric.success();
  return result;
}
bool same(const auto &a, const auto &b) { return serde::serialize(a) == serde::serialize(b); }
Result<Void> active(EcStripeControl c) {
  RETURN_ON_ERROR(validateEcStorageTransport(c.transport));
  if (c.cancellation.isCancellationRequested()) return makeError(StorageClientCode::kRequestCanceled);
  if (std::chrono::steady_clock::now() >= c.deadline) return makeError(StorageClientCode::kTimeout);
  return Void{};
}
storage::client::EcRequestControl options(EcStripeControl c, EcRepairObservation *observation) {
  // This helper belongs only to copyOne, including its recovery primitives.
  return {c.deadline, c.cancellation, c.transport,
          observation ? &observation->healthyCopyRpc() : nullptr};
}
Result<VersionedChainId> route(hf3fs::client::ICommonMgmtdClient &mgmtd, const EcScopeEndpoint &endpoint) {
  using Core = detail::EcStripeClientCore;
  auto r = mgmtd.getRoutingInfo();
  if (!r || !r->raw()) return makeError(MgmtdClientCode::kRoutingInfoNotReady);
  auto current = Core::route(*r->raw(), endpoint, Core::RouteUse::Mutation);
  if (!current) return makeError(StorageClientCode::kRoutingError);
  return current;
}
EcRepairFragment fragment(const meta::EcV2AllocationBinding &a) {
  EcRepairFragment f;
  f.identity = a.fragment.identity;
  f.operationId = a.fragment.operation;
  f.writerNamespace = a.writer.client;
  f.endpoint = a.endpoint().controlEndpoint();
  f.integrity = a.fragment.integrity;
  return f;
}
EcFragmentAccessV2 access(const meta::EcV2AllocationBinding &a, VersionedChainId route) {
  EcFragmentAccessV2 f;
  f.identity = a.fragment.identity;
  f.operationId = a.fragment.operation;
  f.vChainId = route;
  f.targetId = a.fragment.placement.target;
  f.integrity = a.fragment.integrity;
  return f;
}
Result<Void> grant(const EcCapabilityV2 &g,
                   const meta::EcV2AllocationBinding &a,
                   const EcSha256 &hash,
                   const meta::EcOwner &owner,
                   EcGrantScope kind,
                   Uuid scope,
                   uint16_t rights,
                   uint16_t version) {
  const auto &c = g.claims;
  const auto &f = a.fragment;
  if (c.version != version || !ecValidDataGrantTime(c) ||
      !same(c.identity, f.identity) || c.fragmentOperationId != f.operation ||
      c.engineUuid != a.engineUuid || c.targetIncarnation != a.targetIncarnation || c.nodeId != f.placement.node ||
      c.chainId != f.placement.chain || c.targetId != f.placement.target || c.integrityDigest != hash ||
      c.expectedLength != f.integrity.wholeLength || c.expectedCrc32c != f.integrity.wholeCrc32c ||
      c.ownerUid != owner.uid || c.clientNamespace != owner.client || c.scopeObject != a.object.incarnation ||
      c.scopeKind != kind || c.scopeId != scope || (c.rights & rights) != rights ||
      (version == kEcReceiverGrantVersion && c.rights != rights) || c.grantId.is_nil())
    return makeError(StatusCode::kTokenMismatch);
  // Shape binding only; each real Storage instance authenticates MAC/expiry.
  return Void{};
}
}  // namespace
Result<std::shared_ptr<const EcRepairPlan>> detail::checkedFileRepairPlan(
    const meta::EcFileRepairAccess &a, const EcTreeRepairRun &r, const meta::EcFileRepairRecord &record) {
  CHECK_RESULT(plan, EcRepairPlan::create(a.plan));
  const auto &p = plan->input();
  const auto &i = r.intent;
  const auto &old = record.child.source;
  if (p.planId != i.selection.planId || p.operationId != i.child || p.ownerUid != i.owner.uid ||
      p.clientNamespace != i.owner.client || p.baseEpoch != i.expectedEpoch || p.baseRevision != old.revision ||
      p.logicalLength != old.logicalLength || p.logicalSha256 != old.contentSha256 ||
      p.maxBlocksInFlight != i.selection.maxBlocksInFlight || p.targetCount != std::popcount(i.replacementMask))
    return makeError(StatusCode::kTokenMismatch);
  const auto version = a.writes.front().claims.version;
  if (version != kEcGrantVersionV2 && version != kEcReceiverGrantVersion)
    return makeError(StatusCode::kTokenMismatch, "unsupported full repair authority version");
  const auto present = a.reads.presentMask();
  const uint16_t required = version == kEcReceiverGrantVersion
                                ? uint16_t(meta::kEcAllShards & ~i.replacementMask) : meta::kEcAllShards;
  if (!present || *present != required)
    return makeError(StatusCode::kTokenMismatch, "full repair source grants differ from the healthy shard set");
  std::set<Uuid> ids;
  std::array<EcSha256, 12> sourceDigests;
  for (size_t n = 0; n < 12; ++n) {
    const auto &s = a.sources[n];
    const auto &t = a.targets[n];
    const auto &si = s.fragment.identity;
    const auto &ti = t.fragment.identity;
    // An omitted source credential never omits its allocation. Validate the
    // original creator and physical instance even when that source is lost.
    for (const auto *binding : {&s, &t})
      if (binding->version != meta::kEcBindingCatalogVersion || binding->fragment.operation.is_nil() ||
          binding->writer.client.is_nil() || binding->engineUuid.is_nil() || binding->targetIncarnation.is_nil() ||
          binding->fragment.placement.node == NodeId{} || binding->fragment.placement.chain == ChainId{} ||
          binding->fragment.placement.target == TargetId{})
        return makeError(StatusCode::kTokenMismatch);
    if (s.object != i.object || t.object != i.object || si.object != i.object.incarnation || ti.object != si.object ||
        si.stripe != i.stripe || ti.stripe != i.stripe || si.shard != n || ti.shard != n ||
        si.generation != old.generation || ti.generation != si.generation || t.fragment.operation != i.child ||
        !same(t.writer, i.owner) || t.fragment.integrity != s.fragment.integrity ||
        s.fragment.integrity.wholeLength != plan->shardBytes() || !ids.insert(si.allocation).second)
      return makeError(StatusCode::kTokenMismatch);
    // Both calls validate the complete descriptor against its own identity.
    // Save the source result for the pipeline grant on that same allocation.
    CHECK_RESULT(sourceDigest, digestEcIntegrityV2(si, s.fragment.integrity));
    CHECK_RESULT(targetDigest, digestEcIntegrityV2(ti, t.fragment.integrity));
    sourceDigests[n] = sourceDigest;
    if (*present & (uint16_t{1} << n))
      RETURN_ON_ERROR(grant(a.reads[n], s, sourceDigest, i.owner, EcGrantScope::ReadPin, i.sourcePin,
                            uint16_t(EcGrantRightV2::ReadBlock), version));
    RETURN_ON_ERROR(grant(a.writes[n], t, targetDigest, i.owner, EcGrantScope::WriteOperation, i.child,
                          kEcGrantAllRightsV2, version));
  }
  for (const auto &t : a.targets)
    if (!ids.insert(t.fragment.identity.allocation).second) return makeError(StatusCode::kTokenMismatch);
  for (size_t n = 0; n < 10; ++n) {
    const auto index = i.selection.sourceOrder[n];
    if (index >= a.sources.size() || !(required & (uint16_t{1} << index)))
      return makeError(StatusCode::kTokenMismatch);
    const auto &s = a.sources[index];
    if (!same(p.sources[n], fragment(s))) return makeError(StatusCode::kTokenMismatch);
    RETURN_ON_ERROR(grant(a.pipelineReads[n],
                          s,
                          sourceDigests[index],
                          i.owner,
                          EcGrantScope::WriteOperation,
                          i.child,
                          uint16_t(EcGrantRightV2::ReadBlock), version));
  }
  size_t target = 0;
  for (size_t n = 0; n < 12; ++n)
    if (i.replacementMask & (uint16_t{1} << n))
      if (!same(p.targets[target++], fragment(a.targets[n]))) return makeError(StatusCode::kTokenMismatch);
  const bool helper = i.mode == meta::EcFileRepairMode::HelperChain ||
                      i.mode == meta::EcFileRepairMode::HelperChainDirect;
  if (helper != a.helpers.has_value())
    return makeError(StatusCode::kTokenMismatch);
  if (a.helpers) {
    const auto expected = version == kEcReceiverGrantVersion ? kEcReceiverHelperVersion : kEcHelperVersion;
    for (const auto &h : *a.helpers)
      if (h.claims.version != expected) return makeError(StatusCode::kTokenMismatch, "full repair mixes helper time domains");
  }
  return plan;
}
Result<std::unique_ptr<EcFileRepairClient>> EcFileRepairClient::connect(
    std::shared_ptr<meta::client::MetaClient> m,
    std::shared_ptr<storage::client::StorageClient> s,
    std::shared_ptr<hf3fs::client::ICommonMgmtdClient> g,
    flat::UserInfo u,
    Uuid ns) {
  if (!m || !s || !g || ns.is_nil() || m->clientId().uuid != ns) return makeError(StatusCode::kInvalidArg);
  try {
    auto auth = blockingWait(m->authenticate(u));
    if (!auth) return makeError(std::move(auth.error()));
    auto token = std::move(u.token);
    u = std::move(*auth);
    u.token = std::move(token);
    return std::unique_ptr<EcFileRepairClient>(
        new EcFileRepairClient(std::move(m), std::move(s), std::move(g), std::move(u)));
  } catch (...) {
    return makeError(StatusCode::kIOError);
  }
}
Result<Void> EcFileRepairClient::check(const EcTreeRepairJournal &j, EcStripeControl c) const {
  if (j.readOnly()) return makeError(StatusCode::kInvalidArg, "inspection cannot issue repair RPCs");
  RETURN_ON_ERROR(j.record().validate());
  const auto &o = j.record().intent.owner;
  if (j.poisoned() || o.client != meta_->clientId().uuid || o.uid != user_.uid)
    return makeError(StatusCode::kTokenMismatch);
  RETURN_ON_ERROR(active(c));
  if (c.deadline - std::chrono::steady_clock::now() > std::chrono::hours(1)) return makeError(StatusCode::kInvalidArg);
  return Void{};
}
void EcFileRepairClient::request(meta::EcFileRepairReq &q, const EcTreeRepairRun &r, Uuid id) const {
  q.user = user_;
  q.client = meta_->clientId();
  q.uuid = id;
  q.intent = r.intent;
}
CoTryTask<Void> EcFileRepairClient::copyOne(const meta::EcV2AllocationBinding &s,
                                            const meta::EcV2AllocationBinding &t,
                                            EcCapabilityV2 read,
                                            EcCapabilityV2 write,
                                            EcStripeControl c, EcRepairObservation *observation,
                                            bool probePrefix) {
  CO_RETURN_ON_ERROR(active(c));
  auto tr = route(*mgmtd_, t.endpoint().controlEndpoint());
  CO_RETURN_ON_ERROR(tr);
  // checkedFileRepairPlan bound both allocations to the same content. Check
  // the independent whole CRC before any target RPC, including a retry.
  const auto &descriptor = t.fragment.integrity;
  CO_RETURN_ON_ERROR(validateEcReadbackDescriptorV2(t.fragment.identity, descriptor));
  EcBeginStageV2Req begin;
  begin.request = access(t, *tr);
  begin.grant = write;
  storage::EcStageProgress progress;
  bool probeUnconfirmed = false;
  if (probePrefix) {
    // Query can only reduce prefetch. Begin must still match the writer,
    // Reconcile must attest to this prefix, and Seal must return a valid
    // receipt before the caller can record success.
    CO_RETURN_ON_ERROR(active(c));
    auto observed = co_await storage_->queryEcStageV2Controlled({begin.request, write}, options(c, observation));
    if (observed) {
      CO_RETURN_ON_ERROR(validateEcStageStateV2(*observed, begin.request, write.claims));
      if (observed->state == 3) co_return makeError(StatusCode::kTokenStale);
      if (!progress.observe(*observed)) co_return makeError(StorageCode::kEcSealOutcomeUnknown);
      probeUnconfirmed = observed->needsReconcile;
    } else if (observed.error().code() != StorageCode::kChunkMetadataNotFound &&
               observed.error().code() != StorageCode::kEcSealOutcomeUnknown) {
      co_return makeError(std::move(observed.error()));
    }
    // A failed initial reservation can leave a held position with no
    // visible record. Query alone cannot resolve it. Keep the source read
    // and the original Begin/Reconcile writer check in that case.
  }
  std::array<EcSlicePayloadV2, kEcIntegrityMaxBlocks> blocks;
  const auto firstRead = progress.nextBlock();
  if (firstRead < descriptor.blockCount) {
    // A pending block is outside the durable prefix. Verify every required
    // source block before Begin, including the one named by its intent.
    // Later observations cannot move the accepted prefix backwards.
    auto sr = route(*mgmtd_, s.endpoint().controlEndpoint());
    CO_RETURN_ON_ERROR(sr);
    // Only blockIndex varies for this immutable source. Each RPC owns its
    // request, and each reply still has to match the exact requested block.
    CO_RETURN_ON_ERROR(active(c));
    auto q = makeEcReadBlockRequest(
        {s.fragment.identity, s.fragment.operation, s.endpoint().controlEndpoint(), s.fragment.integrity},
        read,
        *sr,
        firstRead);
    CO_RETURN_ON_ERROR(q);
    if (q->request.integrity != descriptor) co_return makeError(StatusCode::kTokenMismatch);
    for (uint32_t b = firstRead; b < descriptor.blockCount; ++b) {
      CO_RETURN_ON_ERROR(active(c));
      q->blockIndex = b;
      EcRepairObservation::Scope readMetric(observation, EcRepairPoint::CopyRead);
      readMetric.noteInvocation();
      auto value = co_await storage_->readEcBlockV2Controlled(*q, options(c, observation));
      CO_RETURN_ON_ERROR(value);
      CO_RETURN_ON_ERROR(validateEcReadBlockV2(*value, *q));
      readMetric.validated(value->payload.data.size());
      readMetric.success();
      readMetric.finish();
      blocks[b] = std::move(value->payload);
    }
  }
  // A failed barrier or writer recheck cannot settle an earlier lost Begin.
  // Keep the original status (including its cause) until both checks succeed.
  std::optional<Status> unresolved;
  const auto failure = [&unresolved](Status error) {
    if (unresolved) return makeError(std::move(*unresolved));
    return makeError(std::move(error));
  };
  bool invoked = false;
  try {
    CO_RETURN_ON_ERROR(active(c));
    invoked = true;
    EcRepairObservation::Scope beginMetric(observation, EcRepairPoint::CopyBegin);
    beginMetric.noteInvocation();
    auto state = co_await storage_->beginEcStageV2Controlled(begin, options(c, observation));
    if (state) {
      CO_RETURN_ON_ERROR(validateEcStageStateV2(*state, begin.request, write.claims));
      if (!progress.observe(*state)) {
        if (!detail::isUnconfirmedCopyPredecessor(progress, probeUnconfirmed, *state))
          co_return makeError(StorageCode::kEcSealOutcomeUnknown);
        // Retain Query as the lower bound. A previous slot cannot establish
        // the writer at the higher revision, even if Reconcile succeeds.
        unresolved.emplace(StorageCode::kEcSealOutcomeUnknown);
      }
      beginMetric.success();
    } else {
      if (state.error().code() != StorageCode::kEcSealOutcomeUnknown)
        co_return makeError(std::move(state.error()));
      unresolved.emplace(std::move(state.error()));
    }
    beginMetric.finish();
    // Empty, confirmed reservations have no prefix to reuse. Append checks
    // the allocation under the slot lock and verifies any racing duplicate.
    // Reopened or uncertain reservations still require the original barrier.
    if (!state || !storage::EcStageProgress::confirmedEmpty(*state)) {
      if (auto ready = active(c); !ready) co_return failure(std::move(ready.error()));
      EcRepairObservation::Scope reconcileMetric(observation, EcRepairPoint::CopyReconcile);
      reconcileMetric.noteInvocation();
      state = co_await storage_->reconcileEcStageV2Controlled({begin.request, write}, options(c, observation));
      if (!state) co_return failure(std::move(state.error()));
      auto valid = validateEcStageStateV2(*state, begin.request, write.claims);
      if (!valid) co_return failure(std::move(valid.error()));
      if (state->needsReconcile || !progress.observe(*state))
        co_return failure(Status(StorageCode::kEcSealOutcomeUnknown));
      if (state->state == 3) co_return makeError(StatusCode::kTokenStale);
      reconcileMetric.success();
      reconcileMetric.finish();
      if (unresolved) {
        // Only Begin matches the full writer spec. A lost or lagging response
        // requires the same writer and revision before prefix reuse.
        if (auto ready = active(c); !ready) co_return failure(std::move(ready.error()));
        EcRepairObservation::Scope retry(observation, EcRepairPoint::CopyBegin);
        retry.noteInvocation();
        auto bound = co_await storage_->beginEcStageV2Controlled(begin, options(c, observation));
        if (!bound || !validateEcStageStateV2(*bound, begin.request, write.claims) || !progress.confirms(*bound))
          co_return makeError(std::move(*unresolved));
        unresolved.reset();
        retry.success();
      }
    }
    // Reconcile confirms the existing allocation but deliberately retains a
    // pending block intent. Replay from its confirmed prefix using the same
    // verified source bytes; Storage checks the original bound block proof.
    // Rejecting pendingBlock here would make an interrupted healthy copy
    // impossible to resume, even after every durability barrier succeeded.
    if (state->state == 1)
      for (uint32_t b = progress.nextBlock(); b < descriptor.blockCount; ++b) {
        CO_RETURN_ON_ERROR(active(c));
        EcAppendStageV2Req q;
        q.request = begin.request;
        q.grant = write;
        q.blockIndex = b;
        q.payload = std::move(blocks[b]);
        EcRepairObservation::Scope appendMetric(observation, EcRepairPoint::CopyAppend);
        appendMetric.noteInvocation(q.payload.data.size());
        auto added = co_await storage_->appendEcStageV2Controlled(std::move(q), options(c, observation));
        if (!added) co_return makeError(std::move(added.error()));
        CO_RETURN_ON_ERROR(validateEcStageStateV2(*added, begin.request, write.claims));
        if (added->needsReconcile || added->pendingBlock || added->state != 1 || !progress.observe(*added) ||
            added->prefixBytes < (b * kEcIntegrityBlockBytes + descriptor.blocks[b].validLength))
          co_return makeError(StorageCode::kEcSealOutcomeUnknown);
        appendMetric.success();
      }
    CO_RETURN_ON_ERROR(active(c));
    EcRepairObservation::Scope sealMetric(observation, EcRepairPoint::CopySeal);
    sealMetric.noteInvocation();
    auto sealed = co_await storage_->sealEcStageV2Controlled({begin.request, write}, options(c, observation));
    if (!sealed) co_return makeError(std::move(sealed.error()));
    CO_RETURN_ON_ERROR(validateEcReceiptV2(*sealed, begin.request, write.claims));
    CO_RETURN_ON_ERROR(active(c));
    sealMetric.success();
    co_return Void{};
  } catch (...) {
    co_return failure(Status(invoked ? StorageCode::kEcSealOutcomeUnknown : StatusCode::kIOError));
  }
}
CoTryTask<Void> EcFileRepairClient::transfer(meta::EcFileRepairAccess a,
                                           std::shared_ptr<const EcRepairPlan> plan,
                                           const EcTreeRepairRun &r, EcStripeControl c,
                                           EcRepairObservation *observation,
                                           uint32_t healthyCopyWindow, EcClientSourceOrder sourceOrder,
                                           std::optional<EcHelperDirectDelegation> direct, bool reusePrefix,
                                           EcClientAppendPolicy appendPolicy) {
  CO_RETURN_ON_ERROR(active(c));
  if ((r.intent.mode == meta::EcFileRepairMode::HelperChainDirect) != direct.has_value())
    co_return makeError(StatusCode::kTokenMismatch);
  // Keep the exact plan validated against the accepted record and delegation.
  EcRepairNativeBindings bindings;
  for (size_t n = 0; n < 10; ++n) {
    const auto &s = a.sources[r.intent.selection.sourceOrder[n]];
    auto v = route(*mgmtd_, s.endpoint().controlEndpoint());
    CO_RETURN_ON_ERROR(v);
    auto q = makeEcReadBlockRequest(
        {s.fragment.identity, s.fragment.operation, s.endpoint().controlEndpoint(), s.fragment.integrity},
        a.pipelineReads[n],
        *v,
        0);
    CO_RETURN_ON_ERROR(q);
    bindings.sources[n] = std::move(*q);
  }
  size_t index = 0;
  for (size_t n = 0; n < 12; ++n)
    if (r.intent.replacementMask & (uint16_t{1} << n)) {
      auto v = route(*mgmtd_, a.targets[n].endpoint().controlEndpoint());
      CO_RETURN_ON_ERROR(v);
      bindings.targets[index++] = {access(a.targets[n], *v), a.writes[n]};
    }
  auto transport = NativeEcRepairTransport::create(
      plan, storage_, std::move(bindings), a.helpers, observation, std::move(direct), c.transport, reusePrefix);
  CO_RETURN_ON_ERROR(transport);
  auto mode = r.intent.mode == meta::EcFileRepairMode::CentralSerial    ? EcRepairMode::CentralSerial
              : r.intent.mode == meta::EcFileRepairMode::ClientPipeline ? EcRepairMode::ClientPipeline
                                                                        : EcRepairMode::HelperChain;
  {
    EcRepairObservation::Scope selected(observation, EcRepairPoint::SelectedRepair);
    auto done = co_await EcRepairPipeline::run(
        plan, *transport, mode, {c.deadline, c.cancellation}, executor_, observation,
        r.intent.mode == meta::EcFileRepairMode::HelperChainDirect ? EcRepairDelivery::HelperDirect
                                                                : EcRepairDelivery::ClientAppend,
        sourceOrder, appendPolicy);
    if (!done) co_return makeError(std::move(done.error()));
    selected.success();
  }
  // The selected erasures use the requested real strategy; surviving fragments
  // are separately copied into fresh allocations. This is deliberately visible.
  // These copies cannot have started until every selected target was complete.
  const bool probePrefix = (*transport)->reconciledPrefix() == plan->blockCount();
  co_return co_await detail::copyHealthyShards(r.intent.replacementMask, healthyCopyWindow,
      [&](size_t n) -> CoTryTask<Void> {
        EcRepairObservation::Scope copied(observation, EcRepairPoint::HealthyCopy);
        auto result = co_await copyOne(a.sources[n], a.targets[n], a.reads[n], a.writes[n], c, observation,
                                       probePrefix);
        if (!result) co_return makeError(std::move(result.error()));
        copied.success();
        co_return Void{};
      });
}
CoTryTask<EcRepairSealed> EcFileRepairClient::transferShared(meta::EcSharedFileRepairAccess access,
                                                             const meta::EcFileRepairRecord &record,
                                                             EcStripeControl control,
                                                             EcRepairObservation *observation,
                                                             EcClientSourceOrder sourceOrder,
                                                             std::optional<std::array<EcHelperCapability, 10>> helpers,
                                                             std::optional<EcHelperDirectDelegation> direct,
                                                             bool reusePrefix, EcClientAppendPolicy appendPolicy) {
  CO_RETURN_ON_ERROR(active(control));
  auto plan = EcRepairPlan::create(access.plan);
  CO_RETURN_ON_ERROR(plan);
  const auto &p = (*plan)->input();
  const auto &i = record.intent;
  const auto &slot = record.child.source;
  const auto &id = p.sources.front().identity;
  const bool pinned = i.version == meta::kEcSharedFileRepairVersion &&
                      (i.mode == meta::EcFileRepairMode::CentralSerial || i.mode == meta::EcFileRepairMode::ClientPipeline);
  const bool sharedHelper = i.version == meta::kEcSharedHelperRepairVersion &&
                            (i.mode == meta::EcFileRepairMode::HelperChain || i.mode == meta::EcFileRepairMode::HelperChainDirect);
  if ((!pinned && !sharedHelper) ||
      sharedHelper != helpers.has_value() || (i.mode == meta::EcFileRepairMode::HelperChainDirect) != direct.has_value() ||
      p.planId != i.selection.planId || p.operationId != i.child ||
      p.ownerUid != i.owner.uid || p.clientNamespace != i.owner.client || p.baseEpoch != i.expectedEpoch ||
      p.baseRevision != slot.revision || p.logicalLength != slot.logicalLength || p.logicalSha256 != slot.contentSha256 ||
      id.object != i.object.incarnation || id.stripe != i.stripe || id.generation != slot.generation ||
      p.maxBlocksInFlight != i.selection.maxBlocksInFlight || p.targetCount != std::popcount(i.replacementMask) ||
      access.secondWrite.has_value() != (p.targetCount == 2))
    co_return makeError(StatusCode::kTokenMismatch);
  EcRepairNativeBindings bindings;
  const auto currentRoute = [&](const EcRepairFragment &f) { return route(*mgmtd_, f.endpoint); };
  for (size_t n = 0; n < p.sources.size(); ++n) {
    const auto &s = p.sources[n];
    if (s.identity.shard != i.selection.sourceOrder[n]) co_return makeError(StatusCode::kTokenMismatch);
    auto version = currentRoute(s);
    CO_RETURN_ON_ERROR(version);
    auto read = makeEcReadBlockRequest({s.identity, s.operationId, s.endpoint, s.integrity},
                                       access.sourceReads[n], *version, 0);
    CO_RETURN_ON_ERROR(read);
    bindings.sources[n] = std::move(*read);
  }
  uint16_t remaining = i.replacementMask;
  for (size_t n = 0; n < p.targetCount; ++n) {
    const auto &t = p.targets[n];
    if (t.identity.shard != std::countr_zero(remaining)) co_return makeError(StatusCode::kTokenMismatch);
    remaining &= remaining - 1;
    auto version = currentRoute(t);
    CO_RETURN_ON_ERROR(version);
    auto &req = bindings.targets[n];
    req.request.identity = t.identity;
    req.request.operationId = t.operationId;
    req.request.vChainId = *version;
    req.request.targetId = t.endpoint.targetId;
    req.request.integrity = t.integrity;
    req.grant = n ? std::move(*access.secondWrite) : std::move(access.firstWrite);
  }
  auto transport = sharedHelper
      ? NativeEcRepairTransport::createSharedHelper(*plan, storage_, std::move(bindings), std::move(*helpers),
                                                    observation, std::move(direct), control.transport, reusePrefix)
      : NativeEcRepairTransport::createPinned(*plan, storage_, std::move(bindings), i.sourcePin, observation,
                                              control.transport, control.verifiedPadding, reusePrefix);
  CO_RETURN_ON_ERROR(transport);
  EcRepairObservation::Scope selected(observation, EcRepairPoint::SelectedRepair);
  const auto mode = sharedHelper ? EcRepairMode::HelperChain
                  : i.mode == meta::EcFileRepairMode::CentralSerial ? EcRepairMode::CentralSerial : EcRepairMode::ClientPipeline;
  const auto delivery = i.mode == meta::EcFileRepairMode::HelperChainDirect
                      ? EcRepairDelivery::HelperDirect : EcRepairDelivery::ClientAppend;
  auto sealed = co_await EcRepairPipeline::run(*plan, *transport, mode, {control.deadline, control.cancellation},
                                               executor_, observation, delivery, sourceOrder, appendPolicy);
  if (!sealed) co_return makeError(std::move(sealed.error()));
  selected.success();
  co_return std::move(*sealed);
}
EcTreeRepairOutcome EcFileRepairClient::execute(EcTreeRepairJournal &j,
                                               EcStripeControl c,
                                               uint8_t action,
                                               bool collectMetrics,
                                               uint32_t healthyCopyWindow, EcClientSourceOrder sourceOrder,
                                               bool reusePrefix, EcClientAppendPolicy appendPolicy) {
  EcTreeRepairOutcome out;
  if (healthyCopyWindow == 0 || healthyCopyWindow > detail::kMaxHealthyCopyWindow) {
    out.failure.emplace(StatusCode::kInvalidArg);
    return out;
  }
  std::optional<EcRepairObservation> observation;
  if (collectMetrics) observation.emplace();
  auto *metrics = observation ? &*observation : nullptr;
  bool journalStateObserved = false, hadState = false;
  uint64_t priorSequence = 0;
  // Snapshot BEFORE moving the return value, including Busy/check/query/close.
  // Every instrumented scope has ended before these return sites.
  auto finish = [&] {
    if (metrics) {
      out.metrics = metrics->snapshot();
      out.metrics.action = action;
      out.metrics.journalStateObserved = journalStateObserved;
      out.metrics.hadJournalState = hadState;
      out.metrics.priorJournalSequence = priorSequence;
      out.metrics.configuredWindow = j.record().intent.selection.maxBlocksInFlight;
      out.metrics.blockActorsApplicable = j.record().intent.mode != meta::EcFileRepairMode::CentralSerial;
      out.metrics.cancellationRequested = c.cancellation.isCancellationRequested();
      out.metrics.deadlineExpired = std::chrono::steady_clock::now() >= c.deadline;
    }
    return std::move(out);
  };
  std::unique_lock lock(mutex_, std::try_to_lock);
  if (!lock) {
    out.failure = Status(StorageClientCode::kResourceBusy);
    return finish();
  }
  journalStateObserved = true;
  hadState = j.latest().has_value();
  priorSequence = hadState ? j.latest()->sequence : 0;
  if (hadState) out.progress = j.latest()->progress;
  bool invoked = false;
  auto fail = [&](Status s) {
    out.failure = std::move(s);
    return finish();
  };
  try {
    auto ok = check(j, c);
    if (!ok) return fail(std::move(ok.error()));
    const auto &r = j.record();
    if (action == 1 && c.verifiedPadding && r.intent.version != meta::kEcSharedFileRepairVersion)
      return fail(Status(StatusCode::kInvalidArg, "verified padding requires a pinned client repair"));
    if (reusePrefix && r.intent.mode != meta::EcFileRepairMode::ClientPipeline &&
        r.intent.mode != meta::EcFileRepairMode::HelperChainDirect)
      return fail(Status(StatusCode::kInvalidArg, "prefix reuse requires client pipeline or direct delivery"));
    if (!validClientSourceOrder(sourceOrder, r.intent.mode == meta::EcFileRepairMode::ClientPipeline) ||
        (appendPolicy != EcClientAppendPolicy::Sequential &&
         (appendPolicy != EcClientAppendPolicy::WriteFirst || sourceOrder != EcClientSourceOrder::BlockFirst)))
      return fail(Status(StatusCode::kInvalidArg));
    auto state = j.latest().value_or(EcTreeRepairState{});
    // A previous RPC or journal fsync may have consumed the remaining time.
    // Stop only new calls. Always process and journal an already returned
    // reply, even when cancellation raced a committed mutation.
    auto dispatch = [&](EcRepairPoint point, auto call) -> decltype(call()) {
      if (auto ready = active(c); !ready) return makeError(std::move(ready.error()));
      if (point != EcRepairPoint::Query) invoked = true;
      return observeResult(metrics, point, call, true);
    };
    auto remember = [&](const auto &rsp, Uuid id) -> Result<Void> {
      if (rsp.requestId != id) return makeError(StatusCode::kTokenMismatch);
      state.issued = state.issued || rsp.progress.record.has_value();
      state.progress = rsp.progress;
      RETURN_ON_ERROR(state.validate(r, nullptr));
      out.progress = rsp.progress;
      out.revalidated = true;
      auto saved = observeResult(metrics, EcRepairPoint::Journal, [&] { return j.append(state); });
      if (!saved) return makeError(TransactionCode::kMaybeCommitted, "repair observation not durably journaled");
      return Void{};
    };
    meta::QueryEcFileRepairReq q;
    request(q, r, r.queryRequest);
    auto observed = dispatch(EcRepairPoint::Query, [&] { return blockingWait(meta_->queryEcFileRepair(std::move(q))); });
    if (!observed) return fail(std::move(observed.error()));
    ok = remember(*observed, r.queryRequest);
    if (!ok) return fail(std::move(ok.error()));
    if (action == 0) return finish();
    if (action == 2) {
      if (!state.progress.record) return fail(Status(MetaCode::kNotFound, "missing repair is not cleanup completion"));
      meta::CloseEcFileRepairDebtReq close;
      request(close, r, r.closeRequest);
      close.outputRevocation = r.outputRevocation;
      close.sourceRevocation = r.sourceRevocation;
      auto closed = dispatch(EcRepairPoint::CloseDebt,
                             [&] { return blockingWait(meta_->closeEcFileRepairDebt(std::move(close))); });
      if (!closed) return fail(std::move(closed.error()));
      ok = remember(*closed, r.closeRequest);
      if (!ok) return fail(std::move(ok.error()));
      return finish();
    }
    if (!state.progress.record) {
      // Avoid recording an intention to send Begin if already stopped.
      // dispatch checks again after the write-ahead record is durable.
      if (auto ready = active(c); !ready) return fail(std::move(ready.error()));
      state.issued = true;
      ok = observeResult(metrics, EcRepairPoint::Journal, [&] { return j.append(state); });
      if (!ok) return fail(std::move(ok.error()));
      meta::BeginEcFileRepairReq begin;
      request(begin, r, r.intent.request);
      auto accepted = dispatch(EcRepairPoint::Begin,
                               [&] { return blockingWait(meta_->beginEcFileRepair(std::move(begin))); });
      if (!accepted) return fail(std::move(accepted.error()));
      ok = remember(*accepted, r.intent.request);
      if (!ok) return fail(std::move(ok.error()));
    }
    if (!state.progress.record) return fail(Status(StatusCode::kDataCorruption));
    if (state.progress.record->state == meta::EcFileRepairState::Published) return finish();
    if (state.progress.record->state != meta::EcFileRepairState::Planned) return fail(Status(StatusCode::kTokenStale));
    auto saveTransfer = [&]() -> Result<Void> {
      state.dataComplete = true;
      auto saved = observeResult(metrics, EcRepairPoint::Journal, [&] { return j.append(state); });
      if (!saved) return makeError(TransactionCode::kMaybeCommitted, "fixed targets require reconciliation");
      return Void{};
    };
    const bool sharedHelper = r.intent.version == meta::kEcSharedHelperRepairVersion;
    if (!state.dataComplete && !state.progress.outputClosing &&
        (sharedHelper || r.intent.version == meta::kEcSharedFileRepairVersion)) {
      std::optional<meta::EcSharedFileRepairAccess> access;
      std::optional<std::array<EcHelperCapability, 10>> helpers;
      std::optional<EcHelperDirectDelegation> direct;
      auto prepare = [&](auto req, auto method, auto takeAccess) -> Result<Void> {
        request(req, r, r.prepareRequest);
        auto response = dispatch(EcRepairPoint::Prepare,
                                 [&] { return blockingWait((meta_.get()->*method)(std::move(req))); });
        if (!response) return makeError(std::move(response.error()));
        RETURN_ON_ERROR(remember(*response, r.prepareRequest));
        if (response->access) takeAccess(std::move(*response->access));
        return Void{};
      };
      if (sharedHelper) {
        ok = prepare(meta::PrepareEcSharedHelperRepairReq{}, &meta::client::MetaClient::prepareEcSharedHelperRepair,
                     [&](meta::EcSharedHelperRepairAccess &&a) {
                       access = std::move(a.base);
                       helpers = std::move(a.helpers);
                       direct = std::move(a.delegation);
                     });
      } else {
        ok = prepare(meta::PrepareEcSharedFileRepairReq{}, &meta::client::MetaClient::prepareEcSharedFileRepair,
                     [&](meta::EcSharedFileRepairAccess &&a) { access = std::move(a); });
      }
      if (!ok) return fail(std::move(ok.error()));
      if (!state.progress.record) return fail(Status(StatusCode::kDataCorruption));
      if (state.progress.record->state == meta::EcFileRepairState::Published) return finish();
      if (state.progress.record->state != meta::EcFileRepairState::Planned) return fail(Status(StatusCode::kTokenStale));
      if (!state.progress.outputClosing) {
        if (!access) return fail(Status(StatusCode::kDataCorruption));
        auto sealed = blockingWait(transferShared(std::move(*access), *state.progress.record, c, metrics, sourceOrder,
                                                 std::move(helpers), std::move(direct), reusePrefix, appendPolicy));
        if (!sealed) return fail(std::move(sealed.error()));
        ok = saveTransfer();
        if (!ok) return fail(std::move(ok.error()));
      }
    } else if (!state.dataComplete && !state.progress.outputClosing) {
      std::optional<meta::EcFileRepairAccess> access;
      std::optional<EcHelperDirectDelegation> direct;
      if (r.intent.mode == meta::EcFileRepairMode::HelperChainDirect) {
        meta::PrepareEcFileRepairDirectReq prepare;
        request(prepare, r, r.prepareRequest);
        auto response = dispatch(EcRepairPoint::Prepare,
                                 [&] { return blockingWait(meta_->prepareEcFileRepairDirect(std::move(prepare))); });
        if (!response) return fail(std::move(response.error()));
        ok = remember(*response, r.prepareRequest);
        if (!ok) return fail(std::move(ok.error()));
        if (state.progress.record && state.progress.record->state == meta::EcFileRepairState::Published) return finish();
        if (response->access) {
          access = std::move(response->access->base);
          direct = std::move(response->access->delegation);
        }
      } else {
        meta::AdvanceEcFileRepairReq prepare;
        request(prepare, r, r.prepareRequest);
        prepare.action = meta::EcFileRepairAdvance::Prepare;
        auto response = dispatch(EcRepairPoint::Prepare,
                                 [&] { return blockingWait(meta_->advanceEcFileRepair(std::move(prepare))); });
        if (!response) return fail(std::move(response.error()));
        ok = remember(*response, r.prepareRequest);
        if (!ok) return fail(std::move(ok.error()));
        if (state.progress.record && state.progress.record->state == meta::EcFileRepairState::Published) return finish();
        access = std::move(response->access);
      }
      if (!access || !state.progress.record) return fail(Status(StatusCode::kDataCorruption));
      auto plan = detail::checkedFileRepairPlan(*access, r, *state.progress.record);
      if (!plan) return fail(std::move(plan.error()));
      if (direct) {
        const auto mask = static_cast<uint16_t>((uint32_t{1} << (*plan)->blockCount()) - 1);
        if (direct->directGrant.claims.blockMask != mask) return fail(Status(StatusCode::kTokenMismatch));
        // Public shape/exact-role binding only. Storage authenticates every MAC.
        ok = validateEcHelperDirectDelegation(**plan, *direct, 0);
        if (!ok) return fail(std::move(ok.error()));
      }
      auto moved = blockingWait(transfer(std::move(*access), std::move(*plan), r, c, metrics, healthyCopyWindow, sourceOrder,
                                         std::move(direct), reusePrefix, appendPolicy));
      if (!moved) return fail(std::move(moved.error()));
      ok = saveTransfer();
      if (!ok) return fail(std::move(ok.error()));
    }
    ok = check(j, c);
    if (!ok) return fail(std::move(ok.error()));
    meta::AdvanceEcFileRepairReq publish;
    request(publish, r, r.publishRequest);
    publish.action = meta::EcFileRepairAdvance::Publish;
    auto result = dispatch(EcRepairPoint::Publish,
                           [&] { return blockingWait(meta_->advanceEcFileRepair(std::move(publish))); });
    if (!result) return fail(std::move(result.error()));
    ok = remember(*result, r.publishRequest);
    if (!ok) return fail(std::move(ok.error()));
    return finish();
  } catch (...) {
    return fail(Status(invoked ? TransactionCode::kMaybeCommitted : StatusCode::kIOError));
  }
}
EcTreeRepairOutcome EcFileRepairClient::repair(EcTreeRepairJournal &j, EcStripeControl c, bool collectMetrics) {
  return execute(j, c, 1, collectMetrics);
}
EcTreeRepairOutcome EcFileRepairClient::repair(EcTreeRepairJournal &j, EcStripeControl c, bool collectMetrics,
                                              uint32_t healthyCopyWindow) {
  return execute(j, c, 1, collectMetrics, healthyCopyWindow);
}
EcTreeRepairOutcome EcFileRepairClient::repair(EcTreeRepairJournal &j, EcStripeControl c, bool collectMetrics,
                                              uint32_t healthyCopyWindow, EcClientSourceOrder sourceOrder,
                                              bool reusePrefix) {
  return execute(j, c, 1, collectMetrics, healthyCopyWindow, sourceOrder, reusePrefix);
}
EcTreeRepairOutcome EcFileRepairClient::repair(EcTreeRepairJournal &j, EcStripeControl c, bool collectMetrics,
                                              uint32_t healthyCopyWindow, EcClientSourceOrder sourceOrder,
                                              bool reusePrefix, EcClientAppendPolicy appendPolicy) {
  return execute(j, c, 1, collectMetrics, healthyCopyWindow, sourceOrder, reusePrefix, appendPolicy);
}
EcTreeRepairOutcome EcFileRepairClient::query(EcTreeRepairJournal &j, EcStripeControl c, bool collectMetrics) {
  return execute(j, c, 0, collectMetrics);
}
EcTreeRepairOutcome EcFileRepairClient::closeDebt(EcTreeRepairJournal &j, EcStripeControl c, bool collectMetrics) {
  return execute(j, c, 2, collectMetrics);
}
}  // namespace hf3fs::client::ec
