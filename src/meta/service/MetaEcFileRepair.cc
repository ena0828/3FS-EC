#include "meta/components/EcDrainExchange.h"
#include "meta/store/EcTerminalEvidence.h"
#include <chrono>
#include <set>
#include <type_traits>

#include "MetaOperator.h"
#include "client/storage/EcRmwTransport.h"
#include "meta/components/EcMutationSourceDrain.h"
#include "meta/components/EcRmwPlanIssuer.h"
#include "meta/components/EcRmwPublicationVerifier.h"
#include "meta/store/EcFileExecutionCatalog.h"
#include "meta/store/EcFileRepairCatalog.h"
#include "meta/store/EcSharedRepairCatalog.h"
#include "meta/store/detail/EcFileMutationKeys.h"

namespace hf3fs::meta::server {
namespace {
using Tx = EcFileTreeTxnBudget;
using Control = storage::client::EcRequestControl;
using namespace ec_file_mutation_detail;
EcOwner ownerOf(const ReqBase &r) { return {r.user.uid, r.client.uuid}; }
uint64_t wallSeconds() {
  return uint64_t(
      std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count());
}
Control controlFor(const Config &c) {
  Control r;
  r.transport = c.ec_storage_transport() == "rdma" ? Control::TransportPolicy::RdmaOnly
                                                               : Control::TransportPolicy::TcpOnly;
  r.deadline = std::chrono::steady_clock::now() + c.ec_verify_timeout().asMs();
  return r;
}
Result<Void> ready(const Control &c) {
  if (c.cancellation.isCancellationRequested()) return makeError(StorageClientCode::kRequestCanceled);
  if (std::chrono::steady_clock::now() >= c.deadline) return makeError(StorageClientCode::kTimeout);
  return Void{};
}
template <class R, class Fn>
CoTryTask<R> transaction(kv::IKVEngine &db, Fn fn) {
  bool committing = false;
  try {
    auto raw = db.createReadWriteTransaction();
    if (!raw) co_return makeError(StatusCode::kKVStoreNotFound);
    Tx tx(*raw, Tx::Profile::Repair);
    auto result = co_await fn(tx);
    CO_RETURN_ON_ERROR(result);
    committing = true;
    CO_RETURN_ON_ERROR(co_await tx.commit());
    co_return std::move(*result);
  } catch (const std::bad_alloc &) {
    co_return makeError(committing ? TransactionCode::kMaybeCommitted : StatusCode::kNotEnoughMemory);
  } catch (...) {
    co_return makeError(committing ? TransactionCode::kMaybeCommitted : StatusCode::kIOError);
  }
}
CoTryTask<std::optional<EcFileRepairRecord>> retained(Tx &tx, const EcFileRepairReq &req) {
  auto r = co_await EcFileRepairCatalog::query(tx, ownerOf(req), req.intent.object, req.intent.operation);
  CO_RETURN_ON_ERROR(r);
  if (*r && !same((**r).intent, req.intent)) co_return makeError(StatusCode::kTokenMismatch);
  co_return r;
}
// Capture only the inputs needed across the sampling RPC. A first
// reservation has no allocation IDs yet. Renewals must reuse their plan
// even if the administrator has changed the pool since the first issue.
struct FullRepairProjection {
  std::optional<storage::EcSha256> previous;
  EcFileExecutionCatalog::TrustedPool targets{};
  EcV2AllocationBindings sources{};
  std::set<storage::NodeId> nodes;

  CoTryTask<Void> inspect(Tx &tx, const EcFileRepairRecord &repair, const EcV2Coordinator &coordinator) {
    const auto &i = repair.intent;
    auto raw = co_await tx.get(idKey(kv::KeyPrefix::EcFileExecution, i.object, i.child));
    CO_RETURN_ON_ERROR(raw);
    if (*raw) {
      auto old = co_await EcFileExecutionCatalog::get(tx, i.owner, i.object, i.child);
      CO_RETURN_ON_ERROR(old);
      if (old->record.ownerKind != EcFileExecutionOwner::Repair || !old->plan)
        co_return makeError(StatusCode::kTokenMismatch);
      if (old->record.drain || (old->record.state != EcFileExecutionState::Reserved &&
                                old->record.state != EcFileExecutionState::Bound))
        co_return makeError(StatusCode::kTokenStale);
      previous = old->plan->digest();
      for (size_t n = 0; n < targets.size(); ++n) {
        nodes.insert(old->record.candidates[n].endpoint.placement.node);
        if (!(i.replacementMask & (uint16_t{1} << n))) nodes.insert(old->plan->input().sources[n].endpoint.nodeId);
      }
    } else {
      auto pool = coordinator.pool();
      CO_RETURN_ON_ERROR(pool);
      auto pin = co_await EcTreeSourcePinCatalog::query(tx, EcFileRepairCatalog::sourceIntent(repair));
      CO_RETURN_ON_ERROR(pin);
      if (pin->issuanceSequence) co_return makeError(StatusCode::kDataCorruption);
      targets = std::move(*pool);
      sources = std::move(pin->allocations);
      for (size_t n = 0; n < targets.size(); ++n) {
        nodes.insert(targets[n].placement.node);
        if (!(i.replacementMask & (uint16_t{1} << n))) nodes.insert(sources[n].fragment.placement.node);
      }
    }
    co_return Void{};
  }

  bool matches(const EcFileExecutionObservation &bound) const {
    if (!bound.plan || !bound.record.allocations || bound.record.state != EcFileExecutionState::Bound ||
        bound.record.ownerKind != EcFileExecutionOwner::Repair || bound.record.drain) return false;
    if (previous) return *previous == bound.plan->digest();
    for (size_t n = 0; n < sources.size(); ++n) {
      const auto &a = sources[n];
      const auto &s = bound.plan->input().sources[n];
      if (targets[n] != bound.record.candidates[n].endpoint ||
          !storage::ec_rmw_detail::sameEndpoint(s.endpoint, a.endpoint().controlEndpoint()) ||
          s.operationId != a.fragment.operation || s.writerNamespace != a.writer.client ||
          !same(s.identity, a.fragment.identity) || !same(s.integrity, a.fragment.integrity))
        return false;
    }
    return true;
  }
};
CoTryTask<EcFileRepairRsp> observe(Tx &tx, const EcFileRepairReq &req, const storage::EcScopeControlKey &control) {
  auto r = co_await retained(tx, req);
  CO_RETURN_ON_ERROR(r);
  EcFileRepairRsp out;
  out.requestId = req.uuid;
  out.progress.record = *r;
  if (!*r) co_return out;
  const auto &i = req.intent;
  auto raw = co_await tx.get(idKey(kv::KeyPrefix::EcFileExecution, i.object, i.child));
  CO_RETURN_ON_ERROR(raw);
  const bool sharedExecution = *raw && EcSharedRepairCatalog::hasTag(**raw);
  if (sharedExecution) {
    EcFileOutputIdentity id;
    id.object = i.object;
    id.owner = ownerOf(req);
    id.parent = i.operation;
    id.child = i.child;
    id.ownerKind = EcFileOutputOwner::Repair;
    auto shared = co_await EcSharedRepairCatalog::observe(tx, id, control);
    CO_RETURN_ON_ERROR(shared);
    // The public projection verifies both scopes in this transaction.
    if (!same(shared->repair, **r) ||
        (((**r).state == EcFileRepairState::Published) != (shared->state == EcSharedRepairState::Published)))
      co_return makeError(StatusCode::kDataCorruption);
    out.progress.sourceReleased = shared->sourceReleased;
    out.progress.outputClosing = shared->state == EcSharedRepairState::Closing || shared->state == EcSharedRepairState::Drained;
    out.progress.outputDrained = shared->state == EcSharedRepairState::Drained ||
                                 shared->state == EcSharedRepairState::Published || shared->state == EcSharedRepairState::Aborted;
  } else if (*raw && !EcFileRepairCatalog::hasSharedLayoutTag(**raw)) {
    auto e = co_await EcFileExecutionCatalog::observe(tx, (**r).child, EcFileExecutionOwner::Repair, control);
    CO_RETURN_ON_ERROR(e);
    out.progress.outputClosing = e->state == EcFileExecutionState::Closing || e->state == EcFileExecutionState::Drained;
    out.progress.outputDrained = e->drained();
    out.progress.sourceReleased = e->sourceReleased;
  } else {
    if ((**r).state == EcFileRepairState::Published) co_return makeError(StatusCode::kDataCorruption);
    out.progress.outputDrained = (**r).state == EcFileRepairState::Aborted;
    if (*raw) {
      auto chosen = co_await EcFileRepairCatalog::getSharedLayout(tx, ownerOf(req), i.object, i.child);
      CO_RETURN_ON_ERROR(chosen);
      out.progress.outputDrained &= !chosen->activeNewAllocations;
    }
    auto source = co_await EcTreeSourcePinCatalog::observe(tx, EcFileRepairCatalog::sourceIntent(**r), control);
    CO_RETURN_ON_ERROR(source);
    if (!*raw && source->issuanceSequence)
      co_return makeError(StatusCode::kDataCorruption, "issued repair lost its execution");
    out.progress.sourceReleased = source->state == EcTreeSourcePinState::Released;
  }
  if (!out.progress.validPhase()) co_return makeError(StatusCode::kDataCorruption);
  co_return out;
}
CoTryTask<EcFileRepairDirectRsp> observeDirect(Tx &tx, const EcFileRepairReq &req,
                                              const storage::EcScopeControlKey &control) {
  auto observed = co_await observe(tx, req, control);
  CO_RETURN_ON_ERROR(observed);
  EcFileRepairDirectRsp out;
  out.requestId = observed->requestId;
  out.progress = std::move(observed->progress);
  co_return out;
}
CoTryTask<Void> closeDebt(kv::IKVEngine &db,
                          storage::client::StorageClient &storage,
                          const EcV2Coordinator &coordinator,
                          const CloseEcFileRepairDebtReq &req,
                          const Control &control,
                          uint32_t sourceBatch) {
  const auto owner = ownerOf(req);
  const auto &i = req.intent;
  // Logical fencing and missing-execution observation share the transaction.
  // On an existing candidate, startCancelClosing fences via the repair typed resolver.
  auto child = co_await transaction<EcFileRepairRecord>(db, [&](Tx &tx) -> CoTryTask<EcFileRepairRecord> {
    auto r = co_await retained(tx, req);
    CO_RETURN_ON_ERROR(r);
    if (!*r) co_return makeError(MetaCode::kNotFound, "missing repair is not debt completion");
    if ((**r).state != EcFileRepairState::Published) {
      auto aborted = co_await EcFileRepairCatalog::abort(tx, owner, i.object, i.operation);
      CO_RETURN_ON_ERROR(aborted);
      co_return std::move(*aborted);
    }
    co_return std::move(**r);
  });
  CO_RETURN_ON_ERROR(child);
  auto candidate = co_await transaction<std::optional<EcV2DrainRecord>>(
      db,
      [&](Tx &tx) -> CoTryTask<std::optional<EcV2DrainRecord>> {
        auto r = co_await retained(tx, req);
        CO_RETURN_ON_ERROR(r);
        if (!*r || (**r).state == EcFileRepairState::Planned) co_return makeError(StatusCode::kTokenStale);
        auto raw = co_await tx.get(idKey(kv::KeyPrefix::EcFileExecution, i.object, i.child));
        CO_RETURN_ON_ERROR(raw);
        if (!*raw || EcFileRepairCatalog::hasSharedLayoutTag(**raw)) {
          if ((**r).state != EcFileRepairState::Aborted) co_return makeError(StatusCode::kDataCorruption);
          if (*raw) {
            auto chosen = co_await EcFileRepairCatalog::getSharedLayout(tx, owner, i.object, i.child);
            CO_RETURN_ON_ERROR(chosen);
            if (chosen->activeNewAllocations) co_return makeError(StatusCode::kTokenStale);
          } else {
            // Never discharge an issued output as unreserved. The parent
            // fence stays committed, but its input must remain protected.
            auto source = co_await EcTreeSourcePinCatalog::query(tx, EcFileRepairCatalog::sourceIntent(**r));
            CO_RETURN_ON_ERROR(source);
            if (source->issuanceSequence)
              co_return makeError(StatusCode::kDataCorruption, "issued repair lost its execution");
          }
          // No format-v1 shared choice can issue an output grant. The
          // independent source pin still goes through the actual T2 below.
          co_return std::nullopt;
        }
        if (isEcSharedRepairVersion(i.version)) {
          auto e = co_await EcSharedRepairCatalog::get(tx, owner, i.object, i.child);
          CO_RETURN_ON_ERROR(e);
          if (e->state == EcSharedRepairState::Published || e->state == EcSharedRepairState::Aborted) co_return e->drain;
          const auto revocation = e->drain ? e->drain->identity.revocationId : req.outputRevocation;
          auto d = co_await EcSharedRepairCatalog::startCancelClosing(tx, owner, i.object, i.child, coordinator.authority(), revocation);
          CO_RETURN_ON_ERROR(d);
          co_return std::optional<EcV2DrainRecord>{std::move(*d)};
        }
        auto e = co_await EcFileExecutionCatalog::get(tx, owner, i.object, i.child);
        CO_RETURN_ON_ERROR(e);
        if (e->record.ownerKind != EcFileExecutionOwner::Repair) co_return makeError(StatusCode::kDataCorruption);
        if (e->record.state == EcFileExecutionState::Published || e->record.state == EcFileExecutionState::Aborted) {
          if (!e->record.drain) co_return makeError(StatusCode::kDataCorruption);
          co_return e->record.drain;
        }
        const auto revoke = e->record.drain ? e->record.drain->identity.revocationId : req.outputRevocation;
        auto closing = co_await EcFileExecutionCatalog::startCancelClosing(tx,
                                                                           owner,
                                                                           i.object,
                                                                           i.child,
                                                                           coordinator.authority(),
                                                                           revoke);
        CO_RETURN_ON_ERROR(closing);
        co_return std::optional<EcV2DrainRecord>{std::move(*closing)};
      });
  CO_RETURN_ON_ERROR(candidate);
  if (*candidate) {
    const auto frozen = **candidate;
    EcDrainRound round(coordinator.controlAuthorization());
    for (size_t n = 0; n < frozen.identity.endpoints.count; ++n) {
      if (ecTerminalAt(frozen, n)) continue;
      auto retired = co_await transaction<EcV2DrainRecord>(db, [&](Tx &tx) {
        if (isEcSharedRepairVersion(i.version))
          return EcSharedRepairCatalog::recordRetirement(tx, owner, i.object, i.child, n, coordinator.controlKey());
        return EcFileExecutionCatalog::recordRetirement(tx, owner, i.object, i.child, n, coordinator.controlKey());
      });
      CO_RETURN_ON_ERROR(retired);
      if (ecTerminalAt(*retired, n)) continue;
      CO_RETURN_ON_ERROR(ready(control));
      auto observation = co_await round.revoke(storage, *retired, n, coordinator.controlKey(), wallSeconds, control);
      CO_RETURN_ON_ERROR(observation);
      if (observation->ack.claims.state != storage::EcScopeControlState::Drained)
        co_return makeError(StorageClientCode::kResourceBusy);
      CO_RETURN_ON_ERROR(co_await transaction<Void>(db, [&](Tx &tx) -> CoTryTask<Void> {
        const auto &key = coordinator.controlKey();
        const auto &request = observation->request;
        const auto &ack = observation->ack;
        auto stored = isEcSharedRepairVersion(i.version)
                          ? co_await EcSharedRepairCatalog::recordAck(tx, owner, i.object, i.child, n, key, request, ack)
                          : co_await EcFileExecutionCatalog::recordAck(tx, owner, i.object, i.child, n, key, request, ack);
        CO_RETURN_ON_ERROR(stored);
        co_return Void{};
      }));
    }
    CO_RETURN_ON_ERROR(co_await transaction<Void>(db, [&](Tx &tx) -> CoTryTask<Void> {
      if (isEcSharedRepairVersion(i.version)) {
        auto done = co_await EcSharedRepairCatalog::finishDrain(tx, owner, i.object, i.child, coordinator.controlKey());
        CO_RETURN_ON_ERROR(done);
        if (done->state != EcSharedRepairState::Aborted && done->state != EcSharedRepairState::Published)
          co_return makeError(StatusCode::kTokenStale);
        co_return Void{};
      }
      auto done = co_await EcFileExecutionCatalog::finishDrain(tx, owner, i.object, i.child, coordinator.controlKey());
      CO_RETURN_ON_ERROR(done);
      if (done->record.state != EcFileExecutionState::Aborted && done->record.state != EcFileExecutionState::Published)
        co_return makeError(StatusCode::kTokenStale);
      co_return Void{};
    }));
  }
  // Only after candidate/worker T2 (or a fenced never-issued candidate) may the
  // independently retained old-source scope stop accepting its own requests.
  const auto pin = EcFileRepairCatalog::sourceIntent(*child);
  auto source = co_await transaction<EcV2DrainRecord>(db, [&](Tx &tx) {
    return EcTreeSourcePinCatalog::startClosing(tx, pin, coordinator.authority(), req.sourceRevocation);
  });
  CO_RETURN_ON_ERROR(source);
  CO_RETURN_ON_ERROR(co_await ec_tree_detail::drainMutationSource(
      db, Tx::Profile::Repair, storage, coordinator.controlKey(), pin, std::move(*source), wallSeconds, control,
      sourceBatch, coordinator.controlAuthorization()));
  CO_RETURN_ON_ERROR(co_await transaction<Void>(db, [&](Tx &tx) -> CoTryTask<Void> {
    auto released = co_await EcTreeSourcePinCatalog::finishRelease(tx, pin, coordinator.controlKey());
    CO_RETURN_ON_ERROR(released);
    co_return Void{};
  }));
  co_return Void{};
}
}  // namespace
CoTryTask<EcFileRepairRsp> MetaOperator::beginEcFileRepair(BeginEcFileRepairReq req) {
  CO_RETURN_ON_ERROR(co_await authenticateEcFileSession(req));
  req.intent.owner = ownerOf(req);
  CO_RETURN_ON_ERROR(req.valid());
  if (config_.readonly()) co_return makeError(StatusCode::kReadOnlyMode);
  co_return co_await transaction<EcFileRepairRsp>(*kvEngine_, [&](Tx &tx) -> CoTryTask<EcFileRepairRsp> {
    auto r = co_await EcFileRepairCatalog::begin(tx, req.intent);
    CO_RETURN_ON_ERROR(r);
    co_return co_await observe(tx, req, ecV2Coordinator_->controlKey());
  });
}
CoTryTask<EcFileRepairRsp> MetaOperator::queryEcFileRepair(QueryEcFileRepairReq req) {
  CO_RETURN_ON_ERROR(co_await authenticateEcFileSession(req));
  req.intent.owner = ownerOf(req);
  CO_RETURN_ON_ERROR(req.valid());
  co_return co_await transaction<EcFileRepairRsp>(*kvEngine_, [&](Tx &tx) {
    tx.reuseProgressReads();
    return observe(tx, req, ecV2Coordinator_->controlKey());
  });
}
CoTryTask<EcFileRepairRsp> MetaOperator::advanceEcFileRepair(AdvanceEcFileRepairReq req) {
  CO_RETURN_ON_ERROR(co_await authenticateEcFileSession(req));
  req.intent.owner = ownerOf(req);
  CO_RETURN_ON_ERROR(req.valid());
  if (config_.readonly()) co_return makeError(StatusCode::kReadOnlyMode);
  const auto &i = req.intent;
  const auto owner = ownerOf(req);
  if (req.action == EcFileRepairAdvance::Prepare) {
    auto prepared = co_await prepareEcFileRepair(req);
    CO_RETURN_ON_ERROR(prepared);
    EcFileRepairRsp out;
    out.requestId = prepared->requestId;
    out.progress = std::move(prepared->progress);
    if (prepared->access) out.access = std::move(prepared->access->base);
    co_return out;
  }
  auto before = co_await transaction<EcFileRepairRecord>(*kvEngine_, [&](Tx &tx) -> CoTryTask<EcFileRepairRecord> {
    auto r = co_await retained(tx, req);
    CO_RETURN_ON_ERROR(r);
    if (!*r) co_return makeError(MetaCode::kNotFound);
    co_return std::move(**r);
  });
  CO_RETURN_ON_ERROR(before);
  if (before->state == EcFileRepairState::Aborted) co_return makeError(StatusCode::kTokenStale);
  auto inspect = [&](Tx &tx) {
    tx.reuseProgressReads();
    return observe(tx, req, ecV2Coordinator_->controlKey());
  };
  if (before->state == EcFileRepairState::Published)
    co_return co_await transaction<EcFileRepairRsp>(*kvEngine_, inspect);
  if (req.action == EcFileRepairAdvance::Publish) {
    if (isEcSharedRepairVersion(i.version)) {
      CO_RETURN_ON_ERROR(co_await ecRmwVerifier_->publishSharedRepair(i.object, owner, i.child, controlFor(config_)));
      co_return co_await transaction<EcFileRepairRsp>(*kvEngine_, inspect);
    }
    auto proof = co_await ecRmwVerifier_->verify(i.object, owner, i.child, controlFor(config_));
    CO_RETURN_ON_ERROR(proof);
    CO_RETURN_ON_ERROR(co_await transaction<Void>(*kvEngine_, [&](Tx &tx) -> CoTryTask<Void> {
      auto done = co_await EcFileRepairCatalog::publish(tx, owner, i.object, i.operation, **proof);
      CO_RETURN_ON_ERROR(done);
      co_return Void{};
    }));
    co_return co_await transaction<EcFileRepairRsp>(*kvEngine_, inspect);
  }
  co_return makeError(StatusCode::kInvalidArg);
}
CoTryTask<EcFileRepairDirectRsp> MetaOperator::prepareEcFileRepairDirect(PrepareEcFileRepairDirectReq req) {
  CO_RETURN_ON_ERROR(co_await authenticateEcFileSession(req));
  req.intent.owner = ownerOf(req);
  CO_RETURN_ON_ERROR(req.valid());
  if (config_.readonly()) co_return makeError(StatusCode::kReadOnlyMode);
  co_return co_await prepareEcFileRepair(req);
}
CoTryTask<EcFileRepairDirectRsp> MetaOperator::prepareEcFileRepair(const EcFileRepairReq &req) {
  // The public entry already authenticated the session, normalized owner and
  // validated mode/action. Both Prepare protocols share one issuance sequence.
  const auto &i = req.intent;
  const auto owner = ownerOf(req);
  const bool receiver = !config_.ec_v2_stage_legacy_timing();
  auto control = controlFor(config_);
  control.cancellation = co_await folly::coro::co_current_cancellation_token;
  FullRepairProjection projection;
  auto before = co_await transaction<EcFileRepairRecord>(*kvEngine_, [&](Tx &tx) -> CoTryTask<EcFileRepairRecord> {
    auto r = co_await retained(tx, req);
    CO_RETURN_ON_ERROR(r);
    if (!*r) co_return makeError(MetaCode::kNotFound);
    if (receiver && (**r).state == EcFileRepairState::Planned)
      CO_RETURN_ON_ERROR(co_await projection.inspect(tx, **r, *ecV2Coordinator_));
    co_return std::move(**r);
  });
  CO_RETURN_ON_ERROR(before);
  if (before->state == EcFileRepairState::Aborted) co_return makeError(StatusCode::kTokenStale);
  if (before->state == EcFileRepairState::Published)
    co_return co_await transaction<EcFileRepairDirectRsp>(*kvEngine_, [&](Tx &tx) {
      tx.reuseProgressReads();
      return observeDirect(tx, req, ecV2Coordinator_->controlKey());
    });
  std::optional<EcReceiverClocks> clocks;
  if (receiver) {
    auto samples = co_await EcReceiverClocks::collect(*ecRmwStorage_, *ecV2Coordinator_->sharedDataKey(),
                                                      std::move(projection.nodes), config_.ec_rmw_grant_ttl_seconds(),
                                                      std::move(control));
    CO_RETURN_ON_ERROR(samples);
    clocks.emplace(std::move(*samples));
  }
  auto bound = co_await transaction<EcFileExecutionObservation>(
      *kvEngine_, [&](Tx &tx) -> CoTryTask<EcFileExecutionObservation> {
    auto r = co_await retained(tx, req);
    CO_RETURN_ON_ERROR(r);
    if (!*r || (**r).state != EcFileRepairState::Planned) co_return makeError(StatusCode::kTokenStale);
    auto old = co_await tx.get(idKey(kv::KeyPrefix::EcFileExecution, i.object, i.child));
    CO_RETURN_ON_ERROR(old);
    if (receiver && old->has_value() != projection.previous.has_value())
      co_return makeError(StatusCode::kTokenMismatch, "repair changed during receiver sampling");
    if (!*old) {
      if (!receiver) {
        auto pool = ecV2Coordinator_->pool();
        CO_RETURN_ON_ERROR(pool);
        projection.targets = std::move(*pool);
      }
      auto reserved = co_await EcFileExecutionCatalog::reserveExecution(
          tx, owner, i.object, i.child, projection.targets, 0, EcFileExecutionOwner::Repair);
      CO_RETURN_ON_ERROR(reserved);
    }
    auto result = co_await EcFileExecutionCatalog::bindRepairOutput(tx, owner, i.object, i.child);
    CO_RETURN_ON_ERROR(result);
    if (clocks) {
      if (!projection.matches(*result)) co_return makeError(StatusCode::kTokenMismatch);
      CO_RETURN_ON_ERROR(clocks->check());
    }
    co_return std::move(*result);
  });
  CO_RETURN_ON_ERROR(bound);
  // Binding already advances both issuance sequences. Sign only the
  // committed observation. Legacy deployments retain their original flow.
  auto authorize = [&]() -> CoTryTask<EcRmwIssuedExecution> {
    if (clocks) co_return ecRmwIssuer_->signFullRepair(std::move(*bound), i, *clocks);
    co_return co_await ecRmwIssuer_->issue(i.object, owner, i.child);
  };
  auto issued = co_await authorize();
  CO_RETURN_ON_ERROR(issued);
  if (issued->observed.record.ownerKind != EcFileExecutionOwner::Repair || !issued->reads || !issued->repairReads ||
      !issued->writes || !issued->observed.record.allocations)
    co_return makeError(StatusCode::kDataCorruption);
  auto output = co_await transaction<EcFileRepairDirectRsp>(*kvEngine_, [&](Tx &tx) -> CoTryTask<EcFileRepairDirectRsp> {
    tx.reuseProgressReads();
    auto out = co_await observeDirect(tx, req, ecV2Coordinator_->controlKey());
    CO_RETURN_ON_ERROR(out);
    if (!out->progress.record || out->progress.record->state != EcFileRepairState::Planned ||
        out->progress.outputClosing || out->progress.sourceReleased)
      co_return makeError(StatusCode::kTokenStale);
    auto plan = co_await EcFileRepairCatalog::repairPlan(tx, owner, i.object, i.child);
    CO_RETURN_ON_ERROR(plan);
    auto source = co_await EcTreeSourcePinCatalog::query(tx, EcFileRepairCatalog::sourceIntent(*out->progress.record));
    CO_RETURN_ON_ERROR(source);
    EcFileRepairAccess access;
    access.plan = (*plan)->input();
    access.sources = source->allocations;
    access.targets = *issued->observed.record.allocations;
    access.reads = *issued->reads;
    access.pipelineReads = *issued->repairReads;
    access.writes = *issued->writes;
    out->access.emplace();
    out->access->base = std::move(access);
    co_return std::move(*out);
  });
  CO_RETURN_ON_ERROR(output);
  if (clocks) CO_RETURN_ON_ERROR(clocks->check());
  if (i.mode == EcFileRepairMode::HelperChain || i.mode == EcFileRepairMode::HelperChainDirect) {
    EcV2RepairPlanRecord helper;
    helper.object = i.object;
    helper.operation = i.child;
    helper.owner = owner;
    helper.selection = i.selection;
    helper.plan = output->access->base.plan;
    auto compiled = storage::EcRepairPlan::create(helper.plan);
    CO_RETURN_ON_ERROR(compiled);
    if (clocks) {
      const bool direct = i.mode == EcFileRepairMode::HelperChainDirect;
      if (direct) {
        if (!issued->repairAppends || !issued->repairQueries) co_return makeError(StatusCode::kDataCorruption);
        auto delegation = ecV2Coordinator_->issueReceiverDirect(
            **compiled, std::move(*issued->repairAppends), std::move(*issued->repairQueries), *clocks);
        CO_RETURN_ON_ERROR(delegation);
        output->access->delegation = std::move(*delegation);
      }
      auto grants = ecV2Coordinator_->issueReceiverHelpers(
          **compiled, output->access->base.pipelineReads, *clocks, direct ? &output->access->delegation : nullptr);
      CO_RETURN_ON_ERROR(grants);
      output->access->base.helpers = std::move(*grants);
      CO_RETURN_ON_ERROR(clocks->check());
      co_return std::move(*output);
    }
    helper.digest = (*compiled)->digest();
    // Clock preparation checks only the helper grant. Issue it last so a
    // second boundary cannot make the delegation start after preparation.
    if (i.mode == EcFileRepairMode::HelperChainDirect) {
      if (!issued->repairAppends || !issued->repairQueries) co_return makeError(StatusCode::kDataCorruption);
      auto direct = ecV2Coordinator_->issueRepairDirect(helper, *issued->repairAppends, *issued->repairQueries);
      CO_RETURN_ON_ERROR(direct);
      output->access->delegation = std::move(*direct);
    }
    auto grants = ecV2Coordinator_->issueRepairHelpers(helper);
    CO_RETURN_ON_ERROR(grants);
    if (!*grants)
      co_return makeError(StatusCode::kNotImplemented, "native helper key is unavailable; no centralized fallback");
    output->access->base.helpers = std::move(*grants);
  }
  co_return std::move(*output);
}
CoTryTask<EcFileRepairRsp> MetaOperator::closeEcFileRepairDebt(CloseEcFileRepairDebtReq req) {
  CO_RETURN_ON_ERROR(co_await authenticateEcFileSession(req));
  req.intent.owner = ownerOf(req);
  CO_RETURN_ON_ERROR(req.valid());
  CO_RETURN_ON_ERROR(co_await closeDebt(
      *kvEngine_, *ecRmwStorage_, *ecV2Coordinator_, req, controlFor(config_), config_.ec_mutation_source_ack_batch()));
  co_return co_await transaction<EcFileRepairRsp>(*kvEngine_, [&](Tx &tx) {
    tx.reuseProgressReads();
    return observe(tx, req, ecV2Coordinator_->controlKey());
  });
}
template <class Rsp>
CoTryTask<Rsp> MetaOperator::prepareSharedRepair(const EcFileRepairReq &req) {
  const auto owner = ownerOf(req);
  if (config_.readonly()) co_return makeError(StatusCode::kReadOnlyMode);
  auto control = controlFor(config_);
  control.cancellation = co_await folly::coro::co_current_cancellation_token;
  const auto &i = req.intent;
  auto inspect = [&](Tx &tx) -> CoTryTask<Rsp> {
    // The inspections before and after issuance each start a new transaction.
    tx.reuseProgressReads();
    auto state = co_await observe(tx, req, ecV2Coordinator_->controlKey());
    CO_RETURN_ON_ERROR(state);
    if (!state->progress.record) co_return makeError(MetaCode::kNotFound);
    if (state->progress.record->state == EcFileRepairState::Aborted) co_return makeError(StatusCode::kTokenStale);
    Rsp out;
    out.requestId = req.uuid;
    out.progress = std::move(state->progress);
    co_return out;
  };
  std::array<EcRepairLayoutProposal, 2> proposals{};
  auto before = co_await transaction<Rsp>(*kvEngine_, [&](Tx &tx) -> CoTryTask<Rsp> {
    auto state = co_await inspect(tx);
    CO_RETURN_ON_ERROR(state);
    if (state->progress.record->state != EcFileRepairState::Planned || state->progress.outputClosing) co_return state;
    auto prior = co_await tx.get(idKey(kv::KeyPrefix::EcFileExecution, i.object, i.child));
    CO_RETURN_ON_ERROR(prior);
    if (!*prior) {
      // The Meta-configured pool is indexed by shard. A reopened choice
      // retains its recorded physical instances even after the pool changes.
      auto pool = ecV2Coordinator_->pool(i.replacementMask);
      CO_RETURN_ON_ERROR(pool);
      size_t n = 0;
      for (size_t shard = 0; shard < pool->size(); ++shard) {
        if (i.replacementMask & (1u << shard)) {
          auto &proposal = proposals[n++];
          proposal.allocation = Uuid::random();
          proposal.endpoint = (*pool)[shard];
        }
      }
    }
    co_return state;
  });
  CO_RETURN_ON_ERROR(before);
  if (before->progress.record->state != EcFileRepairState::Planned || before->progress.outputClosing) co_return before;
  auto issued = co_await ecRmwIssuer_->issueSharedRepair(i.object, owner, i.child, proposals, control);
  CO_RETURN_ON_ERROR(issued);
  if (issued->clocks.has_value() == config_.ec_v2_stage_legacy_timing())
    co_return makeError(StatusCode::kTokenMismatch, "shared repair issuer and receiver policy differ");
  const auto &plan = issued->observed.plan->input();
  if (issued->writes.size() != plan.targetCount || !plan.targetCount || plan.targetCount > 2)
    co_return makeError(StatusCode::kDataCorruption);
  auto result = co_await transaction<Rsp>(*kvEngine_, inspect);
  CO_RETURN_ON_ERROR(result);
  if (result->progress.record->state == EcFileRepairState::Planned && !result->progress.outputClosing) {
    if (issued->clocks) CO_RETURN_ON_ERROR(issued->clocks->check());
    auto &access = result->access.emplace();
    auto &out = [&]() -> EcSharedFileRepairAccess & {
      if constexpr (std::is_same_v<Rsp, PrepareEcSharedHelperRepairRsp>) {
        return access.base;
      } else {
        return access;
      }
    }();
    out.plan = plan;
    out.sourceReads = std::move(issued->reads);
    out.firstWrite = std::move(issued->writes[0]);
    if (plan.targetCount == 2) out.secondWrite = std::move(issued->writes[1]);
    if constexpr (std::is_same_v<Rsp, PrepareEcSharedHelperRepairRsp>) {
      const auto &intent = issued->observed.repair.intent;
      if (issued->clocks) {
        const bool direct = intent.mode == EcFileRepairMode::HelperChainDirect;
        if (direct != issued->direct.has_value()) co_return makeError(StatusCode::kDataCorruption);
        if (direct) {
          auto delegation = ecV2Coordinator_->issueReceiverDirect(
              *issued->observed.plan, std::move(issued->direct->appends),
              std::move(issued->direct->queries), *issued->clocks);
          CO_RETURN_ON_ERROR(delegation);
          access.delegation.emplace(std::move(*delegation));
        }
        auto helpers = ecV2Coordinator_->issueReceiverHelpers(
            *issued->observed.plan, out.sourceReads, *issued->clocks, direct ? &*access.delegation : nullptr);
        CO_RETURN_ON_ERROR(helpers);
        access.helpers = std::move(*helpers);
        co_return result;
      }
      EcV2RepairPlanRecord helper;
      helper.object = intent.object;
      helper.operation = intent.child;
      helper.owner = intent.owner;
      helper.selection = intent.selection;
      helper.plan = plan;
      helper.digest = issued->observed.plan->digest();
      // Keep the same issuance order as full replacement and flat V2 repair.
      if (intent.mode == EcFileRepairMode::HelperChainDirect) {
        if (!issued->direct) co_return makeError(StatusCode::kDataCorruption);
        auto delegation = ecV2Coordinator_->issueRepairDirect(
            helper, std::move(issued->direct->appends), std::move(issued->direct->queries));
        CO_RETURN_ON_ERROR(delegation);
        access.delegation = std::move(*delegation);
      }
      auto grants = ecV2Coordinator_->issueRepairHelpers(helper);
      CO_RETURN_ON_ERROR(grants);
      if (!*grants) co_return makeError(StatusCode::kNotImplemented, "native helper key is unavailable");
      access.helpers = std::move(**grants);
    }
  }
  co_return result;
}
CoTryTask<PrepareEcSharedFileRepairRsp> MetaOperator::prepareEcSharedFileRepair(PrepareEcSharedFileRepairReq req) {
  CO_RETURN_ON_ERROR(co_await authenticateEcFileSession(req));
  req.intent.owner = ownerOf(req);
  CO_RETURN_ON_ERROR(req.valid());
  co_return co_await prepareSharedRepair<PrepareEcSharedFileRepairRsp>(req);
}
CoTryTask<PrepareEcSharedHelperRepairRsp> MetaOperator::prepareEcSharedHelperRepair(PrepareEcSharedHelperRepairReq req) {
  CO_RETURN_ON_ERROR(co_await authenticateEcFileSession(req));
  req.intent.owner = ownerOf(req);
  CO_RETURN_ON_ERROR(req.valid());
  co_return co_await prepareSharedRepair<PrepareEcSharedHelperRepairRsp>(req);
}
}  // namespace hf3fs::meta::server
