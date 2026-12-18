#include "EcFileExecutionCatalog.h"
#include "meta/store/EcTerminalEvidence.h"

#include <limits>
#include <utility>
#include <openssl/evp.h>

#include "EcCatalog.h"
#include "EcFileRepairCatalog.h"
#include "EcSharedRepairCatalog.h"
#include "EcFileTruncateCatalog.h"
#include "EcV2LifecycleUtils.h"
#include "detail/EcExecutionPlacement.h"
#include "detail/EcFileMutationKeys.h"
#include "meta/components/EcRmwPublicationProof.h"

namespace hf3fs::meta::server {
namespace {
using namespace ec_file_mutation_detail;
namespace life = ec_v2_lifecycle;
using Tx = EcFileTreeTxnBudget;
using State = EcFileExecutionState;
static_assert(uint8_t(State::Reserved) == uint8_t(EcFileOutputState::Reserved) &&
              uint8_t(State::Bound) == uint8_t(EcFileOutputState::Bound) &&
              uint8_t(State::Closing) == uint8_t(EcFileOutputState::Closing) &&
              uint8_t(State::Drained) == uint8_t(EcFileOutputState::Drained) &&
              uint8_t(State::Published) == uint8_t(EcFileOutputState::Published) &&
              uint8_t(State::Aborted) == uint8_t(EcFileOutputState::Aborted));
static_assert(uint8_t(EcFileExecutionOwner::Pwrite) == uint8_t(EcFileOutputOwner::Pwrite) &&
              uint8_t(EcFileExecutionOwner::TruncateTail) == uint8_t(EcFileOutputOwner::TruncateTail) &&
              uint8_t(EcFileExecutionOwner::Repair) == uint8_t(EcFileOutputOwner::Repair));
using kv::KeyPrefix;
// Range replies for these two allocation row families use the same size and
// schema checks as ec_tree_detail::load. Never parse unrelated history rows.
template <typename T>
Result<T> decodeAllocationRow(const String &bytes) {
  if (bytes.size() > (64u << 10)) return makeError(StatusCode::kDataCorruption, "oversized EC tree record");
  T row;
  if (!serde::deserialize(row, bytes) || row.version != kEcFileTreeVersion)
    return makeError(StatusCode::kDataCorruption, "invalid EC tree record");
  return row;
}
CoTryTask<EcFileChildRecord> loadChild(Tx &txn,
                                       const EcOwner &owner,
                                       const EcObjectRef &object,
                                       const Uuid &id,
                                       EcFileExecutionOwner kind,
                                       std::array<uint8_t, 10> *helpers = nullptr) {
  if (kind == EcFileExecutionOwner::Repair) {
    auto repair = co_await EcFileRepairCatalog::byChild(txn, owner, object, id);
    CO_RETURN_ON_ERROR(repair);
    if (repair->intent.version != 1)
      co_return makeError(StatusCode::kDataCorruption, "full repair execution has a shared parent");
    if (helpers) *helpers = repair->intent.selection.sourceOrder;
    co_return std::move(repair->child);
  }
  if (kind == EcFileExecutionOwner::TruncateTail)
    co_return co_await EcFileTruncateCatalog::executionChild(txn, owner, object, id);
  if (kind != EcFileExecutionOwner::Pwrite)
    co_return makeError(StatusCode::kDataCorruption, "unknown execution owner kind");
  auto c = co_await EcFileMutationCatalog::queryChild(txn, object, id, owner);
  CO_RETURN_ON_ERROR(c);
  if (!*c) co_return makeError(MetaCode::kNotFound, "execution has no accepted child");
  co_return std::move(**c);
}
CoTryTask<Void> requireExecutable(Tx &txn,
                                  const EcOwner &owner,
                                  const EcObjectRef &object,
                                  const Uuid &id,
                                  EcFileExecutionOwner kind) {
  if (kind == EcFileExecutionOwner::Repair)
    co_return co_await EcFileRepairCatalog::requireExecutable(txn, owner, object, id);
  if (kind == EcFileExecutionOwner::TruncateTail)
    co_return co_await EcFileTruncateCatalog::requireExecutable(txn, owner, object, id);
  if (kind != EcFileExecutionOwner::Pwrite) co_return makeError(StatusCode::kDataCorruption);
  auto gate = co_await EcFileMutationCatalog::preparePublication(txn, object, id, owner);
  CO_RETURN_ON_ERROR(gate);
  co_return Void{};
}
CoTryTask<Void> fence(Tx &txn, const EcFileExecutionRecord &r) {
  const auto &c = r.child;
  if (r.ownerKind == EcFileExecutionOwner::Repair)
    co_return co_await EcFileRepairCatalog::fenceExecution(txn, c.owner, c.intent.object, c.intent.child);
  if (r.ownerKind == EcFileExecutionOwner::TruncateTail)
    co_return co_await EcFileTruncateCatalog::fenceExecution(txn, c.owner, c.intent.object, c.intent.child);
  CO_RETURN_ON_ERROR(co_await EcFileMutationCatalog::sealPrefix(txn, c.intent.object, c.intent.parent, c.owner));
  co_return Void{};
}
std::string key(const EcObjectRef &object, const Uuid &child) {
  return idKey(KeyPrefix::EcFileExecution, object, child);
}
}  // namespace

// The caller performs the full read and the increment under this very
// transaction, with no external callbacks. Between them it may only bind the
// new outputs. The original pin and all physical holds remain conflict reads.
struct EcFileExecutionCatalog::Issuance {
  explicit Issuance(Tx &txn)
      : txn(txn), attempt(txn.attempt()) {}

  CoTryTask<Void> save(EcFileExecutionRecord &r) {
    if (attempt != txn.attempt() || consumed ||
        (r.child.source.kind == EcTreeSlotKind::Data) != source.has_value())
      co_return makeError(StatusCode::kDataCorruption, "invalid execution issuance context");
    consumed = true;
    if (r.issuanceSequence == std::numeric_limits<uint64_t>::max())
      co_return makeError(StorageClientCode::kResourceBusy);
    if (source) {
      if (!same(source->intent, EcTreeSourcePinCatalog::forChild(r.child)))
        co_return makeError(StatusCode::kDataCorruption, "issuance source differs from the execution");
      auto reserved = co_await EcTreeSourcePinCatalog::recordIssuance(txn, std::move(*source));
      CO_RETURN_ON_ERROR(reserved);
    }
    ++r.issuanceSequence;
    CO_RETURN_ON_ERROR(co_await store(txn, key(r.child.intent.object, r.child.intent.child), r));
    co_return Void{};
  }

  Tx &txn;
  const uint64_t attempt;
  std::optional<EcTreeSourcePinRecord> source;
  bool consumed = false;
};

CoTryTask<std::shared_ptr<const storage::EcRmwPlan>> EcFileExecutionCatalog::makePlan(
    Tx &txn, const EcFileExecutionRecord &r, const std::array<uint8_t, 10> &helpers, EcV2OperationEndpoints &endpoints,
    Issuance *issue, Projection *projection) {
  if (issue && (&issue->txn != &txn || issue->attempt != txn.attempt() || issue->source || issue->consumed))
    co_return makeError(StatusCode::kDataCorruption, "stale execution issuance context");
  const auto &c = r.child;
  auto birth = co_await EcFileTreeCatalog::getBirth(txn, c.intent.object);
  CO_RETURN_ON_ERROR(birth);
  storage::EcRmwPlanInput p;
  p.action = r.ownerKind == EcFileExecutionOwner::Repair         ? storage::EcRmwAction::Repair
             : r.ownerKind == EcFileExecutionOwner::TruncateTail ? storage::EcRmwAction::TruncateTail
                                                                 : storage::EcRmwAction::Pwrite;
  p.inode = c.intent.object.inode.u64();
  p.object = c.intent.object.incarnation;
  p.birth = c.birth;
  p.planId = c.intent.plan;
  p.sessionId = c.session;
  p.parentId = c.intent.parent;
  p.operationId = c.intent.child;
  p.ownerUid = c.owner.uid;
  p.clientNamespace = c.owner.client;
  p.fenceEpoch = c.epoch;
  p.sourceRoot = c.sourceRoot;
  p.sourceSequence = c.sourceSequence;
  p.lengthAtPlan = c.lengthAtPlan;
  p.stripe = c.stripe;
  p.shardBytes = birth->shardBytes;
  if (c.source.kind == EcTreeSlotKind::Data) {
    auto source = co_await EcTreeSourcePinCatalog::queryWithBirth(
        txn, EcTreeSourcePinCatalog::forChild(c), &*birth, projection ? &projection->control : nullptr);
    CO_RETURN_ON_ERROR(source);
    if (projection) projection->sourceReleased = source->state == EcTreeSourcePinState::Released;
    // Issuance::save advances both records in one transaction, including
    // renewals and output binding. A fresh reservation starts at zero and
    // must not replace an execution that already issued access to this pin.
    if (source->issuanceSequence != r.issuanceSequence)
      co_return makeError(StatusCode::kDataCorruption, "source and output issuance sequences diverged");
    // The operation drain covers the selected helpers. The source pin
    // separately protects all twelve originals, including unselected ones.
    if (r.ownerKind == EcFileExecutionOwner::Repair) {
      for (auto index : helpers)
        CO_RETURN_ON_ERROR(life::addEndpoint(endpoints, source->allocations[index].endpoint()));
    }
    p.sourceKind = storage::EcRmwSourceKind::Data;
    p.sourcePin = c.intent.sourcePin;
    p.sourceRevision = c.source.revision;
    p.sourceGeneration = c.source.generation;
    p.sourceLogicalLength = c.source.logicalLength;
    p.sourceLogicalSha256 = c.source.contentSha256;
    for (size_t i = 0; i < 12; ++i) {
      const auto &a = source->allocations[i];
      auto &s = p.sources[i];
      s.identity = a.fragment.identity;
      s.operationId = a.fragment.operation;
      s.writerNamespace = a.writer.client;
      s.endpoint = a.endpoint().controlEndpoint();
      s.integrity = a.fragment.integrity;
    }
    if (issue) issue->source.emplace(std::move(*source));
  } else if (c.source.kind != EcTreeSlotKind::Zero) {
    co_return makeError(StatusCode::kDataCorruption);
  } else if (projection) {
    projection->sourceReleased = true;
  }
  // Zero plans deliberately contain no pin, old binding, or read credential.
  p.targetGeneration = c.targetGeneration;
  p.targetRevision = c.targetRevision;
  p.workerIndex = r.workerIndex;
  p.patchOffset = c.patchOffset;
  p.patchLength = c.patchLength;
  p.patchSha256 = c.intent.patchSha256;
  p.targetLogicalLength = c.targetLogicalLength;
  for (size_t i = 0; i < 12; ++i) {
    p.targets[i].identity = r.candidates[i].identity;
    p.targets[i].endpoint = r.candidates[i].endpoint.controlEndpoint();
  }
  co_return storage::EcRmwPlan::create(std::move(p));
}
namespace {
Result<Void> validAllocation(const EcFileExecutionAllocation &a,
                             const EcObjectRef &o,
                             const EcV2ReservedAllocation &expected) {
  if (a.version != kEcFileMutationVersion || a.object != o || a.child != expected.operation ||
      !same(a.allocation, expected))
    return makeError(StatusCode::kDataCorruption, "execution allocation key/body mismatch");
  return Void{};
}
EcManifest manifest(const EcFileExecutionRecord &r) {
  EcManifest m;
  m.object = r.child.intent.object;
  m.stripe = r.child.stripe;
  m.generation = r.child.targetGeneration;
  m.revision = r.child.targetRevision;
  m.logicalLength = r.child.targetLogicalLength;
  if (r.allocations)
    for (size_t i = 0; i < 12; ++i) m.fragments[i] = (*r.allocations)[i].fragment;
  return m;
}
EcV2DrainRecord drainFor(const EcFileExecutionRecord &r, const Uuid &authority, const Uuid &revocation) {
  EcV2DrainRecord d;
  auto &i = d.identity;
  i.object = r.child.intent.object;
  i.kind = storage::EcGrantScope::WriteOperation;
  i.scopeId = r.child.intent.child;
  i.owner = r.child.owner;
  i.objectEpoch = r.child.epoch;
  i.generation = r.child.targetGeneration;
  i.revision = r.child.targetRevision;
  i.clusterAuthority = authority;
  i.revocationId = revocation;
  i.endpoints = r.endpoints;
  return d;
}
// Only finishDrain()/finishValidatedPublication() call this after complete get()
// in the same transaction attempt. That get conflict-reads and checks every
// field of all twelve allocation records; no intervening operation writes
// those keys or resets the transaction. Reconstruct the exact checked records
// with active=false instead of reading them a second time. Never reactivate.
CoTryTask<Void> releaseValidatedAllocations(Tx &txn, const EcFileExecutionRecord &r) {
  for (const auto &s : r.candidates) {
    auto k = allocationKey(KeyPrefix::EcFileExecutionAllocation, s.identity);
    CO_RETURN_ON_ERROR(k);
    EcFileExecutionAllocation a;
    a.object = r.child.intent.object;
    a.child = s.operation;
    a.allocation = s;
    a.active = false;
    CO_RETURN_ON_ERROR(co_await store(txn, *k, a));
  }
  co_return Void{};
}
CoTryTask<Void> admissible(Tx &txn, const EcFileExecutionObservation &o) {
  if (o.record.state != State::Reserved && o.record.state != State::Bound)
    co_return makeError(StatusCode::kTokenStale, "execution issuance permanently closed");
  CO_RETURN_ON_ERROR(co_await requireExecutable(txn,
                                                o.record.child.owner,
                                                o.record.child.intent.object,
                                                o.record.child.intent.child,
                                                o.record.ownerKind));
  co_return Void{};
}
// An execution can outlive a target. Conflict-read the final destinations
// before advancing any issuance sequence. A retired source that is being
// replaced is absent from the new manifest and must not block recovery.
CoTryTask<Void> requireRepairTargets(Tx &txn, const EcFileExecutionRecord &record) {
  for (const auto &candidate : record.candidates)
    CO_RETURN_ON_ERROR(co_await EcTargetRetirementCatalog::requireAssignable(txn, candidate.endpoint));
  co_return Void{};
}
}  // namespace

CoTryTask<EcFileExecutionCatalog::Progress> EcFileExecutionCatalog::observe(
    Tx &txn, const EcFileChildRecord &child, EcFileExecutionOwner kind, const storage::EcScopeControlKey &control) {
  const auto &id = child.intent;
  auto raw = co_await txn.get(key(id.object, id.child));
  CO_RETURN_ON_ERROR(raw);
  if (!*raw) co_return makeError(StatusCode::kDataCorruption, "missing execution record");
  Projection projection{control};
  auto observed = co_await decodeStoredExecution(
      txn, child.owner, id.object, id.child, false, **raw, nullptr, &projection);
  CO_RETURN_ON_ERROR(observed);
  const auto &r = observed->record;
  if (r.ownerKind != kind || r.child.intent.parent != id.parent)
    co_return makeError(StatusCode::kDataCorruption, "execution belongs to a different child");
  co_return Progress{r.state, projection.sourceReleased};
}

CoTryTask<EcFileOutputObservation> EcFileExecutionCatalog::observeOutput(
    Tx &txn, const EcFileOutputIdentity &identity, const storage::EcScopeControlKey &control) {
  CO_RETURN_ON_ERROR(identity.valid());
  // Digest the very bytes that pass the full execution and binding checks.
  auto raw = co_await txn.get(key(identity.object, identity.child));
  CO_RETURN_ON_ERROR(raw);
  if (!*raw) co_return makeError(MetaCode::kNotFound, "file output execution has not been observed");
  Projection projection{control};
  auto observed = co_await decodeStoredExecution(
      txn, identity.owner, identity.object, identity.child, false, **raw, nullptr, &projection);
  CO_RETURN_ON_ERROR(observed);
  const auto &r = observed->record;
  if (r.child.intent.parent != identity.parent ||
      static_cast<uint8_t>(r.ownerKind) != static_cast<uint8_t>(identity.ownerKind))
    co_return makeError(StatusCode::kTokenMismatch, "file output parent or owner kind changed");
  auto digest = [](std::string_view bytes) -> Result<storage::EcSha256> {
    storage::EcSha256 result{};
    unsigned int size = 0;
    if (EVP_Digest(bytes.data(), bytes.size(), result.data(), &size, EVP_sha256(), nullptr) != 1 ||
        size != result.size())
      return makeError(StatusCode::kIOError, "file output observation digest failed");
    return result;
  };
  auto recordDigest = digest(**raw);
  CO_RETURN_ON_ERROR(recordDigest);
  EcFileOutputObservation out;
  out.identity = identity;
  out.state = static_cast<EcFileOutputState>(r.state);
  out.birth = r.child.birth;
  out.session = r.child.session;
  out.plan = r.child.intent.plan;
  out.sourcePin = r.child.intent.sourcePin;
  out.stripe = r.child.stripe;
  out.generation = r.child.targetGeneration;
  out.revision = r.child.targetRevision;
  out.logicalLength = r.child.targetLogicalLength;
  out.planDigest = r.planDigest;
  out.issuanceSequence = r.issuanceSequence;
  out.candidates = r.candidates;
  out.allocations = r.allocations;
  out.endpoints = r.endpoints;
  out.contentSha256 = r.contentSha256;
  out.recordDigest = *recordDigest;
  out.outputT2Confirmed = r.state == State::Drained || r.state == State::Published || r.state == State::Aborted;
  if (r.drain) {
    EcFileOutputDrain d;
    d.version = r.drain->version;
    d.identity = r.drain->identity;
    d.state = r.drain->state;
    d.terminalUse = r.drain->terminalUse;
    d.retirements = r.drain->retirements;
    for (size_t n = 0; n < r.endpoints.count; ++n)
      if (r.drain->observations[n]) d.ackMask |= uint32_t{1} << n;
    auto sha = digest(serde::serialize(*r.drain));
    CO_RETURN_ON_ERROR(sha);
    d.recordDigest = *sha;
    out.drain = std::move(d);
  }
  co_return out;
}

CoTryTask<EcFileExecutionObservation> EcFileExecutionCatalog::get(Tx &txn,
                                                                  const EcOwner &owner,
                                                                  const EcObjectRef &object,
                                                                  const Uuid &child) {
  return getWithAllocationReads(txn, owner, object, child, false);
}

CoTryTask<EcFileExecutionObservation> EcFileExecutionCatalog::getWithAllocationReads(
    Tx &txn, const EcOwner &owner, const EcObjectRef &object, const Uuid &child, bool prefetch, Issuance *issue) {
  auto raw = co_await txn.get(key(object, child));
  CO_RETURN_ON_ERROR(raw);
  if (!*raw) co_return makeError(StatusCode::kDataCorruption, "missing execution record");
  co_return co_await decodeStoredExecution(txn, owner, object, child, prefetch, **raw, issue);
}

CoTryTask<EcFileExecutionObservation> EcFileExecutionCatalog::decodeStoredExecution(
    Tx &txn, const EcOwner &owner, const EcObjectRef &object, const Uuid &child, bool prefetch, std::string_view bytes,
    Issuance *issue, Projection *projection) {
  if (EcFileRepairCatalog::hasSharedLayoutTag(bytes) || EcSharedRepairCatalog::hasTag(bytes)) {
    auto repair = co_await EcFileRepairCatalog::byChild(txn, owner, object, child);
    CO_RETURN_ON_ERROR(repair);
    co_return makeError(StatusCode::kTokenMismatch, "shared repair choice cannot enter W1 execution");
  }
  auto r = decodeTreeRecord<EcFileExecutionRecord>(bytes);
  CO_RETURN_ON_ERROR(r);
  std::array<uint8_t, 10> helpers{};
  auto current = co_await loadChild(txn, owner, object, child, r->ownerKind, &helpers);
  CO_RETURN_ON_ERROR(current);
  auto frozen = *current;
  frozen.state = EcFileChildState::Planned;
  frozen.publishedRoot.reset();
  if (!same(r->child, frozen) || r->workerIndex >= 12 || r->planDigest == storage::EcSha256{} ||
      (r->state != State::Reserved && r->state != State::Bound && r->state != State::Closing &&
       r->state != State::Drained && r->state != State::Published && r->state != State::Aborted))
    co_return makeError(StatusCode::kDataCorruption, "execution changed its immutable child");
  CO_RETURN_ON_ERROR(life::setValid(r->endpoints));
  EcV2OperationEndpoints actual;
  const bool active = r->state != State::Published && r->state != State::Aborted;
  Tx::AllocationValues reservations, bindings;
  if (prefetch && r->allocations) {
    auto readSet = [&](KeyPrefix prefix) -> CoTryTask<Tx::AllocationValues> {
      Tx::AllocationKeys keys;
      for (size_t i = 0; i < keys.size(); ++i) {
        const auto &id = r->candidates[i].identity;
        if (id.object != object.incarnation || id.stripe != r->child.stripe ||
            id.generation != r->child.targetGeneration || id.shard != i)
          co_return Tx::AllocationValues{};
        auto k = allocationKey(prefix, id);
        // A malformed hint must neither widen the scan nor mask the error
        // selected by the canonical validation loop below.
        if (!k) co_return Tx::AllocationValues{};
        keys[i] = std::move(*k);
      }
      co_return co_await txn.prefetchAllocations(keys);
    };
    auto reserved = co_await readSet(KeyPrefix::EcFileExecutionAllocation);
    CO_RETURN_ON_ERROR(reserved);
    reservations = std::move(*reserved);
    auto permanent = co_await readSet(KeyPrefix::EcV2Allocation);
    CO_RETURN_ON_ERROR(permanent);
    bindings = std::move(*permanent);
  }
  for (size_t i = 0; i < 12; ++i) {
    const auto &s = r->candidates[i];
    CO_RETURN_ON_ERROR(s.identity.validate());
    if (s.identity.object != object.incarnation || s.identity.stripe != r->child.stripe ||
        s.identity.generation != r->child.targetGeneration || s.identity.shard != i || s.operation != child ||
        !same(s.writer, owner))
      co_return makeError(StatusCode::kDataCorruption, "execution allocation differs from accepted child");
    CO_RETURN_ON_ERROR(life::addEndpoint(actual, s.endpoint));
    auto k = allocationKey(KeyPrefix::EcFileExecutionAllocation, s.identity);
    CO_RETURN_ON_ERROR(k);
    auto a = reservations[i] ? decodeAllocationRow<EcFileExecutionAllocation>(*reservations[i])
                             : co_await require<EcFileExecutionAllocation>(txn, *k);
    CO_RETURN_ON_ERROR(a);
    CO_RETURN_ON_ERROR(validAllocation(*a, object, s));
    if (a->active != active)
      co_return makeError(StatusCode::kDataCorruption, "execution reservation lost active protection");
    if (r->allocations) {
      const auto &binding = (*r->allocations)[i];
      if (binding.object != object || !same(binding.fragment.identity, s.identity) ||
          binding.fragment.operation != child || binding.endpoint() != s.endpoint || !same(binding.writer, s.writer))
        co_return makeError(StatusCode::kDataCorruption);
      CO_RETURN_ON_ERROR(storage::validateEcIntegrity(s.identity, binding.fragment.integrity));
      auto bk = allocationKey(KeyPrefix::EcV2Allocation, s.identity);
      CO_RETURN_ON_ERROR(bk);
      auto bound = bindings[i] ? decodeAllocationRow<EcV2AllocationBinding>(*bindings[i])
                               : co_await require<EcV2AllocationBinding>(txn, *bk);
      CO_RETURN_ON_ERROR(bound);
      if (!same(*bound, binding)) co_return makeError(StatusCode::kDataCorruption, "execution lost permanent binding");
    }
  }
  auto plan = co_await makePlan(txn, *r, helpers, actual, issue, projection);
  CO_RETURN_ON_ERROR(plan);
  auto digest = life::setDigest(actual);
  CO_RETURN_ON_ERROR(digest);
  actual.digest = *digest;
  if (!same(actual, r->endpoints) ||
      (r->ownerKind == EcFileExecutionOwner::Repair ? actual.count < 12 || actual.count > 22 : actual.count != 12) ||
      (r->allocations.has_value() != (r->contentSha256 != storage::EcSha256{})) ||
      ((r->state == State::Reserved) && r->allocations) ||
      ((r->state == State::Bound || r->state == State::Drained || r->state == State::Published) && !r->allocations))
    co_return makeError(StatusCode::kDataCorruption, "invalid execution binding or endpoint set");
  if ((r->state == State::Reserved || r->state == State::Bound) != !r->drain)
    co_return makeError(StatusCode::kDataCorruption, "execution drain state mismatch");
  // During compound publication the typed child may already be installed
  // while the execution still says Drained. A public snapshot cannot be split.
  if (projection && (((current->state == EcFileChildState::Published) != (r->state == State::Published)) ||
                     (r->state == State::Aborted && current->state != EcFileChildState::Fenced)))
    co_return makeError(StatusCode::kDataCorruption, "child and execution outcome differ");
  if (r->drain) {
    if (projection)
      CO_RETURN_ON_ERROR(co_await verifyEcPresentEvidence(txn, *r->drain, projection->control));
    else
      CO_RETURN_ON_ERROR(co_await verifyEcStoredRetirementReferences(txn, *r->drain));
    if (!ecFileOutputFenceValid(*r->drain, current->state))
      co_return makeError(StatusCode::kDataCorruption, "retirement lost the typed child fence");
    // Only cancellation may enter Closing without a verified manifest.
    // A full set of ACKs cannot turn a damaged publication into an abort.
    if (r->state == State::Closing && !r->drain->verifiedManifest && current->state != EcFileChildState::Fenced)
      co_return makeError(StatusCode::kDataCorruption, "unverified closing execution lacks its child fence");
    if (!same(drainFor(*r, r->drain->identity.clusterAuthority, r->drain->identity.revocationId).identity,
              r->drain->identity) ||
        (r->drain->verifiedManifest &&
         (!same(*r->drain->verifiedManifest, manifest(*r)) || r->drain->verifiedContentSha256 != r->contentSha256)) ||
        ((r->state == State::Drained || r->state == State::Published) && !r->drain->verifiedManifest) ||
        r->drain->state != (r->state == State::Published ? EcV2DrainState::Published
                            : r->state == State::Aborted ? EcV2DrainState::Aborted
                                                         : EcV2DrainState::Closing))
      co_return makeError(StatusCode::kDataCorruption, "execution drain differs from fixed publication");
    if ((r->state == State::Drained || r->state == State::Published) &&
        r->drain->version != kEcV2LifecycleVersion)
      co_return makeError(StatusCode::kDataCorruption, "retirement cannot complete a publication drain");
    if (r->state == State::Drained || r->state == State::Published || r->state == State::Aborted)
      for (size_t i = 0; i < r->endpoints.count; ++i)
        if (!ecTerminalAt(*r->drain, i))
          co_return makeError(StatusCode::kDataCorruption, "terminal execution lost an ACK");
  }
  if ((*plan)->digest() != r->planDigest)
    co_return makeError(StatusCode::kDataCorruption, "execution plan digest changed");
  co_return EcFileExecutionObservation{std::move(*r), std::move(*plan)};
}

CoTryTask<EcFileExecutionObservation> EcFileExecutionCatalog::reserveExecution(Tx &txn,
                                                                               const EcOwner &owner,
                                                                               const EcObjectRef &object,
                                                                               const Uuid &child,
                                                                               const TrustedPool &trustedPool,
                                                                               uint8_t workerIndex,
                                                                               EcFileExecutionOwner kind) {
  auto existing = co_await txn.get(key(object, child));
  CO_RETURN_ON_ERROR(existing);
  if (*existing) {
    auto old = co_await get(txn, owner, object, child);
    CO_RETURN_ON_ERROR(old);
    if (old->record.ownerKind != kind) co_return makeError(StatusCode::kTokenMismatch, "execution owner kind changed");
    co_return old;
  }
  CO_RETURN_ON_ERROR(co_await requireExecutable(txn, owner, object, child, kind));
  std::array<uint8_t, 10> helpers{};
  auto accepted = co_await loadChild(txn, owner, object, child, kind, &helpers);
  CO_RETURN_ON_ERROR(accepted);
  if (workerIndex >= 12) co_return makeError(StatusCode::kInvalidArg);
  auto context = co_await EcFileTreeCatalog::open(txn, object);
  CO_RETURN_ON_ERROR(context);
  EcFileExecutionRecord r;
  r.child = *accepted;
  r.workerIndex = workerIndex;
  r.ownerKind = kind;
  ec_execution_detail::PlacementDomains domains;
  for (size_t i = 0; i < 12; ++i) {
    const auto &ep = trustedPool[i];
    CO_RETURN_ON_ERROR(domains.add(ep, context->birth().allowColocated));
    auto &s = r.candidates[i];
    s.identity.object = object.incarnation;
    s.identity.stripe = r.child.stripe;
    s.identity.generation = r.child.targetGeneration;
    s.identity.shard = i;
    s.identity.allocation = Uuid::random();
    s.operation = child;
    s.endpoint = ep;
    s.writer = owner;
    CO_RETURN_ON_ERROR(co_await ec_execution_detail::requireFresh(txn, s.identity));
    auto k = allocationKey(KeyPrefix::EcFileExecutionAllocation, s.identity);
    CO_RETURN_ON_ERROR(k);
    EcFileExecutionAllocation a;
    a.object = object;
    a.child = child;
    a.allocation = s;
    CO_RETURN_ON_ERROR(co_await store(txn, *k, a));
    CO_RETURN_ON_ERROR(life::addEndpoint(r.endpoints, ep));
  }
  auto plan = co_await makePlan(txn, r, helpers, r.endpoints);
  CO_RETURN_ON_ERROR(plan);
  for (size_t n = 0; n < r.endpoints.count; ++n)
    CO_RETURN_ON_ERROR(co_await EcTargetRetirementCatalog::requireAssignable(txn, r.endpoints.endpoints[n]));
  auto digest = life::setDigest(r.endpoints);
  CO_RETURN_ON_ERROR(digest);
  r.endpoints.digest = *digest;
  r.planDigest = (*plan)->digest();
  CO_RETURN_ON_ERROR(co_await store(txn, key(object, child), r));
  co_return EcFileExecutionObservation{std::move(r), std::move(*plan)};
}

CoTryTask<EcFileExecutionObservation> EcFileExecutionCatalog::reserveIssuance(Tx &txn,
                                                                              const EcOwner &owner,
                                                                              const EcObjectRef &object,
                                                                              const Uuid &child) {
  Issuance issue(txn);
  auto o = co_await getWithAllocationReads(txn, owner, object, child, false, &issue);
  CO_RETURN_ON_ERROR(o);
  CO_RETURN_ON_ERROR(co_await admissible(txn, *o));
  if (o->record.ownerKind == EcFileExecutionOwner::Repair)
    CO_RETURN_ON_ERROR(co_await requireRepairTargets(txn, o->record));
  CO_RETURN_ON_ERROR(co_await issue.save(o->record));
  co_return o;
}

CoTryTask<EcFileExecutionObservation> EcFileExecutionCatalog::bindOutput(
    Tx &txn,
    const EcOwner &owner,
    const EcObjectRef &object,
    const Uuid &child,
    const storage::VerifiedEcRmwComputation &verified) {
  Issuance issue(txn);
  auto o = co_await getWithAllocationReads(txn, owner, object, child, false, &issue);
  CO_RETURN_ON_ERROR(o);
  CO_RETURN_ON_ERROR(co_await admissible(txn, *o));
  if (o->record.ownerKind == EcFileExecutionOwner::Repair)
    co_return makeError(StatusCode::kTokenMismatch,
                        "repair outputs are bound from the exact captured content, not worker computation");
  const auto &output = verified.commitment();
  if (verified.plan().digest() != o->record.planDigest || output.planDigest != o->record.planDigest ||
      !storage::ec_rmw_detail::sameEndpoint(verified.worker(), o->plan->worker()) ||
      output.logicalSha256 == storage::EcSha256{})
    co_return makeError(StatusCode::kTokenMismatch, "computed output is not this exact committed plan/worker");
  EcV2AllocationBindings bindings;
  for (size_t i = 0; i < 12; ++i) {
    const auto &s = o->record.candidates[i];
    CO_RETURN_ON_ERROR(storage::validateEcIntegrity(s.identity, output.descriptors[i]));
    if (output.descriptors[i].wholeLength != o->plan->input().shardBytes) co_return makeError(StatusCode::kInvalidArg);
    auto &a = bindings[i];
    a.object = object;
    a.fragment.identity = s.identity;
    a.fragment.operation = child;
    a.fragment.placement = s.endpoint.placement;
    a.fragment.integrity = output.descriptors[i];
    a.writer = s.writer;
    a.engineUuid = s.endpoint.engineUuid;
    a.targetIncarnation = s.endpoint.targetIncarnation;
    auto k = allocationKey(KeyPrefix::EcV2Allocation, s.identity);
    CO_RETURN_ON_ERROR(k);
    auto old = co_await load<EcV2AllocationBinding>(txn, *k);
    CO_RETURN_ON_ERROR(old);
    if (*old && !same(**old, a)) co_return makeError(StatusCode::kTokenMismatch, "output descriptor cannot change");
    if (!*old) CO_RETURN_ON_ERROR(co_await store(txn, *k, a));
  }
  if (o->record.allocations &&
      (!same(*o->record.allocations, bindings) || o->record.contentSha256 != output.logicalSha256))
    co_return makeError(StatusCode::kTokenMismatch, "computed binding is permanent");
  o->record.allocations = std::move(bindings);
  o->record.contentSha256 = output.logicalSha256;
  o->record.state = State::Bound;
  CO_RETURN_ON_ERROR(co_await issue.save(o->record));
  co_return o;
}

CoTryTask<EcFileExecutionObservation> EcFileExecutionCatalog::bindRepairOutput(Tx &txn,
                                                                               const EcOwner &owner,
                                                                               const EcObjectRef &object,
                                                                               const Uuid &child) {
  Issuance issue(txn);
  auto o = co_await getWithAllocationReads(txn, owner, object, child, false, &issue);
  CO_RETURN_ON_ERROR(o);
  CO_RETURN_ON_ERROR(co_await admissible(txn, *o));
  if (o->record.ownerKind != EcFileExecutionOwner::Repair || o->plan->input().action != storage::EcRmwAction::Repair)
    co_return makeError(StatusCode::kTokenMismatch);
  CO_RETURN_ON_ERROR(co_await requireRepairTargets(txn, o->record));
  storage::EcRmwOutputCommitment output;
  output.planDigest = o->record.planDigest;
  output.logicalSha256 = o->plan->input().sourceLogicalSha256;
  for (size_t i = 0; i < 12; ++i) output.descriptors[i] = o->plan->input().sources[i].integrity;
  EcV2AllocationBindings bindings;
  for (size_t i = 0; i < 12; ++i) {
    const auto &s = o->record.candidates[i];
    CO_RETURN_ON_ERROR(storage::validateEcIntegrity(s.identity, output.descriptors[i]));
    if (output.descriptors[i].wholeLength != o->plan->input().shardBytes) co_return makeError(StatusCode::kInvalidArg);
    auto &a = bindings[i];
    a.object = object;
    a.fragment.identity = s.identity;
    a.fragment.operation = child;
    a.fragment.placement = s.endpoint.placement;
    a.fragment.integrity = output.descriptors[i];
    a.writer = s.writer;
    a.engineUuid = s.endpoint.engineUuid;
    a.targetIncarnation = s.endpoint.targetIncarnation;
    auto k = allocationKey(KeyPrefix::EcV2Allocation, s.identity);
    CO_RETURN_ON_ERROR(k);
    auto old = co_await load<EcV2AllocationBinding>(txn, *k);
    CO_RETURN_ON_ERROR(old);
    if (*old && !same(**old, a)) co_return makeError(StatusCode::kTokenMismatch, "output descriptor cannot change");
    if (!*old) CO_RETURN_ON_ERROR(co_await store(txn, *k, a));
  }
  if (o->record.allocations &&
      (!same(*o->record.allocations, bindings) || o->record.contentSha256 != output.logicalSha256))
    co_return makeError(StatusCode::kTokenMismatch, "computed binding is permanent");
  o->record.allocations = std::move(bindings);
  o->record.contentSha256 = output.logicalSha256;
  o->record.state = State::Bound;
  CO_RETURN_ON_ERROR(co_await issue.save(o->record));
  co_return o;
}

CoTryTask<EcV2DrainRecord> EcFileExecutionCatalog::startCancelClosing(Tx &txn,
                                                                      const EcOwner &owner,
                                                                      const EcObjectRef &object,
                                                                      const Uuid &child,
                                                                      const Uuid &authority,
                                                                      const Uuid &revocation) {
  if (authority.is_nil() || revocation.is_nil()) co_return makeError(StatusCode::kInvalidArg);
  auto o = co_await get(txn, owner, object, child);
  CO_RETURN_ON_ERROR(o);
  if (o->record.drain) {
    const auto &d = *o->record.drain;
    if (d.identity.clusterAuthority != authority || d.identity.revocationId != revocation ||
        o->record.state == State::Published)
      co_return makeError(StatusCode::kTokenMismatch, "cannot change closing outcome or revocation");
    // A verified candidate may lose the parent publication race after T0.
    // Keep its original evidence/denial identity; only the logical outcome is
    // fenced. Full ACK verification below is still required before release.
    CO_RETURN_ON_ERROR(co_await fence(txn, o->record));
    co_return d;
  }
  // A candidate cancellation must first lose logical publication authority in
  // the SAME transaction; it cannot leave a late child eligible for install.
  CO_RETURN_ON_ERROR(co_await fence(txn, o->record));
  o->record.drain = drainFor(o->record, authority, revocation);
  o->record.state = State::Closing;
  CO_RETURN_ON_ERROR(co_await store(txn, key(object, child), o->record));
  co_return *o->record.drain;
}

CoTryTask<EcV2DrainRecord> EcFileExecutionCatalog::startPublishClosing(Tx &txn,
                                                                       const EcOwner &owner,
                                                                       const EcObjectRef &object,
                                                                       const Uuid &child,
                                                                       const EcManifest &verified,
                                                                       const storage::EcSha256 &content,
                                                                       const Uuid &authority,
                                                                       const Uuid &revocation) {
  if (authority.is_nil() || revocation.is_nil()) co_return makeError(StatusCode::kInvalidArg);
  auto o = co_await get(txn, owner, object, child);
  CO_RETURN_ON_ERROR(o);
  if (!o->record.allocations || !same(manifest(o->record), verified) || content != o->record.contentSha256)
    co_return makeError(StatusCode::kTokenMismatch, "actual verified bytes differ from bound computation");
  if (o->record.drain) {
    if (o->record.drain->version != kEcV2LifecycleVersion)
      co_return makeError(StatusCode::kTokenStale, "retirement cannot authorize publication");
    const auto &d = *o->record.drain;
    if (d.identity.clusterAuthority != authority || d.identity.revocationId != revocation || !d.verifiedManifest ||
        !same(*d.verifiedManifest, verified) || d.verifiedContentSha256 != content)
      co_return makeError(StatusCode::kTokenMismatch, "publication closing is permanent");
    co_return d;
  }
  CO_RETURN_ON_ERROR(co_await admissible(txn, *o));
  o->record.drain = drainFor(o->record, authority, revocation);
  o->record.drain->verifiedManifest = verified;
  o->record.drain->verifiedContentSha256 = content;
  o->record.state = State::Closing;
  CO_RETURN_ON_ERROR(co_await store(txn, key(object, child), o->record));
  co_return *o->record.drain;
}

CoTryTask<EcV2DrainRecord> EcFileExecutionCatalog::recordAck(Tx &txn,
                                                             const EcOwner &owner,
                                                             const EcObjectRef &object,
                                                             const Uuid &child,
                                                             size_t index,
                                                             const storage::EcScopeControlKey &control,
                                                             const storage::EcScopeControlRequest &request,
                                                             const storage::EcScopeControlAck &ack) {
  return recordAck(txn, owner, object, child, index, control, request, ack, AckReads::Points);
}

CoTryTask<EcV2DrainRecord> EcFileExecutionCatalog::recordAck(
    Tx &txn, const EcOwner &owner, const EcObjectRef &object, const Uuid &child, size_t index,
    const storage::EcScopeControlKey &control, const storage::EcScopeControlRequest &request,
    const storage::EcScopeControlAck &ack, AckReads mode) {
  const EcIndexedDrainAck one{index, {request, ack}};
  co_return co_await recordAcks(txn, owner, object, child, control, std::span(&one, 1), mode);
}

CoTryTask<EcV2DrainRecord> EcFileExecutionCatalog::recordAcks(
    Tx &txn, const EcOwner &owner, const EcObjectRef &object, const Uuid &child,
    const storage::EcScopeControlKey &control, std::span<const EcIndexedDrainAck> replies, AckReads mode) {
  auto o = co_await getWithAllocationReads(txn, owner, object, child, mode == AckReads::BoundedSpan);
  CO_RETURN_ON_ERROR(o);
  if (!o->record.drain) co_return makeError(StatusCode::kTokenStale);
  auto changed = co_await mergeEcDrainAcks(txn, *o->record.drain, control, replies);
  CO_RETURN_ON_ERROR(changed);
  if (!*changed) co_return *o->record.drain;
  if (o->record.state != State::Closing) co_return makeError(StatusCode::kDataCorruption);
  CO_RETURN_ON_ERROR(co_await store(txn, key(object, child), o->record));
  co_return *o->record.drain;
}

CoTryTask<EcV2DrainRecord> EcFileExecutionCatalog::recordRetirement(Tx &txn,
                                                                    const EcOwner &owner,
                                                                    const EcObjectRef &object,
                                                                    const Uuid &child,
                                                                    size_t index,
                                                                    const storage::EcScopeControlKey &control) {
  auto o = co_await get(txn, owner, object, child);
  CO_RETURN_ON_ERROR(o);
  if (!o->record.drain || o->record.state == State::Published)
    co_return makeError(StatusCode::kTokenStale, "execution requires an abort T0");
  auto typed = co_await loadChild(txn, owner, object, child, o->record.ownerKind);
  CO_RETURN_ON_ERROR(typed);
  if (typed->state != EcFileChildState::Fenced)
    co_return makeError(StatusCode::kTokenStale, "retirement requires the actual typed child fence");
  auto attached = co_await attachEcCompletedRetirements(txn, *o->record.drain, index, EcV2DrainUse::AbortOnly, control);
  CO_RETURN_ON_ERROR(attached);
  if (*attached) CO_RETURN_ON_ERROR(co_await store(txn, key(object, child), o->record));
  co_return *o->record.drain;
}

CoTryTask<EcFileExecutionObservation> EcFileExecutionCatalog::finishDrain(Tx &txn,
                                                                          const EcOwner &owner,
                                                                          const EcObjectRef &object,
                                                                          const Uuid &child,
                                                                          const storage::EcScopeControlKey &control) {
  auto o = co_await get(txn, owner, object, child);
  CO_RETURN_ON_ERROR(o);
  if (!o->record.drain) co_return makeError(StatusCode::kTokenStale);
  if (o->record.drain->version == kEcV2RetirementDrainVersion) {
    auto typed = co_await loadChild(txn, owner, object, child, o->record.ownerKind);
    CO_RETURN_ON_ERROR(typed);
    if (typed->state != EcFileChildState::Fenced)
      co_return makeError(StatusCode::kDataCorruption, "retirement lost its actual typed abort fence");
  }
  CO_RETURN_ON_ERROR(co_await verifyEcTerminalEvidence(txn, *o->record.drain, control,
      o->record.drain->version == kEcV2RetirementDrainVersion ? EcTerminalPurpose::FencedAbort
                                                           : EcTerminalPurpose::Publication));
  if (o->record.state == State::Published || o->record.state == State::Aborted) co_return o;
  auto childState = co_await loadChild(txn, owner, object, child, o->record.ownerKind);
  CO_RETURN_ON_ERROR(childState);
  if (childState->state != EcFileChildState::Planned && childState->state != EcFileChildState::Fenced)
    co_return makeError(StatusCode::kDataCorruption, "unpublished execution has no matching child state");
  if (o->record.drain->verifiedManifest && childState->state == EcFileChildState::Planned) {
    // Durable drain completion is not tree publication. Keep candidate holds
    // active until the root/manifest/parent transaction actually commits.
    // Replay only after checking the ACKs and the live child. A fence after
    // the first drain must still take the abort path and release its holds.
    if (o->record.state == State::Drained) co_return o;
    o->record.state = State::Drained;
  } else {
    o->record.state = State::Aborted;
    o->record.drain->state = EcV2DrainState::Aborted;
    CO_RETURN_ON_ERROR(co_await releaseValidatedAllocations(txn, o->record));
  }
  CO_RETURN_ON_ERROR(co_await store(txn, key(object, child), o->record));
  co_return o;
}

EcFileExecutionCatalog::PublicationValidation::PublicationValidation(Tx &txn,
                                                                     const EcOwner &owner,
                                                                     EcFileExecutionObservation observed)
    : txn_(&txn),
      attempt_(txn.attempt()),
      owner_(owner),
      observed_(std::move(observed)) {}

EcFileExecutionCatalog::PublicationValidation::PublicationValidation(PublicationValidation &&other) noexcept
    : txn_(std::exchange(other.txn_, nullptr)),
      attempt_(other.attempt_),
      owner_(other.owner_),
      observed_(std::move(other.observed_)),
      consumed_(std::exchange(other.consumed_, true)) {}

CoTryTask<EcFileExecutionCatalog::PublicationValidation> EcFileExecutionCatalog::preparePublicationValidation(
    Tx &txn,
    const EcOwner &owner,
    const EcRmwPublicationProof &proof,
    EcFileExecutionOwner expectedKind) {
  const auto &p = proof.plan().input();
  const EcObjectRef object{InodeId(p.inode), p.object};
  auto current = co_await get(txn, owner, object, p.operationId);
  CO_RETURN_ON_ERROR(current);
  const auto &r = current->record;
  if (r.ownerKind != expectedKind || (r.state != State::Drained && r.state != State::Published) || !r.drain ||
      !r.allocations || !r.drain->verifiedManifest || r.drain->version != kEcV2LifecycleVersion ||
      current->plan->digest() != proof.plan().digest() ||
      !same(*r.allocations, proof.allocations()) || !same(*r.drain->verifiedManifest, proof.manifest()))
    co_return makeError(StatusCode::kTokenMismatch, "publication proof differs from permanent verified execution");
  auto supplied = proof.drain();
  supplied.state = r.drain->state;
  if (!same(supplied, *r.drain) || supplied.verifiedContentSha256 != r.contentSha256)
    co_return makeError(StatusCode::kTokenMismatch, "publication proof lost exact candidate drain evidence");
  co_return PublicationValidation(txn, owner, std::move(*current));
}

CoTryTask<Void> EcFileExecutionCatalog::finishValidatedPublication(Tx &txn,
                                                                   PublicationValidation &&validation,
                                                                   const EcTreeRoot &publishedRoot) {
  if (!validation.validFor(txn))
    co_return makeError(StatusCode::kTokenStale, "publication validation changed transaction or was consumed");
  validation.consumed_ = true;
  auto &r = validation.observed_.record;
  if (r.state != State::Drained || !r.drain || !r.drain->verifiedManifest ||
      r.drain->version != kEcV2LifecycleVersion)
    co_return makeError(StatusCode::kTokenStale, "candidate has no complete verified drain");
  const auto &object = r.child.intent.object;
  const auto &child = r.child.intent.child;
  auto current = co_await loadChild(txn, validation.owner_, object, child, r.ownerKind);
  CO_RETURN_ON_ERROR(current);
  if (publishedRoot.object != object || current->state != EcFileChildState::Published || !current->publishedRoot ||
      !same(*current->publishedRoot, publishedRoot))
    co_return makeError(StatusCode::kDataCorruption, "execution lacks the exact typed publication result");
  current->state = EcFileChildState::Planned;
  current->publishedRoot.reset();
  if (!same(*current, r.child))
    co_return makeError(StatusCode::kDataCorruption, "published child changed its validated execution identity");
  // A Closing last session can retire the live root before this step. The
  // permanent typed child, not the current live tree, proves this publication.
  r.state = State::Published;
  r.drain->state = EcV2DrainState::Published;
  CO_RETURN_ON_ERROR(co_await releaseValidatedAllocations(txn, r));
  co_return co_await store(txn, key(object, child), r);
}

CoTryTask<Void> EcFileExecutionCatalog::requireUnheld(kv::IReadWriteTransaction &txn,
                                                      const EcObjectRef &object,
                                                      const storage::EcFragmentIdentity &identity) {
  CO_RETURN_ON_ERROR(identity.validate());
  if (identity.object != object.incarnation) co_return makeError(StatusCode::kTokenMismatch);
  auto k = allocationKey(KeyPrefix::EcFileExecutionAllocation, identity);
  CO_RETURN_ON_ERROR(k);
  auto a = co_await load<EcFileExecutionAllocation>(txn, *k);
  CO_RETURN_ON_ERROR(a);
  if (*a) {
    if ((**a).object != object || (**a).child.is_nil() || (**a).child != (**a).allocation.operation ||
        !same((**a).allocation.identity, identity))
      co_return makeError(StatusCode::kDataCorruption);
    if ((**a).active) co_return makeError(StatusCode::kTokenStale, "allocation retained by unpublished execution");
  }
  co_return Void{};
}
}  // namespace hf3fs::meta::server
