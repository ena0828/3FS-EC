#include "EcFileRepairCatalog.h"

#include <algorithm>
#include <limits>

#include "EcCatalog.h"
#include "EcFileAppendCatalog.h"
#include "EcFileDataInstaller.h"
#include "EcFileExecutionCatalog.h"
#include "EcSharedRepairCatalog.h"
#include "EcTerminalEvidence.h"
#include "EcFileTruncateCatalog.h"
#include "EcTargetRetirementCatalog.h"
#include "EcV2LifecycleUtils.h"
#include "detail/EcExecutionPlacement.h"
#include "detail/EcFileMutationKeys.h"
#include "detail/EcManifestReferences.h"
#include "fbs/meta/EcRequestDigest.h"

namespace hf3fs::meta::server {
namespace {
using Tx = EcFileTreeTxnBudget;
using namespace ec_file_mutation_detail;
using kv::KeyPrefix;
// A compact union tag at ECFE. Existing W1 binaries unconditionally read this
// key and require a decodable version-1 EcFileExecutionRecord before issuance.
constexpr std::string_view kSharedLayoutTag = "3FS-EC-REPAIR-CHOICE-v1:";
struct SharedRepairChoice {
  SERDE_STRUCT_FIELD(version, uint16_t{1});
  SERDE_STRUCT_FIELD(object, EcObjectRef{});
  SERDE_STRUCT_FIELD(child, Uuid::zero());
  SERDE_STRUCT_FIELD(mask, uint16_t{});
  SERDE_STRUCT_FIELD(first, EcRepairLayoutProposal{});
  SERDE_STRUCT_FIELD(second, EcRepairLayoutProposal{});
  SERDE_STRUCT_FIELD(digest, storage::EcSha256{});
};
EcFileExecutionAllocation heldOutput(const EcFileRepairRecord &r, const EcV2AllocationBinding &a, bool active) {
  EcFileExecutionAllocation hold;
  hold.object = r.intent.object;
  hold.child = r.intent.child;
  hold.allocation.identity = a.fragment.identity;
  hold.allocation.operation = r.intent.child;
  hold.allocation.endpoint = a.endpoint();
  hold.allocation.writer = r.intent.owner;
  hold.active = active;
  return hold;
}
Result<Void> valid(const EcFileRepairRecord &r) {
  RETURN_ON_ERROR(validateEcFileRepairIntent(r.intent));
  const auto &i = r.intent;
  const auto &c = r.child;
  if (r.version != 1 || c.version != 1 || c.intent.object != i.object || c.intent.parent != i.operation ||
      c.intent.child != i.child || c.intent.plan != i.selection.planId || c.intent.sourcePin != i.sourcePin ||
      c.intent.nodeIds != i.nodeIds || c.session != i.session || !same(c.owner, i.owner) ||
      c.sourceRoot != i.expectedRoot || c.sourceSequence != i.expectedSequence || c.epoch != i.expectedEpoch ||
      c.source.kind != EcTreeSlotKind::Data || c.source.stripe != i.stripe || c.stripe != i.stripe ||
      !c.source.logicalLength || c.targetLogicalLength != c.source.logicalLength ||
      c.targetGeneration != c.source.generation || c.targetRevision <= c.source.revision || c.patchOffset ||
      c.patchLength || c.intent.expectedPrefix || c.birth.is_nil() ||
      (r.state == EcFileRepairState::Planned     ? c.state != EcFileChildState::Planned
       : r.state == EcFileRepairState::Published ? c.state != EcFileChildState::Published
       : r.state == EcFileRepairState::Aborted   ? c.state != EcFileChildState::Fenced
                                                 : true) ||
      ((r.state == EcFileRepairState::Published) != c.publishedRoot.has_value()))
    return makeError(StatusCode::kDataCorruption, "repair immutable child/state differs");
  CHECK_RESULT(empty, computeEcLogicalSha256({}, 0));
  if (c.intent.patchSha256 != empty) return makeError(StatusCode::kDataCorruption);
  return Void{};
}
std::string aliasKey(const EcFileRepairIntent &i) {
  auto k = objectKey(KeyPrefix::EcFileRepair, i.object);
  k.push_back(char{1});
  k.append(i.request.asStringView());
  return k;
}
CoTryTask<EcFileRepairRecord> required(Tx &t, const EcOwner &o, const EcObjectRef &f, const Uuid &id) {
  auto r = co_await EcFileRepairCatalog::query(t, o, f, id);
  CO_RETURN_ON_ERROR(r);
  if (!*r) co_return makeError(MetaCode::kNotFound, "missing repair record is not failed-commit proof");
  co_return std::move(**r);
}
CoTryTask<Void> save(Tx &t, const EcFileRepairRecord &r) {
  co_return co_await store(t, idKey(KeyPrefix::EcFileRepair, r.intent.object, r.intent.operation), r);
}
}  // namespace
EcTreeSourcePinIntent EcFileRepairCatalog::sourceIntent(const EcFileRepairRecord &repair) {
  auto pin = EcTreeSourcePinCatalog::forChild(repair.child);
  if (repair.intent.version == kEcSharedHelperRepairVersion) pin.version = kEcSharedHelperSourcePinVersion;
  return pin;
}
CoTryTask<EcTreeBirth> EcFileRepairCatalog::requireCurrentSource(Tx &t, const EcFileRepairRecord &r) {
  const auto &f = r.intent.object;
  if (r.state != EcFileRepairState::Planned) co_return makeError(StatusCode::kTokenStale);
  auto session = co_await EcFileSessionCatalog::require(t, f, r.intent.session, r.intent.owner, 3, true);
  CO_RETURN_ON_ERROR(session);
  CO_RETURN_ON_ERROR(co_await EcFileAppendCatalog::requireMutationOpen(t, f, Uuid::zero()));
  CO_RETURN_ON_ERROR(co_await EcFileTruncateCatalog::requireMutationOpen(t, f));
  auto context = co_await EcFileTreeCatalog::open(t, f);
  CO_RETURN_ON_ERROR(context);
  auto root = co_await EcFileTreeCatalog::getRoot(*context);
  CO_RETURN_ON_ERROR(root);
  auto slot = co_await EcFileTreeCatalog::lookup(*context, r.intent.stripe);
  CO_RETURN_ON_ERROR(slot);
  if (root->epoch != r.child.epoch || root->visibleLength != r.child.lengthAtPlan || !same(*slot, r.child.source))
    co_return makeError(StatusCode::kTokenStale, "repair source or structural epoch changed");
  co_return context->birth();
}
CoTryTask<std::optional<EcFileRepairRecord>> EcFileRepairCatalog::query(Tx &t,
                                                                        const EcOwner &o,
                                                                        const EcObjectRef &f,
                                                                        const Uuid &id) {
  if (id.is_nil()) co_return makeError(StatusCode::kInvalidArg);
  auto birth = co_await EcFileTreeCatalog::getBirth(t, f);
  CO_RETURN_ON_ERROR(birth);
  auto r = co_await load<EcFileRepairRecord>(t, idKey(KeyPrefix::EcFileRepair, f, id));
  CO_RETURN_ON_ERROR(r);
  if (!*r) co_return std::nullopt;
  CO_RETURN_ON_ERROR(valid(**r));
  CO_RETURN_ON_ERROR(owner((**r).intent.owner, o));
  if ((**r).intent.object != f || (**r).intent.operation != id || (**r).child.birth != birth->createRequest)
    co_return makeError(StatusCode::kDataCorruption);
  auto session = co_await EcFileSessionCatalog::get(t, f, (**r).intent.session, o);
  CO_RETURN_ON_ERROR(session);
  if ((session->intent.rights & uint8_t{3}) != 3)
    co_return makeError(MetaCode::kNoPermission, "explicit repair requires accepted READ and WRITE rights");
  if ((**r).state == EcFileRepairState::Planned && session->activeStructural != id)
    co_return makeError(StatusCode::kDataCorruption);
  // This key stores the canonical *intent*, whose protocol can be newer
  // than the enclosing version-1 tree record. Ownership and validity were
  // checked on the typed repair above; only that exact encoding may alias it.
  auto alias = co_await t.get(aliasKey((**r).intent));
  CO_RETURN_ON_ERROR(alias);
  if (!*alias || std::string_view(**alias) != serde::serialize((**r).intent)) co_return makeError(StatusCode::kDataCorruption);
  co_return r;
}
namespace {
CoTryTask<EcFileRepairRecord> indexedRepair(Tx &t, const EcOwner &o, const EcObjectRef &f,
                                            const Uuid &child, const EcFileRepairChildIndex &index,
                                            status_code_t missingParent) {
  if (index.object != f || index.child != child) co_return makeError(StatusCode::kDataCorruption);
  CO_RETURN_ON_ERROR(owner(index.owner, o));
  auto r = co_await EcFileRepairCatalog::query(t, o, f, index.operation);
  CO_RETURN_ON_ERROR(r);
  if (!*r) co_return makeError(missingParent, "repair child index lost its original parent");
  if ((**r).intent.child != child) co_return makeError(StatusCode::kDataCorruption);
  co_return std::move(**r);
}
}  // namespace
CoTryTask<EcFileRepairRecord> EcFileRepairCatalog::byChild(Tx &t,
                                                           const EcOwner &o,
                                                           const EcObjectRef &f,
                                                           const Uuid &child) {
  auto index = co_await require<EcFileRepairChildIndex>(t, idKey(KeyPrefix::EcFileRepairChild, f, child));
  CO_RETURN_ON_ERROR(index);
  co_return co_await indexedRepair(t, o, f, child, *index, MetaCode::kNotFound);
}
CoTryTask<EcFileChildRecord> EcFileRepairCatalog::executionChild(Tx &t,
                                                                 const EcOwner &o,
                                                                 const EcObjectRef &f,
                                                                 const Uuid &id) {
  auto r = co_await byChild(t, o, f, id);
  CO_RETURN_ON_ERROR(r);
  co_return std::move(r->child);
}
CoTryTask<Void> EcFileRepairCatalog::requireExecutable(Tx &t, const EcOwner &o, const EcObjectRef &f, const Uuid &id) {
  auto r = co_await byChild(t, o, f, id);
  CO_RETURN_ON_ERROR(r);
  if (r->intent.version != 1) co_return makeError(StatusCode::kTokenMismatch, "W1 requires a W1 repair intent");
  auto current = co_await requireCurrentSource(t, *r);
  CO_RETURN_ON_ERROR(current);
  co_return Void{};
}
CoTryTask<EcFileRepairRecord> EcFileRepairCatalog::begin(Tx &t, const EcFileRepairIntent &i) {
  CO_RETURN_ON_ERROR(validateEcFileRepairIntent(i));
  auto old = co_await query(t, i.owner, i.object, i.operation);
  CO_RETURN_ON_ERROR(old);
  if (*old) {
    if (!same((**old).intent, i)) co_return makeError(StatusCode::kTokenMismatch);
    co_return std::move(**old);
  }
  auto alias = co_await t.get(aliasKey(i));
  CO_RETURN_ON_ERROR(alias);
  if (*alias) co_return makeError(StatusCode::kTokenMismatch, "repair request UUID already bound");
  for (auto prefix : {KeyPrefix::EcFileMutation, KeyPrefix::EcFileTruncate}) {
    auto oldId = co_await t.get(idKey(prefix, i.object, i.operation));
    CO_RETURN_ON_ERROR(oldId);
    if (*oldId)
      co_return makeError(StatusCode::kTokenDuplicated,
                          "repair operation identity already belongs to another mutation");
  }
  auto session = co_await EcFileSessionCatalog::require(t, i.object, i.session, i.owner, 3, false);
  CO_RETURN_ON_ERROR(session);
  if (!session->activeParent.is_nil()) co_return makeError(StorageClientCode::kResourceBusy);
  CO_RETURN_ON_ERROR(co_await EcFileAppendCatalog::requireMutationOpen(t, i.object, Uuid::zero()));
  CO_RETURN_ON_ERROR(co_await EcFileTruncateCatalog::requireMutationOpen(t, i.object));
  auto context = co_await EcFileTreeCatalog::open(t, i.object);
  CO_RETURN_ON_ERROR(context);
  auto root = co_await EcFileTreeCatalog::getRoot(*context);
  CO_RETURN_ON_ERROR(root);
  if (root->root != i.expectedRoot || root->sequence != i.expectedSequence || root->epoch != i.expectedEpoch)
    co_return makeError(StatusCode::kTokenStale);
  auto source = co_await EcFileTreeCatalog::lookup(*context, i.stripe);
  CO_RETURN_ON_ERROR(source);
  if (source->kind != EcTreeSlotKind::Data)
    co_return makeError(StatusCode::kInvalidArg, "only actual Data leaves require repair");
  auto object = co_await EcCatalog::getObject(t, i.object);
  CO_RETURN_ON_ERROR(object);
  if (object->nextRevision <= source->revision || object->nextRevision == UINT64_MAX ||
      object->nextGeneration <= source->generation)
    co_return makeError(StatusCode::kDataCorruption, "repair cannot recycle content generation or manifest revision");
  for (auto prefix : {KeyPrefix::EcFileRepairChild,
                      KeyPrefix::EcFileMutationChild,
                      KeyPrefix::EcFileTruncateChild,
                      KeyPrefix::EcFileExecution}) {
    auto v = co_await t.get(idKey(prefix, i.object, i.child));
    CO_RETURN_ON_ERROR(v);
    if (*v) co_return makeError(StatusCode::kTokenDuplicated);
  }
  EcFileRepairRecord r;
  r.intent = i;
  auto &c = r.child;
  c.intent.object = i.object;
  c.intent.parent = i.operation;
  c.intent.child = i.child;
  c.intent.plan = i.selection.planId;
  c.intent.sourcePin = i.sourcePin;
  c.intent.nodeIds = i.nodeIds;
  auto empty = computeEcLogicalSha256({}, 0);
  CO_RETURN_ON_ERROR(empty);
  c.intent.patchSha256 = *empty;
  c.owner = i.owner;
  c.session = i.session;
  c.birth = context->birth().createRequest;
  c.sourceRoot = root->root;
  c.sourceSequence = root->sequence;
  c.epoch = root->epoch;
  c.lengthAtPlan = root->visibleLength;
  c.source = *source;
  c.stripe = i.stripe;
  c.targetLogicalLength = source->logicalLength;
  c.targetGeneration = source->generation;
  c.targetRevision = object->nextRevision++;
  CO_RETURN_ON_ERROR(valid(r));
  CO_RETURN_ON_ERROR(co_await EcFileSessionCatalog::retainStructural(t, i.object, i.session, i.owner, i.operation));
  auto held = co_await EcTreeSourcePinCatalog::pinSource(t, sourceIntent(r));
  CO_RETURN_ON_ERROR(held);
  EcFileRepairChildIndex index;
  index.object = i.object;
  index.owner = i.owner;
  index.child = i.child;
  index.operation = i.operation;
  CO_RETURN_ON_ERROR(co_await store(t, idKey(KeyPrefix::EcFileRepairChild, i.object, i.child), index));
  CO_RETURN_ON_ERROR(co_await store(t, objectKey(KeyPrefix::EcObject, i.object), *object));
  CO_RETURN_ON_ERROR(co_await store(t, aliasKey(i), i));
  CO_RETURN_ON_ERROR(co_await save(t, r));
  co_return r;
}
CoTryTask<EcFileRepairRecord> EcFileRepairCatalog::abort(Tx &t,
                                                         const EcOwner &o,
                                                         const EcObjectRef &f,
                                                         const Uuid &id) {
  auto r = co_await required(t, o, f, id);
  CO_RETURN_ON_ERROR(r);
  if (r->state == EcFileRepairState::Published) co_return r;
  auto choice = co_await t.get(idKey(KeyPrefix::EcFileExecution, f, r->intent.child));
  CO_RETURN_ON_ERROR(choice);
  if (*choice && hasSharedLayoutTag(**choice)) {
    if (r->intent.version != 1)
      co_return makeError(StatusCode::kDataCorruption, "issued repair protocol cannot own a planning-only choice");
    auto layout = co_await recoverSharedLayout(t, *r, **choice);
    CO_RETURN_ON_ERROR(layout);
    for (size_t i = 0; layout->activeNewAllocations && i < layout->allocations.size(); ++i) {
      if (!(layout->replacementMask & (uint16_t{1} << i))) continue;
      const auto &a = layout->allocations[i];
      auto key = allocationKey(KeyPrefix::EcFileExecutionAllocation, a.fragment.identity);
      CO_RETURN_ON_ERROR(key);
      // This particular format cannot issue data grants; revoke no inherited
      // allocation and keep each new identity permanently unavailable for reuse.
      CO_RETURN_ON_ERROR(co_await store(t, *key, heldOutput(*r, a, false)));
    }
  }
  if (r->state == EcFileRepairState::Aborted) co_return r;
  r->state = EcFileRepairState::Aborted;
  r->child.state = EcFileChildState::Fenced;
  CO_RETURN_ON_ERROR(co_await save(t, *r));
  CO_RETURN_ON_ERROR(co_await EcFileSessionCatalog::releaseStructural(t, f, r->intent.session, o, id));
  co_return r;
}
CoTryTask<Void> EcFileRepairCatalog::fenceExecution(Tx &t, const EcOwner &o, const EcObjectRef &f, const Uuid &id) {
  auto r = co_await byChild(t, o, f, id);
  CO_RETURN_ON_ERROR(r);
  auto done = co_await abort(t, o, f, r->intent.operation);
  CO_RETURN_ON_ERROR(done);
  co_return Void{};
}
CoTryTask<EcFileRepairRecord> EcFileRepairCatalog::publish(Tx &t,
                                                           const EcOwner &o,
                                                           const EcObjectRef &f,
                                                           const Uuid &id,
                                                           const EcRmwPublicationProof &proof) {
  auto r = co_await required(t, o, f, id);
  CO_RETURN_ON_ERROR(r);
  const auto &p = proof.plan().input();
  if (p.action != storage::EcRmwAction::Repair || p.object != f.incarnation || p.inode != f.inode.u64() ||
      p.operationId != r->intent.child || p.parentId != id ||
      proof.manifest().generation != r->child.source.generation ||
      proof.drain().verifiedContentSha256 != r->child.source.contentSha256)
    co_return makeError(StatusCode::kTokenMismatch);
  auto validation =
      co_await EcFileExecutionCatalog::preparePublicationValidation(t, o, proof, EcFileExecutionOwner::Repair);
  CO_RETURN_ON_ERROR(validation);
  if (r->state == EcFileRepairState::Published) {
    if (validation->record().state != EcFileExecutionState::Published) co_return makeError(StatusCode::kDataCorruption);
    co_return r;
  }
  CO_RETURN_ON_ERROR(co_await requireExecutable(t, o, f, r->intent.child));
  auto slot = co_await EcFileDataInstaller::installValidated(t, *validation);
  CO_RETURN_ON_ERROR(slot);
  auto published = co_await installRoot(t, *r, *slot);
  CO_RETURN_ON_ERROR(published);
  CO_RETURN_ON_ERROR(
      co_await EcFileExecutionCatalog::finishValidatedPublication(t, std::move(*validation), *published));
  CO_RETURN_ON_ERROR(co_await EcFileSessionCatalog::releaseStructural(t, f, r->intent.session, o, id));
  co_return r;
}
CoTryTask<EcTreeRoot> EcFileRepairCatalog::installRoot(Tx &t, EcFileRepairRecord &repair, const EcTreeSlot &slot) {
  auto context = co_await EcFileTreeCatalog::open(t, repair.intent.object);
  CO_RETURN_ON_ERROR(context);
  auto root = co_await EcFileTreeCatalog::getRoot(*context);
  CO_RETURN_ON_ERROR(root);
  EcTreeEdit e;
  e.object = repair.intent.object;
  e.operation = repair.intent.child;
  e.expectedRoot = root->root;
  e.expectedSequence = root->sequence;
  e.expectedEpoch = root->epoch;
  e.stripe = repair.intent.stripe;
  e.visibleLength = root->visibleLength;
  e.nodeIds = repair.intent.nodeIds;
  e.replacement = slot;
  auto installed = co_await EcFileTreeCatalog::replace(*context, e);
  CO_RETURN_ON_ERROR(installed);
  repair.state = EcFileRepairState::Published;
  repair.child.state = EcFileChildState::Published;
  repair.child.publishedRoot = installed->root;
  CO_RETURN_ON_ERROR(co_await save(t, repair));
  co_return installed->root;
}

CoTryTask<EcFileRepairRecord> EcFileRepairCatalog::publishShared(
    Tx &t, const EcOwner &owner, const EcObjectRef &object, const Uuid &child,
    const storage::EcScopeControlKey &control) {
  auto chosen = co_await EcSharedRepairCatalog::get(t, owner, object, child);
  CO_RETURN_ON_ERROR(chosen);
  const auto &r = chosen->repair;
  const auto &layout = chosen->layout;
  const auto &manifest = chosen->manifest;
  const auto &drain = chosen->drain;
  if (chosen->state != EcSharedRepairState::Drained && chosen->state != EcSharedRepairState::Published)
    co_return makeError(StatusCode::kTokenStale, "shared repair has not finished its output drain");
  if (!drain || !drain->verifiedManifest || *drain->verifiedManifest != manifest ||
      drain->verifiedContentSha256 != r.child.source.contentSha256 ||
      drain->identity.scopeId != child || drain->identity.object != object ||
      !same(drain->identity.owner, owner) || !same(drain->identity.endpoints, chosen->endpoints))
    co_return makeError(StatusCode::kDataCorruption, "shared repair proof differs from its permanent choice");
  CO_RETURN_ON_ERROR(co_await verifyEcTerminalEvidence(t, *drain, control, EcTerminalPurpose::Publication));
  if (chosen->state == EcSharedRepairState::Published) {
    if (r.state != EcFileRepairState::Published || !r.child.publishedRoot || drain->state != EcV2DrainState::Published)
      co_return makeError(StatusCode::kDataCorruption);
    co_return r;
  }
  if (r.state != EcFileRepairState::Planned || drain->state != EcV2DrainState::Closing)
    co_return makeError(StatusCode::kTokenStale);
  CO_RETURN_ON_ERROR(co_await requireCurrentSource(t, r));
  for (const auto &allocation : layout.allocations)
    CO_RETURN_ON_ERROR(co_await EcTargetRetirementCatalog::requireAssignable(t, allocation.endpoint()));
  const uint16_t inherited = uint16_t{0x0fff} ^ layout.replacementMask;
  auto slot = co_await EcFileDataInstaller::installManifest(
      t, r.child, manifest, layout.allocations, drain->verifiedContentSha256, inherited);
  CO_RETURN_ON_ERROR(slot);
  if (!same(*slot, layout.target.slot)) co_return makeError(StatusCode::kDataCorruption);
  auto result = r;  // The validated pre-edit observation is consumed by finishPublished.
  auto root = co_await installRoot(t, result, *slot);
  CO_RETURN_ON_ERROR(root);
  CO_RETURN_ON_ERROR(co_await EcSharedRepairCatalog::finishPublished(t, *chosen, *root));
  CO_RETURN_ON_ERROR(co_await EcFileSessionCatalog::releaseStructural(t, object, r.intent.session, owner, r.intent.operation));
  co_return result;
}

CoTryTask<EcFileRepairLayout> EcFileRepairCatalog::previewSharedLayout(
    Tx &t, const EcOwner &owner, const EcObjectRef &object, const Uuid &id, std::array<EcRepairLayoutProposal, 2> proposals) {
  auto repair = co_await byChild(t, owner, object, id);
  CO_RETURN_ON_ERROR(repair);
  auto birth = co_await requireCurrentSource(t, *repair);
  CO_RETURN_ON_ERROR(birth);
  auto previous = co_await t.get(idKey(KeyPrefix::EcFileExecution, object, id));
  CO_RETURN_ON_ERROR(previous);
  if (*previous) co_return makeError(StatusCode::kTokenStale, "repair already has a fixed execution plan");
  co_return co_await composeSharedLayout(t, *repair, *birth, std::move(proposals), false);
}

// One invocation owns this state. Observations returned to callers contain
// the source bindings, never an incrementable pin or a reusable transaction.
struct EcSharedRepairCatalog::Issuance {
  Tx &txn;
  uint64_t attempt;
  const EcTreeBirth &birth;
  std::optional<EcTreeSourcePinRecord> pin;
};
struct EcFileRepairCatalog::SharedExecution {
  EcV2AllocationBindings &sources;
  bool &sourceReleased;
  uint64_t sequence;
  EcSharedRepairCatalog::Issuance *issue;
  const storage::EcScopeControlKey *control = nullptr;
};

CoTryTask<EcFileRepairLayout> EcFileRepairCatalog::composeSharedLayout(
    Tx &t, const EcFileRepairRecord &repair, const EcTreeBirth &birth, std::array<EcRepairLayoutProposal, 2> proposals,
    bool retained, SharedExecution *execution) {
  if (repair.state == EcFileRepairState::Published && !execution)
    co_return makeError(StatusCode::kDataCorruption, "planning-only layout cannot have a publication");
  auto *issue = execution ? execution->issue : nullptr;
  if (issue && (&issue->txn != &t || issue->attempt != t.attempt() || &issue->birth != &birth || issue->pin))
    co_return makeError(StatusCode::kDataCorruption, "stale shared repair issuance context");
  const auto &c = repair.child;
  const auto &object = repair.intent.object;
  const auto &owner = repair.intent.owner;
  const auto &id = repair.intent.child;
  auto source = co_await EcTreeSourcePinCatalog::queryWithBirth(
      t, sourceIntent(repair), &birth, execution ? execution->control : nullptr);
  CO_RETURN_ON_ERROR(source);
  // A preview, a first reservation and a planning-only selection must all
  // have an unissued source. A retained execution supplies its own count.
  if (source->issuanceSequence != (execution ? execution->sequence : 0))
    co_return makeError(StatusCode::kDataCorruption, "shared repair source and output issuance sequences diverged");
  if (!retained && source->state != EcTreeSourcePinState::Active) co_return makeError(StatusCode::kTokenStale);
  EcFileRepairLayout layout;
  layout.replacementMask = repair.intent.replacementMask;
  auto manifest = source->manifest;
  manifest.revision = c.targetRevision;
  layout.allocations = source->allocations;
  ec_execution_detail::PlacementDomains domains;
  size_t used = 0;
  for (size_t i = 0; i < layout.allocations.size(); ++i) {
    auto &a = layout.allocations[i];
    if (layout.replacementMask & (uint16_t{1} << i)) {
      if (used == proposals.size()) co_return makeError(StatusCode::kDataCorruption);
      const auto &next = proposals[used++];
      if (next.allocation.is_nil() || (used == 2 && proposals[0].allocation == next.allocation) ||
          std::any_of(source->allocations.begin(), source->allocations.end(), [&](const auto &original) {
            return original.fragment.identity.allocation == next.allocation;
          }))
        co_return makeError(StatusCode::kInvalidArg, "replacement allocation must be fresh");
      a.fragment.identity.allocation = next.allocation;
      a.fragment.placement = next.endpoint.placement;
      a.fragment.operation = id;
      a.writer = owner;
      a.engineUuid = next.endpoint.engineUuid;
      a.targetIncarnation = next.endpoint.targetIncarnation;
      CO_RETURN_ON_ERROR(storage::validateEcIntegrity(a.fragment.identity, a.fragment.integrity));
      if (retained) {
        auto key = allocationKey(KeyPrefix::EcFileExecutionAllocation, a.fragment.identity);
        CO_RETURN_ON_ERROR(key);
        auto hold = co_await require<EcFileExecutionAllocation>(t, *key);
        CO_RETURN_ON_ERROR(hold);
        if (!same(*hold, heldOutput(repair, a, hold->active)) ||
            (repair.state == EcFileRepairState::Planned && !hold->active))
          co_return makeError(StatusCode::kDataCorruption, "selected repair allocation lost its exact reservation");
        if (hold->active) ++layout.activeNewAllocations;
      } else {
        CO_RETURN_ON_ERROR(co_await ec_execution_detail::requireFresh(t, a.fragment.identity));
      }
      manifest.fragments[i] = a.fragment;
    } else if (!retained) {
      auto ref = co_await EcCatalog::getFragmentRef(t, a.fragment.identity);
      CO_RETURN_ON_ERROR(ref);
      CO_RETURN_ON_ERROR(ec_manifest_ref::retainShared(*ref, a.fragment));  // On a local copy only.
      auto claimKey = allocationKey(KeyPrefix::EcGcClaim, a.fragment.identity);
      CO_RETURN_ON_ERROR(claimKey);
      auto claim = co_await t.get(*claimKey);
      CO_RETURN_ON_ERROR(claim);
      if (*claim) co_return makeError(StatusCode::kTokenStale, "claimed allocation cannot be inherited");
    }
    CO_RETURN_ON_ERROR(domains.add(a.endpoint(), birth.allowColocated));
    if (!retained) CO_RETURN_ON_ERROR(co_await EcTargetRetirementCatalog::requireAssignable(t, a.endpoint()));
  }
  if (!used || (used == 1 && (!proposals[1].allocation.is_nil() || proposals[1].endpoint != EcV2PhysicalEndpoint{})))
    co_return makeError(StatusCode::kInvalidArg, "unused repair proposal is nonempty");
  auto before = EcFileTreeCatalog::commitment(object, source->manifest, source->allocations, c.source.contentSha256);
  CO_RETURN_ON_ERROR(before);
  auto history = co_await require<EcTreeManifestHolds>(
      t, manifestKey(KeyPrefix::EcTreeManifest, object, c.stripe, c.source.revision));
  CO_RETURN_ON_ERROR(history);
  if (!same(history->slot, c.source) || (!retained && (!history->treeHolds || history->retired)) ||
      before->manifestDigest != history->manifestDigest || before->bindingsDigest != history->bindingsDigest)
    co_return makeError(StatusCode::kDataCorruption, "source pin differs from the installed manifest commitment");
  auto after = EcFileTreeCatalog::commitment(object, manifest, layout.allocations, c.source.contentSha256);
  CO_RETURN_ON_ERROR(after);
  layout.source = std::move(*before);
  layout.target = std::move(*after);
  // The helper plan omits the eleventh healthy shard in a one-fragment
  // repair. Commit to all twelve source and output origins independently.
  std::string encoded("3FS-MODE4-REPAIR-LAYOUT-v1");
  encoded.append(c.birth.asStringView());
  encoded.push_back(birth.allowColocated ? char{1} : char{0});
  encoded.append(serde::serialize(repair.intent));
  for (const auto *hash : std::array<const storage::EcSha256 *, 5>{&layout.source.manifestDigest,
                                                                  &layout.source.bindingsDigest,
                                                                  &layout.target.manifestDigest,
                                                                  &layout.target.bindingsDigest,
                                                                  &c.source.contentSha256})
    encoded.append(reinterpret_cast<const char *>(hash->data()), hash->size());
  auto digest = storage::ec_rmw_detail::sha256(encoded);
  CO_RETURN_ON_ERROR(digest);
  layout.digest = *digest;
  if (execution) {
    execution->sources = source->allocations;
    execution->sourceReleased = source->state == EcTreeSourcePinState::Released;
  }
  if (issue) issue->pin.emplace(std::move(*source));
  co_return layout;
}

bool EcFileRepairCatalog::hasSharedLayoutTag(std::string_view bytes) { return bytes.starts_with(kSharedLayoutTag); }

CoTryTask<EcFileRepairLayout> EcFileRepairCatalog::recoverSharedLayout(
    Tx &t, const EcFileRepairRecord &repair, std::string_view raw, SharedExecution *execution) {
  if (!hasSharedLayoutTag(raw)) co_return makeError(StatusCode::kTokenMismatch, "child already uses W1");
  raw.remove_prefix(kSharedLayoutTag.size());
  SharedRepairChoice stored;
  if (raw.size() > 1024 || !serde::deserialize(stored, raw) || serde::serialize(stored) != raw ||
      stored.version != 1 || stored.object != repair.intent.object || stored.child != repair.intent.child ||
      stored.mask != repair.intent.replacementMask)
    co_return makeError(StatusCode::kDataCorruption, "invalid permanent repair choice");
  // A renewal has just opened the current tree and checked the source slot.
  // A read-only observation may instead refer to an old, closed version.
  const auto *birth = execution && execution->issue ? &execution->issue->birth : nullptr;
  EcTreeBirth local;
  if (!birth) {
    auto found = co_await EcFileTreeCatalog::getBirth(t, repair.intent.object);
    CO_RETURN_ON_ERROR(found);
    local = std::move(*found);
    birth = &local;
  }
  auto layout = co_await composeSharedLayout(t, repair, *birth, {stored.first, stored.second}, true, execution);
  CO_RETURN_ON_ERROR(layout);
  if (layout->digest != stored.digest) co_return makeError(StatusCode::kDataCorruption, "repair choice digest changed");
  co_return layout;
}

CoTryTask<EcFileRepairLayout> EcFileRepairCatalog::getSharedLayout(
    Tx &t, const EcOwner &owner, const EcObjectRef &object, const Uuid &id) {
  auto repair = co_await byChild(t, owner, object, id);
  CO_RETURN_ON_ERROR(repair);
  auto prior = co_await t.get(idKey(KeyPrefix::EcFileExecution, object, id));
  CO_RETURN_ON_ERROR(prior);
  if (!*prior) co_return makeError(MetaCode::kNotFound, "repair execution choice is absent");
  if (hasSharedLayoutTag(**prior) && repair->intent.version != 1)
    co_return makeError(StatusCode::kDataCorruption, "issued repair protocol cannot own a planning-only choice");
  co_return co_await recoverSharedLayout(t, *repair, **prior);
}

CoTryTask<EcFileRepairLayout> EcFileRepairCatalog::chooseSharedLayout(
    Tx &t, const EcOwner &owner, const EcObjectRef &object, const Uuid &id, std::array<EcRepairLayoutProposal, 2> proposals) {
  auto repair = co_await byChild(t, owner, object, id);
  CO_RETURN_ON_ERROR(repair);
  if (repair->intent.version != 1) co_return makeError(StatusCode::kTokenMismatch, "planning-only choice requires v1");
  auto key = idKey(KeyPrefix::EcFileExecution, object, id);
  auto prior = co_await t.get(key);
  CO_RETURN_ON_ERROR(prior);
  if (*prior) co_return co_await recoverSharedLayout(t, *repair, **prior);
  auto birth = co_await requireCurrentSource(t, *repair);
  CO_RETURN_ON_ERROR(birth);
  auto layout = co_await composeSharedLayout(t, *repair, *birth, proposals, false);
  CO_RETURN_ON_ERROR(layout);
  for (size_t i = 0; i < layout->allocations.size(); ++i) {
    if (!(layout->replacementMask & (uint16_t{1} << i))) continue;
    const auto &a = layout->allocations[i];
    auto destination = allocationKey(KeyPrefix::EcFileExecutionAllocation, a.fragment.identity);
    CO_RETURN_ON_ERROR(destination);
    CO_RETURN_ON_ERROR(co_await store(t, *destination, heldOutput(*repair, a, true)));
    ++layout->activeNewAllocations;
  }
  SharedRepairChoice choice;
  choice.object = object;
  choice.child = id;
  choice.mask = layout->replacementMask;
  choice.first = proposals[0];
  choice.second = proposals[1];
  choice.digest = layout->digest;
  std::string encoded(kSharedLayoutTag);
  encoded.append(serde::serialize(choice));
  CO_RETURN_ON_ERROR(co_await t.set(key, encoded));
  co_return layout;
}

CoTryTask<std::shared_ptr<const storage::EcRepairPlan>> EcFileRepairCatalog::repairPlan(Tx &t,
                                                                                        const EcOwner &o,
                                                                                        const EcObjectRef &f,
                                                                                        const Uuid &id) {
  auto r = co_await byChild(t, o, f, id);
  CO_RETURN_ON_ERROR(r);
  auto execution = co_await EcFileExecutionCatalog::get(t, o, f, id);
  CO_RETURN_ON_ERROR(execution);
  if (execution->record.ownerKind != EcFileExecutionOwner::Repair || !execution->record.allocations)
    co_return makeError(StatusCode::kTokenStale);
  const auto &p = execution->plan->input();
  storage::EcRepairPlanInput result;
  result.planId = r->intent.selection.planId;
  result.operationId = id;
  result.ownerUid = o.uid;
  result.clientNamespace = o.client;
  result.baseEpoch = p.fenceEpoch;
  result.baseRevision = p.sourceRevision;
  result.logicalLength = p.sourceLogicalLength;
  result.logicalSha256 = p.sourceLogicalSha256;
  result.maxBlocksInFlight = r->intent.selection.maxBlocksInFlight;
  for (size_t n = 0; n < 10; ++n) result.sources[n] = p.sources[r->intent.selection.sourceOrder[n]];
  for (size_t n = 0; n < 12; ++n)
    if (r->intent.replacementMask & (uint16_t{1} << n)) {
      const auto &a = (*execution->record.allocations)[n];
      auto &target = result.targets[result.targetCount++];
      target.identity = a.fragment.identity;
      target.operationId = a.fragment.operation;
      target.writerNamespace = a.writer.client;
      target.endpoint = a.endpoint().controlEndpoint();
      target.integrity = a.fragment.integrity;
    }
  result.operationEndpointCount = execution->record.endpoints.count;
  for (size_t n = 0; n < result.operationEndpointCount; ++n)
    result.operationEndpoints[n] = execution->record.endpoints.endpoints[n].controlEndpoint();
  co_return storage::EcRepairPlan::create(std::move(result));
}
#include "detail/EcSharedRepairCatalog.inc"
}  // namespace hf3fs::meta::server
