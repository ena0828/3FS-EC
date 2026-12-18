#include "EcTreeSourcePinCatalog.h"

#include <algorithm>
#include <limits>
#include <set>
#include <vector>

#include "fbs/meta/EcFileMutation.h"
#include "fbs/meta/EcV2Gc.h"
#include "meta/store/EcCatalog.h"
#include "meta/store/EcSharedRepairCatalog.h"
#include "meta/store/EcTerminalEvidence.h"
#include "meta/store/EcV2LifecycleUtils.h"
#include "meta/store/detail/EcFileTreeKeys.h"
#include "meta/store/detail/EcTreeSourceAck.h"

namespace hf3fs::meta::server {
namespace {
using namespace ec_tree_detail;
namespace life = ec_v2_lifecycle;
using Tx = EcFileTreeTxnBudget;
using State = EcTreeSourcePinState;
using kv::KeyPrefix;
std::string pinKey(const EcTreeSourcePinIntent &i) { return idKey(KeyPrefix::EcTreeSourcePin, i.object, i.pin); }
Result<Void> validIntent(const EcTreeSourcePinIntent &i) {
  if ((i.version != kEcFileTreeVersion && i.version != kEcSharedHelperSourcePinVersion) ||
      i.object.incarnation.is_nil() || i.object.inode.isTreeRoot() ||
      i.object.inode > InodeId::normalMax() || i.owner.client.is_nil() || i.session.is_nil() || i.parent.is_nil() ||
      i.child.is_nil() || i.pin.is_nil() || i.pin == i.child || i.root.is_nil() || !i.sequence || !i.epoch ||
      i.slot.kind != EcTreeSlotKind::Data || !i.slot.revision || !i.slot.generation || !i.slot.logicalLength ||
      i.slot.contentSha256 == storage::EcSha256{})
    return makeError(StatusCode::kInvalidArg, "invalid exact tree source pin intent");
  return Void{};
}
CoTryTask<EcTreeBirth> birth(Tx &txn, const EcObjectRef &object) {
  auto b = co_await require<EcTreeBirth>(txn, objectKey(KeyPrefix::EcTreeBirth, object));
  CO_RETURN_ON_ERROR(b);
  auto mode = co_await require<EcV2ObjectMode>(txn, objectKey(KeyPrefix::EcV2ObjectMode, object));
  CO_RETURN_ON_ERROR(mode);
  auto file = co_await EcCatalog::getObject(txn, object);
  CO_RETURN_ON_ERROR(file);
  if (b->object != object || b->createRequest.is_nil() || b->creator.client.is_nil() || mode->mode != kEcFileTreeMode ||
      mode->object != object || mode->createRequest != b->createRequest || !same(mode->creator, b->creator) ||
      file->createRequest != b->createRequest || !same(file->creator, b->creator) ||
      file->shardBytes != b->shardBytes || file->allowColocated != b->allowColocated)
    co_return makeError(StatusCode::kDataCorruption, "source pin lost exact mode4 birth");
  CO_RETURN_ON_ERROR(stripeStart(0, b->shardBytes));
  auto legacy = co_await txn.get(objectKey(KeyPrefix::EcGcEnrollment, object));
  CO_RETURN_ON_ERROR(legacy);
  if (*legacy) co_return makeError(StatusCode::kDataCorruption, "tree source cannot use flat GC enrollment");
  // Cleanup deliberately does not depend on current inode ACL, EOF or deleting.
  co_return *b;
}
Result<EcV2OperationEndpoints> endpoints(const EcV2AllocationBindings &allocations) {
  EcV2OperationEndpoints result;
  for (const auto &a : allocations) {
    EcV2PhysicalEndpoint e;
    e.placement = a.fragment.placement;
    e.engineUuid = a.engineUuid;
    e.targetIncarnation = a.targetIncarnation;
    RETURN_ON_ERROR(life::addEndpoint(result, e));
  }
  if (result.count != 12)
    return makeError(StatusCode::kDataCorruption, "source requires twelve distinct fixed target instances");
  CHECK_RESULT(digest, life::setDigest(result));
  result.digest = digest;
  return result;
}
bool needsPeerCheck(const ReadRangeBinding *range, const EcV2DrainRecord &drain) {
  // ACKs are append-only and each further update rechecks all local ACKs.
  // A retirement alone may instead be certified by an independent host fence.
  return range && range->record.stripeCount > 1 &&
         std::none_of(drain.observations.begin(), drain.observations.end(), [](const auto &a) { return a.has_value(); });
}
Result<Void> validRecord(const EcTreeSourcePinRecord &r, const EcTreeBirth &b) {
  RETURN_ON_ERROR(validIntent(r.intent));
  const auto &i = r.intent;
  const auto &m = r.manifest;
  CHECK_RESULT(start, stripeStart(i.slot.stripe, b.shardBytes));
  CHECK_RESULT(end, rangeEnd(start, i.slot.logicalLength));
  if (i.object != b.object || i.slot.logicalLength > uint64_t(b.shardBytes) * 10 || end > i.lengthAtPlan ||
      m.version != kEcCatalogVersion || m.object != i.object || m.stripe != i.slot.stripe ||
      m.revision != i.slot.revision || m.generation != i.slot.generation || m.logicalLength != i.slot.logicalLength)
    return makeError(StatusCode::kDataCorruption, "source manifest differs from fixed tree slot");
  std::set<Uuid> identities;
  for (size_t n = 0; n < 12; ++n) {
    const auto &a = r.allocations[n];
    const auto &f = m.fragments[n];
    RETURN_ON_ERROR(storage::validateEcIntegrity(f.identity, f.integrity));
    if (a.version != kEcBindingCatalogVersion || a.object != i.object || a.fragment != f || a.writer.client.is_nil() ||
        a.engineUuid.is_nil() || a.targetIncarnation.is_nil() || f.identity.object != i.object.incarnation ||
        f.identity.stripe != i.slot.stripe || f.identity.generation != i.slot.generation || f.identity.shard != n ||
        f.operation.is_nil() || f.integrity.wholeLength != b.shardBytes ||
        !identities.insert(f.identity.allocation).second)
      return makeError(StatusCode::kDataCorruption, "source lost fixed allocation binding");
  }
  CHECK_RESULT(expected, endpoints(r.allocations));
  if (!same(expected, r.endpoints)) return makeError(StatusCode::kDataCorruption, "source endpoint set changed");
  if (r.state == State::Active) {
    if (r.drain) return makeError(StatusCode::kDataCorruption, "active source has a drain");
  } else if (r.state == State::Closing || r.state == State::Released) {
    if (!r.drain) return makeError(StatusCode::kDataCorruption, "source drain missing");
    RETURN_ON_ERROR(life::drainValid(*r.drain));
    const auto &id = r.drain->identity;
    if (!same(sourceDrainIdentity(r.intent, r.endpoints, id.clusterAuthority, id.revocationId), id) ||
        r.drain->state != (r.state == State::Closing ? EcV2DrainState::Closing : EcV2DrainState::ReadReleased))
      return makeError(StatusCode::kDataCorruption, "source/drain state differs");
    if (r.state == State::Released)
      for (size_t n = 0; n < r.endpoints.count; ++n)
        if (!ecTerminalAt(*r.drain, n)) return makeError(StatusCode::kDataCorruption, "released source lost an ACK");
  } else
    return makeError(StatusCode::kDataCorruption, "invalid source state");
  return Void{};
}
Result<Void> validAllocation(const EcTreeSourceAllocationRecord &r,
                             const EcObjectRef &o,
                             const storage::EcFragmentIdentity &identity) {
  RETURN_ON_ERROR(identity.validate());
  if (r.object != o || identity.object != o.incarnation || !same(r.identity, identity) || !r.registered ||
      r.released > r.registered || r.active != r.registered - r.released)
    return makeError(StatusCode::kDataCorruption, "invalid source protection accounting");
  return Void{};
}
CoTryTask<Void> registerAllocation(Tx &txn,
                                  const EcObjectRef &object,
                                  const storage::EcFragmentIdentity &identity) {
  auto key = allocationKey(KeyPrefix::EcTreeSourceAllocation, identity);
  CO_RETURN_ON_ERROR(key);
  auto loaded = co_await load<EcTreeSourceAllocationRecord>(txn, *key);
  CO_RETURN_ON_ERROR(loaded);
  EcTreeSourceAllocationRecord r;
  r.object = object;
  r.identity = identity;
  if (*loaded) {
    r = **loaded;
    CO_RETURN_ON_ERROR(validAllocation(r, object, identity));
  }
  auto claimKey = allocationKey(KeyPrefix::EcGcClaim, identity);
  CO_RETURN_ON_ERROR(claimKey);
  auto claim = co_await txn.get(*claimKey);
  CO_RETURN_ON_ERROR(claim);
  if (*claim) co_return makeError(StatusCode::kTokenStale, "claimed allocation cannot gain source protection");
  auto oldKey = allocationKey(KeyPrefix::EcGcAllocation, identity);
  CO_RETURN_ON_ERROR(oldKey);
  auto old = co_await load<EcGcAllocationRecord>(txn, *oldKey);
  CO_RETURN_ON_ERROR(old);
  if (*old && ((**old).object != object || !same((**old).allocation.identity, identity) || !(**old).claimId.is_nil()))
    co_return makeError(StatusCode::kDataCorruption, "GC allocation conflicts with source protection");
  if (r.registered == std::numeric_limits<uint64_t>::max()) co_return makeError(StatusCode::kDataCorruption);
  ++r.registered;
  ++r.active;
  co_return co_await store(txn, *key, r);
}
CoTryTask<Void> activeAccounting(Tx &txn,
                                const EcTreeSourcePinRecord &r,
                                std::array<EcTreeSourceAllocationRecord, 12> *accounts) {
  if (r.state == State::Released) co_return Void{};
  Tx::AllocationKeys keys;
  for (size_t i = 0; i < keys.size(); ++i) {
    auto key = allocationKey(KeyPrefix::EcTreeSourceAllocation, r.allocations[i].fragment.identity);
    CO_RETURN_ON_ERROR(key);
    keys[i] = std::move(*key);
  }
  Tx::AllocationValues values;
  if (txn.sourceAccountReads() == Tx::SourceAccountReads::BoundedSpan) {
    auto rows = co_await txn.prefetchAllocations(keys);
    CO_RETURN_ON_ERROR(rows);
    values = std::move(*rows);
  }
  for (size_t i = 0; i < keys.size(); ++i) {
    const auto &a = r.allocations[i];
    auto count = values[i] ? decodeTreeRecord<EcTreeSourceAllocationRecord>(*values[i])
                           : co_await require<EcTreeSourceAllocationRecord>(txn, std::move(keys[i]));
    CO_RETURN_ON_ERROR(count);
    CO_RETURN_ON_ERROR(validAllocation(*count, r.intent.object, a.fragment.identity));
    if (!count->active) co_return makeError(StatusCode::kDataCorruption, "live source lost physical protection");
    if (accounts) (*accounts)[i] = std::move(*count);
  }
  co_return Void{};
}

// The source pin protects physical input that the child can read with its
// WriteOperation grants. Revoking ReadPin alone cannot discharge that work.
CoTryTask<Void> requireHelperChildClosure(Tx &txn, const EcTreeSourcePinRecord &source, const Uuid &authority,
                                          const storage::EcScopeControlKey *control) {
  const auto &pin = source.intent;
  auto repair = co_await EcFileRepairCatalog::byChild(txn, pin.owner, pin.object, pin.child);
  CO_RETURN_ON_ERROR(repair);
  if (repair->intent.version != kEcSharedHelperRepairVersion || !same(EcFileRepairCatalog::sourceIntent(*repair), pin))
    co_return makeError(StatusCode::kTokenMismatch, "helper source belongs to another repair");
  if (repair->state == EcFileRepairState::Planned) co_return makeError(StatusCode::kTokenStale);
  auto raw = co_await txn.get(idKey(KeyPrefix::EcFileExecution, pin.object, pin.child));
  CO_RETURN_ON_ERROR(raw);
  if (!*raw) {
    // begin() created this physical hold before the first execution reservation.
    // Every reservation increments its sequence in the same transaction as ECFE.
    if (repair->state == EcFileRepairState::Aborted && !source.issuanceSequence) co_return Void{};
    co_return makeError(StatusCode::kDataCorruption, "issued helper repair lost its execution");
  }
  auto output = co_await EcSharedRepairCatalog::get(txn, pin.owner, pin.object, pin.child);
  CO_RETURN_ON_ERROR(output);
  if (authority != output->authority || output->issuanceSequence != source.issuanceSequence)
    co_return makeError(StatusCode::kTokenMismatch, "helper closure or issuance differs from its source");
  const bool published = repair->state == EcFileRepairState::Published;
  if (!output->drain || output->state != (published ? EcSharedRepairState::Published : EcSharedRepairState::Aborted))
    co_return makeError(StatusCode::kTokenStale, "helper participants have not completed the operation drain");
  if (control) {
    CO_RETURN_ON_ERROR(co_await verifyEcTerminalEvidence(txn, *output->drain, *control,
        published ? EcTerminalPurpose::Publication : EcTerminalPurpose::FencedAbort));
  }
  co_return Void{};
}
}  // namespace

EcV2DrainIdentity ec_tree_detail::sourceDrainIdentity(const EcTreeSourcePinIntent &intent,
                                                     const EcV2OperationEndpoints &endpoints,
                                                     const Uuid &authority,
                                                     const Uuid &revocation) {
  EcV2DrainIdentity id;
  id.object = intent.object;
  id.kind = storage::EcGrantScope::ReadPin;
  id.scopeId = intent.pin;
  id.owner = intent.owner;
  id.objectEpoch = intent.epoch;
  id.generation = intent.slot.generation;
  id.revision = intent.slot.revision;
  id.clusterAuthority = authority;
  id.revocationId = revocation;
  id.endpoints = endpoints;
  return id;
}

EcTreeSourcePinIntent EcTreeSourcePinCatalog::forChild(const EcFileChildRecord &c) {
  EcTreeSourcePinIntent p;
  p.object = c.intent.object;
  p.owner = c.owner;
  p.session = c.session;
  p.parent = c.intent.parent;
  p.child = c.intent.child;
  p.pin = c.intent.sourcePin;
  p.root = c.sourceRoot;
  p.sequence = c.sourceSequence;
  p.epoch = c.epoch;
  p.lengthAtPlan = c.lengthAtPlan;
  p.slot = c.source;
  return p;
}

CoTryTask<EcTreeSourcePinRecord> EcTreeSourcePinCatalog::query(Tx &txn, const EcTreeSourcePinIntent &intent) {
  return queryWithBirth(txn, intent, nullptr);
}

CoTryTask<EcTreeSourcePinRecord> EcTreeSourcePinCatalog::observe(
    Tx &txn, const EcTreeSourcePinIntent &intent, const storage::EcScopeControlKey &control) {
  return queryWithBirth(txn, intent, nullptr, &control);
}

CoTryTask<EcTreeSourcePinRecord> EcTreeSourcePinCatalog::observeRelease(
    Tx &txn, const EcTreeSourcePinIntent &intent, const storage::EcScopeControlKey &key,
    const Uuid &authority, const Uuid &revocation) {
  return queryWithBirth(txn, intent, nullptr, &key, ReleaseObservation{authority, revocation});
}

CoTryTask<EcTreeSourcePinRecord> EcTreeSourcePinCatalog::queryWithBirth(
    Tx &txn, const EcTreeSourcePinIntent &intent, const EcTreeBirth *checkedBirth,
    const storage::EcScopeControlKey *control, std::optional<ReleaseObservation> release, ReleaseHolds *holds) {
  CO_RETURN_ON_ERROR(validIntent(intent));
  EcTreeBirth localBirth;
  if (!checkedBirth) {
    auto b = co_await birth(txn, intent.object);
    CO_RETURN_ON_ERROR(b);
    localBirth = std::move(*b);
    checkedBirth = &localBirth;
  }
  if (checkedBirth->object != intent.object) co_return makeError(StatusCode::kDataCorruption);
  auto r = co_await require<EcTreeSourcePinRecord>(txn, pinKey(intent));
  CO_RETURN_ON_ERROR(r);
  if (!same(r->intent.owner, intent.owner)) co_return makeError(MetaCode::kNoPermission);
  if (!same(r->intent, intent)) co_return makeError(StatusCode::kTokenMismatch, "exact source intent changed");
  CO_RETURN_ON_ERROR(validRecord(*r, *checkedBirth));
  if (release && (!control || r->state != State::Released || !r->drain ||
                  r->drain->identity.clusterAuthority != release->authority ||
                  r->drain->identity.revocationId != release->revocation))
    co_return makeError(StatusCode::kDataCorruption, "read release differs from the retained source");
  // MAC verification covers the immutable retirement references as well. Never
  // fetch those rows twice, nor require live source holds from a released pin.
  if (r->drain) {
    if (!control)
      CO_RETURN_ON_ERROR(co_await verifyEcStoredRetirementReferences(txn, *r->drain));
    else if (r->state == State::Released)
      CO_RETURN_ON_ERROR(co_await verifyEcTerminalEvidence(txn, *r->drain, *control, EcTerminalPurpose::ReadRelease));
    else
      CO_RETURN_ON_ERROR(co_await verifyEcPresentEvidence(txn, *r->drain, *control));
  }
  auto m = co_await EcCatalog::getManifest(txn, intent.object, intent.slot.stripe, intent.slot.revision);
  CO_RETURN_ON_ERROR(m);
  if (!same(m->manifest, r->manifest) || (r->state != State::Released && (!m->pins || m->referencesReleased)))
    co_return makeError(StatusCode::kDataCorruption, "source historical manifest lost its pin");
  CO_RETURN_ON_ERROR(co_await activeAccounting(txn, *r, holds ? &holds->accounts : nullptr));
  if (holds && r->state != State::Released) holds->manifest = std::move(*m);
  co_return *r;
}

CoTryTask<EcTreeSourcePinEvidence> EcTreeSourcePinCatalog::pinExactSource(Tx &txn,
                                                                          const EcTreeSourcePinIntent &intent) {
  if (intent.version == kEcSharedHelperSourcePinVersion)
    co_return makeError(StatusCode::kTokenMismatch, "only a registered helper repair can create its source pin");
  co_return co_await pinSource(txn, intent);
}

namespace {
CoTryTask<Void> requireFreshPin(Tx &txn, const EcTreeSourcePinIntent &intent) {
  CO_RETURN_ON_ERROR(validIntent(intent));
  auto prior = co_await load<EcTreeSourcePinRecord>(txn, pinKey(intent));
  CO_RETURN_ON_ERROR(prior);
  if (*prior) {
    auto replay = co_await EcTreeSourcePinCatalog::query(txn, intent);
    CO_RETURN_ON_ERROR(replay);
    if (replay->state != State::Active)
      co_return makeError(StatusCode::kTokenStale, "closed source pin cannot reactivate");
    // Read, write, truncate and repair replay from their own business record.
    // A new record must acquire its own pin, even for an identical snapshot.
    co_return makeError(StatusCode::kTokenDuplicated, "source pin already belongs to a registered operation");
  }
  co_return Void{};
}
bool matchesRoot(const EcTreeRoot &root, const EcTreeSourcePinIntent &intent) {
  return root.object == intent.object && root.root == intent.root && root.sequence == intent.sequence &&
         root.epoch == intent.epoch && root.visibleLength == intent.lengthAtPlan;
}
}  // namespace

CoTryTask<EcTreeSourcePinEvidence> EcTreeSourcePinCatalog::pinSource(Tx &txn,
                                                                    const EcTreeSourcePinIntent &intent) {
  CO_RETURN_ON_ERROR(co_await requireFreshPin(txn, intent));
  auto context = co_await EcFileTreeCatalog::open(txn, intent.object);
  CO_RETURN_ON_ERROR(context);
  auto root = co_await EcFileTreeCatalog::getRoot(*context);
  CO_RETURN_ON_ERROR(root);
  if (!matchesRoot(*root, intent)) co_return makeError(StatusCode::kTokenStale, "source root CAS changed");
  EcFileTreeCatalog::LookupSource source;
  auto slot = co_await EcFileTreeCatalog::lookupSlot(*context, intent.slot.stripe, &source);
  CO_RETURN_ON_ERROR(slot);
  if (!matchesRoot(source.root, intent) || !same(*slot, intent.slot))
    co_return makeError(StatusCode::kTokenStale, "selected source slot changed");
  co_return co_await installSource(*context, intent, source);
}

CoTryTask<std::optional<EcTreeSourcePinEvidence>> EcTreeSourcePinCatalog::pinReadSlot(
    EcTreeContext &context, uint64_t stripe, EcTreeSourcePinIntent intent) {
  if (intent.version != kEcFileTreeVersion || context.retiredMaintenance_)
    co_return makeError(StatusCode::kTokenMismatch, "range pin requires a live read context");
  EcFileTreeCatalog::LookupSource source;
  auto slot = co_await EcFileTreeCatalog::lookupSlot(context, stripe, &source);
  CO_RETURN_ON_ERROR(slot);
  if (!matchesRoot(source.root, intent)) co_return makeError(StatusCode::kTokenStale, "read range root changed");
  if (slot->kind == EcTreeSlotKind::Zero) co_return std::optional<EcTreeSourcePinEvidence>{};
  intent.slot = *slot;
  CO_RETURN_ON_ERROR(co_await requireFreshPin(*context.txn_, intent));
  auto pin = co_await installSource(context, intent, source);
  CO_RETURN_ON_ERROR(pin);
  co_return std::optional<EcTreeSourcePinEvidence>{std::move(*pin)};
}

CoTryTask<EcTreeSourcePinEvidence> EcTreeSourcePinCatalog::installSource(
    EcTreeContext &context, const EcTreeSourcePinIntent &intent, EcFileTreeCatalog::LookupSource &source) {
  auto &txn = *context.txn_;
  if (context.attempt_ != txn.attempt() || txn.poisoned())
    co_return makeError(StatusCode::kTokenStale, "source lookup outlived its transaction");
  // Never reinterpret an old flat scope or orphaned issuance as a fresh pin.
  std::vector<std::string> oldKeys{idKey(KeyPrefix::EcPin, intent.object, intent.pin),
                                   idKey(KeyPrefix::EcV2Pin, intent.object, intent.pin),
                                   life::drainKey(intent.object, storage::EcGrantScope::ReadPin, intent.pin),
                                   life::issuanceKey(intent.object, storage::EcGrantScope::ReadPin, intent.pin)};
  auto gcScope = objectKey(KeyPrefix::EcGcScope, intent.object);
  gcScope.push_back(static_cast<char>(storage::EcGrantScope::ReadPin));
  gcScope.append(intent.pin.asStringView());
  oldKeys.push_back(std::move(gcScope));
  for (const auto &key : oldKeys) {
    auto old = co_await txn.get(key);
    CO_RETURN_ON_ERROR(old);
    if (*old) co_return makeError(StatusCode::kTokenDuplicated, "source pin collides with permanent prior scope");
  }
  // lookupSlot used ordinary conflict reads for this exact manifest, all
  // twelve bindings and their permanent references. Only scope checks ran
  // since then, with no intervening mutation of any of these records.
  auto &m = source.manifest;
  if (m.retired || m.referencesReleased || m.pins == std::numeric_limits<uint64_t>::max())
    co_return makeError(StatusCode::kTokenStale, "source manifest cannot acquire a new pin");
  EcTreeSourcePinRecord r;
  r.intent = intent;
  r.manifest = m.manifest;
  r.allocations = std::move(source.bindings);
  auto set = endpoints(r.allocations);
  CO_RETURN_ON_ERROR(set);
  r.endpoints = *set;
  CO_RETURN_ON_ERROR(validRecord(r, context.birth()));
  for (const auto &allocation : r.allocations)
    CO_RETURN_ON_ERROR(co_await registerAllocation(txn, intent.object, allocation.fragment.identity));
  ++m.pins;
  CO_RETURN_ON_ERROR(
      co_await store(txn,
                     manifestKey(KeyPrefix::EcManifest, intent.object, intent.slot.stripe, intent.slot.revision),
                     m));
  CO_RETURN_ON_ERROR(co_await store(txn, pinKey(intent), r));
  co_return EcTreeSourcePinEvidence(std::move(r));
}

CoTryTask<EcTreeSourcePinEvidence> EcTreeSourcePinCatalog::reserveIssuance(Tx &txn,
                                                                           const EcTreeSourcePinIntent &intent) {
  if (intent.version == kEcSharedHelperSourcePinVersion)
    co_return makeError(StatusCode::kTokenMismatch, "helper source does not issue ReadPin grants");
  auto r = co_await query(txn, intent);
  CO_RETURN_ON_ERROR(r);
  co_return co_await recordIssuance(txn, std::move(*r));
}

CoTryTask<EcTreeSourcePinEvidence> EcTreeSourcePinCatalog::recordIssuance(Tx &txn, EcTreeSourcePinRecord pin) {
  if (pin.state != State::Active) co_return makeError(StatusCode::kTokenStale, "source issuance permanently closed");
  if (pin.issuanceSequence == std::numeric_limits<uint64_t>::max()) co_return makeError(StatusCode::kDataCorruption);
  ++pin.issuanceSequence;
  CO_RETURN_ON_ERROR(co_await store(txn, pinKey(pin.intent), pin));
  co_return EcTreeSourcePinEvidence(std::move(pin));
}

CoTryTask<EcV2DrainRecord> EcTreeSourcePinCatalog::startClosing(Tx &txn,
                                                                const EcTreeSourcePinIntent &intent,
                                                                const Uuid &authority,
                                                                const Uuid &revocation) {
  if (authority.is_nil() || revocation.is_nil()) co_return makeError(StatusCode::kInvalidArg);
  auto r = co_await query(txn, intent);
  CO_RETURN_ON_ERROR(r);
  if (intent.version == kEcSharedHelperSourcePinVersion)
    CO_RETURN_ON_ERROR(co_await requireHelperChildClosure(txn, *r, authority, nullptr));
  if (r->drain) {
    if (r->drain->identity.clusterAuthority != authority || r->drain->identity.revocationId != revocation)
      co_return makeError(StatusCode::kTokenMismatch, "source revocation identity cannot change");
    co_return *r->drain;
  }
  r->drain.emplace().identity = sourceDrainIdentity(r->intent, r->endpoints, authority, revocation);
  r->state = State::Closing;
  CO_RETURN_ON_ERROR(life::drainValid(*r->drain));
  CO_RETURN_ON_ERROR(co_await store(txn, pinKey(intent), *r));
  co_return *r->drain;
}

CoTryTask<EcV2DrainRecord> EcTreeSourcePinCatalog::recordAck(Tx &txn,
                                                             const EcTreeSourcePinIntent &intent,
                                                             size_t index,
                                                             const storage::EcScopeControlKey &key,
                                                             const storage::EcScopeControlRequest &request,
                                                             const storage::EcScopeControlAck &ack) {
  const EcIndexedDrainAck one{index, {request, ack}};
  co_return co_await ec_tree_detail::recordSourceAcks(txn, intent, key, std::span(&one, 1), nullptr);
}

CoTryTask<EcV2DrainRecord> ec_tree_detail::recordSourceAcks(EcFileTreeTxnBudget &txn,
                                                           const EcTreeSourcePinIntent &intent,
                                                           const storage::EcScopeControlKey &key,
                                                           std::span<const EcIndexedDrainAck> replies,
                                                           const ReadRangeBinding *range) {
  auto r = co_await EcTreeSourcePinCatalog::query(txn, intent);
  CO_RETURN_ON_ERROR(r);
  if (range) {
    if (!r->drain || r->drain->identity.clusterAuthority != range->record.closeAuthority ||
        r->drain->identity.revocationId != range->record.revocations[range->stripe])
      co_return makeError(StatusCode::kDataCorruption, "tree source lost its exact drain record");
    if (range->verifiedIdentity && !same(r->drain->identity, *range->verifiedIdentity))
      co_return makeError(StatusCode::kTokenMismatch, "verified ACK belongs to a different tree read scope");
  }
  if (!r->drain) co_return makeError(StatusCode::kTokenStale, "source T0 is not durable");
  const bool checkPeers = needsPeerCheck(range, *r->drain);
  auto changed = co_await mergeEcDrainAcks(txn, *r->drain, key, replies);
  CO_RETURN_ON_ERROR(changed);
  if (!*changed) co_return *r->drain;
  if (r->state != State::Closing) co_return makeError(StatusCode::kDataCorruption);
  if (checkPeers) CO_RETURN_ON_ERROR(co_await verifyRangePeers(txn, range->record, range->stripe, key));
  CO_RETURN_ON_ERROR(co_await store(txn, pinKey(intent), *r));
  co_return *r->drain;
}

CoTryTask<EcV2DrainRecord> EcTreeSourcePinCatalog::recordRetirement(Tx &txn,
                                                                    const EcTreeSourcePinIntent &intent,
                                                                    size_t index,
                                                                    const storage::EcScopeControlKey &key) {
  auto r = co_await query(txn, intent);
  CO_RETURN_ON_ERROR(r);
  if (!r->drain || r->state == State::Active)
    co_return makeError(StatusCode::kTokenStale, "source requires committed T0 before retirement evidence");
  auto attached = co_await attachEcCompletedRetirements(txn, *r->drain, index, EcV2DrainUse::ReadRelease, key);
  CO_RETURN_ON_ERROR(attached);
  if (*attached) CO_RETURN_ON_ERROR(co_await store(txn, pinKey(intent), *r));
  co_return *r->drain;
}

CoTryTask<EcV2DrainRecord> ec_tree_detail::recordSourceRetirements(EcFileTreeTxnBudget &txn,
                                                                   const EcTreeSourcePinIntent &intent,
                                                                   const EcV2DrainIdentity &expected,
                                                                   const storage::EcScopeControlKey &key,
                                                                   const ReadRangeBinding *range) {
  auto source = co_await EcTreeSourcePinCatalog::query(txn, intent);
  CO_RETURN_ON_ERROR(source);
  if (!source->drain || source->state == State::Active)
    co_return makeError(StatusCode::kTokenStale, "source requires committed T0 before retirement evidence");
  auto &drain = *source->drain;
  if (!same(drain.identity, expected)) co_return makeError(StatusCode::kTokenMismatch);
  auto changed = co_await attachEcCompletedRetirements(txn, drain, std::nullopt, EcV2DrainUse::ReadRelease, key);
  CO_RETURN_ON_ERROR(changed);
  // Do not write a partial set if verification of a later target fails.
  if (*changed) {
    if (needsPeerCheck(range, drain))
      CO_RETURN_ON_ERROR(co_await verifyRangePeers(txn, range->record, range->stripe, key));
    CO_RETURN_ON_ERROR(co_await store(txn, pinKey(intent), *source));
  }
  co_return std::move(drain);
}

CoTryTask<EcTreeSourcePinRecord> EcTreeSourcePinCatalog::finishRelease(Tx &txn,
                                                                       const EcTreeSourcePinIntent &intent,
                                                                       const storage::EcScopeControlKey &key) {
  const auto attempt = txn.attempt();
  const auto mutations = txn.usage().mutationBytes;
  ReleaseHolds holds;
  auto r = co_await queryWithBirth(txn, intent, nullptr, nullptr, {}, &holds);
  CO_RETURN_ON_ERROR(r);
  if (!r->drain) co_return makeError(StatusCode::kTokenStale, "source has not closed");
  if (intent.version == kEcSharedHelperSourcePinVersion)
    CO_RETURN_ON_ERROR(co_await requireHelperChildClosure(txn, *r, r->drain->identity.clusterAuthority, &key));
  CO_RETURN_ON_ERROR(co_await verifyEcTerminalEvidence(txn, *r->drain, key, EcTerminalPurpose::ReadRelease));
  if (txn.attempt() != attempt || txn.poisoned() || txn.usage().mutationBytes != mutations)
    co_return makeError(StatusCode::kTokenStale, "source release crossed a transaction reset or mutation");
  if (r->state == State::Released) co_return *r;
  // The query checked the live pin and twelve distinct, positive accounts
  // under exact read conflicts. Only read-only evidence checks followed.
  for (auto &account : holds.accounts) {
    auto accountKey = allocationKey(KeyPrefix::EcTreeSourceAllocation, account.identity);
    CO_RETURN_ON_ERROR(accountKey);
    ++account.released;
    --account.active;
    CO_RETURN_ON_ERROR(co_await store(txn, std::move(*accountKey), account));
  }
  --holds.manifest.pins;
  r->state = State::Released;
  r->drain->state = EcV2DrainState::ReadReleased;
  CO_RETURN_ON_ERROR(
      co_await store(txn,
                     manifestKey(KeyPrefix::EcManifest, intent.object, intent.slot.stripe, intent.slot.revision),
                     holds.manifest));
  CO_RETURN_ON_ERROR(co_await store(txn, pinKey(intent), *r));
  co_return *r;
}

CoTryTask<Void> EcTreeSourcePinCatalog::requireUnheld(kv::IReadWriteTransaction &txn,
                                                      const EcObjectRef &object,
                                                      const storage::EcFragmentIdentity &identity) {
  CO_RETURN_ON_ERROR(identity.validate());
  if (identity.object != object.incarnation) co_return makeError(StatusCode::kTokenMismatch);
  auto key = allocationKey(KeyPrefix::EcTreeSourceAllocation, identity);
  CO_RETURN_ON_ERROR(key);
  auto r = co_await load<EcTreeSourceAllocationRecord>(txn, *key);
  CO_RETURN_ON_ERROR(r);
  if (*r) {
    CO_RETURN_ON_ERROR(validAllocation(**r, object, identity));
    if ((**r).active) co_return makeError(StatusCode::kTokenStale, "allocation retained by exact source scope");
  }
  co_return Void{};
}
}  // namespace hf3fs::meta::server
