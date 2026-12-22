#include "EcFileTreeReadCatalog.h"

#include <algorithm>
#include <folly/small_vector.h>
#include <set>
#include <tuple>

#include "meta/store/EcTerminalEvidence.h"
#include "meta/store/EcV2LifecycleUtils.h"
#include "meta/store/detail/EcFileMutationKeys.h"
#include "meta/store/detail/EcTreeSourceAck.h"

namespace hf3fs::meta::server {
namespace {
using namespace ec_file_mutation_detail;
using kv::KeyPrefix;
using Tx = EcFileTreeTxnBudget;
using State = EcTreeReadState;

std::string rangeKey(const EcTreeReadIntent &i) {
  return idKey(KeyPrefix::EcFileTreeReadRange, i.selection.object, i.range);
}
std::string requestKey(const EcTreeReadIntent &i) {
  return idKey(KeyPrefix::EcFileTreeReadRequest, i.selection.object, i.request);
}
Result<Void> validIntent(const EcTreeReadIntent &i) {
  RETURN_ON_ERROR(i.selection.valid());
  if (i.version != kEcFileTreeVersion || i.owner.client.is_nil() || i.session.is_nil() || i.request.is_nil() ||
      i.range.is_nil())
    return makeError(StatusCode::kInvalidArg, "invalid fixed tree range identity");
  for (size_t n = 0; n < i.selection.pinCount; ++n)
    if (i.selection.pins[n].pin == i.range)
      return makeError(StatusCode::kInvalidArg, "tree source pin collides with range identity");
  return Void{};
}
EcTreeSourcePinIntent sourceIntent(const EcTreeReadRecord &r, size_t n) {
  EcTreeSourcePinIntent i;
  i.object = r.intent.selection.object;
  i.owner = r.intent.owner;
  i.session = r.intent.session;
  i.parent = r.intent.request;
  i.child = r.intent.range;
  i.pin = r.intent.selection.pins[n].pin;
  i.root = r.root.root;
  i.sequence = r.root.sequence;
  i.epoch = r.root.epoch;
  i.lengthAtPlan = r.root.visibleLength;
  i.slot = r.stripes[n].slot;
  return i;
}
EcV2PinSnapshot snapshot(const EcTreeSourcePinRecord &r) {
  EcV2PinSnapshot result;
  result.object = r.intent.object;
  result.owner = r.intent.owner;
  result.pin = r.intent.pin;
  result.stripe = r.intent.slot.stripe;
  result.revision = r.intent.slot.revision;
  result.generation = r.intent.slot.generation;
  result.endpointSetDigest = r.endpoints.digest;
  for (size_t n = 0; n < 12; ++n) {
    result.endpoints[n].identity = r.allocations[n].fragment.identity;
    result.endpoints[n].operation = r.allocations[n].fragment.operation;
    result.endpoints[n].endpoint = r.allocations[n].endpoint();
  }
  return result;
}
Result<Void> validRecord(const EcTreeReadRecord &r) {
  RETURN_ON_ERROR(validIntent(r.intent));
  const auto &s = r.intent.selection;
  EcManifestLayoutV1 layout;
  layout.incarnation = s.object.incarnation;
  layout.shardBytes = r.shardBytes;
  RETURN_ON_ERROR(s.matchesLayout(layout));
  const auto available = s.offset < r.root.visibleLength ? r.root.visibleLength - s.offset : 0;
  const auto length = std::min(available, s.length);
  const uint64_t size = uint64_t(r.shardBytes) * 10;
  const auto count = length ? (s.offset + length - 1) / size - s.offset / size + 1 : 0;
  if (r.version != kEcFileTreeVersion || r.root.version != kEcFileTreeVersion || r.root.object != s.object ||
      r.root.birth.is_nil() || !r.root.sequence || !r.root.epoch || r.readableLength != length ||
      r.stripeCount != count || count > 8 ||
      (r.state != State::Active && r.state != State::Closing && r.state != State::Released))
    return makeError(StatusCode::kDataCorruption, "invalid fixed tree read snapshot");
  std::set<Uuid> revocations;
  for (size_t n = 0; n < 8; ++n) {
    const auto &entry = r.stripes[n];
    const bool data = n < count && entry.slot.kind == EcTreeSlotKind::Data;
    if (n >= count) {
      if (!same(entry, EcTreeReadStripe{}))
        return makeError(StatusCode::kDataCorruption, "unused tree read slot is nonzero");
    } else {
      if (entry.slot.stripe != s.pins[n].stripe)
        return makeError(StatusCode::kDataCorruption, "tree read slot position changed");
      if (data) {
        CHECK_RESULT(start, stripeStart(entry.slot.stripe, r.shardBytes));
        CHECK_RESULT(end, rangeEnd(start, entry.slot.logicalLength));
        if (!entry.snapshot || !entry.slot.revision || !entry.slot.generation || !entry.slot.logicalLength ||
            entry.slot.logicalLength > size || end > r.root.visibleLength ||
            entry.slot.contentSha256 == storage::EcSha256{} || r.root.root.is_nil())
          return makeError(StatusCode::kDataCorruption, "invalid Data tree range slot");
        const auto &pin = *entry.snapshot;
        if (pin.object != s.object || !same(pin.owner, r.intent.owner) || pin.pin != s.pins[n].pin ||
            pin.stripe != entry.slot.stripe || pin.revision != entry.slot.revision ||
            pin.generation != entry.slot.generation)
          return makeError(StatusCode::kDataCorruption, "tree read pin identity changed");
      } else {
        EcTreeSlot zero;
        zero.stripe = entry.slot.stripe;
        if (entry.snapshot || !same(entry.slot, zero))
          return makeError(StatusCode::kDataCorruption, "Zero tree slot contains Data state");
      }
    }
    if (r.state == State::Active || !data) {
      if (!r.revocations[n].is_nil()) return makeError(StatusCode::kDataCorruption, "unexpected tree read revocation");
    } else if (r.revocations[n].is_nil() || !revocations.insert(r.revocations[n]).second) {
      return makeError(StatusCode::kDataCorruption, "missing or repeated tree read revocation");
    }
  }
  if ((r.state == State::Active) != r.closeAuthority.is_nil())
    return makeError(StatusCode::kDataCorruption, "tree read close authority/state differs");
  return Void{};
}
CoTryTask<std::optional<EcTreeReadRecord>> previous(Tx &txn, const EcTreeReadIntent &intent) {
  CO_RETURN_ON_ERROR(validIntent(intent));
  auto value = co_await load<EcTreeReadRecord>(txn, rangeKey(intent));
  CO_RETURN_ON_ERROR(value);
  auto alias = co_await load<EcTreeReadIntent>(txn, requestKey(intent));
  CO_RETURN_ON_ERROR(alias);
  if (*value) {
    CO_RETURN_ON_ERROR(owner((**value).intent.owner, intent.owner));
    CO_RETURN_ON_ERROR(validRecord(**value));
    if (!same((**value).intent, intent))
      co_return makeError(StatusCode::kTokenMismatch, "tree range retry changed fixed intent");
    if (!*alias || !same(**alias, intent))
      co_return makeError(StatusCode::kDataCorruption, "tree range lost request binding");
  } else if (*alias) {
    CO_RETURN_ON_ERROR(owner((**alias).owner, intent.owner));
    if (!same(**alias, intent)) co_return makeError(StatusCode::kTokenMismatch, "tree request changed range");
    co_return makeError(StatusCode::kDataCorruption, "tree request lost fixed range");
  }
  co_return value;
}
Result<Void> dataIndex(const EcTreeReadRecord &r, size_t n) {
  if (n >= r.stripeCount || r.stripes[n].slot.kind != EcTreeSlotKind::Data)
    return makeError(StatusCode::kInvalidArg, "tree read requires an actual Data stripe");
  return Void{};
}
CoTryTask<Void> checkReadSession(Tx &txn, const EcTreeReadRecord &r) {
  const auto &intent = r.intent;
  auto session = co_await EcFileSessionCatalog::get(txn, intent.selection.object, intent.session, intent.owner);
  // We already found the range and its request alias. Neither a missing
  // session nor a missing object can establish absence of the range.
  if (!session && (session.error().code() == MetaCode::kNotFound ||
                   session.error().code() == StatusCode::kKVStoreNotFound))
    co_return makeError(StatusCode::kDataCorruption, "retained tree range lost its session or object");
  CO_RETURN_ON_ERROR(session);
  if (!(session->intent.rights & kEcSessionRead) || session->intent.birth != r.root.birth ||
      (r.state != State::Released && (!session->activeReadRanges || session->state == EcFileSessionState::Closed)))
    co_return makeError(StatusCode::kDataCorruption, "tree range lost its READ session");
  co_return Void{};
}
CoTryTask<EcTreeReadRecord> retainedRange(Tx &txn, const EcTreeReadIntent &intent) {
  auto value = co_await previous(txn, intent);
  CO_RETURN_ON_ERROR(value);
  if (!*value) co_return makeError(MetaCode::kNotFound, "unknown tree range is not release evidence");
  CO_RETURN_ON_ERROR(co_await checkReadSession(txn, **value));
  co_return std::move(**value);
}
struct SelectedSource {
  size_t index;
  std::optional<EcTreeSourcePinRecord> pin;
};

using ObservationKey = Result<const storage::EcScopeControlKey *>;
// Always validate the entire range in order. Issuance needs the same conflict
// reads as query, including the protections on every unselected Data stripe.
CoTryTask<Void> checkSources(Tx &txn, const EcTreeReadRecord &r, SelectedSource *selected,
                             ObservationKey *observationKey) {
  for (size_t n = 0; n < r.stripeCount; ++n) {
    if (r.stripes[n].slot.kind == EcTreeSlotKind::Zero) continue;
    const auto intent = sourceIntent(r, n);
    const storage::EcScopeControlKey *key = nullptr;
    if (r.state == State::Released && observationKey) {
      // A journal can complete from a query alone. Authenticate the retained
      // evidence without requiring a live route, a live allocation or a new ACK.
      CO_RETURN_ON_ERROR(*observationKey);
      key = **observationKey;
      if (!key) co_return makeError(StatusCode::kInvalidConfig, "missing tree read observation key");
    }
    auto source = key ? co_await EcTreeSourcePinCatalog::observeRelease(txn, intent, *key, r.closeAuthority,
                                                                       r.revocations[n])
                      : co_await EcTreeSourcePinCatalog::query(txn, intent);
    CO_RETURN_ON_ERROR(source);
    if (!same(snapshot(*source), *r.stripes[n].snapshot) ||
        (r.state == State::Active && source->state != EcTreeSourcePinState::Active) ||
        (r.state == State::Released && source->state != EcTreeSourcePinState::Released) ||
        (r.state == State::Closing && source->state == EcTreeSourcePinState::Active) ||
        (r.state != State::Active && (!source->drain || source->drain->identity.clusterAuthority != r.closeAuthority ||
                                      source->drain->identity.revocationId != r.revocations[n])))
      co_return makeError(StatusCode::kDataCorruption, "tree range/source state differs");
    if (selected && selected->index == n) selected->pin.emplace(std::move(*source));
  }
  co_return Void{};
}
CoTryTask<EcTreeReadRecord> checkedRange(Tx &txn, const EcTreeReadIntent &intent, SelectedSource *selected,
                                        std::optional<ObservationKey> observationKey = {}) {
  auto loaded = co_await retainedRange(txn, intent);
  CO_RETURN_ON_ERROR(loaded);
  CO_RETURN_ON_ERROR(co_await checkSources(txn, *loaded, selected, observationKey ? &*observationKey : nullptr));
  co_return std::move(*loaded);
}
}  // namespace

Result<EcV2DrainIdentity> ec_tree_detail::closingIdentity(const EcTreeReadRecord &range, size_t stripe) {
  if (range.state != State::Closing || range.stripeCount > range.stripes.size())
    return makeError(StatusCode::kTokenStale, "expected a closing read range");
  RETURN_ON_ERROR(dataIndex(range, stripe));
  const auto &pin = range.stripes[stripe].snapshot;
  if (!pin || pin->version != kEcBindingCatalogVersion || range.closeAuthority.is_nil() ||
      range.revocations[stripe].is_nil())
    return makeError(StatusCode::kDataCorruption, "closing range lost its read snapshot");
  EcV2OperationEndpoints endpoints;
  static_assert(std::tuple_size_v<decltype(EcV2PinSnapshot::endpoints)> <=
                std::tuple_size_v<decltype(EcV2OperationEndpoints::endpoints)>);
  for (const auto &entry : pin->endpoints) endpoints.endpoints[endpoints.count++] = entry.endpoint;
  endpoints.digest = pin->endpointSetDigest;
  RETURN_ON_ERROR(ec_v2_lifecycle::setValid(endpoints));
  return sourceDrainIdentity(sourceIntent(range, stripe), endpoints, range.closeAuthority, range.revocations[stripe]);
}

CoTryTask<Void> ec_tree_detail::verifyRangePeers(EcFileTreeTxnBudget &txn,
                                                const EcTreeReadRecord &range,
                                                std::optional<size_t> current,
                                                const storage::EcScopeControlKey &key) {
  // Empty peers must also participate in the conflict set: two concurrent
  // first receipts on different pins cannot both commit from an empty range.
  // This check never releases a pin. T2 still checks all allocation accounts.
  if (range.stripeCount > range.stripes.size() || (current && *current >= range.stripeCount))
    co_return makeError(StatusCode::kDataCorruption, "invalid closing range size or source index");
  for (size_t n = 0; n < range.stripeCount; ++n) {
    if (current == n || range.stripes[n].slot.kind == EcTreeSlotKind::Zero) continue;
    const auto intent = sourceIntent(range, n);
    auto peer = co_await require<EcTreeSourcePinRecord>(
        txn, idKey(KeyPrefix::EcTreeSourcePin, intent.object, intent.pin));
    CO_RETURN_ON_ERROR(peer);
    if (!range.stripes[n].snapshot || !same(peer->intent, intent) || !peer->drain ||
        (peer->state != EcTreeSourcePinState::Closing && peer->state != EcTreeSourcePinState::Released) ||
        peer->drain->state != (peer->state == EcTreeSourcePinState::Closing ? EcV2DrainState::Closing
                                                                           : EcV2DrainState::ReadReleased) ||
        !same(snapshot(*peer), *range.stripes[n].snapshot) ||
        !same(peer->drain->identity,
              sourceDrainIdentity(intent, peer->endpoints, range.closeAuthority, range.revocations[n])))
      co_return makeError(StatusCode::kDataCorruption, "closing range lost a fixed peer source");
    CO_RETURN_ON_ERROR(co_await verifyEcPresentEvidence(txn, *peer->drain, key));
  }
  co_return Void{};
}

CoTryTask<EcTreeReadRecord> EcFileTreeReadCatalog::query(Tx &txn, const EcTreeReadIntent &intent) {
  return checkedRange(txn, intent, nullptr);
}

CoTryTask<EcTreeReadRecord> EcFileTreeReadCatalog::observe(
    Tx &txn, const EcTreeReadIntent &intent, Result<const storage::EcScopeControlKey *> observationKey) {
  return checkedRange(txn, intent, nullptr, std::move(observationKey));
}

CoTryTask<EcTreeReadRecord> EcFileTreeReadCatalog::acquire(Tx &txn, const EcTreeReadIntent &intent,
                                                          const storage::EcScopeControlKey *key) {
  auto old = co_await previous(txn, intent);
  CO_RETURN_ON_ERROR(old);
  if (*old) {
    CO_RETURN_ON_ERROR(co_await checkReadSession(txn, **old));
    ObservationKey observationKey = key;
    CO_RETURN_ON_ERROR(co_await checkSources(txn, **old, nullptr, &observationKey));
    co_return std::move(**old);
  }
  CO_RETURN_ON_ERROR(
      co_await EcFileSessionCatalog::retainReadRange(txn, intent.selection.object, intent.session, intent.owner));
  auto context = co_await EcFileTreeCatalog::open(txn, intent.selection.object);
  CO_RETURN_ON_ERROR(context);
  auto root = co_await EcFileTreeCatalog::getRoot(*context);
  CO_RETURN_ON_ERROR(root);
  EcTreeReadRecord r;
  r.intent = intent;
  r.root = *root;
  r.shardBytes = context->birth().shardBytes;
  const auto &s = intent.selection;
  EcManifestLayoutV1 layout;
  layout.incarnation = s.object.incarnation;
  layout.shardBytes = r.shardBytes;
  CO_RETURN_ON_ERROR(s.matchesLayout(layout));
  r.readableLength = s.offset < root->visibleLength ? std::min(s.length, root->visibleLength - s.offset) : 0;
  const uint64_t size = uint64_t(r.shardBytes) * 10;
  r.stripeCount = r.readableLength ? (s.offset + r.readableLength - 1) / size - s.offset / size + 1 : 0;
  for (size_t n = 0; n < r.stripeCount; ++n) {
    auto pin = co_await EcTreeSourcePinCatalog::pinReadSlot(*context, s.pins[n].stripe, sourceIntent(r, n));
    CO_RETURN_ON_ERROR(pin);
    if (*pin) {
      const auto &source = (**pin).record();
      r.stripes[n].slot = source.intent.slot;
      r.stripes[n].snapshot = snapshot(source);
    } else {
      r.stripes[n].slot.stripe = s.pins[n].stripe;
    }
  }
  CO_RETURN_ON_ERROR(validRecord(r));
  CO_RETURN_ON_ERROR(co_await store(txn, requestKey(intent), intent));
  CO_RETURN_ON_ERROR(co_await store(txn, rangeKey(intent), r));
  co_return r;
}

CoTryTask<EcFileTreeReadCatalog::Reservation> EcFileTreeReadCatalog::reserveRangeRead(
    Tx &txn, const EcTreeReadIntent &intent, size_t stripeIndex) {
  SelectedSource selected{stripeIndex, std::nullopt};
  auto r = co_await checkedRange(txn, intent, &selected);
  CO_RETURN_ON_ERROR(r);
  CO_RETURN_ON_ERROR(dataIndex(*r, stripeIndex));
  if (r->state != State::Active) co_return makeError(StatusCode::kTokenStale, "tree range issuance closed");
  // retainedRange already checked READ, birth and the live range count. A
  // logical close request alone cannot invalidate an accepted range.
  if (!selected.pin || selected.pin->intent.version != kEcFileTreeVersion)
    co_return makeError(StatusCode::kDataCorruption, "missing checked tree read source");
  auto evidence = co_await EcTreeSourcePinCatalog::recordIssuance(txn, std::move(*selected.pin));
  CO_RETURN_ON_ERROR(evidence);
  co_return Reservation{std::move(*r), std::move(*evidence)};
}

CoTryTask<EcTreeReadRecord> EcFileTreeReadCatalog::startClosing(Tx &txn,
                                                                const EcTreeReadIntent &intent,
                                                                const Uuid &authority,
                                                                const std::array<Uuid, 8> &revocations,
                                                                const storage::EcScopeControlKey *key) {
  auto r = co_await retainedRange(txn, intent);
  CO_RETURN_ON_ERROR(r);
  if (r->state != State::Active) {
    if (r->closeAuthority != authority || r->revocations != revocations)
      co_return makeError(StatusCode::kTokenMismatch, "tree range changed closing identity");
    if (r->state == State::Released) {
      ObservationKey observationKey = key;
      CO_RETURN_ON_ERROR(co_await checkSources(txn, *r, nullptr, &observationKey));
    } else if (key && r->stripeCount > 1) {
      // A single source always goes through its own authenticated scan.
      // Check cross-pin progress before resuming a multi-stripe range.
      CO_RETURN_ON_ERROR(co_await ec_tree_detail::verifyRangePeers(txn, *r, std::nullopt, *key));
    }
    co_return r;
  }
  r->state = State::Closing;
  r->closeAuthority = authority;
  r->revocations = revocations;
  CO_RETURN_ON_ERROR(validRecord(*r));
  bool hasSource = false;
  for (size_t n = 0; n < r->stripeCount; ++n) {
    if (r->stripes[n].slot.kind == EcTreeSlotKind::Zero) continue;
    hasSource = true;
    auto drain = co_await EcTreeSourcePinCatalog::startClosing(txn, sourceIntent(*r, n), authority, revocations[n]);
    CO_RETURN_ON_ERROR(drain);
  }
  if (!hasSource) {
    // EOF and Zero-only snapshots have no pin, grant or Storage scope.
    // Retire the session hold and the exact range in one commit. A Data
    // slot always needs a committed fence, even before its first grant.
    CO_RETURN_ON_ERROR(
        co_await EcFileSessionCatalog::releaseReadRange(txn, intent.selection.object, intent.session, intent.owner));
    r->state = State::Released;
  }
  CO_RETURN_ON_ERROR(co_await store(txn, rangeKey(intent), *r));
  co_return r;
}

CoTryTask<EcV2DrainRecord> EcFileTreeReadCatalog::closingSource(Tx &txn,
                                                                const EcTreeReadIntent &intent,
                                                                size_t stripeIndex) {
  auto r = co_await retainedRange(txn, intent);
  CO_RETURN_ON_ERROR(r);
  CO_RETURN_ON_ERROR(dataIndex(*r, stripeIndex));
  if (r->state == State::Active) co_return makeError(StatusCode::kInvalidArg, "tree range T0 has not committed");
  auto source = co_await EcTreeSourcePinCatalog::query(txn, sourceIntent(*r, stripeIndex));
  CO_RETURN_ON_ERROR(source);
  if (!source->drain || source->drain->identity.clusterAuthority != r->closeAuthority ||
      source->drain->identity.revocationId != r->revocations[stripeIndex])
    co_return makeError(StatusCode::kDataCorruption, "tree source lost its exact drain record");
  co_return *source->drain;
}

namespace {
CoTryTask<EcV2DrainRecord> recordRangeAcks(Tx &txn,
                                          const EcTreeReadIntent &intent,
                                          size_t stripeIndex,
                                          const storage::EcScopeControlKey &key,
                                          std::span<const EcIndexedDrainAck> replies,
                                          const EcV2DrainIdentity *verifiedIdentity) {
  auto r = co_await retainedRange(txn, intent);
  CO_RETURN_ON_ERROR(r);
  CO_RETURN_ON_ERROR(dataIndex(*r, stripeIndex));
  if (r->state == State::Active) co_return makeError(StatusCode::kInvalidArg, "tree range has not entered Closing");
  const auto source = sourceIntent(*r, stripeIndex);
  const ec_tree_detail::ReadRangeBinding binding{*r, stripeIndex, verifiedIdentity};
  co_return co_await ec_tree_detail::recordSourceAcks(txn, source, key, replies, &binding);
}
}  // namespace

CoTryTask<EcV2DrainRecord> EcFileTreeReadCatalog::recordAck(Tx &txn,
                                                            const EcTreeReadIntent &intent,
                                                            size_t stripeIndex,
                                                            size_t endpointIndex,
                                                            const storage::EcScopeControlKey &key,
                                                            const storage::EcScopeControlRequest &request,
                                                            const storage::EcScopeControlAck &ack) {
  const EcIndexedDrainAck one{endpointIndex, {request, ack}};
  co_return co_await recordRangeAcks(txn, intent, stripeIndex, key, std::span(&one, 1), nullptr);
}

CoTryTask<EcV2DrainRecord> EcFileTreeReadCatalog::recordRetirement(Tx &txn,
                                                                   const EcTreeReadIntent &intent,
                                                                   size_t stripeIndex,
                                                                   size_t endpointIndex,
                                                                   const storage::EcScopeControlKey &key) {
  auto r = co_await retainedRange(txn, intent);
  CO_RETURN_ON_ERROR(r);
  CO_RETURN_ON_ERROR(dataIndex(*r, stripeIndex));
  if (r->state == State::Active) co_return makeError(StatusCode::kTokenStale, "range T0 has not committed");
  CO_RETURN_ON_ERROR(co_await ec_tree_detail::verifyRangePeers(txn, *r, stripeIndex, key));
  co_return co_await EcTreeSourcePinCatalog::recordRetirement(txn, sourceIntent(*r, stripeIndex), endpointIndex, key);
}

CoTryTask<EcV2DrainRecord> ec_tree_detail::recordRangeRetirements(EcFileTreeTxnBudget &txn,
                                                                  const EcTreeReadIntent &intent,
                                                                  size_t stripe,
                                                                  const EcV2DrainIdentity &expected,
                                                                  const storage::EcScopeControlKey &key) {
  auto range = co_await retainedRange(txn, intent);
  CO_RETURN_ON_ERROR(range);
  CO_RETURN_ON_ERROR(dataIndex(*range, stripe));
  if (range->state == State::Active) co_return makeError(StatusCode::kTokenStale, "range T0 has not committed");
  if (range->closeAuthority != expected.clusterAuthority || range->revocations[stripe] != expected.revocationId)
    co_return makeError(StatusCode::kTokenMismatch);
  const ReadRangeBinding binding{*range, stripe, &expected};
  co_return co_await recordSourceRetirements(txn, sourceIntent(*range, stripe), expected, key, &binding);
}

CoTryTask<EcTreeReadRecord> EcFileTreeReadCatalog::finishRelease(Tx &txn,
                                                                 const EcTreeReadIntent &intent,
                                                                 const storage::EcScopeControlKey &key) {
  auto r = co_await observe(txn, intent, &key);
  CO_RETURN_ON_ERROR(r);
  if (r->state == State::Released) co_return r;
  if (r->state != State::Closing) co_return makeError(StatusCode::kInvalidArg, "tree range requires committed T0");
  for (size_t n = 0; n < r->stripeCount; ++n) {
    if (r->stripes[n].slot.kind == EcTreeSlotKind::Zero) continue;
    auto released = co_await EcTreeSourcePinCatalog::finishRelease(txn, sourceIntent(*r, n), key);
    CO_RETURN_ON_ERROR(released);
  }
  CO_RETURN_ON_ERROR(
      co_await EcFileSessionCatalog::releaseReadRange(txn, intent.selection.object, intent.session, intent.owner));
  r->state = State::Released;
  CO_RETURN_ON_ERROR(co_await store(txn, rangeKey(intent), *r));
  co_return r;
}

CoTryTask<EcV2DrainRecord> EcFileTreeReadCatalog::recordVerifiedAck(Tx &txn,
                                                                    const EcTreeReadIntent &intent,
                                                                    size_t stripeIndex,
                                                                    const storage::EcScopeControlKey &key,
                                                                    const EcVerifiedDrainAck &evidence) {
  return recordVerifiedAcks(txn, intent, stripeIndex, key, std::span(&evidence, 1));
}

CoTryTask<EcV2DrainRecord> EcFileTreeReadCatalog::recordVerifiedAcks(
    Tx &txn, const EcTreeReadIntent &intent, size_t stripeIndex, const storage::EcScopeControlKey &key,
    std::span<const EcVerifiedDrainAck> evidence) {
  if (evidence.empty() || evidence.size() > EcIndexedDrainAck::kMaxBatch) co_return makeError(StatusCode::kInvalidArg);
  // An endpoint signature alone does not identify the pinned revision. Bind
  // the whole batch to one identity and compare it to the reloaded source.
  const auto &identity = evidence.front().identity_;
  folly::small_vector<EcIndexedDrainAck, 1> replies;
  replies.reserve(evidence.size());
  for (const auto &e : evidence) {
    if (!replies.empty() && !same(e.identity_, identity)) co_return makeError(StatusCode::kTokenMismatch);
    replies.push_back(EcIndexedDrainAck{e.index_, e.observation_});
  }
  co_return co_await recordRangeAcks(txn, intent, stripeIndex, key, {replies.data(), replies.size()}, &identity);
}
}  // namespace hf3fs::meta::server
