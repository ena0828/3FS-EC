// Included by EcFileRepairCatalog.cc to share the fixed source and choice projection.
namespace {
constexpr std::string_view kIssuedLayoutTag = "3FS-EC-SHARED-REPAIR-v2:";
constexpr std::string_view kIssuedHelperLayoutTag = "3FS-EC-SHARED-REPAIR-v3:";
bool issuedSharedVersion(uint16_t version) {
  return version == kEcSharedFileRepairVersion || version == kEcSharedHelperRepairVersion;
}
using SharedState = EcSharedRepairState;
struct IssuedRepairRecord {
  SERDE_STRUCT_FIELD(version, uint16_t{2});
  SERDE_STRUCT_FIELD(selection, std::string{});
  SERDE_STRUCT_FIELD(authority, Uuid::zero());
  SERDE_STRUCT_FIELD(issuance, uint64_t{});
  SERDE_STRUCT_FIELD(state, SharedState::Issued);
  SERDE_STRUCT_FIELD(drain, (std::optional<EcV2DrainRecord>{}));
};
storage::EcRepairFragment repairFragment(const EcV2AllocationBinding &a) {
  storage::EcRepairFragment f;
  f.identity = a.fragment.identity;
  f.endpoint = a.endpoint().controlEndpoint();
  f.operationId = a.fragment.operation;
  f.writerNamespace = a.writer.client;
  f.integrity = a.fragment.integrity;
  return f;
}
Result<Void> projectSharedPlan(EcSharedRepairObservation &o) {
  const auto &r = o.repair;
  auto &m = o.manifest;
  m.object = r.intent.object;
  m.stripe = r.intent.stripe;
  m.generation = r.child.targetGeneration;
  m.revision = r.child.targetRevision;
  m.logicalLength = r.child.targetLogicalLength;
  storage::EcRepairPlanInput p;
  p.planId = r.intent.selection.planId;
  p.operationId = r.intent.child;
  p.ownerUid = r.intent.owner.uid;
  p.clientNamespace = r.intent.owner.client;
  p.baseEpoch = r.child.epoch;
  p.baseRevision = r.child.source.revision;
  p.logicalLength = r.child.source.logicalLength;
  p.logicalSha256 = r.child.source.contentSha256;
  p.maxBlocksInFlight = r.intent.selection.maxBlocksInFlight;
  EcV2OperationEndpoints participants;
  for (size_t n = 0; n < p.sources.size(); ++n) {
    const auto &a = o.sources[r.intent.selection.sourceOrder[n]];
    p.sources[n] = repairFragment(a);
    RETURN_ON_ERROR(ec_v2_lifecycle::addEndpoint(participants, a.endpoint()));
  }
  // Every helper owns a child-scoped ticket. The selected source instances
  // must drain even when only the last helper ever sends an Append.
  if (r.intent.version == kEcSharedHelperRepairVersion) o.endpoints = participants;
  for (size_t n = 0; n < o.layout.allocations.size(); ++n) {
    const auto &a = o.layout.allocations[n];
    m.fragments[n] = a.fragment;
    if (!(o.layout.replacementMask & (uint16_t{1} << n))) continue;
    if (p.targetCount == p.targets.size()) return makeError(StatusCode::kDataCorruption);
    p.targets[p.targetCount++] = repairFragment(a);
    RETURN_ON_ERROR(ec_v2_lifecycle::addEndpoint(participants, a.endpoint()));
    RETURN_ON_ERROR(ec_v2_lifecycle::addEndpoint(o.endpoints, a.endpoint()));
  }
  CHECK_RESULT(digest, ec_v2_lifecycle::setDigest(o.endpoints));
  o.endpoints.digest = digest;
  p.operationEndpointCount = participants.count;
  for (size_t n = 0; n < participants.count; ++n) p.operationEndpoints[n] = participants.endpoints[n].controlEndpoint();
  CHECK_RESULT(plan, storage::EcRepairPlan::create(std::move(p)));
  o.plan = std::move(plan);
  return Void{};
}
EcV2DrainRecord sharedDrain(const EcSharedRepairObservation &o, const Uuid &revocation) {
  EcV2DrainRecord d;
  auto &i = d.identity;
  i.object = o.repair.intent.object;
  i.owner = o.repair.intent.owner;
  i.kind = storage::EcGrantScope::WriteOperation;
  i.scopeId = o.repair.intent.child;
  i.objectEpoch = o.repair.child.epoch;
  i.generation = o.manifest.generation;
  i.revision = o.manifest.revision;
  i.endpoints = o.endpoints;
  i.clusterAuthority = o.authority;
  i.revocationId = revocation;
  return d;
}
Result<Void> validSharedState(const EcSharedRepairObservation &o, bool installing) {
  const auto state = o.state;
  if (!o.issuanceSequence || o.authority.is_nil() || !issuedSharedVersion(o.repair.intent.version) ||
      (state != SharedState::Issued && state != SharedState::Closing && state != SharedState::Drained &&
       state != SharedState::Aborted && state != SharedState::Published) ||
      (state == SharedState::Issued) == o.drain.has_value() ||
      (((state == SharedState::Published) != (o.repair.state == EcFileRepairState::Published)) &&
       !(installing && state == SharedState::Drained && o.repair.state == EcFileRepairState::Published)) ||
      (state == SharedState::Aborted && o.repair.state != EcFileRepairState::Aborted))
    return makeError(StatusCode::kDataCorruption, "shared repair state or immutable authority changed");
  const bool terminal = state == SharedState::Published || state == SharedState::Aborted;
  if (o.layout.activeNewAllocations != (terminal ? 0 : o.plan->input().targetCount))
    return makeError(StatusCode::kDataCorruption, "shared repair output retention differs from its state");
  if (!o.drain) return Void{};
  const auto &d = *o.drain;
  RETURN_ON_ERROR(ec_v2_lifecycle::drainValid(d));
  if (!ecFileOutputFenceValid(d, o.repair.child.state) ||
      !same(d.identity, sharedDrain(o, d.identity.revocationId).identity) ||
      (!d.verifiedManifest && o.repair.state != EcFileRepairState::Aborted) ||
      (d.verifiedManifest && (!same(*d.verifiedManifest, o.manifest) || d.verifiedContentSha256 != o.repair.child.source.contentSha256)) ||
      ((state == SharedState::Published || state == SharedState::Drained) &&
       (!d.verifiedManifest || d.version != kEcV2LifecycleVersion)) ||
      (d.state != (state == SharedState::Aborted ? EcV2DrainState::Aborted :
                   state == SharedState::Published ? EcV2DrainState::Published : EcV2DrainState::Closing)) ||
      ((state == SharedState::Drained || terminal) && !ecAllTerminal(d)))
    return makeError(StatusCode::kDataCorruption, "shared repair drain differs from its registered scope");
  return Void{};
}
CoTryTask<Void> setSharedHolds(Tx &t, const EcSharedRepairObservation &o, bool active) {
  for (const auto shard : o.plan->targets()) {
    const auto &a = o.layout.allocations[shard];
    auto key = allocationKey(KeyPrefix::EcFileExecutionAllocation, a.fragment.identity);
    CO_RETURN_ON_ERROR(key);
    CO_RETURN_ON_ERROR(co_await store(t, *key, heldOutput(o.repair, a, active)));
  }
  co_return Void{};
}
}  // namespace

bool EcSharedRepairCatalog::hasTag(std::string_view bytes) {
  return bytes.starts_with(kIssuedLayoutTag) || bytes.starts_with(kIssuedHelperLayoutTag);
}
CoTryTask<Void> EcSharedRepairCatalog::save(Tx &t, const EcSharedRepairObservation &o) {
  IssuedRepairRecord record;
  record.version = o.repair.intent.version;
  record.selection = o.selection_;
  record.state = o.state;
  record.issuance = o.issuanceSequence;
  record.authority = o.authority;
  record.drain = o.drain;
  std::string raw(record.version == kEcSharedHelperRepairVersion ? kIssuedHelperLayoutTag : kIssuedLayoutTag);
  raw += serde::serialize(record);
  if (raw.size() > (64u << 10)) co_return makeError(StatusCode::kInvalidArg);
  co_return co_await t.set(idKey(KeyPrefix::EcFileExecution, o.repair.intent.object, o.repair.intent.child), raw);
}
CoTryTask<EcSharedRepairObservation> EcSharedRepairCatalog::get(
    Tx &t, const EcOwner &owner, const EcObjectRef &object, const Uuid &child) {
  co_return co_await read(t, owner, object, child, false);
}
CoTryTask<EcSharedRepairObservation> EcSharedRepairCatalog::observe(
    Tx &t, const EcFileOutputIdentity &id, const storage::EcScopeControlKey &control) {
  if (id.ownerKind != EcFileOutputOwner::Repair) co_return makeError(StatusCode::kTokenMismatch);
  auto index = co_await load<EcFileRepairChildIndex>(t, idKey(KeyPrefix::EcFileRepairChild, id.object, id.child));
  CO_RETURN_ON_ERROR(index);
  if (*index) {
    if ((**index).operation.is_nil()) co_return makeError(StatusCode::kDataCorruption);
    auto repair = co_await indexedRepair(t, id.owner, id.object, id.child, **index, StatusCode::kDataCorruption);
    CO_RETURN_ON_ERROR(repair);
    if (repair->intent.operation != id.parent) co_return makeError(StatusCode::kTokenMismatch);
    co_return co_await readIssuance(t, std::move(*repair), false, &control);
  }

  auto parent = co_await EcFileRepairCatalog::query(t, id.owner, id.object, id.parent);
  CO_RETURN_ON_ERROR(parent);
  if (*parent) {
    if ((**parent).intent.child != id.child) co_return makeError(StatusCode::kTokenMismatch);
    co_return makeError(StatusCode::kDataCorruption, "registered repair lost its child index");
  }
  // ECFE is shared by repairs, writes and truncate tails. Only an empty key
  // together with the two absent repair records describes an unstarted lookup.
  auto raw = co_await t.get(idKey(KeyPrefix::EcFileExecution, id.object, id.child));
  CO_RETURN_ON_ERROR(raw);
  if (!*raw) co_return makeError(MetaCode::kNotFound);
  if (hasTag(**raw) || EcFileRepairCatalog::hasSharedLayoutTag(**raw))
    co_return makeError(StatusCode::kDataCorruption, "shared execution lost its original repair");
  auto other = co_await EcFileExecutionCatalog::get(t, id.owner, id.object, id.child);
  CO_RETURN_ON_ERROR(other);
  co_return makeError(StatusCode::kTokenMismatch, "execution uses a different operation");
}
CoTryTask<EcSharedRepairObservation> EcSharedRepairCatalog::read(
    Tx &t, const EcOwner &owner, const EcObjectRef &object, const Uuid &child, bool installing) {
  auto repair = co_await EcFileRepairCatalog::byChild(t, owner, object, child);
  CO_RETURN_ON_ERROR(repair);
  co_return co_await readIssuance(t, std::move(*repair), installing);
}
CoTryTask<EcSharedRepairObservation> EcSharedRepairCatalog::readIssuance(
    Tx &t, EcFileRepairRecord repair, bool installing, const storage::EcScopeControlKey *control) {
  auto raw = co_await t.get(idKey(KeyPrefix::EcFileExecution, repair.intent.object, repair.intent.child));
  CO_RETURN_ON_ERROR(raw);
  if (!*raw) co_return makeError(MetaCode::kNotFound);
  co_return co_await decodeIssuance(t, std::move(repair), **raw, installing, nullptr, control);
}
CoTryTask<EcSharedRepairObservation> EcSharedRepairCatalog::decodeIssuance(
    Tx &t, EcFileRepairRecord repair, std::string_view raw, bool installing, Issuance *issue,
    const storage::EcScopeControlKey *control) {
  if (!hasTag(raw)) co_return makeError(StatusCode::kTokenMismatch, "execution uses a different repair protocol");
  if (!issuedSharedVersion(repair.intent.version)) co_return makeError(StatusCode::kTokenMismatch);
  const auto tag = repair.intent.version == kEcSharedHelperRepairVersion ? kIssuedHelperLayoutTag : kIssuedLayoutTag;
  if (!raw.starts_with(tag))
    co_return makeError(StatusCode::kDataCorruption, "shared execution protocol differs from its registered repair");
  const auto bytes = raw.substr(tag.size());
  IssuedRepairRecord r;
  if (bytes.size() > (64u << 10) || !serde::deserialize(r, bytes) || serde::serialize(r) != bytes ||
      r.version != repair.intent.version)
    co_return makeError(StatusCode::kDataCorruption);
  EcSharedRepairObservation o;
  o.repair = std::move(repair);
  o.selection_ = std::move(r.selection);
  EcFileRepairCatalog::SharedExecution execution{o.sources, o.sourceReleased, r.issuance, issue, control};
  auto layout = co_await EcFileRepairCatalog::recoverSharedLayout(t, o.repair, o.selection_, &execution);
  CO_RETURN_ON_ERROR(layout);
  o.layout = std::move(*layout);
  o.authority = r.authority;
  o.issuanceSequence = r.issuance;
  o.state = r.state;
  o.drain = std::move(r.drain);
  CO_RETURN_ON_ERROR(projectSharedPlan(o));
  CO_RETURN_ON_ERROR(validSharedState(o, installing));
  if (o.drain) {
    if (control)
      CO_RETURN_ON_ERROR(co_await verifyEcPresentEvidence(t, *o.drain, *control));
    else
      CO_RETURN_ON_ERROR(co_await verifyEcStoredRetirementReferences(t, *o.drain));
  }
  for (const auto shard : o.plan->targets()) {
    const auto &a = o.layout.allocations[shard];
    auto key = allocationKey(KeyPrefix::EcV2Allocation, a.fragment.identity);
    CO_RETURN_ON_ERROR(key);
    auto bound = co_await require<EcV2AllocationBinding>(t, *key);
    CO_RETURN_ON_ERROR(bound);
    if (!same(*bound, a)) co_return makeError(StatusCode::kDataCorruption, "shared output origin changed");
  }
  co_return o;
}

CoTryTask<EcSharedRepairObservation> EcSharedRepairCatalog::reserveIssuance(
    Tx &t, const EcOwner &owner, const EcObjectRef &object, const Uuid &child, const Uuid &authority,
    const std::array<EcRepairLayoutProposal, 2> &proposals) {
  co_return co_await prepareIssuance(t, owner, object, child, authority, proposals, Purpose::Issue);
}

CoTryTask<EcSharedRepairObservation> EcSharedRepairCatalog::prepareIssuance(
    Tx &t, const EcOwner &owner, const EcObjectRef &object, const Uuid &child, const Uuid &authority,
    const std::array<EcRepairLayoutProposal, 2> &proposals, Purpose purpose) {
  if (authority.is_nil()) co_return makeError(StatusCode::kInvalidArg);
  auto repair = co_await EcFileRepairCatalog::byChild(t, owner, object, child);
  CO_RETURN_ON_ERROR(repair);
  if (!issuedSharedVersion(repair->intent.version)) co_return makeError(StatusCode::kTokenMismatch);
  auto birth = co_await EcFileRepairCatalog::requireCurrentSource(t, *repair);
  CO_RETURN_ON_ERROR(birth);
  auto prior = co_await t.get(idKey(KeyPrefix::EcFileExecution, object, child));
  CO_RETURN_ON_ERROR(prior);
  Issuance issue{t, t.attempt(), *birth, std::nullopt};
  EcSharedRepairObservation out;
  if (*prior) {
    auto old = co_await decodeIssuance(t, std::move(*repair), **prior, false, &issue);
    CO_RETURN_ON_ERROR(old);
    if (old->state != SharedState::Issued || old->authority != authority) co_return makeError(StatusCode::kTokenStale);
    out = std::move(*old);
    // A single replacement inherits eleven shards, including one outside
    // the ten reconstruction sources. Renewal keeps the entire fixed layout.
    CO_RETURN_ON_ERROR(co_await EcTargetRetirementCatalog::requirePublishable(t, out.layout.allocations));
  } else {
    EcFileRepairCatalog::SharedExecution execution{out.sources, out.sourceReleased, 0, &issue};
    auto layout = co_await EcFileRepairCatalog::composeSharedLayout(t, *repair, *birth, proposals, false, &execution);
    CO_RETURN_ON_ERROR(layout);
    out.layout = std::move(*layout);
    out.repair = std::move(*repair);
    out.authority = authority;
    SharedRepairChoice c;
    c.object = object;
    c.child = child;
    c.mask = out.layout.replacementMask;
    c.first = proposals[0];
    c.second = proposals[1];
    c.digest = out.layout.digest;
    out.selection_ = kSharedLayoutTag;
    out.selection_.append(serde::serialize(c));
    CO_RETURN_ON_ERROR(projectSharedPlan(out));
  }
  if (purpose == Purpose::Inspect) co_return out;
  if (!*prior) {
    CO_RETURN_ON_ERROR(co_await setSharedHolds(t, out, true));
    for (const auto shard : out.plan->targets()) {
      const auto &a = out.layout.allocations[shard];
      auto key = allocationKey(KeyPrefix::EcV2Allocation, a.fragment.identity);
      CO_RETURN_ON_ERROR(key);
      CO_RETURN_ON_ERROR(co_await store(t, *key, a));
    }
    out.layout.activeNewAllocations = out.plan->input().targetCount;
  }
  if (out.issuanceSequence == UINT64_MAX) co_return makeError(StorageClientCode::kResourceBusy);
  // Only target holds and bindings can be written between the complete
  // source read and this increment. Never carry the read over a retry.
  if (issue.attempt != t.attempt() || !issue.pin ||
      !same(issue.pin->intent, EcFileRepairCatalog::sourceIntent(out.repair)))
    co_return makeError(StatusCode::kDataCorruption, "missing shared repair issuance source");
  auto reserved = co_await EcTreeSourcePinCatalog::recordIssuance(t, std::move(*issue.pin));
  CO_RETURN_ON_ERROR(reserved);
  if (reserved->record().issuanceSequence != out.issuanceSequence + 1)
    co_return makeError(StatusCode::kDataCorruption, "shared repair source and output issuance sequences diverged");
  ++out.issuanceSequence;
  CO_RETURN_ON_ERROR(co_await save(t, out));
  co_return out;
}

CoTryTask<EcV2DrainRecord> EcSharedRepairCatalog::startCancelClosing(
    Tx &t, const EcOwner &owner, const EcObjectRef &object, const Uuid &child, const Uuid &authority,
    const Uuid &revocation) {
  if (revocation.is_nil()) co_return makeError(StatusCode::kInvalidArg);
  auto o = co_await get(t, owner, object, child);
  CO_RETURN_ON_ERROR(o);
  if (authority != o->authority || o->state == SharedState::Published ||
      (o->drain && o->drain->identity.revocationId != revocation)) co_return makeError(StatusCode::kTokenMismatch);
  auto fenced = co_await EcFileRepairCatalog::abort(t, owner, object, o->repair.intent.operation);
  CO_RETURN_ON_ERROR(fenced);
  if (o->drain) co_return *o->drain;
  o->state = SharedState::Closing;
  o->drain = sharedDrain(*o, revocation);
  CO_RETURN_ON_ERROR(co_await save(t, *o));
  co_return *o->drain;
}
CoTryTask<EcV2DrainRecord> EcSharedRepairCatalog::startPublishClosing(
    Tx &t, const EcOwner &owner, const EcObjectRef &object, const Uuid &child, const EcManifest &m,
    const storage::EcSha256 &content, const Uuid &authority, const Uuid &revocation) {
  if (revocation.is_nil()) co_return makeError(StatusCode::kInvalidArg);
  auto o = co_await get(t, owner, object, child);
  CO_RETURN_ON_ERROR(o);
  if (o->authority != authority || o->repair.state == EcFileRepairState::Aborted ||
      !same(m, o->manifest) || content != o->repair.child.source.contentSha256)
    co_return makeError(StatusCode::kTokenMismatch);
  if (o->drain) {
    if (o->drain->identity.revocationId != revocation || !o->drain->verifiedManifest ||
        o->drain->version != kEcV2LifecycleVersion) co_return makeError(StatusCode::kTokenMismatch);
    co_return *o->drain;
  }
  auto current = co_await EcFileRepairCatalog::requireCurrentSource(t, o->repair);
  CO_RETURN_ON_ERROR(current);
  o->drain = sharedDrain(*o, revocation);
  o->drain->verifiedManifest = m;
  o->drain->verifiedContentSha256 = content;
  o->state = SharedState::Closing;
  CO_RETURN_ON_ERROR(co_await save(t, *o));
  co_return *o->drain;
}
CoTryTask<EcV2DrainRecord> EcSharedRepairCatalog::recordAck(
    Tx &t, const EcOwner &owner, const EcObjectRef &object, const Uuid &child, size_t index,
    const storage::EcScopeControlKey &control, const storage::EcScopeControlRequest &request,
    const storage::EcScopeControlAck &ack) {
  const EcIndexedDrainAck one{index, {request, ack}};
  co_return co_await recordAcks(t, owner, object, child, control, std::span(&one, 1));
}
CoTryTask<EcV2DrainRecord> EcSharedRepairCatalog::recordAcks(
    Tx &t, const EcOwner &owner, const EcObjectRef &object, const Uuid &child,
    const storage::EcScopeControlKey &control, std::span<const EcIndexedDrainAck> replies) {
  auto o = co_await get(t, owner, object, child);
  CO_RETURN_ON_ERROR(o);
  if (!o->drain) co_return makeError(StatusCode::kTokenStale);
  auto changed = co_await mergeEcDrainAcks(t, *o->drain, control, replies);
  CO_RETURN_ON_ERROR(changed);
  if (!*changed) co_return *o->drain;
  if (o->state != SharedState::Closing) co_return makeError(StatusCode::kTokenStale);
  CO_RETURN_ON_ERROR(co_await save(t, *o));
  co_return *o->drain;
}
CoTryTask<EcV2DrainRecord> EcSharedRepairCatalog::recordRetirement(
    Tx &t, const EcOwner &owner, const EcObjectRef &object, const Uuid &child, size_t index,
    const storage::EcScopeControlKey &control) {
  auto o = co_await get(t, owner, object, child);
  CO_RETURN_ON_ERROR(o);
  if (!o->drain || o->repair.state != EcFileRepairState::Aborted || o->repair.child.state != EcFileChildState::Fenced ||
      index >= o->endpoints.count) co_return makeError(StatusCode::kTokenStale);
  if (o->state != SharedState::Closing && !ecTerminalAt(*o->drain, index))
    co_return makeError(StatusCode::kTokenStale);
  auto attached = co_await attachEcCompletedRetirements(t, *o->drain, index, EcV2DrainUse::AbortOnly, control);
  CO_RETURN_ON_ERROR(attached);
  if (*attached) CO_RETURN_ON_ERROR(co_await save(t, *o));
  co_return *o->drain;
}
CoTryTask<EcSharedRepairObservation> EcSharedRepairCatalog::finishDrain(
    Tx &t, const EcOwner &owner, const EcObjectRef &object, const Uuid &child, const storage::EcScopeControlKey &control) {
  auto o = co_await get(t, owner, object, child);
  CO_RETURN_ON_ERROR(o);
  if (!o->drain) co_return makeError(StatusCode::kTokenStale);
  const bool aborted = o->repair.state == EcFileRepairState::Aborted;
  CO_RETURN_ON_ERROR(co_await verifyEcTerminalEvidence(t, *o->drain, control,
      aborted ? EcTerminalPurpose::FencedAbort : EcTerminalPurpose::Publication));
  if (o->state == SharedState::Aborted || o->state == SharedState::Published) co_return o;
  if (aborted) {
    CO_RETURN_ON_ERROR(co_await setSharedHolds(t, *o, false));
    o->layout.activeNewAllocations = 0;
    o->drain->state = EcV2DrainState::Aborted;
    o->state = SharedState::Aborted;
  } else {
    if (!o->drain->verifiedManifest || o->drain->version != kEcV2LifecycleVersion)
      co_return makeError(StatusCode::kTokenStale);
    if (o->state == SharedState::Drained) co_return o;
    o->state = SharedState::Drained;
  }
  CO_RETURN_ON_ERROR(co_await save(t, *o));
  co_return o;
}
CoTryTask<Void> EcSharedRepairCatalog::finishPublished(Tx &t, const EcSharedRepairObservation &before,
                                                     const EcTreeRoot &root) {
  if (!before.drain || before.state != SharedState::Drained || !before.drain->verifiedManifest)
    co_return makeError(StatusCode::kTokenStale);
  const auto &i = before.repair.intent;
  auto terminal = co_await read(t, i.owner, i.object, i.child, true);
  CO_RETURN_ON_ERROR(terminal);
  if (terminal->state != SharedState::Drained || terminal->repair.state != EcFileRepairState::Published ||
      !terminal->repair.child.publishedRoot || !same(*terminal->repair.child.publishedRoot, root) ||
      !same(terminal->repair.intent, i) || terminal->layout.digest != before.layout.digest ||
      !same(terminal->drain, before.drain))
    co_return makeError(StatusCode::kTokenMismatch);
  terminal->state = SharedState::Published;
  terminal->drain->state = EcV2DrainState::Published;
  CO_RETURN_ON_ERROR(co_await setSharedHolds(t, *terminal, false));
  co_return co_await save(t, *terminal);
}
