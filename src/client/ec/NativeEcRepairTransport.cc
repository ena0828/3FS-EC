#include "NativeEcRepairTransport.h"

#include <algorithm>
#include <span>

#include "client/ec/EcBlockRead.h"
#include "client/ec/detail/EcVerifiedPadding.h"
#include "client/storage/EcHelperClockExchange.h"
#include "client/storage/EcRequestControl.h"
#include "fbs/storage/EcHelperDeadline.h"
#include "fbs/storage/EcSharedRepairRights.h"
#include "fbs/storage/EcStageProgress.h"
#include "fbs/storage/EcStageValidationV2.h"
#include "storage/ec_repair/EcHelperAuthorization.h"
#include "storage/ec_repair/EcHelperDirectAuthorization.h"
#include "storage/ec_rmw/EcRmwPlan.h"

namespace hf3fs::client::ec {
namespace {
using namespace hf3fs::storage;

Result<Void> binding(const EcRepairPlan &plan,
                     const EcRepairFragment &fragment,
                     const EcFragmentAccessV2 &request,
                     const EcCapabilityV2 &grant,
                     uint16_t rights,
                     EcGrantScope scope,
                     const Uuid &scopeId,
                     bool exactRights) {
  CHECK_RESULT(integrityDigest, digestEcIntegrityV2(fragment.identity, fragment.integrity));
  const auto &claims = grant.claims;
  if (request.version != kEcGrantVersionV2 || !serde::equals(request.identity, fragment.identity) ||
      request.operationId != fragment.operationId || request.vChainId.chainId != fragment.endpoint.chainId ||
      request.targetId != fragment.endpoint.targetId || request.integrity != fragment.integrity ||
      !ecValidDataGrantTime(claims) ||
      (claims.rights & rights) != rights || (exactRights && claims.rights != rights) ||
      !serde::equals(claims.identity, fragment.identity) || claims.fragmentOperationId != fragment.operationId ||
      claims.chainId != fragment.endpoint.chainId || claims.targetId != fragment.endpoint.targetId ||
      claims.nodeId != fragment.endpoint.nodeId || claims.engineUuid != fragment.endpoint.engineUuid ||
      claims.targetIncarnation != fragment.endpoint.targetIncarnation ||
      claims.expectedLength != fragment.integrity.wholeLength ||
      claims.expectedCrc32c != fragment.integrity.wholeCrc32c || claims.integrityDigest != integrityDigest ||
      claims.scopeKind != scope || claims.scopeId != scopeId ||
      claims.scopeObject != fragment.identity.object || claims.ownerUid != plan.input().ownerUid ||
      claims.clientNamespace != plan.input().clientNamespace) {
    return makeError(StatusCode::kInvalidArg, "native repair grant/request differs from fixed operation plan");
  }
  // These comparisons do not authenticate the bearer. Storage independently
  // verifies its MAC, current route, actual instance and fresh expiry three times.
  return Void{};
}

Result<Void> receipt(const EcRepairFragment &expected, const EcFragmentReceiptV2 &value) {
  if (value.version != kEcGrantVersionV2 || !serde::equals(value.identity, expected.identity) ||
      value.operationId != expected.operationId || value.engineUuid != expected.endpoint.engineUuid ||
      value.targetIncarnation != expected.endpoint.targetIncarnation ||
      value.vChainId.chainId != expected.endpoint.chainId || value.targetId != expected.endpoint.targetId ||
      value.length != expected.integrity.wholeLength || value.crc32c != expected.integrity.wholeCrc32c ||
      value.integrityRoot != expected.integrity.root) {
    return makeError(StatusCode::kDataCorruption, "native repair receipt differs from fixed allocation");
  }
  return Void{};
}

Result<Void> stage(const EcRepairFragment &expected,
                   const EcStageStateV2 &state,
                   uint32_t minimumPrefix,
                   bool allowPending = false) {
  RETURN_ON_ERROR(receipt(expected, state.receipt));
  if (state.state == 3) return makeError(StatusCode::kInvalidArg, "fixed repair stage is durably aborted");
  if ((state.state != 1 && state.state != 2) || (state.pendingBlock && !allowPending) || state.needsReconcile ||
      state.prefixBytes < minimumPrefix || state.prefixBytes > expected.integrity.wholeLength) {
    return makeError(StorageCode::kEcSealOutcomeUnknown, "repair stage requires explicit reconciliation");
  }
  return Void{};
}
storage::client::EcRequestControl options(EcRepairControl control, EcRepairObservation *observation,
                                         EcStorageTransportPolicy transport) {
  return {control.deadline, control.cancellation, transport,
          observation ? &observation->selectedRepairRpc() : nullptr, control.helperBootDeadlineMicros};
}
}  // namespace

Result<std::shared_ptr<NativeEcRepairTransport>> NativeEcRepairTransport::create(
    Plan plan,
    std::shared_ptr<storage::client::StorageClient> client,
    EcRepairNativeBindings bindings,
    std::optional<std::array<storage::EcHelperCapability, 10>> helpers,
    EcRepairObservation *observation,
    std::optional<EcHelperDirectDelegation> direct,
    EcStorageTransportPolicy transport,
    bool reusePrefix) {
  return createChecked(std::move(plan), std::move(client), std::move(bindings), std::move(helpers), observation,
                       std::move(direct), transport, std::nullopt, false, reusePrefix);
}

Result<std::shared_ptr<NativeEcRepairTransport>> NativeEcRepairTransport::createPinned(
    Plan plan, std::shared_ptr<storage::client::StorageClient> client, EcRepairNativeBindings bindings,
    Uuid sourcePin, EcRepairObservation *observation, EcStorageTransportPolicy transport, bool verifiedPadding) {
  return createPinned(std::move(plan), std::move(client), std::move(bindings), sourcePin, observation,
                      transport, verifiedPadding, false);
}

Result<std::shared_ptr<NativeEcRepairTransport>> NativeEcRepairTransport::createPinned(
    Plan plan, std::shared_ptr<storage::client::StorageClient> client, EcRepairNativeBindings bindings,
    Uuid sourcePin, EcRepairObservation *observation, EcStorageTransportPolicy transport,
    bool verifiedPadding, bool reusePrefix) {
  if (sourcePin.is_nil() || !plan || sourcePin == plan->input().operationId)
    return makeError(StatusCode::kInvalidArg, "shared repair requires a distinct fixed source pin");
  return createChecked(std::move(plan), std::move(client), std::move(bindings), std::nullopt, observation,
                       std::nullopt, transport, sourcePin, verifiedPadding, reusePrefix);
}

Result<std::shared_ptr<NativeEcRepairTransport>> NativeEcRepairTransport::createSharedHelper(
    Plan plan, std::shared_ptr<storage::client::StorageClient> client, EcRepairNativeBindings bindings,
    std::array<EcHelperCapability, 10> helpers, EcRepairObservation *observation,
    std::optional<EcHelperDirectDelegation> direct, EcStorageTransportPolicy transport, bool reusePrefix) {
  if (!plan) return makeError(StatusCode::kInvalidArg, "shared helper requires a fixed repair plan");
  const auto &p = plan->input();
  const auto mask = static_cast<uint16_t>((uint32_t{1} << plan->blockCount()) - 1);
  const auto helperVersion = helpers.front().claims.version;
  if (helperVersion != kEcHelperVersion && helperVersion != kEcReceiverHelperVersion)
    return makeError(StatusCode::kTokenMismatch, "shared helper authority has an unsupported version");
  for (size_t i = 0; i < p.sources.size(); ++i) {
    const auto &claims = helpers[i].claims;
    const auto rights = i + 1 == helpers.size() ? uint16_t(EcHelperRight::Compute) : kEcHelperAllRights;
    if (bindings.sources[i].grant.claims.rights != uint16_t(EcGrantRightV2::ReadBlock) ||
        claims.version != helperVersion || claims.planDigest != plan->digest() ||
        !ec_rmw_detail::sameEndpoint(claims.recipient, p.sources[i].endpoint) || claims.helperPosition != i ||
        claims.rights != rights || claims.blockMask != mask || claims.grantId.is_nil() ||
        (helperVersion == kEcHelperVersion &&
         (claims.expiresAtSeconds <= claims.issuedAtSeconds ||
          claims.expiresAtSeconds - claims.issuedAtSeconds > kEcHelperMaxTtlSeconds)))
      return makeError(StatusCode::kTokenMismatch, "shared helper grant differs from its fixed source or block set");
  }
  const auto targets = std::span(p.targets).first(p.targetCount);
  for (size_t i = 0; i < targets.size(); ++i) {
    const auto &grant = bindings.targets[i].grant.claims;
    if (grant.rights != kEcSharedRepairTargetRights || grant.grantId.is_nil() || !ecValidDataGrantTime(grant))
      return makeError(StatusCode::kTokenMismatch, "shared helper target grant differs from replacement rights");
  }
  const auto endpoints = std::span(p.operationEndpoints).first(p.operationEndpointCount);
  for (size_t i = 0; i < endpoints.size(); ++i) {
    const auto same = [&](const EcScopeEndpoint &other) { return ec_rmw_detail::sameEndpoint(endpoints[i], other); };
    const auto onEndpoint = [&](const EcRepairFragment &fragment) { return same(fragment.endpoint); };
    if (std::any_of(endpoints.begin(), endpoints.begin() + i, same))
      return makeError(StatusCode::kTokenMismatch, "shared helper scope repeats a physical endpoint");
    if (!std::any_of(p.sources.begin(), p.sources.end(), onEndpoint) &&
        !std::any_of(targets.begin(), targets.end(), onEndpoint))
      return makeError(StatusCode::kTokenMismatch, "shared helper scope includes a non-participating endpoint");
  }
  if (direct && direct->directGrant.claims.blockMask != mask)
    return makeError(StatusCode::kTokenMismatch, "shared helper delegation must cover every repair block");
  // create checks all source and target bindings against the child operation
  // and validates the direct delegation. Receiver helpers additionally bind
  // the complete source batch and their local windows. Storage authenticates
  // the MACs and checks expiry on its own clock.
  return create(std::move(plan), std::move(client), std::move(bindings), std::move(helpers), observation,
                std::move(direct), transport, reusePrefix);
}

Result<std::shared_ptr<NativeEcRepairTransport>> NativeEcRepairTransport::createChecked(
    Plan plan, std::shared_ptr<storage::client::StorageClient> client, EcRepairNativeBindings bindings,
    std::optional<std::array<EcHelperCapability, 10>> helpers, EcRepairObservation *observation,
    std::optional<EcHelperDirectDelegation> direct, EcStorageTransportPolicy transport, std::optional<Uuid> sourcePin,
    bool verifiedPadding, bool reusePrefix) {
  RETURN_ON_ERROR(validateEcStorageTransport(transport));
  if (!plan || !client) return makeError(StatusCode::kInvalidArg, "native repair requires plan and StorageClient");
  if (reusePrefix && (direct ? direct->directGrant.claims.blockMask != (1u << plan->blockCount()) - 1
                             : helpers.has_value()))
    return makeError(StatusCode::kInvalidArg, "prefix reuse requires client reads or full direct delegation");
  const auto dataVersion = bindings.sources[0].grant.claims.version;
  for (size_t i = 0; i != 10; ++i) {
    if (bindings.sources[i].grant.claims.version != dataVersion)
      return makeError(StatusCode::kInvalidArg, "repair source authorities mix time domains");
    RETURN_ON_ERROR(binding(*plan,
                            plan->input().sources[i],
                            bindings.sources[i].request,
                            bindings.sources[i].grant,
                            uint16_t(EcGrantRightV2::ReadBlock),
                            sourcePin ? EcGrantScope::ReadPin : EcGrantScope::WriteOperation,
                            sourcePin.value_or(plan->input().operationId), sourcePin.has_value()));
    const auto &source = plan->input().sources[i];
    RETURN_ON_ERROR(makeEcReadBlockRequest({source.identity, source.operationId, source.endpoint, source.integrity},
                                           bindings.sources[i].grant,
                                           bindings.sources[i].request.vChainId,
                                           0));
  }
  for (size_t i = 0; i != plan->input().targetCount; ++i) {
    if (bindings.targets[i].grant.claims.version != dataVersion)
      return makeError(StatusCode::kInvalidArg, "repair target authority differs from source time domain");
    RETURN_ON_ERROR(binding(*plan,
                            plan->input().targets[i],
                            bindings.targets[i].request,
                            bindings.targets[i].grant,
                            kEcSharedRepairTargetRights, EcGrantScope::WriteOperation,
                            plan->input().operationId, sourcePin.has_value()));
  }
  if (direct) {
    if (!helpers) return makeError(StatusCode::kInvalidArg, "direct delivery requires native helper capabilities");
    RETURN_ON_ERROR(validateEcHelperDirectDelegation(*plan, *direct, 0));
  }
  if (helpers) {
    const bool receiver = (*helpers)[0].claims.version == kEcReceiverHelperVersion;
    if (receiver) {
      if (sourcePin || dataVersion != kEcReceiverGrantVersion ||
          (direct && direct->directGrant.claims.version != kEcReceiverHelperVersion))
        return makeError(StatusCode::kInvalidArg, "receiver helpers require matching operation and direct authorities");
      std::array<EcCapabilityV2, 10> reads;
      for (size_t i = 0; i != reads.size(); ++i) reads[i] = bindings.sources[i].grant;
      RETURN_ON_ERROR(validateEcHelperBatch(*plan, *helpers, reads, direct ? &*direct : nullptr));
      if (direct && direct->directGrant.claims.receiver != (*helpers)[9].claims.receiver)
        return makeError(StatusCode::kTokenMismatch, "direct and last helper windows differ");
    } else {
      if (dataVersion != kEcGrantVersionV2 ||
          (direct && direct->directGrant.claims.version != kEcHelperDirectVersion) ||
          std::any_of(helpers->begin(), helpers->end(), [](const auto &h) {
            return h.claims.version != kEcHelperVersion || h.claims.receiver != EcDataWindow{} ||
                   h.claims.batchDigest != EcSha256{};
          }))
        return makeError(StatusCode::kInvalidArg, "legacy helper batch mixes time domains");
    }
  }
  return std::shared_ptr<NativeEcRepairTransport>(
      new NativeEcRepairTransport(
          std::move(plan), std::move(client), std::move(bindings), std::move(helpers), observation, std::move(direct),
          transport, verifiedPadding, reusePrefix));
}

Result<Void> NativeEcRepairTransport::check(const Plan &plan, const EcRepairControl &control) const {
  if (!plan || plan->digest() != plan_->digest())
    return makeError(StatusCode::kInvalidArg, "native repair plan changed");
  if (control.cancellation.isCancellationRequested()) return makeError(StorageClientCode::kRequestCanceled);
  if (std::chrono::steady_clock::now() >= control.deadline ||
      (control.helperBootDeadlineMicros &&
       !storage::client::ecHelperClockRemainingMicros(*control.helperBootDeadlineMicros)))
    return makeError(StorageClientCode::kTimeout);
  return Void{};
}

Status NativeEcRepairTransport::preserveOutcome(uint8_t target, Status error) {
  if (error.code() == StorageCode::kEcSealOutcomeUnknown) unconfirmed_[target].store(true);
  if (unconfirmed_[target].load() && error.code() != StorageCode::kEcSealOutcomeUnknown)
    return error.convert(StorageCode::kEcSealOutcomeUnknown);
  return error;
}

CoTryTask<void> NativeEcRepairTransport::begin(Plan plan, uint8_t target, EcRepairControl control) {
  EcRepairObservation::Scope metric(observation_, EcRepairPoint::NativeBegin);
  if (target >= plan_->input().targetCount) co_return makeError(StatusCode::kInvalidArg);
  reconciledBlocks_[target].store(0);
  alreadySealed_[target].store(false);
  const auto failure = [&](Status error) { return makeError(preserveOutcome(target, std::move(error))); };
  if (auto active = check(plan, control); !active) co_return failure(active.error());
  const auto request = bindings_.targets[target];
  // A resumed direct chain can have appended without returning its small ACK.
  // Re-establish the original allocation's durable state even when a fresh
  // adapter has no in-memory uncertainty from that prior process.
  const bool priorUnconfirmed = direct_ ? unconfirmed_[target].exchange(true) : unconfirmed_[target].load();
  metric.noteInvocation();
  auto result = co_await client_->beginEcStageV2Controlled(request, options(control, observation_, transport_));
  storage::EcStageProgress progress;
  const bool confirmWriter = !result;
  if (!result) {
    // Classify the actual reply before preserving uncertainty about earlier
    // writes. A conflicting Begin cannot be overruled by a narrower Query.
    // Older engines reported ChecksumMismatch for a held initial reservation
    // missing its first durable record. Reconcile must prove the same position.
    const auto code = result.error().code();
    if (code != StorageCode::kEcSealOutcomeUnknown &&
        !(code == StorageCode::kChecksumMismatch && unconfirmed_[target].load()))
      co_return failure(result.error());
    unconfirmed_[target].store(true);
  } else {
    auto valid = validateEcStageStateV2(*result, request.request, request.grant.claims);
    if (!valid) {
      unconfirmed_[target].store(true);
      co_return failure(valid.error());
    }
    if (!progress.observe(*result)) co_return failure(Status(StorageCode::kEcSealOutcomeUnknown));
    if (result->needsReconcile || result->pendingBlock || (reusePrefix_ && result->prefixBytes))
      unconfirmed_[target].store(true);
  }
  if (direct_ || unconfirmed_[target].load()) {
    // A confirmed Begin matched the full writer and the current stage record.
    // Each completed block (including a short tail) has one intent and
    // one completion after reservation. Seal advances the revision once.
    // Reconcile still checks the allocation and reads the entire prefix.
    const bool initialReservation = result && storage::EcStageProgress::confirmedEmpty(*result);
    const uint64_t activeRevision = 1 + 2 * progress.nextBlock();
    const bool cleanPrefix = (direct_ || reusePrefix_) && !priorUnconfirmed && result && !result->needsReconcile &&
                             (progress.state == 1 || progress.state == 2) && !progress.pending && progress.prefix > 0 &&
                             progress.revision == activeRevision + (progress.state == 2);
    if (!initialReservation && !cleanPrefix) {
      if (auto active = check(plan, control); !active) co_return failure(active.error());
      EcQueryStageV2Req query{request.request, request.grant};
      metric.noteInvocation();
      auto observed = co_await client_->queryEcStageV2Controlled(std::move(query), options(control, observation_, transport_));
      if (observed) {
        auto valid = validateEcStageStateV2(*observed, request.request, request.grant.claims);
        if (!valid) co_return failure(valid.error());
        if (!progress.observe(*observed))
          co_return failure(Status(StorageCode::kEcSealOutcomeUnknown, "inconsistent repair query progress"));
      } else {
        const auto code = observed.error().code();
        if (code != StorageCode::kEcSealOutcomeUnknown && code != StorageCode::kChunkMetadataNotFound &&
            code != StorageCode::kChecksumMismatch)
          co_return failure(observed.error());
      }
    }
    // Query is not a barrier. Even a missing/unconfirmed observation may be a
    // lost reservation ACK: Reconcile can reassert that same held allocation.
    // It can never allocate another identity, instance or position here.
    if (auto active = check(plan, control); !active) co_return failure(active.error());
    EcReconcileStageV2Req reconcile{request.request, request.grant};
    metric.noteInvocation();
    result = co_await client_->reconcileEcStageV2Controlled(std::move(reconcile), options(control, observation_, transport_));
    if (!result) co_return failure(result.error());
    auto valid = validateEcStageStateV2(*result, request.request, request.grant.claims);
    if (!valid) co_return failure(valid.error());
    // Once all bytes are present, only Seal or Abort can advance progress.
    // A confirmed Abort is handled by stage() below.
    const bool invalidCompletion = cleanPrefix && progress.prefix == request.request.integrity.wholeLength &&
                                   result->revision != activeRevision + (result->state != 1);
    if (result->needsReconcile || invalidCompletion || !progress.observe(*result))
      co_return failure(Status(StorageCode::kEcSealOutcomeUnknown, "repair reconciliation is not confirmed"));
    if (auto active = check(plan, control); !active) co_return failure(active.error());
    if (confirmWriter) {
      // The durable reservation now exists. Only Begin checks the complete
      // writer spec. Require an idempotent observation of the exact revision
      // just confirmed, once, with the original allocation and deadline.
      metric.noteInvocation();
      auto bound = co_await client_->beginEcStageV2Controlled(request, options(control, observation_, transport_));
      if (!bound) co_return failure(bound.error());
      auto shape = validateEcStageStateV2(*bound, request.request, request.grant.claims);
      if (!shape) co_return failure(shape.error());
      if (!progress.confirms(*bound))
        co_return failure(Status(StorageCode::kEcSealOutcomeUnknown, "repair writer or revision is unconfirmed"));
    }
    unconfirmed_[target].store(false);
  }
  auto valid = stage(plan_->input().targets[target], *result, progress.prefix, true);
  if (auto active = check(plan, control); !active) {
    unconfirmed_[target].store(true);
    co_return failure(active.error());
  }
  if (!valid) co_return failure(valid.error());
  alreadySealed_[target].store(result->state == 2);
  // A nonempty reusable prefix or a pending intent requires Reconcile above.
  // A duplicate Append before a pending intent returns that same intent.
  // Its ACK cannot pass the strict completion check, so replay must start
  // at the intent even when optional prefix reuse is disabled.
  if (reusePrefix_ || result->pendingBlock) reconciledBlocks_[target].store(progress.nextBlock());
  metric.success();
  co_return Void{};
}

uint32_t NativeEcRepairTransport::clientResumeBlock() const {
  return helpers_ ? 0 : reconciledPrefix();
}

uint32_t NativeEcRepairTransport::reconciledPrefix() const {
  if (!reusePrefix_) return 0;
  uint32_t first = plan_->blockCount();
  for (uint8_t target = 0; target != plan_->input().targetCount; ++target) {
    if (unconfirmed_[target].load()) return 0;
    first = std::min(first, reconciledBlocks_[target].load());
  }
  return first;
}

CoTryTask<std::string> NativeEcRepairTransport::read(Plan plan,
                                                     uint8_t source,
                                                     uint32_t block,
                                                     EcRepairControl control) {
  EcRepairObservation::Scope metric(observation_, EcRepairPoint::NativeRead);
  CO_RETURN_ON_ERROR(check(plan, control));
  if (source >= 10) co_return makeError(StatusCode::kInvalidArg);
  auto length = plan->blockLength(block);
  CO_RETURN_ON_ERROR(length);
  const auto &expected = plan_->input().sources[source];
  auto request =
      makeEcReadBlockRequest({expected.identity, expected.operationId, expected.endpoint, expected.integrity},
                             bindings_.sources[source].grant,
                             bindings_.sources[source].request.vChainId,
                             block);
  CO_RETURN_ON_ERROR(request);
  if (verifiedPadding_) {
    const auto rows = detail::ecRequiredDataRows(plan_->input().logicalLength, expected.integrity.wholeLength, block);
    const auto shard = expected.identity.shard;
    // The codec combines equal byte offsets linearly. Both parity rows are
    // known zero only when the entire column lies past the logical end.
    if (rows == 0 || (shard < 10 && shard >= rows)) {
      const auto zeros = detail::ecZeroBlock(*length);
      CO_RETURN_ON_ERROR(verifyEcIntegrityBlock(expected.identity, expected.integrity, block, zeros));
      std::string payload(zeros);
      CO_RETURN_ON_ERROR(check(plan, control));
      // No storage API invocation or returned payload can be attributed to this row.
      metric.success();
      co_return std::move(payload);
    }
  }
  // Use the same repair controls as Begin and Append. A foreground read's
  // control would discard the fixed BOOTTIME limit on the way to Storage.
  metric.noteInvocation();
  auto result = co_await client_->readEcBlockV2Controlled(*request, options(control, observation_, transport_));
  CO_RETURN_ON_ERROR(result);
  // The request above binds the plan's allocation, exact route and block.
  CO_RETURN_ON_ERROR(validateEcReadBlockV2(*result, *request));
  CO_RETURN_ON_ERROR(receipt(expected, result->receipt));
  CO_RETURN_ON_ERROR(check(plan, control));
  metric.validated(result->payload.data.size());
  metric.success();
  co_return std::move(result->payload.data);
}

CoTryTask<void> NativeEcRepairTransport::append(Plan plan,
                                                uint8_t target,
                                                uint32_t block,
                                                std::string data,
                                                EcRepairControl control) {
  EcRepairObservation::Scope metric(observation_, EcRepairPoint::NativeAppend);
  if (target >= plan_->input().targetCount) co_return makeError(StatusCode::kInvalidArg);
  const auto failure = [&](Status error) { return makeError(preserveOutcome(target, std::move(error))); };
  if (auto active = check(plan, control); !active) co_return failure(active.error());
  const auto &expected = plan_->input().targets[target];
  auto validBlock = verifyEcIntegrityBlock(expected.identity, expected.integrity, block, data);
  if (!validBlock) co_return failure(validBlock.error());
  if (auto active = check(plan, control); !active) co_return failure(active.error());
  // Never rewrite a sealed allocation or a prefix checked by Reconcile.
  // The pipeline must still seal and verify the original target on disk.
  if (alreadySealed_[target].load() || (!unconfirmed_[target].load() && block < reconciledBlocks_[target].load())) {
    metric.success();
    co_return Void{};
  }
  EcAppendStageV2Req request;
  request.request = bindings_.targets[target].request;
  request.grant = bindings_.targets[target].grant;
  request.blockIndex = block;
  request.payload.data = std::move(data);
  metric.noteInvocation(request.payload.data.size());
  auto result = co_await client_->appendEcStageV2Controlled(std::move(request), options(control, observation_, transport_));
  if (!result) co_return failure(result.error());
  auto shape =
      validateEcStageStateV2(*result, bindings_.targets[target].request, bindings_.targets[target].grant.claims);
  if (!shape) {
    unconfirmed_[target].store(true);
    co_return failure(shape.error());
  }
  auto valid = stage(expected, *result, block * kEcIntegrityBlockBytes + expected.integrity.blocks[block].validLength);
  if (!check(plan, control))
    co_return failure(
        Status(StorageCode::kEcSealOutcomeUnknown, "repair Append completed after local deadline/cancellation"));
  if (!valid) co_return failure(valid.error());
  metric.success();
  co_return Void{};
}

CoTryTask<storage::EcFragmentReceiptV2> NativeEcRepairTransport::seal(Plan plan,
                                                                      uint8_t target,
                                                                      EcRepairControl control) {
  EcRepairObservation::Scope metric(observation_, EcRepairPoint::NativeSeal);
  if (target >= plan_->input().targetCount) co_return makeError(StatusCode::kInvalidArg);
  const auto failure = [&](Status error) { return makeError(preserveOutcome(target, std::move(error))); };
  if (auto active = check(plan, control); !active) co_return failure(active.error());
  EcSealStageV2Req request;
  request.request = bindings_.targets[target].request;
  request.grant = bindings_.targets[target].grant;
  metric.noteInvocation();
  auto result = co_await client_->sealEcStageV2Controlled(std::move(request), options(control, observation_, transport_));
  if (!result) co_return failure(result.error());
  auto valid = receipt(plan_->input().targets[target], *result);
  if (!check(plan, control))
    co_return failure(
        Status(StorageCode::kEcSealOutcomeUnknown, "repair Seal completed after local deadline/cancellation"));
  if (!valid) {
    unconfirmed_[target].store(true);
    co_return failure(valid.error());
  }
  unconfirmed_[target].store(false);
  metric.success();
  co_return std::move(*result);
}

CoTryTask<storage::EcRepairBlock> NativeEcRepairTransport::helperBlock(Plan plan,
                                                                       uint32_t block,
                                                                       EcRepairControl control) {
  EcRepairObservation::Scope metric(observation_, EcRepairPoint::NativeHelper);
  CO_RETURN_ON_ERROR(check(plan, control));
  if (!helpers_) co_return makeError(StatusCode::kNotImplemented, "native helper capabilities were not supplied");
  auto seed = EcRepairBlockCore::begin(*plan_, block);
  CO_RETURN_ON_ERROR(seed);
  EcHelperHopReq request;
  request.plan = plan_->input();
  request.helpers = *helpers_;
  for (size_t i = 0; i != 10; ++i) {
    request.reads[i] = bindings_.sources[i].grant;
    request.routeVersions[i] = bindings_.sources[i].request.vChainId.chainVer;
  }
  request.packet = helperPacket(std::move(*seed));
  const bool clocked = usesHelperClockHandshake();
  if (!clocked) {
    request.deadlineUnixMillis = storage::EcHelperDeadline::forSend(control.deadline, control.helperBootDeadlineMicros);
    if (!request.deadlineUnixMillis) co_return makeError(StorageClientCode::kTimeout);
  }
  storage::client::EcRequestControl options{control.deadline,
                                            control.cancellation,
                                            transport_,
                                            observation_ ? &observation_->selectedRepairRpc() : nullptr,
                                            control.helperBootDeadlineMicros};
  metric.noteInvocation();
  auto response = co_await (clocked ? client_->executeClockedEcHelper(std::move(request), options)
                                    : client_->executeEcHelper(std::move(request), options));
  CO_RETURN_ON_ERROR(response);
  CO_RETURN_ON_ERROR(check(plan, control));
  if (response->packet.blockIndex != block) co_return makeError(StatusCode::kDataCorruption);
  auto result = repairBlock(std::move(response->packet));
  CO_RETURN_ON_ERROR(EcRepairBlockCore::validateComplete(*plan_, result));
  CO_RETURN_ON_ERROR(check(plan, control));
  // Clients do not possess the helper MAC key. Actual target block hashes are
  // checked here; upstream Storage verifies finalStamp in every forwarding hop.
  for (size_t target = 0; target != result.targetCount; ++target) metric.validated(result.outputs[target].size());
  metric.success();
  co_return result;
}

CoTryTask<void> NativeEcRepairTransport::helperDirectBlock(Plan plan,
                                                            uint32_t block,
                                                            EcRepairControl control) {
  EcRepairObservation::Scope metric(observation_, EcRepairPoint::NativeHelper);
  uint8_t activeMask = 0;
  for (uint8_t target = 0; target != plan_->input().targetCount; ++target) {
    if (!alreadySealed_[target].load()) activeMask |= uint8_t{1} << target;
  }
  bool dispatched = false;
  const bool clocked = usesHelperClockHandshake();
  const auto failure = [&](Status error) {
    bool unknown = dispatched;
    for (uint8_t target = 0; target != plan_->input().targetCount; ++target) {
      if (activeMask & (uint8_t{1} << target)) {
        if (dispatched || error.code() == StorageCode::kEcSealOutcomeUnknown) unconfirmed_[target].store(true);
        unknown = unknown || unconfirmed_[target].load();
      }
    }
    return unknown ? error.convert(StorageCode::kEcSealOutcomeUnknown) : error;
  };
  const auto exception = [&]() noexcept {
    // Pipeline also guards task creation. Retain uncertainty in this adapter
    // before returning, so another block cannot clear an unconfirmed mutation.
    if (dispatched) {
      for (uint8_t target = 0; target != plan_->input().targetCount; ++target) {
        if (activeMask & (uint8_t{1} << target)) unconfirmed_[target].store(true);
      }
    }
    return makeError(StorageCode::kEcSealOutcomeUnknown);
  };
  try {
    if (auto ready = check(plan, control); !ready) co_return makeError(failure(ready.error()));
    if (!supportsHelperDirect())
      co_return makeError(failure(Status(StatusCode::kNotImplemented, "native helper direct delegation was not supplied")));
    for (uint8_t target = 0; target != plan_->input().targetCount; ++target) {
      if (!unconfirmed_[target].load() && block < reconciledBlocks_[target].load())
        activeMask &= ~(uint8_t{1} << target);
    }
    if (!activeMask) {
      // No target needs this block. The pipeline still performs a real Seal
      // with trusted-descriptor readback for every original allocation.
      CO_RETURN_ON_ERROR(plan_->blockLength(block));
      CO_RETURN_ON_ERROR(validateEcHelperDirectDelegation(*plan_, *direct_, block));
      CO_RETURN_ON_ERROR(check(plan, control));
      metric.success();
      co_return Void{};
    }
    auto seed = EcRepairBlockCore::begin(*plan_, block);
    if (!seed) co_return makeError(failure(seed.error()));
    EcHelperDirectHopReq request;
    request.plan = plan_->input();
    request.helpers = *helpers_;
    request.delegation = *direct_;
    request.activeTargetMask = activeMask;
    for (size_t source = 0; source != 10; ++source) {
      request.reads[source] = bindings_.sources[source].grant;
      request.sourceRouteVersions[source] = bindings_.sources[source].request.vChainId.chainVer;
    }
    for (uint8_t target = 0; target != plan_->input().targetCount; ++target) {
      request.targetRouteVersions[target] = bindings_.targets[target].request.vChainId.chainVer;
    }
    request.packet = helperPacket(std::move(*seed));
    if (clocked) {
      request.version = kEcHelperClockedDirectVersion;
    } else {
      request.deadlineUnixMillis = storage::EcHelperDeadline::forSend(control.deadline, control.helperBootDeadlineMicros);
      if (!request.deadlineUnixMillis) co_return makeError(failure(Status(StorageClientCode::kTimeout)));
    }
    if (auto valid = validateEcHelperDirectRequest(*plan_, request); !valid)
      co_return makeError(failure(valid.error()));
    if (auto ready = check(plan, control); !ready) co_return makeError(failure(ready.error()));
    // The clocked RPC marks dispatch after its read-only preparation succeeds.
    dispatched = !clocked;
    metric.noteInvocation();
    // Keep the bounded original request to validate the complete context. The
    // SDK owns its copy until the actual local RPC task completes.
    auto opts = options(control, observation_, transport_);
    auto response = co_await (clocked ? client_->executeClockedEcHelperDirect(request, opts, dispatched)
                                      : client_->executeEcHelperDirect(request, opts));
    if (!response) co_return makeError(failure(response.error()));
    if (auto ready = check(plan, control); !ready) co_return makeError(failure(ready.error()));
    if (auto valid = validateEcHelperDirectResult(*plan_, request, *response); !valid)
      co_return makeError(failure(valid.error()));
    if (auto ready = check(plan, control); !ready) co_return makeError(failure(ready.error()));
    // This client has no helper MAC key and receives no reconstructed payload.
    // Do not count bytes as client-hash-validated or clear prior uncertainty.
    // True Seal and Meta's full readback/publication barriers remain required.
    metric.success();
    co_return Void{};
  } catch (const std::bad_alloc &) {
    if (clocked && !dispatched) co_return makeError(failure(Status(StatusCode::kNotEnoughMemory)));
    co_return exception();
  } catch (...) {
    if (clocked && !dispatched) co_return makeError(failure(Status(StatusCode::kIOError)));
    co_return exception();
  }
}

}  // namespace hf3fs::client::ec
