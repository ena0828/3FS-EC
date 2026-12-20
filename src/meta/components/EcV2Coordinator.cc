#include "meta/components/EcV2Coordinator.h"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <folly/ScopeGuard.h>
#include <set>

#include "client/mgmtd/EcStorageRoute.h"
#include "EcDrainExchange.h"
#include "EcPublicationShard.h"
#include "EcPublicationWindow.h"
#include "client/storage/EcGrantActivation.h"
#include "common/utils/SemaphoreGuard.h"
#include "fbs/meta/EcRequestDigest.h"
#include "fbs/storage/EcBootClock.h"
#include "fbs/storage/EcStageValidationV2.h"
#include "meta/store/EcTerminalEvidence.h"
#include "meta/store/EcV2LifecycleUtils.h"
#include "storage/ec_codec/EcCodec.h"
#include "storage/ec_repair/EcHelperDirectAuthorization.h"

namespace hf3fs::meta::server {
namespace {
uint64_t wallSeconds() {
  return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}
storage::EcFragmentAccessV2 accessFor(const EcV2AllocationBinding &allocation, storage::VersionedChainId route) {
  storage::EcFragmentAccessV2 request;
  request.identity = allocation.fragment.identity;
  request.operationId = allocation.fragment.operation;
  request.vChainId = route;
  request.targetId = allocation.fragment.placement.target;
  request.integrity = allocation.fragment.integrity;
  return request;
}
CoTryTask<EcV2DrainObservation> exchangeBefore(storage::client::StorageClient &client,
                                              const EcV2DrainRecord &record,
                                              size_t index,
                                              const storage::EcScopeControlKey &key,
                                              std::function<uint64_t()> clock,
                                              storage::client::EcRequestControl control,
                                              storage::EcScopeControlAction action,
                                              EcDrainRound *round = nullptr,
                                              EcDrainAuthorization authorization = EcDrainAuthorization::Certificate) {
  using namespace hf3fs::storage;
  if (authorization != EcDrainAuthorization::Certificate && authorization != EcDrainAuthorization::LegacyTimed)
    co_return makeError(StatusCode::kInvalidArg, "unknown EC drain authorization policy");
  if (control.cancellation.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
  if (SteadyClock::now() >= control.deadline) co_return makeError(StorageClientCode::kTimeout);
  auto request = round ? round->take(record, index, key, action, clock)
                       : authorization == EcDrainAuthorization::LegacyTimed
                             ? EcV2DrainCatalog::makeRequest(record, index, action, key, clock())
                             : EcV2DrainCatalog::makeCertificate(record, index, action, key);
  CO_RETURN_ON_ERROR(request);
  if (round) control.deadline = std::min(control.deadline, round->deadline());
  auto ack = co_await client.controlEcScopeBefore(*request, control);
  if (!ack && ec_scope_control_detail::Codec::matchesEarlyControl(key, *request, ack.error())) {
    // The first native request has returned, releasing its I/O permit. No
    // proof or ordinary error from the second request can start another call.
    {
      constexpr size_t maxWaitingControls = 32;
      static Semaphore activationSlots{maxWaitingControls, maxWaitingControls};
      SemaphoreGuard waiting(activationSlots);
      if (!waiting.tryWait()) co_return makeError(StorageClientCode::kResourceBusy);
      CO_RETURN_ON_ERROR(co_await storage::client::waitOneGrantTick(control));
    }
    const auto &c = request->claims;
    const auto now = clock();
    CO_RETURN_ON_ERROR(verifyEcScopeControl(key, *request, c.clusterAuthority, c.nodeId, action, now));
    if (round) CO_RETURN_ON_ERROR(round->checkLifetime(now));
    ack = co_await client.controlEcScopeBefore(*request, control);
  }
  CO_RETURN_ON_ERROR(ack);
  CO_RETURN_ON_ERROR(verifyEcScopeControlAck(key, *ack, *request));
  co_return EcV2DrainObservation{std::move(*request), std::move(*ack)};
}
}  // namespace

Result<Void> EcDrainRound::checkLifetime(uint64_t now) {
  // Legacy requests additionally fail closed on an observed wall rollback.
  // Neither version can extend the pass by freezing or moving wall time.
  const bool legacy = authorization_ == EcDrainAuthorization::LegacyTimed;
  if (!legacy && SteadyClock::now() >= expiry_)
    return makeError(StorageClientCode::kTimeout, "EC drain pass execution budget exhausted");
  if (legacy && (now < lastWall_ || SteadyClock::now() >= expiry_))
    return makeError(StatusCode::kAuthenticationFail, "clock regressed or drain pass expired");
  lastWall_ = now;
  return Void{};
}

Result<storage::EcScopeControlRequest> EcDrainRound::take(const EcV2DrainRecord &record,
                                                          size_t index,
                                                          const storage::EcScopeControlKey &key,
                                                          storage::EcScopeControlAction action,
                                                          const std::function<uint64_t()> &clock) {
  if (authorization_ != EcDrainAuthorization::Certificate && authorization_ != EcDrainAuthorization::LegacyTimed)
    return makeError(StatusCode::kInvalidArg, "unknown EC drain authorization policy");
  const auto count = record.identity.endpoints.count;
  if (record.state != EcV2DrainState::Closing || count > record.observations.size() || index >= count ||
      ecTerminalAt(record, index))
    return makeError(StatusCode::kTokenStale, "endpoint is not pending in Closing");
  if (!identity_) {
    std::vector<std::optional<storage::EcScopeControlRequest>> batch(count);
    const auto start = SteadyClock::now();
    const bool legacy = authorization_ == EcDrainAuthorization::LegacyTimed;
    const auto issued = legacy ? clock() : 0;
    for (size_t i = 0; i < count; ++i) {
      if (ecTerminalAt(record, i)) continue;
      auto request = legacy ? EcV2DrainCatalog::makeRequest(record, i, action, key, issued)
                            : EcV2DrainCatalog::makeCertificate(record, i, action, key);
      RETURN_ON_ERROR(request);
      batch[i] = std::move(*request);
    }
    lastWall_ = issued;
    // This is an execution budget, independent of certificate validity.
    // Keep the legacy factory's 60-second pass limit for both versions.
    const auto seconds = legacy ? batch[index]->claims.expiresAtSeconds - issued : 60;
    expiry_ = start + std::chrono::seconds(seconds);
    identity_ = record.identity;
    pending_ = std::move(batch);
  } else {
    RETURN_ON_ERROR(ec_v2_lifecycle::drainValid(record));
    if (!ec_v2_lifecycle::same(*identity_, record.identity))
      return makeError(StatusCode::kTokenMismatch, "drain identity changed during a control pass");
  }
  if (!pending_[index]) return makeError(StatusCode::kTokenStale, "control already consumed or skipped");
  auto request = std::move(*pending_[index]);
  pending_[index].reset();
  const auto node = record.identity.endpoints.endpoints[index].placement.node;
  const auto now = authorization_ == EcDrainAuthorization::LegacyTimed ? clock() : 0;
  RETURN_ON_ERROR(verifyEcScopeControl(key, request, record.identity.clusterAuthority, node, action, now));
  RETURN_ON_ERROR(checkLifetime(now));
  return request;
}

CoTryTask<EcV2DrainObservation> EcDrainRound::revoke(storage::client::StorageClient &client,
                                                   const EcV2DrainRecord &record,
                                                   size_t index,
                                                   const storage::EcScopeControlKey &key,
                                                   std::function<uint64_t()> clock,
                                                   storage::client::EcRequestControl control) {
  control.deadline = client.scopeControlDeadline(control.deadline);
  return exchangeBefore(client, record, index, key, std::move(clock), std::move(control),
                        storage::EcScopeControlAction::Revoke, this);
}

CoTryTask<EcV2DrainObservation> exchangeEcDrain(storage::client::StorageClient &client,
                                               const EcV2DrainRecord &record,
                                               size_t index,
                                               const storage::EcScopeControlKey &key,
                                               std::function<uint64_t()> clock,
                                               storage::client::EcRequestControl control,
                                               storage::EcScopeControlAction action,
                                               EcDrainAuthorization authorization) {
  control.deadline = client.scopeControlDeadline(control.deadline);
  return exchangeBefore(client, record, index, key, std::move(clock), std::move(control), action, nullptr, authorization);
}

EcV2Coordinator::EcV2Coordinator(const Config &config,
                                 std::shared_ptr<client::ICommonMgmtdClient> mgmtd,
                                 std::shared_ptr<storage::client::StorageClient> storage)
    : config_(config),
      mgmtd_(std::move(mgmtd)),
      storage_(std::move(storage)),
      verifying_(config.ec_max_verifying_stripes()) {
  if (!config.enable_ec_v2()) return;
  auto data = storage::EcCapabilityKey::loadFile(config.ec_capability_key_file().string());
  if (!data) {
    initializationError_ = data.error();
    return;
  }
  dataKey_ = std::shared_ptr<const storage::EcCapabilityKey>(std::move(*data));
  auto control = storage::EcScopeControlKey::loadFile(config.ec_v2_control_key_file().string());
  if (!control) {
    initializationError_ = control.error();
    return;
  }
  controlKey_ = std::shared_ptr<const storage::EcScopeControlKey>(std::move(*control));
  auto authority = Uuid::fromHexString(config.ec_v2_control_authority());
  if (!authority) {
    initializationError_ = authority.error();
    return;
  }
  authority_ = *authority;
  {
    std::error_code error;
    const bool same = std::filesystem::equivalent(std::filesystem::path(config.ec_capability_key_file().string()),
                                                  std::filesystem::path(config.ec_v2_control_key_file().string()),
                                                  error);
    if (error || same) {
      initializationError_ = Status(StatusCode::kInvalidConfig, "V2 data/control keys must be distinct actual files");
      return;
    }
  }
  if (!config.ec_v2_helper_key_file().empty()) {
    const std::filesystem::path helperPath(config.ec_v2_helper_key_file().string());
    for (const auto &other : {config.ec_capability_key_file(), config.ec_v2_control_key_file()}) {
      std::error_code error;
      const bool same = std::filesystem::equivalent(helperPath, std::filesystem::path(other.string()), error);
      if (error || same) {
        initializationError_ = Status(StatusCode::kInvalidConfig, "V2 helper key must be a distinct explicit file");
        return;
      }
    }
    auto helper = storage::EcHelperKey::loadFile(config.ec_v2_helper_key_file().string());
    if (!helper) {
      initializationError_ = helper.error();
      return;
    }
    helperKey_ = std::shared_ptr<const storage::EcHelperKey>(std::move(*helper));
  }
}
Result<std::vector<storage::EcKeyFileIdentity>> EcV2Coordinator::loadedKeyFileIdentities() const {
  RETURN_ON_ERROR(checkEnabled());
  std::vector<storage::EcKeyFileIdentity> result;
  const auto append = [&](const auto &key) -> Result<Void> {
    if (!key || !key->fileIdentity())
      return makeError(StatusCode::kInvalidConfig, "enabled EC role has no loaded-file identity");
    result.push_back(*key->fileIdentity());
    return Void{};
  };
  RETURN_ON_ERROR(append(dataKey_));
  RETURN_ON_ERROR(append(controlKey_));
  if (helperKey_) RETURN_ON_ERROR(append(helperKey_));
  return result;
}
Result<Void> EcV2Coordinator::checkEnabled() const {
  if (!config_.enable_ec_v2() || !config_.enable_ec_catalog())
    return makeError(StatusCode::kNotImplemented, "native V2 EC is disabled");
  if (!config_.authenticate()) return makeError(StatusCode::kAuthenticationFail, "V2 EC requires Meta authentication");
  if (initializationError_) return makeError(*initializationError_);
  if (!dataKey_ || !controlKey_ || authority_.is_nil() || !mgmtd_ || !storage_ ||
      config_.ec_capability_key_file() == config_.ec_v2_control_key_file())
    return makeError(StatusCode::kInvalidConfig, "V2 requires separate data/control key files and an authority");
  if (!config_.ec_grant_ttl_seconds() || config_.ec_grant_ttl_seconds() > storage::kEcGrantMaxTtlSeconds ||
      config_.ec_verify_timeout() <= 0_s || config_.ec_v2_drain_timeout() <= 0_s ||
      config_.ec_v2_drain_poll_interval() <= 0_s)
    return makeError(StatusCode::kInvalidConfig, "invalid V2 capability or verification/drain lifetime");
  if (helperKey_ && (config_.ec_v2_helper_key_file() == config_.ec_capability_key_file() ||
                     config_.ec_v2_helper_key_file() == config_.ec_v2_control_key_file() ||
                     !config_.ec_v2_helper_grant_ttl_seconds() ||
                     config_.ec_v2_helper_grant_ttl_seconds() > storage::kEcHelperMaxTtlSeconds))
    return makeError(StatusCode::kInvalidConfig, "V2 helper authority requires a separate key and lifetime 1..300");
  RETURN_ON_ERROR(configuredPool());
  return Void{};
}
Result<EcV2ReservationCatalog::PhysicalPool> EcV2Coordinator::configuredPool() const {
  if (config_.ec_targets_length() != 12)
    return makeError(StatusCode::kInvalidConfig, "V2 requires twelve explicit physical target instances");
  EcV2ReservationCatalog::PhysicalPool result;
  std::set<flat::NodeId> nodes;
  std::set<storage::ChainId> chains;
  std::set<storage::TargetId> targets;
  for (size_t i = 0; i != 12; ++i) {
    const auto &entry = config_.ec_targets(i);
    const auto placement = entry.placement();
    auto engine = Uuid::fromHexString(entry.engine_uuid());
    auto target = Uuid::fromHexString(entry.target_incarnation());
    if (!engine || !target || engine->is_nil() || target->is_nil() || placement.node == flat::NodeId{} ||
        placement.chain == storage::ChainId{} || placement.target == storage::TargetId{} ||
        !chains.insert(placement.chain).second || !targets.insert(placement.target).second)
      return makeError(StatusCode::kInvalidConfig, "V2 target pool contains a missing or duplicate identity");
    nodes.insert(placement.node);
    result[i] = {placement, *engine, *target};
  }
  if (!config_.ec_allow_colocated_test_targets() && nodes.size() != 12)
    return makeError(StatusCode::kInvalidConfig, "V2 requires twelve distinct Storage nodes");
  return result;
}
Result<storage::VersionedChainId> EcV2Coordinator::route(const EcV2PhysicalEndpoint &endpoint) const {
  const auto &p = endpoint.placement;
  if (endpoint.engineUuid.is_nil() || endpoint.targetIncarnation.is_nil())
    return makeError(StatusCode::kInvalidArg, "V2 allocation has no persistent instance");
  auto routing = mgmtd_->getRoutingInfo();
  if (!routing || !routing->raw()) return makeError(MgmtdClientCode::kRoutingInfoNotReady);
  auto route = client::EcStorageRoute::find(*routing->raw(), p.chain, p.target, p.node);
  if (!route || !route->serving())
    return makeError(StorageClientCode::kRoutingError, "V2 allocation is not at its fixed serving endpoint");
  // The pool may change for future Begin calls. It cannot replace an already
  // reserved historical instance; Storage checks that instance in the MAC.
  return storage::VersionedChainId{p.chain, route->version};
}

Result<net::Address> EcV2Coordinator::workerAddress(
    const EcV2PhysicalEndpoint &worker,
    storage::client::EcRequestControl::TransportPolicy transport) const {
  if (!storage::client::isExplicitEcTransportPolicy(transport) || worker.engineUuid.is_nil() ||
      worker.targetIncarnation.is_nil())
    return makeError(StatusCode::kInvalidArg);
  // Validate placement and choose the service address in one snapshot.
  auto routing = mgmtd_->getRoutingInfo();
  if (!routing || !routing->raw()) return makeError(MgmtdClientCode::kRoutingInfoNotReady);
  const auto &p = worker.placement;
  auto route = client::EcStorageRoute::find(*routing->raw(), p.chain, p.target, p.node);
  if (!route) return makeError(StorageClientCode::kRoutingError);
  const auto type = transport == storage::client::EcRequestControl::TransportPolicy::RdmaOnly
                        ? net::Address::RDMA
                        : net::Address::TCP;
  if (auto address = route->address(type)) return *address;
  return makeError(StorageClientCode::kRoutingError, "fixed RMW worker has no serving StorageSerde endpoint");
}

Result<EcV2ReservationCatalog::PhysicalPool> EcV2Coordinator::pool(uint16_t replacementMask) const {
  CHECK_RESULT(result, configuredPool());
  for (size_t i = 0; i != result.size(); ++i)
    if (replacementMask & (1u << i)) RETURN_ON_ERROR(route(result[i]));
  return result;
}
Result<Void> EcStageClocks::check(const EcOperationRecord &record) const {
  if (samples_.empty() || record.state != EcOperationState::Preparing ||
      record.owner.uid != owner_.uid || record.owner.client != owner_.client ||
      !serde::equals(intent_, record.intent))
    return makeError(StatusCode::kTokenMismatch, "stage clock collection differs from the committed write");
  // An additional issuer-local bound on the collection and transaction.
  // Only the receiving Storage can decide its actual remaining lifetime.
  const auto now = storage::ecHelperBootMicros();
  if (!now || *now < started_ || *now - started_ >= lifetime_ || SteadyClock::now() >= admissionDeadline_)
    return makeError(MetaCode::kOperationTimeout, "stage clock collection is no longer current");
  return Void{};
}

const storage::VerifiedEcStageClock *EcStageClocks::find(storage::NodeId node) const {
  for (const auto &sample : samples_) {
    if (sample.node() == node) return &sample;
  }
  return nullptr;
}

CoTryTask<EcStageClocks> EcV2Coordinator::sampleStageClocks(const EcV2MutationRsp &snapshot,
                                                           SteadyTime admissionDeadline, uint16_t required) const {
  CO_RETURN_ON_ERROR(checkEnabled());
  if (config_.ec_v2_stage_legacy_timing()) co_return EcStageClocks{};
  if (!required || (required & ~kEcAllShards) ||
      (required & snapshot.record.intent.replacementMask) != snapshot.record.intent.replacementMask)
    co_return makeError(StatusCode::kInvalidArg, "stage samples must cover every replacement");
  if (snapshot.drain || snapshot.record.state != EcOperationState::Preparing)
    co_return makeError(StatusCode::kTokenStale, "cannot sample for a closed stage");
  try {
    EcStageClocks clocks;
    clocks.intent_ = snapshot.record.intent;
    clocks.owner_ = snapshot.record.owner;
    clocks.required_ = required;
    const auto started = storage::ecHelperBootMicros();
    if (!started) co_return makeError(MetaCode::kOperationTimeout, "stage issuer clock unavailable");
    clocks.started_ = *started;
    clocks.admissionDeadline_ = admissionDeadline;
    clocks.lifetime_ = config_.ec_grant_ttl_seconds() * uint64_t{1000000};
    storage::client::EcRequestControl control;
    control.cancellation = co_await folly::coro::co_current_cancellation_token;
    if (control.cancellation.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
    control.transport = config_.ec_storage_transport() == "rdma"
                            ? storage::client::EcRequestControl::TransportPolicy::RdmaOnly
                            : storage::client::EcRequestControl::TransportPolicy::TcpOnly;
    const auto now = SteadyClock::now();
    control.deadline = std::min(now + config_.ec_verify_timeout(), now + std::chrono::microseconds(clocks.lifetime_));
    control.deadline = std::min(control.deadline, admissionDeadline);
    if (now >= control.deadline) co_return makeError(MetaCode::kOperationTimeout);
    std::set<storage::NodeId> nodes;
    for (size_t i = 0; i != clocks.intent_.placements.size(); ++i)
      if (required & (1u << i)) nodes.insert(clocks.intent_.placements[i].node);
    // Each receiving process supplies a single sample for all its targets.
    // No data authority is transferred in either direction.
    std::vector<storage::EcStageClockReq> requests;
    for (auto node : nodes) {
      storage::EcStageClockReq request;
      request.nodeId = node;
      request.nonce = Uuid::random();
      request.lifetimeMicros = clocks.lifetime_;
      CO_RETURN_ON_ERROR(storage::validateEcStageClockRequest(request));
      requests.push_back(std::move(request));
    }
    std::vector<std::optional<storage::VerifiedEcStageClock>> received(requests.size());
    auto sample = [&](size_t index) -> CoTryTask<Void> {
      if (control.cancellation.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
      auto observed = co_await storage_->sampleEcStageClockControlled(requests[index], control);
      CO_RETURN_ON_ERROR(observed);
      auto verified = storage::verifyEcStageClockSample(*dataKey_, *observed, requests[index]);
      CO_RETURN_ON_ERROR(verified);
      received[index].emplace(std::move(*verified));
      co_return Void{};
    };
    CO_RETURN_ON_ERROR(co_await forEachPublicationItem(requests.size(), sample));
    if (control.cancellation.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
    if (SteadyClock::now() >= control.deadline) co_return makeError(MetaCode::kOperationTimeout);
    for (auto &verified : received) {
      if (!verified) co_return makeError(StatusCode::kAuthenticationFail, "missing stage clock observation");
      const auto &w = verified->window();
      clocks.lifetime_ = std::min(clocks.lifetime_, w.expiresBootMicros - w.issuedBootMicros);
      clocks.samples_.push_back(std::move(*verified));
    }
    CO_RETURN_ON_ERROR(clocks.check(snapshot.record));
    co_return clocks;
  } catch (const std::bad_alloc &) {
    co_return makeError(StatusCode::kNotEnoughMemory);
  } catch (...) {
    co_return makeError(StatusCode::kIOError, "stage clock sampling did not complete");
  }
}

Result<storage::EcCapabilityV2> EcV2Coordinator::issueGrant(const EcV2AllocationBinding &allocation,
                                                            const EcOwner &owner,
                                                            storage::EcGrantScope kind,
                                                            const Uuid &scope,
                                                            uint16_t rights,
                                                            const EcStageClocks *clocks) const {
  RETURN_ON_ERROR(checkEnabled());
  // Availability is checked per actual Storage request. A missing/offline
  // historical target must not prevent issuing the other eleven read grants.
  const auto &fragment = allocation.fragment;
  CHECK_RESULT(digest, storage::digestEcIntegrityV2(fragment.identity, fragment.integrity));
  storage::EcGrantClaimsV2 claims;
  claims.engineUuid = allocation.engineUuid;
  claims.targetIncarnation = allocation.targetIncarnation;
  claims.identity = fragment.identity;
  claims.fragmentOperationId = fragment.operation;
  claims.chainId = fragment.placement.chain;
  claims.targetId = fragment.placement.target;
  claims.nodeId = fragment.placement.node;
  claims.expectedLength = fragment.integrity.wholeLength;
  claims.expectedCrc32c = fragment.integrity.wholeCrc32c;
  claims.integrityDigest = digest;
  claims.ownerUid = owner.uid;
  claims.clientNamespace = owner.client;
  claims.scopeObject = fragment.identity.object;
  claims.scopeKind = kind;
  claims.scopeId = scope;
  if (clocks) {
    const auto *sample = clocks->find(claims.nodeId);
    if (!sample) return makeError(StatusCode::kTokenMismatch, "no clock for committed storage node");
    return storage::signEcStageGrant(*dataKey_, *sample, claims, rights, config_.ec_grant_ttl_seconds());
  }
  claims.rights = rights;
  claims.grantId = Uuid::random();
  claims.issuedAtSeconds = wallSeconds();
  claims.expiresAtSeconds = claims.issuedAtSeconds + config_.ec_grant_ttl_seconds();
  return storage::signEcGrantV2(*dataKey_, claims, claims.issuedAtSeconds, storage::kEcGrantMaxTtlSeconds);
}
Result<Void> EcV2Coordinator::addMutationGrants(EcV2MutationRsp &rsp, const EcStageClocks &clocks,
                                                const EcV2RepairPlanRecord *repair) const {
  if (rsp.record.state != EcOperationState::Preparing || rsp.drain || !rsp.allocations)
    return makeError(StatusCode::kTokenStale, "V2 mutation cannot issue grants before binding or after Closing");
  const bool receiver = !config_.ec_v2_stage_legacy_timing();
  uint16_t required = kEcAllShards;
  if (receiver) {
    RETURN_ON_ERROR(clocks.check(rsp.record));
    if (rsp.record.intent.kind == EcMutationKind::Repair) {
      // Bind has no selected sources. Only a committed repair plan permits
      // read grants for the ten fixed shards, even on a colocated receiver.
      required = rsp.record.intent.replacementMask;
      if (repair) {
        if (repair->operation != rsp.record.intent.operation || repair->object != rsp.record.intent.object ||
            repair->owner.uid != rsp.record.owner.uid || repair->owner.client != rsp.record.owner.client)
          return makeError(StatusCode::kTokenMismatch, "repair plan does not belong to committed operation");
        RETURN_ON_ERROR(EcV2RepairPlanCatalog::validate(*repair));
        for (auto index : repair->selection.sourceOrder) required |= uint16_t{1} << index;
      }
    }
    if (required != clocks.required_)
      return makeError(StatusCode::kTokenMismatch, "sampled shards differ from committed operation");
  }
  EcV2Grants grants{};
  for (size_t i = 0; i != 12; ++i) {
    if (!(required & (1u << i))) continue;
    const bool replacement = rsp.record.intent.replacementMask & (1u << i);
    CHECK_RESULT(grant,
                 issueGrant((*rsp.allocations)[i],
                            rsp.record.owner,
                            storage::EcGrantScope::WriteOperation,
                            rsp.record.intent.operation,
                            replacement ? storage::kEcGrantAllRightsV2
                                        : static_cast<uint16_t>(storage::EcGrantRightV2::ReadBlock),
                            receiver ? &clocks : nullptr));
    grants[i] = std::move(grant);
  }
  if (receiver) RETURN_ON_ERROR(clocks.check(rsp.record));
  rsp.grants = std::move(grants);
  return Void{};
}
Result<Void> EcV2Coordinator::addReadGrants(AcquireEcReadV2Rsp &rsp) const {
  for (size_t i = 0; i != 12; ++i) {
    EcV2AllocationBinding allocation;
    allocation.object = rsp.snapshot.object;
    allocation.fragment = rsp.manifest.fragments[i];
    allocation.engineUuid = rsp.snapshot.endpoints[i].endpoint.engineUuid;
    allocation.targetIncarnation = rsp.snapshot.endpoints[i].endpoint.targetIncarnation;
    CHECK_RESULT(grant,
                 issueGrant(allocation,
                            rsp.snapshot.owner,
                            storage::EcGrantScope::ReadPin,
                            rsp.snapshot.pin,
                            static_cast<uint16_t>(storage::EcGrantRightV2::ReadBlock)));
    rsp.readGrants[i] = std::move(grant);
  }
  return Void{};
}
Result<std::optional<std::array<storage::EcHelperCapability, 10>>> EcV2Coordinator::issueRepairHelpers(
    const EcV2RepairPlanRecord &record) const {
  RETURN_ON_ERROR(checkEnabled());
  if (!helperKey_) return std::nullopt;
  // The caller has committed prepare's current ACL/epoch/ECVI checks. This
  // signer accepts only the reconstructed persistent plan, never wire fields.
  CHECK_RESULT(
      grants,
      EcV2RepairIssuer::sign(record,
                             *helperKey_,
                             wallSeconds(),
                             std::min(config_.ec_grant_ttl_seconds(), config_.ec_v2_helper_grant_ttl_seconds())));
  return std::optional<std::array<storage::EcHelperCapability, 10>>(std::move(grants));
}
Result<std::optional<std::array<storage::EcHelperCapability, 10>>> EcV2Coordinator::issueFlatRepairHelpers(
    const EcV2RepairPlanRecord &record, const EcV2MutationRsp &mutation, const EcStageClocks &clocks,
    const storage::EcHelperDirectDelegation *direct) const {
  RETURN_ON_ERROR(checkEnabled());
  if (config_.ec_v2_stage_legacy_timing()) return issueRepairHelpers(record);
  if (!helperKey_ && !direct) return std::nullopt;
  if (!helperKey_ || !mutation.allocations || mutation.drain ||
      mutation.record.intent.kind != EcMutationKind::Repair || record.object != mutation.record.intent.object ||
      record.operation != mutation.record.intent.operation || record.owner.uid != mutation.record.owner.uid ||
      record.owner.client != mutation.record.owner.client ||
      (record.version == kEcV2RepairDirectVersion) != (direct != nullptr))
    return makeError(StatusCode::kTokenMismatch, "helper delivery differs from committed repair operation");
  RETURN_ON_ERROR(clocks.check(mutation.record));
  CHECK_RESULT(plan, EcV2RepairPlanCatalog::validate(record));
  const auto blocks = plan->blockCount();
  if (!blocks || blocks > 16) return makeError(StatusCode::kInvalidArg);
  const auto mask = static_cast<uint16_t>((uint32_t{1} << blocks) - 1);
  const auto ttl = std::min(config_.ec_grant_ttl_seconds(), config_.ec_v2_helper_grant_ttl_seconds());
  std::array<storage::EcCapabilityV2, 10> reads{};
  for (size_t i = 0; i != reads.size(); ++i) {
    const auto &grant = mutation.grants[record.selection.sourceOrder[i]];
    if (!grant) return makeError(StatusCode::kTokenMismatch, "missing committed source grant");
    reads[i] = *grant;
  }
  CHECK_RESULT(batch, storage::digestEcHelperBatch(*plan, reads, direct));
  std::array<storage::EcHelperCapability, 10> helpers{};
  for (uint8_t i = 0; i != helpers.size(); ++i) {
    const auto *sample = clocks.find(plan->input().sources[i].endpoint.nodeId);
    if (!sample) return makeError(StatusCode::kTokenMismatch, "missing helper receiver sample");
    CHECK_RESULT(helper, storage::signEcReceiverHelperGrant(*helperKey_, *plan, i, mask, *sample, ttl, batch));
    helpers[i] = std::move(helper);
  }
  RETURN_ON_ERROR(clocks.check(mutation.record));
  return std::optional(std::move(helpers));
}
Result<storage::EcHelperDirectDelegation> EcV2Coordinator::issueFlatRepairDirect(
    const EcV2RepairPlanRecord &record, const EcV2MutationRsp &mutation, const EcStageClocks &clocks) const {
  RETURN_ON_ERROR(checkEnabled());
  if (!helperKey_) return makeError(StatusCode::kNotImplemented, "native direct helper key is unavailable");
  const bool receiver = !config_.ec_v2_stage_legacy_timing();
  if (receiver) RETURN_ON_ERROR(clocks.check(mutation.record));
  if (record.version != kEcV2RepairDirectVersion || !mutation.allocations || mutation.drain ||
      mutation.record.state != EcOperationState::Preparing ||
      mutation.record.intent.kind != EcMutationKind::Repair || record.object != mutation.record.intent.object ||
      record.operation != mutation.record.intent.operation || record.owner.uid != mutation.record.owner.uid ||
      record.owner.client != mutation.record.owner.client)
    return makeError(StatusCode::kTokenMismatch, "direct delegation requires committed open ECRP2");
  CHECK_RESULT(plan, EcV2RepairPlanCatalog::validate(record));
  std::array<storage::EcCapabilityV2, 2> appends{}, queries{};
  for (size_t i = 0; i != plan->input().targetCount; ++i) {
    const auto &target = plan->input().targets[i];
    const auto &allocation = (*mutation.allocations)[target.identity.shard];
    const auto endpoint = allocation.endpoint().controlEndpoint();
    if (!serde::equals(allocation.fragment.identity, target.identity) ||
        allocation.fragment.operation != target.operationId || allocation.writer.client != target.writerNamespace ||
        endpoint.nodeId != target.endpoint.nodeId || endpoint.chainId != target.endpoint.chainId ||
        endpoint.targetId != target.endpoint.targetId || endpoint.engineUuid != target.endpoint.engineUuid ||
        endpoint.targetIncarnation != target.endpoint.targetIncarnation)
      return makeError(StatusCode::kDataCorruption, "direct target differs from committed allocation");
    CHECK_RESULT(append, issueGrant(allocation, record.owner, storage::EcGrantScope::WriteOperation,
                                   record.operation, static_cast<uint16_t>(storage::EcGrantRightV2::Append),
                                   receiver ? &clocks : nullptr));
    CHECK_RESULT(query, issueGrant(allocation, record.owner, storage::EcGrantScope::WriteOperation,
                                  record.operation, static_cast<uint16_t>(storage::EcGrantRightV2::Query),
                                  receiver ? &clocks : nullptr));
    appends[i] = std::move(append);
    queries[i] = std::move(query);
  }
  if (!receiver) return issueRepairDirect(record, std::move(appends), std::move(queries));
  const auto *last = clocks.find(plan->input().sources.back().endpoint.nodeId);
  if (!last) return makeError(StatusCode::kTokenMismatch, "missing final helper clock");
  const auto blocks = plan->blockCount();
  if (!blocks || blocks > 16) return makeError(StatusCode::kInvalidArg);
  const auto mask = static_cast<uint16_t>((uint32_t{1} << blocks) - 1);
  const auto ttl = std::min(config_.ec_grant_ttl_seconds(), config_.ec_v2_helper_grant_ttl_seconds());
  CHECK_RESULT(delegation, storage::issueEcReceiverDirectDelegation(
      *helperKey_, *plan, std::move(appends), std::move(queries), mask, *last, ttl));
  RETURN_ON_ERROR(clocks.check(mutation.record));
  return delegation;
}
Result<storage::EcHelperDirectDelegation> EcV2Coordinator::issueRepairDirect(
    const EcV2RepairPlanRecord &record, std::array<storage::EcCapabilityV2, 2> appends,
    std::array<storage::EcCapabilityV2, 2> queries) const {
  RETURN_ON_ERROR(checkEnabled());
  if (!helperKey_) return makeError(StatusCode::kNotImplemented, "native direct helper key is unavailable");
  CHECK_RESULT(plan, EcV2RepairPlanCatalog::validate(record));
  const auto blocks = plan->blockCount();
  if (!blocks || blocks > 16) return makeError(StatusCode::kInvalidArg);
  const auto now = wallSeconds();
  uint64_t ttl = std::min(config_.ec_grant_ttl_seconds(), config_.ec_v2_helper_grant_ttl_seconds());
  for (size_t n = 0; n != plan->input().targetCount; ++n) {
    const auto expiry = std::min(appends[n].claims.expiresAtSeconds, queries[n].claims.expiresAtSeconds);
    if (expiry <= now) return makeError(StatusCode::kTokenStale);
    ttl = std::min(ttl, expiry - now);
  }
  return storage::issueEcHelperDirectDelegation(*helperKey_, *plan, std::move(appends), std::move(queries),
      static_cast<uint16_t>((uint32_t{1} << blocks) - 1), now, ttl);
}
CoTryTask<std::shared_ptr<const EcV2PublishEvidence>> EcV2Coordinator::verifyForPublish(
    const EcV2MutationRsp &snapshot, const EcStageClocks &clocks) {
  CO_RETURN_ON_ERROR(checkEnabled());
  if (!snapshot.reservation || !snapshot.allocations || snapshot.drain ||
      snapshot.record.state != EcOperationState::Preparing)
    co_return makeError(StatusCode::kTokenStale, "V2 verification requires an open, bound operation");
  if (!verifying_.try_wait()) co_return makeError(MetaCode::kBusy, "V2 verification admission is full");
  auto admitted = folly::makeGuard([&] { verifying_.signal(); });
  const auto deadline = SteadyClock::now() + config_.ec_verify_timeout();
  storage::client::EcRequestControl control;
  control.deadline = deadline;
  control.transport = config_.ec_storage_transport() == "rdma"
                          ? storage::client::EcRequestControl::TransportPolicy::RdmaOnly
                          : storage::client::EcRequestControl::TransportPolicy::TcpOnly;
  std::array<storage::EcCapabilityV2, 12> grants;
  const bool receiver = !config_.ec_v2_stage_legacy_timing();
  if (receiver) {
    CO_RETURN_ON_ERROR(clocks.check(snapshot.record));
    if (clocks.required_ != kEcAllShards) co_return makeError(StatusCode::kTokenMismatch);
  }
  // All grants belong to this committed issuance snapshot. Never refresh an
  // individual block's grant while a concurrent T0 may have closed the scope.
  for (size_t i = 0; i != 12; ++i) {
    auto grant = issueGrant((*snapshot.allocations)[i],
                            snapshot.record.owner,
                            storage::EcGrantScope::WriteOperation,
                            snapshot.record.intent.operation,
                            static_cast<uint16_t>(storage::EcGrantRightV2::ReadBlock) |
                                static_cast<uint16_t>(storage::EcGrantRightV2::Seal),
                            receiver ? &clocks : nullptr);
    CO_RETURN_ON_ERROR(grant);
    grants[i] = std::move(*grant);
  }
  if (receiver) CO_RETURN_ON_ERROR(clocks.check(snapshot.record));
  EcManifest manifest = snapshot.record.candidate;
  std::array<std::string, 12> bytes;
  std::array<storage::EcCodecShardView, 12> views;
  std::array<std::string_view, 10> logical;
  // Validate the complete snapshot before dispatching any reads. No partial
  // codeword can advance to verification or the ordered seal pass.
  for (size_t i = 0; i < bytes.size(); ++i) {
    const auto &allocation = (*snapshot.allocations)[i];
    manifest.fragments[i] = allocation.fragment;
    const auto &fragment = allocation.fragment;
    CO_RETURN_ON_ERROR(storage::validateEcIntegrity(fragment.identity, fragment.integrity));
    if (fragment.integrity.wholeLength != snapshot.object.shardBytes ||
        fragment.integrity.wholeCrc32c != snapshot.record.intent.fragmentCrc32c[i])
      co_return makeError(StatusCode::kTokenMismatch, "V2 persisted descriptor differs from Begin");
  }
  // Each task writes one row, reads its blocks in order and uses only the
  // grant issued above. The shared deadline includes waiting for earlier rows.
  std::array<uint32_t, 12> nextBlock{};
  auto readShard = [&](size_t i) -> CoTryTask<Void> {
    const auto &allocation = (*snapshot.allocations)[i];
    const auto &fragment = allocation.fragment;
    EcPublicationShard shard(fragment.identity, fragment.integrity, bytes[i]);
    // A busy read may resume after all peers have joined. Only complete,
    // verified replies advance the cursor.
    for (auto &block = nextBlock[i]; block != fragment.integrity.blockCount; ++block) {
      if (SteadyClock::now() >= deadline) co_return makeError(MetaCode::kOperationTimeout);
      auto current = route(allocation.endpoint());
      CO_RETURN_ON_ERROR(current);
      storage::EcReadBlockV2Req req;
      req.request = accessFor(allocation, *current);
      req.blockIndex = block;
      req.grant = grants[i];
      auto response = co_await storage_->readEcBlockV2Controlled(req, control);
      CO_RETURN_ON_ERROR(response);
      CO_RETURN_ON_ERROR(shard.append(req, std::move(*response)));
    }
    CO_RETURN_ON_ERROR(shard.finish());
    views[i] = {static_cast<uint16_t>(i), bytes[i]};
    if (i < 10) logical[i] = bytes[i];
    co_return Void{};
  };
  CO_RETURN_ON_ERROR(co_await forEachPublicationItem<PublicationRetry::ResumeBusyReads>(bytes.size(), readShard));
  const auto &format = manifest.fragments[0].integrity;
  CO_RETURN_ON_ERROR(storage::EcCodec::verify(
      views,
      manifest.logicalLength,
      snapshot.object.shardBytes,
      {format.codecId, format.matrixVersion, format.dataShards, format.parityShards, format.fieldPolynomial}));
  auto content = computeEcLogicalSha256(logical, manifest.logicalLength);
  CO_RETURN_ON_ERROR(content);
  auto requestDigest = computeEcRequestDigest(snapshot.record.intent, snapshot.object.shardBytes, *content);
  CO_RETURN_ON_ERROR(requestDigest);
  if (*content != snapshot.reservation->contentSha256 || *requestDigest != snapshot.record.intent.requestDigest)
    co_return makeError(StatusCode::kTokenMismatch, "V2 logical contents differ from permanent Begin commitment");
  for (size_t i = 0; i != 12; ++i) {
    if (SteadyClock::now() >= deadline) co_return makeError(MetaCode::kOperationTimeout);
    const auto &allocation = (*snapshot.allocations)[i];
    auto current = route(allocation.endpoint());
    CO_RETURN_ON_ERROR(current);
    storage::EcSealStageV2Req req;
    req.request = accessFor(allocation, *current);
    req.grant = grants[i];
    auto seal = co_await storage_->sealEcStageV2Controlled(req, control);
    CO_RETURN_ON_ERROR(seal);
    CO_RETURN_ON_ERROR(storage::validateEcReceiptV2(*seal, req.request, req.grant.claims));
  }
  for (const auto &allocation : *snapshot.allocations) CO_RETURN_ON_ERROR(route(allocation.endpoint()));
  if (SteadyClock::now() >= deadline) co_return makeError(MetaCode::kOperationTimeout);
  co_return std::shared_ptr<const EcV2PublishEvidence>(
      new EcV2PublishEvidence(snapshot.record, std::move(manifest), *content));
}
CoTryTask<std::optional<EcVerifiedDrainAck>> EcV2Coordinator::observeDrain(
    const EcV2DrainRecord &record,
    size_t index,
    storage::EcScopeControlAction action,
    std::chrono::steady_clock::time_point deadline,
    EcDrainRound *round) {
  CO_RETURN_ON_ERROR(checkEnabled());
  storage::client::EcRequestControl control;
  control.deadline = storage_->scopeControlDeadline(deadline);
  control.cancellation = co_await folly::coro::co_current_cancellation_token;
  auto observation = co_await exchangeBefore(*storage_, record, index, *controlKey_, wallSeconds, control, action, round,
                                             controlAuthorization());
  if (!observation && control.deadline == deadline) {
    const auto &status = observation.error();
    // Waiter schedules floor(now in ms) + floor(remaining in ms). Both
    // truncations can precede the actual steady deadline by less than 2 ms.
    const auto now = SteadyClock::now();
    const bool rpcDeadline = status.code() == RPCCode::kTimeout &&
                             (now >= deadline || deadline - now < std::chrono::milliseconds(2));
    if (rpcDeadline || status.code() == StorageClientCode::kTimeout) {
      // A local timeout also covers an authenticated refusal for which there
      // is insufficient time to make the one allowed second delivery.
      // A timeout supplies no drain evidence, even if Storage committed.
      co_return MAKE_ERROR_F(MetaCode::kOperationTimeout, "EC drain deadline exhausted without an ACK: {}", status);
    }
  }
  CO_RETURN_ON_ERROR(observation);
  if (observation->ack.claims.state != storage::EcScopeControlState::Drained) co_return std::nullopt;
  auto evidence = EcVerifiedDrainAck::verify(*controlKey_, record, index, observation->request, observation->ack);
  CO_RETURN_ON_ERROR(evidence);
  co_return std::move(*evidence);
}
}  // namespace hf3fs::meta::server
