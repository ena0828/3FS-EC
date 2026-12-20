#include <algorithm>
#include <folly/ScopeGuard.h>
#include <folly/experimental/coro/WithCancellation.h>

#include "client/mgmtd/EcStorageRoute.h"
#include "client/storage/EcGrantActivation.h"
#include "common/utils/SemaphoreGuard.h"
#include "storage/ec_rmw/EcRmwActivation.h"
#include "storage/ec_rmw/EcRmwClock.h"
#include "storage/ec_rmw/NativeEcRmwOutputBinder.h"
#include "storage/ec_scope/EcScopeLoadBudget.h"
#include "storage/service/Components.h"
#include "storage/service/StorageOperator.h"
#include "storage/update/EcAdmissionJob.h"

namespace hf3fs::storage {
namespace {
uint64_t rmwMillis() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
      .count();
}

// Only the canonical expiry of a full-length grant starting next second
// can exceed the local limit during the preliminary deadline check. Charge
// any activation wait to the same 300 seconds from receipt. Admission still
// checks the signed plan and source grants against the actual clock.
uint64_t installBudgetMillis(const EcRmwInstallReq &req, uint64_t wall) {
  constexpr uint64_t maxSeconds = 300;
  constexpr uint64_t maxMillis = maxSeconds * 1000;
  const auto deadline = req.deadlineUnixMillis;
  if (deadline <= wall) return 0;
  const auto remaining = deadline - wall;
  if (remaining <= maxMillis) return remaining;

  const auto &claims = req.grant.claims;
  if (deadline % 1000 || deadline / 1000 != claims.expiresAtSeconds ||
      claims.expiresAtSeconds <= claims.issuedAtSeconds ||
      claims.expiresAtSeconds - claims.issuedAtSeconds != maxSeconds ||
      !client::nextGrantTick(claims.issuedAtSeconds, wall / 1000))
    return 0;
  return maxMillis;
}

Uuid rmwUuid(const std::array<uint8_t, 16> &b) {
  Uuid u = Uuid::zero();
  std::copy(b.begin(), b.end(), std::begin(u.data));
  return u;
}
std::array<uint8_t, 16> rmwBytes(const Uuid &u) {
  std::array<uint8_t, 16> b{};
  std::copy(std::begin(u.data), std::end(u.data), b.begin());
  return b;
}
Result<VersionedChainId> rmwRoute(hf3fs::client::ICommonMgmtdClient &mgmtd, const EcScopeEndpoint &endpoint) {
  auto routing = mgmtd.getRoutingInfo();
  if (!routing || !routing->raw()) return makeError(StorageClientCode::kRoutingError);
  auto route = hf3fs::client::EcStorageRoute::find(
      *routing->raw(), endpoint.chainId, endpoint.targetId, endpoint.nodeId);
  if (!route || !route->serving()) return makeError(StorageClientCode::kRoutingError);
  return VersionedChainId{endpoint.chainId, route->version};
}
Result<net::Address> rmwMeta(hf3fs::client::ICommonMgmtdClient &mgmtd) {
  auto routing = mgmtd.getRoutingInfo();
  if (!routing) return makeError(StorageClientCode::kRoutingError);
  for (const auto &node : routing->getNodeBy([](const auto &n) {
         return n.type == flat::NodeType::META && n.status == flat::NodeStatus::HEARTBEAT_CONNECTED;
       }))
    for (const auto &group : node.app.serviceGroups)
      if (group.services.contains("MetaSerde"))
        for (const auto &address : group.endpoints)
          if (address.type == net::Address::TCP) return address;
  return makeError(StorageClientCode::kRoutingError);
}
Result<EcRmwStatus> rmwStatus(Result<EcRmwObservation> observed) {
  if (!observed) return makeError(std::move(observed.error()));
  EcRmwStatus out;
  out.planId = observed->planId;
  out.planDigest = observed->planDigest;
  out.state = static_cast<uint8_t>(observed->state);
  out.receivedBlocks = observed->received.count();
  out.executionError = observed->error;
  return out;
}
}  // namespace
Result<Void> StorageOperator::initEcRmw() {
  if (!config_.enable_ec_rmw()) return Void{};
  if (!config_.enable_ec_fragments() || !config_.enable_ec_scope_control() ||
      !components_.config.targets().ec_staging_v2() || !components_.config.targets().ec_exact_gc() ||
      !components_.getEcCapabilityKey() || config_.ec_rmw_key_file().empty())
    return makeError(StatusCode::kInvalidConfig, "RMW requires explicit format3, scope control and data authorization");
  auto authority = Uuid::fromHexString(config_.ec_rmw_authority());
  auto controlAuthority = Uuid::fromHexString(config_.ec_scope_control_authority());
  if (!authority || authority->is_nil() || !controlAuthority || *controlAuthority != *authority)
    return makeError(StatusCode::kInvalidConfig, "RMW and scope authority differ");
  std::vector<EcKeyFileIdentity> roles;
  const auto add = [&](const std::optional<EcKeyFileIdentity> &id) -> Result<Void> {
    if (!id) return makeError(StatusCode::kInvalidConfig, "enabled role lacks loaded-fd identity");
    roles.push_back(*id);
    return Void{};
  };
  RETURN_ON_ERROR(add(components_.getEcCapabilityKey()->fileIdentity()));
  RETURN_ON_ERROR(add(ecControlKeyFileIdentity_));
  if (config_.enable_ec_helpers()) RETURN_ON_ERROR(add(ecHelperKeyFileIdentity_));
  if (config_.enable_ec_gc()) RETURN_ON_ERROR(add(ecGcKeyFileIdentity_));
  auto key = EcRmwKey::loadFile(config_.ec_rmw_key_file().string(), roles);
  RETURN_ON_ERROR(key);
  auto sharedKey = std::shared_ptr<const EcRmwKey>(std::move(*key));
  auto mgmtd = components_.mgmtdClient.load();
  if (!mgmtd) return makeError(StatusCode::kInvalidConfig);
  auto storage = client::StorageClient::create(ClientId::random(), config_.ec_rmw_client(), *mgmtd);
  RETURN_ON_ERROR(storage->start());
  auto closeStorage = folly::makeGuard([&] { storage->stop(); });
  auto transport = std::make_shared<client::EcRmwTransport>(config_.ec_rmw_transport());
  RETURN_ON_ERROR(transport->start());
  auto closeTransport = folly::makeGuard([&] { transport->stopAndJoin(); });
  auto resources = EcRmwResources::create();
  auto runtime =
      EcRmwRuntime::create(sharedKey, *authority, components_.appInfo.nodeId,
                           [this] { return ecAuthorizationNow_(); }, ecReadAuthorization_);
  RETURN_ON_ERROR(runtime);
  // No throwing operation follows the thread's transfer into application ownership.
  closeTransport.dismiss();
  closeStorage.dismiss();
  ecRmwKey_ = std::move(sharedKey);
  ecRmwAuthority_ = *authority;
  ecRmwMgmtd_ = std::move(mgmtd);
  ecRmwStorage_ = std::move(storage);
  ecRmwTransport_ = std::move(transport);
  ecRmwResources_ = std::move(resources);
  ecRmw_ = std::move(*runtime);
  return Void{};
}
CoTryTask<EcRmwStatusRsp> StorageOperator::installEcRmw(const EcRmwInstallReq &wire,
                                                        net::Address::Type transportType) {
  EcRmwStatusRsp out;
  if (transportType != net::Address::TCP && transportType != net::Address::RDMA) {
    out.result = makeError(StatusCode::kInvalidArg, "RMW requires explicit TCP or RDMA ingress");
    co_return out;
  }
  if (!ecRmw_) {
    out.result = makeError(StatusCode::kAuthenticationFail);
    co_return out;
  }
  try {
    // Charge copying the owned request and scheduling the installer to
    // the same budget used for activation, admission and final replacement.
    const auto received = std::chrono::steady_clock::now();
    client::EcRequestControl control;
    control.transport = transportType == net::Address::RDMA
                            ? client::EcRequestControl::TransportPolicy::RdmaOnly
                            : client::EcRequestControl::TransportPolicy::TcpOnly;
    if (wire.grant.claims.version == kEcRmwReceiverVersion) {
      const auto now = ecRmwNow(wire.grant, ecReadAuthorization_, ecAuthorizationNow_);
      if (wire.deadlineUnixMillis || !ecReadAuthorization_ ||
          ecReadAuthorization_->keyIdentity() != components_.getEcCapabilityKey() ||
          !EcRmwAuthorization::checkLifetime(wire.grant.claims, now)) {
        out.result = makeError(StatusCode::kAuthenticationFail);
        co_return out;
      }
      const auto end = wire.grant.claims.receiver.expiresBootMicros;
      control.deadline = received + std::chrono::microseconds(end - now.now - 1);
      control.helperBootDeadlineMicros = end;
      control.workerReceiver = ecReadAuthorization_->sendFence();
    } else {
      const auto budget = installBudgetMillis(wire, rmwMillis());
      if (!budget) {
        out.result = makeError(StorageClientCode::kTimeout);
        co_return out;
      }
      control.deadline = received + std::chrono::milliseconds(budget);
    }
    out.result = co_await folly::coro::co_withCancellation({}, installEcRmwOwned(wire, control, received));
  } catch (const std::bad_alloc &) {
    out.result = makeError(StatusCode::kNotEnoughMemory);
  } catch (...) {
    out.result = makeError(StatusCode::kIOError);
  }
  co_return out;
}
CoTryTask<EcRmwStatus> StorageOperator::installEcRmwOwned(EcRmwInstallReq req,
                                                         client::EcRequestControl control,
                                                         std::chrono::steady_clock::time_point received) {
  if (std::chrono::steady_clock::now() >= control.deadline) co_return makeError(StorageClientCode::kTimeout);
  if (config_.read_only()) co_return makeError(StatusCode::kReadOnlyMode);
  auto planResult = EcRmwPlan::create(req.plan.input);
  CO_RETURN_ON_ERROR(planResult);
  auto plan = std::move(*planResult);
  if ((plan->input().sourceKind == EcRmwSourceKind::Data) != req.reads.has_value())
    co_return makeError(StatusCode::kAuthenticationFail);
  EcRmwActivation activation;
  std::shared_ptr<EcWorkerSession> activationSession;
  const bool receiver = req.grant.claims.version == kEcRmwReceiverVersion;
  if (receiver) {
    if (plan->worker().nodeId != components_.appInfo.nodeId || req.grant.claims.rights != kEcRmwAllRights)
      co_return makeError(StatusCode::kAuthenticationFail);
    CO_RETURN_ON_ERROR(EcRmwAuthorization::verify(*ecRmwKey_, req.grant, plan, plan->worker(), ecRmwAuthority_,
                                                  EcRmwRight::Install,
                                                  ecRmwNow(req.grant, ecReadAuthorization_, ecAuthorizationNow_)));
    if (req.reads)
      CO_RETURN_ON_ERROR(NativeEcRmwIo::validateSourceGrants(*plan, *components_.getEcCapabilityKey(), *req.reads,
                                                             ecAuthorizationNow_, &req.grant));
  }
  const auto sampled = receiver ? 0 : ecAuthorizationNow_();
  const auto startsNext = [sampled](const auto &grant) {
    return client::nextGrantTick(grant.claims.issuedAtSeconds, sampled);
  };
  if (!receiver && plan->worker().nodeId == components_.appInfo.nodeId &&
      (startsNext(req.grant) || (req.reads && std::any_of(req.reads->begin(), req.reads->end(), startsNext)))) {
    // Authenticated start times may reserve a short wait, never a worker or
    // scope ticket. The normal admission path below checks the real target.
    const auto next = [sampled] { return sampled + 1; };
    constexpr auto needed = uint16_t(EcRmwRight::Install) | uint16_t(EcRmwRight::Execute) | uint16_t(EcRmwRight::Observe);
    if ((req.grant.claims.rights & needed) == needed &&
        EcRmwAuthorization::verify(*ecRmwKey_, req.grant, plan, plan->worker(), ecRmwAuthority_,
                                   EcRmwRight::Install, next()) &&
        (!req.reads || NativeEcRmwIo::validateSourceGrants(*plan, *components_.getEcCapabilityKey(), *req.reads,
                                                           next))) {
      auto tracking = ecRmwResources_->trackInstall();
      CO_RETURN_ON_ERROR(tracking);
      activationSession = std::move(*tracking);
      static Semaphore waiters{1, 1};
      SemaphoreGuard waiting(waiters);
      if (!waiting.tryWait()) co_return makeError(StorageClientCode::kResourceBusy);
      auto waited = co_await waitForRmwActivation(control, ecAuthorizationNow_, sampled);
      CO_RETURN_ON_ERROR(waited);
      activation = *waited;
      if (config_.read_only()) co_return makeError(StatusCode::kReadOnlyMode);
    }
  }
  auto prepare = ecRmw_->prepareInstall(plan, req.grant, control.transport, control.deadline);
  CO_RETURN_ON_ERROR(prepare);
  if (!prepare->needed) co_return rmwStatus(ecRmw_->query(plan->input().planId, req.grant));
  std::shared_ptr<EcRmwJobLease> lease;
  if (prepare->renewal) {
    lease = prepare->renewal->lease;
  } else {
    auto acquired = ecRmwResources_->acquire();
    CO_RETURN_ON_ERROR(acquired);
    lease = std::move(*acquired);
  }
  activationSession.reset();  // The job lease now prevents teardown.
  auto version = rmwRoute(*ecRmwMgmtd_, plan->worker());
  CO_RETURN_ON_ERROR(version);
  auto selected = ecTarget(*version, plan->worker().targetId, false);
  CO_RETURN_ON_ERROR(selected);
  auto target = *selected;
  if (!target->storageTarget->usesEcStagingEngine()) co_return makeError(StorageCode::kTargetStateInvalid);
  auto scope = target->storageTarget->ecScopeState();
  CO_RETURN_ON_ERROR(scope);
  const auto identity = scope->second;
  const EcScopeEndpoint actual{components_.appInfo.nodeId,
                               target->vChainId.chainId,
                               target->targetId,
                               rmwUuid(identity.engine),
                               rmwUuid(identity.incarnation)};
  const auto validate = [this, target, identity, actual, plan, grant = req.grant, control]() -> Result<Void> {
    if (config_.read_only()) return makeError(StatusCode::kReadOnlyMode);
    if (std::chrono::steady_clock::now() >= control.deadline) return makeError(StorageClientCode::kTimeout);
    RETURN_ON_ERROR(validateEcTarget(target, false));
    RETURN_ON_ERROR(target->storageTarget->checkEcScopeTarget(identity));
    RETURN_ON_ERROR(EcRmwAuthorization::verify(*ecRmwKey_,
                                               grant,
                                               plan,
                                               actual,
                                               ecRmwAuthority_,
                                               EcRmwRight::Install,
                                               ecRmwNow(grant, ecReadAuthorization_, ecAuthorizationNow_)));
    return Void{};
  };
  CO_RETURN_ON_ERROR(validate());
  EcScopeBinding binding{};
  binding.target = identity;
  binding.object = rmwBytes(plan->input().object);
  binding.kind = 2;
  binding.scope = rmwBytes(plan->input().operationId);
  binding.owner_uid = plan->input().ownerUid.toUnderType();
  binding.client_namespace = rmwBytes(plan->input().clientNamespace);
  auto session = updateWorker_.acquireEcSession();
  CO_RETURN_ON_ERROR(session);
  const auto budget = activation.scopeBudget(config_.ec_scope_load_wait_ms(), received, control.deadline);
  EcAdmissionJob admission(binding, scope->first, *session, target->storageTarget, validate,
                           [this, budget, grant = req.grant]() -> Result<uint32_t> {
    const auto now = ecRmwNow(grant, ecReadAuthorization_, ecAuthorizationNow_);
    RETURN_ON_ERROR(EcRmwAuthorization::checkLifetime(grant.claims, now));
    if (now.isReceiver)
      return budget.remainingReceiver(EcScopeLoadBudget::Clock::now(),
                                      grant.claims.receiver.expiresBootMicros - now.now - 1);
    return budget.remaining(EcScopeLoadBudget::Clock::now(), grant.claims.expiresAtSeconds, now.now);
  });
  co_await folly::coro::co_withCancellation({}, updateWorker_.enqueue(&admission));
  co_await folly::coro::co_withCancellation({}, admission.complete());
  auto ticket = admission.takeTicket();
  CO_RETURN_ON_ERROR(ticket);
  CO_RETURN_ON_ERROR(validate());
  // Keep the signed worker interval across target activation waits, limiter
  // queues and output binding. The target independently checks its own grant.
  if (!receiver)
    control.workerWindow = client::EcWorkerWindow{req.grant.claims.issuedAtSeconds, req.grant.claims.expiresAtSeconds};
  auto mgmtd = ecRmwMgmtd_;
  auto binder = std::make_shared<NativeEcRmwOutputBinder>(
      ecRmwTransport_,
      [mgmtd] { return rmwMeta(*mgmtd); },
      req.grant);
  auto io = NativeEcRmwIo::create(
      plan,
      req.grant,
      ecRmwKey_,
      components_.sharedEcCapabilityKey(),
      ecRmwAuthority_,
      actual,
      target->storageTarget,
      std::move(*ticket),
      std::move(lease),
      ecRmwStorage_,
      std::move(req.reads).value_or(EcReadSources{}),
      std::move(binder),
      [mgmtd](const EcScopeEndpoint &endpoint) { return rmwRoute(*mgmtd, endpoint); },
      [this] { return ecAuthorizationNow_(); },
      validate,
      control,
      ecReadAuthorization_);
  CO_RETURN_ON_ERROR(io);
  CO_RETURN_ON_ERROR(ecRmw_->install(plan, req.grant, std::move(*io), prepare->renewal));
  co_return rmwStatus(ecRmw_->query(plan->input().planId, req.grant));
}
CoTryTask<EcRmwStatusRsp> StorageOperator::putEcRmw(const EcRmwPutReq &req,
                                                        net::Address::Type transportType) {
  EcRmwStatusRsp out;
  if (transportType != net::Address::TCP && transportType != net::Address::RDMA) {
    out.result = makeError(StatusCode::kInvalidArg, "RMW requires explicit TCP or RDMA ingress");
    co_return out;
  }
  if (!ecRmw_) {
    out.result = makeError(StatusCode::kAuthenticationFail);
    co_return out;
  }
  if (config_.read_only()) {
    out.result = makeError(StatusCode::kReadOnlyMode);
    co_return out;
  }
  const auto policy = transportType == net::Address::RDMA
                          ? client::EcRequestControl::TransportPolicy::RdmaOnly
                          : client::EcRequestControl::TransportPolicy::TcpOnly;
  out.result = rmwStatus(ecRmw_->put(req.planId, req.grant, req.blockIndex, req.payload.data, policy));
  co_return out;
}
CoTryTask<EcRmwStatusRsp> StorageOperator::actionEcRmw(const EcRmwActionReq &req,
                                                        net::Address::Type transportType) {
  EcRmwStatusRsp out;
  if (transportType != net::Address::TCP && transportType != net::Address::RDMA) {
    out.result = makeError(StatusCode::kInvalidArg, "RMW requires explicit TCP or RDMA ingress");
    co_return out;
  }
  if (!ecRmw_) {
    out.result = makeError(StatusCode::kAuthenticationFail);
    co_return out;
  }
  // Pure observation may use the TCP control plane even for an RDMA job.
  // Submit, unlike Query, can dispatch data I/O and must match the installed policy.
  if (req.action == EcRmwActionRequest::Query)
    out.result = rmwStatus(ecRmw_->query(req.planId, req.grant));
  else if (req.action == EcRmwActionRequest::Wait)
    out.result = rmwStatus(co_await ecRmw_->waitForCompletion(req.planId, req.grant));
  else if (req.action == EcRmwActionRequest::Submit) {
    if (config_.read_only())
      out.result = makeError(StatusCode::kReadOnlyMode);
    else
      out.result = rmwStatus(ecRmw_->submit(req.planId, req.grant,
          transportType == net::Address::RDMA ? client::EcRequestControl::TransportPolicy::RdmaOnly
                                              : client::EcRequestControl::TransportPolicy::TcpOnly));
  } else
    out.result = makeError(StatusCode::kInvalidArg);
  co_return out;  // Submission never waits for nested network/compute work.
}
}  // namespace hf3fs::storage
