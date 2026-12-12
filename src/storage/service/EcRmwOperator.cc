#include <algorithm>
#include <functional>
#include <folly/ScopeGuard.h>
#include <folly/experimental/coro/Sleep.h>
#include <folly/experimental/coro/WithCancellation.h>

#include "common/utils/SemaphoreGuard.h"
#include "client/storage/EcGrantActivation.h"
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
  const auto *chain = routing->raw()->getChain(endpoint.chainId);
  const auto *target = routing->raw()->getTarget(endpoint.targetId);
  const auto *node = routing->raw()->getNode(endpoint.nodeId);
  if (!chain || !target || !node || chain->targets.size() != 1 ||
      chain->targets.front().targetId != endpoint.targetId ||
      chain->targets.front().publicState != flat::PublicTargetState::SERVING ||
      target->publicState != flat::PublicTargetState::SERVING || target->chainId != endpoint.chainId ||
      !target->nodeId || *target->nodeId != endpoint.nodeId || node->type != flat::NodeType::STORAGE ||
      node->status != flat::NodeStatus::HEARTBEAT_CONNECTED)
    return makeError(StorageClientCode::kRoutingError);
  return VersionedChainId{endpoint.chainId, chain->chainVersion};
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
// Only the receiving worker can observe its authorization clock. Bound the
// wait by both the original request deadline and one second of steady time.
// Readiness alone grants no authority. Normal admission verifies the MAC,
// actual target, expiry and revocation state after waking.
CoTryTask<Void> waitForRmwActivation(const client::EcRequestControl &control,
                                     const std::function<uint64_t()> &authorizationNow,
                                     uint64_t sampled) {
  using namespace std::chrono_literals;
  using Clock = std::chrono::steady_clock;
  const auto limit = std::min(control.deadline, Clock::now() + 1s);
  auto delay = 8ms;
  for (;;) {
    if (control.cancellation.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
    const auto actual = authorizationNow();
    const auto now = Clock::now();
    if (now >= control.deadline) co_return makeError(StorageClientCode::kTimeout);
    if (actual > sampled) co_return Void{};
    if (actual < sampled || now >= limit) co_return makeError(StatusCode::kAuthenticationFail);
    const auto left = limit - now;
    const auto nap = std::min<Clock::duration>({delay, std::max<Clock::duration>(1ms, left / 2), left});
    try {
      const auto sleep = std::chrono::ceil<std::chrono::microseconds>(nap);
      co_await folly::coro::co_withCancellation(control.cancellation, folly::coro::sleep(sleep));
    } catch (const OperationCancelled &) {
      co_return makeError(StorageClientCode::kRequestCanceled);
    }
    delay = std::min(2 * delay, 32ms);
  }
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
      EcRmwRuntime::create(sharedKey, *authority, components_.appInfo.nodeId, [this] { return ecAuthorizationNow_(); });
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
    out.result = co_await folly::coro::co_withCancellation({}, installEcRmwOwned(wire, transportType));
  } catch (const std::bad_alloc &) {
    out.result = makeError(StatusCode::kNotEnoughMemory);
  } catch (...) {
    out.result = makeError(StatusCode::kIOError);
  }
  co_return out;
}
CoTryTask<EcRmwStatus> StorageOperator::installEcRmwOwned(EcRmwInstallReq req, net::Address::Type transportType) {
  const auto policy = transportType == net::Address::RDMA
                          ? client::EcRequestControl::TransportPolicy::RdmaOnly
                          : client::EcRequestControl::TransportPolicy::TcpOnly;
  const auto received = std::chrono::steady_clock::now();
  const auto budgetMillis = installBudgetMillis(req, rmwMillis());
  if (!budgetMillis) co_return makeError(StorageClientCode::kTimeout);
  if (config_.read_only()) co_return makeError(StatusCode::kReadOnlyMode);
  auto planResult = EcRmwPlan::create(req.plan.input);
  CO_RETURN_ON_ERROR(planResult);
  auto plan = std::move(*planResult);
  if ((plan->input().sourceKind == EcRmwSourceKind::Data) != req.reads.has_value())
    co_return makeError(StatusCode::kAuthenticationFail);
  client::EcRequestControl control;
  control.transport = policy;
  control.deadline = received + std::chrono::milliseconds(budgetMillis);
  std::shared_ptr<EcWorkerSession> activationSession;
  const auto sampled = ecAuthorizationNow_();
  const auto startsNext = [sampled](const auto &grant) {
    return client::nextGrantTick(grant.claims.issuedAtSeconds, sampled);
  };
  if (plan->worker().nodeId == components_.appInfo.nodeId &&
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
      CO_RETURN_ON_ERROR(co_await waitForRmwActivation(control, ecAuthorizationNow_, sampled));
      if (config_.read_only()) co_return makeError(StatusCode::kReadOnlyMode);
    }
  }
  auto prepare = ecRmw_->prepareInstall(plan, req.grant, policy);
  CO_RETURN_ON_ERROR(prepare);
  if (!*prepare) co_return rmwStatus(ecRmw_->query(plan->input().planId, req.grant));
  auto lease = ecRmwResources_->acquire();
  CO_RETURN_ON_ERROR(lease);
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
                                               ecAuthorizationNow_()));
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
  const EcScopeLoadBudget budget{config_.ec_scope_load_wait_ms(), received, control.deadline};
  const auto expires = req.grant.claims.expiresAtSeconds;
  EcAdmissionJob admission(binding, scope->first, *session, target->storageTarget, validate, [this, budget, expires] {
    return budget.remaining(EcScopeLoadBudget::Clock::now(), expires, ecAuthorizationNow_());
  });
  co_await folly::coro::co_withCancellation({}, updateWorker_.enqueue(&admission));
  co_await folly::coro::co_withCancellation({}, admission.complete());
  auto ticket = admission.takeTicket();
  CO_RETURN_ON_ERROR(ticket);
  CO_RETURN_ON_ERROR(validate());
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
      std::move(*lease),
      ecRmwStorage_,
      req.reads.value_or(std::array<EcCapabilityV2, 12>{}),
      std::move(binder),
      [mgmtd](const EcScopeEndpoint &endpoint) { return rmwRoute(*mgmtd, endpoint); },
      [this] { return ecAuthorizationNow_(); },
      validate,
      control);
  CO_RETURN_ON_ERROR(io);
  CO_RETURN_ON_ERROR(ecRmw_->install(plan, req.grant, std::move(*io)));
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
  auto put = ecRmw_->put(req.planId, req.grant, req.blockIndex, req.payload.data, policy);
  out.result =
      put ? rmwStatus(ecRmw_->query(req.planId, req.grant)) : Result<EcRmwStatus>(makeError(std::move(put.error())));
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
