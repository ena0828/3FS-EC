#include <algorithm>
#include <chrono>
#include <folly/ScopeGuard.h>

#include "client/mgmtd/EcStorageRoute.h"
#include "storage/ec_helper/EcHelperForward.h"
#include "storage/ec_helper/EcHelperHopClock.h"
#include "storage/ec_helper/EcHelperProofActivation.h"
#include "storage/ec_helper/EcHelperSource.h"
#include "storage/service/Components.h"
#include "storage/service/StorageOperator.h"

namespace hf3fs::storage {
namespace {
Uuid uuid(const std::array<uint8_t, 16> &bytes) {
  Uuid result = Uuid::zero();
  std::copy(bytes.begin(), bytes.end(), std::begin(result.data));
  return result;
}
}  // namespace

Result<net::Address> StorageOperator::ecHelperAddress(const EcScopeEndpoint &endpoint,
                                                       ChainVer version,
                                                       net::Address::Type transportType) const {
  // Keep only the selected address across an RPC. The next request takes
  // its own live snapshot and must still use the original chain version.
  auto mgmtd = components_.mgmtdClient.load();
  if (!mgmtd) return makeError(StorageClientCode::kRoutingError);
  auto routing = mgmtd->getRoutingInfo();
  if (!routing || !routing->raw()) return makeError(StorageClientCode::kRoutingError);
  auto route = hf3fs::client::EcStorageRoute::find(
      *routing->raw(), endpoint.chainId, endpoint.targetId, endpoint.nodeId);
  if (!route || !route->serving() || route->version != version)
    return makeError(StorageClientCode::kRoutingVersionMismatch);
  if (auto address = route->address(transportType)) return *address;
  return makeError(StorageClientCode::kRoutingError, "fixed helper has no matching transport StorageSerde endpoint");
}
Result<Void> StorageOperator::initEcHelpers() {
  if (!config_.enable_ec_helpers()) return Void{};
  if (!config_.enable_ec_fragments() || !components_.config.targets().ec_staging_v2() ||
      !components_.getEcCapabilityKey()) {
    return makeError(StatusCode::kInvalidConfig, "helpers require restored V2 storage and a data capability key");
  }
  const std::filesystem::path helperPath(config_.ec_helper_key_file().string());
  for (const auto &other : {config_.ec_capability_key_file(), config_.ec_scope_control_key_file()}) {
    if (other.empty()) continue;
    std::error_code error;
    const auto same = std::filesystem::equivalent(helperPath, std::filesystem::path(other.string()), error);
    if (error || same) return makeError(StatusCode::kInvalidConfig, "helper key must be a distinct explicit file");
  }
  CHECK_RESULT(key, EcHelperKey::loadFile(helperPath));
  const auto loadedIdentity = key->fileIdentity();
  CHECK_RESULT(runtime, EcHelperRuntime::create(components_.config.forward_client(), std::move(key)));
  ecHelperKeyFileIdentity_ = loadedIdentity;
  ecHelpers_ = std::move(runtime);
  return Void{};
}

CoTryTask<EcHelperHopRsp> StorageOperator::executeEcHelper(const EcHelperHopReq &request,
                                                         net::Address::Type transportType) {
  if (config_.require_ec_helper_clock_handshake() ||
      std::any_of(request.helpers.begin(), request.helpers.end(),
                  [](const auto &h) { return h.claims.version != kEcHelperVersion; }) ||
      std::any_of(request.reads.begin(), request.reads.end(),
                  [](const auto &d) { return d.claims.version != kEcGrantVersionV2; }))
    co_return EcHelperHopRsp{.result = makeError(StatusCode::kInvalidArg, "clock handshake required")};
  const auto budget = EcHelperDeadline::receive(request.deadlineUnixMillis, config_.ec_helper_clock_uncertainty_ms());
  co_return co_await dispatchEcHelper(request, budget, transportType);
}

CoTryTask<EcHelperHopRsp> StorageOperator::dispatchEcHelper(const EcHelperHopReq &request, std::optional<EcHelperDeadline> budget,
                                                          net::Address::Type transportType) {
  EcHelperHopRsp response;
  if (transportType != net::Address::TCP && transportType != net::Address::RDMA) {
    response.result = makeError(StatusCode::kInvalidArg, "helper requires explicit TCP or RDMA ingress");
    co_return response;
  }
  if (!ecHelpers_) {
    response.result = makeError(StatusCode::kAuthenticationFail, "native EC helpers are disabled");
    co_return response;
  }
  // Non-waiting limits prevent an exhausted recursive chain from deadlocking
  // itself. All 64 occupied slots still leave control25/26 independent.
  if (!budget || budget->expired()) {
    response.result = makeError(StorageClientCode::kTimeout);
    co_return response;
  }
  auto session = ecHelpers_->sessions->acquire();
  if (!session) {
    response.result = makeError(session.error());
    co_return response;
  }
  if (!ecHelpers_->budget.try_wait()) {
    response.result = makeError(StorageClientCode::kResourceBusy, "helper admission budget is full");
    co_return response;
  }
  auto release = folly::makeGuard([this] { ecHelpers_->budget.signal(); });
  // Input is copied only after admission; it remains owning until every actual
  // child completes. Session and budget outlive the owned response/postchecks.
  response.result = co_await folly::coro::co_withCancellation(
      CancellationToken{},
      executeEcHelperOwned(request, *budget, transportType).scheduleOn(&ecHelpers_->executor));
  co_return response;
}

CoTryTask<EcHelperHopResult> StorageOperator::executeEcHelperOwned(EcHelperHopReq request,
                                                                   EcHelperDeadline budget,
                                                                   net::Address::Type transportType) {
  try {
    auto planResult = EcRepairPlan::create(request.plan);
    CO_RETURN_ON_ERROR(planResult);
    auto plan = std::move(*planResult);
    const uint8_t position = request.packet.nextHelper;
    const uint32_t block = request.packet.blockIndex;
    if (position >= 10 || block >= 16) co_return makeError(StatusCode::kInvalidArg, "helper index is out of range");
    if (budget.expired()) co_return makeError(StorageClientCode::kTimeout);
    const auto &source = plan->input().sources[position];
    const auto route = request.routeVersions[position];
    auto selected = ecTarget({source.endpoint.chainId, route}, source.endpoint.targetId, false);
    CO_RETURN_ON_ERROR(selected);
    auto target = *selected;
    if (!target->storageTarget->usesEcStagingEngine()) co_return makeError(StorageCode::kTargetStateInvalid);
    auto scope = target->storageTarget->ecScopeState();
    CO_RETURN_ON_ERROR(scope);
    const auto identity = scope->second;
    const auto localTarget = [&] {
      return EcLocalTargetV2{uuid(identity.engine), uuid(identity.incarnation), target->vChainId,
                             target->targetId, components_.appInfo.nodeId};
    };
    const auto checkTarget = [&]() -> Result<Void> {
      if (budget.expired()) return makeError(StorageClientCode::kTimeout);
      RETURN_ON_ERROR(validateEcTarget(target, false));
      return target->storageTarget->checkEcScopeTarget(identity);
    };
    CO_RETURN_ON_ERROR(checkTarget());
    const EcHelperHopClock clock(request.helpers[position], ecReadAuthorization_, ecAuthorizationNow_);
    auto initial = clock.sample();
    CO_RETURN_ON_ERROR(initial);
    const auto verified = EcHelperSource::verify(*plan, position, block, route, request.helpers[position],
                                                 request.reads[position], *ecHelpers_->key,
                                                 components_.sharedEcCapabilityKey(), localTarget(), *initial);
    CO_RETURN_ON_ERROR(verified);
    CO_RETURN_ON_ERROR(clock.constrain(budget, *verified, components_.getEcCapabilityKey()));
    std::optional<EcSha256> context;
    if (clock.receiver()) {
      auto digest = digestEcHelperReturnContext(*plan, request);
      CO_RETURN_ON_ERROR(digest);
      context = *digest;
    }
    // Forwarding replaces the packet and its predecessor. Keep only the time
    // interval of the authenticated incoming stamp for later local checks.
    struct Lifetime {
      uint64_t issued;
      uint64_t expires;
      Result<Void> check(uint64_t at) const {
        if (issued <= at && at < expires) return Void{};
        return makeError(StatusCode::kAuthenticationFail, "incoming helper proof is outside its lifetime");
      }
    };
    std::optional<Lifetime> incomingWindow;
    const auto checkAt = [&](EcGrantTime time) -> Result<Void> {
      if (incomingWindow) RETURN_ON_ERROR(incomingWindow->check(time.now));
      return verified->recheck(ecHelpers_->key.get(), components_.getEcCapabilityKey(), localTarget(), time);
    };
    const auto validate = [&](std::optional<uint64_t> sampled = std::nullopt) -> Result<Void> {
      RETURN_ON_ERROR(checkTarget());
      CHECK_RESULT(time, clock.sample(sampled));
      return checkAt(time);
    };
    CO_RETURN_ON_ERROR(validate());
    const auto predecessor = [&](uint64_t now, uint64_t) {
      return verifyEcHelperPredecessor(*ecHelpers_->key, *plan, request.packet, request.predecessor,
                                       position, now, budget.bootDeadlineMicros.has_value(), context ? &*context : nullptr);
    };
    EcHelperProofActivation activation;
    if (context) {
      CO_RETURN_ON_ERROR(predecessor(0, 0));
    } else {
      auto active = co_await verifyEcHelperProofWhenActive(
          budget, request.predecessor.issuedAtSeconds, ecAuthorizationNow_, predecessor, validate);
      CO_RETURN_ON_ERROR(active);
      activation = *active;
      if (position)
        incomingWindow = Lifetime{request.predecessor.issuedAtSeconds, request.predecessor.expiresAtSeconds};
    }
    std::string windowKey(reinterpret_cast<const char *>(plan->digest().data()), plan->digest().size());
    windowKey.push_back(static_cast<char>(position));
    const uint16_t blockBit = uint16_t{1} << block;
    CO_RETURN_ON_ERROR(ecHelpers_->enterBlock(windowKey, blockBit, plan->input().maxBlocksInFlight));
    auto releaseWindow = folly::makeGuard([&] { ecHelpers_->leaveBlock(windowKey, blockBit); });
    const auto binding = helperBinding(*verified, identity);
    // RocksDB cold fence loading runs on the separate helper executor. Do not
    // register a target here or keep any DB transaction across a remote await.
    auto grantExpires = context ? 0 : verified->expires();
    if (incomingWindow) grantExpires = std::min(grantExpires, incomingWindow->expires);
    auto wait = clock.scopeWait(budget, config_.ec_scope_load_wait_ms(), activation, grantExpires);
    CO_RETURN_ON_ERROR(wait);
    CO_RETURN_ON_ERROR(scope->first->prepareWait(binding, *wait));
    CO_RETURN_ON_ERROR(validate());
    auto ticket = scope->first->tryAdmit(binding);
    CO_RETURN_ON_ERROR(ticket);
    const auto check = [&](std::optional<uint64_t> sampled = std::nullopt) -> Result<Void> {
      RETURN_ON_ERROR(validate(sampled));
      return ticket->checkExecution();
    };
    auto readResponse = co_await readEcHelperSource(*verified, target, budget, check);
    CO_RETURN_ON_ERROR(readResponse);
    CO_RETURN_ON_ERROR(check());
    if (readResponse->blockIndex != block) co_return makeError(StatusCode::kDataCorruption);
    auto computed = verified->advance(*plan, repairBlock(std::move(request.packet)), *readResponse);
    CO_RETURN_ON_ERROR(computed);
    std::string{}.swap(readResponse->payload.data);
    const auto now = context ? 0 : ecAuthorizationNow_();
    // The issuing time itself must be covered by both local grants, even
    // at the first helper where there is no incoming proof to constrain it.
    CO_RETURN_ON_ERROR(context ? check() : check(now));
    auto packet = helperPacket(std::move(*computed));
    auto stamp =
        ec_helper_detail::stamp(*ecHelpers_->key, *plan, packet, now, grantExpires,
                                budget.bootDeadlineMicros.has_value(), context ? &*context : nullptr);
    CO_RETURN_ON_ERROR(stamp);
    EcHelperHopResult result;
    if (position == 9) {
      result.packet = std::move(packet);
      result.finalStamp = std::move(*stamp);
    } else {
      const auto &next = plan->input().sources[position + 1].endpoint;
      const auto version = request.routeVersions[position + 1];
      auto address = ecHelperAddress(next, version, transportType);
      CO_RETURN_ON_ERROR(address);
      request.packet = std::move(packet);
      request.predecessor = std::move(*stamp);
      // The new stamp was issued inside both local grants and the incoming
      // proof, and is capped by the earliest of their expirations.
      const client::EcWorkerWindow window{request.predecessor.issuedAtSeconds, request.predecessor.expiresAtSeconds};
      const auto options = [&]() -> Result<net::UserRequestOptions> {
        RETURN_ON_ERROR(check());
        return ec_helper_detail::requestOptions(budget, transportType, window, ecHelperQueueClock_, clock.fence());
      };
      // The request and ticket stay owned until the selected transport
      // returns. A timeout is not a drain certificate.
      if (!budget.canForward()) co_return makeError(StorageClientCode::kTimeout);
      auto forward = [&]() -> CoTryTask<EcHelperHopRsp> {
        if (!budget.bootDeadlineMicros) {
          auto opts = options();
          CO_RETURN_ON_ERROR(opts);
          co_return co_await ecHelpers_->messenger.executeEcHelper(*address, request, &*opts);
        }
        auto prepare = [&](const EcHelperClockPrepareReq &probe) -> CoTryTask<EcHelperClockPrepareRsp> {
          auto probeOptions = options();
          CO_RETURN_ON_ERROR(probeOptions);
          co_return co_await ecHelpers_->messenger.prepareEcHelperClock(*address, probe, &*probeOptions);
        };
        const auto end = ec_helper_detail::forwardBootDeadline(budget);
        const auto mode =
            config_.ec_helper_shorten_forward_budget() ? kEcHelperClockReturnCeiling : kEcHelperClockReturn;
        auto confirmation = co_await client::prepareEcHelperClockExchange(
            end, plan->digest(), block, position + 1, mode, request.helpers[position + 1], prepare);
        CO_RETURN_ON_ERROR(confirmation);
        CO_RETURN_ON_ERROR(check());
        auto current = ecHelperAddress(next, version, transportType);
        CO_RETURN_ON_ERROR(current);
        if (*current != *address) co_return makeError(StorageClientCode::kRoutingVersionMismatch);
        auto mac = ec_helper_detail::clockForwardMac(*ecHelpers_->key, *confirmation, request.predecessor);
        CO_RETURN_ON_ERROR(mac);
        EcClockedHelperReq clocked{*confirmation, std::move(request), *mac};
        auto execOptions = options();
        CO_RETURN_ON_ERROR(execOptions);
        co_return co_await ecHelpers_->messenger.executeClockedEcHelper(*address, clocked, &*execOptions);
      };
      auto response = co_await forward();
      CO_RETURN_ON_ERROR(response);
      CO_RETURN_ON_ERROR(response->result);
      result = std::move(*response->result);
      if (result.packet.blockIndex != block) co_return makeError(StatusCode::kDataCorruption);
      const auto finalProof = [&](uint64_t now, uint64_t) {
        return verifyEcHelperFinal(*ecHelpers_->key, *plan, result, now, budget.bootDeadlineMicros.has_value());
      };
      if (!context) {
        CO_RETURN_ON_ERROR(co_await verifyEcHelperProofWhenActive(budget, result.finalStamp.issuedAtSeconds,
                                                                  ecAuthorizationNow_, finalProof, check));
      }
    }
    const auto finalFences = [&]() -> Result<Void> {
      RETURN_ON_ERROR(checkTarget());
      return ticket->checkExecution();
    };
    if (context) {
      CO_RETURN_ON_ERROR(verifyEcHelperFinal(*ecHelpers_->key, *plan, result, 0, true, &*context));
      CO_RETURN_ON_ERROR(finalFences());
      auto time = clock.sample();
      CO_RETURN_ON_ERROR(time);
      if (budget.expired()) co_return makeError(StorageClientCode::kTimeout);
      CO_RETURN_ON_ERROR(checkAt(*time));
    } else {
      CO_RETURN_ON_ERROR(ec_helper_detail::recheckFinalHandoff(
          result.finalStamp, budget, ecAuthorizationNow_, finalFences, checkAt));
    }
    // Owned response construction and the last route/expiry checks happen
    // before ticket destruction. No response is a drain or publication proof.
    co_return result;
  } catch (const std::bad_alloc &) {
    co_return makeError(StatusCode::kNotEnoughMemory);
  } catch (const std::exception &) {
    co_return makeError(StatusCode::kIOError, "helper failed; operation remains pinned for durable reconciliation");
  } catch (...) {
    co_return makeError(StatusCode::kIOError, "helper failed with an unknown exception");
  }
}

}  // namespace hf3fs::storage
