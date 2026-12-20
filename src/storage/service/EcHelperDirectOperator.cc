#include <algorithm>
#include <chrono>
#include <folly/ScopeGuard.h>
#include <folly/experimental/coro/Sleep.h>
#include <type_traits>

#include "client/storage/EcGrantActivation.h"
#include "client/storage/EcHelperClockExchange.h"
#include "common/utils/SemaphoreGuard.h"
#include "fbs/storage/EcStageValidationV2.h"
#include "storage/ec_helper/EcHelperForward.h"
#include "storage/ec_helper/EcHelperHopClock.h"
#include "storage/ec_helper/EcHelperPrefixWait.h"
#include "storage/ec_helper/EcHelperProofActivation.h"
#include "storage/ec_helper/EcHelperSource.h"
#include "storage/ec_repair/EcHelperDirectFrame.h"
#include "storage/service/Components.h"
#include "storage/service/EcHelperDirectForward.h"
#include "storage/service/StorageOperator.h"

namespace hf3fs::storage {
namespace {
Uuid directUuid(const std::array<uint8_t, 16> &value) {
  auto out = Uuid::zero();
  std::copy(value.begin(), value.end(), std::begin(out.data));
  return out;
}
EcFragmentAccessV2 directAccess(const EcRepairFragment &fragment, ChainVer version) {
  EcFragmentAccessV2 access;
  access.identity = fragment.identity;
  access.operationId = fragment.operationId;
  access.vChainId = {fragment.endpoint.chainId, version};
  access.targetId = fragment.endpoint.targetId;
  access.integrity = fragment.integrity;
  return access;
}
auto directUnknown() {
  return makeError(StorageCode::kEcSealOutcomeUnknown);
}
}  // namespace

CoTryTask<EcHelperDirectHopRsp> StorageOperator::executeEcHelperDirect(const EcHelperDirectHopReq &request,
                                                                     net::Address::Type transportType) {
  if (config_.require_ec_helper_clock_handshake() || request.version != kEcHelperDirectVersion ||
      request.delegation.directGrant.claims.version != kEcHelperDirectVersion ||
      std::any_of(request.helpers.begin(), request.helpers.end(),
                  [](const auto &h) { return h.claims.version != kEcHelperVersion; }) ||
      std::any_of(request.reads.begin(), request.reads.end(),
                  [](const auto &d) { return d.claims.version != kEcGrantVersionV2; }))
    co_return EcHelperDirectHopRsp{.result = makeError(StatusCode::kInvalidArg, "legacy direct method unavailable for this request")};
  const auto budget = EcHelperDeadline::receive(request.deadlineUnixMillis, config_.ec_helper_clock_uncertainty_ms());
  co_return co_await dispatchEcHelperDirect(request, budget, transportType);
}

CoTryTask<EcHelperDirectHopRsp> StorageOperator::dispatchEcHelperDirect(const EcHelperDirectHopReq &request,
                                                                      std::optional<EcHelperDeadline> budget,
                                                                      net::Address::Type transportType) {
  EcHelperDirectHopRsp response;
  if (transportType != net::Address::TCP && transportType != net::Address::RDMA) {
    response.result = makeError(StatusCode::kInvalidArg, "direct helper requires explicit TCP or RDMA ingress");
    co_return response;
  }
  if (!ecHelpers_) {
    response.result = makeError(StatusCode::kAuthenticationFail);
    co_return response;
  }
  if (request.packet.nextHelper >= 10 || request.packet.blockIndex >= 16 ||
      request.packet.outputs[0].data.size() > kEcIntegrityBlockBytes ||
      request.packet.outputs[1].data.size() > kEcIntegrityBlockBytes) {
    response.result = makeError(StatusCode::kInvalidArg);
    co_return response;
  }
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
    response.result = makeError(StorageClientCode::kResourceBusy);
    co_return response;
  }
  auto release = folly::makeGuard([this] { ecHelpers_->budget.signal(); });
  try {
    // Copy only after bounded admission. A network waiter disappearing cannot
    // cancel these owned frames or destroy their tickets while a child runs.
    response.result = co_await folly::coro::co_withCancellation(
        CancellationToken{}, executeEcHelperDirectOwned(request, *budget, transportType).scheduleOn(&ecHelpers_->executor));
  } catch (...) {
    // Includes construction/await/response failures outside the owned body.
    // Conservatively retain uncertainty even if this particular copy failed early.
    response.result = directUnknown();
  }
  co_return response;
}

CoTryTask<EcHelperDirectHopResult> StorageOperator::executeEcHelperDirectOwned(
    EcHelperDirectHopReq owned,
    EcHelperDeadline budget,
    net::Address::Type transportType) {
  bool dispatchedMutation = false;
  // The stored closure and all referenced locals outlive this immediately joined
  // task. No callback, borrowed request, or observer is handed to background work.
  auto run = [&]() -> CoTryTask<EcHelperDirectHopResult> {
    const auto &request = owned;
    auto made = EcRepairPlan::create(request.plan);
    CO_RETURN_ON_ERROR(made);
    auto plan = std::move(*made);
    ec_helper_direct_detail::DirectFrame frame(*ecHelpers_->key, *plan, request);
    CO_RETURN_ON_ERROR(frame.requestCheck());
    const auto position = request.packet.nextHelper;
    const auto block = request.packet.blockIndex;
    if (budget.expired()) co_return makeError(StorageClientCode::kTimeout);
    const auto &source = plan->input().sources[position];
    const auto route = request.sourceRouteVersions[position];
    auto selected = ecTarget({source.endpoint.chainId, route}, source.endpoint.targetId, false);
    CO_RETURN_ON_ERROR(selected);
    auto target = *selected;
    if (!target->storageTarget->usesEcStagingEngine()) co_return makeError(StorageCode::kTargetStateInvalid);
    auto scope = target->storageTarget->ecScopeState();
    CO_RETURN_ON_ERROR(scope);
    const auto identity = scope->second;
    const auto localTarget = [&] {
      return EcLocalTargetV2{directUuid(identity.engine), directUuid(identity.incarnation), target->vChainId,
                             target->targetId, components_.appInfo.nodeId};
    };
    const auto checkTarget = [&]() -> Result<Void> {
      if (budget.expired()) return makeError(StorageClientCode::kTimeout);
      RETURN_ON_ERROR(validateEcTarget(target, false));
      return target->storageTarget->checkEcScopeTarget(identity);
    };
    CO_RETURN_ON_ERROR(checkTarget());
    const EcHelperHopClock clock(request.helpers[position], ecReadAuthorization_, ecAuthorizationNow_);
    auto sampledTime = clock.sample();
    CO_RETURN_ON_ERROR(sampledTime);
    const auto verified = EcHelperSource::verify(*plan, position, block, route, request.helpers[position],
                                                 request.reads[position], *ecHelpers_->key,
                                                 components_.sharedEcCapabilityKey(), localTarget(), *sampledTime);
    CO_RETURN_ON_ERROR(verified);
    CO_RETURN_ON_ERROR(clock.constrain(budget, *verified, components_.getEcCapabilityKey()));
    const auto deadline = budget.localDeadline;
    const auto checkSource = [&](uint64_t now) -> Result<Void> {
      RETURN_ON_ERROR(checkTarget());
      return verified->recheck(ecHelpers_->key.get(), components_.getEcCapabilityKey(), localTarget(), now);
    };
    const auto predecessor = [&](uint64_t proofTime, uint64_t now) -> Result<Void> {
      RETURN_ON_ERROR(checkSource(now));
      return frame.authenticate(proofTime);
    };
    const auto grantsActive = [&](uint64_t now) -> Result<Void> {
      RETURN_ON_ERROR(checkSource(now));
      return ec_helper_direct_detail::verifyDirectGrantAndRequestTimes(*ecHelpers_->key, *plan, request, now);
    };
    EcHelperProofActivation activation;
    if (clock.receiver()) {
      auto time = clock.sample();
      CO_RETURN_ON_ERROR(time);
      CO_RETURN_ON_ERROR(frame.authenticate(*time));
    } else {
      auto active = co_await verifyEcHelperProofWhenActive(
          budget, request.predecessor.issuedAtSeconds, ecAuthorizationNow_, predecessor, grantsActive);
      CO_RETURN_ON_ERROR(active);
      activation = *active;
    }
    // Recheck every grant and predecessor lifetime after waits without
    // rehashing the authenticated packet or descriptor.
    const auto checkAt = [&](EcGrantTime now) -> Result<Void> {
      RETURN_ON_ERROR(verified->recheck(ecHelpers_->key.get(), components_.getEcCapabilityKey(), localTarget(), now));
      return frame.current(now);
    };
    const auto validate = [&](std::optional<uint64_t> sampled = std::nullopt) -> Result<Void> {
      RETURN_ON_ERROR(checkTarget());
      CHECK_RESULT(time, clock.sample(sampled));
      return checkAt(time);
    };
    std::string windowKey(reinterpret_cast<const char *>(plan->digest().data()), plan->digest().size());
    windowKey.push_back(static_cast<char>(position));
    const auto bit = uint16_t(uint16_t{1} << block);
    CO_RETURN_ON_ERROR(ecHelpers_->enterBlock(windowKey, bit, plan->input().maxBlocksInFlight));
    auto releaseWindow = folly::makeGuard([&] { ecHelpers_->leaveBlock(windowKey, bit); });
    const auto binding = helperBinding(*verified, identity);
    ec_helper_direct_detail::InputWindow window{};
    if (!clock.receiver()) window = ec_helper_direct_detail::inputWindow(*plan, request);
    auto wait = clock.scopeWait(budget, config_.ec_scope_load_wait_ms(), activation, window.expiresAtSeconds);
    CO_RETURN_ON_ERROR(wait);
    CO_RETURN_ON_ERROR(scope->first->prepareWait(binding, *wait));
    CO_RETURN_ON_ERROR(validate());
    auto ticket = scope->first->tryAdmit(binding);
    CO_RETURN_ON_ERROR(ticket);
    const auto check = [&](std::optional<uint64_t> sampled = std::nullopt) -> Result<Void> {
      RETURN_ON_ERROR(validate(sampled));
      return ticket->checkExecution();
    };
    const auto address = [&](const EcScopeEndpoint &endpoint, ChainVer version) -> Result<net::Address> {
      return ecHelperAddress(endpoint, version, transportType);
    };
    const auto options = [&]() -> Result<net::UserRequestOptions> {
      RETURN_ON_ERROR(check());
      return ec_helper_detail::requestOptions(budget, transportType, {window.issuedAtSeconds, window.expiresAtSeconds},
                                              ecHelperQueueClock_, clock.fence());
    };
    auto local = co_await readEcHelperSource(*verified, target, budget, check);
    CO_RETURN_ON_ERROR(local);
    CO_RETURN_ON_ERROR(check());
    // Authentication (including any delayed recheck) has finished. Moving
    // this aggregate transfers the private accumulators and copies the scalar
    // blockIndex and nextHelper still used by the frame. Only the computed
    // packet supplies output bytes for forwarding or completion.
    auto computed = verified->advance(*plan, repairBlock(std::move(owned.packet)), *local);
    CO_RETURN_ON_ERROR(computed);
    std::string{}.swap(local->payload.data);
    auto packet = helperPacket(std::move(*computed));
    EcHelperDirectHopResult result;
    if (position != 9) {
      auto time = clock.sample();
      CO_RETURN_ON_ERROR(time);
      auto stamp = frame.forward(packet, *time);
      CO_RETURN_ON_ERROR(stamp);
      // A local rollback after signing must not send the new stamp early.
      window.issuedAtSeconds = std::max(window.issuedAtSeconds, stamp->issuedAtSeconds);
      const auto &next = plan->input().sources[position + 1].endpoint;
      const auto version = request.sourceRouteVersions[position + 1];
      auto nextAddress = address(next, version);
      CO_RETURN_ON_ERROR(nextAddress);
      auto forwarded = makeForwardedEcHelperDirectRequest(request, std::move(packet), std::move(*stamp));
      if (!budget.canForward()) co_return makeError(StorageClientCode::kTimeout);
      auto forward = [&]() -> CoTryTask<EcHelperDirectHopRsp> {
        if (!budget.bootDeadlineMicros) {
          auto opts = options();
          CO_RETURN_ON_ERROR(opts);
          dispatchedMutation = true;
          co_return co_await ecHelpers_->messenger.executeEcHelperDirect(*nextAddress, forwarded, &*opts);
        }
        auto prepare = [&](const EcHelperClockPrepareReq &probe) -> CoTryTask<EcHelperClockPrepareRsp> {
          auto probeOptions = options();
          CO_RETURN_ON_ERROR(probeOptions);
          co_return co_await ecHelpers_->messenger.prepareEcHelperClock(*nextAddress, probe, &*probeOptions);
        };
        const auto end = ec_helper_detail::forwardBootDeadline(budget);
        const auto mode =
            config_.ec_helper_shorten_forward_budget() ? kEcHelperClockDirectCeiling : kEcHelperClockDirect;
        auto confirmation = co_await client::prepareEcHelperClockExchange(
            end, plan->digest(), block, position + 1, mode, forwarded.helpers[position + 1], prepare);
        CO_RETURN_ON_ERROR(confirmation);
        CO_RETURN_ON_ERROR(check());
        auto current = address(next, version);
        CO_RETURN_ON_ERROR(current);
        if (*current != *nextAddress) co_return makeError(StorageClientCode::kRoutingVersionMismatch);
        auto mac = ec_helper_detail::clockForwardMac(*ecHelpers_->key, *confirmation, forwarded.predecessor);
        CO_RETURN_ON_ERROR(mac);
        EcClockedHelperDirectReq clocked{*confirmation, std::move(forwarded), *mac};
        auto execOptions = options();
        CO_RETURN_ON_ERROR(execOptions);
        dispatchedMutation = true;
        co_return co_await ecHelpers_->messenger.executeClockedEcHelperDirect(*nextAddress, clocked, &*execOptions);
      };
      auto response = co_await forward();
      CO_RETURN_ON_ERROR(response);
      CO_RETURN_ON_ERROR(response->result);
      result = std::move(*response->result);
    } else {
      // advance() verified every completed target, including masked ones.
      // Only the owning string moves in helperPacket() intervene. Check the
      // converted header and extents now and the full bytes again in complete()
      // after the target calls have returned the buffers.
      CO_RETURN_ON_ERROR(EcRepairBlockCore::validate(*plan, packet, 10));
      const auto start = uint64_t(block) * kEcIntegrityBlockBytes;
      // A target may still be on the preceding tick even after every helper
      // has admitted this block. Retry only a matching refusal that precedes
      // target admission. Keep the original deadline, route and request bytes.
      const auto exchange = [&]<class Wire>(uint8_t i, const Wire &wire, bool &retried) -> CoTryTask<EcStageStateV2> {
        const auto &targetEndpoint = plan->input().targets[i].endpoint;
        const auto version = request.targetRouteVersions[i];
        auto initial = address(targetEndpoint, version);
        CO_RETURN_ON_ERROR(initial);
        for (;;) {
          auto opts = options();
          CO_RETURN_ON_ERROR(opts);
          const auto send = [&] {
            if constexpr (std::is_same_v<Wire, EcAppendStageV2Req>) {
              dispatchedMutation = true;
              return ecHelpers_->messenger.appendEcStageV2(*initial, wire, &*opts);
            } else {
              static_assert(std::is_same_v<Wire, EcQueryStageV2Req>);
              return ecHelpers_->messenger.queryEcStageV2(*initial, wire, &*opts);
            }
          };
          auto response = co_await send();
          CO_RETURN_ON_ERROR(response);
          if (!serde::equals(response->tag, wire.request.tag)) co_return directUnknown();
          if (response->result) {
            CO_RETURN_ON_ERROR(validateEcStageStateV2(*response->result, wire.request, wire.grant.claims));
            CO_RETURN_ON_ERROR(check());
            CO_RETURN_ON_ERROR(address(targetEndpoint, version));
            co_return std::move(*response->result);
          }
          const auto delay = ecGrantDelay(response->result.error());
          if (clock.receiver() || !delay || retried || !budget.bootDeadlineMicros)
            co_return makeError(response->result.error());
          retried = true;
          CO_RETURN_ON_ERROR(check());
          if (client::ecHelperClockRemainingMicros(*budget.bootDeadlineMicros) <= uint64_t(delay->count()) * 1000)
            co_return makeError(StorageClientCode::kTimeout);
          SemaphoreGuard slot(client::ecHelperClockActivationWaiters());
          if (!slot.tryWait()) co_return makeError(StorageClientCode::kResourceBusy);
          const client::EcRequestControl control{deadline, {}};
          CO_RETURN_ON_ERROR(co_await client::waitOneGrantTick(control, *delay));
          auto current = address(targetEndpoint, version);
          CO_RETURN_ON_ERROR(current);
          if (*current != *initial) co_return makeError(StorageClientCode::kRoutingVersionMismatch);
        }
      };
      // One Query retry per allocation across all prefix rounds.
      std::array<bool, 2> retriedQuery{};
      bool ready = false;
      // Query is only a hint for ordering. Every selected target still receives
      // the actual original Append, including when its prefix is already ahead.
      // At most 64 rounds; sleep yields the helper executor, never a disk worker
      // or window mutex. Missing lower blocks fail instead of creating new IDs.
      uint8_t lagging = 0;
      EcHelperPrefixWait waitForPrefix;
      for (uint32_t round = 0; round != 64; ++round) {
        bool allReady = true;
        const auto first = lagging;
        const auto count = plan->input().targetCount;
        for (uint8_t n = 0; n != count; ++n) {
          const auto i = uint8_t((first + n) % count);
          if (!(request.activeTargetMask & (uint8_t{1} << i))) continue;
          const auto &fragment = plan->input().targets[i];
          EcQueryStageV2Req query;
          query.request = directAccess(fragment, request.targetRouteVersions[i]);
          query.grant = request.delegation.queryGrants[i];
          auto observed = co_await exchange(i, query, retriedQuery[i]);
          CO_RETURN_ON_ERROR(observed);
          if (observed->state != 1 || observed->needsReconcile) co_return directUnknown();
          // Probe all active allocations once. On retries, a single lagging
          // prefix vetoes the round. Probe that target first next time. No
          // positive observation carries over to the round allowing Append.
          if (observed->prefixBytes < start) {
            if (allReady) lagging = i;
            allReady = false;
            if (round != 0) break;
          }
        }
        if (allReady) {
          ready = true;
          break;
        }
        CO_RETURN_ON_ERROR(check());
        if (round == 63) break;
        // A hint can shorten a wait, never authorize an Append. Keep the
        // token across retries until consumed, then watch the other target.
        if (plan->input().maxBlocksInFlight > 1 && waitForPrefix.needsWatch())
          waitForPrefix.wake = ecHelpers_->watchPredecessor(windowKey, block, request.activeTargetMask);
        if (waitForPrefix.shouldSleep()) {
          std::optional<uint64_t> bootLeft;
          if (budget.bootDeadlineMicros) bootLeft = client::ecHelperClockRemainingMicros(*budget.bootDeadlineMicros);
          const auto delay = ecHelperPrefixDelay(round, deadline - EcHelperDeadline::Clock::now(), bootLeft);
          if (delay <= delay.zero()) co_return makeError(StorageClientCode::kTimeout);
          co_await folly::coro::co_withCancellation(*waitForPrefix.wake, folly::coro::sleepReturnEarlyOnCancel(delay));
        }
        waitForPrefix.finishRound();
        CO_RETURN_ON_ERROR(check());
      }
      if (!ready) co_return makeError(StorageClientCode::kTimeout, "direct helper prefix wait exhausted");
      std::array<EcStageStateV2, 2> appended{};
      for (uint8_t i = 0; i != plan->input().targetCount; ++i) {
        if (!(request.activeTargetMask & (uint8_t{1} << i))) continue;
        const auto &fragment = plan->input().targets[i];
        EcAppendStageV2Req append;
        append.request = directAccess(fragment, request.targetRouteVersions[i]);
        append.grant = request.delegation.appendGrants[i];
        append.blockIndex = block;
        append.payload.data = std::move(packet.outputs[i].data);
        bool retried = false;
        auto response = co_await exchange(i, append, retried);
        CO_RETURN_ON_ERROR(response);
        appended[i] = std::move(*response);
        // Keep the authenticated complete packet for finish's hash validation.
        packet.outputs[i].data = std::move(append.payload.data);
      }
      auto time = clock.sample();
      CO_RETURN_ON_ERROR(time);
      auto finished = frame.complete(packet, std::move(appended), *time);
      CO_RETURN_ON_ERROR(finished);
      if (plan->input().maxBlocksInFlight > 1)
        ecHelpers_->notifySuccessor(windowKey, block, request.activeTargetMask);
      result = std::move(*finished);
    }
    const auto finalProof = [&](uint64_t now, uint64_t) {
      return frame.verifyResult(result, now);
    };
    if (clock.receiver()) {
      auto time = clock.sample();
      CO_RETURN_ON_ERROR(time);
      CO_RETURN_ON_ERROR(frame.verifyResult(result, *time));
    } else {
      CO_RETURN_ON_ERROR(co_await verifyEcHelperProofWhenActive(budget, result.finalStamp.issuedAtSeconds,
          ecAuthorizationNow_, finalProof, check));
    }
    const auto finalFences = [&]() -> Result<Void> {
      RETURN_ON_ERROR(checkTarget());
      return ticket->checkExecution();
    };
    if (clock.receiver()) {
      CO_RETURN_ON_ERROR(finalFences());
      auto time = clock.sample();
      CO_RETURN_ON_ERROR(time);
      if (budget.expired()) co_return makeError(StorageClientCode::kTimeout);
      CO_RETURN_ON_ERROR(checkAt(*time));
    } else {
      CO_RETURN_ON_ERROR(ec_helper_detail::recheckFinalHandoff(
          result.finalStamp, budget, ecAuthorizationNow_, finalFences, checkAt));
    }
    co_return result;
  };
  try {
    auto result = co_await run();
    if (!result && dispatchedMutation) co_return directUnknown();
    co_return result;
  } catch (const std::bad_alloc &) {
    if (dispatchedMutation) co_return directUnknown();
    co_return makeError(StatusCode::kNotEnoughMemory);
  } catch (...) {
    if (dispatchedMutation) co_return directUnknown();
    co_return makeError(StatusCode::kIOError);
  }
}
}  // namespace hf3fs::storage
