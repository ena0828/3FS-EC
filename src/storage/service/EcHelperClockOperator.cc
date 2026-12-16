#include "fbs/storage/EcAuthorizationCrypto.h"
#include "fbs/storage/EcGrantDelay.h"
#include "storage/service/Components.h"
#include "storage/service/StorageOperator.h"

namespace hf3fs::storage {
namespace {
bool networkIngress(net::Address::Type type) {
  return type == net::Address::TCP || type == net::Address::RDMA;
}

template <class Envelope>
Result<EcHelperDeadline> admit(EcHelperRuntime *helpers, const Envelope &wire, uint8_t mode,
                               net::Address::Type ingress) {
  if (!networkIngress(ingress)) return makeError(StatusCode::kInvalidArg);
  if (!helpers) return makeError(StatusCode::kAuthenticationFail);
  const auto &packet = wire.request.packet;
  const auto &binding = wire.confirmation.binding;
  if (binding.operation() != mode || binding.position != packet.nextHelper ||
      binding.block != packet.blockIndex || binding.planDigest != packet.planDigest ||
      wire.request.deadlineUnixMillis != 0)
    return makeError(StatusCode::kInvalidArg, "clock sample and execution differ");
  if (binding.position == 0) {
    if (wire.forwardMac != EcSha256{}) return makeError(StatusCode::kAuthenticationFail);
  } else {
    CHECK_RESULT(mac, ec_helper_detail::clockForwardMac(*helpers->key, wire.confirmation, wire.request.predecessor));
    if (!ec_authorization_detail::Access::constantTimeEqual(mac, wire.forwardMac))
      return makeError(StatusCode::kAuthenticationFail, "clock sample does not match the forwarding helper");
  }
  CHECK_RESULT(end, helpers->clockSamples.consume(binding, wire.confirmation.ticket));
  auto budget = EcHelperDeadline::fromBootDeadline(end);
  if (!budget) return makeError(StorageClientCode::kTimeout);
  return *budget;
}
}  // namespace

CoTryTask<EcHelperClockPrepareRsp> StorageOperator::prepareEcHelperClock(const EcHelperClockPrepareReq &req,
                                                                        net::Address::Type ingress) {
  EcHelperClockPrepareRsp rsp;
  if (!networkIngress(ingress)) {
    rsp.result = makeError(StatusCode::kInvalidArg);
  } else if (!ecHelpers_) {
    rsp.result = makeError(StatusCode::kAuthenticationFail);
  } else {
    const auto now = ecAuthorizationNow_();
    auto authorized = verifyEcClockSampleGrant(*ecHelpers_->key, req.grant, req.binding, components_.appInfo.nodeId, now);
    if (!authorized) {
      rsp.result = makeError(authorized.error().code() == StorageCode::kEcGrantAwaitingActivation
                                 ? ecGrantRefusalAfterCheck(now, ecAuthorizationNow_)
                                 : authorized.error());
    } else {
      rsp.result = ecHelpers_->clockSamples.prepare(req.binding);
    }
  }
  co_return rsp;
}

CoTryTask<EcHelperHopRsp> StorageOperator::executeClockedEcHelper(const EcClockedHelperReq &wire,
                                                                 net::Address::Type ingress) {
  auto budget = admit(ecHelpers_.get(), wire, kEcHelperClockReturn, ingress);
  if (!budget) co_return EcHelperHopRsp{.result = makeError(budget.error())};
  co_return co_await dispatchEcHelper(wire.request, *budget, ingress);
}

CoTryTask<EcHelperDirectHopRsp> StorageOperator::executeClockedEcHelperDirect(const EcClockedHelperDirectReq &wire,
                                                                             net::Address::Type ingress) {
  if (wire.request.version != kEcHelperClockedDirectVersion)
    co_return EcHelperDirectHopRsp{.result = makeError(StatusCode::kInvalidArg)};
  auto budget = admit(ecHelpers_.get(), wire, kEcHelperClockDirect, ingress);
  if (!budget) co_return EcHelperDirectHopRsp{.result = makeError(budget.error())};
  co_return co_await dispatchEcHelperDirect(wire.request, *budget, ingress);
}
}  // namespace hf3fs::storage
