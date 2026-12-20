#include "EcRmwTransport.h"

#include <type_traits>

#include <folly/experimental/coro/WithCancellation.h>

#include "client/storage/EcQueuedSend.h"
#include "common/serde/ClientContext.h"
#include "fbs/meta/Service.h"
#include "fbs/storage/Service.h"

namespace hf3fs::storage::client {
namespace {
Result<Void> ready(const net::Address &a, const EcRequestControl &c, bool metaControl) {
  const bool matching = c.transport == EcRequestControl::TransportPolicy::TcpOnly
                            ? a.type == net::Address::TCP
                            : c.transport == EcRequestControl::TransportPolicy::RdmaOnly &&
                                  a.type == net::Address::RDMA && !metaControl;
  if (!matching ||
      c.deadline == std::chrono::steady_clock::time_point::max())
    return makeError(StatusCode::kInvalidArg);
  if (c.workerReceiver && (!metaControl || c.workerWindow || !c.helperBootDeadlineMicros))
    return makeError(StatusCode::kInvalidArg, "only worker Bind accepts an exclusive receiver clock fence");
  if (c.cancellation.isCancellationRequested()) return makeError(StorageClientCode::kRequestCanceled);
  const auto now = std::chrono::steady_clock::now();
  if (now >= c.deadline) return makeError(StorageClientCode::kTimeout);
  if (c.deadline - now > std::chrono::seconds(300))
    return makeError(StatusCode::kInvalidArg);
  if (c.workerReceiver) {
    auto remaining = EcQueuedSend(c).remaining();
    RETURN_ON_ERROR(remaining);
  }
  return Void{};
}
Status normalized(Status error, bool unknown) {
  if (unknown) return error.convert(StorageCode::kEcSealOutcomeUnknown);
  if (error.code() == RPCCode::kTimeout) return error.convert(StorageClientCode::kTimeout);
  return error;
}
}  // namespace

Result<net::UserRequestOptions> ec_rmw_detail::requestOptions(const net::Address &address,
                                                              const EcRequestControl &control,
                                                              bool metaControl) {
  RETURN_ON_ERROR(ready(address, control, metaControl));
  net::UserRequestOptions options;
  options.firstWrite = std::make_shared<EcQueuedSend>(control);
  CHECK_RESULT(remaining, options.firstWrite->remaining());
  options.timeout = remaining;
  options.sendRetryTimes = 0;
  options.requireRdma = address.type == net::Address::RDMA;
  return options;
}

template <class Req, class Rsp, auto Method>
CoTryTask<Rsp> EcRmwTransport::call(std::shared_ptr<EcRmwTransport> self,
                                    net::Address address,
                                    Req request,
                                    EcRequestControl control,
                                    bool irreversible) {
  bool dispatched = false;
  try {
    constexpr bool metaControl = std::is_same_v<Req, meta::BindEcRmwOutputReq>;
    auto options = ec_rmw_detail::requestOptions(address, control, metaControl);
    if (!options) co_return makeError(normalized(std::move(options.error()), false));
    auto context = self->client_.serdeCtx(address);
    dispatched = true;
    // Native finite Waiter completes before the frame/request/control dies.
    // Cancellation cannot abandon a borrowed request or falsely report drain.
    auto result = co_await folly::coro::co_withCancellation({}, Method(context, request, &*options, nullptr));
    if (!result) co_return makeError(normalized(std::move(result.error()), irreversible));
    auto checked = ready(address, control, metaControl);
    if (!checked) co_return makeError(normalized(std::move(checked.error()), irreversible));
    co_return std::move(*result);
  } catch (const std::bad_alloc &) {
    co_return makeError(dispatched && irreversible ? StorageCode::kEcSealOutcomeUnknown : StatusCode::kNotEnoughMemory);
  } catch (...) {
    co_return makeError(dispatched && irreversible ? StorageCode::kEcSealOutcomeUnknown : StatusCode::kIOError);
  }
}
template <class Req, auto Method>
CoTryTask<EcRmwStatus> EcRmwTransport::status(std::shared_ptr<EcRmwTransport> self,
                                              net::Address a,
                                              Req request,
                                              EcRequestControl control,
                                              Uuid id,
                                              EcSha256 digest,
                                              bool irreversible) {
  auto result = co_await call<Req, EcRmwStatusRsp, Method>(std::move(self),
                                                           a,
                                                           std::move(request),
                                                           std::move(control),
                                                           irreversible);
  if (!result) co_return makeError(std::move(result.error()));
  if (!result->result) co_return makeError(std::move(result->result.error()));
  if (result->result->planId != id || result->result->planDigest != digest)
    co_return makeError(irreversible ? StorageCode::kEcSealOutcomeUnknown : StatusCode::kTokenMismatch);
  co_return std::move(*result->result);
}
CoTryTask<EcRmwStatus> EcRmwTransport::install(net::Address a, EcRmwInstallReq request, EcRequestControl control) {
  const auto id = request.plan.input.planId;
  const auto digest = request.grant.claims.planDigest;
  return status<EcRmwInstallReq, StorageSerde<>::installEcRmw<serde::ClientContext>>(shared_from_this(),
                                                                                     a,
                                                                                     std::move(request),
                                                                                     std::move(control),
                                                                                     id,
                                                                                     digest,
                                                                                     false);
}
CoTryTask<EcRmwStatus> EcRmwTransport::put(net::Address a, EcRmwPutReq request, EcRequestControl control) {
  const auto id = request.planId;
  const auto digest = request.grant.claims.planDigest;
  return status<EcRmwPutReq, StorageSerde<>::putEcRmw<serde::ClientContext>>(shared_from_this(),
                                                                             a,
                                                                             std::move(request),
                                                                             std::move(control),
                                                                             id,
                                                                             digest,
                                                                             false);
}
CoTryTask<EcRmwStatus> EcRmwTransport::action(net::Address a, EcRmwActionReq request, EcRequestControl control) {
  const auto id = request.planId;
  const auto digest = request.grant.claims.planDigest;
  const bool submit = request.action == EcRmwActionRequest::Submit;
  return status<EcRmwActionReq, StorageSerde<>::actionEcRmw<serde::ClientContext>>(shared_from_this(),
                                                                                   a,
                                                                                   std::move(request),
                                                                                   std::move(control),
                                                                                   id,
                                                                                   digest,
                                                                                   submit);
}
CoTryTask<meta::BindEcRmwOutputRsp> EcRmwTransport::bind(net::Address a,
                                                         meta::BindEcRmwOutputReq request,
                                                         EcRequestControl control) {
  return call<meta::BindEcRmwOutputReq,
              meta::BindEcRmwOutputRsp,
              meta::MetaSerde<>::bindEcRmwOutput<serde::ClientContext>>(shared_from_this(),
                                                                        a,
                                                                        std::move(request),
                                                                        std::move(control),
                                                                        true);
}
}  // namespace hf3fs::storage::client
