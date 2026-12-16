#include "NativeEcBlockTransport.h"

#include "client/storage/EcRequestControl.h"
#include "fbs/storage/EcStageValidationV2.h"

namespace hf3fs::client::ec {
NativeEcBlockTransport::NativeEcBlockTransport(std::shared_ptr<storage::client::StorageClient> client,
                                               storage::client::EcRpcObservation *observation,
                                               EcStorageTransportPolicy transport)
    : client_(std::move(client)), observation_(observation), transport_(transport) {}
CoTryTask<storage::EcReadBlockResultV2> NativeEcBlockTransport::read(storage::EcReadBlockV2Req request,
                                                                     EcReadControl control) {
  return readOwned(std::move(request), std::move(control), VerifyAt::Transport);
}
CoTryTask<storage::EcReadBlockResultV2> NativeEcBlockTransport::readOwned(storage::EcReadBlockV2Req request,
                                                                          EcReadControl control,
                                                                          VerifyAt verifier) {
  CO_RETURN_ON_ERROR(validateEcStorageTransport(transport_));
  auto client = client_;
  if (!client) co_return makeError(StorageClientCode::kNotInitialized);
  storage::client::EcRequestControl options;
  options.deadline = control.deadline;
  options.cancellation = control.cancellation;
  options.transport = transport_;
  options.observation = observation_;
  if (verifier == VerifyAt::Quorum)
    co_return co_await client->readEcBlockV2Controlled(std::move(request), std::move(options));
  // Standalone and slice reads keep their own request until validation.
  auto result = co_await client->readEcBlockV2Controlled(request, std::move(options));
  CO_RETURN_ON_ERROR(result);
  CO_RETURN_ON_ERROR(storage::validateEcReadBlockV2(*result, request));
  co_return std::move(*result);
}
}  // namespace hf3fs::client::ec
