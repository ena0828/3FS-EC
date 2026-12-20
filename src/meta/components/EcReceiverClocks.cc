#include "EcReceiverClocks.h"

#include "EcPublicationWindow.h"
#include "client/storage/StorageClient.h"
#include "fbs/storage/EcBootClock.h"

namespace hf3fs::meta::server {

Result<Void> EcReceiverClocks::check() const {
  if (samples_.empty()) return makeError(StatusCode::kTokenMismatch, "missing receiver samples");
  if (cancellation_.isCancellationRequested()) return makeError(StorageClientCode::kRequestCanceled);
  // Issuer-local bound across collection and commit. This does not measure
  // the remote clock. Storage always enforces its own original window.
  const auto now = storage::ecHelperBootMicros();
  if (!now || *now < started_ || *now - started_ >= lifetime_ || std::chrono::steady_clock::now() >= deadline_)
    return makeError(MetaCode::kOperationTimeout, "receiver clock collection is no longer current");
  return Void{};
}

const storage::VerifiedEcStageClock *EcReceiverClocks::find(storage::NodeId node) const {
  for (const auto &sample : samples_) {
    if (sample.node() == node) return &sample;
  }
  return nullptr;
}

CoTryTask<EcReceiverClocks> EcReceiverClocks::collect(
    storage::client::StorageClient &client, const storage::EcCapabilityKey &key,
    std::set<storage::NodeId> nodes, uint64_t ttlSeconds, storage::client::EcRequestControl control) {
  if (nodes.empty() || nodes.size() > 24 || !ttlSeconds || ttlSeconds > storage::kEcGrantMaxTtlSeconds ||
      !storage::client::isExplicitEcTransportPolicy(control.transport))
    co_return makeError(StatusCode::kInvalidArg);
  try {
    using SteadyClock = std::chrono::steady_clock;
    EcReceiverClocks clocks;
    const auto started = storage::ecHelperBootMicros();
    if (!started) co_return makeError(MetaCode::kOperationTimeout, "stage issuer clock unavailable");
    clocks.started_ = *started;
    clocks.cancellation_ = control.cancellation;
    clocks.lifetime_ = ttlSeconds * uint64_t{1000000};
    if (control.cancellation.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
    const auto now = SteadyClock::now();
    control.deadline = std::min(control.deadline, now + std::chrono::microseconds(clocks.lifetime_));
    if (now >= control.deadline) co_return makeError(MetaCode::kOperationTimeout);
    clocks.deadline_ = control.deadline;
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
      auto observed = co_await client.sampleEcStageClockControlled(requests[index], control);
      CO_RETURN_ON_ERROR(observed);
      auto verified = storage::verifyEcStageClockSample(key, *observed, requests[index]);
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
    CO_RETURN_ON_ERROR(clocks.check());
    co_return clocks;
  } catch (const std::bad_alloc &) {
    co_return makeError(StatusCode::kNotEnoughMemory);
  } catch (...) {
    co_return makeError(StatusCode::kIOError, "stage clock sampling did not complete");
  }
}

}  // namespace hf3fs::meta::server
