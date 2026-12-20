#include "EcReceiverClocks.h"

#include "EcPublicationWindow.h"
#include "client/storage/StorageClient.h"
#include "fbs/storage/EcBootClock.h"

namespace hf3fs::meta::server {
namespace {
bool oldSourceUnreachable(status_code_t code) {
  // The Storage client normalizes RPC timeouts, but forwards connection
  // failures from the messenger. Do not treat malformed replies, service
  // refusals, authentication errors or cancellation as missing fragments.
  return code == StorageClientCode::kRoutingError || code == StorageClientCode::kCommError ||
         code == StorageClientCode::kNotAvailable || code == StorageClientCode::kTimeout ||
         code == RPCCode::kTimeout || code == RPCCode::kConnectFailed || code == RPCCode::kSendFailed ||
         code == RPCCode::kSocketError || code == RPCCode::kSocketClosed;
}
}  // namespace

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
  return collectImpl(client, key, std::move(nodes), ttlSeconds, std::move(control), std::nullopt);
}

CoTryTask<EcReceiverClocks> EcReceiverClocks::collectWorker(
    storage::client::StorageClient &client, const storage::EcCapabilityKey &key, storage::NodeId worker,
    SourceNodes sources, uint64_t ttlSeconds, storage::client::EcRequestControl control) {
  return collectImpl(client, key, {worker}, ttlSeconds, std::move(control), sources);
}

CoTryTask<EcReceiverClocks> EcReceiverClocks::collectRead(
    storage::client::StorageClient &client, const storage::EcCapabilityKey &key, SourceNodes sources,
    uint64_t ttlSeconds, storage::client::EcRequestControl control) {
  return collectImpl(client, key, {}, ttlSeconds, std::move(control), sources);
}

Result<storage::EcGrantTime> EcReceiverClocks::limitToWorker(storage::NodeId worker,
                                                            const storage::EcDataWindow &issued) {
  const auto *fresh = find(worker);
  if (!fresh || fresh->window().runtime != issued.runtime || issued.runtime.is_nil())
    return makeError(StatusCode::kAuthenticationFail, "RMW worker runtime changed");
  // Both instants come from the same worker. Charge the entire local
  // collection and commit interval against the remaining duration, even
  // the time spent waiting before the worker took the new sample.
  const auto now = fresh->window().issuedBootMicros;
  if (now < issued.issuedBootMicros || now >= issued.expiresBootMicros || issued.expiresBootMicros - now <= 1)
    return makeError(StatusCode::kAuthenticationFail, "RMW worker window ended");
  lifetime_ = std::min(lifetime_, issued.expiresBootMicros - now - 1);
  RETURN_ON_ERROR(check());
  return storage::EcGrantTime::receiver(issued.runtime, now);
}

CoTryTask<EcReceiverClocks> EcReceiverClocks::collectImpl(
    storage::client::StorageClient &client, const storage::EcCapabilityKey &key,
    std::set<storage::NodeId> nodes, uint64_t ttlSeconds, storage::client::EcRequestControl control,
    std::optional<SourceNodes> sources) {
  if ((!sources && nodes.empty()) || nodes.size() > 24 || !ttlSeconds || ttlSeconds > storage::kEcGrantMaxTtlSeconds ||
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
    const auto worker = nodes.empty() ? storage::NodeId{} : *nodes.begin();
    if (sources) nodes.insert(sources->begin(), sources->end());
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
    std::vector<std::optional<Status>> absent(requests.size());
    auto sample = [&](size_t index) -> CoTryTask<Void> {
      if (control.cancellation.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
      auto call = control;
      const bool oldOnly = sources && requests[index].nodeId != worker;
      // Up to two tolerable timed-out waves consume at most half the
      // original budget in timeout allowances, excluding join overhead.
      if (oldOnly) call.deadline = std::min(control.deadline, SteadyClock::now() + (control.deadline - now) / 4);
      auto observed = co_await client.sampleEcStageClockControlled(requests[index], std::move(call));
      if (!observed && oldOnly && oldSourceUnreachable(observed.error().code())) {
        absent[index].emplace(std::move(observed.error()));
        co_return Void{};
      }
      CO_RETURN_ON_ERROR(observed);
      auto verified = storage::verifyEcStageClockSample(key, *observed, requests[index]);
      CO_RETURN_ON_ERROR(verified);
      received[index].emplace(std::move(*verified));
      co_return Void{};
    };
    CO_RETURN_ON_ERROR(co_await forEachPublicationItem(requests.size(), sample));
    if (control.cancellation.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
    if (SteadyClock::now() >= control.deadline) co_return makeError(MetaCode::kOperationTimeout);
    for (size_t i = 0; i < received.size(); ++i) {
      if (absent[i]) continue;
      auto &verified = received[i];
      if (!verified) co_return makeError(StatusCode::kAuthenticationFail, "missing stage clock observation");
      const auto &w = verified->window();
      clocks.lifetime_ = std::min(clocks.lifetime_, w.expiresBootMicros - w.issuedBootMicros);
      clocks.samples_.push_back(std::move(*verified));
    }
    if (sources) {
      if (worker != storage::NodeId{} && !clocks.find(worker)) co_return makeError(StatusCode::kAuthenticationFail);
      if (std::count_if(sources->begin(), sources->end(), [&](auto node) { return clocks.find(node) != nullptr; }) < 10) {
        for (auto &failure : absent) {
          if (failure) co_return makeError(std::move(*failure));
        }
        co_return makeError(StatusCode::kAuthenticationFail);
      }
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
