#pragma once

#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>

#include "common/utils/Coroutine.h"

namespace hf3fs::storage {
class EcReceiverClockFence;
}

namespace hf3fs::storage::client {

class EcRpcObservation;

// A worker's authorization can end before the target's data grant. Carry
// only its immutable local time bounds, never a callback into a retired job.
struct EcWorkerWindow {
  uint64_t issuedAtSeconds;
  uint64_t expiresAtSeconds;

  bool contains(uint64_t now) const noexcept { return issuedAtSeconds <= now && now < expiresAtSeconds; }
  bool active() const noexcept {
    using namespace std::chrono;
    const auto now = floor<seconds>(system_clock::now().time_since_epoch()).count();
    return now >= 0 && contains(static_cast<uint64_t>(now));
  }
};

// Local controls only; no changes to EC RPC wire or bearer authorization.
// TCP remains the default. RDMA-only calls retain the native joined timeout
// cleanup, which can outlast the request deadline; no task is detached.
struct EcRequestControl {
  enum class TransportPolicy { Automatic, TcpOnly, RdmaOnly };
  std::chrono::steady_clock::time_point deadline;
  CancellationToken cancellation;
  TransportPolicy transport = TransportPolicy::TcpOnly;
  // Local joined-frame observation only; never retained by the network layer.
  EcRpcObservation *observation = nullptr;
  // The native pipeline supplies its fixed origin across every helper block.
  std::optional<uint64_t> helperBootDeadlineMicros{};
  std::optional<EcWorkerWindow> workerWindow{};
  // Only an executing receiver-clock RMW worker supplies this fence, paired
  // with its own helperBootDeadlineMicros. It never names the remote target's
  // clock and must not coexist with the legacy wall-clock workerWindow.
  // Queued writes retain this small state, not the worker/service or a callback.
  std::shared_ptr<EcReceiverClockFence> workerReceiver{};
};

// Automatic is a legacy routing policy, never an implicit controlled-EC fallback.
constexpr bool isExplicitEcTransportPolicy(EcRequestControl::TransportPolicy policy) noexcept {
  return policy == EcRequestControl::TransportPolicy::TcpOnly ||
         policy == EcRequestControl::TransportPolicy::RdmaOnly;
}

}  // namespace hf3fs::storage::client
