#pragma once

#include <chrono>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <utility>
#include <vector>

#include "fbs/storage/EcRmwRpc.h"
#include "fbs/storage/EcScopeControl.h"

namespace hf3fs::meta::server::detail {
// Only the Storage authorization clock changes. Meta signs real transactions
// at wall time; the worker, deadline and RPC clocks keep running normally.
struct EcRmwClockFault {
  enum class Mode { Normal, CatchUp, Frozen, Distant };
  using Steady = std::chrono::steady_clock;
  static uint64_t wall() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch()).count();
  }
  static uint64_t wallMillis() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch()).count();
  }
  uint64_t now(bool dataPlane = false) {
    std::lock_guard lock(mutex);
    ++wallSamples;
    if (rejectWall) throw std::runtime_error("receiver RMW must not sample the legacy authorization clock");
    if (!dataPlane && drainRound && drainRound->issued) return drainRound->reading;
    const auto sampled = Steady::now();
    if (dataPlane && sampled >= until && sampled < dataUntil) ++lateDataSamples;
    if (sampled < until || (dataPlane && sampled < dataUntil)) {
      ++earlySamples;
      return reading;
    }
    const auto actual = wall();
    if (captured && !firstInstallWallSecond) firstInstallWallSecond = actual;
    return actual;
  }
  void setLocked(Mode mode, uint64_t issued) {
    reading = issued - (mode == Mode::Distant ? 2 : 1);
    until = mode == Mode::Normal ? Steady::time_point{} :
            mode == Mode::CatchUp ? Steady::now() + catchUpDelay : Steady::time_point::max();
  }
  void installStarted(const storage::EcRmwInstallReq &req) {
    std::lock_guard lock(mutex);
    // The service records receipt before entering the production handler.
    installArrivalMillis = req.grant.claims.version == storage::kEcRmwReceiverVersion ? 0 : wallMillis();
    firstInstallWallSecond = 0;
    ++installs;
    earlySamples = 0;
    captured = req;
    installations.push_back(req);
    installIssued = req.grant.claims.issuedAtSeconds;
    if (req.reads) dataInstalls++;
    if (req.grant.claims.version == storage::kEcRmwReceiverVersion) {
      // A zero wall field is not an early legacy tick. Do not underflow it
      // or make the independent control service inherit a synthetic delay.
      until = {};
      dataUntil = {};
    } else {
      setLocked(installMode, installIssued);
    }
  }
  void outputBound(const storage::EcRmwGrant &execution, const storage::EcRmwComputedCommitment &computed,
                   status_code_t status, const std::array<storage::EcCapabilityV2, 12> *writes) {
    std::lock_guard lock(mutex);
    bindings.push_back({execution, computed, status, writes ? std::make_optional(*writes) : std::nullopt});
    if (!writes) return;
    ++binds;
    bindIssued = writes->front().claims.issuedAtSeconds;
    boundAt = Steady::now();
    if (execution.claims.version == storage::kEcRmwReceiverVersion) return;
    if (bindMode != Mode::Normal) setLocked(bindMode, bindIssued);
    if (bindMode == Mode::CatchUp && dataDelay) dataUntil = boundAt + *dataDelay;
  }
  void observeControl(const storage::EcScopeControlRequest &request) {
    std::lock_guard lock(mutex);
    const auto &claims = request.claims;
    if (drainRound && claims.scopeId == revokeScope) {
      // Model the serial drain hitting the slow side at each new second.
      // The first delivery sees the preceding tick. Once the clock catches
      // up, every other target issued at that tick can proceed immediately.
      if (revokeCalls.empty()) drainRound->firstArrival = wall();
      revokeCalls.emplace_back(Steady::now(), serde::serialize(request));
      if (claims.issuedAtSeconds > drainRound->issued) {
        drainRound->issued = claims.issuedAtSeconds;
        drainRound->reading = drainRound->issued - 1;
      } else {
        drainRound->reading = drainRound->issued;
      }
    } else if (claims.action == watchedAction && claims.scopeId == revokeScope && claims.targetId == revokeTarget) {
      revokeCalls.emplace_back(Steady::now(), serde::serialize(request));
      // Switch only at the second delivery, so scheduling alone cannot mask
      // a missing early refusal. The test independently measures the wait.
      if (revokeMode == Mode::CatchUp)
        setLocked(revokeCalls.size() == 1 ? Mode::Frozen : Mode::Normal, claims.issuedAtSeconds);
      else
        setLocked(revokeMode, claims.issuedAtSeconds);
    }
    if (claims.action == storage::EcScopeControlAction::Revoke && !workerRevoke && captured &&
        claims.scopeId == captured->plan.input.operationId &&
        claims.targetId == captured->grant.claims.worker.targetId)
      workerRevoke = Steady::now();
  }
  void observeRevokeAck(const storage::EcScopeControlClaims &claims, const storage::EcScopeControlAckClaims &ack) {
    std::lock_guard lock(mutex);
    if (captured && claims.scopeId == captured->plan.input.operationId && claims.targetId == captured->grant.claims.worker.targetId) {
      if (ack.state == storage::EcScopeControlState::Pending && ack.durable && ack.inflight) {
        pendingRevoke = claims.revocationId;
        pendingInflight = ack.inflight;
      }
      if (ack.state == storage::EcScopeControlState::Drained && ack.durable && !ack.inflight)
        drainedRevoke = claims.revocationId;
    }
  }
  std::mutex mutex;
  Mode installMode = Mode::Normal, bindMode = Mode::Normal;
  std::chrono::milliseconds catchUpDelay{700};
  // In the concurrent revoke test, the control service observes the
  // signed second before the worker does. Neither receives a future time.
  std::optional<std::chrono::milliseconds> dataDelay;
  Steady::time_point dataUntil{};
  size_t lateDataSamples = 0;
  std::optional<Steady::time_point> firstBegin;
  size_t earlySamples = 0;
  uint64_t installArrivalMillis = 0, firstInstallWallSecond = 0;
  Steady::time_point until{};
  Steady::time_point boundAt{};
  std::optional<Steady::time_point> workerRevoke;
  Uuid pendingRevoke = Uuid::zero(), drainedRevoke = Uuid::zero();
  uint64_t pendingInflight = 0;
  uint64_t reading = 0, installIssued = 0, bindIssued = 0;
  size_t installs = 0, dataInstalls = 0, binds = 0, begins = 0;
  bool rejectWall = false;
  size_t wallSamples = 0;
  struct Binding {
    storage::EcRmwGrant execution;
    storage::EcRmwComputedCommitment computed;
    status_code_t status;
    std::optional<std::array<storage::EcCapabilityV2, 12>> writes;
  };
  std::vector<storage::EcRmwInstallReq> installations;
  std::vector<Binding> bindings;
  Uuid revokeScope = Uuid::zero();
  storage::TargetId revokeTarget{};
  struct DrainRound {
    uint64_t firstArrival = 0, issued = 0, reading = 0;
  };
  std::optional<DrainRound> drainRound;
  storage::EcScopeControlAction watchedAction = storage::EcScopeControlAction::Revoke;
  Mode revokeMode = Mode::Normal;
  std::vector<std::pair<Steady::time_point, std::string>> revokeCalls;
  std::optional<storage::EcRmwInstallReq> captured;
};
}  // namespace hf3fs::meta::server::detail
