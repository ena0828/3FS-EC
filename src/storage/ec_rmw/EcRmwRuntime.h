#pragma once

#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>

#include <folly/CancellationToken.h>

#include "EcRmwPatchBuffer.h"
#include "NativeEcRmwIo.h"

namespace hf3fs::storage {
namespace ec_rmw_detail {
struct RuntimeTestAccess;
}
enum class EcRmwLocalState : uint8_t { Receiving = 1, Queued = 2, Running = 3, Complete = 4 };
struct EcRmwObservation {
  Uuid planId = Uuid::zero();
  EcSha256 planDigest{};
  EcRmwLocalState state = EcRmwLocalState::Receiving;
  std::bitset<kEcRmwMaxPatchBlocks> received;
  status_code_t error = StatusCode::kOK;
  std::optional<EcRmwSealedCandidate> sealed;
};
// One dedicated thread and one owned job. Submit and Query always return
// immediately. Wait can hold one extra request for a bounded observation.
// Observations are VOLATILE; Missing does not prove an earlier job did not run.
// The internal authenticated installer must already
// have acquired the job reservation and real worker scope ticket for nativeIo.
class EcRmwRuntime final {
 public:
  using Clock = std::function<uint64_t()>;
  using TransportPolicy = client::EcRequestControl::TransportPolicy;
  static Result<std::unique_ptr<EcRmwRuntime>> create(std::shared_ptr<const EcRmwKey>,
                                                      Uuid authority,
                                                      flat::NodeId localNode,
                                                      Clock,
                                                      std::shared_ptr<EcReadAuthorizationRuntime> = {});
  ~EcRmwRuntime();
  // An upload with acknowledged blocks keeps its ticket and bytes until its
  // replacement is ready. The candidate shares only the job reservation.
  struct Renewal {
    std::shared_ptr<EcRmwJobLease> lease;
    std::chrono::steady_clock::time_point deadline;
  };
  struct Preparation {
    bool needed;
    std::shared_ptr<const Renewal> renewal{};
  };
  Result<Preparation> prepareInstall(std::shared_ptr<const EcRmwPlan>, const EcRmwGrant &,
                                     TransportPolicy = TransportPolicy::TcpOnly,
                                     std::chrono::steady_clock::time_point = std::chrono::steady_clock::time_point::max());
  Result<Void> install(std::shared_ptr<const EcRmwPlan>, const EcRmwGrant &, std::shared_ptr<NativeEcRmwIo>,
                       const std::shared_ptr<const Renewal> & = {});
  Result<EcRmwObservation> put(const Uuid &planId, const EcRmwGrant &, uint32_t block, std::string_view ownedCallBytes,
                               TransportPolicy = TransportPolicy::TcpOnly);
  Result<EcRmwObservation> submit(const Uuid &planId, const EcRmwGrant &,
                                 TransportPolicy = TransportPolicy::TcpOnly);
  Result<EcRmwObservation> query(const Uuid &planId, const EcRmwGrant &) const;
  // Owned by the incoming request. As for Install, drain the serving group
  // before stopping the runtime. No work depends on an observer returning.
  CoTryTask<EcRmwObservation> waitForCompletion(Uuid planId, EcRmwGrant grant);
  // Outside any callback/worker/network Processor. No timeout/detach. Closing
  // rejects new work; a running task is joined with all borrowed I/O alive.
  // The bootstrap must stop this before clients/target map/executors disappear.
  Result<Void> stopAndJoin();

 private:
  friend struct ec_rmw_detail::RuntimeTestAccess;
  struct InstallBinding {
    Uuid planId;
    EcSha256 digest;
    TransportPolicy transport;
  };
  struct Entry {
    std::shared_ptr<const EcRmwPlan> plan;
    std::unique_ptr<EcRmwPatchBuffer> patch;
    std::shared_ptr<EcRmwIo> io;
    std::weak_ptr<EcRmwJobLease> lease;
    std::weak_ptr<const Renewal> renewal;
    EcRmwGrant installed;
    // Local session affinity survives io.reset(); it is not part of the wire/MAC or disk format.
    TransportPolicy transport = TransportPolicy::TcpOnly;
    std::optional<VerifiedEcRmwPlan> execute;
    std::string ownedPatch;
    EcRmwObservation observation;
    // A retry can install a new Entry for the very same plan and credentials.
    std::weak_ptr<folly::CancellationSource> observer;
  };
  EcRmwRuntime(std::shared_ptr<const EcRmwKey> key, Uuid authority, flat::NodeId node, Clock clock,
               std::shared_ptr<EcReadAuthorizationRuntime> receiver)
      : key_(std::move(key)),
        authority_(authority),
        node_(node),
        clock_(std::move(clock)),
        receiver_(std::move(receiver)) {}
  Result<Void> installInternal(std::shared_ptr<const EcRmwPlan>, const EcRmwGrant &, std::shared_ptr<EcRmwIo>,
                               TransportPolicy = TransportPolicy::TcpOnly, const NativeEcRmwIo * = nullptr,
                               const std::shared_ptr<const Renewal> & = {});
  Result<VerifiedEcRmwPlan> verify(const Entry &, const EcRmwGrant &, EcRmwRight) const;
  Result<EcRmwObservation> queryLocked(const Uuid &, const EcRmwGrant &) const;
  void work() noexcept;
  std::shared_ptr<const EcRmwKey> key_;
  Uuid authority_;
  flat::NodeId node_;
  Clock clock_;
  std::shared_ptr<EcReadAuthorizationRuntime> receiver_;
  mutable std::mutex mutex_;
  std::mutex stopMutex_;
  std::condition_variable wake_;
  std::unique_ptr<Entry> entry_;
  // Keep the one-observer limit across replacement of a completed Entry.
  std::weak_ptr<folly::CancellationSource> activeObserver_;
  // Survives prepareInstall releasing an idle Entry while native admission awaits.
  // It is not an installed job, a recovery result, or durable authorization.
  std::optional<InstallBinding> installBinding_;
  bool closing_ = false;
  bool joined_ = false;
  std::thread worker_;
};
}  // namespace hf3fs::storage
