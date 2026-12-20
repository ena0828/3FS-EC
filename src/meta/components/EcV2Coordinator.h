#pragma once

#include <folly/fibers/Semaphore.h>
#include <memory>

#include "client/mgmtd/ICommonMgmtdClient.h"
#include "client/storage/EcRequestControl.h"
#include "client/storage/StorageClient.h"
#include "fbs/meta/Service.h"
#include "fbs/storage/EcStageClock.h"
#include "meta/base/Config.h"
#include "meta/components/EcDrainExchange.h"
#include "meta/components/EcReceiverClocks.h"
#include "meta/components/EcV2RepairIssuer.h"
#include "meta/store/EcV2DrainCatalog.h"

namespace hf3fs::meta::server {
// Non-serializable, request-local observations. The original write transaction
// is still authoritative for every grant binding and every decision to issue.
class EcStageClocks {
 public:
  Result<Void> check(const EcOperationRecord &) const;
  const storage::VerifiedEcStageClock *find(storage::NodeId node) const { return clocks_.find(node); }

 private:
  friend class EcV2Coordinator;
  EcMutationIntent intent_;
  EcOwner owner_;
  uint16_t required_ = 0;
  EcReceiverClocks clocks_;
};

class EcV2Coordinator {
 public:
  EcV2Coordinator(const Config &,
                  std::shared_ptr<client::ICommonMgmtdClient>,
                  std::shared_ptr<storage::client::StorageClient>);
  Result<Void> checkEnabled() const;
  Result<EcV2ReservationCatalog::PhysicalPool> configuredPool() const;
  Result<EcV2ReservationCatalog::PhysicalPool> pool(uint16_t replacementMask = kEcAllShards) const;
  Result<storage::VersionedChainId> route(const EcV2PhysicalEndpoint &) const;
  Result<net::Address> workerAddress(const EcV2PhysicalEndpoint &,
                                     storage::client::EcRequestControl::TransportPolicy) const;
  const Uuid &authority() const { return authority_; }
  const storage::EcScopeControlKey &controlKey() const { return *controlKey_; }
  EcDrainAuthorization controlAuthorization() const {
    return config_.ec_v2_control_legacy_timing() ? EcDrainAuthorization::LegacyTimed : EcDrainAuthorization::Certificate;
  }
  // Historical owner observations only: no current pool or route is needed.
  // Do not use this accessor to issue grants or to skip checkEnabled for I/O.
  Result<const storage::EcScopeControlKey *> controlKeyForObservation() const {
    if (initializationError_) return makeError(*initializationError_);
    if (!controlKey_) return makeError(StatusCode::kInvalidConfig, "historical C-key verification is unavailable");
    return controlKey_.get();
  }
  std::shared_ptr<const storage::EcScopeControlKey> sharedControlKey() const { return controlKey_; }
  // Internal mode4 issuer only; ordinary responses never expose this key.
  std::shared_ptr<const storage::EcCapabilityKey> sharedDataKey() const { return dataKey_; }
  Result<std::vector<storage::EcKeyFileIdentity>> loadedKeyFileIdentities() const;

  // Caller must first commit checkIssuanceOpen in the same transaction that
  // checked owner/ACL and loaded these fixed records. Late delivery after T0
  // cannot reopen the corresponding irreversible Storage deny.
  CoTryTask<EcStageClocks> sampleStageClocks(const EcV2MutationRsp &,
                                             SteadyTime admissionDeadline = SteadyTime::max(),
                                             uint16_t required = kEcAllShards) const;
  Result<Void> addMutationGrants(EcV2MutationRsp &, const EcStageClocks & = {},
                                 const EcV2RepairPlanRecord *repair = nullptr) const;
  Result<Void> addReadGrants(AcquireEcReadV2Rsp &) const;
  Result<uint64_t> receiverReadLifetimeMicros() const;
  Result<Void> checkReadChallenges(const EcReceiverReadDescriptor &,
                                   const storage::EcSha256 &expectedDigest,
                                   const EcReadReceiverChallenges &) const;
  // Only after the family-specific issuance transaction explicitly commits.
  Result<EcReceiverReadGrants> approveReadChallenges(const EcReceiverReadDescriptor &,
                                                   const storage::EcSha256 &expectedDigest,
                                                   const EcReadReceiverChallenges &) const;
  Result<std::optional<std::array<storage::EcHelperCapability, 10>>> issueRepairHelpers(
      const EcV2RepairPlanRecord &) const;
  Result<std::optional<std::array<storage::EcHelperCapability, 10>>> issueFlatRepairHelpers(
      const EcV2RepairPlanRecord &, const EcV2MutationRsp &, const EcStageClocks &,
      const storage::EcHelperDirectDelegation *direct = nullptr) const;
  // Flat ECRP2, only after its authenticating issuance transaction commits.
  Result<storage::EcHelperDirectDelegation> issueFlatRepairDirect(
      const EcV2RepairPlanRecord &, const EcV2MutationRsp &, const EcStageClocks &) const;
  // Only for a fixed plan from a committed issuance, with its original
  // receiver samples and signed data grants in committed plan order.
  Result<std::array<storage::EcHelperCapability, 10>> issueReceiverHelpers(
      const storage::EcRepairPlan &, const std::array<storage::EcCapabilityV2, 10> &, const EcReceiverClocks &,
      const storage::EcHelperDirectDelegation *) const;
  Result<storage::EcHelperDirectDelegation> issueReceiverDirect(
      const storage::EcRepairPlan &, std::array<storage::EcCapabilityV2, 2>,
      std::array<storage::EcCapabilityV2, 2>, const EcReceiverClocks &) const;
  // Internal File mode4 or flat Prepare path, only after committed issuance.
  Result<storage::EcHelperDirectDelegation> issueRepairDirect(
      const EcV2RepairPlanRecord &, std::array<storage::EcCapabilityV2, 2>,
      std::array<storage::EcCapabilityV2, 2>) const;
  CoTryTask<std::shared_ptr<const EcV2PublishEvidence>> verifyForPublish(const EcV2MutationRsp &,
                                                                        const EcStageClocks &);
  CoTryTask<std::optional<EcVerifiedDrainAck>> observeDrain(const EcV2DrainRecord &,
                                                            size_t index,
                                                            storage::EcScopeControlAction,
                                                            std::chrono::steady_clock::time_point deadline,
                                                            EcDrainRound *round = nullptr);

 private:
  Result<storage::EcCapabilityV2> issueGrant(const EcV2AllocationBinding &,
                                             const EcOwner &,
                                             storage::EcGrantScope,
                                             const Uuid &,
                                             uint16_t rights,
                                             const EcStageClocks *clocks = nullptr) const;
  const Config &config_;
  std::shared_ptr<client::ICommonMgmtdClient> mgmtd_;
  std::shared_ptr<storage::client::StorageClient> storage_;
  folly::fibers::Semaphore verifying_;
  std::shared_ptr<const storage::EcCapabilityKey> dataKey_;
  std::shared_ptr<const storage::EcScopeControlKey> controlKey_;
  std::shared_ptr<const storage::EcHelperKey> helperKey_;
  Uuid authority_ = Uuid::zero();
  std::optional<Status> initializationError_;
};
}  // namespace hf3fs::meta::server
