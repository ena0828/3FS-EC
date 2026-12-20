#pragma once

#include "common/kv/IKVEngine.h"
#include "meta/components/EcReceiverClocks.h"
#include "meta/store/EcFileExecutionCatalog.h"
#include "meta/store/EcSharedRepairCatalog.h"

namespace hf3fs::meta::server {
// Internal issuance envelope. Never return this from ordinary user methods:
// it contains original plaintext-read authority for the trusted worker only.
struct EcRmwIssuedExecution {
  EcFileExecutionObservation observed;
  storage::EcRmwGrant install;
  storage::EcRmwGrant client;
  std::optional<std::array<storage::EcCapabilityV2, 12>> reads;
  std::optional<std::array<storage::EcCapabilityV2, 12>> writes;
  // Only the selected ten repair helpers receive output-scope read authority.
  std::optional<std::array<storage::EcCapabilityV2, 10>> repairReads;
  // Issued only for a committed HelperChainDirect record, in selected target order.
  std::optional<std::array<storage::EcCapabilityV2, 2>> repairAppends;
  std::optional<std::array<storage::EcCapabilityV2, 2>> repairQueries;
};
struct EcSharedDirectTargetGrants {
  std::array<storage::EcCapabilityV2, 2> appends{};
  std::array<storage::EcCapabilityV2, 2> queries{};
};
struct EcSharedRepairAccess {
  EcSharedRepairObservation observed;
  std::optional<EcReceiverClocks> clocks;
  std::array<storage::EcCapabilityV2, 10> reads;
  std::vector<storage::EcCapabilityV2> writes;
  std::optional<EcSharedDirectTargetGrants> direct;
};
struct EcSharedRepairVerificationAccess {
  EcSharedRepairObservation observed;
  std::vector<storage::EcCapabilityV2> reads;
  std::vector<storage::EcCapabilityV2> seals;
};
class EcRmwPlanIssuer final {
 public:
  struct Config {
    Uuid authority = Uuid::zero();
    uint64_t ttlSeconds = 60;
    std::function<uint64_t()> now;
    // Set by Meta for file repairs, RMW and verification. An unavailable
    // receiver never causes a fallback to wall-clock authorization.
    std::shared_ptr<storage::client::StorageClient> sharedClockClient{};
  };
  static Result<std::shared_ptr<EcRmwPlanIssuer>> create(Config,
                                                         std::shared_ptr<kv::IKVEngine>,
                                                         std::shared_ptr<const storage::EcRmwKey>,
                                                         std::shared_ptr<const storage::EcCapabilityKey>);
  // Owns a fresh transaction, including W2 session/parent/child and source-pin
  // issuance conflict writes. No signing occurs after MaybeCommitted/error.
  CoTryTask<EcRmwIssuedExecution> issue(EcObjectRef, EcOwner, Uuid child) const;
  CoTryTask<EcRmwIssuedExecution> issueWorker(const EcFileExecutionObservation &, EcObjectRef, EcOwner,
                                             Uuid child, storage::client::EcRequestControl) const;
  CoTryTask<EcSharedRepairAccess> issueSharedRepair(EcObjectRef, EcOwner, Uuid child,
                                                   std::array<EcRepairLayoutProposal, 2>,
                                                   storage::client::EcRequestControl = {}) const;
  // Internal Meta52 worker path: actual RMW Execute MAC AND computed MAC must
  // match the permanent plan; first binding + issuance commit precedes grants.
  CoTryTask<EcRmwIssuedExecution> bind(EcObjectRef,
                                       EcOwner,
                                       Uuid child,
                                       storage::EcRmwGrant,
                                       storage::EcRmwComputedCommitment,
                                       storage::client::EcRequestControl = {}) const;

 private:
  friend class MetaOperator;
  friend class EcRmwPublicationVerifier;
  friend class EcSharedRepairPublicationVerifier;
  // bindRepairOutput atomically advances ECFE and ECSP. Only its caller
  // may invoke this signer, after a definite commit. No RMW worker is issued.
  Result<EcRmwIssuedExecution> signFullRepair(EcFileExecutionObservation, const EcFileRepairIntent &,
                                             const EcReceiverClocks &) const;
  CoTryTask<EcRmwIssuedExecution> issuePublication(const EcFileExecutionObservation &, EcObjectRef, EcOwner,
                                                  Uuid child, storage::client::EcRequestControl) const;
  CoTryTask<EcSharedRepairVerificationAccess> issueSharedRepairVerification(
      const EcSharedRepairObservation &, storage::client::EcRequestControl) const;
  CoTryTask<EcSharedRepairObservation> reserveShared(EcObjectRef, EcOwner, Uuid child,
                                                    std::array<EcRepairLayoutProposal, 2>,
                                                    storage::client::EcRequestControl,
                                                    std::optional<EcReceiverClocks> &,
                                                    const EcSharedRepairObservation *verification = nullptr) const;
  Result<storage::EcCapabilityV2> dataGrant(const storage::EcRepairFragment &, const EcOwner &, const Uuid &object,
                                            storage::EcGrantScope, const Uuid &scope, uint16_t, uint64_t,
                                            const EcReceiverClocks * = nullptr) const;
  EcRmwPlanIssuer(Config c,
                  std::shared_ptr<kv::IKVEngine> db,
                  std::shared_ptr<const storage::EcRmwKey> rmw,
                  std::shared_ptr<const storage::EcCapabilityKey> data)
      : config_(std::move(c)),
        db_(std::move(db)),
        rmw_(std::move(rmw)),
        data_(std::move(data)) {}
  Result<EcRmwIssuedExecution> sign(EcFileExecutionObservation, uint16_t directMask = 0,
                                   const EcReceiverClocks * = nullptr) const;
  Result<Void> signTargets(EcRmwIssuedExecution &, const EcFileExecutionObservation &, uint16_t directMask,
                           uint16_t rights, uint64_t now, const EcReceiverClocks *) const;
  Result<storage::EcCapabilityV2> dataGrant(const storage::EcRepairFragment &,
                                            const storage::EcRmwPlan &,
                                            storage::EcGrantScope,
                                            const Uuid &,
                                            uint16_t,
                                            uint64_t, const EcReceiverClocks * = nullptr) const;
  Config config_;
  std::shared_ptr<kv::IKVEngine> db_;
  std::shared_ptr<const storage::EcRmwKey> rmw_;
  std::shared_ptr<const storage::EcCapabilityKey> data_;
};
}  // namespace hf3fs::meta::server
