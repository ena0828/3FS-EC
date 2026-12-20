#pragma once

#include "EcFileRepairCatalog.h"
#include "fbs/meta/EcFileOutput.h"

namespace hf3fs::meta::server {
using EcSharedRepairState = EcSharedRepairOutputState;

struct EcSharedRepairObservation {
  EcFileRepairRecord repair;
  EcFileRepairLayout layout;
  EcV2AllocationBindings sources;
  bool sourceReleased = false;  // Observed with the exact source bindings, never a release authority.
  EcManifest manifest;
  EcSharedRepairState state = EcSharedRepairState::Issued;
  uint64_t issuanceSequence = 0;
  Uuid authority{};
  EcV2OperationEndpoints endpoints;
  std::optional<EcV2DrainRecord> drain;
  std::shared_ptr<const storage::EcRepairPlan> plan;

 private:
  friend class EcSharedRepairCatalog;
  std::string selection_;
};

class EcSharedRepairCatalog {
 public:
  using Tx = EcFileTreeTxnBudget;
  static bool hasTag(std::string_view);
  static CoTryTask<EcSharedRepairObservation> get(Tx &, const EcOwner &, const EcObjectRef &, const Uuid &child);
  static CoTryTask<EcSharedRepairObservation> observe(Tx &, const EcFileOutputIdentity &,
                                                      const storage::EcScopeControlKey &);
  static CoTryTask<EcSharedRepairObservation> reserveIssuance(Tx &, const EcOwner &, const EcObjectRef &,
                                                             const Uuid &child, const Uuid &authority,
                                                             const std::array<EcRepairLayoutProposal, 2> &);
  static CoTryTask<EcV2DrainRecord> startCancelClosing(Tx &, const EcOwner &, const EcObjectRef &, const Uuid &child,
                                                      const Uuid &authority, const Uuid &revocation);
  static CoTryTask<EcV2DrainRecord> recordAck(Tx &, const EcOwner &, const EcObjectRef &, const Uuid &child, size_t,
                                              const storage::EcScopeControlKey &, const storage::EcScopeControlRequest &,
                                              const storage::EcScopeControlAck &);
  static CoTryTask<EcV2DrainRecord> recordAcks(Tx &, const EcOwner &, const EcObjectRef &, const Uuid &child,
                                               const storage::EcScopeControlKey &,
                                               std::span<const EcIndexedDrainAck>);
  static CoTryTask<EcV2DrainRecord> recordRetirement(Tx &, const EcOwner &, const EcObjectRef &, const Uuid &child,
                                                    size_t, const storage::EcScopeControlKey &);
  static CoTryTask<EcSharedRepairObservation> finishDrain(Tx &, const EcOwner &, const EcObjectRef &, const Uuid &child,
                                                         const storage::EcScopeControlKey &);

 private:
  friend class EcSharedRepairPublicationVerifier;
  friend class EcRmwPlanIssuer;
  // Internal read-only projection and real issuance share every layout
  // check. Only the latter can install holds, write bindings or advance pins.
  enum class Purpose { Inspect, Issue };
  static CoTryTask<EcSharedRepairObservation> prepareIssuance(Tx &, const EcOwner &, const EcObjectRef &,
                                                             const Uuid &child, const Uuid &authority,
                                                             const std::array<EcRepairLayoutProposal, 2> &, Purpose);
  friend class EcFileRepairCatalog;
  static CoTryTask<EcV2DrainRecord> startPublishClosing(Tx &, const EcOwner &, const EcObjectRef &, const Uuid &child,
                                                        const EcManifest &, const storage::EcSha256 &, const Uuid &authority,
                                                        const Uuid &revocation);
  static CoTryTask<Void> finishPublished(Tx &, const EcSharedRepairObservation &, const EcTreeRoot &);
  static CoTryTask<Void> save(Tx &, const EcSharedRepairObservation &);
  static CoTryTask<EcSharedRepairObservation> read(Tx &, const EcOwner &, const EcObjectRef &, const Uuid &child,
                                                  bool installing);
  static CoTryTask<EcSharedRepairObservation> readIssuance(Tx &, EcFileRepairRecord, bool installing,
                                                           const storage::EcScopeControlKey *control = nullptr);
  struct Issuance;
  static CoTryTask<EcSharedRepairObservation> decodeIssuance(Tx &, EcFileRepairRecord, std::string_view,
                                                            bool installing, Issuance *issue = nullptr,
                                                            const storage::EcScopeControlKey *control = nullptr);
};
}  // namespace hf3fs::meta::server
