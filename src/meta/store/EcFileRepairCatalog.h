#pragma once
#include "EcFileSessionCatalog.h"
#include "EcTreeSourcePinCatalog.h"
#include "fbs/meta/EcFileRepair.h"
#include "storage/ec_repair/EcRepairPlan.h"

namespace hf3fs::meta::server {
class EcRmwPublicationProof;

// Metadata planning only. This value cannot issue a bearer, install a
// manifest or authorize retirement. Revalidate in any later transaction.
struct EcRepairLayoutProposal {
  SERDE_STRUCT_FIELD(allocation, Uuid::zero());
  SERDE_STRUCT_FIELD(endpoint, EcV2PhysicalEndpoint{});
};
struct EcFileRepairLayout {
  uint16_t replacementMask = 0;
  uint8_t activeNewAllocations = 0;  // Mutable observation, outside the immutable digest.
  EcV2AllocationBindings allocations;
  EcTreeManifestHolds source;
  EcTreeManifestHolds target;
  storage::EcSha256 digest{};
};
class EcFileRepairCatalog {
 public:
  using Tx = EcFileTreeTxnBudget;
  static EcTreeSourcePinIntent sourceIntent(const EcFileRepairRecord &);
  static CoTryTask<EcFileRepairRecord> begin(Tx &, const EcFileRepairIntent &);
  static CoTryTask<std::optional<EcFileRepairRecord>> query(Tx &,
                                                            const EcOwner &,
                                                            const EcObjectRef &,
                                                            const Uuid &operation);
  static CoTryTask<EcFileRepairRecord> abort(Tx &, const EcOwner &, const EcObjectRef &, const Uuid &operation);
  static CoTryTask<EcFileRepairRecord> publish(Tx &,
                                               const EcOwner &,
                                               const EcObjectRef &,
                                               const Uuid &operation,
                                               const EcRmwPublicationProof &);
  static CoTryTask<EcFileChildRecord> executionChild(Tx &, const EcOwner &, const EcObjectRef &, const Uuid &child);
  static CoTryTask<Void> requireExecutable(Tx &, const EcOwner &, const EcObjectRef &, const Uuid &child);
  static CoTryTask<Void> fenceExecution(Tx &, const EcOwner &, const EcObjectRef &, const Uuid &child);
  static CoTryTask<EcFileRepairRecord> byChild(Tx &, const EcOwner &, const EcObjectRef &, const Uuid &child);
  // Read a current, pinned repair child and compose its optional shared layout
  // before any W1 reservation. Only Meta supplies the proposed replacement
  // instances. This internal planning query makes no durable changes.
  static CoTryTask<EcFileRepairLayout> previewSharedLayout(Tx &,
                                                           const EcOwner &,
                                                           const EcObjectRef &,
                                                           const Uuid &child,
                                                           std::array<EcRepairLayoutProposal, 2>);
  // Exclusive planning-only choice at the same ECFE key as W1. An identical
  // child reopens the original choice even if the trusted pool has changed.
  // Neither this API nor its observations carry any Storage grant.
  static CoTryTask<EcFileRepairLayout> chooseSharedLayout(Tx &, const EcOwner &, const EcObjectRef &, const Uuid &child,
                                                       std::array<EcRepairLayoutProposal, 2>);
  static CoTryTask<EcFileRepairLayout> getSharedLayout(Tx &, const EcOwner &, const EcObjectRef &, const Uuid &child);
  static bool hasSharedLayoutTag(std::string_view);

  // Complete authorized operation set, including selected healthy helpers.
  // Source metadata protection still includes all twelve original fragments
  // in its independent exact pin; unreachable originals are not fake-ACKed.
  static CoTryTask<Void> addHelperEndpoints(Tx &, const EcFileChildRecord &, EcV2OperationEndpoints &);
  static CoTryTask<std::shared_ptr<const storage::EcRepairPlan>> repairPlan(Tx &,
                                                                            const EcOwner &,
                                                                            const EcObjectRef &,
                                                                            const Uuid &child);

 private:
  friend class EcSharedRepairCatalog;
  friend class EcSharedRepairPublicationVerifier;
  // Only the data verifier may consume a complete output drain and install its
  // exact mixed manifest. The source slot, holds and edit are checked at commit.
  static CoTryTask<EcFileRepairRecord> publishShared(Tx &, const EcOwner &, const EcObjectRef &, const Uuid &child,
                                                    const storage::EcScopeControlKey &);
  static CoTryTask<EcTreeRoot> installRoot(Tx &, EcFileRepairRecord &, const EcTreeSlot &);
  static CoTryTask<EcFileRepairLayout> composeSharedLayout(Tx &, const EcFileRepairRecord &, const EcTreeBirth &,
                                                          std::array<EcRepairLayoutProposal, 2>, bool retained,
                                                          EcV2AllocationBindings *sources = nullptr,
                                                          uint64_t issuance = 0);
  static CoTryTask<EcFileRepairLayout> recoverSharedLayout(Tx &, const EcFileRepairRecord &, std::string_view,
                                                           EcV2AllocationBindings *sources = nullptr,
                                                           uint64_t issuance = 0);
  static CoTryTask<EcTreeBirth> requireCurrentSource(Tx &, const EcFileRepairRecord &);
};
}  // namespace hf3fs::meta::server
