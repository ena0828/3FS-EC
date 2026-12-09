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
  Uuid allocation = Uuid::zero();
  EcV2PhysicalEndpoint endpoint;
};
struct EcFileRepairLayout {
  uint16_t replacementMask = 0;
  EcV2AllocationBindings allocations;
  EcTreeManifestHolds source;
  EcTreeManifestHolds target;
  storage::EcSha256 digest{};
};
class EcFileRepairCatalog {
 public:
  using Tx = EcFileTreeTxnBudget;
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
  // Complete authorized operation set, including selected healthy helpers.
  // Source metadata protection still includes all twelve original fragments
  // in its independent exact pin; unreachable originals are not fake-ACKed.
  static CoTryTask<Void> addHelperEndpoints(Tx &, const EcFileChildRecord &, EcV2OperationEndpoints &);
  static CoTryTask<std::shared_ptr<const storage::EcRepairPlan>> repairPlan(Tx &,
                                                                            const EcOwner &,
                                                                            const EcObjectRef &,
                                                                            const Uuid &child);

 private:
  static CoTryTask<EcTreeBirth> requireCurrentSource(Tx &, const EcFileRepairRecord &);
};
}  // namespace hf3fs::meta::server
