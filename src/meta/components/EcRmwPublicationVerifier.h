#pragma once

#include "EcRmwPlanIssuer.h"
#include "EcRmwPublicationProof.h"
#include "EcDrainExchange.h"
#include "client/storage/EcRequestControl.h"
#include "client/storage/StorageClient.h"

namespace hf3fs::meta::server {
class EcRmwPublicationVerifier final {
 public:
  struct Config {
    Uuid authority = Uuid::zero();
    std::function<uint64_t()> now;
    std::function<Result<storage::VersionedChainId>(const EcV2PhysicalEndpoint &)> route;
    uint32_t publicationSlots = 1;
    bool sharedRepairLocalReadback = false;
    uint32_t ackBatch = 1;
    EcDrainAuthorization controlAuthorization = EcDrainAuthorization::Certificate;
  };
  static Result<std::shared_ptr<EcRmwPublicationVerifier>> create(Config,
                                                                  std::shared_ptr<kv::IKVEngine>,
                                                                  std::shared_ptr<EcRmwPlanIssuer>,
                                                                  std::shared_ptr<storage::client::StorageClient>,
                                                                  std::shared_ptr<const storage::EcScopeControlKey>);
  // Actual network validation + committed T0/T1/T2, never a receipt-only
  // constructor. The returned proof is safe to consume only inside W2's fresh
  // root/epoch/child CAS transaction. It does NOT itself install a Data leaf.
  CoTryTask<std::shared_ptr<const EcRmwPublicationProof>> verify(EcObjectRef,
                                                                 EcOwner,
                                                                 Uuid child,
                                                                 storage::client::EcRequestControl) const;
  CoTryTask<Void> publishSharedRepair(EcObjectRef, EcOwner, Uuid child,
                                     storage::client::EcRequestControl) const;

 private:
  friend class EcSharedRepairPublicationVerifier;
  struct State;
  explicit EcRmwPublicationVerifier(std::shared_ptr<State> state)
      : state_(std::move(state)) {}
  static CoTryTask<std::shared_ptr<const EcRmwPublicationProof>> run(std::shared_ptr<State>,
                                                                     EcObjectRef,
                                                                     EcOwner,
                                                                     Uuid,
                                                                     storage::client::EcRequestControl);
  std::shared_ptr<State> state_;
};
}  // namespace hf3fs::meta::server
