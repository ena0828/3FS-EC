#pragma once

#include "fbs/storage/EcHelper.h"
#include "storage/ec_repair/EcRepairPlan.h"

namespace hf3fs::storage {

struct EcHelperClockBinding;
struct EcHelperClockConfirmation;
struct EcHelperDirectStamp;
struct EcHelperDirectDelegation;
class VerifiedEcStageClock;

namespace ec_helper_direct_detail {
struct Access;
}

class EcHelperKey final {
 public:
  static Result<std::unique_ptr<EcHelperKey>> loadFile(const std::filesystem::path &path);
  EcHelperKey(const EcHelperKey &) = delete;
  EcHelperKey &operator=(const EcHelperKey &) = delete;
  const std::optional<EcKeyFileIdentity> &fileIdentity() const noexcept { return key_->fileIdentity(); }

 private:
  friend struct ec_helper_detail::Access;
  friend struct ec_helper_direct_detail::Access;
  explicit EcHelperKey(std::unique_ptr<EcCapabilityKey> key)
      : key_(std::move(key)) {}
  std::unique_ptr<EcCapabilityKey> key_;
};

Result<EcHelperCapability> signEcHelperGrant(const EcHelperKey &, const EcHelperClaims &, uint64_t nowSeconds);
Result<EcHelperCapability> signEcReceiverHelperGrant(const EcHelperKey &, const EcRepairPlan &,
                                                     uint8_t helperPosition, uint16_t blockMask,
                                                     const VerifiedEcStageClock &, uint64_t ttlSeconds,
                                                     const EcSha256 &batchDigest);
// Public structure and fixed-batch commitments only. Each receiving node must
// still authenticate its own H and D, using its own runtime and current time.
// The direct caller separately validates its complete delegation; these
// functions never call back into the direct verifier.
Result<EcSha256> digestEcHelperBatch(const EcRepairPlan &, const std::array<EcCapabilityV2, 10> &,
                                     const EcHelperDirectDelegation *);
Result<Void> validateEcHelperBatch(const EcRepairPlan &, const std::array<EcHelperCapability, 10> &,
                                   const std::array<EcCapabilityV2, 10> &, const EcHelperDirectDelegation *);
Result<EcSha256> digestEcHelperReturnContext(const EcRepairPlan &, const EcHelperHopReq &);
// Authorizes a bounded, transient clock sample only. Execution still verifies
// the entire plan, the source engine and both compute and read credentials.
Result<Void> verifyEcClockSampleGrant(const EcHelperKey &, const EcHelperCapability &,
                                      const EcHelperClockBinding &, NodeId localNode, EcGrantTime time);
Result<Void> verifyEcHelperGrant(const EcHelperKey &,
                                 const EcHelperCapability &,
                                 const EcRepairPlan &,
                                 const EcScopeEndpoint &actualRecipient,
                                 uint8_t helperPosition,
                                 uint32_t blockIndex,
                                 EcGrantTime time);
// Scope, owner, complete endpoint set and all allocation/integrity commitments
// are included through planDigest. No authority is derived from a client UID.
Result<EcHelperClaims> makeEcHelperClaims(const EcRepairPlan &,
                                          uint8_t helperPosition,
                                          uint16_t blockMask,
                                          uint64_t nowSeconds,
                                          uint64_t ttlSeconds);

EcHelperPacket helperPacket(EcRepairBlock block);
EcRepairBlock repairBlock(EcHelperPacket packet);
Result<Void> verifyEcHelperPredecessor(const EcHelperKey &,
                                       const EcRepairPlan &,
                                       const EcHelperPacket &,
                                       const EcHelperStamp &,
                                       uint8_t recipientPosition,
                                       uint64_t nowSeconds,
                                       bool clocked = false,
                                       const EcSha256 *receiverContext = nullptr);
Result<Void> verifyEcHelperFinal(const EcHelperKey &,
                                 const EcRepairPlan &,
                                 const EcHelperHopResult &,
                                 uint64_t nowSeconds,
                                 bool clocked = false,
                                 const EcSha256 *receiverContext = nullptr);

// Internal key-holder API, called after actual source-byte verification and
// contribution computation. It is not a generic public proof-of-execution API.
// Every key holder remains inside the trusted Storage/Meta security boundary.
namespace ec_helper_detail {
Result<EcHelperStamp> stamp(const EcHelperKey &,
                            const EcRepairPlan &,
                            const EcHelperPacket &,
                            uint64_t nowSeconds,
                            uint64_t expiresAtSeconds,
                            bool clocked = false,
                            const EcSha256 *receiverContext = nullptr);
Result<EcSha256> clockForwardMac(const EcHelperKey &, const EcHelperClockConfirmation &, const EcHelperStamp &);
Result<EcSha256> clockForwardMac(const EcHelperKey &, const EcHelperClockConfirmation &, const EcHelperDirectStamp &);
}

}  // namespace hf3fs::storage
