#pragma once

#include "fbs/storage/EcHelperDirect.h"
#include "fbs/storage/EcStageClock.h"
#include "storage/ec_repair/EcHelperAuthorization.h"

namespace hf3fs::storage {

Result<EcHelperDirectDelegation> issueEcHelperDirectDelegation(
    const EcHelperKey &,
    const EcRepairPlan &,
    std::array<EcCapabilityV2, 2> appendGrants,
    std::array<EcCapabilityV2, 2> queryGrants,
    uint16_t blockMask,
    uint64_t nowSeconds,
    uint64_t ttlSeconds);

// Invoke only after the independent repair issuance transaction commits.
// The last helper's receiver window is shortened from its original sample;
// target windows belong to other runtimes and are never compared to it.
Result<EcHelperDirectDelegation> issueEcReceiverDirectDelegation(
    const EcHelperKey &, const EcRepairPlan &, std::array<EcCapabilityV2, 2> appendGrants,
    std::array<EcCapabilityV2, 2> queryGrants, uint16_t blockMask,
    const VerifiedEcStageClock &last, uint64_t ttlSeconds);

// No-key checks compare public structure/commitments only, never authenticate
// the bearer. Target services must still verify the actual data-capability MAC.
Result<Void> validateEcHelperDirectDelegation(const EcRepairPlan &,
                                              const EcHelperDirectDelegation &,
                                              uint32_t blockIndex);
Result<Void> verifyEcHelperDirectDelegation(const EcHelperKey &,
                                            const EcRepairPlan &,
                                            const EcHelperDirectDelegation &,
                                            uint32_t blockIndex,
                                            EcGrantTime time);
Result<EcSha256> digestEcHelperDirectContext(const EcRepairPlan &, const EcHelperDirectHopReq &);
Result<Void> validateEcHelperDirectRequest(const EcRepairPlan &, const EcHelperDirectHopReq &);
Result<Void> verifyEcHelperDirectPredecessor(const EcHelperKey &,
                                             const EcRepairPlan &,
                                             const EcHelperDirectHopReq &,
                                             EcGrantTime time);
Result<Void> validateEcHelperDirectResult(const EcRepairPlan &,
                                         const EcHelperDirectHopReq &,
                                         const EcHelperDirectHopResult &);
Result<Void> verifyEcHelperDirectResult(const EcHelperKey &,
                                       const EcRepairPlan &,
                                       const EcHelperDirectHopReq &,
                                       const EcHelperDirectHopResult &,
                                       EcGrantTime time);

// Trusted key-holder operations after real source computation / target Append.
// They do not certify local/remote drain, publication or physical GC.
namespace ec_helper_direct_detail {
// Legacy wall-clock requests only. Includes the incoming stamp on interior
// hops, never unused target slots. Receiver windows cannot be projected here.
struct InputWindow {
  uint64_t issuedAtSeconds;
  uint64_t expiresAtSeconds;
};
InputWindow inputWindow(const EcRepairPlan &, const EcHelperDirectHopReq &);

// Check the delegation MAC and temporal bounds. Legacy requests check every
// grant; receiver requests check only this hop's H/D and, at the last hop, the
// direct window. Packet binding and predecessor/final MACs are separate.
Result<Void> verifyDirectGrantAndRequestTimes(const EcHelperKey &, const EcRepairPlan &,
                                              const EcHelperDirectHopReq &, EcGrantTime time);
// Temporal recheck only, on the same immutable request metadata after
// predecessor authentication. Never use for admission or a new packet.
Result<Void> recheckDirectInputTimes(const EcRepairPlan &, const EcHelperDirectHopReq &, EcGrantTime time);
Result<EcHelperDirectStamp> stamp(const EcHelperKey &,
                                  const EcRepairPlan &,
                                  const EcHelperDirectHopReq &,
                                  const EcHelperPacket &computedPacket,
                                  EcGrantTime time);
Result<EcHelperDirectHopResult> finish(const EcHelperKey &,
                                      const EcRepairPlan &,
                                      const EcHelperDirectHopReq &,
                                      const EcHelperPacket &completePacket,
                                      std::array<EcStageStateV2, 2> appendedStates,
                                      EcGrantTime time);
}  // namespace ec_helper_direct_detail
}  // namespace hf3fs::storage
