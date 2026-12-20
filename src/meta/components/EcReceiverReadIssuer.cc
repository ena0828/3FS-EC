#include "meta/components/EcV2Coordinator.h"

namespace hf3fs::meta::server {
namespace {
using Checked = std::array<std::optional<storage::VerifiedEcReadReceiverChallenge>, 12>;
Result<Checked> check(const storage::EcCapabilityKey &key,
                       const EcReceiverReadDescriptor &descriptor,
                       const storage::EcSha256 &expectedDigest,
                       const EcReadReceiverChallenges &challenges,
                       uint64_t maximum) {
  RETURN_ON_ERROR(validateEcReceiverReadSelection(EcReceiverReadPhase::Authorize, expectedDigest, challenges));
  CHECK_RESULT(bindings, ecReadPinBindings(descriptor));
  if (bindings[0].descriptorDigest != expectedDigest)
    return makeError(StatusCode::kTokenMismatch, "receiver read fixed description changed");
  Checked result;
  for (size_t i = 0; i != challenges.size(); ++i) {
    if (!challenges[i]) continue;
    CHECK_RESULT(verified, storage::verifyEcReadReceiverChallenge(key, *challenges[i], bindings[i], maximum));
    result[i].emplace(std::move(verified));
  }
  return result;
}
}  // namespace

Result<uint64_t> EcV2Coordinator::receiverReadLifetimeMicros() const {
  RETURN_ON_ERROR(checkEnabled());
  // checkEnabled bounded the seconds before multiplication. This configuration
  // limits a receiver's duration; it is never a remote clock comparison.
  return config_.ec_grant_ttl_seconds() * uint64_t{1000000};
}

Result<Void> EcV2Coordinator::checkReadChallenges(const EcReceiverReadDescriptor &descriptor,
                                                const storage::EcSha256 &expectedDigest,
                                                const EcReadReceiverChallenges &challenges) const {
  CHECK_RESULT(maximum, receiverReadLifetimeMicros());
  RETURN_ON_ERROR(check(*dataKey_, descriptor, expectedDigest, challenges, maximum));
  return Void{};
}

Result<EcReceiverReadGrants> EcV2Coordinator::approveReadChallenges(
    const EcReceiverReadDescriptor &descriptor,
    const storage::EcSha256 &expectedDigest,
    const EcReadReceiverChallenges &challenges) const {
  CHECK_RESULT(maximum, receiverReadLifetimeMicros());
  CHECK_RESULT(checked, check(*dataKey_, descriptor, expectedDigest, challenges, maximum));
  EcReceiverReadGrants result;
  for (size_t i = 0; i != checked.size(); ++i) {
    if (!checked[i]) continue;
    CHECK_RESULT(grant, storage::signEcReceiverReadCapability(*dataKey_, *checked[i], maximum));
    result[i].emplace(std::move(grant));
  }
  return result;
}
}  // namespace hf3fs::meta::server
