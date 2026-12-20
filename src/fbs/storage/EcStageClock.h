#pragma once

#include "fbs/storage/EcAuthorizationV2.h"

namespace hf3fs::storage {
inline constexpr uint64_t kEcStageClockMaxMicros = kEcGrantMaxTtlSeconds * 1000000;

// A request for a clock sample never grants access to a target or scope.
// Meta generates the nonce. The receiver chooses a window no larger than
// requested and never accepts an absolute timestamp from the requester.
struct EcStageClockReq {
  SERDE_STRUCT_FIELD(nodeId, NodeId{});
  SERDE_STRUCT_FIELD(nonce, Uuid::zero());
  SERDE_STRUCT_FIELD(lifetimeMicros, uint64_t{});
};

namespace ec_stage_clock_detail {
class Codec;
}
struct EcStageClockSample {
  static constexpr size_t kFrameBytes = 8 + 4 + 16 + 8 + 16 + 8 + 8 + 32;
  EcStageClockReq request;
  EcDataWindow window;
  std::string serdeToReadable() const { return "EcStageClockSample(REDACTED)"; }

 private:
  friend class ec_stage_clock_detail::Codec;
  EcSha256 signature_{};
};

// Authentication of a receiver and its clock domain only. No transaction,
// identity, descriptor, rights or permission to issue is implied by this type.
class VerifiedEcStageClock {
 public:
  NodeId node() const { return sample_.request.nodeId; }
  const EcDataWindow &window() const { return sample_.window; }
  const EcStageClockSample &sample() const { return sample_; }
  const EcCapabilityKey *keyIdentity() const { return key_; }

 private:
  friend class ec_stage_clock_detail::Codec;
  VerifiedEcStageClock(const EcCapabilityKey &key, const EcStageClockSample &s)
      : key_(&key), sample_(s) {}
  const EcCapabilityKey *key_;
  EcStageClockSample sample_;
};

Result<Void> validateEcStageClockRequest(const EcStageClockReq &);
Result<Void> validateEcStageClockSample(const EcStageClockSample &, const EcStageClockReq &expected);
Result<EcStageClockSample> signEcStageClockSample(const EcCapabilityKey &, const EcStageClockReq &,
                                                  const EcDataWindow &);
Result<VerifiedEcStageClock> verifyEcStageClockSample(const EcCapabilityKey &, const EcStageClockSample &,
                                                       const EcStageClockReq &expected);
// Invoke only after the independent issuance transaction commits. The fixed
// window cannot be extended or projected onto the issuing Meta's clock.
Result<EcCapabilityV2> signEcStageGrant(const EcCapabilityKey &, const VerifiedEcStageClock &,
                                      const EcGrantBindingV2 &, uint16_t rights, uint64_t maxTtlSeconds);
Result<EcCapability> signEcReceiverFragmentGrant(const EcCapabilityKey &, const VerifiedEcStageClock &,
                                                 const EcGrantBinding &, uint8_t rights, uint64_t maxTtlSeconds);
// Mode4 internal source reads only. Invoke after the same ECSP/ECFE issuance
// transaction commits, with the independently checked fixed source-pin ID.
// This does not issue an ordinary read-pin challenge or grant any write right.
Result<EcCapabilityV2> signEcFileSourceReadGrant(const EcCapabilityKey &, const VerifiedEcStageClock &,
                                               const EcGrantBindingV2 &, const Uuid &sourcePin,
                                               uint64_t maxTtlSeconds);

namespace ec_stage_clock_detail {
class Codec {
 public:
  static std::array<uint8_t, EcStageClockSample::kFrameBytes> encode(const EcStageClockSample &);
  static Result<EcStageClockSample> decode(std::string_view);
  static Result<EcStageClockSample> sign(const EcCapabilityKey &, const EcStageClockReq &, const EcDataWindow &);
  static Result<VerifiedEcStageClock> verify(const EcCapabilityKey &, const EcStageClockSample &,
                                             const EcStageClockReq &);
};
}  // namespace ec_stage_clock_detail
}  // namespace hf3fs::storage

template <>
struct hf3fs::serde::SerdeMethod<hf3fs::storage::EcStageClockSample> {
  static void serialize(const storage::EcStageClockSample &value, auto &out) {
    if constexpr (requires { typename std::decay_t<decltype(out)>::is_binary_out; }) {
      const auto frame = storage::ec_stage_clock_detail::Codec::encode(value);
      serde::serialize(std::string_view(reinterpret_cast<const char *>(frame.data()), frame.size()), out);
    } else {
      serde::serialize(value.serdeToReadable(), out);
    }
  }
  static Result<Void> deserialize(storage::EcStageClockSample &value, auto &in) {
    if constexpr (requires { typename std::decay_t<decltype(in)>::is_binary_in; }) {
      std::string_view bytes;
      RETURN_ON_ERROR(serde::deserialize(bytes, in));
      CHECK_RESULT(decoded, storage::ec_stage_clock_detail::Codec::decode(bytes));
      value = std::move(decoded);
      return Void{};
    } else {
      return makeError(StatusCode::kInvalidFormat, "EC stage clock sample requires binary Serde");
    }
  }
};

namespace hf3fs::storage {
struct EcStageClockRsp {
  SERDE_STRUCT_FIELD(result, Result<EcStageClockSample>{makeError(StatusCode::kInvalidArg)});
};
}  // namespace hf3fs::storage

FMT_BEGIN_NAMESPACE
template <>
struct formatter<hf3fs::storage::EcStageClockSample> : formatter<std::string_view> {
  template <typename Context>
  auto format(const hf3fs::storage::EcStageClockSample &value, Context &ctx) const {
    return formatter<std::string_view>::format(value.serdeToReadable(), ctx);
  }
};
FMT_END_NAMESPACE
