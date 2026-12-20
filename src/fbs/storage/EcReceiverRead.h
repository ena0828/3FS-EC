#pragma once

#include "fbs/storage/EcAuthorizationV2.h"

namespace hf3fs::storage {
inline constexpr uint16_t kEcReceiverReadVersion = 1;
inline constexpr size_t kEcReadPinBindingBytes = 272;
inline constexpr size_t kEcReadReceiverClaimsBytes = 320;
inline constexpr size_t kEcReadReceiverChallengeBytes = 352;
inline constexpr size_t kEcReceiverReadCapabilityBytes = 384;
inline constexpr uint64_t kEcReceiverReadDefaultLifetimeMicros = kEcGrantDefaultTtlSeconds * 1000000;
inline constexpr uint64_t kEcReceiverReadMaxLifetimeMicros = kEcGrantMaxTtlSeconds * 1000000;

enum class EcReadOrigin : uint8_t { FlatPin = 1, TreeRange = 2 };

// Meta reconstructs this binding from its own committed pin/range transaction.
// descriptorDigest includes the entire fixed description and its origin. For
// TreeRange it also commits to the original intent, stripe index and fixed root.
struct EcReadPinBinding : EcGrantBindingV2 {
  EcReadOrigin origin = EcReadOrigin::FlatPin;
  uint64_t revision = 0;
  EcSha256 descriptorDigest{};
  std::string serdeToReadable() const { return "EcReadPinBinding(REDACTED)"; }
};
struct EcReadReceiverClaims : EcReadPinBinding {
  uint16_t version = kEcReceiverReadVersion;
  Uuid runtime = Uuid::zero();
  Uuid nonce = Uuid::zero();
  uint64_t issuedBootMicros = 0;
  uint64_t expiresBootMicros = 0;
};
namespace ec_receiver_read_detail {
class Codec;
}
struct EcReadReceiverChallenge {
  EcReadReceiverClaims claims;
  std::string serdeToReadable() const { return "EcReadReceiverChallenge(REDACTED)"; }

 private:
  friend class ec_receiver_read_detail::Codec;
  EcSha256 signature_{};
};
struct EcReceiverReadCapability {
  EcReadReceiverChallenge challenge;
  std::string serdeToReadable() const { return "EcReceiverReadCapability(REDACTED)"; }

 private:
  friend class ec_receiver_read_detail::Codec;
  EcSha256 approval_{};
};

class VerifiedEcReadReceiverChallenge {
 public:
  const EcReadReceiverChallenge &challenge() const { return challenge_; }

 private:
  friend class ec_receiver_read_detail::Codec;
  VerifiedEcReadReceiverChallenge(EcReadReceiverChallenge challenge, const EcCapabilityKey *key)
      : challenge_(std::move(challenge)), key_(key) {}
  EcReadReceiverChallenge challenge_;
  const EcCapabilityKey *key_;
};
class EcReadAuthorizationRuntime;
class VerifiedEcReceiverRead {
 public:
  const EcReadReceiverClaims &claims() const { return claims_; }
  const EcReadPinBinding &binding() const { return claims_; }
  Result<Void> checkLifetime(const Uuid &actualRuntime, uint64_t nowBootMicros) const;

 private:
  friend class ec_receiver_read_detail::Codec;
  friend class EcReadAuthorizationRuntime;
  VerifiedEcReceiverRead(EcReadReceiverClaims claims, const EcCapabilityKey *key)
      : claims_(std::move(claims)), key_(key) {}
  EcReadReceiverClaims claims_;
  const EcCapabilityKey *key_;
};

Result<Void> validateEcReadPinBinding(const EcReadPinBinding &);
struct EcFragmentAccessV2;
struct EcReadBlockResultV2;
// Client-side consistency checks. These do not authenticate a MAC or grant
// permission; their expected binding comes from the fixed Meta description.
Result<Void> validateEcReadReceiverChallengeBinding(const EcReadReceiverChallenge &,
                                                    const EcReadPinBinding &expected,
                                                    uint64_t maxLifetimeMicros = kEcReceiverReadMaxLifetimeMicros);
Result<Void> validateEcReadPinRequest(const EcReadPinBinding &, const EcFragmentAccessV2 &, uint32_t blockIndex);
Result<Void> validateEcReceiverReadBlock(const EcReadBlockResultV2 &,
                                         const EcFragmentAccessV2 &,
                                         uint32_t blockIndex,
                                         const EcReadPinBinding &);
Result<EcReadReceiverChallenge> signEcReadReceiverChallenge(
    const EcCapabilityKey &,
    const EcReadReceiverClaims &,
    uint64_t maxLifetimeMicros = kEcReceiverReadMaxLifetimeMicros);
// Authentication and exact binding only. Meta never compares a remote boot
// clock with its own. This type is not evidence that a transaction committed.
Result<VerifiedEcReadReceiverChallenge> verifyEcReadReceiverChallenge(
    const EcCapabilityKey &,
    const EcReadReceiverChallenge &,
    const EcReadPinBinding &expected,
    uint64_t maxLifetimeMicros = kEcReceiverReadMaxLifetimeMicros);
// Caller must have committed the original authorization transaction, including
// its family-specific owner, pin protection and Closing conflict checks.
Result<EcReceiverReadCapability> signEcReceiverReadCapability(
    const EcCapabilityKey &,
    const VerifiedEcReadReceiverChallenge &,
    uint64_t maxLifetimeMicros = kEcReceiverReadMaxLifetimeMicros);
Result<VerifiedEcReceiverRead> verifyEcReceiverReadCapability(
    const EcCapabilityKey &,
    const EcReceiverReadCapability &,
    const EcReadPinBinding &expected,
    const Uuid &actualRuntime,
    uint64_t nowBootMicros,
    uint64_t maxLifetimeMicros = kEcReceiverReadMaxLifetimeMicros);

namespace ec_receiver_read_detail {
class Codec {
 public:
  static std::array<uint8_t, kEcReadPinBindingBytes> encode(const EcReadPinBinding &);
  static std::array<uint8_t, kEcReadReceiverClaimsBytes> encodeClaims(const EcReadReceiverClaims &,
                                                                      bool approval = false);
  static std::array<uint8_t, kEcReadReceiverChallengeBytes> encode(const EcReadReceiverChallenge &);
  static std::array<uint8_t, kEcReceiverReadCapabilityBytes> encode(const EcReceiverReadCapability &);
  static Result<EcReadReceiverChallenge> decodeChallenge(std::string_view);
  static Result<EcReadPinBinding> decodeBinding(std::string_view);
  static Result<EcReceiverReadCapability> decodeCapability(std::string_view);
  static Result<EcReadReceiverChallenge> signChallenge(const EcCapabilityKey &, const EcReadReceiverClaims &, uint64_t);
  static Result<VerifiedEcReadReceiverChallenge> verifyChallenge(const EcCapabilityKey &,
                                                                 const EcReadReceiverChallenge &,
                                                                 const EcReadPinBinding &,
                                                                 uint64_t);
  static Result<EcReceiverReadCapability> approve(const EcCapabilityKey &,
                                                  const VerifiedEcReadReceiverChallenge &,
                                                  uint64_t);
  static Result<VerifiedEcReceiverRead> verify(const EcCapabilityKey &,
                                               const EcReceiverReadCapability &,
                                               const EcReadPinBinding &,
                                               const Uuid &,
                                               uint64_t,
                                               uint64_t);
};
}  // namespace ec_receiver_read_detail
}  // namespace hf3fs::storage

template <>
struct hf3fs::serde::SerdeMethod<hf3fs::storage::EcReadPinBinding> {
  static void serialize(const storage::EcReadPinBinding &value, auto &out) {
    if constexpr (requires { typename std::decay_t<decltype(out)>::is_binary_out; }) {
      const auto bytes = storage::ec_receiver_read_detail::Codec::encode(value);
      serde::serialize(std::string_view(reinterpret_cast<const char *>(bytes.data()), bytes.size()), out);
    } else {
      serde::serialize(value.serdeToReadable(), out);
    }
  }
  static Result<Void> deserialize(storage::EcReadPinBinding &value, auto &in) {
    if constexpr (!requires { typename std::decay_t<decltype(in)>::is_binary_in; }) {
      return makeError(StatusCode::kInvalidFormat, "receiver read bindings require binary Serde");
    } else {
      std::string_view bytes;
      RETURN_ON_ERROR(serde::deserialize(bytes, in));
      CHECK_RESULT(decoded, storage::ec_receiver_read_detail::Codec::decodeBinding(bytes));
      value = std::move(decoded);
      return Void{};
    }
  }
};

template <>
struct hf3fs::serde::SerdeMethod<hf3fs::storage::EcReadReceiverChallenge> {
  static void serialize(const storage::EcReadReceiverChallenge &value, auto &out) {
    if constexpr (requires { typename std::decay_t<decltype(out)>::is_binary_out; }) {
      const auto bytes = storage::ec_receiver_read_detail::Codec::encode(value);
      serde::serialize(std::string_view(reinterpret_cast<const char *>(bytes.data()), bytes.size()), out);
    } else {
      serde::serialize(value.serdeToReadable(), out);
    }
  }
  static Result<Void> deserialize(storage::EcReadReceiverChallenge &value, auto &in) {
    if constexpr (!requires { typename std::decay_t<decltype(in)>::is_binary_in; }) {
      return makeError(StatusCode::kInvalidFormat, "receiver challenges require binary Serde");
    } else {
      std::string_view bytes;
      RETURN_ON_ERROR(serde::deserialize(bytes, in));
      CHECK_RESULT(decoded, storage::ec_receiver_read_detail::Codec::decodeChallenge(bytes));
      value = std::move(decoded);
      return Void{};
    }
  }
};
template <>
struct hf3fs::serde::SerdeMethod<hf3fs::storage::EcReceiverReadCapability> {
  static void serialize(const storage::EcReceiverReadCapability &value, auto &out) {
    if constexpr (requires { typename std::decay_t<decltype(out)>::is_binary_out; }) {
      const auto bytes = storage::ec_receiver_read_detail::Codec::encode(value);
      serde::serialize(std::string_view(reinterpret_cast<const char *>(bytes.data()), bytes.size()), out);
    } else {
      serde::serialize(value.serdeToReadable(), out);
    }
  }
  static Result<Void> deserialize(storage::EcReceiverReadCapability &value, auto &in) {
    if constexpr (!requires { typename std::decay_t<decltype(in)>::is_binary_in; }) {
      return makeError(StatusCode::kInvalidFormat, "receiver read capabilities require binary Serde");
    } else {
      std::string_view bytes;
      RETURN_ON_ERROR(serde::deserialize(bytes, in));
      CHECK_RESULT(decoded, storage::ec_receiver_read_detail::Codec::decodeCapability(bytes));
      value = std::move(decoded);
      return Void{};
    }
  }
};

namespace hf3fs::storage {
static_assert(serde::Serializable<EcReadPinBinding>);
static_assert(serde::Serializable<EcReadReceiverChallenge>);
static_assert(serde::Serializable<EcReceiverReadCapability>);
}  // namespace hf3fs::storage

FMT_BEGIN_NAMESPACE
template <typename T>
requires(std::is_same_v<T, hf3fs::storage::EcReadPinBinding> ||
         std::is_same_v<T, hf3fs::storage::EcReadReceiverChallenge> ||
         std::is_same_v<T, hf3fs::storage::EcReceiverReadCapability>) struct formatter<T>
    : formatter<std::string_view> {
  template <typename Context>
  auto format(const T &value, Context &ctx) const {
    return formatter<std::string_view>::format(value.serdeToReadable(), ctx);
  }
};
FMT_END_NAMESPACE
