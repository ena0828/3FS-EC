#pragma once

#include <functional>
#include <mutex>
#include <optional>
#include <variant>

#include "fbs/storage/EcBootClock.h"
#include "fbs/storage/EcGcControl.h"

namespace hf3fs::storage {
class EcGcAbsentExecutor;
class EcTargetDiscoveryExecutor;
inline constexpr uint64_t kEcGcProbeMaxMicros = 60'000'000;
inline constexpr uint64_t kEcTargetProbeMaxMicros = 30'000'000;
// Target uses the separate C key. Its observation conveys identity only,
// with no GC key ID, disk format, GC protocol or capability flags.
enum class EcGcProbeKind : uint8_t { Gc = 1, Absent = 2, Target = 0x43 };

// Every phase authenticates the entire preceding frame. The request contains
// only a duration. Only the receiving executor compares the boot timestamps.
struct EcGcProbeRequest {
  static constexpr size_t kFrameBytes = 8 + 1 + 16 + 16 + 4 + 4 + 8 + 16 + 8 + 32;
  EcGcProbeKind kind{};
  Uuid keyId = Uuid::zero();
  Uuid authority = Uuid::zero();
  NodeId nodeId{};
  ChainId chainId{};
  TargetId targetId{};
  Uuid nonce = Uuid::zero();
  uint64_t lifetimeMicros = 0;
  std::string serdeToReadable() const { return "EcGcProbeRequest(REDACTED)"; }

 private:
  friend class ec_gc_probe_detail::Codec;
  EcSha256 signature_{};
};

struct EcGcProbeChallenge {
  static constexpr size_t kFrameBytes = 8 + EcGcProbeRequest::kFrameBytes + 16 + 16 + 8 + 8 + 32;
  EcGcProbeRequest request;
  Uuid bootNonce = Uuid::zero();
  Uuid nonce = Uuid::zero();
  uint64_t issuedBootMicros = 0;
  uint64_t expiresBootMicros = 0;
  std::string serdeToReadable() const { return "EcGcProbeChallenge(REDACTED)"; }

 private:
  friend class ec_gc_probe_detail::Codec;
  EcSha256 signature_{};
};

struct EcGcProbeConfirmation {
  static constexpr size_t kFrameBytes = 8 + EcGcProbeChallenge::kFrameBytes + 32;
  EcGcProbeChallenge challenge;
  std::string serdeToReadable() const { return "EcGcProbeConfirmation(REDACTED)"; }

 private:
  friend class ec_gc_probe_detail::Codec;
  EcSha256 signature_{};
};

// This observation cannot authorize deletion or replace an instance recorded
// in the original claim. Each action still checks the live target and policy.
struct EcGcProbeObservation {
  static constexpr size_t kFrameBytes = 8 + EcGcProbeConfirmation::kFrameBytes + 48 + 8 + 8 + 32;
  EcGcProbeConfirmation confirmation;
  EcScopeEndpoint endpoint;
  uint16_t dataProtocol = 0;
  uint16_t diskFormat = 0;
  uint16_t gcProtocol = 0;
  uint16_t capabilities = 0;
  uint64_t observedBootMicros = 0;
  std::string serdeToReadable() const { return "EcGcProbeObservation(REDACTED)"; }

 private:
  friend class ec_gc_probe_detail::Codec;
  EcSha256 signature_{};
};

using EcGcProbeClock = std::function<std::optional<uint64_t>()>;

// A single call owns one nonce and may confirm exactly one challenge. Both
// native Waiters and the final consumer retain this same, non-renewable call.
class EcGcProbeSession final {
 public:
  static Result<std::shared_ptr<EcGcProbeSession>> start(std::shared_ptr<const EcGcKey>,
                                                        EcGcProbeKind,
                                                        const Uuid &authority,
                                                        NodeId,
                                                        ChainId,
                                                        TargetId,
                                                        uint64_t lifetimeMicros = kEcGcProbeMaxMicros,
                                                        EcGcProbeClock = ecHelperBootMicros);
  static Result<std::shared_ptr<EcGcProbeSession>> startTarget(
      std::shared_ptr<const EcScopeControlKey>, const Uuid &authority, NodeId, ChainId, TargetId,
      uint64_t lifetimeMicros = kEcTargetProbeMaxMicros, EcGcProbeClock = ecHelperBootMicros);
  const EcGcProbeRequest &request() const { return request_; }
  Result<Void> check();
  Result<EcGcProbeConfirmation> confirm(const EcGcProbeChallenge &);
  Result<Void> verify(const EcGcProbeObservation &);

 private:
  using Key = std::variant<std::shared_ptr<const EcGcKey>, std::shared_ptr<const EcScopeControlKey>>;
  EcGcProbeSession(Key, EcGcProbeClock);
  static Result<std::shared_ptr<EcGcProbeSession>> startImpl(
      Key, EcGcProbeKind, const Uuid &keyId, const Uuid &authority, NodeId, ChainId, TargetId,
      uint64_t lifetimeMicros, EcGcProbeClock);
  Result<Void> checkLocked();
  Key key_;
  EcGcProbeClock clock_;
  EcGcProbeRequest request_;
  std::mutex mutex_;
  std::optional<EcGcProbeConfirmation> confirmation_;
  uint64_t last_ = 0;
  uint64_t deadline_ = 0;
  bool failed_ = false;
};

// One per executor. A replay of the first message can only request another
// challenge. It cannot access a target. The executor owns the boot identity.
class EcGcProbeRuntime final {
 public:
  explicit EcGcProbeRuntime(EcGcProbeClock clock = ecHelperBootMicros) : clock_(std::move(clock)) {}
  Result<EcGcProbeChallenge> challenge(const EcGcKey &, EcGcProbeKind, const Uuid &authority,
                                       NodeId, const Uuid &bootNonce, const EcGcProbeRequest &);
  Result<Void> verify(const EcGcKey &, EcGcProbeKind, const Uuid &authority,
                      NodeId, const Uuid &bootNonce, const EcGcProbeConfirmation &);
  Result<EcGcProbeChallenge> challenge(const EcScopeControlKey &, EcGcProbeKind, const Uuid &authority,
                                       NodeId, const Uuid &bootNonce, const EcGcProbeRequest &);
  Result<Void> verify(const EcScopeControlKey &, EcGcProbeKind, const Uuid &authority,
                      NodeId, const Uuid &bootNonce, const EcGcProbeConfirmation &);
  void stop();

 private:
  friend class EcGcExecutor;
  friend class EcGcAbsentExecutor;
  friend class EcTargetDiscoveryExecutor;
  Result<EcGcProbeObservation> observeTarget(const EcScopeControlKey &, const Uuid &authority,
                                             NodeId, const Uuid &bootNonce, const EcGcProbeConfirmation &,
                                             const EcScopeEndpoint &);
  Result<EcGcProbeObservation> observe(const EcGcKey &, EcGcProbeKind, const Uuid &authority,
                                       NodeId, const Uuid &bootNonce, const EcGcProbeConfirmation &,
                                       const EcGcLocalTarget &, uint16_t capabilities);
  Result<uint64_t> sampleLocked();
  Result<EcGcProbeChallenge> challengeImpl(const auto &, EcGcProbeKind, const Uuid &, NodeId,
                                          const Uuid &, const EcGcProbeRequest &);
  Result<uint64_t> verifyLocked(const auto &, EcGcProbeKind, const Uuid &, NodeId,
                                const Uuid &, const EcGcProbeConfirmation &);
  EcGcProbeClock clock_;
  std::mutex mutex_;
  uint64_t last_ = 0;
  bool stopped_ = false;
};

namespace ec_gc_probe_detail {
class Codec {
 public:
  template <typename T>
  static std::array<uint8_t, T::kFrameBytes> frame(const T &);
  template <typename T>
  static Result<T> decode(std::string_view);

 private:
  friend class ::hf3fs::storage::EcGcProbeSession;
  friend class ::hf3fs::storage::EcGcProbeRuntime;
  template <typename T>
  static Result<Void> sign(const auto &, T &);
  template <typename T>
  static Result<Void> verify(const auto &, const T &);
};

template <typename T>
struct Wire {
  static void serialize(const T &value, auto &out) {
    if constexpr (requires { typename std::decay_t<decltype(out)>::is_binary_out; }) {
      auto bytes = Codec::frame(value);
      serde::serialize(std::string_view(reinterpret_cast<const char *>(bytes.data()), bytes.size()), out);
    } else {
      serde::serialize(value.serdeToReadable(), out);
    }
  }
  static Result<Void> deserialize(T &value, auto &in) {
    if constexpr (requires { typename std::decay_t<decltype(in)>::is_binary_in; }) {
      std::string_view bytes;
      RETURN_ON_ERROR(serde::deserialize(bytes, in));
      CHECK_RESULT(decoded, Codec::decode<T>(bytes));
      value = std::move(decoded);
      return Void{};
    } else {
      return makeError(StatusCode::kInvalidFormat, "GC probe requires binary Serde");
    }
  }
};
}  // namespace ec_gc_probe_detail
}  // namespace hf3fs::storage

namespace hf3fs::serde {
template <>
struct SerdeMethod<storage::EcGcProbeRequest> : storage::ec_gc_probe_detail::Wire<storage::EcGcProbeRequest> {};
template <>
struct SerdeMethod<storage::EcGcProbeChallenge> : storage::ec_gc_probe_detail::Wire<storage::EcGcProbeChallenge> {};
template <>
struct SerdeMethod<storage::EcGcProbeConfirmation> : storage::ec_gc_probe_detail::Wire<storage::EcGcProbeConfirmation> {};
template <>
struct SerdeMethod<storage::EcGcProbeObservation> : storage::ec_gc_probe_detail::Wire<storage::EcGcProbeObservation> {};
}  // namespace hf3fs::serde

namespace hf3fs::storage {
struct EcGcProbeChallengeRsp {
  SERDE_STRUCT_FIELD(result, (Result<EcGcProbeChallenge>{makeError(StorageClientCode::kNotInitialized)}));
};
struct EcGcProbeObservationRsp {
  SERDE_STRUCT_FIELD(result, (Result<EcGcProbeObservation>{makeError(StorageClientCode::kNotInitialized)}));
};
static_assert(serde::Serializable<EcGcProbeRequest> && serde::Serializable<EcGcProbeChallenge>);
static_assert(serde::Serializable<EcGcProbeConfirmation> && serde::Serializable<EcGcProbeObservation>);
}  // namespace hf3fs::storage

FMT_BEGIN_NAMESPACE
template <typename T>
struct EcGcProbeFormatter : formatter<std::string_view> {
  template <typename Context>
  auto format(const T &value, Context &ctx) const {
    return formatter<std::string_view>::format(value.serdeToReadable(), ctx);
  }
};
template <>
struct formatter<hf3fs::storage::EcGcProbeRequest> : EcGcProbeFormatter<hf3fs::storage::EcGcProbeRequest> {};
template <>
struct formatter<hf3fs::storage::EcGcProbeChallenge> : EcGcProbeFormatter<hf3fs::storage::EcGcProbeChallenge> {};
template <>
struct formatter<hf3fs::storage::EcGcProbeConfirmation> : EcGcProbeFormatter<hf3fs::storage::EcGcProbeConfirmation> {};
template <>
struct formatter<hf3fs::storage::EcGcProbeObservation> : EcGcProbeFormatter<hf3fs::storage::EcGcProbeObservation> {};
FMT_END_NAMESPACE
