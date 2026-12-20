#pragma once

#include "fbs/meta/EcFileTreeRead.h"
#include "fbs/storage/EcReceiverRead.h"

namespace hf3fs::meta {
inline constexpr uint16_t kEcReceiverReadDescriptorVersion = 1;
enum class EcReceiverReadPhase : uint8_t { Describe = 1, Authorize = 2 };

// This description contains no data authority. The complete twelve-slot
// mapping is checked even when only one candidate needs an authorization.
struct EcReceiverReadDescriptor {
  SERDE_STRUCT_FIELD(version, kEcReceiverReadDescriptorVersion);
  SERDE_STRUCT_FIELD(origin, storage::EcReadOrigin::FlatPin);
  SERDE_STRUCT_FIELD(manifest, EcManifest{});
  SERDE_STRUCT_FIELD(snapshot, EcV2PinSnapshot{});
  SERDE_STRUCT_FIELD(contentSha256, storage::EcSha256{});
  SERDE_STRUCT_FIELD(contextDigest, storage::EcSha256{});
};
using EcReadReceiverChallenges = std::array<std::optional<storage::EcReadReceiverChallenge>, 12>;
using EcReceiverReadGrants = std::array<std::optional<storage::EcReceiverReadCapability>, 12>;

Result<Void> validateEcReceiverReadDescriptor(const EcReceiverReadDescriptor &);
Result<storage::EcSha256> digestEcReceiverReadDescriptor(const EcReceiverReadDescriptor &);
Result<storage::EcReadPinBinding> ecReadPinBindingAt(const EcReceiverReadDescriptor &, size_t index);
Result<std::array<storage::EcReadPinBinding, 12>> ecReadPinBindings(const EcReceiverReadDescriptor &);
// Commits the accepted range identity, fixed root and selected Data slot.
// Mutable closing progress is excluded; issuance must separately check Active.
Result<storage::EcSha256> ecTreeReadContextDigest(const EcTreeReadRecord &, size_t stripeIndex);
Result<Void> validateEcReceiverReadSelection(EcReceiverReadPhase,
                                            const storage::EcSha256 &descriptorDigest,
                                            const EcReadReceiverChallenges &);
}  // namespace hf3fs::meta

template <typename T>
requires(std::is_same_v<T, std::optional<hf3fs::storage::EcReadReceiverChallenge>> ||
         std::is_same_v<T, std::optional<hf3fs::storage::EcReceiverReadCapability>>)
struct hf3fs::serde::SerdeMethod<std::array<T, 12>> {
  static void serialize(const std::array<T, 12> &values, auto &out) {
    out.arrayBegin();
    if constexpr (requires { typename std::decay_t<decltype(out)>::is_binary_out; }) {
      for (auto it = values.rbegin(); it != values.rend(); ++it) serde::serialize(*it, out);
    } else {
      for (const auto &value : values) serde::serialize(value, out);
    }
    out.arrayEnd(values.size());
  }
  static Result<Void> deserialize(std::array<T, 12> &values, auto &in) {
    if constexpr (requires { typename std::decay_t<decltype(in)>::is_binary_in; }) {
      Varint64 count = 0;
      RETURN_ON_ERROR(serde::deserialize(count, in));
      if (count != values.size()) return makeError(StatusCode::kInvalidFormat, "receiver read requires twelve slots");
      for (auto &value : values) RETURN_ON_ERROR(serde::deserialize(value, in));
    } else {
      CHECK_RESULT(container, in.parseContainer());
      if (container.first != values.size())
        return makeError(StatusCode::kInvalidFormat, "receiver read requires twelve slots");
      auto it = std::move(container.second);
      for (auto &value : values) RETURN_ON_ERROR(serde::deserialize(value, in.fetchAndNext(it)));
    }
    return Void{};
  }
};
