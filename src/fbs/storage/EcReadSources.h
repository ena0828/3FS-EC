#pragma once

#include <array>
#include <bit>
#include <utility>

#include "fbs/storage/EcAuthorizationV2.h"

namespace hf3fs::storage {

// Explicitly selected internal source reads may omit one or two old fragments.
// Adopting this container does not change other twelve-valid-grant arrays.
class EcReadSources {
 public:
  using Values = std::array<storage::EcCapabilityV2, 12>;
  static constexpr uint16_t kAll = 0x0fff;

  EcReadSources() = default;
  EcReadSources(Values values) : values_(std::move(values)) {}
  EcReadSources &operator=(Values values) {
    values_ = std::move(values);
    return *this;
  }
  storage::EcCapabilityV2 &operator[](size_t index) { return values_[index]; }
  const storage::EcCapabilityV2 &operator[](size_t index) const { return values_[index]; }
  constexpr size_t size() const { return 12; }
  auto begin() { return values_.begin(); }
  auto end() { return values_.end(); }
  auto begin() const { return values_.begin(); }
  auto end() const { return values_.end(); }

  // Structural validation only: the caller still checks each present binding
  // against its committed plan, and Storage authenticates the actual grant.
  Result<uint16_t> presentMask() const {
    uint16_t mask = 0;
    uint16_t version = 0;
    for (size_t n = 0; n < size(); ++n) {
      const auto &grant = values_[n];
      if (empty(grant)) continue;
      // The scalar encoder omits the other version's clock fields. Check the
      // original object before encoding, so it cannot normalize mixed domains.
      if (!storage::ecValidDataGrantTime(grant.claims)) return invalid();
      storage::EcCapabilityV2 decoded;
      RETURN_ON_ERROR(serde::deserialize(decoded, serde::serialize(grant)));
      if (version && version != grant.claims.version) return invalid();
      version = grant.claims.version;
      mask |= uint16_t{1} << n;
    }
    if (mask == kAll) return mask;
    if ((std::popcount(mask) != 10 && std::popcount(mask) != 11) ||
        version != storage::kEcReceiverGrantVersion) return invalid();
    for (size_t n = 0; n < size(); ++n) {
      if (!(mask & (uint16_t{1} << n))) continue;
      const auto &claims = values_[n].claims;
      if (claims.scopeKind != storage::EcGrantScope::ReadPin ||
          claims.rights != static_cast<uint16_t>(storage::EcGrantRightV2::ReadBlock)) return invalid();
    }
    return mask;
  }

 private:
  friend struct ::hf3fs::serde::SerdeMethod<EcReadSources>;
  static folly::Unexpected<Status> invalid() {
    return makeError(StatusCode::kInvalidFormat, "invalid EC source read set");
  }
  static bool empty(const storage::EcCapabilityV2 &grant) {
    // Comparing only public claims would discard a surviving private MAC.
    // A legacy frame also omits receiver fields, which must be checked here.
    return grant.claims.version == storage::kEcGrantVersionV2 && !grant.claims.rights &&
           grant.claims.grantId.is_nil() && grant.claims.receiver == storage::EcDataWindow{} &&
           serde::serialize(grant) == serde::serialize(storage::EcCapabilityV2{});
  }
  Values values_{};
};
}  // namespace hf3fs::storage

template <>
struct hf3fs::serde::SerdeMethod<hf3fs::storage::EcReadSources> {
  using Sources = storage::EcReadSources;
  // The new envelope contains a marker and a bounded byte string. Its inner
  // array has twelve zero-or-one slots and must be consumed completely.
  static constexpr uint64_t kOptionalExtent = 2;
  static constexpr std::string_view kMarker = "3FS-EC-READ-SOURCES-1";
  static constexpr size_t kMaximumSlotBytes = 1 + 12 + 11 * (storage::kEcReceiverGrantBytes + 36);

  static void serialize(const Sources &value, auto &out) {
    const auto mask = value.presentMask();
    out.arrayBegin();
    if (!mask) {
      // Serde's writer cannot return an error. Invalid in-memory values must
      // remain undecodable instead of silently dropping a non-default slot.
      out.arrayEnd(0);
      return;
    }
    if (*mask == Sources::kAll) {
      if constexpr (requires { typename std::decay_t<decltype(out)>::is_binary_out; }) {
        for (auto it = value.values_.rbegin(); it != value.values_.rend(); ++it) serde::serialize(*it, out);
      } else {
        for (const auto &grant : value.values_) serde::serialize(grant, out);
      }
      out.arrayEnd(12);
      return;
    }
    if constexpr (requires { typename std::decay_t<decltype(out)>::is_binary_out; }) {
      auto slots = serde::serialize(uint8_t{12});
      for (size_t n = 0; n < value.size(); ++n) {
        const bool present = (*mask & (uint16_t{1} << n)) != 0;
        slots += serde::serialize(static_cast<uint8_t>(present ? 1 : 0));
        if (present) slots += serde::serialize(value.values_[n]);
      }
      serde::serialize(std::string_view(slots), out);
      serde::serialize(kMarker, out);
    } else {
      serde::serialize(kMarker, out);
      // Never render the binary slot body, which contains private MACs.
      serde::serialize(std::string_view("EcReadSources(REDACTED)"), out);
    }
    out.arrayEnd(kOptionalExtent);
  }

  static Result<Void> deserialize(Sources &value, auto &in) {
    if constexpr (!requires { typename std::decay_t<decltype(in)>::is_binary_in; }) {
      return makeError(StatusCode::kInvalidFormat, "EC source reads require binary Serde");
    } else {
      Varint64 count = 0;
      RETURN_ON_ERROR(serde::deserialize(count, in));
      const bool optional = count == kOptionalExtent;
      if (count != 12 && !optional) return Sources::invalid();
      Sources decoded;
      if (optional) {
        std::string_view marker;
        RETURN_ON_ERROR(serde::deserialize(marker, in));
        if (marker != kMarker) return Sources::invalid();
        std::string_view bytes;
        RETURN_ON_ERROR(serde::deserialize(bytes, in));
        if (bytes.size() > kMaximumSlotBytes) return Sources::invalid();
        serde::In<std::string_view> slots(bytes);
        uint8_t slotCount = 0;
        RETURN_ON_ERROR(serde::deserialize(slotCount, slots));
        if (slotCount != 12) return Sources::invalid();
        for (auto &grant : decoded.values_) {
          uint8_t extent = 0;
          RETURN_ON_ERROR(serde::deserialize(extent, slots));
          if (extent > 1) return Sources::invalid();
          if (extent == 0) continue;
          RETURN_ON_ERROR(serde::deserialize(grant, slots));
        }
        if (!slots.str().empty()) return Sources::invalid();
      } else {
        for (auto &grant : decoded.values_) RETURN_ON_ERROR(serde::deserialize(grant, in));
      }
      CHECK_RESULT(mask, decoded.presentMask());
      if (optional == (mask == Sources::kAll)) return Sources::invalid();
      value = std::move(decoded);
      return Void{};
    }
  }
};
