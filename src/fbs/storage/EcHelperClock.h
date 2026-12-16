#pragma once

#include <algorithm>
#include <openssl/rand.h>
#include <tuple>

#include "fbs/storage/EcBootClock.h"
#include "fbs/storage/EcHelperDirect.h"

namespace hf3fs::storage {

inline constexpr uint8_t kEcHelperClockReturn = 1;
inline constexpr uint8_t kEcHelperClockDirect = 2;
// A forwarding helper can commit a shorter interval after preparation.
// Distinct modes keep exact-budget receipts and the client ingress unchanged.
inline constexpr uint8_t kEcHelperClockReturnCeiling = 3;
inline constexpr uint8_t kEcHelperClockDirectCeiling = 4;
inline constexpr uint64_t kEcHelperClockMaxMicros = 60'000'000;

inline constexpr bool ecHelperClockAllowsShortening(uint8_t mode) {
  return mode == kEcHelperClockReturnCeiling || mode == kEcHelperClockDirectCeiling;
}

struct EcHelperClockBinding {
  EcSha256 planDigest{};
  uint32_t block = 0;
  uint8_t position = 0;
  uint8_t mode = 0;
  uint64_t budgetMicros = 0;
  Uuid nonce = Uuid::zero();

  bool operator==(const EcHelperClockBinding &) const = default;
  uint8_t operation() const {
    if (mode == kEcHelperClockReturnCeiling) return kEcHelperClockReturn;
    if (mode == kEcHelperClockDirectCeiling) return kEcHelperClockDirect;
    return mode;
  }
  bool valid() const {
    return planDigest != EcSha256{} && block < kEcIntegrityMaxBlocks && position < 10 &&
           (mode == kEcHelperClockReturn || mode == kEcHelperClockDirect ||
            (position != 0 && ecHelperClockAllowsShortening(mode))) &&
           budgetMicros > 0 && budgetMicros <= kEcHelperClockMaxMicros && !nonce.is_nil();
  }
};

struct EcHelperClockConfirmation {
  EcHelperClockBinding binding;
  Uuid ticket = Uuid::zero();
};

struct EcHelperClockPrepareReq {
  EcHelperClockBinding binding;
  EcHelperCapability grant;
};

struct EcHelperClockPrepareRsp {
  SERDE_STRUCT_FIELD(result, (Result<EcHelperClockConfirmation>{makeError(StorageClientCode::kNotInitialized)}));
};

struct EcClockedHelperReq {
  EcHelperClockConfirmation confirmation;
  EcHelperHopReq request;
  EcSha256 forwardMac{};
};

struct EcClockedHelperDirectReq {
  EcHelperClockConfirmation confirmation;
  EcHelperDirectHopReq request;
  EcSha256 forwardMac{};
};

namespace ec_helper_clock_detail {
inline Result<Uuid> randomId() {
  Uuid id = Uuid::zero();
  if (RAND_bytes(id.data, sizeof(id.data)) != 1) return makeError(StatusCode::kIOError, "EC clock entropy unavailable");
  id.data[6] = (id.data[6] & 0x0f) | 0x40;
  id.data[8] = (id.data[8] & 0x3f) | 0x80;
  return id;
}

// The wrappers carry opaque tickets and existing bearer credentials. A text
// serializer must never expose either, including inside a failed RPC log.
template <class Record, auto... Members>
struct BinaryRecord {
  static void serialize(const Record &value, auto &out) {
    if constexpr (requires { typename std::decay_t<decltype(out)>::is_binary_out; }) {
      ec_helper_detail::writeTuple(std::tie((value.*Members)...), out, std::index_sequence_for<decltype(Members)...>{});
    } else {
      serde::serialize(std::string_view("EC helper clock record (redacted)"), out);
    }
  }

  static Result<Void> deserialize(Record &value, auto &in) {
    if constexpr (requires { typename std::decay_t<decltype(in)>::is_binary_in; }) {
      Varint64 count = 0;
      RETURN_ON_ERROR(serde::deserialize(count, in));
      if (count != sizeof...(Members)) return makeError(StatusCode::kInvalidFormat, "wrong EC clock record extent");
      auto fields = std::tie((value.*Members)...);
      return ec_helper_detail::readTuple(fields, in);
    } else {
      return makeError(StatusCode::kInvalidFormat, "EC helper clock records require binary Serde");
    }
  }
};
}  // namespace ec_helper_clock_detail

inline Result<EcHelperClockBinding> makeEcHelperClockBinding(const EcSha256 &planDigest, uint32_t block,
                                                              uint8_t position, uint8_t mode,
                                                              uint64_t remainingMicros) {
  // Exact proposals must leave room for the round trip. A ceiling is narrowed
  // to the remaining time after the receiver echoes this exact proposal.
  if (remainingMicros < 2) return makeError(StorageClientCode::kTimeout);
  const auto reserve = ecHelperClockAllowsShortening(mode) ? 0 : std::clamp<uint64_t>(remainingMicros / 8, 1, 50'000);
  const auto budget = std::min(remainingMicros - reserve, kEcHelperClockMaxMicros);
  CHECK_RESULT(nonce, ec_helper_clock_detail::randomId());
  EcHelperClockBinding binding{planDigest, block, position, mode, budget, nonce};
  if (!binding.valid()) return makeError(StatusCode::kInvalidArg);
  return binding;
}

inline bool ecHelperClockCanConfirm(const EcHelperClockBinding &proposed, const EcHelperClockConfirmation &reply,
                                    uint64_t remainingMicros) {
  return proposed.valid() && proposed == reply.binding && !reply.ticket.is_nil() &&
         remainingMicros >= proposed.budgetMicros;
}

}  // namespace hf3fs::storage

namespace hf3fs::serde {
template <>
struct SerdeMethod<storage::EcHelperClockBinding>
    : storage::ec_helper_clock_detail::BinaryRecord<storage::EcHelperClockBinding,
        &storage::EcHelperClockBinding::planDigest, &storage::EcHelperClockBinding::block,
        &storage::EcHelperClockBinding::position, &storage::EcHelperClockBinding::mode,
        &storage::EcHelperClockBinding::budgetMicros, &storage::EcHelperClockBinding::nonce> {};
template <>
struct SerdeMethod<storage::EcHelperClockConfirmation>
    : storage::ec_helper_clock_detail::BinaryRecord<storage::EcHelperClockConfirmation,
        &storage::EcHelperClockConfirmation::binding, &storage::EcHelperClockConfirmation::ticket> {};
template <>
struct SerdeMethod<storage::EcHelperClockPrepareReq>
    : storage::ec_helper_clock_detail::BinaryRecord<storage::EcHelperClockPrepareReq,
        &storage::EcHelperClockPrepareReq::binding, &storage::EcHelperClockPrepareReq::grant> {};
template <>
struct SerdeMethod<storage::EcClockedHelperReq>
    : storage::ec_helper_clock_detail::BinaryRecord<storage::EcClockedHelperReq,
        &storage::EcClockedHelperReq::confirmation, &storage::EcClockedHelperReq::request,
        &storage::EcClockedHelperReq::forwardMac> {};
template <>
struct SerdeMethod<storage::EcClockedHelperDirectReq>
    : storage::ec_helper_clock_detail::BinaryRecord<storage::EcClockedHelperDirectReq,
        &storage::EcClockedHelperDirectReq::confirmation, &storage::EcClockedHelperDirectReq::request,
        &storage::EcClockedHelperDirectReq::forwardMac> {};
}  // namespace hf3fs::serde

static_assert(hf3fs::serde::Serializable<hf3fs::storage::EcHelperClockPrepareReq>);
static_assert(hf3fs::serde::Serializable<hf3fs::storage::EcHelperClockPrepareRsp>);
static_assert(hf3fs::serde::Serializable<hf3fs::storage::EcClockedHelperReq>);
static_assert(hf3fs::serde::Serializable<hf3fs::storage::EcClockedHelperDirectReq>);
