#pragma once

#include <algorithm>
#include <iterator>
#include <optional>
#include <utility>

#include "fbs/storage/EcGcControl.h"

namespace hf3fs::storage {
// Test-only access to the two production-private signing boundaries. Synthetic
// claims and receipts here do not establish committed Meta or Rust/WAL facts.
// Keep one definition shared by the protocol and Meta completion test TUs.
class EcGcControlTestAccess {
 public:
  static Result<EcGcRequest> sign(const EcGcKey &key,
                                  const EcGcRequestClaims &claims,
                                  uint64_t now,
                                  uint64_t ttl = kEcGcMaxTtlSeconds) {
    return ec_gc_control_detail::RequestSigner::sign(key, claims, now, ttl);
  }
  static Result<EcGcRequest> sign(const EcGcKey &key, const EcGcRequestClaims &claims) {
    return sign(key, claims, claims.issuedAtSeconds);
  }
  static Result<EcGcAck> confirm(const EcGcKey &key,
                                 const VerifiedEcGcRequest &request,
                                 Result<EcGcLedgerReceipt> receipt,
                                 const EcGcLocalTarget &target,
                                 Uuid boot,
                                 uint64_t now,
                                 std::optional<Uuid> configuredAuthority = std::nullopt) {
    Uuid defaultAuthority;
    std::fill(std::begin(defaultAuthority.data), std::end(defaultAuthority.data), uint8_t{11});
    return ec_gc_control_detail::AckSigner::sign(key,
                                                request,
                                                std::move(receipt),
                                                target,
                                                configuredAuthority.value_or(defaultAuthority),
                                                boot,
                                                now);
  }
  static Result<EcGcAck> confirm(const EcGcKey &key,
                                 const EcGcRequest &request,
                                 const EcGcLocalTarget &target,
                                 EcSha256 ledger,
                                 uint64_t revision,
                                 Uuid boot) {
    CHECK_RESULT(verified,
                 ec_gc_control_detail::Codec::verifyRequest(key,
                                                            request,
                                                            request.claims.authority,
                                                            request.claims.action,
                                                            target,
                                                            request.claims.issuedAtSeconds));
    return ec_gc_control_detail::AckSigner::sign(key,
                                                verified,
                                                EcGcLedgerReceipt{request.claims.certificate.claimId, ledger, revision},
                                                target,
                                                request.claims.authority,
                                                boot,
                                                request.claims.issuedAtSeconds);
  }
};
}  // namespace hf3fs::storage
