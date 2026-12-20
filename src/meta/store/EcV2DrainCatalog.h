#pragma once

#include <span>

#include "meta/store/EcV2ReservationCatalog.h"

namespace hf3fs::meta::server {
class EcV2Coordinator;

// Only the coordinator may construct this after real V2 block reads, full
// descriptor/parity/logical SHA verification and twelve seal barriers.
// This cannot be deserialized or created through a caller-supplied callback.
class EcV2PublishEvidence {
 public:
  const EcOperationRecord &operation() const { return operation_; }
  const EcManifest &manifest() const { return manifest_; }
  const storage::EcSha256 &contentSha256() const { return contentSha256_; }

 private:
  friend class EcV2Coordinator;
  EcV2PublishEvidence(EcOperationRecord operation, EcManifest manifest, storage::EcSha256 content)
      : operation_(std::move(operation)),
        manifest_(std::move(manifest)),
        contentSha256_(content) {}
  EcOperationRecord operation_;
  EcManifest manifest_;
  storage::EcSha256 contentSha256_;
};

struct EcIndexedDrainAck {
  static constexpr size_t kMaxBatch = 8;
  size_t index;
  EcV2DrainObservation observation;
};

// Check the record shape and every ACK that is present. Missing endpoints
// and retirement references still require separate treatment.
Result<Void> verifyEcDrainObservations(const EcV2DrainRecord &, const storage::EcScopeControlKey &);

// Check existing evidence and the entire batch under one key before changing
// any slot. The caller owns state checks, persistence and commit.
CoTryTask<bool> mergeEcDrainAcks(kv::IReadWriteTransaction &,
                                 EcV2DrainRecord &,
                                 const storage::EcScopeControlKey &,
                                 std::span<const EcIndexedDrainAck>);

class EcVerifiedDrainAck {
 public:
  EcVerifiedDrainAck(const EcVerifiedDrainAck &) = default;
  EcVerifiedDrainAck &operator=(const EcVerifiedDrainAck &) = default;
  static Result<EcVerifiedDrainAck> verify(const storage::EcScopeControlKey &,
                                           const EcV2DrainRecord &,
                                           size_t index,
                                           const storage::EcScopeControlRequest &issued,
                                           const storage::EcScopeControlAck &observed);

 private:
  friend class EcV2DrainCatalog;
  friend class EcFileTreeReadCatalog;
  EcVerifiedDrainAck(EcV2DrainIdentity identity, size_t index, EcV2DrainObservation observation)
      : identity_(std::move(identity)),
        index_(index),
        observation_(std::move(observation)) {}
  EcV2DrainIdentity identity_;
  size_t index_;
  EcV2DrainObservation observation_;
};

// T0: close issuance + persist fixed scope/instances and optional publication
// proof. T1: store individually authenticated drained ACKs. T2: reverify all
// persisted ACKs and release exactly the recorded historical reference.
// Callers commit between phases and do all Storage control RPCs outside txn.
// Current inode permission/epoch checks for startPublish/finishPublish belong
// in the same caller txn; releasing/cancelling one's old scope does not need
// current READ permission. No timeouts, quorum or caller booleans bypass T2.
class EcV2DrainCatalog {
 public:
  using Transaction = kv::IReadWriteTransaction;
  // Legacy timed signing helper; its version 1 wire semantics are unchanged.
  static Result<storage::EcScopeControlRequest> makeRequest(const EcV2DrainRecord &,
                                                            size_t index,
                                                            storage::EcScopeControlAction,
                                                            const storage::EcScopeControlKey &,
                                                            uint64_t nowSeconds,
                                                            uint64_t ttlSeconds = 60);
  // Call only with a Closing record obtained after its transaction commits.
  // This helper checks the record's shape, not the fact of commit. Its exact
  // scope and revocation must remain irreversible and must never be reused.
  // A new nonce does not change that durable decision or its endpoint set.
  static Result<storage::EcScopeControlRequest> makeCertificate(const EcV2DrainRecord &,
                                                                size_t index,
                                                                storage::EcScopeControlAction,
                                                                const storage::EcScopeControlKey &);
  static CoTryTask<std::optional<EcV2DrainRecord>> get(Transaction &,
                                                       const EcObjectRef &,
                                                       storage::EcGrantScope,
                                                       const Uuid &,
                                                       const EcOwner &);
  static CoTryTask<EcV2DrainRecord> startRead(Transaction &,
                                              const EcObjectRef &,
                                              const Uuid &pin,
                                              const EcOwner &,
                                              const Uuid &authority,
                                              const Uuid &revocation);
  static CoTryTask<EcV2DrainRecord> startCancel(Transaction &,
                                                const EcObjectRef &,
                                                const Uuid &operation,
                                                const EcOwner &,
                                                const Uuid &authority,
                                                const Uuid &revocation);
  static CoTryTask<EcV2DrainRecord> startPublish(Transaction &,
                                                 const EcV2PublishEvidence &,
                                                 const EcOwner &,
                                                 const Uuid &authority,
                                                 const Uuid &revocation);
  static CoTryTask<EcV2DrainRecord> recordAck(Transaction &,
                                             const EcVerifiedDrainAck &,
                                             const storage::EcScopeControlKey &);
  static CoTryTask<EcV2DrainRecord> recordRetirement(Transaction &,
                                                    const EcObjectRef &,
                                                    storage::EcGrantScope,
                                                    const Uuid &scope,
                                                    const EcOwner &,
                                                    size_t index,
                                                    const storage::EcScopeControlKey &);
  static CoTryTask<EcPinRecord> finishRead(Transaction &,
                                           const EcObjectRef &,
                                           const Uuid &pin,
                                           const EcOwner &,
                                           const storage::EcScopeControlKey &);
  static CoTryTask<EcOperationRecord> finishCancel(Transaction &,
                                                   const EcObjectRef &,
                                                   const Uuid &operation,
                                                   const EcOwner &,
                                                   const storage::EcScopeControlKey &);
  static CoTryTask<EcOperationRecord> finishPublish(Transaction &,
                                                    const EcObjectRef &,
                                                    const Uuid &operation,
                                                    const EcOwner &,
                                                    const storage::EcScopeControlKey &);
};
}  // namespace hf3fs::meta::server
