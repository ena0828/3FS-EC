#include "meta/store/EcTerminalEvidence.h"

#include "meta/store/EcV2LifecycleUtils.h"

namespace hf3fs::meta::server {
CoTryTask<Void> verifyEcStoredRetirementReferences(kv::IReadWriteTransaction &txn,
                                                  const EcV2DrainRecord &record) {
  CO_RETURN_ON_ERROR(ec_v2_lifecycle::drainValid(record));
  for (size_t i = 0; i < record.identity.endpoints.count; ++i) {
    if (!record.retirements[i]) continue;
    CO_RETURN_ON_ERROR(co_await EcTargetRetirementCatalog::verifyStoredReference(txn,
        record.identity.endpoints.endpoints[i], record.identity.clusterAuthority, *record.retirements[i]));
  }
  co_return Void{};
}

CoTryTask<Void> verifyEcPresentEvidence(kv::IReadWriteTransaction &txn,
                                       const EcV2DrainRecord &record,
                                       const storage::EcScopeControlKey &key) {
  CO_RETURN_ON_ERROR(verifyEcDrainObservations(record, key));
  if (record.version != kEcV2RetirementDrainVersion) co_return Void{};
  for (size_t i = 0; i < record.identity.endpoints.count; ++i) {
    if (!record.retirements[i]) continue;
    CO_RETURN_ON_ERROR(co_await EcTargetRetirementCatalog::verifyReference(txn,
        record.identity.endpoints.endpoints[i], record.identity.clusterAuthority, *record.retirements[i], key));
  }
  co_return Void{};
}

CoTryTask<Void> verifyEcTerminalEvidence(kv::IReadWriteTransaction &txn,
                                       const EcV2DrainRecord &record,
                                       const storage::EcScopeControlKey &key,
                                       EcTerminalPurpose purpose) {
  if (purpose == EcTerminalPurpose::Publication &&
      (record.version != kEcV2LifecycleVersion || record.terminalUse != EcV2DrainUse::AckOnly ||
       record.identity.kind != storage::EcGrantScope::WriteOperation))
    co_return makeError(StatusCode::kTokenStale, "retirement evidence cannot authorize publication");
  if ((purpose == EcTerminalPurpose::ReadRelease && record.identity.kind != storage::EcGrantScope::ReadPin) ||
      (purpose == EcTerminalPurpose::FencedAbort && record.identity.kind != storage::EcGrantScope::WriteOperation))
    co_return makeError(StatusCode::kDataCorruption, "terminal evidence purpose differs from scope");
  CO_RETURN_ON_ERROR(co_await verifyEcPresentEvidence(txn, record, key));
  if (!ecAllTerminal(record))
    co_return makeError(StatusCode::kTokenStale, "not every fixed endpoint has terminal evidence");
  co_return Void{};
}

CoTryTask<bool> attachEcCompletedRetirements(kv::IReadWriteTransaction &txn,
                                            EcV2DrainRecord &record,
                                            std::optional<size_t> index,
                                            EcV2DrainUse use,
                                            const storage::EcScopeControlKey &key) {
  CO_RETURN_ON_ERROR(co_await verifyEcPresentEvidence(txn, record, key));
  const size_t count = record.identity.endpoints.count;
  if ((index && *index >= count) || (!index && use != EcV2DrainUse::ReadRelease) ||
      (record.identity.kind == storage::EcGrantScope::ReadPin ? use != EcV2DrainUse::ReadRelease
                                                            : use != EcV2DrainUse::AbortOnly))
    co_return makeError(StatusCode::kInvalidArg, "invalid retirement terminal purpose or index");
  bool changed = false;
  const size_t end = index ? *index + 1 : count;
  for (size_t i = index.value_or(0); i < end; ++i) {
    if (ecTerminalAt(record, i)) continue;
    if (record.state != EcV2DrainState::Closing)
      co_return makeError(StatusCode::kTokenStale, "terminal record cannot acquire new evidence");
    auto completed = co_await EcTargetRetirementCatalog::findCompleted(
        txn, record.identity.endpoints.endpoints[i], record.identity.clusterAuthority, key);
    CO_RETURN_ON_ERROR(completed);
    if (!*completed) continue;
    record.version = kEcV2RetirementDrainVersion;
    record.terminalUse = use;
    record.retirements[i] = **completed;
    changed = true;
  }
  if (changed) CO_RETURN_ON_ERROR(ec_v2_lifecycle::drainValid(record));
  co_return changed;
}
}  // namespace hf3fs::meta::server
