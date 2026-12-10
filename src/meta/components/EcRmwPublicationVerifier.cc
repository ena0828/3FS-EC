#include "EcRmwPublicationVerifier.h"

#include <array>
#include <atomic>
#include <folly/ScopeGuard.h>
#include <folly/experimental/coro/Collect.h>
#include <mutex>
#include <optional>

#include "fbs/meta/EcRequestDigest.h"
#include "fbs/storage/EcStageValidationV2.h"
#include "meta/store/EcSharedRepairCatalog.h"
#include "meta/store/detail/EcFileTreeKeys.h"
#include "storage/ec_codec/EcCodec.h"

namespace hf3fs::meta::server {
namespace {
using namespace storage;
using Control = storage::client::EcRequestControl;

// A batch joins before admitting more shards or returning to the catalog.
// Read and seal use separate batches, on opposite sides of the whole-codeword check.
template <typename Operation>
CoTryTask<Void> forEachShard(Operation operation) {
  constexpr size_t window = 4;
  constexpr size_t shards = std::tuple_size_v<EcCodec::Shards>;
  for (size_t first = 0; first < shards; first += window) {
    std::vector<CoTryTask<Void>> batch;
    const size_t end = std::min(first + window, shards);
    batch.reserve(end - first);
    for (size_t i = first; i < end; ++i) batch.push_back(operation(i));
    auto results = co_await folly::coro::co_withCancellation(
        CancellationToken{}, folly::coro::collectAllTryRange(std::move(batch)));
    // An ambiguous seal or a throwing RPC must survive a peer's definite failure.
    // The enclosing verifier classifies exceptions according to the dispatch boundary.
    for (auto &item : results) {
      auto &result = item.value();
      if (!result && result.error().code() == StorageCode::kEcSealOutcomeUnknown)
        co_return makeError(std::move(result.error()));
    }
    for (auto &item : results) {
      auto &result = item.value();
      if (!result) co_return makeError(std::move(result.error()));
    }
  }
  co_return Void{};
}

Result<Void> ready(const Control &c) {
  if (!storage::client::isExplicitEcTransportPolicy(c.transport) ||
      c.deadline == std::chrono::steady_clock::time_point::max())
    return makeError(StatusCode::kInvalidArg);
  if (c.cancellation.isCancellationRequested()) return makeError(StorageClientCode::kRequestCanceled);
  if (std::chrono::steady_clock::now() >= c.deadline) return makeError(StorageClientCode::kTimeout);
  return Void{};
}
EcFragmentAccessV2 access(const EcV2AllocationBinding &a, VersionedChainId route) {
  EcFragmentAccessV2 r;
  r.identity = a.fragment.identity;
  r.operationId = a.fragment.operation;
  r.integrity = a.fragment.integrity;
  r.targetId = a.fragment.placement.target;
  r.vChainId = route;
  return r;
}
}  // namespace
struct EcRmwPublicationVerifier::State {
  Config config;
  std::shared_ptr<kv::IKVEngine> db;
  std::shared_ptr<EcRmwPlanIssuer> issuer;
  std::shared_ptr<storage::client::StorageClient> storage;
  std::shared_ptr<const storage::EcScopeControlKey> controlKey;
  // Each verification is charged as a whole 64MiB application reservation.
  // Before logical allocation: 12*S C++ bytes + bridge/Rust input and
  // verification codeword copies (at most 3 additional 12*S buffers).
  // After verify returns: 12*S bytes; the digest borrows the data shards.
  // S<=1MiB. At most four read RPCs hold a <=64KiB block apiece.
  static constexpr size_t kMaxSlots = 4;
  std::mutex admissionMutex;
  std::array<std::optional<InodeId>, kMaxSlots> active;

  std::optional<size_t> acquire(InodeId inode) {
    std::lock_guard lock(admissionMutex);
    std::optional<size_t> available;
    for (size_t i = 0; i < config.publicationSlots; ++i) {
      if (active[i] == inode) return {};
      if (!active[i] && !available) available = i;
    }
    if (available) active[*available] = inode;
    return available;
  }

  void release(size_t slot) {
    std::lock_guard lock(admissionMutex);
    active[slot].reset();
  }
};
Result<std::shared_ptr<EcRmwPublicationVerifier>> EcRmwPublicationVerifier::create(
    Config c,
    std::shared_ptr<kv::IKVEngine> db,
    std::shared_ptr<EcRmwPlanIssuer> issuer,
    std::shared_ptr<storage::client::StorageClient> storage,
    std::shared_ptr<const EcScopeControlKey> key) {
  if (!db || !issuer || !storage || !key || !key->fileIdentity() || c.authority.is_nil() || !c.now || !c.route ||
      !c.publicationSlots || c.publicationSlots > State::kMaxSlots)
    return makeError(StatusCode::kInvalidConfig);
  auto s = std::make_shared<State>();
  s->config = std::move(c);
  s->db = std::move(db);
  s->issuer = std::move(issuer);
  s->storage = std::move(storage);
  s->controlKey = std::move(key);
  return std::shared_ptr<EcRmwPublicationVerifier>(new EcRmwPublicationVerifier(std::move(s)));
}
CoTryTask<std::shared_ptr<const EcRmwPublicationProof>> EcRmwPublicationVerifier::verify(EcObjectRef object,
                                                                                         EcOwner owner,
                                                                                         Uuid child,
                                                                                         Control control) const {
  return run(state_, object, owner, child, std::move(control));
}
// Direct propagation avoids formatting a code-only unknown/OOM result.
#define RMW_TRY(expr)                                    \
  do {                                                   \
    auto &&r_ = (expr);                                  \
    if (!r_) co_return makeError(std::move(r_.error())); \
  } while (false)
CoTryTask<std::shared_ptr<const EcRmwPublicationProof>> EcRmwPublicationVerifier::run(std::shared_ptr<State> s,
                                                                                      EcObjectRef object,
                                                                                      EcOwner owner,
                                                                                      Uuid child,
                                                                                      Control control) {
  RMW_TRY(ready(control));
  const auto slot = s->acquire(object.inode);
  if (!slot) co_return makeError(StorageClientCode::kResourceBusy);
  auto release = folly::makeGuard([&] { s->release(*slot); });
  std::atomic<bool> irreversible{false};
  try {
    auto raw = s->db->createReadWriteTransaction();
    if (!raw) co_return makeError(StatusCode::kKVStoreNotFound);
    EcFileTreeTxnBudget tx(*raw, EcFileTreeTxnBudget::Profile::Rmw);
    auto initial = co_await EcFileExecutionCatalog::get(tx, owner, object, child);
    RMW_TRY(initial);
    RMW_TRY(co_await tx.commit());
    auto observed = std::move(*initial);
    if (observed.record.state == EcFileExecutionState::Bound) {
      auto issued = co_await s->issuer->issue(object, owner, child);
      RMW_TRY(issued);
      observed = std::move(issued->observed);
      if (!observed.record.allocations || !issued->writes) co_return makeError(StatusCode::kDataCorruption);
      const auto &p = observed.plan->input();
      EcManifest manifest;
      manifest.object = object;
      manifest.stripe = p.stripe;
      manifest.generation = p.targetGeneration;
      manifest.revision = p.targetRevision;
      manifest.logicalLength = p.targetLogicalLength;
      EcCodec::Shards bytes;
      std::array<EcCodecShardView, 12> views;
      auto readShard = [&](size_t i) -> CoTryTask<Void> {
        const auto &a = (*observed.record.allocations)[i];
        manifest.fragments[i] = a.fragment;
        bytes[i].reserve(p.shardBytes);
        for (uint32_t block = 0; block < a.fragment.integrity.blockCount; ++block) {
          RMW_TRY(ready(control));
          auto route = s->config.route(a.endpoint());
          RMW_TRY(route);
          EcReadBlockV2Req req;
          req.request = access(a, *route);
          req.grant = (*issued->writes)[i];
          req.blockIndex = block;
          auto read = co_await s->storage->readEcBlockV2Controlled(req, control);
          RMW_TRY(read);
          RMW_TRY(validateEcReadBlockV2(*read, req));
          bytes[i] += read->payload.data;
        }
        auto integrity = computeEcIntegrity(a.fragment.identity, bytes[i]);
        RMW_TRY(integrity);
        if (*integrity != a.fragment.integrity) co_return makeError(StatusCode::kDataCorruption);
        views[i] = {uint16_t(i), bytes[i]};
        co_return Void{};
      };
      RMW_TRY(co_await forEachShard(readShard));
      RMW_TRY(EcCodec::verify(views, p.targetLogicalLength, p.shardBytes));
      std::array<std::string_view, 10> logical;
      for (size_t i = 0; i < logical.size(); ++i) logical[i] = bytes[i];
      auto hash = computeEcLogicalSha256(logical, p.targetLogicalLength);
      RMW_TRY(hash);
      if (*hash != observed.record.contentSha256) co_return makeError(StatusCode::kDataCorruption);
      // Seal actual twelve immutable bindings, never trust the worker receipts.
      auto sealShard = [&](size_t i) -> CoTryTask<Void> {
        RMW_TRY(ready(control));
        const auto &a = (*observed.record.allocations)[i];
        auto route = s->config.route(a.endpoint());
        RMW_TRY(route);
        EcSealStageV2Req req;
        req.request = access(a, *route);
        req.grant = (*issued->writes)[i];
        irreversible = true;
        auto sealed = co_await s->storage->sealEcStageV2Controlled(req, control);
        RMW_TRY(sealed);
        RMW_TRY(validateEcReceiptV2(*sealed, req.request, req.grant.claims));
        co_return Void{};
      };
      RMW_TRY(co_await forEachShard(sealShard));
      RMW_TRY(ready(control));
      auto closingRaw = s->db->createReadWriteTransaction();
      if (!closingRaw) co_return makeError(StatusCode::kKVStoreNotFound);
      EcFileTreeTxnBudget closing(*closingRaw, EcFileTreeTxnBudget::Profile::Rmw);
      // The private catalog entry rechecks live child/root/epoch and immutable
      // binding in this transaction before permanently closing issuance.
      auto drain = co_await EcFileExecutionCatalog::startPublishClosing(closing,
                                                                        owner,
                                                                        object,
                                                                        child,
                                                                        manifest,
                                                                        *hash,
                                                                        s->config.authority,
                                                                        Uuid::random());
      RMW_TRY(drain);
      RMW_TRY(co_await closing.commit());
      observed.record.drain = std::move(*drain);
      observed.record.state = EcFileExecutionState::Closing;
    }
    if (!observed.record.drain || observed.record.drain->version != kEcV2LifecycleVersion ||
        !observed.record.drain->verifiedManifest || !observed.record.allocations)
      co_return makeError(StatusCode::kTokenStale);
    irreversible = true;
    if (observed.record.state == EcFileExecutionState::Closing) {
      const auto record = *observed.record.drain;
      if (observed.record.ownerKind == EcFileExecutionOwner::Repair
              ? (record.identity.endpoints.count < 12 || record.identity.endpoints.count > 22)
              : record.identity.endpoints.count != 12)
        co_return makeError(StatusCode::kDataCorruption);
      bool probeSpans = true;
      for (size_t i = 0; i < record.identity.endpoints.count; ++i) {
        if (record.observations[i]) continue;
        RMW_TRY(ready(control));
        auto request =
            EcV2DrainCatalog::makeRequest(record, i, EcScopeControlAction::Revoke, *s->controlKey, s->config.now());
        RMW_TRY(request);
        // Existing control transport has its own finite TCP timer. Its owned
        // request must complete even when the outer caller cancels/expires.
        auto ack = co_await s->storage->revokeEcScope(*request);
        RMW_TRY(ack);
        RMW_TRY(verifyEcScopeControlAck(*s->controlKey, *ack, *request));
        if (ack->claims.state != EcScopeControlState::Drained) co_return makeError(StorageClientCode::kResourceBusy);
        for (const bool prefetch : {probeSpans, false}) {
          auto ackRaw = s->db->createReadWriteTransaction();
          if (!ackRaw) co_return makeError(StatusCode::kKVStoreNotFound);
          EcFileTreeTxnBudget ackTx(*ackRaw, EcFileTreeTxnBudget::Profile::Rmw);
          using Reads = EcFileExecutionCatalog::AckReads;
          auto persisted = co_await EcFileExecutionCatalog::recordAck(
              ackTx, owner, object, child, i, *s->controlKey, *request, *ack, prefetch ? Reads::BoundedSpan : Reads::Points);
          // History in the probed span may have consumed the transaction's
          // byte budget. Discard the uncommitted attempt and persist the same
          // authenticated response with point reads, without another revoke.
          if (!persisted && prefetch && ackTx.poisoned() && persisted.error().code() == StatusCode::kInvalidArg) {
            probeSpans = false;
            continue;
          }
          RMW_TRY(persisted);
          RMW_TRY(co_await ackTx.commit());
          break;
        }
      }
    }
    RMW_TRY(ready(control));
    auto finalRaw = s->db->createReadWriteTransaction();
    if (!finalRaw) co_return makeError(StatusCode::kKVStoreNotFound);
    EcFileTreeTxnBudget finalTx(*finalRaw, EcFileTreeTxnBudget::Profile::Rmw);
    auto finished = co_await EcFileExecutionCatalog::finishDrain(finalTx, owner, object, child, *s->controlKey);
    RMW_TRY(finished);
    RMW_TRY(co_await finalTx.commit());
    const auto &record = finished->record;
    if ((record.state != EcFileExecutionState::Drained && record.state != EcFileExecutionState::Published) ||
        !record.drain || record.drain->version != kEcV2LifecycleVersion ||
        !record.allocations || !record.drain->verifiedManifest ||
        (record.state == EcFileExecutionState::Drained && record.drain->state != EcV2DrainState::Closing) ||
        (record.state == EcFileExecutionState::Published && record.drain->state != EcV2DrainState::Published) ||
        record.drain->verifiedContentSha256 != record.contentSha256)
      co_return makeError(StatusCode::kDataCorruption);
    co_return std::shared_ptr<const EcRmwPublicationProof>(
        new EcRmwPublicationProof(finished->plan, *record.drain->verifiedManifest, *record.allocations, *record.drain));
  } catch (const std::bad_alloc &) {
    co_return makeError(irreversible ? StorageCode::kEcSealOutcomeUnknown : StatusCode::kNotEnoughMemory);
  } catch (...) {
    co_return makeError(irreversible ? StorageCode::kEcSealOutcomeUnknown : StatusCode::kIOError);
  }
}
#undef RMW_TRY
#include "EcSharedRepairPublicationVerifier.inc"
}  // namespace hf3fs::meta::server
