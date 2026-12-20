#include "EcRmwPublicationVerifier.h"

#include "EcDrainExchange.h"
#include "EcPublicationShard.h"
#include "EcPublicationWindow.h"

#include <array>
#include <atomic>
#include <folly/ScopeGuard.h>
#include <mutex>
#include <optional>
#include <vector>

#include "fbs/meta/EcRequestDigest.h"
#include "fbs/storage/EcStageValidationV2.h"
#include "meta/store/EcSharedRepairCatalog.h"
#include "meta/store/EcV2LifecycleUtils.h"
#include "meta/store/detail/EcFileTreeKeys.h"
#include "storage/ec_codec/EcCodec.h"

namespace hf3fs::meta::server {
namespace {
using namespace storage;
using Control = storage::client::EcRequestControl;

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

  // Never hold an FDB transaction across a Storage RPC. If the next endpoint
  // cannot drain, persist the verified prefix before returning its error.
  // A lost commit response is resolved by reloading the same Closing record.
  template <typename Persist>
  CoTryTask<Void> drainForPublication(EcV2DrainRecord &record, const Control &control, Persist persist) {
    if (record.identity.endpoints.count > record.observations.size()) co_return makeError(StatusCode::kDataCorruption);
    EcDrainRound round(config.controlAuthorization);
    std::vector<EcIndexedDrainAck> pending;
    pending.reserve(config.ackBatch);
    auto flush = [&]() -> CoTryTask<Void> {
      if (!pending.empty()) {
        auto saved = co_await persist(std::span<const EcIndexedDrainAck>(pending));
        if (!saved) co_return makeError(std::move(saved.error()));
        // A peer can durably drain a later endpoint while we wait for a reply.
        // Learn only from a successful commit for this exact publication.
        // finishDrain still reloads and verifies every receipt before use.
        bool matched = false;
        for (size_t n = pending.back().index + 1; n < record.identity.endpoints.count; ++n) {
          if (record.observations[n] || !saved->observations[n]) continue;
          if (!matched && (saved->version != kEcV2LifecycleVersion ||
                           !ec_v2_lifecycle::same(record.identity, saved->identity)))
            co_return makeError(StatusCode::kTokenMismatch);
          matched = true;
          record.observations[n] = std::move(saved->observations[n]);
        }
        pending.clear();
      }
      co_return Void{};
    };
    for (size_t i = 0; i < record.identity.endpoints.count; ++i) {
      if (record.observations[i]) continue;
      auto allowed = ready(control);
      if (!allowed) {
        CO_RETURN_ON_ERROR(co_await flush());
        co_return makeError(std::move(allowed.error()));
      }
      auto exchange = co_await folly::coro::co_awaitTry(
          round.revoke(*storage, record, i, *controlKey, config.now, control));
      if (exchange.hasException()) {
        // T0 and the seals are already durable. Preserve earlier authenticated
        // replies once, never replay a commit or claim this endpoint drained.
        auto saved = co_await flush();
        if (!saved && saved.error().code() == TransactionCode::kMaybeCommitted)
          co_return makeError(std::move(saved.error()));
        co_return makeError(StorageCode::kEcSealOutcomeUnknown);
      }
      auto &reply = exchange.value();
      if (!reply || reply->ack.claims.state != EcScopeControlState::Drained) {
        CO_RETURN_ON_ERROR(co_await flush());
        // Flushing a nonempty prefix can reveal a peer's durable receipt for
        // this very endpoint. Do not override a signed pending response,
        // cancellation, an expired request or a protocol failure.
        if (!reply && record.observations[i] &&
            (reply.error().code() == StorageClientCode::kResourceBusy ||
             reply.error().code() == StorageClientCode::kTimeout)) {
          CO_RETURN_ON_ERROR(ready(control));
          const auto &ack = *record.observations[i];
          CO_RETURN_ON_ERROR(EcVerifiedDrainAck::verify(*controlKey, record, i, ack.request, ack.ack));
          continue;
        }
        if (!reply) co_return makeError(std::move(reply.error()));
        co_return makeError(StorageClientCode::kResourceBusy);
      }
      pending.push_back({i, std::move(*reply)});
      if (pending.size() == config.ackBatch) {
        CO_RETURN_ON_ERROR(co_await flush());
      }
    }
    co_return co_await flush();
  }
};
Result<std::shared_ptr<EcRmwPublicationVerifier>> EcRmwPublicationVerifier::create(
    Config c,
    std::shared_ptr<kv::IKVEngine> db,
    std::shared_ptr<EcRmwPlanIssuer> issuer,
    std::shared_ptr<storage::client::StorageClient> storage,
    std::shared_ptr<const EcScopeControlKey> key) {
  if (!db || !issuer || !storage || !key || !key->fileIdentity() || c.authority.is_nil() || !c.now || !c.route ||
      !c.publicationSlots || c.publicationSlots > State::kMaxSlots || !c.ackBatch ||
      c.ackBatch > EcIndexedDrainAck::kMaxBatch)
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
    EcFileExecutionObservation observed;
    {
      auto raw = s->db->createReadWriteTransaction();
      if (!raw) co_return makeError(StatusCode::kKVStoreNotFound);
      EcFileTreeTxnBudget tx(*raw, EcFileTreeTxnBudget::Profile::Rmw);
      auto initial = co_await EcFileExecutionCatalog::get(tx, owner, object, child);
      RMW_TRY(initial);
      RMW_TRY(co_await tx.commit());
      observed = std::move(*initial);
    }
    if (observed.record.state == EcFileExecutionState::Bound) {
      auto issued = co_await s->issuer->issuePublication(observed, object, owner, child, control);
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
      // Resume only refused reads, never the verified prefix. Each row has a
      // single writer and the batch joins before any serial fallback.
      constexpr size_t shards = std::tuple_size_v<EcCodec::Shards>;
      std::array<uint32_t, shards> nextBlock{};
      auto readShard = [&](size_t i) -> CoTryTask<Void> {
        const auto &a = (*observed.record.allocations)[i];
        manifest.fragments[i] = a.fragment;
        EcPublicationShard shard(a.fragment.identity, a.fragment.integrity, bytes[i]);
        for (auto &block = nextBlock[i]; block < a.fragment.integrity.blockCount; ++block) {
          RMW_TRY(ready(control));
          auto route = s->config.route(a.endpoint());
          RMW_TRY(route);
          EcReadBlockV2Req req;
          req.request = access(a, *route);
          req.grant = (*issued->writes)[i];
          req.blockIndex = block;
          auto read = co_await s->storage->readEcBlockV2Controlled(req, control);
          RMW_TRY(read);
          RMW_TRY(shard.append(req, std::move(*read)));
        }
        RMW_TRY(shard.finish());
        views[i] = {uint16_t(i), bytes[i]};
        co_return Void{};
      };
      RMW_TRY(co_await forEachPublicationItem<PublicationRetry::ResumeBusyReads>(shards, readShard));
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
      RMW_TRY(co_await forEachPublicationItem(shards, sealShard));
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
      auto &record = *observed.record.drain;
      if (observed.record.ownerKind == EcFileExecutionOwner::Repair
              ? (record.identity.endpoints.count < 12 || record.identity.endpoints.count > 22)
              : record.identity.endpoints.count != 12)
        co_return makeError(StatusCode::kDataCorruption);
      bool probeSpans = true;
      auto persist = [&](std::span<const EcIndexedDrainAck> replies) -> CoTryTask<EcV2DrainRecord> {
        for (;;) {
          auto ackRaw = s->db->createReadWriteTransaction();
          if (!ackRaw) co_return makeError(StatusCode::kKVStoreNotFound);
          EcFileTreeTxnBudget ackTx(*ackRaw, EcFileTreeTxnBudget::Profile::Rmw);
          using Reads = EcFileExecutionCatalog::AckReads;
          auto persisted = co_await EcFileExecutionCatalog::recordAcks(
              ackTx, owner, object, child, *s->controlKey, replies, probeSpans ? Reads::BoundedSpan : Reads::Points);
          // History in the probed span may have consumed the transaction's
          // byte budget. Discard the uncommitted attempt and persist the same
          // authenticated response with point reads, without another revoke.
          if (!persisted && probeSpans && ackTx.exceededBudget()) {
            probeSpans = false;
            continue;
          }
          RMW_TRY(persisted);
          RMW_TRY(co_await ackTx.commit());
          co_return std::move(*persisted);
        }
      };
      RMW_TRY(co_await s->drainForPublication(record, control, persist));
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
