#include "meta/store/EcTerminalEvidence.h"
#include <algorithm>
#include <folly/experimental/coro/Sleep.h>
#include <folly/small_vector.h>
#include <new>
#include <span>

#include "meta/components/EcDrainExchange.h"
#include "meta/service/MetaOperator.h"
#include "meta/store/EcFileTreeReadCatalog.h"
#include "meta/store/detail/EcSourceEvidenceTxn.h"
#include "meta/store/detail/EcTreeSourceAck.h"

namespace hf3fs::meta::server {
namespace {
using Catalog = EcFileTreeReadCatalog;
template <typename R, typename Fn>
CoTryTask<R> treeReadTransaction(std::shared_ptr<kv::IKVEngine> engine, Fn fn, bool commit = true) {
  bool commitStarted = false;
  try {
    auto inner = engine->createReadWriteTransaction();
    if (!inner) co_return makeError(StatusCode::kIOError, "could not create EC tree read transaction");
    Catalog::Tx txn(*inner, Catalog::transactionProfile());
    auto value = co_await fn(txn);
    CO_RETURN_ON_ERROR(value);
    if (commit) {
      commitStarted = true;
      CO_RETURN_ON_ERROR(co_await txn.commit());
    }
    co_return std::move(*value);
  } catch (const std::bad_alloc &) {
    co_return makeError(commitStarted ? TransactionCode::kMaybeCommitted : StatusCode::kNotEnoughMemory);
  } catch (...) {
    co_return makeError(commitStarted ? TransactionCode::kMaybeCommitted : StatusCode::kIOError);
  }
}
template <typename R, typename Fn>
CoTryTask<R> receiverReadTransaction(std::shared_ptr<kv::IKVEngine> engine,
                                     Fn fn,
                                     kv::FDBRetryStrategy::Config config,
                                     std::optional<SteadyTime> deadline) {
  bool commitStarted = false;
  try {
    auto inner = engine->createReadWriteTransaction();
    if (!inner) co_return makeError(StatusCode::kIOError, "could not create EC receiver read transaction");
    // Leave an unknown commit visible to the caller. Only transaction errors
    // known not to have committed may be retried inside this approval call.
    config.retryMaybeCommitted = false;
    kv::FDBRetryStrategy retry(config);
    CO_RETURN_ON_ERROR(retry.init(inner.get()));
    while (true) {
      if (deadline && SteadyClock::now() >= *deadline) co_return makeError(MetaCode::kOperationTimeout);
      commitStarted = false;
      // Different endpoint approvals update the same source issuance row.
      // Recreate the budget wrapper after each real transaction reset, and
      // recheck the entire fixed range rather than reusing earlier evidence.
      Result<R> value = makeError(StatusCode::kUnknown);
      {
        Catalog::Tx txn(*inner, Catalog::transactionProfile());
        value = co_await fn(txn);
        if (value) {
          commitStarted = true;
          auto committed = co_await txn.commit();
          if (committed) co_return std::move(*value);
          value = makeError(committed.error());
        }
      }
      // No capability exists at this point, even when a commit reply was
      // lost. Only a later, explicitly successful commit can return evidence.
      if (deadline && SteadyClock::now() >= *deadline) co_return makeError(value.error());
      CO_RETURN_ON_ERROR(co_await retry.onError(inner.get(), value.error()));
    }
  } catch (const std::bad_alloc &) {
    co_return makeError(commitStarted ? TransactionCode::kMaybeCommitted : StatusCode::kNotEnoughMemory);
  } catch (...) {
    co_return makeError(commitStarted ? TransactionCode::kMaybeCommitted : StatusCode::kIOError);
  }
}
EcTreeReadRsp response(EcTreeReadRecord record) {
  EcTreeReadRsp rsp;
  rsp.record = std::move(record);
  return rsp;
}
}  // namespace

CoTryTask<EcTreeReadRsp> MetaOperator::acquireEcTreeRead(AcquireEcTreeReadReq req) {
  CO_RETURN_ON_ERROR(req.valid());
  CO_RETURN_ON_ERROR(co_await authenticateEcFileRange(req));
  CO_RETURN_ON_ERROR(ecV2Coordinator_->checkEnabled());
  // The wire owner is informational. Bind the actual effective authenticated
  // UID and client namespace exactly as the permanent file-session service.
  req.intent.owner = EcOwner{req.user.uid, req.client.uuid};
  auto work = [request = req, key = ecV2Coordinator_->sharedControlKey()](Catalog::Tx &txn) -> CoTryTask<EcTreeReadRsp> {
    if (!request.stripeIndex) {
      auto record = co_await Catalog::acquire(txn, request.intent, key.get());
      CO_RETURN_ON_ERROR(record);
      co_return response(std::move(*record));
    }
    auto reserved = co_await Catalog::reserveRangeRead(txn, request.intent, *request.stripeIndex);
    CO_RETURN_ON_ERROR(reserved);
    const auto &source = reserved->source.record();
    auto rsp = response(std::move(reserved->range));
    rsp.read.emplace();
    rsp.read->manifest = source.manifest;
    rsp.read->contentSha256 = source.intent.slot.contentSha256;
    rsp.read->snapshot = *rsp.record.stripes[*request.stripeIndex].snapshot;
    co_return rsp;
  };
  auto result =
      co_await folly::coro::co_withCancellation({}, treeReadTransaction<EcTreeReadRsp>(kvEngine_, std::move(work)));
  CO_RETURN_ON_ERROR(result);
  // Only successful durable issuance reservation can produce a bearer. A
  // delayed grant after T0 still meets the irreversible Storage scope deny.
  if (result->read) CO_RETURN_ON_ERROR(ecV2Coordinator_->addReadGrants(*result->read));
  co_return std::move(*result);
}

CoTryTask<EcTreeReadBoundRsp> MetaOperator::acquireEcTreeReadBound(AcquireEcTreeReadBoundReq req) {
  CO_RETURN_ON_ERROR(req.valid());
  CO_RETURN_ON_ERROR(co_await authenticateEcFileRange(req));
  CO_RETURN_ON_ERROR(ecV2Coordinator_->checkEnabled());
  req.intent.owner = EcOwner{req.user.uid, req.client.uuid};
  const auto *coordinator = ecV2Coordinator_.get();
  auto work = [request = req, coordinator,
               key = ecV2Coordinator_->sharedControlKey()](Catalog::Tx &txn) -> CoTryTask<EcTreeReadBoundRsp> {
    EcTreeReadBoundRsp response;
    if (!request.stripeIndex) {
      auto record = co_await Catalog::acquire(txn, request.intent, key.get());
      CO_RETURN_ON_ERROR(record);
      response.record = std::move(*record);
      co_return response;
    }
    // This preserves the accepted session's READ right and conflict-reads
    // every Data source in the range before reserving the selected issuance.
    // Current inode permissions do not replace accepted-open ownership.
    auto reserved = co_await Catalog::reserveRangeRead(txn, request.intent, *request.stripeIndex);
    CO_RETURN_ON_ERROR(reserved);
    const auto &source = reserved->source.record();
    response.record = std::move(reserved->range);
    response.read.emplace();
    auto &descriptor = response.read->descriptor;
    descriptor.origin = storage::EcReadOrigin::TreeRange;
    descriptor.manifest = source.manifest;
    descriptor.snapshot = *response.record.stripes[*request.stripeIndex].snapshot;
    descriptor.contentSha256 = source.intent.slot.contentSha256;
    auto context = ecTreeReadContextDigest(response.record, *request.stripeIndex);
    CO_RETURN_ON_ERROR(context);
    descriptor.contextDigest = *context;
    CO_RETURN_ON_ERROR(validateEcReceiverReadDescriptor(descriptor));
    if (request.phase == EcReceiverReadPhase::Authorize)
      CO_RETURN_ON_ERROR(coordinator->checkReadChallenges(descriptor, request.descriptorDigest, request.challenges));
    co_return response;
  };
  const auto deadline = config_.operation_timeout() == 0_s
                            ? std::optional<SteadyTime>{}
                            : std::optional<SteadyTime>{SteadyClock::now() + config_.operation_timeout()};
  auto result = co_await folly::coro::co_withCancellation(
      {}, receiverReadTransaction<EcTreeReadBoundRsp>(kvEngine_, std::move(work), createRetryConfig(), deadline));
  CO_RETURN_ON_ERROR(result);
  if (result->read) {
    auto maximum = ecV2Coordinator_->receiverReadLifetimeMicros();
    CO_RETURN_ON_ERROR(maximum);
    result->read->maxLifetimeMicros = *maximum;
    if (req.phase == EcReceiverReadPhase::Authorize) {
      // No bearer is constructed on an unsuccessful or unknown commit.
      auto grants = ecV2Coordinator_->approveReadChallenges(result->read->descriptor, req.descriptorDigest, req.challenges);
      CO_RETURN_ON_ERROR(grants);
      result->read->grants = std::move(*grants);
    }
  }
  co_return std::move(*result);
}

CoTryTask<EcTreeReadRsp> MetaOperator::queryEcTreeRead(QueryEcTreeReadReq req) {
  CO_RETURN_ON_ERROR(req.valid());
  CO_RETURN_ON_ERROR(co_await authenticateEcFileRange(req));
  req.intent.owner = EcOwner{req.user.uid, req.client.uuid};
  auto value = co_await treeReadTransaction<EcTreeReadRecord>(
      kvEngine_,
      [intent = req.intent, key = ecV2Coordinator_->controlKeyForObservation()](Catalog::Tx &txn) {
        return Catalog::observe(txn, intent, key);
      },
      false);
  CO_RETURN_ON_ERROR(value);
  co_return response(std::move(*value));
}

CoTryTask<EcTreeReadRsp> MetaOperator::releaseEcTreeRead(ReleaseEcTreeReadReq req) {
  CO_RETURN_ON_ERROR(req.valid());
  CO_RETURN_ON_ERROR(co_await authenticateEcFileRange(req));
  CO_RETURN_ON_ERROR(ecV2Coordinator_->checkEnabled());
  const auto batch = config_.ec_tree_read_ack_batch();
  if (!batch || batch > EcIndexedDrainAck::kMaxBatch) co_return makeError(StatusCode::kInvalidConfig);
  folly::small_vector<EcVerifiedDrainAck, 1> pending;
  try {
    pending.reserve(batch);
  } catch (const std::bad_alloc &) {
    co_return makeError(StatusCode::kNotEnoughMemory);
  }
  req.intent.owner = EcOwner{req.user.uid, req.client.uuid};
  const auto authority = ecV2Coordinator_->authority();
  auto started = co_await folly::coro::co_withCancellation(
      {},
      treeReadTransaction<EcTreeReadRecord>(
          kvEngine_,
          [intent = req.intent, revocations = req.revocations, authority,
           key = ecV2Coordinator_->sharedControlKey()](Catalog::Tx &txn) {
            return Catalog::startClosing(txn, intent, authority, revocations, key.get());
          }));
  CO_RETURN_ON_ERROR(started);
  if (started->state == EcTreeReadState::Released) co_return response(std::move(*started));
  const auto deadline = SteadyClock::now() + config_.ec_v2_drain_timeout();
  for (size_t stripe = 0; stripe < started->stripeCount; ++stripe) {
    if (started->stripes[stripe].slot.kind == EcTreeSlotKind::Zero) continue;
    // Only use T0 to bind the identity. The retirement scan reloads the
    // pin and all durable progress, including a peer's intervening release.
    auto expected = ec_tree_detail::closingIdentity(*started, stripe);
    CO_RETURN_ON_ERROR(expected);
    auto action = storage::EcScopeControlAction::Revoke;
    ec_tree_detail::SourceEvidenceTransaction receipts(*kvEngine_, Catalog::transactionProfile());
    const auto scan = [intent = req.intent, stripe, id = std::move(*expected),
                       key = ecV2Coordinator_->sharedControlKey()](Catalog::Tx &txn) {
      return ec_tree_detail::recordRangeRetirements(txn, intent, stripe, id, *key);
    };
    auto current = co_await receipts.record(scan);
    CO_RETURN_ON_ERROR(current);
    // Keep a single pin and round per batch. The caller owns pending until
    // the commit (including a possible point-read fallback) has returned.
    auto flush = [&]() -> CoTryTask<Void> {
      if (pending.empty()) co_return Void{};
      CO_RETURN_ON_ERROR(co_await authenticateEcFileRange(req));
      const auto replies = std::span<const EcVerifiedDrainAck>(pending.data(), pending.size());
      auto saved = co_await folly::coro::co_withCancellation(
          {},
          receipts.record(
              [intent = req.intent, stripe, key = ecV2Coordinator_->sharedControlKey(), replies](Catalog::Tx &txn) {
                return Catalog::recordVerifiedAcks(txn, intent, stripe, *key, replies);
              }));
      CO_RETURN_ON_ERROR(saved);
      current = std::move(saved);
      pending.clear();
      co_return Void{};
    };
    while (!ecAllTerminal(*current)) {
      EcDrainRound round(ecV2Coordinator_->controlAuthorization());
      for (size_t endpoint = 0; endpoint < current->identity.endpoints.count; ++endpoint) {
        if (ecTerminalAt(*current, endpoint)) continue;
        if (SteadyClock::now() >= deadline) {
          CO_RETURN_ON_ERROR(co_await flush());
          co_return makeError(MetaCode::kOperationTimeout, "tree range remains Closing; retry its original identities");
        }
        CO_RETURN_ON_ERROR(co_await authenticateEcFileRange(req));
        auto observed = co_await ecV2Coordinator_->observeDrain(*current, endpoint, action, deadline, &round);
        if (!observed) {
          CO_RETURN_ON_ERROR(co_await flush());
          // A nonempty flush reloads the exact range, source and revocation.
          // Only that committed record can resolve a transient RPC failure.
          const auto &peer = current->observations[endpoint];
          const auto code = observed.error().code();
          if (peer && (code == StorageClientCode::kResourceBusy || code == StorageClientCode::kTimeout)) {
            const auto &cancel = co_await folly::coro::co_current_cancellation_token;
            if (!cancel.isCancellationRequested() && SteadyClock::now() < deadline) {
              CO_RETURN_ON_ERROR(EcVerifiedDrainAck::verify(
                  ecV2Coordinator_->controlKey(), *current, endpoint, peer->request, peer->ack));
              continue;
            }
          }
          co_return makeError(std::move(observed.error()));
        }
        if (!*observed) continue;
        pending.push_back(std::move(**observed));
        if (pending.size() == batch) {
          CO_RETURN_ON_ERROR(co_await flush());
        } else {
          // Authenticate each reply even when it waits for a later commit.
          CO_RETURN_ON_ERROR(co_await authenticateEcFileRange(req));
        }
      }
      CO_RETURN_ON_ERROR(co_await flush());
      if (ecAllTerminal(*current))
        break;
      if (SteadyClock::now() >= deadline)
        co_return makeError(MetaCode::kOperationTimeout, "tree source has pending storage readers");
      // Every remaining endpoint returned a verified response. Any error
      // above returns to the caller, whose next invocation starts at Revoke.
      action = storage::EcScopeControlAction::Query;
      co_await folly::coro::sleep(config_.ec_v2_drain_poll_interval());
      current = co_await receipts.record(scan);
      CO_RETURN_ON_ERROR(current);
    }
  }
  CO_RETURN_ON_ERROR(co_await authenticateEcFileRange(req));
  auto key = ecV2Coordinator_->sharedControlKey();
  auto result = co_await folly::coro::co_withCancellation(
      {},
      treeReadTransaction<EcTreeReadRecord>(kvEngine_, [intent = req.intent, key](Catalog::Tx &txn) {
        return Catalog::finishRelease(txn, intent, *key);
      }));
  CO_RETURN_ON_ERROR(result);
  co_return response(std::move(*result));
}
}  // namespace hf3fs::meta::server
