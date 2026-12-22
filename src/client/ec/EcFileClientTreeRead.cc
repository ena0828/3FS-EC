#include <algorithm>
#include <folly/CancellationToken.h>

#include "detail/EcFileClientCore.h"
#include "detail/EcPinnedReadRange.h"
#include "detail/EcReadJournalBudget.h"

namespace hf3fs::client::ec::detail {
namespace {
Result<Void> validateTreeRun(const EcFileClientCore &core, const EcTreeReadJournal &j) {
  RETURN_ON_ERROR(j.record().validate());
  if (j.poisoned())
    return makeError(StatusCode::kIOError, "tree journal needs explicit resume after persistence failure");
  if (!serde::equals(j.record().intent.owner, core.owner))
    return makeError(MetaCode::kNoPermission, "tree range differs from actual authenticated owner");
  return Void{};
}
Result<Void> beginTreeAttempt(EcTreeReadJournal &j) {
  auto p = j.latest().value_or(EcTreeReadProgress{});
  if (j.latest()) {
    if (j.retiring() && (!p.localComplete ||
                         (!p.errorCode && p.snapshot && p.snapshot->state == meta::EcTreeReadState::Released)))
      return j.append(std::move(p));
    if (p.attempt == UINT64_MAX) return makeError(StatusCode::kInvalidArg);
    ++p.attempt;
  }
  p.localComplete = false;
  p.errorCode = 0;
  return j.append(std::move(p));
}
Result<Void> finishTreeAttempt(EcTreeReadJournal &j, const std::optional<Status> &error, bool dataReady = false) {
  // A failed release leaves this cleanup attempt outstanding. The caller
  // still receives the RPC error and must retain the active operation.
  if (j.retiring() && error) return Void{};
  auto p = j.latest().value_or(EcTreeReadProgress{});
  if (dataReady && !error) p.dataReady = true;
  p.localComplete = true;
  p.errorCode = error ? error->code() : 0;
  return j.append(std::move(p));
}
Result<meta::EcTreeReadRecord> rememberTree(EcTreeReadJournal &j,
                                            meta::EcTreeReadRecord record,
                                            bool finishOnRelease = false) {
  RETURN_ON_ERROR(validateEcTreeReadSnapshot(j.record(), record));
  auto p = j.latest().value_or(EcTreeReadProgress{});
  if (p.snapshot) RETURN_ON_ERROR(sameEcTreeReadSnapshot(*p.snapshot, record));
  if (finishOnRelease && record.state == meta::EcTreeReadState::Released) {
    // The release reply is terminal. Persist the proof and completion together.
    p.localComplete = true;
    p.errorCode = 0;
  } else if (p.snapshot && p.snapshot->state == record.state) {
    // The query still ran. Both validations above bind the entire range,
    // including authority and revocations, to the immutable record on disk.
    return record;
  }
  p.snapshot = record;
  RETURN_ON_ERROR(j.append(std::move(p)));
  return record;
}
template <typename Read>
Result<Void> validateRead(const meta::EcTreeReadRecord &record, size_t index, const Read &read) {
  if (index >= record.stripeCount) return makeError(StatusCode::kInvalidArg);
  const auto &s = record.stripes[index];
  if (s.slot.kind != meta::EcTreeSlotKind::Data || !s.snapshot || !serde::equals(read.snapshot, *s.snapshot) ||
      read.manifest.object != record.intent.selection.object || read.manifest.stripe != s.slot.stripe ||
      read.manifest.revision != s.slot.revision || read.manifest.generation != s.slot.generation ||
      read.manifest.logicalLength != s.slot.logicalLength || read.contentSha256 != s.slot.contentSha256)
    return makeError(StatusCode::kDataCorruption, "refreshed Data grant changed fixed tree snapshot");
  return Void{};
}
storage::client::EcRequestControl receiverOptions(EcStripeControl control) {
  storage::client::EcRequestControl out;
  out.deadline = control.deadline;
  out.cancellation = control.cancellation;
  out.transport = control.transport;
  return out;
}
}  // namespace

CoTryTask<meta::EcTreeReadRecord> EcFileClientCore::treeRange(std::shared_ptr<EcTreeReadJournal> j,
                                                              bool mayCreate,
                                                              EcStripeControl control) {
  CO_RETURN_ON_ERROR(active(control));
  const auto &run = j->record();
  const bool issued = j->latest() && j->latest()->acquisitionIssued;
  if (issued || !mayCreate) {
    meta::QueryEcTreeReadReq request;
    this->request(request, run.queryRequest);
    request.intent = run.intent;
    auto result = co_await meta->queryEcTreeRead(std::move(request));
    CO_RETURN_ON_ERROR(result);
    if (result->read) co_return makeError(StatusCode::kDataCorruption, "query unexpectedly returned a bearer");
    // Missing after an issued call is unknown. Never create a new snapshot or
    // substitute new identities just because its original reply was lost.
    co_return rememberTree(*j, std::move(result->record));
  }
  auto p = j->latest().value_or(EcTreeReadProgress{});
  p.acquisitionIssued = true;
  CO_RETURN_ON_ERROR(j->append(std::move(p)));
  CO_RETURN_ON_ERROR(active(control));
  if (control.receiverRead) {
    meta::AcquireEcTreeReadBoundReq request;
    this->request(request, run.intent.request);
    request.intent = run.intent;
    request.phase = meta::EcReceiverReadPhase::Describe;
    auto result = co_await meta->acquireEcTreeReadBound(std::move(request), receiverOptions(control));
    CO_RETURN_ON_ERROR(result);
    if (result->read) co_return makeError(StatusCode::kDataCorruption, "range creation returned a stripe description");
    co_return rememberTree(*j, std::move(result->record));
  }
  meta::AcquireEcTreeReadReq request;
  this->request(request, run.intent.request);
  request.intent = run.intent;
  auto result = co_await meta->acquireEcTreeRead(std::move(request));
  CO_RETURN_ON_ERROR(result);
  if (result->read) co_return makeError(StatusCode::kDataCorruption, "range creation unexpectedly returned a bearer");
  co_return rememberTree(*j, std::move(result->record));
}

CoTryTask<EcFileTreeReadOutput> EcFileClientCore::readTreeOwned(std::shared_ptr<EcTreeReadJournal> j,
                                                                EcStripeControl control) {
  CO_RETURN_ON_ERROR(validateTreeRun(*this, *j));
  CO_RETURN_ON_ERROR(active(control));
  if (dataClosed) co_return makeError(StorageClientCode::kNotInitialized, "file data manager closed");
  if (j->retiring()) co_return makeError(StatusCode::kInvalidArg, "retirement cannot acquire a read");
  // A fresh run starts with the durable acquisition intent in treeRange.
  // Replays still open a new attempt before querying the original identity.
  if (j->latest()) {
    if (!hasReadJournalSpace(j->latest()->sequence, kTreeRetirementStates))
      co_return makeError(StorageClientCode::kResourceBusy, "tree read journal needs space for retirement");
    CO_RETURN_ON_ERROR(beginTreeAttempt(*j));
  }
  CancellationSource combined;
  folly::CancellationCallback managerStop(stop.getToken(), [&] { combined.requestCancellation(); });
  folly::CancellationCallback callerStop(control.cancellation, [&] { combined.requestCancellation(); });
  control.cancellation = combined.getToken();
  std::optional<Status> error;
  auto fixed = co_await treeRange(j, true, control);
  if (!fixed) {
    error = std::move(fixed.error());
    (void)finishTreeAttempt(*j, error);
    co_return makeError(std::move(*error));
  }
  if (fixed->state != meta::EcTreeReadState::Active) {
    error.emplace(StatusCode::kTokenStale, "tree range already closing/released; choose a new run for a new read");
    (void)finishTreeAttempt(*j, error);
    co_return makeError(std::move(*error));
  }
  EcFileTreeReadOutput output;
  output.snapshot = *fixed;
  // allocate() zero-initializes the payload, including holes and partial Data tails.
  auto payload = budget->allocate(fixed->readableLength);
  if (!payload)
    error = std::move(payload.error());
  else
    output.data = std::move(*payload);
  auto plan =
      planEcFileRead(j->record().shardBytes, j->record().intent.selection.offset, j->record().intent.selection.length);
  if (!plan) error = std::move(plan.error());
  auto clipped = plan ? clipEcFileRead(*plan, fixed->root.visibleLength)
                      : Result<EcFileExtentPlan>(makeError(StatusCode::kInvalidArg));
  if (!clipped) error = std::move(clipped.error());
  size_t copied = 0;
  for (size_t i = 0; !error && i < fixed->stripeCount; ++i) {
    auto check = active(control);
    if (!check) {
      error = std::move(check.error());
      break;
    }
    const auto &slice = clipped->slices[i];
    const auto &entry = fixed->stripes[i];
    if (copied > output.data.size() || slice.length > output.data.size() - copied) {
      error.emplace(StatusCode::kDataCorruption);
      break;
    }
    if (entry.slot.kind == meta::EcTreeSlotKind::Zero) {
      copied += slice.length;
      continue;
    }
    meta::EcTreeReadRecord refreshedRecord;
    std::optional<meta::AcquireEcReadV2Rsp> legacyRead;
    std::optional<meta::AcquireEcReadBoundV2Rsp> receiverRead;
    if (control.receiverRead) {
      meta::AcquireEcTreeReadBoundReq req;
      request(req, j->record().refreshRequests[i]);
      req.intent = j->record().intent;
      req.stripeIndex = i;
      req.phase = meta::EcReceiverReadPhase::Describe;
      auto refresh = co_await meta->acquireEcTreeReadBound(std::move(req), receiverOptions(control));
      if (!refresh) { error = std::move(refresh.error()); break; }
      refreshedRecord = std::move(refresh->record);
      receiverRead = std::move(refresh->read);
    } else {
      meta::AcquireEcTreeReadReq req;
      request(req, j->record().refreshRequests[i]);
      req.intent = j->record().intent;
      req.stripeIndex = i;
      auto refresh = co_await meta->acquireEcTreeRead(std::move(req));
      if (!refresh) { error = std::move(refresh.error()); break; }
      refreshedRecord = std::move(refresh->record);
      legacyRead = std::move(refresh->read);
    }
    check = validateEcTreeReadSnapshot(j->record(), refreshedRecord);
    if (check) check = sameEcTreeReadSnapshot(*fixed, refreshedRecord);
    if (check && refreshedRecord.state != meta::EcTreeReadState::Active) check = makeError(StatusCode::kTokenStale);
    if (check && !legacyRead && !receiverRead) check = makeError(StatusCode::kDataCorruption, "Data description missing");
    if (check && receiverRead) {
      check = validateRead(*fixed, i, receiverRead->descriptor);
      auto context = meta::ecTreeReadContextDigest(*fixed, i);
      if (check && (!context || *context != receiverRead->descriptor.contextDigest))
        check = makeError(StatusCode::kTokenMismatch, "receiver description changed fixed tree context");
    }
    if (check && legacyRead) check = validateRead(*fixed, i, *legacyRead);
    if (check) check = active(control);
    if (!check) {
      error = std::move(check.error());
      break;
    }
    const auto &pin = j->record().intent.selection.pins[i];
    const auto &manifest = receiverRead ? receiverRead->descriptor.manifest : legacyRead->manifest;
    if (manifest.fragments[0].integrity.wholeLength != j->record().shardBytes) {
      error.emplace(StatusCode::kDataCorruption, "pinned fragment width differs from tree stripe geometry");
      break;
    }
    auto range = std::make_shared<EcPinnedReadRange>();
    if (receiverRead) {
      range->receiverTree = *fixed;
      range->receiverStripe = i;
    }
    range->offset = slice.offsetInStripe;
    const auto logicalLength = entry.slot.logicalLength;
    range->length = slice.offsetInStripe >= logicalLength
                        ? 0 : std::min<uint64_t>(slice.length, logicalLength - slice.offsetInStripe);
    // A dropped waiter must not release bytes still held by the stripe.
    range->stagingOffset = copied;
    range->staging = std::move(output.data);
    EcStripePinIds ids{j->record().session.object, pin.stripe, pin.pin,
                       j->record().refreshRequests[i], j->record().releaseRequest};
    auto session = receiverRead ? stripe->startPinnedReceiverRead(ids, std::move(*receiverRead), control, range)
                                : stripe->startPinnedRead(ids, std::move(*legacyRead), control, range);
    if (!session) {
      error = std::move(session.error());
      break;
    }
    try {
      auto part = co_await session->takeReady();
      if (!part)
        error = std::move(part.error());
      else if ((control.verifyWholeStripe && !part->verifiedWholeStripe) ||
               !serde::equals(part->pinned.snapshot, *entry.snapshot) ||
               !part->logicalData.empty() || range->stagedBytes != range->length ||
               range->stagingOffset != copied || range->staging.size() != fixed->readableLength ||
               part->contentSha256 != entry.slot.contentSha256)
        error.emplace(StatusCode::kDataCorruption, "decoded stripe differs from fixed tree slot");
      else {
        output.wholeStripesVerified += part->verifiedWholeStripe;
        if (range->length) {
          if (output.contiguousDataBytes == copied)
            *output.contiguousDataBytes += range->length;
          else
            output.contiguousDataBytes.reset();
        }
        // Data's logical tail through the captured stripe/EOF is a hole.
        copied += slice.length;
      }
    } catch (const std::bad_alloc &) {
      error.emplace(StatusCode::kNotEnoughMemory);
    } catch (...) {
      error.emplace(StatusCode::kIOError);
    }
    if (error) session->cancel();
    co_await folly::coro::co_withCancellation(CancellationToken{}, session->waitLocalCleanup());
    output.data = std::move(range->staging);
    output.storageBlockCalls += range->storageCalls.load(std::memory_order_relaxed);
    output.verifiedPayloadBytes += range->verifiedPayloadBytes.load(std::memory_order_relaxed);
    output.fallbackStripes += range->fellBack;
    output.rangeQuorumColumns += range->rangeQuorumColumns;
  }
  if (!error && copied != output.data.size()) error.emplace(StatusCode::kDataCorruption);
  if (!error) {
    auto check = active(control);
    if (!check) error = std::move(check.error());
  }
  // The data cannot escape until every local stripe has joined and this
  // single observation of data readiness and completion is durable.
  auto saved = finishTreeAttempt(*j, error, /*dataReady=*/true);
  if (error) co_return makeError(std::move(*error));
  CO_RETURN_ON_ERROR(saved);
  auto check = active(control);
  if (!check) {
    // A successful fsync proves local readiness, not timely delivery.
    error = std::move(check.error());
    (void)finishTreeAttempt(*j, error);
    co_return makeError(std::move(*error));
  }
  co_return output;
}

CoTryTask<meta::EcTreeReadRecord> EcFileClientCore::releaseTreeOwned(std::shared_ptr<EcTreeReadJournal> j,
                                                                     EcStripeControl control) {
  CO_RETURN_ON_ERROR(validateTreeRun(*this, *j));
  CO_RETURN_ON_ERROR(active(control));
  CO_RETURN_ON_ERROR(beginTreeAttempt(*j));
  auto fixed = co_await treeRange(j, false, control);
  if (!fixed) {
    std::optional<Status> error = std::move(fixed.error());
    (void)finishTreeAttempt(*j, error);
    co_return makeError(std::move(*error));
  }
  if (fixed->state == meta::EcTreeReadState::Released) {
    CO_RETURN_ON_ERROR(finishTreeAttempt(*j, std::nullopt));
    co_return *fixed;
  }
  auto check = active(control);
  if (check) {
    auto p = *j->latest();
    p.releaseIssued = true;
    CO_RETURN_ON_ERROR(j->append(std::move(p)));
    check = active(control);
  }
  if (!check) {
    std::optional<Status> error = std::move(check.error());
    (void)finishTreeAttempt(*j, error);
    co_return makeError(std::move(*error));
  }
  meta::ReleaseEcTreeReadReq req;
  request(req, j->record().releaseRequest);
  req.intent = j->record().intent;
  for (size_t i = 0; i < fixed->stripeCount; ++i)
    if (fixed->stripes[i].slot.kind == meta::EcTreeSlotKind::Data) req.revocations[i] = j->record().revocations[i];
  auto result = co_await meta->releaseEcTreeRead(std::move(req));
  if (!result) {
    std::optional<Status> error = std::move(result.error());
    (void)finishTreeAttempt(*j, error);
    co_return makeError(std::move(*error));
  }
  if (result->read) co_return makeError(StatusCode::kDataCorruption, "release unexpectedly returned a bearer");
  auto observed = rememberTree(*j, std::move(result->record), /*finishOnRelease=*/true);
  CO_RETURN_ON_ERROR(observed);
  if (observed->state != meta::EcTreeReadState::Released) {
    std::optional<Status> error = Status(StatusCode::kTokenStale, "range has not completed every remote source T2");
    (void)finishTreeAttempt(*j, error);
    co_return makeError(std::move(*error));
  }
  co_return *observed;
}
}  // namespace hf3fs::client::ec::detail
