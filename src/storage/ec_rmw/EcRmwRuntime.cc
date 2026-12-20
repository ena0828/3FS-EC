#include "EcRmwRuntime.h"
#include "EcRmwClock.h"

#include <folly/experimental/coro/BlockingWait.h>
#include <folly/experimental/coro/Sleep.h>
#include <folly/experimental/coro/WithCancellation.h>

#include "fbs/storage/EcRmwRpc.h"

namespace hf3fs::storage {
Result<std::unique_ptr<EcRmwRuntime>> EcRmwRuntime::create(std::shared_ptr<const EcRmwKey> key,
                                                           Uuid authority,
                                                           flat::NodeId node,
                                                           Clock clock,
                                                           std::shared_ptr<EcReadAuthorizationRuntime> receiver) {
  if (!key || authority.is_nil() || node == flat::NodeId{} || !clock) return makeError(StatusCode::kInvalidArg);
  auto runtime = std::unique_ptr<EcRmwRuntime>(
      new EcRmwRuntime(std::move(key), authority, node, std::move(clock), std::move(receiver)));
  try {
    runtime->worker_ = std::thread([raw = runtime.get()] { raw->work(); });
  } catch (...) {
    return makeError(StatusCode::kNotEnoughMemory);
  }
  return std::move(runtime);
}
EcRmwRuntime::~EcRmwRuntime() {
  // Never destroy resources behind an unfinished task. The application owns
  // the checked shutdown order; an omitted/failed join is a contract violation.
  if (worker_.joinable()) std::terminate();
}
Result<VerifiedEcRmwPlan> EcRmwRuntime::verify(const Entry &entry, const EcRmwGrant &grant, EcRmwRight right) const {
  if (entry.plan->worker().nodeId != node_ || entry.installed.claims.version != grant.claims.version)
    return makeError(StatusCode::kAuthenticationFail);
  return EcRmwAuthorization::verify(*key_, grant, entry.plan, entry.plan->worker(), authority_, right,
                                    ecRmwNow(grant, receiver_, clock_));
}
Result<EcRmwRuntime::Preparation> EcRmwRuntime::prepareInstall(std::shared_ptr<const EcRmwPlan> plan,
                                                              const EcRmwGrant &grant,
                                                              TransportPolicy transport,
                                                              std::chrono::steady_clock::time_point deadline) {
  if (!client::isExplicitEcTransportPolicy(transport)) return makeError(StatusCode::kInvalidArg);
  if (!plan || plan->worker().nodeId != node_) return makeError(StatusCode::kAuthenticationFail);
  auto verified =
      EcRmwAuthorization::verify(*key_, grant, plan, plan->worker(), authority_, EcRmwRight::Install,
                                 ecRmwNow(grant, receiver_, clock_));
  RETURN_ON_ERROR(verified);
  std::lock_guard lock(mutex_);
  if (closing_) return makeError(StorageClientCode::kResourceBusy);
  const auto now = ecRmwNow(grant, receiver_, clock_);
  if (std::chrono::steady_clock::now() >= deadline) return makeError(StorageClientCode::kTimeout);
  RETURN_ON_ERROR(EcRmwAuthorization::checkLifetime(grant.claims, now));
  if (installBinding_ && installBinding_->planId == plan->input().planId &&
      (installBinding_->digest != plan->digest() || installBinding_->transport != transport))
    return makeError(StatusCode::kTokenMismatch);
  if (!entry_) {
    installBinding_ = InstallBinding{plan->input().planId, plan->digest(), transport};
    return Preparation{true};
  }
  const bool same = entry_->plan->input().planId == plan->input().planId;
  if (same && (entry_->plan->digest() != plan->digest() || entry_->transport != transport))
    return makeError(StatusCode::kTokenMismatch);
  if (entry_->observation.state == EcRmwLocalState::Running || entry_->observation.state == EcRmwLocalState::Queued) {
    if (same) return Preparation{false};
    return makeError(StorageClientCode::kResourceBusy);
  }
  if (same && entry_->observation.state == EcRmwLocalState::Complete && entry_->observation.error == StatusCode::kOK)
    return Preparation{false};
  if ((!same && entry_->observation.state != EcRmwLocalState::Complete) || !entry_->renewal.expired())
    return makeError(StorageClientCode::kResourceBusy);
  if (entry_->observation.state == EcRmwLocalState::Receiving && entry_->observation.received.any()) {
    // A failed admission drops the candidate's last strong reference, even
    // on exception. Put and Submit remain available on the original entry.
    constexpr auto needed = uint16_t(EcRmwRight::Execute) | uint16_t(EcRmwRight::Observe);
    if ((grant.claims.rights & needed) != needed) return makeError(StatusCode::kAuthenticationFail);
    auto lease = entry_->lease.lock();
    if (!lease) return makeError(StorageClientCode::kResourceBusy);
    auto renewal = std::make_shared<const Renewal>(Renewal{std::move(lease), deadline});
    entry_->renewal = renewal;
    return Preparation{true, std::move(renewal)};
  }
  installBinding_ = InstallBinding{plan->input().planId, plan->digest(), transport};
  entry_.reset();  // No running job; releases its old ticket and reservation.
  return Preparation{true};
}
Result<Void> EcRmwRuntime::install(std::shared_ptr<const EcRmwPlan> plan,
                                   const EcRmwGrant &grant,
                                   std::shared_ptr<NativeEcRmwIo> io,
                                   const std::shared_ptr<const Renewal> &renewal) {
  if (!plan || !io || io->planDigest() != plan->digest()) return makeError(StatusCode::kTokenMismatch);
  const auto transport = io->transportPolicy();
  return installInternal(std::move(plan), grant, io, transport, io.get(), renewal);
}
Result<Void> EcRmwRuntime::installInternal(std::shared_ptr<const EcRmwPlan> plan,
                                           const EcRmwGrant &grant,
                                           std::shared_ptr<EcRmwIo> io,
                                           TransportPolicy transport,
                                           const NativeEcRmwIo *native,
                                           const std::shared_ptr<const Renewal> &renewal) {
  if (!plan || !io || !client::isExplicitEcTransportPolicy(transport))
    return makeError(StatusCode::kInvalidArg);
  if (plan->worker().nodeId != node_) return makeError(StatusCode::kAuthenticationFail);
  auto verified =
      EcRmwAuthorization::verify(*key_, grant, plan, plan->worker(), authority_, EcRmwRight::Install,
                                 ecRmwNow(grant, receiver_, clock_));
  RETURN_ON_ERROR(verified);
  RETURN_ON_ERROR(io->check());
  std::lock_guard lock(mutex_);
  if (closing_) return makeError(StorageClientCode::kResourceBusy);
  if (renewal && (!native || native->lease_ != renewal->lease || !entry_ || entry_->renewal.lock() != renewal))
    return makeError(StatusCode::kTokenMismatch);
  if (installBinding_ && (installBinding_->planId != plan->input().planId ||
                          installBinding_->digest != plan->digest() || installBinding_->transport != transport))
    return makeError(StatusCode::kTokenMismatch);
  if (entry_ && entry_->plan->input().planId == plan->input().planId) {
    if (entry_->plan->digest() != plan->digest() || entry_->transport != transport)
      return makeError(StatusCode::kTokenMismatch);
    if (renewal) {
      // Submit, expiry or revocation won the race. Observe that job, never
      // turn a pending replacement into an implicit retry of its execution.
      if (entry_->observation.state != EcRmwLocalState::Receiving) return Void{};
    } else if (entry_->observation.state != EcRmwLocalState::Complete || entry_->observation.error == StatusCode::kOK) {
      return Void{};  // Running/successful replay cannot restart; failed same-plan retry may reupload.
    }
  }
  if (!renewal && entry_ && entry_->observation.state != EcRmwLocalState::Complete)
    return makeError(StorageClientCode::kResourceBusy);
  auto entry = std::make_unique<Entry>();
  entry->plan = std::move(plan);
  if (!renewal) {
    auto patch = EcRmwPatchBuffer::create(entry->plan);
    RETURN_ON_ERROR(patch);
    entry->patch = std::move(*patch);
  }
  entry->io = std::move(io);
  if (native) entry->lease = native->lease_;
  entry->installed = grant;
  entry->transport = transport;
  entry->observation.planId = entry->plan->input().planId;
  entry->observation.planDigest = entry->plan->digest();
  if (native) {
    RETURN_ON_ERROR(native->check());
    const auto now = ecRmwNow(grant, receiver_, clock_);
    RETURN_ON_ERROR(native->checkInstallAt(now));
    if (renewal && std::chrono::steady_clock::now() >= renewal->deadline) return makeError(StorageClientCode::kTimeout);
    RETURN_ON_ERROR(EcRmwAuthorization::checkLifetime(grant.claims, now));
  }
  // Commit only after all checks and allocations. A malformed uploaded
  // block can only be detected by the final patch SHA. Keep the allocation,
  // but require a complete fresh upload on successful reinstallation.
  if (renewal) {
    entry->patch = std::move(entry_->patch);
    entry->patch->restartUpload();
  }
  installBinding_ = InstallBinding{entry->plan->input().planId, entry->plan->digest(), transport};
  entry_ = std::move(entry);
  wake_.notify_one();
  return Void{};
}
Result<EcRmwObservation> EcRmwRuntime::put(const Uuid &id, const EcRmwGrant &grant, uint32_t block,
                                          std::string_view bytes, TransportPolicy transport) {
  if (!client::isExplicitEcTransportPolicy(transport)) return makeError(StatusCode::kInvalidArg);
  std::lock_guard lock(mutex_);
  if (closing_) return makeError(StorageClientCode::kResourceBusy);
  if (!entry_ || entry_->plan->input().planId != id) return makeError(StatusCode::kKVStoreNotFound);
  RETURN_ON_ERROR(verify(*entry_, grant, EcRmwRight::Upload));
  if (!(grant.claims.rights & uint16_t(EcRmwRight::Observe))) return makeError(StatusCode::kAuthenticationFail);
  if (entry_->transport != transport) return makeError(StatusCode::kTokenMismatch);
  if (entry_->observation.state != EcRmwLocalState::Receiving) return makeError(StatusCode::kTokenStale);
  RETURN_ON_ERROR(entry_->io->check());
  RETURN_ON_ERROR(entry_->patch->put(block, bytes));
  entry_->observation.received = entry_->patch->received();
  // Recheck observation rights and capture the ack before a new Install
  // can reset the bitmap or a concurrent Submit can advance the state.
  return queryLocked(id, grant);
}
Result<EcRmwObservation> EcRmwRuntime::submit(const Uuid &id, const EcRmwGrant &grant, TransportPolicy transport) {
  if (!client::isExplicitEcTransportPolicy(transport)) return makeError(StatusCode::kInvalidArg);
  std::lock_guard lock(mutex_);
  if (closing_) return makeError(StorageClientCode::kResourceBusy);
  if (!entry_ || entry_->plan->input().planId != id) return makeError(StatusCode::kKVStoreNotFound);
  auto verified = verify(*entry_, grant, EcRmwRight::Execute);
  RETURN_ON_ERROR(verified);
  if (entry_->transport != transport) return makeError(StatusCode::kTokenMismatch);
  if (entry_->observation.state != EcRmwLocalState::Receiving) return entry_->observation;
  RETURN_ON_ERROR(entry_->io->check());
  auto patch = entry_->patch->finish();
  RETURN_ON_ERROR(patch);
  entry_->ownedPatch = std::move(*patch);
  entry_->patch.reset();
  entry_->execute.emplace(std::move(*verified));
  entry_->observation.state = EcRmwLocalState::Queued;
  wake_.notify_one();
  return entry_->observation;
}
Result<EcRmwObservation> EcRmwRuntime::query(const Uuid &id, const EcRmwGrant &grant) const {
  std::lock_guard lock(mutex_);
  return queryLocked(id, grant);
}
Result<EcRmwObservation> EcRmwRuntime::queryLocked(const Uuid &id, const EcRmwGrant &grant) const {
  if (!entry_ || entry_->plan->input().planId != id) return makeError(StatusCode::kKVStoreNotFound);
  RETURN_ON_ERROR(verify(*entry_, grant, EcRmwRight::Observe));
  return entry_->observation;  // No wait, no source bytes, no credentials.
}
CoTryTask<EcRmwObservation> EcRmwRuntime::waitForCompletion(Uuid id, EcRmwGrant grant) {
  const auto deadline = std::chrono::steady_clock::now() + kEcRmwObservationWindow;
  std::shared_ptr<folly::CancellationSource> wake;
  {
    std::lock_guard lock(mutex_);
    auto current = queryLocked(id, grant);
    CO_RETURN_ON_ERROR(current);
    if (current->state != EcRmwLocalState::Queued && current->state != EcRmwLocalState::Running)
      co_return std::move(*current);
    if (closing_ || !activeObserver_.expired()) co_return makeError(StorageClientCode::kResourceBusy);
    // Serialize the check with completion. A signal between unlock and the
    // timer registration remains visible in the cancellation token.
    wake = std::make_shared<folly::CancellationSource>();
    entry_->observer = activeObserver_ = wake;
  }
  const auto remaining = deadline - std::chrono::steady_clock::now();
  if (remaining > std::chrono::steady_clock::duration::zero()) {
    co_await folly::coro::co_withCancellation(
        wake->getToken(),
        folly::coro::sleepReturnEarlyOnCancel(std::chrono::duration_cast<std::chrono::microseconds>(remaining)));
  }
  std::lock_guard lock(mutex_);
  if (!entry_ || entry_->observer.lock() != wake) co_return makeError(StatusCode::kTokenStale);
  // Neither the timer nor the worker carries a result or extends the grant.
  co_return queryLocked(id, grant);
}
void EcRmwRuntime::work() noexcept {
  static_assert(std::is_nothrow_move_assignable_v<decltype(EcRmwObservation::sealed)>);
  for (;;) {
    Entry *job = nullptr;
    bool skip = false;
    {
      std::unique_lock lock(mutex_);
      wake_.wait(lock, [&] {
        return closing_ || (entry_ && (entry_->observation.state == EcRmwLocalState::Queued ||
                                       entry_->observation.state == EcRmwLocalState::Receiving));
      });
      if (closing_ && (!entry_ || entry_->observation.state != EcRmwLocalState::Queued)) return;
      if (entry_->observation.state == EcRmwLocalState::Receiving) {
        status_code_t invalid = StatusCode::kOK;
        try {
          auto live = verify(*entry_, entry_->installed, EcRmwRight::Install);
          if (!live)
            invalid = live.error().code();
          else {
            auto checked = entry_->io->check();
            if (!checked) invalid = checked.error().code();
          }
        } catch (...) {
          invalid = StatusCode::kNotEnoughMemory;
        }
        if (invalid != StatusCode::kOK) {
          // No task was dispatched. A revoked/expired idle upload must not
          // retain a ticket forever and prevent actual durable scope drain.
          entry_->patch.reset();
          entry_->io.reset();
          entry_->observation.error = invalid;
          entry_->observation.state = EcRmwLocalState::Complete;
        } else {
          wake_.wait_for(lock, std::chrono::milliseconds(50), [&] {
            return closing_ || !entry_ || entry_->observation.state != EcRmwLocalState::Receiving;
          });
        }
        continue;
      }
      job = entry_.get();
      skip = closing_;
      job->observation.state = EcRmwLocalState::Running;
    }
    status_code_t error = StatusCode::kOK;
    std::optional<EcRmwSealedCandidate> output;
    bool taskConstructed = false;
    try {
      // Task frame construction itself cannot dispatch. After this boundary,
      // any unexpected wait/delivery exception conservatively retains unknown.
      if (skip) {
        error = StorageClientCode::kRequestCanceled;
      } else {
        auto task = EcRmwExecution::run(*job->execute, std::move(job->ownedPatch), job->io);
        taskConstructed = true;
        auto result = folly::coro::blockingWait(std::move(task));
        if (result)
          output.emplace(std::move(*result));
        else
          error = result.error().code();
      }
    } catch (const std::bad_alloc &) {
      error = taskConstructed ? StorageCode::kEcSealOutcomeUnknown : StatusCode::kNotEnoughMemory;
    } catch (...) {
      error = taskConstructed ? StorageCode::kEcSealOutcomeUnknown : StatusCode::kIOError;
    }
    // blockingWait has completed. Release target ticket/session/reservation
    // only now, before publishing a terminal *local* observation. No drain or
    // durable Meta publication is inferred from this terminal state.
    job->io.reset();
    job->execute.reset();
    job->patch.reset();
    std::string{}.swap(job->ownedPatch);
    std::shared_ptr<folly::CancellationSource> observer;
    {
      std::lock_guard lock(mutex_);
      job->observation.error = error;
      job->observation.sealed = std::move(output);
      job->observation.state = EcRmwLocalState::Complete;
      observer = job->observer.lock();
    }
    if (observer) observer->requestCancellation();
  }
}
Result<Void> EcRmwRuntime::stopAndJoin() {
  std::lock_guard serial(stopMutex_);
  if (worker_.get_id() == std::this_thread::get_id()) return makeError(StatusCode::kInvalidArg);
  {
    std::lock_guard lock(mutex_);
    if (joined_) return Void{};
    closing_ = true;
    // No task was dispatched for Receiving. Its volatile upload can be dropped
    // while retaining any already persisted Meta intent for same-ID recovery.
    if (entry_ && entry_->observation.state == EcRmwLocalState::Receiving) entry_.reset();
    wake_.notify_one();
  }
  try {
    if (worker_.joinable()) worker_.join();
  } catch (...) {
    return makeError(StorageCode::kEcSealOutcomeUnknown);
  }
  std::lock_guard lock(mutex_);
  joined_ = true;
  return Void{};
}
}  // namespace hf3fs::storage
