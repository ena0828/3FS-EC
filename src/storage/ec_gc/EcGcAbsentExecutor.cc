#include "EcGcAbsentExecutor.h"

#include "EcGcProbeObserver.h"

#include <folly/ScopeGuard.h>
#include <folly/experimental/coro/Baton.h>
#include <folly/experimental/coro/WithCancellation.h>

#include "storage/store/StorageTarget.h"
#include "storage/update/EcDiscoveryActivation.h"

namespace hf3fs::storage {
namespace {
// In the exception path even error-message allocation can fail. This status
// intentionally does not format/copy an exception string after dispatch.
Result<EcGcAbsentAck> unknown() noexcept { return makeError(StorageCode::kEcSealOutcomeUnknown); }
}  // namespace

struct EcGcAbsentExecutor::Job {
  struct Completion {
    folly::coro::Baton ready;
    std::atomic<bool> finished{false};
  };
  EcGcAbsentAction action;
  EcGcAbsentRequest request;
  std::shared_ptr<StorageTarget> target;
  Result<EcGcAbsentAck> result{makeError(StorageClientCode::kNotInitialized)};
  // All allocation precedes enqueue. The worker retains this independent
  // owner after its final Job access, including across inline Baton resumes.
  std::shared_ptr<Completion> completion = std::make_shared<Completion>();
  bool submitted = false;
  bool observedCompletion = false;
  folly::coro::Task<void> wait() {
    auto owned = completion;
    co_await owned->ready;
  }
  ~Job() {
    if (submitted && !observedCompletion) std::terminate();
  }
};

EcGcAbsentExecutor::EcGcAbsentExecutor(std::shared_ptr<const EcGcKey> key,
                           Uuid authority,
                           Uuid controlAuthority,
                           NodeId node,
                           Clock clock,
                           ReadOnly readOnly)
    : key_(std::move(key)),
      authority_(authority),
      controlAuthority_(controlAuthority),
      node_(node),
      clock_(std::move(clock)),
      readOnly_(std::move(readOnly)),
      worker_([this] { run(); }),
      workerId_(worker_.get_id()) {}

Result<std::unique_ptr<EcGcAbsentExecutor>> EcGcAbsentExecutor::create(std::shared_ptr<const EcGcKey> key,
                                                           Uuid authority,
                                                           Uuid controlAuthority,
                                                           NodeId node,
                                                           Clock clock,
                                                           ReadOnly readOnly) {
  if (!key || authority.is_nil() || controlAuthority.is_nil() || node == NodeId{} || !clock || !readOnly) {
    return makeError(StatusCode::kInvalidConfig, "absence executor requires explicit G key, G/C authorities, node and clock");
  }
  return std::unique_ptr<EcGcAbsentExecutor>(
      new EcGcAbsentExecutor(std::move(key), authority, controlAuthority, node, std::move(clock), std::move(readOnly)));
}

EcGcAbsentExecutor::~EcGcAbsentExecutor() {
  // Failing fast on a violated ownership contract is preferable to deadlock
  // or detaching a worker that still references this object's queue and key.
  if (!stopAndJoin()) std::terminate();
}

Result<Void> EcGcAbsentExecutor::stopAndJoin() {
  if (std::this_thread::get_id() == workerId_) {
    return makeError(StatusCode::kInvalidArg, "GC worker cannot join its own requests");
  }
  std::unique_lock lock(stopMutex_);
  if (stopped_) return Void{};
  acceptingObservations_.store(false, std::memory_order_release);
  probe_.stop();
  sessions_->closeAndWait();
  // Every admitted coroutine has observed its actual completion before the
  // sentinel. This is not a detached task or a timeout-based drain assertion.
  queue_.enqueue(nullptr);
  worker_.join();
  stopped_ = true;
  return Void{};
}

CoTryTask<Void> EcGcAbsentExecutor::awaitDiscoveryRequest(const EcGcAbsentDiscoveryRequest &request) {
  auto verify = [this, &request](uint64_t sampled) -> Result<Void> {
    if (!acceptingObservations_.load(std::memory_order_acquire))
      return makeError(StorageClientCode::kResourceBusy, "GC executor is closing");
    return verifyEcGcAbsentDiscovery(*key_, request, authority_, node_, sampled);
  };
  return awaitEcControlActivation(request.claims.issuedAtSeconds, clock_, verify, *sessions_, budget_);
}

Result<Void> EcGcAbsentExecutor::validateDiscoveryRequest(const EcGcAbsentDiscoveryRequest &request) const {
  if (!acceptingObservations_.load(std::memory_order_acquire))
    return makeError(StorageClientCode::kResourceBusy, "GC executor is closing");
  return verifyEcGcAbsentDiscovery(*key_, request, authority_, node_, clock_());
}

Result<EcGcAbsentDiscoveryObservation> EcGcAbsentExecutor::observeCapabilities(
    const EcGcAbsentDiscoveryRequest &request,
    std::shared_ptr<StorageTarget> target,
    const std::function<Result<Void>()> &validateLoadedTarget) {
  try {
    if (std::this_thread::get_id() == workerId_ || !target || !validateLoadedTarget)
      return makeError(StatusCode::kInvalidArg);
    auto session = sessions_->acquire();
    RETURN_ON_ERROR(session);
    if (!budget_.try_wait()) return makeError(StorageClientCode::kResourceBusy);
    active_.fetch_add(1);
    auto release = folly::makeGuard([this] {
      active_.fetch_sub(1);
      budget_.signal();
    });
    RETURN_ON_ERROR(validateDiscoveryRequest(request));
    RETURN_ON_ERROR(validateLoadedTarget());
    const bool readOnly = readOnly_();
    CHECK_RESULT(actual, target->gcLocalTarget(node_));
    CHECK_RESULT(
        observed,
        ec_gc_absent_discovery_detail::Codec::signObserved(*key_,
                                                    request,
                                                    actual,
                                                    authority_,
                                                    bootNonce_,
                                                    readOnly ? kEcGcAbsentDiscoveryQueryOnly : kEcGcAbsentDiscoveryConfirmQuery,
                                                    clock_()));
    CHECK_RESULT(after, target->gcLocalTarget(node_));
    const auto &a = actual.endpoint;
    const auto &b = after.endpoint;
    if (a.nodeId != b.nodeId || a.chainId != b.chainId || a.targetId != b.targetId || a.engineUuid != b.engineUuid ||
        a.targetIncarnation != b.targetIncarnation || !after.enabled || after.dataProtocol != 2 ||
        after.diskFormat != 3 || after.gcProtocol != kEcGcSupportedProtocol)
      return makeError(StorageCode::kTargetStateInvalid);
    // Keep the same session/target through the map fence and final fresh
    // authority/expiry/closing check. A later stop cannot invalidate an already
    // observed point in time, but every subsequent absence51 validates afresh.
    RETURN_ON_ERROR(validateLoadedTarget());
    if (readOnly_() != readOnly) return makeError(StorageClientCode::kResourceBusy, "GC admission policy changed");
    RETURN_ON_ERROR(validateDiscoveryRequest(request));
    return observed;
  } catch (const std::bad_alloc &) {
    return makeError(StatusCode::kNotEnoughMemory);
  } catch (...) {
    return makeError(StatusCode::kIOError);
  }
}

Result<EcGcProbeChallenge> EcGcAbsentExecutor::challengeProbe(const EcGcProbeRequest &request) {
  try {
    if (std::this_thread::get_id() == workerId_) return makeError(StatusCode::kInvalidArg);
    if (!acceptingObservations_.load(std::memory_order_acquire))
      return makeError(StorageClientCode::kResourceBusy, "absence executor is closing");
    auto session = sessions_->acquire();
    RETURN_ON_ERROR(session);
    if (!budget_.try_wait()) return makeError(StorageClientCode::kResourceBusy);
    active_.fetch_add(1);
    auto release = folly::makeGuard([this] {
      active_.fetch_sub(1);
      budget_.signal();
    });
    CHECK_RESULT(challenge, probe_.challenge(*key_, EcGcProbeKind::Absent, authority_, node_, bootNonce_, request));
    if (!acceptingObservations_.load(std::memory_order_acquire))
      return makeError(StorageClientCode::kResourceBusy, "absence executor is closing");
    return challenge;
  } catch (const std::bad_alloc &) {
    return makeError(StatusCode::kNotEnoughMemory);
  } catch (...) {
    return makeError(StatusCode::kIOError);
  }
}

Result<Void> EcGcAbsentExecutor::validateProbe(const EcGcProbeConfirmation &confirmation) {
  if (!acceptingObservations_.load(std::memory_order_acquire))
    return makeError(StorageClientCode::kResourceBusy, "absence executor is closing");
  return probe_.verify(*key_, EcGcProbeKind::Absent, authority_, node_, bootNonce_, confirmation);
}

Result<EcGcProbeObservation> EcGcAbsentExecutor::observeProbe(
    const EcGcProbeConfirmation &confirmation,
    std::shared_ptr<StorageTarget> target,
    const std::function<Result<Void>()> &validateLoadedTarget) {
  try {
    if (std::this_thread::get_id() == workerId_ || !target || !validateLoadedTarget)
      return makeError(StatusCode::kInvalidArg);
    auto session = sessions_->acquire();
    RETURN_ON_ERROR(session);
    if (!budget_.try_wait()) return makeError(StorageClientCode::kResourceBusy);
    active_.fetch_add(1);
    auto release = folly::makeGuard([this] {
      active_.fetch_sub(1);
      budget_.signal();
    });
    return ec_gc_probe_execution_detail::observeLoaded(
        [&] { return validateProbe(confirmation); }, validateLoadedTarget, readOnly_,
        [&] { return target->gcLocalTarget(node_); },
        [&](const EcGcLocalTarget &actual, bool readOnly) {
          return probe_.observe(*key_, EcGcProbeKind::Absent, authority_, node_, bootNonce_, confirmation, actual,
                                readOnly ? kEcGcAbsentDiscoveryQueryOnly : kEcGcAbsentDiscoveryConfirmQuery);
        });
  } catch (const std::bad_alloc &) {
    return makeError(StatusCode::kNotEnoughMemory);
  } catch (...) {
    return makeError(StatusCode::kIOError);
  }
}

CoTryTask<EcGcAbsentAck> EcGcAbsentExecutor::execute(EcGcAbsentAction action,
                                         EcGcAbsentRequest request,
                                         std::shared_ptr<StorageTarget> target) {
  if (std::this_thread::get_id() == workerId_) {
    // A resumed caller may execute inline in Baton::post. Do not admit a new
    // request on this thread: its allocation-failure fallback could otherwise
    // synchronously wait for work that this same thread has not dequeued yet.
    co_return makeError(StatusCode::kInvalidArg, "GC worker cannot admit a reentrant request");
  }
  auto session = sessions_->acquire();
  if (!session) co_return makeError(session.error());
  if (!budget_.try_wait()) co_return makeError(StorageClientCode::kResourceBusy, "GC admission limit reached");
  active_.fetch_add(1);
  auto release = folly::makeGuard([this] {
    active_.fetch_sub(1);
    budget_.signal();
  });
  if (!target) co_return makeError(StorageCode::kTargetStateInvalid, "GC requires an actual loaded target");
  auto local = target->gcLocalTarget(node_);
  if (!local) co_return makeError(local.error());
  if (action != request.claims.action) co_return makeError(StatusCode::kInvalidArg);
  auto verify = [&](uint64_t sampled) {
    return ec_gc_absent_detail::Codec::verifyRequest(*key_, request, authority_, controlAuthority_, *local, sampled);
  };
  const bool permanent = request.claims.version == kEcGcAbsentCertificateVersion;
  auto now = permanent ? uint64_t{0} : clock_();
  const auto issued = request.claims.issuedAtSeconds;
  const bool deferred = !permanent && ecIssuedNextSecond(issued, now);
  if (deferred) {
    // Meta signs this operation separately from discovery. Only a valid
    // prospective request may use this slot to wait, never to dispatch.
    CO_RETURN_ON_ERROR(verify(issued));
    CO_RETURN_ON_ERROR(co_await waitForEcActivationTick(now));
    local = target->gcLocalTarget(node_);
    CO_RETURN_ON_ERROR(local);
    now = clock_();
  }
  CO_RETURN_ON_ERROR(verify(now));
  if (action == EcGcAbsentAction::ConfirmAbsent && readOnly_()) co_return makeError(StatusCode::kReadOnlyMode);
  if (deferred && !acceptingObservations_.load(std::memory_order_acquire))
    co_return makeError(StorageClientCode::kResourceBusy, "GC executor is closing");
  Job job{action, std::move(request), std::move(target)};
  // Capacity admission uses try_wait and enqueue uses try_enqueue: no
  // cancellable queue semaphore can strand a submitted stack-borrowing job.
  if (!queue_.try_enqueue(&job)) co_return makeError(StorageClientCode::kResourceBusy, "GC queue is full");
  job.submitted = true;
  // Baton itself is noncancellable. Make the ownership policy explicit for
  // future waiter changes: expiry/cancellation cannot discard submitted work.
  try {
    co_await folly::coro::co_withCancellation(folly::CancellationToken{}, job.wait());
  } catch (...) {
    // Creating the Task or its via-awaiter may allocate after enqueue. The
    // job is already borrowed: never unwind/destroy it until the real worker
    // finishes. atomic::wait is noexcept and needs no coroutine allocation.
    // This fallback cannot deadlock on this worker: finished is set before
    // posting the Baton, and the worker never touches Job after that store.
    while (!job.completion->finished.load(std::memory_order_acquire)) {
      job.completion->finished.wait(false, std::memory_order_acquire);
    }
    job.observedCompletion = true;
    co_return unknown();
  }
  job.observedCompletion = true;
  co_return std::move(job.result);
}

Result<EcGcAbsentAck> EcGcAbsentExecutor::process(const Job &job) {
  CHECK_RESULT(local, job.target->gcLocalTarget(node_));
  const bool permanent = job.request.claims.version == kEcGcAbsentCertificateVersion;
  CHECK_RESULT(verified,
               ec_gc_absent_detail::Codec::verifyRequest(
                   *key_, job.request, authority_, controlAuthority_, local, permanent ? uint64_t{0} : clock_()));
  // No independent key, allocator position, bool "authorized", or synthetic
  // receipt crosses this boundary. Query selects the dedicated WAL-confirming
  // Rust query; it cannot execute ConfirmAbsent as a fallback when a ledger is absent.
  // A hot policy change while queued must be observed on the actual GC
  // worker immediately before mutation. Query only reconfirms a ledger.
  if (job.action == EcGcAbsentAction::ConfirmAbsent && readOnly_()) return makeError(StatusCode::kReadOnlyMode);
  auto receipt = job.target->executeGcAbsent(verified, node_);
  if (!receipt) return makeError(std::move(receipt.error()));
  auto after = job.target->gcLocalTarget(node_);
  if (!after) return unknown();
  // Repeat authentication and actual-instance checks, and expiry for v1.
  // Permanent certificates never sample the wall clock, including here after
  // mutation. Any failure after the durable operation remains unknown.
  return ec_gc_absent_detail::AckSigner::sign(*key_,
                                               verified,
                                               std::move(receipt),
                                               *after,
                                               authority_,
                                               controlAuthority_,
                                               bootNonce_,
                                               permanent ? uint64_t{0} : clock_());
}

void EcGcAbsentExecutor::run() noexcept {
  while (auto *job = queue_.dequeue()) {
    auto completion = job->completion;
    try {
      job->result = process(*job);
    } catch (...) {
      job->result = unknown();
    }
    // No Job access after publication: a fallback waiter may destroy Job
    // immediately. Completion keeps its Baton alive while post resumes normal
    // waiters inline, or while a fallback has already returned 4085.
    completion->finished.store(true, std::memory_order_release);
    completion->finished.notify_all();
    completion->ready.post();
  }
}
}  // namespace hf3fs::storage
