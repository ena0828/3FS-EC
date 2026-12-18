#include "EcFileMount.h"

#include <algorithm>
#include <charconv>
#include <cstring>
#include <fcntl.h>
#include <folly/ScopeGuard.h>
#include <folly/experimental/coro/BlockingWait.h>
#include <folly/experimental/coro/Timeout.h>
#include <folly/logging/xlog.h>

#include "EcFuseRead.h"
#include "client/ec/EcFileRunFactory.h"

namespace hf3fs::fuse {
using namespace client::ec;
using folly::coro::blockingWait;
namespace {
template <class T>
std::string encode(const T &v) {
  auto b = serde::serialize(v);
  return std::string(b.data(), b.size());
}
template <class T>
Result<T> decode(std::string_view bytes) {
  T v;
  RETURN_ON_ERROR(serde::deserialize(v, bytes));
  if (encode(v) != bytes) return makeError(StatusCode::kInvalidFormat);
  return v;
}
Result<Void> active(EcStripeControl c) {
  if (c.cancellation.isCancellationRequested()) return makeError(StorageClientCode::kRequestCanceled);
  if (std::chrono::steady_clock::now() >= c.deadline) return makeError(StorageClientCode::kTimeout);
  return Void{};
}
bool canDeferRelease(const EcTreeReadJournal &journal, const Status &error) {
  const auto &p = journal.latest();
  const auto code = error.code();
  if (journal.poisoned() || !p || !p->localComplete || !p->dataReady || !p->snapshot || !p->releaseIssued ||
      p->errorCode != code || p->snapshot->state == meta::EcTreeReadState::Released)
    return false;
  return code == MetaCode::kOperationTimeout || code == StorageClientCode::kNotAvailable ||
         code == StorageClientCode::kCommError || code == StorageClientCode::kRoutingError ||
         code == StorageClientCode::kTimeout || code == StorageCode::kTargetStateInvalid ||
         code == RPCCode::kTimeout || code == RPCCode::kSocketError || code == RPCCode::kConnectFailed ||
         code == RPCCode::kSocketClosed || code == RPCCode::kSendFailed;
}
uint8_t rights(int flags) {
  return (flags & O_ACCMODE) == O_RDONLY   ? meta::kEcSessionRead
         : (flags & O_ACCMODE) == O_WRONLY ? meta::kEcSessionWrite
                                           : meta::kEcSessionRead | meta::kEcSessionWrite;
}
Result<Void> owner(const EcMountOpenRecord &r, Uuid ns) {
  if (r.version != 1 || !r.request.user.token.empty() || r.request.client.uuid != ns)
    return makeError(StatusCode::kInvalidFormat);
  RETURN_ON_ERROR(validateEcMountOpenFlags(r.flags, r.request.createNew));
  if (r.request.rights != rights(r.flags)) return makeError(StatusCode::kTokenMismatch);
  return r.request.valid();
}
// Local evidence is an audit observation, not a bearer or a substitute for
// server revalidation. Original journals and payloads remain in place forever.
struct TerminalEvidence {
  SERDE_STRUCT_FIELD(version, uint16_t{2});
  SERDE_STRUCT_FIELD(kind, std::string{});
  SERDE_STRUCT_FIELD(original, std::string{});
  SERDE_STRUCT_FIELD(observation, std::string{});
};
template <class R, class O>
std::string evidence(std::string kind, const R &original, const O &observed) {
  TerminalEvidence value;
  value.kind = std::move(kind);
  value.original = encode(original);
  value.observation = encode(observed);
  return encode(value);
}
struct WriteTerminal {
  SERDE_STRUCT_FIELD(parent, meta::EcFileMutationRecord{});
  SERDE_STRUCT_FIELD(cleanedMask, uint64_t{});
};
struct SessionTerminal {
  SERDE_STRUCT_FIELD(accepted, EcPwriteRunRecord{});
  SERDE_STRUCT_FIELD(closed, meta::EcFileSessionRecord{});
};
Result<std::string> writeEvidence(const EcFilePwriteJournal &j, const EcPwriteOutcome &outcome) {
  if (!outcome.observed || !outcome.logicalClosed || !outcome.allCleanupComplete ||
      outcome.confirmedPrefix != outcome.revalidatedPrefix || !j.latest() || !j.latest()->parent ||
      j.latest()->parent->state != meta::EcFileMutationState::ClosedLogical)
    return makeError(StorageClientCode::kResourceBusy);
  WriteTerminal terminal;
  terminal.parent = *j.latest()->parent;
  terminal.cleanedMask = j.latest()->cleanedMask;
  return evidence("write", j.record(), terminal);
}

}  // namespace
EcStripeControl EcFileMount::control() const {
  return {shutdownDeadline_.value_or(std::chrono::steady_clock::now() + time_), {}, transport_, readQuorumFirst_,
          false, waitRmwCompletion_, recoverReadBlocks_, verifiedPadding_};
}
EcFileMount::~EcFileMount() {
  if (!stopped_) std::terminate();
}
Result<std::shared_ptr<EcFileMount>> EcFileMount::start(std::shared_ptr<EcFileMountState> s,
                                                        Dependencies d,
                                                        flat::Token token,
                                                        std::chrono::seconds time,
                                                        storage::client::EcRequestControl::TransportPolicy transport,
                                                        bool readQuorumFirst,
                                                        bool waitRmwCompletion,
                                                        bool recoverReadBlocks,
                                                        unsigned readWindow,
                                                        bool verifiedPadding) {
  if (!s || !d.meta || !d.storage || !d.mgmtd || !d.rmw || d.meta->clientId().uuid != s->clientNamespace() ||
      readWindow < 1 || readWindow > 16 || time < std::chrono::seconds(1) || time > std::chrono::hours(1) ||
      !storage::client::isExplicitEcTransportPolicy(transport))
    return makeError(StatusCode::kInvalidArg);
  auto self = std::shared_ptr<EcFileMount>(
      new EcFileMount(std::move(s), std::move(d), time, transport, readQuorumFirst, waitRmwCompletion, recoverReadBlocks,
                      readWindow, verifiedPadding));
  self->token_ = std::move(token);
  self->thread_ = std::thread([self] { self->loop(); });
  self->stopped_ = false;
  return self;
}
Result<std::shared_ptr<EcFileMount::Admission>> EcFileMount::admit(AdmissionMode mode) {
  std::unique_lock lock(mutex_);
  if (closing_) return makeError(StorageClientCode::kResourceBusy);
  auto pos = waiters_.end();
  auto remove = folly::makeGuard([&] {
    if (pos != waiters_.end()) waiters_.erase(pos);
    wakeNext(lock);
  });
  if (active_ || !deferredCloses_.empty() || !waiters_.empty()) {
    if (mode != AdmissionMode::Wait) return makeError(StorageClientCode::kResourceBusy);
    const auto deadline = std::chrono::steady_clock::now() + time_;
    pos = waiters_.emplace(waiters_.end());
    pos->sync.wait_until(lock, deadline, [&] {
      return closing_ || (!active_ && deferredCloses_.empty() && pos == waiters_.begin());
    });
    if (closing_ || std::chrono::steady_clock::now() >= deadline) return makeError(StorageClientCode::kResourceBusy);
  }
  // A journal update can temporarily mark the state uncertain. Only the
  // idle state, after the preceding output was released, is authoritative.
  if (state_->poisoned()) return makeError(StorageClientCode::kResourceBusy);
  auto lease = std::make_shared<Admission>(shared_from_this());
  active_ = true;
  return lease;
}
// The timer and the caller can cancel while the ring executor is busy,
// even after the head has been signalled. Withdraw here so that a stalled
// continuation cannot keep a free slot past its deadline. The callback
// unregisters before this child task returns to the queue owner's frame.
CoTask<void> EcFileMount::waitRing(Waiters::iterator &pos, std::shared_ptr<folly::coro::Baton> ready) {
  const auto token = co_await folly::coro::co_current_cancellation_token;
  folly::CancellationCallback withdraw(token, [this, &pos, &ready] {
    auto signal = ready;  // post() may resume us inline and destroy the frame.
    {
      std::unique_lock lock(mutex_);
      waiters_.erase(pos);
      pos = waiters_.end();
      wakeNext(lock);
    }
    signal->post();
  });
  co_await *ready;
}
CoTryTask<std::shared_ptr<EcFileMount::Admission>> EcFileMount::admitRingRead() {
  auto self = shared_from_this();  // stop() may complete while the executor is parked.
  const auto cancel = co_await folly::coro::co_current_cancellation_token;
  const auto deadline = std::chrono::steady_clock::now() + time_;
  std::unique_lock lock(mutex_);
  if (closing_) co_return makeError(StorageClientCode::kResourceBusy);
  auto pos = waiters_.end();
  auto remove = folly::makeGuard([&] {
    if (!lock.owns_lock()) lock.lock();
    if (pos != waiters_.end()) waiters_.erase(pos);
    wakeNext(lock);
  });
  if (active_ || !deferredCloses_.empty() || !waiters_.empty()) {
    // Each claimed ring worker can own at most one waiting read. No
    // additional job, payload or durable session is created while waiting.
    pos = waiters_.emplace(waiters_.end());
    while (!closing_ && (active_ || !deferredCloses_.empty() || pos != waiters_.begin())) {
      if (cancel.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
      auto ready = pos->async = std::make_shared<folly::coro::Baton>();
      lock.unlock();
      const auto left = deadline - std::chrono::steady_clock::now();
      if (left <= std::chrono::steady_clock::duration::zero()) co_return makeError(StorageClientCode::kResourceBusy);
      try {
        co_await folly::coro::timeout(waitRing(pos, std::move(ready)), std::chrono::ceil<folly::HighResDuration>(left));
      } catch (const folly::FutureTimeout &) {
        co_return makeError(StorageClientCode::kResourceBusy);
      } catch (const OperationCancelled &) {
        co_return makeError(StorageClientCode::kRequestCanceled);
      }
      // A deferred close can take priority while the executor resumes us.
      lock.lock();
      if (cancel.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
      if (pos == waiters_.end()) co_return makeError(StorageClientCode::kResourceBusy);
    }
  }
  if (cancel.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
  if (closing_ || state_->poisoned() || std::chrono::steady_clock::now() >= deadline)
    co_return makeError(StorageClientCode::kResourceBusy);
  auto lease = std::make_shared<Admission>(std::move(self));
  active_ = true;
  co_return lease;
}
void EcFileMount::wakeNext(std::unique_lock<std::mutex> &lock) noexcept {
  if (active_ || closing_) return;
  if (!deferredCloses_.empty()) {
    changed_.notify_one();
  } else if (!waiters_.empty()) {
    auto &next = waiters_.front();
    if (!next.async) return next.sync.notify_one();
    // A continuation may run inline. Never resume it under mutex_ or
    // retain a reference to its list node after releasing the lock.
    auto signal = std::move(next.async);
    lock.unlock();
    signal->post();
  }
}
void EcFileMount::relinquish() noexcept {
  std::unique_lock lock(mutex_);
  active_ = false;
  wakeNext(lock);
}
void EcFileMount::beginShutdown() noexcept {
  std::unique_lock lock(mutex_);
  closing_ = true;
  for (auto &waiter : waiters_) waiter.sync.notify_one();
  changed_.notify_all();
  // No further enrollment is possible. Extract one signal at a time
  // without allocating or keeping an iterator across a callback.
  for (;;) {
    auto it = std::find_if(waiters_.begin(), waiters_.end(), [](auto &w) { return bool(w.async); });
    if (it == waiters_.end()) break;
    auto signal = std::move(it->async);
    lock.unlock();
    signal->post();
    lock.lock();
  }
}
void EcFileMount::drainClose(DeferredClose &pending) {
  // Neither FUSE nor the ring can retry this handle. Use the same session
  // and journal, without borrowing a request or a payload.
  if (state_->poisoned() || !reapCompleted()) return reportEcLocalMaintenanceFailure();
  auto session = find(pending.handle, pending.user);
  if (!session || !(*session)->confirmed || !closeSession(**session, std::move(pending.user)))
    return reportEcLocalMaintenanceFailure();
  pruneArchived();
}
void EcFileMount::loop() noexcept {
  for (;;) {
    std::shared_ptr<JobBase> job;
    std::list<DeferredClose> closing;
    {
      std::unique_lock l(mutex_);
      changed_.wait(l, [&] { return closing_ || queued_ || (!active_ && !deferredCloses_.empty()); });
      if (queued_) {
        job = std::move(queued_);
      } else if (closing_) {
        break;  // Shutdown already visits every session on this worker.
      } else {
        active_ = true;
        closing.splice(closing.end(), deferredCloses_, deferredCloses_.begin());
      }
    }
    if (job) {
      job->run();
    } else {
      try {
        drainClose(closing.front());
      } catch (...) {
        beginShutdown();
        reportEcLocalMaintenanceFailure();
      }
      relinquish();
    }
  }
  // All accepted jobs have actually returned. Try original remote cleanup on
  // the same ordinary worker, without equating a timeout to released scopes.
  shutdownDeadline_ = std::chrono::steady_clock::now() + time_;
  try {
    if (!reapCompleted()) remoteDebt_ = true;
  } catch (...) {
    remoteDebt_ = true;
  }
  for (auto &entry : sessions_) {
    auto &s = entry.second;
    if (!active(control())) {
      remoteDebt_ = true;
      break;
    }
    if (s.archived) continue;
    if (s.pendingRead && !s.pendingRead->output.expired()) {
      remoteDebt_ = true;
      continue;
    }
    if (retainedReader_) {
      remoteDebt_ = true;
      break;
    }
    try {
      auto user = s.original.request.user;
      user.token = token_;
      if (!retireOpen(s, user)) remoteDebt_ = true;
    } catch (...) {
      remoteDebt_ = true;
    }
  }
  pruneArchived();
}
Result<std::unique_ptr<EcFilePwriteClient>> EcFileMount::writer(const flat::UserInfo &u) {
  return EcFilePwriteClient::connect(deps_.meta, deps_.rmw, deps_.mgmtd, u, state_->clientNamespace());
}
Result<std::shared_ptr<EcFileClient>> EcFileMount::reader(const flat::UserInfo &u) {
  if (retainedReader_) return makeError(StorageClientCode::kResourceBusy);
  auto c = blockingWait(
      EcFileClient::connect(deps_.meta, deps_.storage, deps_.mgmtd, u, state_->clientNamespace(), *executor_, time_));
  if (!c) return makeError(std::move(c.error()));
  retainedReader_ = *c;
  return *c;
}
Result<Void> EcFileMount::closeReader(std::shared_ptr<EcFileClient> &c) {
  try {
    blockingWait(c->close());
    retainedReader_.reset();
    c.reset();
    return Void{};
  } catch (...) {
    beginShutdown();
    return makeError(StatusCode::kIOError, "local EC join unconfirmed");
  }
}
Result<EcFileMount::Session *> EcFileMount::find(const EcMountHandle &h, const flat::UserInfo &u) {
  auto it = sessions_.find(h.session);
  if (it == sessions_.end() || it->second.archived || it->second.recovering || !it->second.confirmed ||
      !it->second.accepted || u.uid != h.owner.uid || h.owner.client != state_->clientNamespace())
    return makeError(MetaCode::kNoPermission);
  auto &s = it->second;
  const auto &r = s.accepted->record();
  if (r.object != h.object || r.owner.uid != h.owner.uid || r.session != h.session || r.rights != h.rights ||
      r.shardBytes != h.shardBytes)
    return makeError(StatusCode::kTokenMismatch);
  return &s;
}
Result<meta::OpenEcFileSessionRsp> EcFileMount::issueOpen(Session &s, flat::UserInfo u) {
  RETURN_ON_ERROR(active(control()));
  RETURN_ON_ERROR(owner(s.original, state_->clientNamespace()));
  if (u.uid != s.original.request.user.uid || u.gid != s.original.request.user.gid)
    return makeError(MetaCode::kNoPermission);
  auto request = s.original.request;
  request.user = std::move(u);
  auto rsp = blockingWait(deps_.meta->openEcFileSession(std::move(request)));
  if (!rsp) return makeError(std::move(rsp.error()));
  RETURN_ON_ERROR(rememberOpen(s, *rsp));
  return std::move(*rsp);
}

Result<std::optional<meta::OpenEcFileSessionRsp>> EcFileMount::resolveOpen(Session &s, flat::UserInfo u) {
  RETURN_ON_ERROR(active(control()));
  RETURN_ON_ERROR(owner(s.original, state_->clientNamespace()));
  if (u.uid != s.original.request.user.uid || u.gid != s.original.request.user.gid)
    return makeError(MetaCode::kNoPermission);
  meta::ResolveEcFileOpenReq request;
  static_cast<meta::OpenEcFileSessionReq &>(request) = s.original.request;
  request.user = std::move(u);
  // The first local operation or an acceptance journal is positive evidence.
  // In that case a missing remote record is not grounds to cancel the open.
  bool positive = bool(s.accepted);
  if (!positive) {
    CHECK_RESULT(next, state_->read(s.directory, "next-operation"));
    if (!next) return makeError(StatusCode::kInvalidFormat);
    CHECK_RESULT(ops, state_->operations(s.directory));
    CHECK_RESULT(closed, state_->read(s.directory, "closed"));
    const auto published = std::filesystem::exists(std::filesystem::symlink_status(s.directory / "accepted"));
    // A later operation or close could already have used the journal's IDs.
    // Never mint a new close request to replace a missing published history.
    if (!published && (*next != "0" || !ops.empty() || closed)) return makeError(StatusCode::kDataCorruption);
    positive = published || std::filesystem::exists(std::filesystem::symlink_status(s.directory / "accepted.pending"));
  }
  request.requireAccepted = positive;
  CHECK_RESULT(resolved, blockingWait(deps_.meta->resolveEcFileOpen(std::move(request))));
  if (resolved.canceled == resolved.accepted.has_value() ||
      encode(resolved.request) != encode(meta::canonicalEcFileOpen(s.original.request)))
    return makeError(StatusCode::kTokenMismatch);
  if (resolved.canceled) {
    if (positive) return makeError(StatusCode::kDataCorruption);
    RETURN_ON_ERROR(state_->archiveSession(s.directory, evidence("open-canceled", s.original, resolved)));
    s.archived = true;
    return std::nullopt;
  }
  RETURN_ON_ERROR(rememberOpen(s, *resolved.accepted));
  return std::move(resolved.accepted);
}

Result<Void> EcFileMount::retireOpen(Session &s, flat::UserInfo u) {
  if (!s.confirmed) {
    CHECK_RESULT(observed, resolveOpen(s, u));
    if (!observed) return Void{};  // A committed cancellation has no session to close.
  }
  return closeSession(s, std::move(u));
}

Result<Void> EcFileMount::rememberOpen(Session &s, const meta::OpenEcFileSessionRsp &rsp) {
  const auto &i = rsp.session.intent;
  const auto &r = s.original.request;
  if (i.session != r.session || i.openRequest != r.uuid || i.owner.uid != r.user.uid ||
      i.owner.client != state_->clientNamespace() || i.rights != r.rights || (!r.createNew && i.object != r.object) ||
      (!r.resolveBirth && !r.createNew && i.birth != r.birth) || i.birth.is_nil() || rsp.object.object != i.object ||
      rsp.root.object != i.object || rsp.root.birth != i.birth || !rsp.root.sequence || !rsp.root.epoch ||
      rsp.inode.id != i.object.inode || !rsp.inode.isFile() || !rsp.inode.asFile().layout.ecLayout() ||
      rsp.inode.asFile().layout.ecLayout()->incarnation != i.object.incarnation)
    return makeError(StatusCode::kTokenMismatch);
  if (!s.accepted) {
    // The local journal is used only by write/close. Recovery uses the
    // immutable open request, including its original path or incarnation.
    auto existing = EcFilePwriteJournal::resume(s.directory / "accepted");
    if (existing)
      s.accepted = std::shared_ptr<EcFilePwriteJournal>(std::move(*existing));
    else if (std::filesystem::exists(std::filesystem::symlink_status(s.directory / "accepted")))
      return makeError(std::move(existing.error()));
    else {
      EcPwriteRunRecord record;
      record.cluster = state_->cluster();
      record.owner = i.owner;
      record.object = i.object;
      record.birth = i.birth;
      record.shardBytes = rsp.object.shardBytes;
      record.session = i.session;
      record.openRequest = i.openRequest;
      record.closeRequest = Uuid::random();
      record.rights = i.rights;
      // Creating a journal takes several durable steps. The first staging
      // directory doubles as evidence of acceptance. If interrupted, keep it
      // intact and stage a fresh record. No staged ID may be used for an RPC.
      std::string staging = "accepted.pending";
      if (std::filesystem::exists(std::filesystem::symlink_status(s.directory / staging)))
        staging += "-" + Uuid::random().toHexString();
      auto j = EcFilePwriteJournal::create(s.directory / staging, record);
      if (!j) return makeError(std::move(j.error()));
      RETURN_ON_ERROR(state_->publishAcceptance(s.directory, staging));
      s.accepted = std::shared_ptr<EcFilePwriteJournal>(std::move(*j));
    }
  }

  const auto &accepted = s.accepted->record();
  if (accepted.kind != EcPwriteRunKind::Session || accepted.cluster != state_->cluster() ||
      accepted.object != i.object || accepted.birth != i.birth || accepted.owner.uid != i.owner.uid ||
      accepted.owner.client != i.owner.client || accepted.session != i.session ||
      accepted.openRequest != i.openRequest || accepted.rights != i.rights ||
      accepted.shardBytes != rsp.object.shardBytes)
    return makeError(StatusCode::kTokenMismatch);
  // A session journal records acceptance and closure, not every changing root.
  // Truncate uses this RPC's returned root directly. Avoid a lifetime 4096-state
  // limit on an otherwise healthy long-lived session.
  if (!s.accepted->latest() || !s.accepted->latest()->session ||
      s.accepted->latest()->session->state != rsp.session.state) {
    auto progress = s.accepted->latest().value_or(EcPwriteRunProgress{});
    progress.issued = true;
    progress.session = rsp.session;
    progress.root = rsp.root;
    progress.shardBytes = rsp.object.shardBytes;
    RETURN_ON_ERROR(s.accepted->append(std::move(progress)));
  }
  s.confirmed = true;
  return Void{};
}
Result<std::filesystem::path> EcFileMount::next(Session &s, std::string_view kind, uint64_t input) {
  if (s.debt || s.pendingRead || s.archived ||
      (!s.deferredReads.empty() && (kind != "read" || s.deferredReads.size() >= readWindow_)))
    return makeError(StorageClientCode::kResourceBusy, "unresolved mount operation");
  return state_->allocateOperation(s.directory, kind, input);
}
Result<Void> EcFileMount::reapCompleted() {
  if (retainedReader_) return makeError(StorageClientCode::kResourceBusy);
  for (auto &[id, s] : sessions_) {
    (void)id;
    if (s.pendingRead && s.pendingRead->output.expired()) {
      if (s.pendingRead->evidence) {
        RETURN_ON_ERROR(state_->archiveOperation(s.directory, s.pendingRead->name, *s.pendingRead->evidence));
      } else {
        s.deferredReads.push_back(std::move(s.pendingRead->name));
      }
      s.pendingRead.reset();
      s.debt = false;
    }
  }
  return Void{};
}
void EcFileMount::pruneArchived() {
  for (auto it = sessions_.begin(); it != sessions_.end();)
    if (it->second.archived)
      it = sessions_.erase(it);
    else
      ++it;
}

Result<EcMountOpenResult> EcFileMount::openOwned(EcMountOpenRecord original, flat::UserInfo user) {
  if ((original.request.rights & meta::kEcSessionWrite) && readonly(user)) return makeError(StatusCode::kReadOnlyMode);
  // Never publish an intent which the same validator would reject on restart.
  RETURN_ON_ERROR(owner(original, state_->clientNamespace()));
  CHECK_RESULT(dir, state_->reserveSession(encode(original)));
  Session s;
  s.original = std::move(original);
  s.directory = std::move(dir);
  auto [it, inserted] = sessions_.emplace(s.original.request.session, std::move(s));
  if (!inserted) return makeError(StatusCode::kTokenDuplicated);
  auto opened = issueOpen(it->second, user);
  if (!opened) {
    // Preserve the caller's original error. A transport failure alone says
    // nothing about commitment, so only Meta can retire the durable intent.
    auto retired = retireOpen(it->second, user);
    if (!retired) reportEcLocalMaintenanceFailure();
    return makeError(std::move(opened.error()));
  }
  auto &rsp = *opened;
  if (rsp.session.state != meta::EcFileSessionState::Open) return makeError(StatusCode::kTokenStale);
  if (it->second.original.flags & O_TRUNC) {
    auto trunc = truncateOwned(it->second, user, 0);
    if (!trunc) {
      // No kernel handle will issue release. Never replay an uncertain
      // truncate here just to force the session to close.
      if (retainedReader_ || state_->poisoned() || !closeSession(it->second, user)) reportEcLocalMaintenanceFailure();
      return makeError(std::move(trunc.error()));
    }
  }
  EcMountOpenResult out;
  out.handle = {rsp.session.intent.session,
                rsp.session.intent.object,
                rsp.session.intent.owner,
                rsp.object.shardBytes,
                rsp.session.intent.rights};
  out.inode = std::move(rsp.inode);
  return out;
}
CoTryTask<EcMountOpenResult> EcFileMount::open(meta::Inode inode, flat::UserInfo u, int flags, AdmissionMode mode) {
  auto valid = validateEcMountOpenFlags(flags, false);
  if (!valid) return failed<EcMountOpenResult>(std::move(valid.error()));
  auto object = ecReadObject(inode);
  if (!object) return failed<EcMountOpenResult>(std::move(object.error()));
  auto held = admit(mode);
  if (!held) return failed<EcMountOpenResult>(std::move(held.error()));
  return postOpen(std::move(*held), *object, std::move(u), flags);
}
CoTryTask<EcMountOpenResult> EcFileMount::postOpen(std::shared_ptr<Admission> held,
                                                   meta::EcObjectRef object,
                                                   flat::UserInfo u,
                                                   int flags) {
  EcMountOpenRecord r;
  r.flags = flags;
  r.request.user = u;
  r.request.user.token.clear();
  r.request.client = ClientId(state_->clientNamespace());
  r.request.uuid = Uuid::random();
  r.request.session = Uuid::random();
  r.request.object = object;
  r.request.resolveBirth = true;
  r.request.rights = rights(flags);
  auto self = shared_from_this();
  return post<EcMountOpenResult>(std::move(held), [self, r = std::move(r), u = std::move(u)](auto) mutable {
    return self->openOwned(std::move(r), std::move(u));
  });
}
CoTryTask<EcMountOpenResult> EcFileMount::create(meta::PathAt path,
                                                 flat::UserInfo u,
                                                 int flags,
                                                 uint32_t perm,
                                                 uint32_t shard,
                                                 AdmissionMode mode) {
  auto valid = validateEcMountOpenFlags(flags, true);
  if (!valid) return failed<EcMountOpenResult>(std::move(valid.error()));
  auto held = admit(mode);
  if (!held) return failed<EcMountOpenResult>(std::move(held.error()));
  EcMountOpenRecord r;
  r.flags = flags;
  r.request.user = u;
  r.request.user.token.clear();
  r.request.client = ClientId(state_->clientNamespace());
  r.request.uuid = Uuid::random();
  r.request.session = Uuid::random();
  r.request.createNew = true;
  r.request.path = std::move(path);
  r.request.shardBytes = shard;
  r.request.perm = meta::Permission(perm);
  r.request.rights = rights(flags);
  auto self = shared_from_this();
  return post<EcMountOpenResult>(*held, [self, r = std::move(r), u = std::move(u)](auto) mutable {
    return self->openOwned(std::move(r), std::move(u));
  });
}
CoTryTask<EcMountReadResult> EcFileMount::read(EcMountHandle h,
                                               flat::UserInfo u,
                                               uint64_t off,
                                               uint64_t len,
                                               bool shortWindow,
                                               AdmissionMode mode) {
  auto held = admit(mode);
  if (!held) return failed<EcMountReadResult>(std::move(held.error()));
  return postRead(std::move(*held), h, std::move(u), off, len, shortWindow, false);
}
CoTryTask<EcMountReadResult> EcFileMount::postRead(std::shared_ptr<Admission> held,
                                                   EcMountHandle h,
                                                   flat::UserInfo u,
                                                   uint64_t off,
                                                   uint64_t len,
                                                   bool shortWindow,
                                                   bool ring) {
  auto self = shared_from_this();
  return post<EcMountReadResult>(
      std::move(held),
      [self, h, u = std::move(u), off, len, shortWindow, ring](auto admission) mutable -> Result<EcMountReadResult> {
        // The ring keeps admission through close. The output therefore
        // needs its own lifetime marker for reapCompleted() before close.
        struct Delivery {
          std::shared_ptr<Admission> slot;
        };
        std::shared_ptr<void> lease = admission;
        if (ring) lease = std::make_shared<Delivery>(Delivery{std::move(admission)});
        CHECK_RESULT(s, self->find(h, u));
        if (!(h.rights & meta::kEcSessionRead)) return makeError(MetaCode::kNoPermission);
        if (s->debt) return makeError(StorageClientCode::kResourceBusy);
        meta::EcManifestLayoutV1 layout;
        layout.incarnation = h.object.incarnation;
        layout.shardBytes = h.shardBytes;
        CHECK_RESULT(size, ecReadWindowLength(layout, off, len, shortWindow));
        if (s->deferredReads.size() >= self->readWindow_) {
          // Backpressure only. Never close the caller's session for room.
          RETURN_ON_ERROR(self->retireRead(*s, s->deferredReads.front(), u, self->control(), nullptr));
          s->deferredReads.pop_front();
        }
        CHECK_RESULT(path, self->next(*s, "read"));
        CHECK_RESULT(
            record,
            prepareEcTreeRead(*s->accepted->latest()->session, self->state_->cluster(), h.shardBytes, off, size));
        CHECK_RESULT(created, EcTreeReadJournal::create(path, std::move(record)));
        auto journal = std::shared_ptr<EcTreeReadJournal>(std::move(created));
        RETURN_ON_ERROR(self->state_->activateOperation(path, 0));
        s->debt = true;
        CHECK_RESULT(client, self->reader(u));
        auto read = blockingWait(client->readTree(journal, self->control()));
        std::optional<meta::EcTreeReadRecord> terminal;
        bool defer = false;
        if (!client->localJoinUnconfirmed()) {
          auto cleanup = blockingWait(client->releaseTree(journal, self->control()));
          if (cleanup && cleanup->state == meta::EcTreeReadState::Released) {
            terminal = std::move(*cleanup);
          } else if (!cleanup && read && self->readWindow_ > 1 && !client->localJoinUnconfirmed()) {
            defer = canDeferRelease(*journal, cleanup.error());
          }
        }
        RETURN_ON_ERROR(self->closeReader(client));
        const bool released = terminal.has_value();
        if (defer) s->pendingRead = Session::PendingRead{path.filename().string(), std::nullopt, lease};
        if (terminal) {
          auto proof = evidence("read", journal->record(), *terminal);
          if (read)
            s->pendingRead = Session::PendingRead{path.filename().string(), std::move(proof), lease};
          else {
            RETURN_ON_ERROR(self->state_->archiveOperation(s->directory, path.filename().string(), proof));
            s->debt = false;
          }
        }
        if (!read) return makeError(std::move(read.error()));
        EcMountReadResult out;
        out.admission = std::move(lease);
        out.data = std::move(read->data);
        out.contiguousDataBytes = read->contiguousDataBytes;
        out.length = read->snapshot.root.visibleLength;
        out.allReleased = released;
        return out;
      });
}
CoTryTask<uint64_t> EcFileMount::write(EcMountHandle h,
                                       flat::UserInfo u,
                                       uint64_t off,
                                       std::span<const uint8_t> input,
                                       AdmissionMode mode) {
  if (input.size() > meta::kEcPwriteMaxBytes || off > UINT64_MAX - input.size())
    return failed<uint64_t>(Status(StatusCode::kInvalidArg));
  auto held = admit(mode);
  if (!held) return failed<uint64_t>(std::move(held.error()));
  // One admission covers this staging copy. It is dropped before writer's
  // budget-owned input is loaded, so the two 32 MiB buffers never overlap.
  const auto size = input.size();
  std::shared_ptr<uint8_t[]> bytes(size ? new uint8_t[size] : nullptr);
  if (size) std::memcpy(bytes.get(), input.data(), size);
  auto self = shared_from_this();
  return post<uint64_t>(
      *held,
      [self, h, u = std::move(u), off, size, bytes = std::move(bytes)](auto) mutable -> Result<uint64_t> {
        CHECK_RESULT(s, self->find(h, u));
        if (!(h.rights & meta::kEcSessionWrite)) return makeError(MetaCode::kNoPermission);
        if (s->blocksMutation()) return makeError(StorageClientCode::kResourceBusy);
        if (self->readonly(u)) return makeError(StatusCode::kReadOnlyMode);
        if (!size) return uint64_t{0};
        CHECK_RESULT(path, self->next(*s, "write", size));
        auto inputPath = path;
        inputPath += ".input";
        RETURN_ON_ERROR(saveEcFileReadOutput(inputPath, {bytes.get(), size}));
        bytes.reset();
        CHECK_RESULT(writer, self->writer(u));
        CHECK_RESULT(payload, writer->readInput(inputPath));
        CHECK_RESULT(record, prepareEcPwrite(*s->accepted, off, inputPath.string(), payload.bytes()));
        CHECK_RESULT(j, EcFilePwriteJournal::create(path, std::move(record)));
        RETURN_ON_ERROR(self->state_->activateOperation(path, size));
        s->debt = true;
        auto result = writer->pwrite(*j, std::move(payload), self->control());
        if (!result.logicalClosed) {
          result = writer->sealAndCleanup(*j, self->control());
        }
        if (!result.logicalClosed || !result.observed || result.confirmedPrefix != result.revalidatedPrefix)
          return makeError(result.failure ? std::move(*result.failure) : Status(StorageCode::kEcSealOutcomeUnknown));
        if (result.allCleanupComplete) {
          CHECK_RESULT(proof, writeEvidence(*j, result));
          RETURN_ON_ERROR(self->state_->archiveOperation(s->directory, path.filename().string(), proof));
          s->debt = false;
        }
        // A short result is allowed only after the SAME parent is fenced. Its tail
        // can never publish after the application retries the unacknowledged suffix.
        if (!result.confirmedPrefix)
          return makeError(result.failure ? std::move(*result.failure) : Status(StatusCode::kIOError));
        return result.confirmedPrefix;
      });
}
Result<uint64_t> EcFileMount::truncateOwned(Session &s, flat::UserInfo u, uint64_t length) {
  const char *stage = "guard";
  auto observeFailure = [&](status_code_t code, bool exception) noexcept {
    // This worker owns both the session and retained reader. Fixed scalar
    // observations cannot authorize cleanup, a retry or a changed reply.
    try {
      XLOGF(ERR,
            "EC_FILE_MOUNT_FAILURE operation=truncate stage={} code={} debt={} retained_reader={} "
            "local_join_unconfirmed={} exception={}",
            stage,
            code,
            s.debt ? 1 : 0,
            retainedReader_ ? 1 : 0,
            retainedReader_ && retainedReader_->localJoinUnconfirmed() ? 1 : 0,
            exception ? 1 : 0);
    } catch (...) {
    }
  };
  auto run = [&]() -> Result<uint64_t> {
    if (readonly(u)) return makeError(StatusCode::kReadOnlyMode);
    if (s.blocksMutation()) return makeError(StorageClientCode::kResourceBusy);
    stage = "reopen";
    CHECK_RESULT(observed, resolveOpen(s, u));
    if (!observed) return makeError(StatusCode::kDataCorruption);
    const auto &current = *observed;
    stage = "prepare";
    CHECK_RESULT(record, prepareEcFileTruncate(current.session, current.root, state_->cluster(), length));
    stage = "reserve";
    CHECK_RESULT(path, next(s, "truncate"));
    stage = "journal";
    CHECK_RESULT(j, EcTruncateJournal::create(path, std::move(record)));
    auto journal = std::shared_ptr<EcTruncateJournal>(std::move(j));
    RETURN_ON_ERROR(state_->activateOperation(path, 0));
    s.debt = true;
    stage = "reader";
    CHECK_RESULT(client, reader(u));
    const auto deadline = control();
    Result<meta::EcFileTruncateProgress> progress = makeError(StatusCode::kIOError);
    // Besides this call, reserve a possible post-publication CloseDebt
    // and a final Query (three) plus CloseDebt (five) on retirement.
    constexpr uint64_t kCallStates = 7, kCleanupStates = 5, kRecoveryStates = 8;
    constexpr uint32_t kMaximumConflicts = 8;
    uint32_t conflicts = 0;
    do {
      stage = "deadline";
      auto permitted = active(deadline);
      if (!permitted) {
        progress = makeError(std::move(permitted.error()));
        break;
      }
      stage = "journal_budget";
      if (journal->remainingObservationBudget() < kCallStates + kCleanupStates + kRecoveryStates) {
        // Retain a definite conflict if that was the last actual result.
        if (progress || progress.error().code() != TransactionCode::kConflict)
          progress = makeError(StorageClientCode::kResourceBusy, "truncate journal recovery capacity reserved");
        break;
      }
      stage = "advance";
      progress = blockingWait(client->truncate(journal, deadline));
      if (client->localJoinUnconfirmed() || journal->poisoned()) break;
      if (!progress) {
        if (progress.error().code() != TransactionCode::kConflict || ++conflicts >= kMaximumConflicts) break;
        // The next SAME-journal call queries before any mutation. Neither an
        // unknown result nor a new identity/deadline is admitted here.
      } else if (progress->observed && progress->observed->state != meta::EcFileTruncateState::Planned) {
        break;
      }
      const auto nextRetry = std::chrono::steady_clock::now() + std::chrono::milliseconds(10);
      // Retain the same admission and journal through the pause. Authorize
      // each retry under the shutdown lock, never while holding an RPC.
      // Keep a definite conflict; a pending plan still needs retirement.
      std::unique_lock lock(mutex_);
      if (changed_.wait_until(lock, std::min(nextRetry, deadline.deadline), [this] { return closing_; })) break;
    } while (true);
    if (progress && progress->observed && progress->observed->state == meta::EcFileTruncateState::Published &&
        !client->localJoinUnconfirmed()) {
      stage = "close_debt";
      auto cleanup = blockingWait(client->closeTruncateDebt(journal, deadline));
      if (cleanup) progress = std::move(cleanup);
      else observeFailure(cleanup.error().code(), false);
    }
    // Preserve the pre-close status even if closing subsequently fails.
    if (!progress) observeFailure(progress.error().code(), false);
    stage = "close_reader";
    RETURN_ON_ERROR(closeReader(client));
    if (progress && progress->observed && progress->observed->state != meta::EcFileTruncateState::Planned &&
        progress->observed->outputDrained && progress->observed->sourceReleased) {
      stage = "archive";
      RETURN_ON_ERROR(state_->archiveOperation(s.directory,
                                               path.filename().string(),
                                               evidence("truncate", journal->record(), *progress->observed)));
      s.debt = false;
    }
    stage = "result";
    if (!progress) return makeError(std::move(progress.error()));
    if (!progress->observed || progress->observed->state != meta::EcFileTruncateState::Published)
      return makeError(StorageCode::kEcSealOutcomeUnknown);
    return length;
  };
  try {
    auto result = run();
    if (!result) observeFailure(result.error().code(), false);
    return result;
  } catch (...) {
    observeFailure(StatusCode::kIOError, true);
    throw;
  }
}
CoTryTask<uint64_t> EcFileMount::truncate(EcMountHandle h, flat::UserInfo u, uint64_t n, AdmissionMode mode) {
  auto held = admit(mode);
  if (!held) return failed<uint64_t>(std::move(held.error()));
  auto self = shared_from_this();
  return post<uint64_t>(*held, [self, h, u = std::move(u), n](auto) mutable -> Result<uint64_t> {
    CHECK_RESULT(s, self->find(h, u));
    if (!(h.rights & meta::kEcSessionWrite)) return makeError(MetaCode::kNoPermission);
    return self->truncateOwned(*s, std::move(u), n);
  });
}
Result<Void> EcFileMount::closeSession(Session &s, flat::UserInfo u) {
  CHECK_RESULT(writer, recoverSession(s, std::move(u), Recovery::Retire));
  CHECK_RESULT(closed, writer->closeSession(*s.accepted, control()));
  if (closed.state != meta::EcFileSessionState::Closed) return makeError(StorageClientCode::kResourceBusy);
  auto old = state_->read(s.directory, "closed");
  RETURN_ON_ERROR(old);
  if (!*old)
    RETURN_ON_ERROR(state_->write(s.directory, "closed", encode(closed)));
  else if (**old != encode(closed))
    return makeError(StatusCode::kTokenMismatch);
  SessionTerminal terminal;
  terminal.accepted = s.accepted->record();
  terminal.closed = closed;
  RETURN_ON_ERROR(state_->archiveSession(s.directory, evidence("session", s.original, terminal)));
  s.archived = true;
  return Void{};
}
CoTryTask<Void> EcFileMount::release(EcMountHandle h, flat::UserInfo u, AdmissionMode mode) {
  return releaseImpl(std::move(h), std::move(u), mode, mode == AdmissionMode::Wait);
}
CoTryTask<Void> EcFileMount::releaseRing(EcMountHandle h, flat::UserInfo u) {
  return releaseImpl(std::move(h), std::move(u), AdmissionMode::Try, true);
}
CoTryTask<Void> EcFileMount::releaseImpl(EcMountHandle h, flat::UserInfo u, AdmissionMode mode, bool consumed) {
  auto held = admit(mode);
  if (!held) {
    if (consumed) {
      // Hand off one attempt within the session quota. The caller still
      // observes the original failure, not a premature close receipt.
      std::lock_guard lock(mutex_);
      if (!closing_ && deferredCloses_.size() < state_->config_.maximumRuns) {
        deferredCloses_.push_back({std::move(h), std::move(u)});
        changed_.notify_one();
      }
    }
    return failed<Void>(std::move(held.error()));
  }
  return postClose(std::move(*held), h, std::move(u));
}
CoTryTask<Void> EcFileMount::postClose(std::shared_ptr<Admission> held, EcMountHandle h, flat::UserInfo u) {
  auto self = shared_from_this();
  return post<Void>(std::move(held), [self, h, u = std::move(u)](auto) mutable -> Result<Void> {
    CHECK_RESULT(s, self->find(h, u));
    return self->closeSession(*s, std::move(u));
  });
}
CoTryTask<Void> EcFileMount::flush(EcMountHandle h, flat::UserInfo u, AdmissionMode mode) {
  auto held = admit(mode);
  if (!held) return failed<Void>(std::move(held.error()));
  auto self = shared_from_this();
  return post<Void>(*held, [self, h, u = std::move(u)](auto) mutable -> Result<Void> {
    CHECK_RESULT(s, self->find(h, u));
    RETURN_ON_ERROR(self->recoverSession(*s, std::move(u), Recovery::Flush));
    return Void{};
  });
}
CoTryTask<meta::EcFileSyncRecord> EcFileMount::fsync(EcMountHandle h, flat::UserInfo u, AdmissionMode mode) {
  auto held = admit(mode);
  if (!held) return failed<meta::EcFileSyncRecord>(std::move(held.error()));
  auto self = shared_from_this();
  return post<meta::EcFileSyncRecord>(
      *held,
      [self, h, u = std::move(u)](auto) mutable -> Result<meta::EcFileSyncRecord> {
        CHECK_RESULT(s, self->find(h, u));
        // Admission proves every earlier local operation returned. It does not
        // prove an uncertain one committed: reject debt before creating a barrier.
        if (s->blocksMutation())
          return makeError(StorageClientCode::kResourceBusy, "resolve original mount journal before fsync");
        CHECK_RESULT(path, self->next(*s, "sync"));
        CHECK_RESULT(record, prepareEcSync(*s->accepted->latest()->session, self->state_->cluster()));
        CHECK_RESULT(j, EcAppendJournal::create(path, std::move(record)));
        RETURN_ON_ERROR(self->state_->activateOperation(path, 0));
        s->debt = true;
        CHECK_RESULT(writer, self->writer(u));
        CHECK_RESULT(client,
                     EcFileAppendClient::connect(self->deps_.meta, *writer, u, self->state_->clientNamespace()));
        auto result = client->fsync(*j, self->control());
        if (!result) return makeError(std::move(result.error()));
        RETURN_ON_ERROR(self->state_->archiveOperation(s->directory,
                                                       path.filename().string(),
                                                       evidence("sync", j->record(), *result)));
        s->debt = false;
        return std::move(*result);
      });
}
Result<Void> EcFileMount::orderRecovery(std::vector<EcFileMountState::Operation> &ops) {
  if (ops.size() < 2) return Void{};
  // Multiple active entries can only be independent reads. Their suffixes
  // are canonical decimal counters, validated by operations(). The newest
  // may have crashed before observing Acquire, so retire that one last.
  for (const auto &op : ops)
    if (!op.name.starts_with("read-") || op.inputBytes) return makeError(StatusCode::kDataCorruption);
  std::sort(ops.begin(), ops.end(), [](const auto &a, const auto &b) {
    return a.name.size() == b.name.size() ? a.name < b.name : a.name.size() < b.name.size();
  });
  return Void{};
}
Result<Void> EcFileMount::retireRead(Session &s,
                                     const std::string &name,
                                     const flat::UserInfo &u,
                                     EcStripeControl budget,
                                     EcFilePwriteClient *closeIfUnobserved) {
  RETURN_ON_ERROR(active(budget));
  CHECK_RESULT(j, EcTreeReadJournal::resumeRetirement(s.directory / name));
  if (j->record().cluster != state_->cluster() || !s.accepted->latest() || !s.accepted->latest()->session ||
      encode(j->record().session) != encode(s.accepted->latest()->session->intent))
    return makeError(StatusCode::kTokenMismatch);
  // A missing range on a live session cannot retire the read. Closing
  // conflicts with Acquire's retainReadRange on the session key.
  std::optional<meta::EcFileSessionRecord> fence;
  if (!j->latest() || !j->latest()->snapshot) {
    if (!closeIfUnobserved) return makeError(StorageClientCode::kResourceBusy);
    CHECK_RESULT(closed, closeIfUnobserved->closeSession(*s.accepted, budget));
    if (closed.state != meta::EcFileSessionState::Closing && closed.state != meta::EcFileSessionState::Closed)
      return makeError(StatusCode::kDataCorruption);
    fence = std::move(closed);
  }
  auto journal = std::shared_ptr<EcTreeReadJournal>(std::move(j));
  CHECK_RESULT(client, reader(u));
  auto released = blockingWait(client->releaseTree(journal, budget));
  RETURN_ON_ERROR(closeReader(client));
  if (!released && released.error().code() == MetaCode::kNotFound && fence &&
      fence->state == meta::EcFileSessionState::Closed && !fence->activeReadRanges && !journal->poisoned() &&
      journal->latest() && !journal->latest()->snapshot)
    return state_->archiveOperation(s.directory, name, evidence("read-fenced-without-snapshot", journal->record(), *fence));
  if (!released) return makeError(std::move(released.error()));
  if (released->state != meta::EcTreeReadState::Released) return makeError(StorageClientCode::kResourceBusy);
  return state_->archiveOperation(s.directory, name, evidence("read", journal->record(), *released));
}
Result<std::unique_ptr<EcFilePwriteClient>> EcFileMount::recoverSession(Session &s, flat::UserInfo u, Recovery mode) {
  // Only ACTIVE indices are enumerated, never the unbounded audit history.
  // Missing or incomplete identity journals remain charged and fail closed.
  if (s.pendingRead)
    return makeError(StorageClientCode::kResourceBusy, "output lease or unarchived completion retained");
  CHECK_RESULT(writer, this->writer(u));
  s.debt = true;
  CHECK_RESULT(ops, state_->operations(s.directory));
  RETURN_ON_ERROR(orderRecovery(ops));
  const auto readBudget = control();
  auto fenceSession = [&]() -> Result<std::optional<meta::EcFileSessionRecord>> {
    if (mode != Recovery::Retire) return std::nullopt;
    CHECK_RESULT(closed, writer->closeSession(*s.accepted, control()));
    if (closed.state != meta::EcFileSessionState::Closing && closed.state != meta::EcFileSessionState::Closed)
      return makeError(StatusCode::kDataCorruption);
    return std::optional{std::move(closed)};
  };
  for (const auto &op : ops) {
    const auto &name = op.name;
    const auto path = s.directory / name;
    if (name.starts_with("write-")) {
      CHECK_RESULT(j, EcFilePwriteJournal::resume(path));
      const auto &record = j->record();
      const auto &session = s.accepted->record();
      if (record.kind != EcPwriteRunKind::Write || record.session != s.original.request.session ||
          record.object != session.object || record.birth != session.birth || record.cluster != state_->cluster() ||
          record.openRequest != session.openRequest || record.closeRequest != session.closeRequest ||
          record.length != op.inputBytes || record.inputPath != path.string() + ".input")
        return makeError(StatusCode::kTokenMismatch);
      // An abandoned write can retain its published prefix but must never
      // publish new bytes during flush, release or mount recovery. Explicit
      // journal resumption by the standalone pwrite client is independent.
      CHECK_RESULT(fence, fenceSession());
      CHECK_RESULT(accepted, writer->hasWriteParent(*j, control()));
      if (!accepted) {
        if (!fence || fence->state != meta::EcFileSessionState::Closed)
          return makeError(StorageClientCode::kResourceBusy);
        RETURN_ON_ERROR(state_->archiveOperation(
            s.directory, name, evidence("write-absent-after-close", record, *fence)));
        continue;
      }
      auto observed = writer->sealAndCleanup(*j, control());
      if (observed.failure) return makeError(std::move(*observed.failure));
      CHECK_RESULT(proof, writeEvidence(*j, observed));
      RETURN_ON_ERROR(state_->archiveOperation(s.directory, name, proof));
    } else if (name.starts_with("sync-")) {
      CHECK_RESULT(j, EcAppendJournal::resume(path));
      if (j->record().session.intent.session != s.original.request.session || j->record().kind != EcAppendRunKind::Sync)
        return makeError(StatusCode::kTokenMismatch);
      CHECK_RESULT(client, EcFileAppendClient::connect(deps_.meta, *writer, u, state_->clientNamespace()));
      CHECK_RESULT(synced, client->fsync(*j, control()));
      RETURN_ON_ERROR(state_->archiveOperation(s.directory, name, evidence("sync", j->record(), synced)));
    } else if (name.starts_with("read-")) {
      auto *closer = mode == Recovery::Retire && &op == &ops.back() ? writer.get() : nullptr;
      RETURN_ON_ERROR(retireRead(s, name, u, readBudget, closer));
    } else if (name.starts_with("truncate-")) {
      CHECK_RESULT(j, EcTruncateJournal::resumeRetirement(path));
      if (j->record().cluster != state_->cluster() || !s.accepted->latest() || !s.accepted->latest()->session ||
          encode(j->record().session) != encode(s.accepted->latest()->session->intent))
        return makeError(StatusCode::kTokenMismatch);
      // A failed syscall no longer authorizes Begin or Advance. Closing
      // conflicts with a late Begin on the session key. An already accepted
      // truncate keeps the session Closing until its structural pin is gone.
      CHECK_RESULT(fence, fenceSession());
      if (!fence && j->remainingStates() < 16) {
        // A live handle cannot be fenced by flush. Reserve eight states for
        // the eventual final Query and CloseDebt, even after repeated flushes.
        return makeError(StorageClientCode::kResourceBusy);
      }
      auto journal = std::shared_ptr<EcTruncateJournal>(std::move(j));
      CHECK_RESULT(client, reader(u));
      auto observed = blockingWait(client->queryTruncate(journal, control()));
      if (observed && observed->observed && !client->localJoinUnconfirmed() &&
          (observed->observed->state == meta::EcFileTruncateState::Planned || !observed->observed->outputDrained ||
           !observed->observed->sourceReleased))
        observed = blockingWait(client->closeTruncateDebt(journal, control()));
      RETURN_ON_ERROR(closeReader(client));
      if (!observed) return makeError(std::move(observed.error()));
      if (!observed->observed) {
        if (!fence || fence->state != meta::EcFileSessionState::Closed)
          return makeError(StorageClientCode::kResourceBusy);
        RETURN_ON_ERROR(state_->archiveOperation(
            s.directory, name, evidence("truncate-absent-after-close", journal->record(), *fence)));
        continue;
      }
      if (observed->observed->state == meta::EcFileTruncateState::Planned ||
          !observed->observed->outputDrained || !observed->observed->sourceReleased)
        return makeError(StorageClientCode::kResourceBusy);
      RETURN_ON_ERROR(
          state_->archiveOperation(s.directory, name, evidence("truncate", journal->record(), *observed->observed)));
    } else
      return makeError(StatusCode::kInvalidFormat);
  }
  s.deferredReads.clear();
  s.debt = false;
  return std::move(writer);
}
CoTryTask<Void> EcFileMount::recoverState() {
  auto held = admit();
  if (!held) return failed<Void>(std::move(held.error()));
  auto self = shared_from_this();
  return post<Void>(*held, [self](auto) { return self->recover(self->token_); });
}
Result<Void> EcFileMount::recover(flat::Token token) {
  CHECK_RESULT(dirs, state_->sessions());
  for (const auto &dir : dirs) {
    CHECK_RESULT(raw, state_->read(dir, "open.bin"));
    if (!raw) return makeError(StatusCode::kInvalidFormat);
    CHECK_RESULT(record, decode<EcMountOpenRecord>(*raw));
    RETURN_ON_ERROR(owner(record, state_->clientNamespace()));
    Session s;
    s.original = std::move(record);
    s.directory = dir;
    s.recovering = true;
    auto user = s.original.request.user;
    user.token = token;
    const auto id = s.original.request.session;
    auto [it, inserted] = sessions_.try_emplace(id, std::move(s));
    if (!inserted && (!it->second.recovering || it->second.directory != dir || encode(it->second.original) != *raw))
      return makeError(StatusCode::kTokenDuplicated);
    RETURN_ON_ERROR(retireOpen(it->second, user));
    sessions_.erase(it);
  }
  return Void{};
}
Result<Void> EcFileMount::stop() noexcept {
  try {
    std::lock_guard shutdown(stopMutex_);
    if (stopped_) return Void{};
    beginShutdown();
    if (thread_.joinable()) thread_.join();
    if (retainedReader_) {
      auto held = retainedReader_;
      RETURN_ON_ERROR(closeReader(held));
    }
    // Remote debts stay on disk for the next checked recovery. They do not
    // justify retaining live borrowed request pointers or claiming released T2.
    executor_.reset();
    deps_ = {};
    stopped_ = true;
    return Void{};
  } catch (...) {
    return makeError(StatusCode::kIOError);
  }
}
}  // namespace hf3fs::fuse
