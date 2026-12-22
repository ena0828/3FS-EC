#include <array>
#include <cerrno>
#include <condition_variable>
#include <filesystem>
#include <folly/experimental/TestUtil.h>
#include <fstream>
#include <functional>
#include <gtest/gtest.h>
#include <mutex>
#include <sys/stat.h>
#include <thread>
#include <utility>

#include "client/ec/EcAppendJournal.h"
#include "client/ec/EcFileAppendClient.h"
#include "client/storage/StorageClientInMem.h"
#include "fbs/meta/MockService.h"
#include "tests/FakeMgmtdClient.h"
#include "tests/GtestHelpers.h"
#include "tests/client/EcReadSyncProbe.h"

extern "C" int __real_fsync(int);

namespace hf3fs::client::ec {
namespace {
std::mutex readSyncMutex;
std::condition_variable readSyncIdle;
EcReadSyncProbe *readSyncProbe = nullptr;
}  // namespace

EcReadSyncProbe::EcReadSyncProbe(const std::filesystem::path &directory,
                                 std::function<void(size_t)> callback) noexcept
    : callback_(std::move(callback)) {
  struct stat info {};
  if (::stat(directory.c_str(), &info) != 0 || !S_ISDIR(info.st_mode)) return;
  std::lock_guard lock(readSyncMutex);
  if (readSyncProbe) return;
  device_ = info.st_dev;
  inode_ = info.st_ino;
  valid_ = true;
  readSyncProbe = this;
}

EcReadSyncProbe::~EcReadSyncProbe() {
  std::unique_lock lock(readSyncMutex);
  if (readSyncProbe != this) return;
  readSyncIdle.wait(lock, [this] { return !inCallback_; });
  readSyncProbe = nullptr;
}

size_t EcReadSyncProbe::count() const noexcept {
  std::lock_guard lock(readSyncMutex);
  return count_;
}

bool EcReadSyncProbe::valid() const noexcept {
  std::lock_guard lock(readSyncMutex);
  return valid_;
}

void observeReadSync(int fd) noexcept {
  std::unique_lock lock(readSyncMutex);
  auto *probe = readSyncProbe;
  if (!probe) return;
  struct stat info {};
  if (::fstat(fd, &info) != 0) {
    probe->valid_ = false;
    return;
  }
  if (!S_ISDIR(info.st_mode) || info.st_dev != probe->device_ || info.st_ino != probe->inode_) return;
  const auto count = ++probe->count_;
  if (!probe->callback_ || probe->inCallback_) return;

  // Keep the probe alive while allowing
  // cancellation callbacks to re-enter fsync or inspect the probe.
  probe->inCallback_ = true;
  lock.unlock();
  bool failed = false;
  try {
    probe->callback_(count);
  } catch (...) {
    failed = true;
  }
  lock.lock();
  if (failed) probe->valid_ = false;
  probe->inCallback_ = false;
  readSyncIdle.notify_one();
}

namespace {
// Test-executable-only interception, armed after creating the journal.
// The synchronous append runs on the arming thread. Other threads pass through.
struct JournalSyncStop {
  dev_t device;
  ino_t inode;
  CancellationSource &stop;
  size_t captures = 0;
  size_t interceptionErrors = 0;
};
thread_local JournalSyncStop *journalSyncStop = nullptr;
class ScopedJournalSyncStop {
 public:
  explicit ScopedJournalSyncStop(JournalSyncStop &stop)
      : previous_(std::exchange(journalSyncStop, &stop)) {}
  ~ScopedJournalSyncStop() { journalSyncStop = previous_; }
  ScopedJournalSyncStop(const ScopedJournalSyncStop &) = delete;
  ScopedJournalSyncStop &operator=(const ScopedJournalSyncStop &) = delete;

 private:
  JournalSyncStop *previous_;
};
int syncJournalAndCancel(int fd) noexcept {
  const int result = __real_fsync(fd);
  const int saved = errno;
  auto *stop = journalSyncStop;
  if (stop && result == 0) {
    struct stat info {};
    if (::fstat(fd, &info) != 0) {
      ++stop->interceptionErrors;
    } else if (S_ISDIR(info.st_mode) && info.st_dev == stop->device && info.st_ino == stop->inode) {
      // Disarm before invoking cancellation callbacks. The real fsync succeeded.
      journalSyncStop = nullptr;
      ++stop->captures;
      try {
        stop->stop.requestCancellation();
      } catch (...) {
        ++stop->interceptionErrors;
      }
    }
  }
  if (result == 0) observeReadSync(fd);
  errno = saved;
  return result;
}
struct AppendState {
  meta::EcFileAppendRecord record;
  Uuid query, seal;
  size_t queries = 0, closes = 0, syncs = 0;
  std::optional<meta::EcFileSyncRecord> sync;
  std::function<void()> beforeQueryReply, beforeCloseReply;
};
class AppendService : public meta::MockMetaService {
 public:
  explicit AppendService(std::shared_ptr<AppendState> state)
      : state_(std::move(state)) {}
  CoTryTask<meta::AuthRsp> authenticate(serde::CallContext &, const meta::AuthReq &r) override {
    auto user = r.user;
    user.token.clear();
    co_return meta::AuthRsp{user};
  }
  CoTryTask<meta::EcFileAppendRsp> queryEcFileAppend(serde::CallContext &,
                                                     const meta::QueryEcFileAppendReq &r) override {
    ++state_->queries;
    if (r.uuid != state_->query || serde::serialize(r.intent) != serde::serialize(state_->record.intent))
      co_return makeError(StatusCode::kTokenMismatch);
    meta::EcFileAppendRsp rsp;
    rsp.requestId = r.uuid;
    rsp.record = state_->record;
    if (state_->beforeQueryReply) state_->beforeQueryReply();
    co_return rsp;
  }
  CoTryTask<meta::EcFilePwriteRsp> advanceEcFilePwrite(serde::CallContext &,
                                                       const meta::AdvanceEcFilePwriteReq &r) override {
    ++state_->closes;
    const auto &i = state_->record.intent;
    if (r.uuid != state_->seal || r.object != i.object || r.operation != i.operation ||
        r.session != i.session || r.action != meta::EcFileAdvanceAction::SealPrefix)
      co_return makeError(StatusCode::kTokenMismatch);
    state_->record.parent.state = meta::EcFileMutationState::ClosedLogical;
    meta::EcFilePwriteRsp rsp;
    rsp.progress.parent = state_->record.parent;
    if (state_->beforeCloseReply) state_->beforeCloseReply();
    co_return rsp;
  }

  CoTryTask<meta::SyncEcFileSessionRsp> syncEcFileSession(serde::CallContext &,
                                                            const meta::SyncEcFileSessionReq &r) override {
    ++state_->syncs;
    if (!state_->sync || r.uuid != state_->sync->intent.request ||
        serde::serialize(r.intent) != serde::serialize(state_->sync->intent))
      co_return makeError(StatusCode::kTokenMismatch);
    meta::SyncEcFileSessionRsp rsp;
    rsp.requestId = r.uuid;
    rsp.record = *state_->sync;
    co_return rsp;
  }

 private:
  std::shared_ptr<AppendState> state_;
};
class TestEcAppendClient : public ::testing::Test {
 protected:
  void SetUp() override {
    metaConfig_.set_network_type(net::Address::TCP);
    metaConfig_.retry_default().set_retry_init_wait(0_ms);
    const meta::EcOwner owner{flat::Uid(123), Uuid::random()};
    mgmtd_ = hf3fs::tests::FakeMgmtdClient::create({}, 1, 0);
    storage_ = std::make_shared<storage::client::StorageClientInMem>(ClientId::random(), storageConfig_, *mgmtd_);
    rmw_ = std::make_shared<storage::client::EcRmwTransport>(netConfig_);
    state_ = std::make_shared<AppendState>();
    serde::ClientMockContext mock;
    mock.setService(std::make_unique<AppendService>(state_));
    meta_ = std::make_shared<meta::client::MetaClient>(ClientId(owner.client), metaConfig_,
        std::make_unique<meta::client::MetaClient::StubFactory>(mock), mgmtd_, storage_, false);
    const flat::UserInfo user{owner.uid, flat::Gid(123), "token"};
    auto writer = EcFilePwriteClient::connect(meta_, rmw_, mgmtd_, user, owner.client);
    ASSERT_OK(writer);
    writer_ = std::move(*writer);
    auto client = EcFileAppendClient::connect(meta_, *writer_, user, owner.client);
    ASSERT_OK(client);
    client_ = std::move(*client);
    meta::EcFileSessionRecord session;
    session.intent.object = {meta::InodeId(712), Uuid::random()};
    session.intent.birth = Uuid::random();
    session.intent.owner = owner;
    session.intent.session = Uuid::random();
    session.intent.openRequest = Uuid::random();
    session.intent.rights = meta::kEcSessionWrite;
    const std::array<uint8_t, 17> data{};
    auto run = prepareEcAppend(session, 64, "append-stop", path("input").string(),
                               (path("append") / "pwrite").string(), data);
    ASSERT_OK(run);
    auto opened = EcAppendJournal::create(path("append"), *run);
    ASSERT_OK(opened);
    journal_ = std::move(*opened);
    state_->query = run->queryRequest;
    state_->seal = run->sealRequest;
    auto &a = state_->record;
    a.intent = run->appendIntent;
    a.birth = session.intent.birth;
    a.acceptedRoot.object = session.intent.object;
    a.acceptedRoot.birth = a.birth;
    a.acceptedRoot.epoch = 1;
    a.acceptedRoot.sequence = 1;
    a.parent.intent.object = a.intent.object;
    a.parent.intent.owner = owner;
    a.parent.intent.session = a.intent.session;
    a.parent.intent.request = a.intent.operation;
    a.parent.intent.length = a.intent.length;
    a.parent.intent.inputSha256 = a.intent.inputSha256;
    a.parent.epoch = 1;
    a.parent.sessionSequence = 1;
  }
  void TearDown() override {
    client_.reset();
    writer_.reset();
    if (meta_) meta_->stop();
  }
  std::filesystem::path path(const char *name) const {
    return std::filesystem::path(temp_.path().string()) / name;
  }
  EcStripeControl control() const { return {std::chrono::steady_clock::now() + std::chrono::seconds(30), {}}; }
  void reopen() {
    const auto intent = serde::serialize(journal_->record());
    journal_.reset();
    auto opened = EcAppendJournal::resume(path("append"));
    ASSERT_OK(opened);
    journal_ = std::move(*opened);
    EXPECT_EQ(serde::serialize(journal_->record()), intent);
    ASSERT_TRUE(journal_->latest() && journal_->latest()->accepted);
    EXPECT_EQ(serde::serialize(*journal_->latest()->accepted), serde::serialize(state_->record));
    EXPECT_FALSE(std::filesystem::exists(path("append") / "pwrite"));
  }
  folly::test::TemporaryDirectory temp_;
  meta::client::MetaClient::Config metaConfig_;
  storage::client::StorageClient::Config storageConfig_;
  net::Client::Config netConfig_;
  std::shared_ptr<AppendState> state_;
  std::shared_ptr<hf3fs::tests::FakeMgmtdClient> mgmtd_;
  std::shared_ptr<storage::client::StorageClientInMem> storage_;
  std::shared_ptr<storage::client::EcRmwTransport> rmw_;
  std::shared_ptr<meta::client::MetaClient> meta_;
  std::unique_ptr<EcFilePwriteClient> writer_;
  std::unique_ptr<EcFileAppendClient> client_;
  std::unique_ptr<EcAppendJournal> journal_;
};

TEST_F(TestEcAppendClient, CancellationAfterSyncIntentPersistenceSendsNoBarrierAndResumes) {
  const auto session = journal_->record().session;
  auto run = prepareEcSync(session, "sync-stop");
  ASSERT_OK(run);
  auto opened = EcAppendJournal::create(path("sync"), *run);
  ASSERT_OK(opened);
  auto sync = std::move(*opened);
  state_->sync.emplace();
  state_->sync->intent = run->syncIntent;
  state_->sync->root.object = session.intent.object;
  state_->sync->root.birth = session.intent.birth;
  state_->sync->root.epoch = 1;
  state_->sync->root.sequence = 1;
  state_->sync->sessionSequence = session.acceptedSequence;
  const auto fixed = serde::serialize(sync->record());

  struct stat directory {};
  ASSERT_EQ(::stat(path("sync").c_str(), &directory), 0);
  ASSERT_TRUE(S_ISDIR(directory.st_mode));
  CancellationSource stop;
  auto c = control();
  c.cancellation = stop.getToken();
  JournalSyncStop interception{directory.st_dev, directory.st_ino, stop};
  ASSERT_EQ(journalSyncStop, nullptr);
  ASSERT_FALSE(stop.isCancellationRequested());
  auto stopped = [&] {
    ScopedJournalSyncStop armed(interception);
    return client_->fsync(*sync, c);
  }();
  ASSERT_EQ(interception.captures, 1u);
  ASSERT_EQ(interception.interceptionErrors, 0u);
  ASSERT_TRUE(stop.isCancellationRequested());
  EXPECT_TRUE(stopped.hasError());
  if (stopped.hasError()) {
    EXPECT_EQ(stopped.error().code(), StorageClientCode::kRequestCanceled)
        << stopped.error().describe();
  }
  EXPECT_EQ(state_->syncs, 0u);
  EXPECT_FALSE(sync->poisoned());
  ASSERT_TRUE(sync->latest());
  EXPECT_TRUE(sync->latest()->issued);
  EXPECT_FALSE(sync->latest()->synced);
  EXPECT_EQ(sync->latest()->sequence, 0u);

  sync.reset();
  opened = EcAppendJournal::resume(path("sync"));
  ASSERT_OK(opened);
  sync = std::move(*opened);
  EXPECT_EQ(serde::serialize(sync->record()), fixed);
  ASSERT_TRUE(sync->latest());
  EXPECT_TRUE(sync->latest()->issued);
  EXPECT_FALSE(sync->latest()->synced);
  EXPECT_EQ(sync->latest()->sequence, 0u);
  auto completed = client_->fsync(*sync, control());
  ASSERT_OK(completed);
  EXPECT_EQ(state_->syncs, 1u);
  EXPECT_EQ(serde::serialize(*completed), serde::serialize(*state_->sync));
  ASSERT_TRUE(sync->latest() && sync->latest()->synced);
  EXPECT_EQ(sync->latest()->sequence, 1u);

  sync.reset();
  opened = EcAppendJournal::resume(path("sync"));
  ASSERT_OK(opened);
  sync = std::move(*opened);
  EXPECT_EQ(serde::serialize(sync->record()), fixed);
  ASSERT_TRUE(sync->latest() && sync->latest()->synced);
  EXPECT_EQ(serde::serialize(*sync->latest()->synced), serde::serialize(*state_->sync));
  EXPECT_EQ(state_->syncs, 1u);
}

TEST_F(TestEcAppendClient, CancelledQueryKeepsAcceptanceWithoutClosingEmptyPrefix) {
  CancellationSource stop;
  auto c = control();
  c.cancellation = stop.getToken();
  state_->beforeQueryReply = [&] { stop.requestCancellation(); };
  ASSERT_ERROR(client_->sealAndCleanup(*journal_, c), StorageClientCode::kRequestCanceled);
  EXPECT_EQ(state_->queries, 1u);
  EXPECT_EQ(state_->closes, 0u);
  EXPECT_EQ(state_->record.parent.state, meta::EcFileMutationState::Open);
  ASSERT_NO_FATAL_FAILURE(reopen());
  state_->beforeQueryReply = {};
  auto resumed = client_->sealAndCleanup(*journal_, control());
  ASSERT_OK(resumed);
  EXPECT_TRUE(resumed->write.logicalClosed);
  EXPECT_TRUE(resumed->write.allCleanupComplete);
  EXPECT_EQ(state_->closes, 1u);
  ASSERT_NO_FATAL_FAILURE(reopen());
}

TEST_F(TestEcAppendClient, ExpiredQueryKeepsAcceptanceWithoutClosingEmptyPrefix) {
  auto c = control();
  c.deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(200);
  state_->beforeQueryReply = [&] { std::this_thread::sleep_until(c.deadline); };
  ASSERT_ERROR(client_->sealAndCleanup(*journal_, c), StorageClientCode::kTimeout);
  EXPECT_EQ(state_->queries, 1u);
  EXPECT_EQ(state_->closes, 0u);
  EXPECT_EQ(state_->record.parent.state, meta::EcFileMutationState::Open);
  ASSERT_NO_FATAL_FAILURE(reopen());
  state_->beforeQueryReply = {};
  ASSERT_OK(client_->sealAndCleanup(*journal_, control()));
  EXPECT_EQ(state_->closes, 1u);
  ASSERT_NO_FATAL_FAILURE(reopen());
}

TEST_F(TestEcAppendClient, CancellationDuringCloseStillPersistsObservedCompletion) {
  CancellationSource stop;
  auto c = control();
  c.cancellation = stop.getToken();
  state_->beforeCloseReply = [&] { stop.requestCancellation(); };
  auto closed = client_->sealAndCleanup(*journal_, c);
  ASSERT_OK(closed);
  EXPECT_TRUE(stop.isCancellationRequested());
  EXPECT_TRUE(closed->write.logicalClosed);
  EXPECT_TRUE(closed->write.allCleanupComplete);
  EXPECT_EQ(closed->write.confirmedPrefix, 0u);
  EXPECT_EQ(state_->closes, 1u);
  ASSERT_NO_FATAL_FAILURE(reopen());
  state_->beforeCloseReply = {};
  auto observed = client_->query(*journal_, control());
  ASSERT_OK(observed);
  EXPECT_TRUE(observed->write.logicalClosed);
  EXPECT_TRUE(observed->write.allCleanupComplete);
  EXPECT_EQ(state_->closes, 1u);
}
}  // namespace

TEST(TestEcAppendJournal, AcceptedOffsetAndBarrierSurviveExclusiveResumeWithoutNewParent) {
  meta::EcFileSessionRecord s;
  s.intent.object = {meta::InodeId(710), Uuid::random()};
  s.intent.birth = Uuid::random();
  s.intent.owner = {flat::Uid(701), Uuid::random()};
  s.intent.session = Uuid::random();
  s.intent.openRequest = Uuid::random();
  s.intent.rights = meta::kEcSessionWrite;
  folly::test::TemporaryDirectory temp;
  const auto root = std::filesystem::path(temp.path().string());
  const std::string data = "actual append bytes";
  const auto bytes = std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(data.data()), data.size());
  auto made =
      prepareEcAppend(s, 64, "append-journal", (root / "input").string(), (root / "append" / "pwrite").string(), bytes);
  ASSERT_OK(made);
  auto created = EcAppendJournal::create(root / "append", *made);
  ASSERT_OK(created);
  auto journal = std::move(*created);
  EXPECT_FALSE(EcAppendJournal::resume(root / "append"));
  EcAppendJournalState state;
  state.issued = true;
  ASSERT_OK(journal->append(state));
  meta::EcFileAppendRecord a;
  a.intent = made->appendIntent;
  a.birth = s.intent.birth;
  a.acceptedRoot.object = s.intent.object;
  a.acceptedRoot.birth = s.intent.birth;
  a.acceptedRoot.epoch = 3;
  a.acceptedRoot.sequence = 7;
  a.acceptedRoot.visibleLength = 639;
  auto &p = a.parent;
  p.epoch = 3;
  p.sessionSequence = 1;
  p.intent.object = s.intent.object;
  p.intent.owner = s.intent.owner;
  p.intent.session = s.intent.session;
  p.intent.request = a.intent.operation;
  p.intent.offset = 639;
  p.intent.length = data.size();
  p.intent.inputSha256 = a.intent.inputSha256;
  state.accepted = a;
  ASSERT_OK(journal->append(state));
  auto child = prepareEcPwriteFromAcceptedParent(s, 64, "append-journal", p, made->inputPath, bytes);
  ASSERT_OK(child);
  EXPECT_EQ(child->kind, EcPwriteRunKind::AcceptedAppend);
  EXPECT_EQ(child->operation, a.intent.operation);
  ASSERT_EQ(child->count, 2);
  EXPECT_EQ(child->children[1].intent.expectedPrefix, 1u);
  auto createdChild = EcFilePwriteJournal::create(made->childDirectory, *child);
  ASSERT_OK(createdChild);
  auto childJournal = std::move(*createdChild);
  childJournal.reset();
  auto drift = state;
  drift.accepted->parent.intent.offset++;
  EXPECT_FALSE(journal->append(drift));
  auto missing = state;
  missing.accepted.reset();
  EXPECT_FALSE(journal->append(missing));
  journal.reset();
  auto resumed = EcAppendJournal::resume(root / "append");
  ASSERT_OK(resumed);
  EXPECT_EQ(serde::serialize((*resumed)->record()), serde::serialize(*made));
  ASSERT_TRUE((*resumed)->latest()->accepted);
  EXPECT_EQ((*resumed)->latest()->accepted->parent.intent.offset, 639u);
  auto resumedChild = EcFilePwriteJournal::resume(made->childDirectory);
  ASSERT_OK(resumedChild);
  EXPECT_EQ(serde::serialize((*resumedChild)->record()), serde::serialize(*child));
  auto barrier = prepareEcSync(s, "append-journal");
  ASSERT_OK(barrier);
  auto sync = EcAppendJournal::create(root / "sync", *barrier);
  ASSERT_OK(sync);
  EcAppendJournalState bs;
  bs.issued = true;
  for (size_t i = 0; i < 4097; ++i) ASSERT_OK((*sync)->append(bs));
  ASSERT_EQ((*sync)->latest()->sequence, 0u);
  bs.synced.emplace();
  bs.synced->intent = barrier->syncIntent;
  bs.synced->root = a.acceptedRoot;
  ASSERT_OK((*sync)->append(bs));
  ASSERT_EQ((*sync)->latest()->sequence, 1u);
  ASSERT_OK((*sync)->append(bs));
  ASSERT_EQ((*sync)->latest()->sequence, 1u);
  auto changed = bs;
  changed.synced->root.sequence++;
  EXPECT_FALSE((*sync)->append(changed));
}
TEST(TestEcAppendJournal, ResumeRejectsUnboundOrUnsafeChildrenAndKeepsSyncStrict) {
  const std::array<const char *, 9> cases = {"regular-file",
                                             "symlink",
                                             "public-directory",
                                             "unknown-directory",
                                             "different-child-name",
                                             "external-child-binding",
                                             "sync-has-no-child",
                                             "bound-child-plus-unknown-file",
                                             "nonlocal-lexical-binding"};
  for (size_t which = 0; which < cases.size(); ++which) {
    SCOPED_TRACE(cases[which]);
    meta::EcFileSessionRecord session;
    session.intent.object = {meta::InodeId(711), Uuid::random()};
    session.intent.birth = Uuid::random();
    session.intent.owner = {flat::Uid(701), Uuid::random()};
    session.intent.session = Uuid::random();
    session.intent.openRequest = Uuid::random();
    session.intent.rights = meta::kEcSessionWrite;
    folly::test::TemporaryDirectory temp;
    const auto root = std::filesystem::path(temp.path().string());
    const auto run = root / "append";
    auto child = run / "pwrite";
    if (which == 4) child = run / "other-child";
    if (which == 5) child = root / "pwrite";
    if (which == 8) child = run / "subdirectory" / ".." / "pwrite";
    const std::string data = "fixed append payload";
    const auto bytes = std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(data.data()), data.size());
    auto record =
        which == 6
            ? prepareEcSync(session, "append-child-validation")
            : prepareEcAppend(session, 64, "append-child-validation", (root / "input").string(), child.string(), bytes);
    ASSERT_OK(record);
    auto created = EcAppendJournal::create(run, *record);
    ASSERT_OK(created);
    auto journal = std::move(*created);
    journal.reset();
    // A bound child need not exist before issuance; external child bindings
    // remain valid but cannot authorize a same-basename entry in this run.
    auto clean = EcAppendJournal::resume(run);
    ASSERT_OK(clean);
    journal = std::move(*clean);
    journal.reset();
    const auto entry = run / (which == 3 ? "unknown-child" : "pwrite");
    if (which == 0) {
      std::ofstream file(entry);
      ASSERT_TRUE(file.is_open());
      file << "not a directory";
      ASSERT_TRUE(file.good());
      file.close();
      ASSERT_EQ(::chmod(entry.c_str(), 0600), 0);
    } else if (which == 1) {
      const auto target = root / "symlink-target";
      ASSERT_TRUE(std::filesystem::create_directory(target));
      ASSERT_EQ(::chmod(target.c_str(), 0700), 0);
      std::filesystem::create_directory_symlink(target, entry);
    } else {
      ASSERT_TRUE(std::filesystem::create_directory(entry));
      ASSERT_EQ(::chmod(entry.c_str(), which == 2 ? 0750 : 0700), 0);
      if (which == 7) {
        std::ofstream file(run / "unrecognized.data");
        ASSERT_TRUE(file.is_open());
        file << "must not be ignored";
        ASSERT_TRUE(file.good());
      }
    }
    EXPECT_FALSE(EcAppendJournal::resume(run));
    // Rejection must not remove or rewrite the unexpected entry.
    EXPECT_NE(std::filesystem::symlink_status(entry).type(), std::filesystem::file_type::not_found);
  }
}
}  // namespace hf3fs::client::ec

// GNU/lld --wrap only changes unresolved references in this opted-in test binary.
extern "C" int __wrap_fsync(int fd) {
  return hf3fs::client::ec::syncJournalAndCancel(fd);
}
