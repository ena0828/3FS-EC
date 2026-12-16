#include <fcntl.h>
#include <folly/ScopeGuard.h>
#include <folly/experimental/TestUtil.h>
#include <folly/experimental/coro/BlockingWait.h>
#include <future>
#include <gtest/gtest.h>
#include <sys/stat.h>
#include <vector>

#include "fuse/EcFileMount.h"
#include "fuse/EcRingIo.h"
#include "tests/GtestHelpers.h"

namespace hf3fs::fuse {
struct EcFileMountTestAccess {
  // Local persistence seams only: these deliberately do not certify remote T2.
  static Result<Void> archiveOperation(EcFileMountState &s,
                                       const std::filesystem::path &d,
                                       std::string_view n,
                                       std::string_view proof) {
    return s.archiveOperation(d, n, proof);
  }
  static Result<Void> archiveSession(EcFileMountState &s, const std::filesystem::path &d, std::string_view proof) {
    return s.archiveSession(d, proof);
  }
  static uint64_t inputBytes(const EcFileMountState &s) { return s.inputBytes_; }
  static Result<std::filesystem::path> reserve(EcFileMountState &s, const std::filesystem::path &dir,
                                              std::string_view kind, uint64_t input = 0) {
    CHECK_RESULT(path, s.allocateOperation(dir, kind, input));
    RETURN_ON_ERROR(s.activateOperation(path, input));
    return path;
  }
  static Result<std::filesystem::path> stageTruncate(EcFileMountState &s, const std::filesystem::path &dir) {
    return s.allocateOperation(dir, "truncate", 0);
  }
  static Result<Void> order(std::vector<EcFileMountState::Operation> &ops) {
    return EcFileMount::orderRecovery(ops);
  }
  static void failIndexSync(EcFileMountState &s) { s.failNextIndexSyncForTest_ = true; }
  static void pendingOutput(std::shared_ptr<EcFileMount> core,
                            const std::filesystem::path &dir,
                            std::string name,
                            std::shared_ptr<void> output) {
    EcFileMount::Session s;
    s.directory = dir;
    s.debt = true;
    s.pendingRead = EcFileMount::Session::PendingRead{std::move(name), "local-test-only", output};
    core->sessions_.emplace(Uuid::random(), std::move(s));
  }
  static Result<Void> reap(std::shared_ptr<EcFileMount> core) { return core->reapCompleted(); }
  static void clearSyntheticSessions(std::shared_ptr<EcFileMount> core) { core->sessions_.clear(); }
  static std::shared_ptr<EcFileMount> local(std::shared_ptr<EcFileMountState> state) {
    auto core = std::shared_ptr<EcFileMount>(new EcFileMount(std::move(state), {}, std::chrono::seconds(2)));
    core->thread_ = std::thread([core] { core->loop(); });
    core->stopped_ = false;
    return core;
  }
  static CoTryTask<Void> pending(std::shared_ptr<EcFileMount> core,
                                 std::promise<void> &entered,
                                 std::shared_future<void> gate) {
    auto held = core->admit();
    if (!held) return EcFileMount::failed<Void>(std::move(held.error()));
    return core->post<Void>(*held, [&entered, gate](auto) -> Result<Void> {
      entered.set_value();
      gate.wait();
      return Void{};
    });
  }
  static CoTryTask<EcMountReadResult> output(std::shared_ptr<EcFileMount> core) {
    auto held = core->admit();
    if (!held) return EcFileMount::failed<EcMountReadResult>(std::move(held.error()));
    return core->post<EcMountReadResult>(*held, [](auto held) -> Result<EcMountReadResult> {
      CHECK_RESULT(b, client::ec::EcFilePayloadBudget::create());
      CHECK_RESULT(p, b->allocate(4096));
      p.bytes()[0] = 17;
      EcMountReadResult r;
      r.admission = std::move(held);
      r.data = std::move(p);
      return r;
    });
  }
  static CoTryTask<Void> ringSlot(std::shared_ptr<EcFileMount> core,
                                  std::vector<unsigned> *order = nullptr,
                                  unsigned id = 0) {
    auto slot = co_await core->admitRingRead();
    CO_RETURN_ON_ERROR(slot);
    if (order) order->push_back(id);
    co_return Void{};
  }
  static CoTryTask<Void> borrowRingSlot(EcFileMount &core) {
    auto slot = co_await core.admitRingRead();
    CO_RETURN_ON_ERROR(slot);
    co_return Void{};
  }
  static bool recordOrder(const std::shared_ptr<EcFileMount> &core, unsigned id, std::vector<unsigned> &order) {
    auto lease = core->admit(EcFileMount::AdmissionMode::Wait);
    if (!lease) return false;
    order.push_back(id);
    return true;
  }
  static bool waitForSlot(std::shared_ptr<EcFileMount> core) {
    return bool(core->admit(EcFileMount::AdmissionMode::Wait));
  }
  static bool queued(const std::shared_ptr<EcFileMount> &core, size_t count) {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(1);
    do {
      {
        std::lock_guard lock(core->mutex_);
        if (core->waiters_.size() == count) return true;
      }
      std::this_thread::yield();
    } while (std::chrono::steady_clock::now() < deadline);
    return false;
  }
  static bool accepts(std::shared_ptr<EcFileMount> core) { return bool(core->admit()); }
};
TEST(TestEcFileMount, RecoveryOrdersCanonicalReadCountersAndRejectsMixedDebt) {
  std::vector<EcFileMountState::Operation> ops{
      {"read-10", 0}, {"read-18446744073709551614", 0}, {"read-2", 0}, {"read-1", 0}, {"read-11", 0}};
  ASSERT_OK(EcFileMountTestAccess::order(ops));
  EXPECT_EQ(ops[0].name, "read-1");
  EXPECT_EQ(ops[1].name, "read-2");
  EXPECT_EQ(ops[2].name, "read-10");
  EXPECT_EQ(ops[3].name, "read-11");
  EXPECT_EQ(ops[4].name, "read-18446744073709551614");
  for (auto name : {"write-3", "truncate-4", "sync-5"}) {
    ops[2] = {name, 0};
    ASSERT_ERROR(EcFileMountTestAccess::order(ops), StatusCode::kDataCorruption);
  }
  ops[2] = {"read-10", 1};
  ASSERT_ERROR(EcFileMountTestAccess::order(ops), StatusCode::kDataCorruption);
}

TEST(TestEcFileMount, DurableNamespaceExclusiveStateAndUnsupportedFlags) {
  folly::test::TemporaryDirectory temporary;
  ASSERT_EQ(::chmod(temporary.path().c_str(), 0700), 0);
  const auto root = std::filesystem::path(temporary.path().string()) / "mount";
  // Folly's temporary directory inherits umask; the state requires a private
  // parent before creating format 2. Exercise that admission rule explicitly.
  ASSERT_EQ(::chmod(temporary.path().c_str(), 0755), 0);
  auto publicParent = EcFileMountState::open({root, "cluster", true, 2, Uuid::zero()});
  ASSERT_ERROR(publicParent, StatusCode::kInvalidFormat);
  ASSERT_FALSE(std::filesystem::exists(root));
  ASSERT_EQ(::chmod(temporary.path().c_str(), 0700), 0);
  auto first = EcFileMountState::open({root, "cluster", true, 2, Uuid::zero()});
  ASSERT_OK(first);
  auto format = (*first)->read(root, "index-version");
  ASSERT_OK(format);
  ASSERT_TRUE(*format);
  EXPECT_EQ(**format, "2\n");
  const auto ns = (*first)->clientNamespace();
  ASSERT_FALSE(ns.is_nil());
  auto duplicate = EcFileMountState::open({root, "cluster", false, 2, ns});
  ASSERT_FALSE(duplicate);
  ASSERT_ERROR((*first)->reserveSession(""), StatusCode::kInvalidArg);
  auto a = (*first)->reserveSession("test-original");
  ASSERT_OK(a);
  ASSERT_OK((*first)->write(*a, "identity", "original"));
  auto listed = (*first)->sessions();
  ASSERT_OK(listed);
  ASSERT_EQ(listed->size(), 1u);
  auto relisted = (*first)->sessions();
  ASSERT_OK(relisted);
  ASSERT_EQ(relisted->size(), 1u);  // Fresh directory stream, not dup's shared offset.
  first->reset();
  auto resumed = EcFileMountState::open({root, "cluster", false, 2, ns});
  ASSERT_OK(resumed);
  auto original = (*resumed)->read(*a, "open.bin");
  ASSERT_OK(original);
  ASSERT_TRUE(*original);
  EXPECT_EQ(**original, "test-original");
  auto bytes = (*resumed)->read(*a, "identity");
  ASSERT_OK(bytes);
  ASSERT_TRUE(*bytes);
  ASSERT_EQ(**bytes, "original");
  ASSERT_OK(validateEcMountOpenFlags(O_RDWR, false));
  ASSERT_FALSE(validateEcMountOpenFlags(O_WRONLY | O_APPEND, false));
  ASSERT_FALSE(validateEcMountOpenFlags(O_RDWR | O_SYNC, false));
  ASSERT_FALSE(validateEcMountOpenFlags(O_RDONLY | O_TRUNC, false));
}
TEST(TestEcFileMount, DroppedWaiterStillJoinsOwnedWorkerAndHeldOutputKeepsAdmission) {
  using folly::coro::blockingWait;
  folly::test::TemporaryDirectory temporary;
  ASSERT_EQ(::chmod(temporary.path().c_str(), 0700), 0);
  auto state = EcFileMountState::open(
      {std::filesystem::path(temporary.path().string()) / "state", "cluster", true, 2, Uuid::zero()});
  ASSERT_OK(state);
  auto core = EcFileMountTestAccess::local(*state);
  std::promise<void> entered, release;
  auto ready = entered.get_future();
  auto gate = release.get_future().share();
  bool released = false;
  auto cleanup = folly::makeGuard([&] {
    if (!released) {
      release.set_value();
      released = true;
    }
    (void)core->stop();
  });
  {
    auto dropped = EcFileMountTestAccess::pending(core, entered, gate);
    (void)dropped;
  }
  ASSERT_EQ(ready.wait_for(std::chrono::seconds(2)), std::future_status::ready);
  ASSERT_FALSE(EcFileMountTestAccess::accepts(core));
  auto stopped = std::async(std::launch::async, [core] { return core->stop(); });
  EXPECT_EQ(stopped.wait_for(std::chrono::milliseconds(30)), std::future_status::timeout);
  release.set_value();
  released = true;
  ASSERT_OK(stopped.get());
  cleanup.dismiss();

  auto second = EcFileMountTestAccess::local(*state);
  auto secondCleanup = folly::makeGuard([&] { (void)second->stop(); });
  auto output = blockingWait(EcFileMountTestAccess::output(second));
  ASSERT_OK(output);
  EXPECT_EQ(output->data.bytes()[0], 17);
  EXPECT_FALSE(EcFileMountTestAccess::accepts(second));
  // A byte-only output may survive shutdown. Executor/dependency teardown is
  // already confirmed; the retained lease only protects bytes/state/admission.
  ASSERT_OK(second->stop());
  EXPECT_EQ(output->data.bytes()[0], 17);
  secondCleanup.dismiss();
}
TEST(TestEcFileMount, RingReadWaitsForThePriorPayloadBeforeOpening) {
  using Access = EcFileMountTestAccess;
  using folly::coro::blockingWait;
  folly::test::TemporaryDirectory temporary;
  ASSERT_EQ(::chmod(temporary.path().c_str(), 0700), 0);
  auto state = EcFileMountState::open(
      {std::filesystem::path(temporary.path().string()) / "state", "cluster", true, 2, Uuid::zero()});
  ASSERT_OK(state);
  auto core = Access::local(*state);
  auto cleanup = folly::makeGuard([&] { (void)core->stop(); });
  // A valid EC layout reaches mount admission. The reserved inode makes
  // the worker reject the open locally, before reserving a session or RPC.
  flat::UserInfo user{flat::Uid(123), flat::Gid(321)};
  meta::EcManifestLayoutV1 ec;
  ec.incarnation = Uuid::random();
  meta::Layout layout;
  layout.chains = ec;
  meta::Inode inode{meta::InodeId::root(), {meta::File{layout}, meta::Acl{user.uid, user.gid, meta::Permission{0600}}}};
  std::array<uint8_t, 2> destination{17, 19};
  auto run = [&] {
    return blockingWait(runEcRingSqe(*core, inode, user, true, 0, destination, false,
                                     [](std::optional<uint64_t>) { ADD_FAILURE() << "unexpected delivery"; },
                                     [] { ADD_FAILURE() << "unexpected cleanup"; }));
  };
  ASSERT_EQ(run(), -ssize_t(StatusCode::kInvalidArg));
  auto held = blockingWait(Access::output(core));
  ASSERT_OK(held);
  auto second = std::async(std::launch::async, run);
  EXPECT_TRUE(Access::queued(core, 1));
  EXPECT_EQ(second.wait_for(std::chrono::milliseconds(0)), std::future_status::timeout);
  EXPECT_EQ(held->data.bytes()[0], 17);
  *held = EcMountReadResult{};
  EXPECT_EQ(second.get(), -ssize_t(StatusCode::kInvalidArg));
  EXPECT_EQ(destination, (std::array<uint8_t, 2>{17, 19}));
  EXPECT_TRUE(Access::accepts(core));
  auto sessions = (*state)->sessions();
  ASSERT_OK(sessions);
  EXPECT_TRUE(sessions->empty());
}

TEST(TestEcFileMount, RingAndSynchronousWaitersKeepOneQueue) {
  using Access = EcFileMountTestAccess;
  using folly::coro::blockingWait;
  folly::test::TemporaryDirectory temporary;
  ASSERT_EQ(::chmod(temporary.path().c_str(), 0700), 0);
  auto state = EcFileMountState::open(
      {std::filesystem::path(temporary.path().string()) / "state", "cluster", true, 2, Uuid::zero()});
  ASSERT_OK(state);
  auto core = Access::local(*state);
  auto cleanup = folly::makeGuard([&] { (void)core->stop(); });
  auto output = blockingWait(Access::output(core));
  ASSERT_OK(output);
  std::vector<unsigned> order;
  std::promise<void> posted;
  folly::CPUThreadPoolExecutor executor(1);
  auto first = Access::ringSlot(core, &order, 1).scheduleOn(&executor).start();
  EXPECT_TRUE(Access::queued(core, 1));
  auto second = std::async(std::launch::async, [&] { return Access::recordOrder(core, 2, order); });
  EXPECT_TRUE(Access::queued(core, 2));
  auto third = Access::ringSlot(core, &order, 3).scheduleOn(&executor).start();
  EXPECT_TRUE(Access::queued(core, 3));
  auto fourth = std::async(std::launch::async, [&] { return Access::recordOrder(core, 4, order); });
  EXPECT_TRUE(Access::queued(core, 4));
  executor.add([&] { posted.set_value(); });
  EXPECT_EQ(posted.get_future().wait_for(std::chrono::seconds(1)), std::future_status::ready);
  EXPECT_FALSE(first.isReady());
  EXPECT_FALSE(third.isReady());
  EXPECT_FALSE(Access::accepts(core));
  *output = EcMountReadResult{};
  ASSERT_OK(std::move(first).get());
  EXPECT_TRUE(second.get());
  ASSERT_OK(std::move(third).get());
  EXPECT_TRUE(fourth.get());
  EXPECT_EQ(order, (std::vector<unsigned>{1, 2, 3, 4}));
  EXPECT_TRUE(Access::queued(core, 0));
  EXPECT_TRUE(Access::accepts(core));
}

TEST(TestEcFileMount, CancellingQueuedRingReadUnblocksTheNextWaiter) {
  using Access = EcFileMountTestAccess;
  using folly::coro::blockingWait;
  folly::test::TemporaryDirectory temporary;
  ASSERT_EQ(::chmod(temporary.path().c_str(), 0700), 0);
  auto state = EcFileMountState::open(
      {std::filesystem::path(temporary.path().string()) / "state", "cluster", true, 2, Uuid::zero()});
  ASSERT_OK(state);
  auto core = Access::local(*state);
  auto cleanup = folly::makeGuard([&] { (void)core->stop(); });
  auto output = blockingWait(Access::output(core));
  ASSERT_OK(output);
  folly::CPUThreadPoolExecutor executor(1);
  folly::CancellationSource source;
  auto first = folly::coro::co_withCancellation(source.getToken(), Access::ringSlot(core))
                   .scheduleOn(&executor)
                   .start();
  EXPECT_TRUE(Access::queued(core, 1));
  auto next = std::async(std::launch::async, Access::waitForSlot, core);
  EXPECT_TRUE(Access::queued(core, 2));
  source.requestCancellation();
  ASSERT_ERROR(std::move(first).get(), StorageClientCode::kRequestCanceled);
  EXPECT_TRUE(Access::queued(core, 1));
  EXPECT_FALSE(Access::accepts(core));
  EXPECT_EQ(next.wait_for(std::chrono::milliseconds(0)), std::future_status::timeout);
  EXPECT_EQ(output->data.bytes()[0], 17);
  *output = EcMountReadResult{};
  EXPECT_TRUE(next.get());
  EXPECT_TRUE(Access::queued(core, 0));
  ASSERT_ERROR(blockingWait(folly::coro::co_withCancellation(source.getToken(), Access::ringSlot(core))),
               StorageClientCode::kRequestCanceled);
  ASSERT_OK(blockingWait(Access::ringSlot(core)));
}

TEST(TestEcFileMount, RingTimeoutDoesNotStealOrLeakTheSlot) {
  using Access = EcFileMountTestAccess;
  using folly::coro::blockingWait;
  folly::test::TemporaryDirectory temporary;
  ASSERT_EQ(::chmod(temporary.path().c_str(), 0700), 0);
  auto state = EcFileMountState::open(
      {std::filesystem::path(temporary.path().string()) / "state", "cluster", true, 2, Uuid::zero()});
  ASSERT_OK(state);
  auto core = Access::local(*state);
  auto cleanup = folly::makeGuard([&] { (void)core->stop(); });
  auto output = blockingWait(Access::output(core));
  ASSERT_OK(output);
  folly::CPUThreadPoolExecutor executor(1);
  const auto start = std::chrono::steady_clock::now();
  auto first = Access::ringSlot(core).scheduleOn(&executor).start();
  EXPECT_TRUE(Access::queued(core, 1));
  ASSERT_ERROR(std::move(first).get(), StorageClientCode::kResourceBusy);
  EXPECT_GE(std::chrono::steady_clock::now() - start, std::chrono::seconds(2));
  EXPECT_TRUE(Access::queued(core, 0));
  EXPECT_FALSE(Access::accepts(core));
  *output = EcMountReadResult{};
  ASSERT_OK(blockingWait(Access::ringSlot(core)));
}

TEST(TestEcFileMount, ShutdownWakesMixedWaitersBeforeReclaimingThePayload) {
  using Access = EcFileMountTestAccess;
  using folly::coro::blockingWait;
  folly::test::TemporaryDirectory temporary;
  ASSERT_EQ(::chmod(temporary.path().c_str(), 0700), 0);
  auto state = EcFileMountState::open(
      {std::filesystem::path(temporary.path().string()) / "state", "cluster", true, 2, Uuid::zero()});
  ASSERT_OK(state);
  auto core = Access::local(*state);
  auto cleanup = folly::makeGuard([&] { (void)core->stop(); });
  auto output = blockingWait(Access::output(core));
  ASSERT_OK(output);
  folly::CPUThreadPoolExecutor executor(1);
  auto first = Access::ringSlot(core).scheduleOn(&executor).start();
  auto second = std::async(std::launch::async, Access::waitForSlot, core);
  auto third = Access::ringSlot(core).scheduleOn(&executor).start();
  EXPECT_TRUE(Access::queued(core, 3));
  ASSERT_OK(core->stop());
  EXPECT_TRUE(Access::queued(core, 0));
  ASSERT_ERROR(std::move(first).get(), StorageClientCode::kResourceBusy);
  EXPECT_FALSE(second.get());
  ASSERT_ERROR(std::move(third).get(), StorageClientCode::kResourceBusy);
  EXPECT_EQ(output->data.bytes()[0], 17);
  *output = EcMountReadResult{};
  ASSERT_ERROR(blockingWait(Access::ringSlot(core)), StorageClientCode::kResourceBusy);
  EXPECT_FALSE(Access::accepts(core));
}

TEST(TestEcFileMount, SynchronousWaitersRespectPayloadLifetimeAndQueueOrder) {
  using Access = EcFileMountTestAccess;
  folly::test::TemporaryDirectory temporary;
  ASSERT_EQ(::chmod(temporary.path().c_str(), 0700), 0);
  auto state = EcFileMountState::open(
      {std::filesystem::path(temporary.path().string()) / "state", "cluster", true, 2, Uuid::zero()});
  ASSERT_OK(state);
  auto core = Access::local(*state);
  auto cleanup = folly::makeGuard([&] { (void)core->stop(); });
  auto output = folly::coro::blockingWait(Access::output(core));
  ASSERT_OK(output);
  std::vector<unsigned> order;
  std::vector<std::future<bool>> waiting;
  for (unsigned i = 0; i < 8; ++i) {
    waiting.emplace_back(std::async(std::launch::async, [&, i] { return Access::recordOrder(core, i, order); }));
    ASSERT_TRUE(Access::queued(core, i + 1));
  }
  EXPECT_FALSE(Access::accepts(core));
  EXPECT_EQ(output->data.bytes()[0], 17);
  *output = EcMountReadResult{};
  for (auto &w : waiting) EXPECT_TRUE(w.get());
  EXPECT_EQ(order, (std::vector<unsigned>{0, 1, 2, 3, 4, 5, 6, 7}));
  EXPECT_TRUE(Access::accepts(core));
}
TEST(TestEcFileMount, ShutdownWakesAllWaitersWithoutReclaimingHeldOutput) {
  using Access = EcFileMountTestAccess;
  folly::test::TemporaryDirectory temporary;
  ASSERT_EQ(::chmod(temporary.path().c_str(), 0700), 0);
  auto state = EcFileMountState::open(
      {std::filesystem::path(temporary.path().string()) / "state", "cluster", true, 2, Uuid::zero()});
  ASSERT_OK(state);
  auto core = Access::local(*state);
  auto cleanup = folly::makeGuard([&] { (void)core->stop(); });
  auto output = folly::coro::blockingWait(Access::output(core));
  ASSERT_OK(output);
  auto first = std::async(std::launch::async, Access::waitForSlot, core);
  auto second = std::async(std::launch::async, Access::waitForSlot, core);
  ASSERT_TRUE(Access::queued(core, 2));
  ASSERT_OK(core->stop());
  EXPECT_EQ(first.wait_for(std::chrono::milliseconds(500)), std::future_status::ready);
  EXPECT_EQ(second.wait_for(std::chrono::milliseconds(500)), std::future_status::ready);
  EXPECT_FALSE(first.get());
  EXPECT_FALSE(second.get());
  EXPECT_EQ(output->data.bytes()[0], 17);
  *output = EcMountReadResult{};
  EXPECT_FALSE(Access::waitForSlot(core));
}
TEST(TestEcFileMount, TimeoutDoesNotStealTheSlotOrLeaveAWaiter) {
  using Access = EcFileMountTestAccess;
  folly::test::TemporaryDirectory temporary;
  ASSERT_EQ(::chmod(temporary.path().c_str(), 0700), 0);
  auto state = EcFileMountState::open(
      {std::filesystem::path(temporary.path().string()) / "state", "cluster", true, 2, Uuid::zero()});
  ASSERT_OK(state);
  auto core = Access::local(*state);
  auto cleanup = folly::makeGuard([&] { (void)core->stop(); });
  auto output = folly::coro::blockingWait(Access::output(core));
  ASSERT_OK(output);
  auto start = std::chrono::steady_clock::now();
  EXPECT_FALSE(Access::waitForSlot(core));
  EXPECT_GE(std::chrono::steady_clock::now() - start, std::chrono::seconds(2));
  EXPECT_TRUE(Access::queued(core, 0));
  EXPECT_FALSE(Access::accepts(core));
  *output = EcMountReadResult{};
  EXPECT_TRUE(Access::waitForSlot(core));
}
TEST(TestEcFileMount, StalledRingExecutorCannotKeepAnExpiredTurn) {
  using Access = EcFileMountTestAccess;
  using folly::coro::blockingWait;
  folly::test::TemporaryDirectory temporary;
  ASSERT_EQ(::chmod(temporary.path().c_str(), 0700), 0);
  auto state = EcFileMountState::open(
      {std::filesystem::path(temporary.path().string()) / "state", "cluster", true, 2, Uuid::zero()});
  ASSERT_OK(state);
  auto core = Access::local(*state);
  auto cleanup = folly::makeGuard([&] { (void)core->stop(); });
  for (bool cancel : {true, false}) {
    SCOPED_TRACE(cancel ? "cancel" : "deadline");
    auto output = blockingWait(Access::output(core));
    ASSERT_OK(output);
    folly::CancellationSource source;
    std::promise<void> parked, resume;
    auto gate = resume.get_future().share();
    folly::CPUThreadPoolExecutor executor(1);
    auto first = folly::coro::co_withCancellation(source.getToken(), Access::ringSlot(core))
                     .scheduleOn(&executor)
                     .start();
    EXPECT_TRUE(Access::queued(core, 1));
    executor.add([&] {
      parked.set_value();
      gate.wait();
    });
    auto unpark = folly::makeGuard([&] { resume.set_value(); });
    ASSERT_EQ(parked.get_future().wait_for(std::chrono::seconds(1)), std::future_status::ready);
    // Stagger two real two-second deadlines. The head must withdraw
    // without depending on its stalled executor to resume the coroutine.
    if (!cancel) std::this_thread::sleep_for(std::chrono::seconds(1));
    auto next = std::async(std::launch::async, Access::waitForSlot, core);
    EXPECT_TRUE(Access::queued(core, 2));
    *output = EcMountReadResult{};  // Signal the head before cancellation.
    if (cancel) source.requestCancellation();
    EXPECT_EQ(next.wait_for(std::chrono::seconds(3)), std::future_status::ready);
    EXPECT_TRUE(next.get());
    EXPECT_FALSE(first.isReady());
    EXPECT_TRUE(Access::queued(core, 0));
    EXPECT_TRUE(Access::accepts(core));
    resume.set_value();
    unpark.dismiss();
    ASSERT_ERROR(std::move(first).get(),
                 cancel ? StorageClientCode::kRequestCanceled : StorageClientCode::kResourceBusy);
    ASSERT_OK(blockingWait(Access::ringSlot(core)));
  }
}

TEST(TestEcFileMount, StopKeepsBorrowedRingWaitAliveThroughCancellation) {
  using Access = EcFileMountTestAccess;
  using folly::coro::blockingWait;
  folly::test::TemporaryDirectory temporary;
  ASSERT_EQ(::chmod(temporary.path().c_str(), 0700), 0);
  auto state = EcFileMountState::open(
      {std::filesystem::path(temporary.path().string()) / "state", "cluster", true, 2, Uuid::zero()});
  ASSERT_OK(state);
  auto core = Access::local(*state);
  auto cleanup = folly::makeGuard([&] { if (core) (void)core->stop(); });
  auto output = blockingWait(Access::output(core));
  ASSERT_OK(output);
  std::weak_ptr<EcFileMount> weak = core;
  folly::CancellationSource source;
  std::promise<void> parked, resume;
  auto gate = resume.get_future().share();
  {
    folly::CPUThreadPoolExecutor executor(1);
    auto first = folly::coro::co_withCancellation(source.getToken(), Access::borrowRingSlot(*core))
                     .scheduleOn(&executor)
                     .start();
    EXPECT_TRUE(Access::queued(core, 1));
    executor.add([&] {
      parked.set_value();
      gate.wait();
    });
    auto unpark = folly::makeGuard([&] { resume.set_value(); });
    ASSERT_EQ(parked.get_future().wait_for(std::chrono::seconds(1)), std::future_status::ready);
    ASSERT_OK(core->stop());
    EXPECT_EQ(output->data.bytes()[0], 17);
    *output = EcMountReadResult{};
    core.reset();
    EXPECT_FALSE(weak.expired());
    source.requestCancellation();
    EXPECT_FALSE(first.isReady());
    auto retained = weak.lock();
    ASSERT_TRUE(retained);
    EXPECT_TRUE(Access::queued(retained, 0));
    EXPECT_FALSE(Access::accepts(retained));
    retained.reset();
    resume.set_value();
    unpark.dismiss();
    ASSERT_ERROR(std::move(first).get(), StorageClientCode::kRequestCanceled);
  }
  EXPECT_TRUE(weak.expired());
}

TEST(TestEcFileMount, TerminalHistoryDoesNotConsumeActiveQuotaAndNamesNeverRepeat) {
  // Exercise real exclusive files/fsync/index updates, with synthetic terminal
  // observations. Actual Meta/TCP cleanup is covered by the mount acceptance.
  folly::test::TemporaryDirectory temporary;
  ASSERT_EQ(::chmod(temporary.path().c_str(), 0700), 0);
  const auto root = std::filesystem::path(temporary.path().string()) / "state";
  auto state = EcFileMountState::open({root, "cluster", true, 1, Uuid::zero(), uint64_t{32} << 20});
  ASSERT_OK(state);
  const auto ns = (*state)->clientNamespace();
  std::filesystem::path history;
  for (size_t session = 0; session < 3; ++session) {
    auto dir = (*state)->reserveSession("test-original");
    ASSERT_OK(dir);
    history = *dir;
    EXPECT_FALSE((*state)->reserveSession("test-original"));
    for (uint64_t n = 0; n < (session == 0 ? 70u : 1u); ++n) {
      auto op = EcFileMountTestAccess::reserve(**state, *dir, "write", uint64_t{32} << 20);
      ASSERT_OK(op);
      EXPECT_EQ(op->filename().string(), "write-" + std::to_string(n));
      EXPECT_FALSE(EcFileMountTestAccess::reserve(**state, *dir, "write", 1));
      EXPECT_FALSE(EcFileMountTestAccess::archiveSession(**state, *dir, "not-closed"));
      const auto proof = "local-test-terminal-" + std::to_string(n);
      ASSERT_OK(EcFileMountTestAccess::archiveOperation(**state, *dir, op->filename().string(), proof));
      ASSERT_EQ(EcFileMountTestAccess::inputBytes(**state), 0u);
      // Same identity may be observed again without double-decrement.
      ASSERT_OK(EcFileMountTestAccess::archiveOperation(**state, *dir, op->filename().string(), proof));
      EXPECT_FALSE(
          EcFileMountTestAccess::archiveOperation(**state, *dir, op->filename().string(), "conflicting-proof"));
      EXPECT_TRUE(std::filesystem::exists(*dir / ("terminal-write-" + std::to_string(n))));
    }
    ASSERT_OK(EcFileMountTestAccess::archiveSession(**state, *dir, "local-closed"));
    EXPECT_TRUE(std::filesystem::exists(*dir / "terminal-session"));
  }
  state->reset();
  state = EcFileMountState::open({root, "cluster", false, 1, ns, uint64_t{32} << 20});
  ASSERT_OK(state);
  auto active = (*state)->sessions();
  ASSERT_OK(active);
  EXPECT_TRUE(active->empty());
  EXPECT_TRUE(std::filesystem::exists(history / "terminal-write-0"));
  auto dir = (*state)->reserveSession("test-original");
  ASSERT_OK(dir);
  auto pending = EcFileMountTestAccess::reserve(**state, *dir, "write", uint64_t{32} << 20);
  ASSERT_OK(pending);
  state->reset();
  state = EcFileMountState::open({root, "cluster", false, 1, ns, uint64_t{32} << 20});
  ASSERT_OK(state);
  EXPECT_EQ(EcFileMountTestAccess::inputBytes(**state), uint64_t{32} << 20);
  EXPECT_FALSE(EcFileMountTestAccess::reserve(**state, *dir, "write", 1));
  auto unfinished = (*state)->operations(*dir);
  ASSERT_OK(unfinished);
  ASSERT_EQ(unfinished->size(), 1u);
  EXPECT_EQ(unfinished->front().name, pending->filename().string());
  EcFileMountTestAccess::failIndexSync(**state);
  EXPECT_FALSE(
      EcFileMountTestAccess::archiveOperation(**state, *dir, pending->filename().string(), "durable-before-index"));
  EXPECT_TRUE((*state)->poisoned());
  EXPECT_EQ(EcFileMountTestAccess::inputBytes(**state), uint64_t{32} << 20);
  EXPECT_FALSE(EcFileMountTestAccess::reserve(**state, *dir, "read"));
  EXPECT_TRUE(std::filesystem::exists(*dir / ("terminal-" + pending->filename().string())));
  state->reset();
  state = EcFileMountState::open({root, "cluster", false, 1, ns, uint64_t{32} << 20});
  ASSERT_OK(state);
  // Reopening syncs the actual index directory. This is ordinary reopen, not a
  // power-loss test; no in-process quota was released on the uncertain return.
  EXPECT_EQ(EcFileMountTestAccess::inputBytes(**state), 0u);
  auto later = EcFileMountTestAccess::reserve(**state, *dir, "read");
  ASSERT_OK(later);
  EXPECT_EQ(later->filename().string(), "read-1");
  ASSERT_OK(EcFileMountTestAccess::archiveOperation(**state, *dir, "read-1", "local-test-terminal"));
  auto staged = EcFileMountTestAccess::stageTruncate(**state, *dir);
  ASSERT_OK(staged);
  ASSERT_EQ(staged->filename().string(), "truncate-2");
  ASSERT_EQ(::mkdir(staged->c_str(), 0700), 0);
  state->reset();
  state = EcFileMountState::open({root, "cluster", false, 1, ns, uint64_t{32} << 20});
  ASSERT_OK(state);
  auto visible = (*state)->operations(*dir);
  ASSERT_OK(visible);
  EXPECT_TRUE(visible->empty());
  EXPECT_TRUE(std::filesystem::is_empty(*staged));
  auto fresh = EcFileMountTestAccess::reserve(**state, *dir, "truncate");
  ASSERT_OK(fresh);
  EXPECT_EQ(fresh->filename().string(), "truncate-3");
}
TEST(TestEcFileMount, OutputLeaseDefersTerminalIndexRemovalAndLegacyFormatIsRejected) {
  folly::test::TemporaryDirectory temporary;
  ASSERT_EQ(::chmod(temporary.path().c_str(), 0700), 0);
  const auto root = std::filesystem::path(temporary.path().string()) / "state";
  auto state = EcFileMountState::open({root, "cluster", true, 1, Uuid::zero()});
  ASSERT_OK(state);
  const auto ns = (*state)->clientNamespace();
  auto dir = (*state)->reserveSession("test-original");
  ASSERT_OK(dir);
  auto op = EcFileMountTestAccess::reserve(**state, *dir, "read");
  ASSERT_OK(op);
  auto core = EcFileMountTestAccess::local(*state);
  auto output = std::make_shared<int>(7);
  // No job is queued. The seam supplies only a synthetic already-T2 observation.
  EcFileMountTestAccess::pendingOutput(core, *dir, op->filename().string(), output);
  auto cleanup = folly::makeGuard([&] {
    EcFileMountTestAccess::clearSyntheticSessions(core);
    (void)core->stop();
  });
  ASSERT_OK(EcFileMountTestAccess::reap(core));
  auto held = (*state)->operations(*dir);
  ASSERT_OK(held);
  ASSERT_EQ(held->size(), 1u);
  EXPECT_FALSE(std::filesystem::exists(*dir / "terminal-read-0"));
  output.reset();
  ASSERT_OK(EcFileMountTestAccess::reap(core));
  auto released = (*state)->operations(*dir);
  ASSERT_OK(released);
  EXPECT_TRUE(released->empty());
  EXPECT_TRUE(std::filesystem::exists(*dir / "terminal-read-0"));
  EcFileMountTestAccess::clearSyntheticSessions(core);
  ASSERT_OK(core->stop());
  cleanup.dismiss();
  core.reset();
  state->reset();
  // A format-1 namespace must not be silently interpreted with active-only quotas.
  ASSERT_TRUE(std::filesystem::remove(root / "index-version"));
  auto old = EcFileMountState::open({root, "cluster", false, 1, ns});
  EXPECT_FALSE(old);
  EXPECT_TRUE(std::filesystem::exists(*dir / "terminal-read-0"));
}
}  // namespace hf3fs::fuse
