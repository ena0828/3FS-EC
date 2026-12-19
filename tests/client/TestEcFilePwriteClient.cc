#include <filesystem>
#include <folly/ScopeGuard.h>
#include <folly/experimental/TestUtil.h>
#include <fstream>
#include <functional>
#include <future>
#include <gtest/gtest.h>
#include <set>

#include "client/ec/EcFilePwriteClient.h"
#include "client/ec/detail/EcPwritePoll.h"
#include "client/storage/EcRmwProgress.h"
#include "client/storage/StorageClientInMem.h"
#include "fbs/meta/MockService.h"
#include "tests/FakeMgmtdClient.h"
#include "tests/GtestHelpers.h"

namespace hf3fs::client::ec {
namespace {
using namespace std::chrono_literals;
using PollClock = std::chrono::steady_clock;

TEST(TestEcFilePwritePoll, CompleteCoverageIsRequiredOnlyAfterAcceptedExecution) {
  using storage::client::validEcRmwProgress;
  storage::EcRmwStatus reply;
  for (auto blocks : {0u, 1u, storage::kEcRmwMaxPatchBlocks}) {
    for (unsigned state = 0; state < 256; ++state) {
      reply.state = uint8_t(state);
      reply.executionError = 0;
      reply.receivedBlocks = blocks;
      for (unsigned minimum = 0; minimum <= 5; ++minimum)
        EXPECT_EQ(validEcRmwProgress(reply, blocks, uint8_t(minimum)), minimum >= 1 && minimum <= state && state <= 4);
      reply.receivedBlocks = blocks + 1;
      EXPECT_FALSE(validEcRmwProgress(reply, blocks, 1));
      if (blocks) {
        reply.receivedBlocks = blocks - 1;
        EXPECT_EQ(validEcRmwProgress(reply, blocks, 1), state == 1);
      }
      reply.receivedBlocks = 0;
      reply.executionError = StorageClientCode::kResourceBusy;
      EXPECT_EQ(validEcRmwProgress(reply, blocks, 1), state == 4);
      reply.receivedBlocks = blocks + 1;
      EXPECT_FALSE(validEcRmwProgress(reply, blocks, 1));
    }
  }
  reply.state = 1;
  reply.executionError = 0;
  reply.receivedBlocks = 0;
  EXPECT_FALSE(validEcRmwProgress(reply, storage::kEcRmwMaxPatchBlocks + 1, 1));
}

TEST(TestEcFilePwritePoll, WaitRequiresAnOptedInRunningJobAndTimeForTheReply) {
  const auto now = PollClock::now();
  EcStripeControl control{now + 5s, {}};
  EXPECT_FALSE(detail::useEcRmwWait(control, 2, now));
  control.waitRmwCompletion = true;
  for (unsigned state = 0; state < 256; ++state)
    EXPECT_EQ(detail::useEcRmwWait(control, uint8_t(state), now), state == 2 || state == 3);
  CancellationSource source;
  control.cancellation = source.getToken();
  EXPECT_FALSE(detail::useEcRmwWait(control, 3, now));
  source.requestCancellation();
  EXPECT_FALSE(detail::useEcRmwWait(control, 3, now));
  control.cancellation = {};
  control.deadline = now + storage::kEcRmwObservationWindow + 20ms;
  EXPECT_FALSE(detail::useEcRmwWait(control, 3, now));
  control.deadline += 1ns;
  EXPECT_TRUE(detail::useEcRmwWait(control, 3, now));
  EXPECT_FALSE(detail::useEcRmwWait(control, 3, PollClock::time_point::max()));
}

TEST(TestEcFilePwritePoll, ReachesPollTimeUnlessDeadlineExpiresFirst) {
  CancellationSource source;
  for (const auto &token : {CancellationToken{}, source.getToken()}) {
    const auto nextPoll = PollClock::now() + 5ms;
    ASSERT_OK(detail::waitForEcPwritePoll({nextPoll + 5s, token}, nextPoll));
    EXPECT_GE(PollClock::now(), nextPoll);

    const auto deadline = PollClock::now() + 5ms;
    ASSERT_ERROR(detail::waitForEcPwritePoll({deadline, token}, deadline + 5s), StorageClientCode::kTimeout);
    EXPECT_LT(PollClock::now(), deadline + 5s);
  }
}

TEST(TestEcFilePwritePoll, CancellationWakesWaitingCallerBeforePollTime) {
  CancellationSource source;
  const auto nextPoll = PollClock::now() + 10s;
  const EcStripeControl control{nextPoll + 1s, source.getToken()};
  std::promise<void> started;
  auto waiting = std::async(std::launch::async, [&] {
    started.set_value();
    return detail::waitForEcPwritePoll(control, nextPoll);
  });
  started.get_future().wait();
  EXPECT_EQ(waiting.wait_for(20ms), std::future_status::timeout);
  source.requestCancellation();
  EXPECT_EQ(waiting.wait_for(2s), std::future_status::ready);
  ASSERT_ERROR(waiting.get(), StorageClientCode::kRequestCanceled);
  // A request already cancelled before wait registration must also return immediately.
  ASSERT_ERROR(detail::waitForEcPwritePoll(control, nextPoll), StorageClientCode::kRequestCanceled);
  EXPECT_LT(PollClock::now(), nextPoll);
}

struct State {
  meta::EcOwner owner;
  meta::EcObjectRef object{meta::InodeId(777), Uuid::random()};
  Uuid birth = Uuid::random();
  std::optional<meta::EcFileMutationRecord> parent;
  std::optional<EcPwriteRunRecord> run;
  size_t opens = 0, begins = 0, queries = 0, advances = 0;
  bool lostBegin = true, completeOnBegin = true, wrongOwner = false, queryMissing = false, t0AlreadyClosed = false;
  bool failCleanup = false;
  bool omitFencedQuery = false, omitCleanupChild = false;
  std::function<void()> beforeParentReply;
  std::set<Uuid> cleaned;
  std::vector<Uuid> beginIds, operations, queryIds;
};
class Service : public meta::MockMetaService {
 public:
  explicit Service(std::shared_ptr<State> state)
      : state_(std::move(state)) {}
  CoTryTask<meta::AuthRsp> authenticate(serde::CallContext &, const meta::AuthReq &r) override {
    auto u = r.user;
    u.token.clear();
    co_return meta::AuthRsp{u};
  }
  CoTryTask<meta::OpenEcFileSessionRsp> openEcFileSession(serde::CallContext &,
                                                          const meta::OpenEcFileSessionReq &r) override {
    ++state_->opens;
    meta::OpenEcFileSessionRsp rsp;
    rsp.object.object = state_->object;
    rsp.object.shardBytes = r.shardBytes;
    meta::EcManifestLayoutV1 descriptor;
    descriptor.incarnation = state_->object.incarnation;
    descriptor.shardBytes = r.shardBytes;
    meta::Layout layout;
    layout.chains = descriptor;
    rsp.inode = meta::Inode{state_->object.inode,
                            {meta::File{layout}, meta::Acl{r.user.uid, r.user.gid, meta::Permission(r.perm)}}};
    rsp.root.object = state_->object;
    rsp.root.birth = state_->birth;
    auto &i = rsp.session.intent;
    i.object = state_->object;
    i.birth = state_->birth;
    i.session = r.session;
    i.openRequest = r.uuid;
    i.owner = {r.user.uid, r.client.uuid};
    i.rights = r.rights;
    co_return rsp;
  }
  CoTryTask<meta::EcFilePwriteRsp> beginEcFilePwrite(serde::CallContext &,
                                                     const meta::BeginEcFilePwriteReq &r) override {
    ++state_->begins;
    state_->beginIds.push_back(r.uuid);
    state_->operations.push_back(r.operation);
    meta::EcFileMutationRecord p;
    p.intent.object = r.object;
    p.intent.owner = {r.user.uid, r.client.uuid};
    p.intent.session = r.session;
    p.intent.request = r.operation;
    p.intent.offset = r.offset;
    p.intent.length = r.length;
    p.intent.inputSha256 = r.inputSha256;
    p.epoch = 1;
    p.sessionSequence = 1;
    if (state_->completeOnBegin) {
      p.confirmedPrefix = r.length;
      p.state = meta::EcFileMutationState::ClosedLogical;
    }
    state_->parent = p;
    if (state_->lostBegin) co_return makeError(TransactionCode::kMaybeCommitted);
    meta::EcFilePwriteRsp rsp;
    rsp.progress.parent = p;
    co_return rsp;
  }
  meta::EcFilePwriteRsp observed(const Uuid &child) {
    meta::EcFilePwriteRsp rsp;
    if (state_->queryMissing) return rsp;
    rsp.progress.parent = state_->parent;
    if (rsp.progress.parent && state_->wrongOwner) rsp.progress.parent->intent.owner.uid = flat::Uid(999);
    if (!child.is_nil() && state_->run && state_->parent) {
      const auto &r = *state_->run;
      for (size_t n = 0; n < r.count; ++n)
        if (r.children[n].intent.child == child) {
          meta::EcFileChildProgress c;
          c.child = child;
          c.plan = r.children[n].intent.plan;
          const auto width = uint64_t(r.shardBytes) * 10;
          const auto start = r.children[n].intent.expectedPrefix;
          const auto end = n + 1 < r.count ? r.children[n + 1].intent.expectedPrefix : r.length;
          c.stripe = (r.offset + start) / width;
          c.patchOffset = (r.offset + start) % width;
          c.patchLength = end - start;
          c.targetLogicalLength = c.patchOffset + c.patchLength;
          c.state = state_->parent->confirmedPrefix >= end ? meta::EcFileChildState::Published
                                                           : meta::EcFileChildState::Planned;
          if (!state_->parent->fencedChild.is_nil() && start >= state_->parent->confirmedPrefix) {
            if (child != state_->parent->fencedChild) return rsp;
            c.state = meta::EcFileChildState::Fenced;
            // A zero source and a drained candidate do not prove allocation retirement.
            rsp.progress.child = c;
            rsp.progress.outputDrained = rsp.progress.sourceReleased = true;
            return rsp;
          }
          rsp.progress.child = c;
          rsp.progress.outputDrained = c.state == meta::EcFileChildState::Published;
          rsp.progress.sourceReleased = state_->cleaned.contains(child);
        }
    }
    return rsp;
  }
  CoTryTask<meta::EcFilePwriteRsp> queryEcFilePwrite(serde::CallContext &,
                                                     const meta::QueryEcFilePwriteReq &r) override {
    ++state_->queries;
    state_->queryIds.push_back(r.uuid);
    if (state_->run && (r.client.uuid != state_->run->owner.client || r.user.uid != state_->run->owner.uid ||
                        r.operation != state_->run->operation))
      co_return makeError(StatusCode::kTokenMismatch);
    if (state_->omitFencedQuery && state_->parent && r.child == state_->parent->fencedChild)
      co_return observed(Uuid::zero());
    if (r.child.is_nil() && state_->beforeParentReply) state_->beforeParentReply();
    co_return observed(r.child);
  }
  CoTryTask<meta::EcFilePwriteRsp> advanceEcFilePwrite(serde::CallContext &,
                                                       const meta::AdvanceEcFilePwriteReq &r) override {
    ++state_->advances;
    if (r.action == meta::EcFileAdvanceAction::SealPrefix && state_->parent &&
        state_->parent->state == meta::EcFileMutationState::ClosedLogical && r.uuid == state_->run->sealRequest)
      co_return observed(Uuid::zero());
    if (state_->t0AlreadyClosed && r.action == meta::EcFileAdvanceAction::Plan)
      co_return makeError(StatusCode::kTokenStale);
    if (state_->t0AlreadyClosed && r.action == meta::EcFileAdvanceAction::Publish) {
      for (size_t n = 0; n < state_->run->count; ++n)
        if (state_->run->children[n].intent.child == r.child) {
          if (r.uuid != state_->run->children[n].publish) co_return makeError(StatusCode::kTokenMismatch);
          state_->parent->confirmedPrefix =
              n + 1 < state_->run->count ? state_->run->children[n + 1].intent.expectedPrefix : state_->run->length;
          if (state_->parent->confirmedPrefix == state_->run->length)
            state_->parent->state = meta::EcFileMutationState::ClosedLogical;
          co_return observed(r.child);
        }
    }
    if (r.action != meta::EcFileAdvanceAction::CleanupChild) co_return makeError(MetaCode::kNoPermission);
    if (state_->failCleanup) co_return makeError(StatusCode::kIOError);
    for (size_t n = 0; n < state_->run->count; ++n) {
      const auto &c = state_->run->children[n];
      if (c.intent.child == r.child) {
        if (r.uuid != c.cleanup || r.outputRevocation != c.outputRevocation || r.sourceRevocation != c.sourceRevocation)
          co_return makeError(StatusCode::kTokenMismatch);
        state_->cleaned.insert(r.child);
        if (state_->omitCleanupChild) co_return observed(Uuid::zero());
        co_return observed(r.child);
      }
    }
    co_return makeError(StatusCode::kTokenMismatch);
  }

 private:
  std::shared_ptr<State> state_;
};
class TestEcFilePwriteClient : public ::testing::Test {
 protected:
  void SetUp() override {
    metaConfig_.set_network_type(net::Address::TCP);
    metaConfig_.retry_default().set_retry_init_wait(0_ms);
    state_ = std::make_shared<State>();
    state_->owner = {flat::Uid(123), Uuid::random()};
    mgmtd_ = hf3fs::tests::FakeMgmtdClient::create({}, 1, 0);
    storage_ = std::make_shared<storage::client::StorageClientInMem>(ClientId::random(), storageConfig_, *mgmtd_);
    rmw_ = std::make_shared<storage::client::EcRmwTransport>(netConfig_);  // No worker call in these recovery tests.
    connect();
    auto record =
        prepareEcPwriteSession(state_->owner, "test", true, "/file", {}, Uuid::zero(), 8, meta::kEcSessionWrite, 0200);
    ASSERT_OK(record);
    auto j = EcFilePwriteJournal::create(path("session"), *record);
    ASSERT_OK(j);
    session_ = std::move(*j);
    ASSERT_OK(client_->open(*session_, control()));
    inputPath_ = path("input");
    {
      std::ofstream out(inputPath_, std::ios::binary);
      out << std::string(100, 'x');
    }
    auto input = client_->readInput(inputPath_);
    ASSERT_OK(input);
    auto run = prepareEcPwrite(*session_, 7, inputPath_.string(), input->bytes());
    ASSERT_OK(run);
    state_->run = *run;
    auto opened = EcFilePwriteJournal::create(path("write"), *run);
    ASSERT_OK(opened);
    journal_ = std::move(*opened);
  }
  void TearDown() override {
    client_.reset();
    if (meta_) meta_->stop();
  }
  void connect() {
    client_.reset();
    if (meta_) meta_->stop();
    serde::ClientMockContext mock;
    mock.setService(std::make_unique<Service>(state_));
    meta_ = std::make_shared<meta::client::MetaClient>(ClientId(state_->owner.client),
                                                       metaConfig_,
                                                       std::make_unique<meta::client::MetaClient::StubFactory>(mock),
                                                       mgmtd_,
                                                       storage_,
                                                       false);
    auto c = EcFilePwriteClient::connect(meta_,
                                         rmw_,
                                         mgmtd_,
                                         {state_->owner.uid, flat::Gid(123), "token"},
                                         state_->owner.client);
    ASSERT_OK(c);
    client_ = std::move(*c);
  }
  EcStripeControl control() { return {std::chrono::steady_clock::now() + std::chrono::seconds(30), {}}; }
  void restoreFencedChild(bool legacyBit) {
    state_->completeOnBegin = false;
    auto first = write();
    ASSERT_TRUE(first.failure);
    ASSERT_EQ(first.failure->code(), TransactionCode::kMaybeCommitted);
    ASSERT_TRUE(state_->parent);
    state_->parent->state = meta::EcFileMutationState::ClosedLogical;
    state_->parent->fencedChild = state_->run->children[0].intent.child;
    auto progress = *journal_->latest();
    if (!legacyBit) {
      for (auto n = progress.sequence + 1; n < kEcPwriteMaxStates - 2; ++n) {
        progress.errorCode = progress.errorCode ? 0 : StatusCode::kIOError;
        ASSERT_OK(journal_->append(progress));
        ASSERT_EQ(journal_->latest()->sequence, n);
      }
    }
    progress.parent = state_->parent;
    progress.cleanedMask = legacyBit ? 1 : 0;
    progress.errorCode = StatusCode::kIOError;
    ASSERT_OK(journal_->append(progress));
    journal_.reset();
    auto resumed = EcFilePwriteJournal::resume(path("write"));
    ASSERT_OK(resumed);
    journal_ = std::move(*resumed);
  }
  std::filesystem::path path(const char *name) { return std::filesystem::path(temp_.path().string()) / name; }
  EcPwriteOutcome write() {
    auto input = client_->readInput(inputPath_);
    EXPECT_TRUE(bool(input));
    if (!input) {
      EcPwriteOutcome failed;
      failed.failure = std::move(input.error());
      return failed;
    }
    return client_->pwrite(*journal_, std::move(*input), control());
  }
  folly::test::TemporaryDirectory temp_;
  meta::client::MetaClient::Config metaConfig_;
  storage::client::StorageClient::Config storageConfig_;
  net::Client::Config netConfig_;
  std::shared_ptr<State> state_;
  std::shared_ptr<hf3fs::tests::FakeMgmtdClient> mgmtd_;
  std::shared_ptr<storage::client::StorageClientInMem> storage_;
  std::shared_ptr<storage::client::EcRmwTransport> rmw_;
  std::shared_ptr<meta::client::MetaClient> meta_;
  std::unique_ptr<EcFilePwriteClient> client_;
  std::unique_ptr<EcFilePwriteJournal> session_, journal_;
  std::filesystem::path inputPath_;
};
TEST_F(TestEcFilePwriteClient, UnknownBeginReopensSameIdentityAndObservesPublishedPrefix) {
  auto first = write();
  ASSERT_TRUE(first.failure);
  EXPECT_EQ(first.failure->code(), TransactionCode::kMaybeCommitted);
  ASSERT_EQ(state_->begins, 1u);
  ASSERT_TRUE(journal_->latest()->issued);
  const auto record = serde::serialize(journal_->record());
  journal_.reset();
  connect();
  auto reopen = EcFilePwriteJournal::resume(path("write"));
  ASSERT_OK(reopen);
  journal_ = std::move(*reopen);
  EXPECT_EQ(serde::serialize(journal_->record()), record);
  auto next = write();
  ASSERT_FALSE(next.failure);
  EXPECT_EQ(next.confirmedPrefix, 100u);
  EXPECT_TRUE(next.logicalComplete);
  EXPECT_TRUE(next.allCleanupComplete);
  EXPECT_EQ(state_->begins, 1u);
  EXPECT_EQ(state_->advances, 2u);  // No new Plan/Publish; only each original source debt.
  EXPECT_EQ(state_->beginIds.front(), journal_->record().beginRequest);
  EXPECT_EQ(state_->operations.front(), journal_->record().operation);
}
TEST_F(TestEcFilePwriteClient, BusyCallerCannotReportProgressFromAnotherCallsJournal) {
  state_->lostBegin = false;
  auto written = write();
  ASSERT_FALSE(written.failure);
  ASSERT_TRUE(written.allCleanupComplete);
  ASSERT_EQ(written.confirmedPrefix, 100u);

  std::promise<void> entered, release;
  auto waiting = entered.get_future();
  auto resume = release.get_future();
  state_->beforeParentReply = [&] {
    entered.set_value();
    resume.wait();
  };
  const auto queries = state_->queries;
  auto running = std::async(std::launch::async, [&] { return client_->query(*journal_, control()); });
  {
    auto unblock = folly::makeGuard([&] { release.set_value(); });
    ASSERT_EQ(waiting.wait_for(10s), std::future_status::ready);
    auto busy = client_->sealAndCleanup(*journal_, control());
    ASSERT_TRUE(busy.failure);
    EXPECT_EQ(busy.failure->code(), StorageClientCode::kResourceBusy);
    EXPECT_FALSE(busy.observed);
    EXPECT_FALSE(busy.logicalClosed);
    EXPECT_FALSE(busy.logicalComplete);
    EXPECT_FALSE(busy.allCleanupComplete);
    EXPECT_EQ(busy.confirmedPrefix, 0u);
    EXPECT_EQ(busy.revalidatedPrefix, 0u);
  }
  auto completed = running.get();
  state_->beforeParentReply = {};
  ASSERT_FALSE(completed.failure);
  EXPECT_TRUE(completed.observed);
  EXPECT_TRUE(completed.allCleanupComplete);
  EXPECT_EQ(completed.revalidatedPrefix, 100u);
  EXPECT_EQ(state_->queries, queries + 1 + journal_->record().count);
}
TEST_F(TestEcFilePwriteClient, LastSlotIsReservedForFencedCleanupAfterSealReplay) {
  ASSERT_NO_FATAL_FAILURE(restoreFencedChild(false));
  ASSERT_EQ(journal_->latest()->sequence, kEcPwriteMaxStates - 2);
  state_->failCleanup = true;
  auto failed = client_->sealAndCleanup(*journal_, control());
  ASSERT_TRUE(failed.failure);
  ASSERT_EQ(failed.failure->code(), StatusCode::kIOError);
  ASSERT_FALSE(failed.allCleanupComplete);
  ASSERT_EQ(journal_->latest()->sequence, kEcPwriteMaxStates - 2);
  state_->failCleanup = false;
  auto retried = client_->sealAndCleanup(*journal_, control());
  ASSERT_FALSE(retried.failure);
  ASSERT_TRUE(retried.logicalClosed);
  EXPECT_TRUE(retried.allCleanupComplete);
  EXPECT_EQ(retried.confirmedPrefix, 0u);
  EXPECT_EQ(journal_->latest()->sequence, kEcPwriteMaxStates - 1);
  EXPECT_EQ(journal_->latest()->errorCode, 0u);
  EXPECT_EQ(journal_->latest()->cleanedMask, 1u);
  EXPECT_TRUE(state_->cleaned.contains(state_->parent->fencedChild));
  EXPECT_EQ(state_->begins, 1u);
  EXPECT_EQ(state_->advances, 4u);
}
TEST_F(TestEcFilePwriteClient, LegacyCleanupBitCannotReplaceMissingFencedChild) {
  ASSERT_NO_FATAL_FAILURE(restoreFencedChild(true));
  state_->omitFencedQuery = true;
  auto missing = client_->sealAndCleanup(*journal_, control());
  EXPECT_FALSE(missing.allCleanupComplete);
  ASSERT_TRUE(missing.failure);
  EXPECT_EQ(missing.failure->code(), StatusCode::kDataCorruption);
  EXPECT_TRUE(state_->cleaned.empty());
  state_->omitFencedQuery = false;
  state_->omitCleanupChild = true;
  auto lost = client_->sealAndCleanup(*journal_, control());
  EXPECT_FALSE(lost.allCleanupComplete);
  ASSERT_TRUE(lost.failure);
  EXPECT_EQ(lost.failure->code(), StatusCode::kDataCorruption);
  state_->omitCleanupChild = false;
  auto complete = client_->sealAndCleanup(*journal_, control());
  ASSERT_FALSE(complete.failure);
  EXPECT_TRUE(complete.allCleanupComplete);
  EXPECT_TRUE(state_->cleaned.contains(state_->parent->fencedChild));
  EXPECT_EQ(state_->begins, 1u);
}
TEST_F(TestEcFilePwriteClient, ClosedParentCannotDiscardFencedChildDuringRecovery) {
  ASSERT_NO_FATAL_FAILURE(restoreFencedChild(true));
  const auto fenced = state_->parent->fencedChild;
  state_->parent->fencedChild = Uuid::zero();
  auto changed = client_->sealAndCleanup(*journal_, control());
  ASSERT_TRUE(changed.failure);
  EXPECT_EQ(changed.failure->code(), StatusCode::kDataCorruption);
  EXPECT_FALSE(changed.allCleanupComplete);
  EXPECT_EQ(state_->advances, 0u);
  EXPECT_EQ(journal_->latest()->parent->fencedChild, fenced);
  state_->parent->fencedChild = fenced;
  auto retried = client_->sealAndCleanup(*journal_, control());
  ASSERT_FALSE(retried.failure);
  EXPECT_TRUE(retried.allCleanupComplete);
  EXPECT_TRUE(state_->cleaned.contains(fenced));
}
TEST_F(TestEcFilePwriteClient, RepeatedCleanupErrorsLeaveRoomForBothChildReceipts) {
  auto first = write();
  ASSERT_TRUE(first.failure);
  ASSERT_EQ(first.failure->code(), TransactionCode::kMaybeCommitted);
  ASSERT_TRUE(journal_->latest()->issued);
  ASSERT_FALSE(journal_->latest()->parent);
  // Restore a valid old journal with a known parent, an outstanding
  // diagnostic and exactly two slots for the independent cleanup receipts.
  auto progress = *journal_->latest();
  for (auto n = progress.sequence + 1; n <= kEcPwriteMaxStates - 4; ++n) {
    progress.errorCode = progress.errorCode ? 0 : StatusCode::kIOError;
    ASSERT_OK(journal_->append(progress));
    ASSERT_EQ(journal_->latest()->sequence, n);
  }
  ASSERT_TRUE(state_->parent);
  progress.parent = state_->parent;
  progress.errorCode = StatusCode::kIOError;
  ASSERT_OK(journal_->append(progress));
  state_->failCleanup = true;
  for (int attempt = 0; attempt < 8; ++attempt) {
    auto observed = client_->hasWriteParent(*journal_, control());
    ASSERT_OK(observed);
    ASSERT_TRUE(*observed);
    auto retry = write();
    ASSERT_TRUE(retry.failure);
    ASSERT_EQ(retry.failure->code(), StatusCode::kIOError);
    ASSERT_FALSE(retry.allCleanupComplete);
    ASSERT_EQ(journal_->latest()->errorCode, StatusCode::kIOError);
    ASSERT_EQ(journal_->latest()->cleanedMask, 0u);
    ASSERT_EQ(journal_->latest()->sequence, kEcPwriteMaxStates - 3);
  }
  journal_.reset();
  auto resumed = EcFilePwriteJournal::resume(path("write"));
  ASSERT_OK(resumed);
  journal_ = std::move(*resumed);
  state_->failCleanup = false;
  auto completed = write();
  ASSERT_FALSE(completed.failure);
  ASSERT_TRUE(completed.allCleanupComplete);
  ASSERT_EQ(journal_->latest()->cleanedMask, 3u);
  EXPECT_EQ(journal_->latest()->errorCode, 0u);
  ASSERT_EQ(journal_->latest()->sequence, kEcPwriteMaxStates - 1);
  EXPECT_EQ(state_->begins, 1u);
  EXPECT_EQ(state_->advances, 10u);
  EXPECT_EQ(state_->cleaned.size(), 2u);
  auto duplicate = client_->query(*journal_, control());
  ASSERT_FALSE(duplicate.failure);
  EXPECT_TRUE(duplicate.allCleanupComplete);
  auto changed = *journal_->latest();
  changed.errorCode = StatusCode::kIOError;
  EXPECT_FALSE(journal_->append(changed));
}
TEST_F(TestEcFilePwriteClient, MissingObservationNeverCreatesAnotherIdentityOrBeginsFromQuery) {
  auto first = write();
  ASSERT_TRUE(first.failure);
  state_->queryMissing = true;
  const auto record = serde::serialize(journal_->record());
  auto query = client_->query(*journal_, control());
  ASSERT_TRUE(query.failure);
  EXPECT_EQ(state_->begins, 1u);
  EXPECT_EQ(state_->advances, 0u);
  EXPECT_TRUE(journal_->latest()->issued);
  EXPECT_EQ(serde::serialize(journal_->record()), record);
}
TEST_F(TestEcFilePwriteClient, WrongOwnerAndChangedInputCannotAdvanceMutation) {
  auto first = write();
  ASSERT_TRUE(first.failure);
  state_->wrongOwner = true;
  auto query = client_->query(*journal_, control());
  ASSERT_TRUE(query.failure);
  EXPECT_EQ(state_->advances, 0u);
  state_->wrongOwner = false;
  const auto queries = state_->queries;
  auto foreign = journal_->record();
  foreign.owner.uid = flat::Uid(998);
  auto foreignJournal = EcFilePwriteJournal::create(path("foreign"), foreign);
  ASSERT_OK(foreignJournal);
  auto rejected = client_->query(**foreignJournal, control());
  ASSERT_TRUE(rejected.failure);
  EXPECT_EQ(state_->queries, queries);
  {
    std::ofstream out(inputPath_, std::ios::binary | std::ios::trunc);
    out << std::string(100, 'y');
  }
  auto next = write();
  ASSERT_TRUE(next.failure);
  EXPECT_EQ(next.failure->code(), StatusCode::kTokenMismatch);
  EXPECT_EQ(state_->queries, queries);
  EXPECT_EQ(state_->begins, 1u);
}
TEST_F(TestEcFilePwriteClient, PublishT0RejectionResumesOriginalPublicationWithoutWorkerReupload) {
  state_->lostBegin = false;
  state_->completeOnBegin = false;
  state_->t0AlreadyClosed = true;
  const auto record = serde::serialize(journal_->record());
  auto result = write();
  ASSERT_FALSE(result.failure);
  EXPECT_TRUE(result.logicalComplete);
  EXPECT_TRUE(result.allCleanupComplete);
  EXPECT_EQ(result.confirmedPrefix, 100u);
  EXPECT_EQ(state_->begins, 1u);
  EXPECT_EQ(state_->advances, 6u);
  EXPECT_EQ(serde::serialize(journal_->record()), record);
}
TEST_F(TestEcFilePwriteClient, FixedUnalignedChildrenCodecAndExclusiveJournal) {
  const auto &r = journal_->record();
  ASSERT_EQ(r.count, 2);
  EXPECT_EQ(r.children[0].intent.expectedPrefix, 0u);
  EXPECT_EQ(r.children[1].intent.expectedPrefix, 73u);
  auto encoded = encodeEcPwriteRunRecord(r);
  ASSERT_OK(encoded);
  auto decoded = decodeEcPwriteRunRecord(*encoded);
  ASSERT_OK(decoded);
  EXPECT_TRUE(serde::serialize(*decoded) == serde::serialize(r));
  auto duplicate = EcFilePwriteJournal::create(path("write"), r);
  EXPECT_FALSE(duplicate);
  auto locked = EcFilePwriteJournal::resume(path("write"));
  EXPECT_FALSE(locked);
  auto overflow = prepareEcPwrite(*session_, UINT64_MAX, inputPath_.string(), std::span<const uint8_t>{});
  EXPECT_FALSE(overflow);
  auto bad = r;
  bad.children[1].intent.plan = bad.children[0].intent.plan;
  EXPECT_FALSE(bad.validate());
}
}  // namespace
}  // namespace hf3fs::client::ec
