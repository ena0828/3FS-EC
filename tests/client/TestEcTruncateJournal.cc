#include <filesystem>
#include <folly/experimental/TestUtil.h>
#include <gtest/gtest.h>

#include "client/ec/EcTruncateJournal.h"
#include "tests/GtestHelpers.h"

namespace hf3fs::client::ec {
class TestEcTruncateJournal : public ::testing::Test {
 protected:
  void SetUp() override {
    session.intent.object = {meta::InodeId(777), Uuid::random()};
    session.intent.birth = Uuid::random();
    session.intent.owner = {flat::Uid(1000), Uuid::random()};
    session.intent.session = Uuid::random();
    session.intent.openRequest = Uuid::random();
    session.intent.rights = meta::kEcSessionWrite;
    root.object = session.intent.object;
    root.birth = session.intent.birth;
    root.root = Uuid::random();
    root.epoch = 4;
    root.sequence = 7;
    root.visibleLength = 999;
  }
  void startPending() {
    auto made = prepareEcFileTruncate(session, root, "truncate-test", 33);
    ASSERT_OK(made);
    path_ = std::filesystem::path(temp_.path().string()) / "truncate";
    auto created = EcTruncateJournal::create(path_, *made);
    ASSERT_OK(created);
    journal_ = std::move(*created);
    state_.beginIssued = true;
    auto &progress = state_.progress.emplace();
    progress.intent = made->intent;
    auto &tail = progress.observed.emplace();
    tail.birth = root.birth;
    tail.fencedRoot = root;
    ++tail.fencedRoot.epoch;
    ++tail.fencedRoot.sequence;
    tail.tailRequired = true;
    tail.state = meta::EcFileTruncateState::Planned;
  }

  void save(uint64_t count) {
    ASSERT_OK(journal_->append(state_));
    ASSERT_TRUE(journal_->latest());
    ASSERT_EQ(journal_->latest()->sequence + 1, count);
    ASSERT_EQ(journal_->remainingStates(), 4096u - count);
    auto expected = state_;
    expected.sequence = count - 1;
    EXPECT_EQ(serde::serialize(*journal_->latest()), serde::serialize(expected));
  }

  void reopen() {
    journal_.reset();
    auto resumed = EcTruncateJournal::resume(path_);
    ASSERT_OK(resumed);
    journal_ = std::move(*resumed);
  }

  meta::EcFileSessionRecord session;
  meta::EcTreeRoot root;
  folly::test::TemporaryDirectory temp_;
  std::filesystem::path path_;
  std::unique_ptr<EcTruncateJournal> journal_;
  EcTruncateJournalState state_;
};

TEST_F(TestEcTruncateJournal, FixedCasAndTerminalProgressSurviveExclusiveResume) {
  auto made = prepareEcFileTruncate(session, root, "truncate-test", 33);
  ASSERT_OK(made);
  auto denied = session;
  denied.intent.rights = meta::kEcSessionRead;
  ASSERT_ERROR(prepareEcFileTruncate(denied, root, "truncate-test", 33), MetaCode::kNoPermission);
  auto bytes = encodeEcTruncateRun(*made);
  ASSERT_OK(bytes);
  auto parsed = decodeEcTruncateRun(*bytes);
  ASSERT_OK(parsed);
  EXPECT_EQ(serde::serialize(*made), serde::serialize(*parsed));
  EXPECT_FALSE(decodeEcTruncateRun(*bytes + "extra"));
  folly::test::TemporaryDirectory temp;
  const auto path = std::filesystem::path(temp.path().string()) / "truncate";
  auto created = EcTruncateJournal::create(path, *made);
  ASSERT_OK(created);
  auto j = std::move(*created);
  EXPECT_EQ(j->remainingStates(), 4096u);
  EXPECT_FALSE(EcTruncateJournal::resume(path));
  EcTruncateJournalState s;
  s.beginIssued = true;
  meta::EcFileTruncateProgress progress;
  progress.intent = made->intent;
  progress.observed.emplace();
  auto &o = *progress.observed;
  o.birth = root.birth;
  o.fencedRoot = root;
  ++o.fencedRoot.epoch;
  ++o.fencedRoot.sequence;
  o.tailRequired = true;
  s.progress = progress;
  ASSERT_OK(j->append(s));
  EXPECT_EQ(j->remainingStates(), 4095u);
  auto bad = s;
  bad.progress->intent.expectedSequence++;
  EXPECT_FALSE(j->append(bad));
  EXPECT_EQ(j->remainingStates(), 4095u);
  o.state = meta::EcFileTruncateState::Published;
  o.publishedRoot = o.fencedRoot;
  ++o.publishedRoot->sequence;
  o.publishedRoot->root = made->intent.nodeIds[15];
  o.publishedRoot->visibleLength = 33;
  o.outputDrained = true;
  s.progress = progress;
  s.advanceIssued = true;
  ASSERT_OK(j->append(s));
  auto missing = s;
  missing.progress->observed.reset();
  EXPECT_FALSE(j->append(missing));
  auto changed = s;
  changed.progress->observed->state = meta::EcFileTruncateState::Aborted;
  changed.progress->observed->publishedRoot.reset();
  EXPECT_FALSE(j->append(changed));
  s.closeIssued = true;
  s.progress->observed->sourceReleased = true;
  ASSERT_OK(j->append(s));
  j.reset();
  auto resumed = EcTruncateJournal::resume(path);
  ASSERT_OK(resumed);
  EXPECT_EQ((*resumed)->remainingStates(), 4093u);
  EXPECT_EQ(serde::serialize((*resumed)->record()), serde::serialize(*made));
  ASSERT_TRUE((*resumed)->latest()->progress->observed);
  EXPECT_TRUE((*resumed)->latest()->progress->observed->outputDrained);
  EXPECT_TRUE((*resumed)->latest()->progress->observed->sourceReleased);
}

TEST_F(TestEcTruncateJournal, PendingOnlyWithinTheSameDurableAttempt) {
  ASSERT_NO_FATAL_FAILURE(startPending());
  ASSERT_NO_FATAL_FAILURE(save(1));
  ASSERT_NO_FATAL_FAILURE(save(2));  // No Advance issued.
  state_.advanceIssued = true;
  ASSERT_NO_FATAL_FAILURE(save(3));  // Before first Advance.
  ASSERT_NO_FATAL_FAILURE(save(3));  // Unchanged Planned reply.
  state_.localComplete = true;
  ASSERT_NO_FATAL_FAILURE(save(4));
  ++state_.attempt;
  state_.localComplete = false;
  ASSERT_NO_FATAL_FAILURE(save(5));  // New attempt must survive a crash.
  ASSERT_NO_FATAL_FAILURE(save(5));  // Query.
  ASSERT_NO_FATAL_FAILURE(save(5));  // Before repeated Advance.
  ASSERT_NO_FATAL_FAILURE(save(5));  // Reply.

  journal_.reset();
  auto inspected = EcTruncateJournal::inspectExisting(path_);
  ASSERT_OK(inspected);
  ASSERT_ERROR((*inspected)->append(state_), StatusCode::kInvalidArg);
  inspected->reset();
  ASSERT_NO_FATAL_FAILURE(reopen());
  ASSERT_NO_FATAL_FAILURE(save(5));
  auto bad = state_;
  ++bad.progress->intent.expectedSequence;
  EXPECT_FALSE(journal_->append(bad));

  auto old = state_;
  state_.progress->observed->outputDrained = true;
  ASSERT_NO_FATAL_FAILURE(save(6));
  ASSERT_NO_FATAL_FAILURE(save(6));
  EXPECT_FALSE(journal_->append(old));  // A known drain may not disappear.
  state_.localComplete = true;
  state_.errorCode = StorageCode::kEcSealOutcomeUnknown;
  ASSERT_NO_FATAL_FAILURE(save(7));
  ASSERT_NO_FATAL_FAILURE(reopen());
  ASSERT_TRUE(journal_->latest());
  EXPECT_EQ(journal_->latest()->errorCode, StorageCode::kEcSealOutcomeUnknown);
  EXPECT_TRUE(journal_->latest()->localComplete);
  EXPECT_EQ(journal_->latest()->sequence, 6u);
}

TEST_F(TestEcTruncateJournal, FailedPublishPoisonsEvenAnIdenticalPendingAppend) {
  ASSERT_NO_FATAL_FAILURE(startPending());
  state_.advanceIssued = true;
  ASSERT_NO_FATAL_FAILURE(save(1));
  const auto collision = path_ / "state-00000000000000000001.data";
  ASSERT_TRUE(std::filesystem::create_directory(collision));
  auto changed = state_;
  changed.progress->observed->outputDrained = true;
  ASSERT_ERROR(journal_->append(changed), StatusCode::kIOError);
  ASSERT_TRUE(journal_->poisoned());
  ASSERT_ERROR(journal_->append(state_), StatusCode::kIOError);
  journal_.reset();
  ASSERT_TRUE(std::filesystem::remove(collision));
  ASSERT_NO_FATAL_FAILURE(reopen());
  ASSERT_NO_FATAL_FAILURE(save(1));
  state_ = changed;
  ASSERT_NO_FATAL_FAILURE(save(2));
}

TEST_F(TestEcTruncateJournal, ExitAndCloseObservationsRemainDurable) {
  ASSERT_NO_FATAL_FAILURE(startPending());
  state_.advanceIssued = true;
  ASSERT_NO_FATAL_FAILURE(save(1));
  state_.closeIssued = true;
  ASSERT_NO_FATAL_FAILURE(save(2));
  ASSERT_NO_FATAL_FAILURE(save(3));
  auto &tail = *state_.progress->observed;
  tail.state = meta::EcFileTruncateState::Aborted;
  tail.outputDrained = true;
  tail.sourceReleased = true;
  ASSERT_NO_FATAL_FAILURE(save(4));
  state_.localComplete = true;
  ASSERT_NO_FATAL_FAILURE(save(5));
  ASSERT_NO_FATAL_FAILURE(reopen());
  ASSERT_TRUE(journal_->latest() && journal_->latest()->progress && journal_->latest()->progress->observed);
  EXPECT_EQ(journal_->latest()->progress->observed->state, meta::EcFileTruncateState::Aborted);
  EXPECT_TRUE(journal_->latest()->progress->observed->outputDrained);
  EXPECT_TRUE(journal_->latest()->progress->observed->sourceReleased);
  EXPECT_TRUE(journal_->latest()->localComplete);
  EXPECT_EQ(journal_->latest()->sequence, 4u);
}

TEST_F(TestEcTruncateJournal, ReuseDoesNotGrantMoreObservationsToTheLiveHandle) {
  ASSERT_NO_FATAL_FAILURE(startPending());
  state_.advanceIssued = true;
  ASSERT_NO_FATAL_FAILURE(save(1));
  ASSERT_EQ(journal_->remainingObservationBudget(), 4095u);
  for (uint64_t n = 1; n < 4096; ++n) {
    ASSERT_OK(journal_->append(state_));
    ASSERT_EQ(journal_->remainingObservationBudget(), 4095u - n);
    ASSERT_EQ(journal_->remainingStates(), 4095u);
  }
  ASSERT_ERROR(journal_->append(state_), StatusCode::kInvalidArg);
  state_.localComplete = true;
  ASSERT_ERROR(journal_->append(state_), StatusCode::kInvalidArg);
  EXPECT_EQ(journal_->remainingObservationBudget(), 0u);
  EXPECT_EQ(journal_->remainingStates(), 4095u);
  EXPECT_FALSE(journal_->poisoned());

  journal_.reset();
  auto retired = EcTruncateJournal::resumeRetirement(path_);
  ASSERT_OK(retired);
  journal_ = std::move(*retired);
  ASSERT_TRUE(journal_->retiring());
  ASSERT_EQ(journal_->remainingStates(), 4095u);
  ASSERT_EQ(journal_->remainingObservationBudget(), 4095u);
  state_.localComplete = false;
  ASSERT_NO_FATAL_FAILURE(save(1));  // Retirement already reused identical states.
  ASSERT_EQ(journal_->remainingObservationBudget(), 4095u);
  state_.closeIssued = true;
  ASSERT_NO_FATAL_FAILURE(save(2));
  ASSERT_EQ(journal_->remainingObservationBudget(), 4094u);
}
}  // namespace hf3fs::client::ec
