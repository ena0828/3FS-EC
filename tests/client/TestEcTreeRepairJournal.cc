#include <algorithm>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <initializer_list>
#include <sys/resource.h>
#include <folly/ScopeGuard.h>
#include <folly/experimental/TestUtil.h>
#include <gtest/gtest.h>

#include "client/ec/EcTreeRepairJournal.h"
#include "tests/GtestHelpers.h"
#include "tests/client/EcLegacyRepairJournalFixture.h"
namespace hf3fs::client::ec {
namespace {
// Frozen 2119 v1 field order. Deliberately independent of the production mode
// enum and struct declarations; adding fields to those must not alter old bytes.
struct LegacyRepairIntentV1 {
  SERDE_STRUCT_FIELD(version, uint16_t{1});
  SERDE_STRUCT_FIELD(object, meta::EcObjectRef{});
  SERDE_STRUCT_FIELD(owner, meta::EcOwner{});
  SERDE_STRUCT_FIELD(session, Uuid::zero());
  SERDE_STRUCT_FIELD(request, Uuid::zero());
  SERDE_STRUCT_FIELD(operation, Uuid::zero());
  SERDE_STRUCT_FIELD(child, Uuid::zero());
  SERDE_STRUCT_FIELD(sourcePin, Uuid::zero());
  SERDE_STRUCT_FIELD(expectedRoot, Uuid::zero());
  SERDE_STRUCT_FIELD(expectedSequence, uint64_t{});
  SERDE_STRUCT_FIELD(expectedEpoch, uint64_t{});
  SERDE_STRUCT_FIELD(stripe, uint64_t{});
  SERDE_STRUCT_FIELD(replacementMask, uint16_t{});
  SERDE_STRUCT_FIELD(mode, uint8_t{1});
  SERDE_STRUCT_FIELD(selection, meta::EcV2RepairSelection{});
  SERDE_STRUCT_FIELD(nodeIds, (std::array<Uuid, 16>{}));
};
struct LegacyRepairRecordV1 {
  SERDE_STRUCT_FIELD(version, uint16_t{1});
  SERDE_STRUCT_FIELD(intent, LegacyRepairIntentV1{});
  SERDE_STRUCT_FIELD(state, uint8_t{1});
  SERDE_STRUCT_FIELD(child, meta::EcFileChildRecord{});
};
struct LegacyRepairRunV1 {
  SERDE_STRUCT_FIELD(version, uint16_t{1});
  SERDE_STRUCT_FIELD(cluster, std::string{});
  SERDE_STRUCT_FIELD(birth, Uuid::zero());
  SERDE_STRUCT_FIELD(intent, LegacyRepairIntentV1{});
  SERDE_STRUCT_FIELD(queryRequest, Uuid::zero());
  SERDE_STRUCT_FIELD(prepareRequest, Uuid::zero());
  SERDE_STRUCT_FIELD(publishRequest, Uuid::zero());
  SERDE_STRUCT_FIELD(closeRequest, Uuid::zero());
  SERDE_STRUCT_FIELD(outputRevocation, Uuid::zero());
  SERDE_STRUCT_FIELD(sourceRevocation, Uuid::zero());
};
LegacyRepairIntentV1 legacyIntent(const meta::EcFileRepairIntent &i) {
  LegacyRepairIntentV1 old;
  old.version = i.version;
  old.object = i.object;
  old.owner = i.owner;
  old.session = i.session;
  old.request = i.request;
  old.operation = i.operation;
  old.child = i.child;
  old.sourcePin = i.sourcePin;
  old.expectedRoot = i.expectedRoot;
  old.expectedSequence = i.expectedSequence;
  old.expectedEpoch = i.expectedEpoch;
  old.stripe = i.stripe;
  old.replacementMask = i.replacementMask;
  old.mode = static_cast<uint8_t>(i.mode);
  old.selection = i.selection;
  old.nodeIds = i.nodeIds;
  return old;
}

Result<EcTreeRepairRun> initialRun() {
  meta::EcFileSessionRecord s;
  s.intent.object = {meta::InodeId(715), Uuid::random()};
  s.intent.birth = Uuid::random();
  s.intent.owner = {flat::Uid(701), Uuid::random()};
  s.intent.session = Uuid::random();
  s.intent.rights = 3;
  meta::EcTreeRoot root;
  root.object = s.intent.object;
  root.birth = s.intent.birth;
  root.root = Uuid::random();
  return prepareEcTreeRepair(s, root, "creation", 0, 3, meta::EcFileRepairMode::ClientPipeline,
                             {2, 3, 4, 5, 6, 7, 8, 9, 10, 11});
}

// Run with private process limits. Return through this function so the
// temporary directory is reclaimed before the death-test child exits.
int failInitialWrite(const EcTreeRepairRun &run) {
  folly::test::TemporaryDirectory temp;
  const auto path = std::filesystem::path(temp.path().string()) / "repair";
  struct rlimit saved {};
  if (::getrlimit(RLIMIT_FSIZE, &saved) || std::signal(SIGXFSZ, SIG_IGN) == SIG_ERR) return 10;
  auto limited = saved;
  limited.rlim_cur = 0;
  if (::setrlimit(RLIMIT_FSIZE, &limited)) return 11;
  auto first = EcTreeRepairJournal::create(path, run);
  if (::setrlimit(RLIMIT_FSIZE, &saved)) return 12;
  if (first || first.error().code() != StatusCode::kIOError) return 13;
  if (std::filesystem::exists(path)) return 14;
  auto retry = EcTreeRepairJournal::create(path, run);
  if (!retry) return 15;
  retry->reset();
  auto opened = EcTreeRepairJournal::resume(path);
  if (!opened || (*opened)->latest() || serde::serialize((*opened)->record()) != serde::serialize(run)) return 16;
  return 0;
}
}  // namespace

TEST(TestEcTreeRepairJournal, FailedInitialWriteDoesNotOccupyTheReservedPath) {
  auto run = initialRun();
  ASSERT_OK(run);
  const auto priorStyle = ::testing::GTEST_FLAG(death_test_style);
  ::testing::GTEST_FLAG(death_test_style) = "threadsafe";
  SCOPE_EXIT { ::testing::GTEST_FLAG(death_test_style) = priorStyle; };
  ASSERT_EXIT(std::_Exit(failInitialWrite(*run)), ::testing::ExitedWithCode(0), "");
}

TEST(TestEcTreeRepairJournal, NeverReplacesAnExistingDirectoryOrAnUnlockedRecord) {
  auto first = initialRun();
  auto second = initialRun();
  ASSERT_OK(first);
  ASSERT_OK(second);
  ASSERT_NE(first->intent.operation, second->intent.operation);
  folly::test::TemporaryDirectory temp;
  const auto parent = std::filesystem::path(temp.path().string());
  ASSERT_TRUE(std::filesystem::create_directory(parent / "empty"));
  EXPECT_FALSE(EcTreeRepairJournal::create(parent / "empty", *first));
  EXPECT_TRUE(std::filesystem::is_empty(parent / "empty"));
  auto created = EcTreeRepairJournal::create(parent / "chosen", *first);
  ASSERT_OK(created);
  created->reset();
  EXPECT_FALSE(EcTreeRepairJournal::create(parent / "chosen", *second));
  auto reopened = EcTreeRepairJournal::resume(parent / "chosen");
  ASSERT_OK(reopened);
  EXPECT_EQ(serde::serialize((*reopened)->record()), serde::serialize(*first));
}

TEST(TestEcTreeRepairJournal, UnpublishedDirectoryCannotBecomeAnExplicitRun) {
  auto run = initialRun();
  ASSERT_OK(run);
  folly::test::TemporaryDirectory temp;
  const auto parent = std::filesystem::path(temp.path().string());
  // Reproduce the directory contents after record sync but before the exclusive rename.
  const auto chosen = parent / "chosen";
  auto made = EcTreeRepairJournal::create(chosen, *run);
  ASSERT_OK(made);
  made->reset();
  const auto pending = parent / fmt::format(".pending-repair-{}", Uuid::random().toHexString());
  std::filesystem::rename(chosen, pending);
  ASSERT_ERROR(EcTreeRepairJournal::resume(pending), StatusCode::kInvalidArg);
  ASSERT_ERROR(EcTreeRepairJournal::inspectExisting(pending), StatusCode::kInvalidArg);
  ASSERT_ERROR(EcTreeRepairJournal::resume(pending.native() + '\0' + "extra"), StatusCode::kInvalidArg);
  ASSERT_TRUE(std::filesystem::remove(pending / ".lock"));
  ASSERT_ERROR(EcTreeRepairJournal::resume(pending), StatusCode::kInvalidArg);
  ASSERT_FALSE(std::filesystem::exists(pending / ".lock"));

  auto retry = initialRun();
  ASSERT_OK(retry);
  auto published = EcTreeRepairJournal::create(chosen, *retry);
  ASSERT_OK(published);
  published->reset();
  auto resumed = EcTreeRepairJournal::resume(chosen);
  ASSERT_OK(resumed);
  EXPECT_EQ(serde::serialize((*resumed)->record()), serde::serialize(*retry));
  EXPECT_TRUE(std::filesystem::is_regular_file(pending / "record.data"));
}

TEST(TestEcTreeRepairJournal, OnlyCanonicalRandomUuidStagingNamesAreReserved) {
  auto run = initialRun();
  ASSERT_OK(run);
  folly::test::TemporaryDirectory temp;
  const auto parent = std::filesystem::path(temp.path().string());
  for (char variant : std::string_view("89ab")) {
    const auto path = parent / fmt::format(".pending-repair-12345678-1234-4abc-{}def-123456789abc", variant);
    ASSERT_ERROR(EcTreeRepairJournal::create(path, *run), StatusCode::kInvalidArg);
  }
  ASSERT_TRUE(std::filesystem::is_empty(parent));
  for (const auto *name : {".pending-repair-debug",
                           ".pending-repair-12345678-1234-4ABC-8def-123456789abc",
                           ".pending-repair-12345678-1234-3abc-8def-123456789abc",
                           ".pending-repair-12345678-1234-4abc-7def-123456789abc",
                           ".pending-repair-12345678-1234-4abc-cdef-123456789abc",
                           ".pending-repair-1234567812344abc8def123456789abc",
                           ".pending-repair-12345678-1234-4abc-8def-123456789abc.old",
                           "other\\.pending-repair-12345678-1234-4abc-8def-123456789abc"}) {
    SCOPED_TRACE(name);
    const auto path = parent / name;
    auto made = EcTreeRepairJournal::create(path, *run);
    ASSERT_OK(made);
    made->reset();
    ASSERT_OK(EcTreeRepairJournal::inspectExisting(path));
    auto resumed = EcTreeRepairJournal::resume(path);
    ASSERT_OK(resumed);
    EXPECT_EQ(serde::serialize((*resumed)->record()), serde::serialize(*run));
  }
}

TEST(TestEcTreeRepairJournal, LegacyIntentRecordAndJournalBytesRemainCompatible) {
  meta::EcFileSessionRecord session;
  session.intent.object = {meta::InodeId(713), Uuid::random()};
  session.intent.birth = Uuid::random();
  session.intent.owner = {flat::Uid(703), Uuid::random()};
  session.intent.session = Uuid::random();
  session.intent.rights = 3;
  meta::EcTreeRoot root;
  root.object = session.intent.object;
  root.birth = session.intent.birth;
  root.root = Uuid::random();
  root.epoch = 4;
  root.sequence = 17;
  const std::array<uint8_t, 10> selected{2, 3, 4, 5, 6, 7, 8, 9, 10, 11};
  for (uint8_t mode = 1; mode <= 3; ++mode) {
    auto run = prepareEcTreeRepair(session, root, "legacy-repair", 0, 3,
                                  static_cast<meta::EcFileRepairMode>(mode), selected, 4);
    ASSERT_OK(run);
    auto intent = legacyIntent(run->intent);
    EXPECT_EQ(serde::serialize(run->intent), serde::serialize(intent));
    meta::EcFileRepairRecord record;
    record.intent = run->intent;
    LegacyRepairRecordV1 oldRecord;
    oldRecord.intent = intent;
    EXPECT_EQ(serde::serialize(record), serde::serialize(oldRecord)); // ECFR value shape.
    LegacyRepairRunV1 old;
    old.cluster = run->cluster;
    old.birth = run->birth;
    old.intent = intent;
    old.queryRequest = run->queryRequest;
    old.prepareRequest = run->prepareRequest;
    old.publishRequest = run->publishRequest;
    old.closeRequest = run->closeRequest;
    old.outputRevocation = run->outputRevocation;
    old.sourceRevocation = run->sourceRevocation;
    const auto original = std::string("ECTREEREPAIR1\n") + serde::serialize(old);
    auto encoded = encodeEcTreeRepairRun(*run);
    ASSERT_OK(encoded);
    EXPECT_EQ(*encoded, original);
    auto decoded = decodeEcTreeRepairRun(original);
    ASSERT_OK(decoded);
    EXPECT_EQ(serde::serialize(*decoded), serde::serialize(*run));
  }
  auto direct = prepareEcTreeRepair(session, root, "direct-repair", 0, 3,
                                   meta::EcFileRepairMode::HelperChainDirect, selected, 4);
  ASSERT_OK(direct);
  folly::test::TemporaryDirectory temp;
  const auto path = std::filesystem::path(temp.path().string()) / "direct";
  auto made = EcTreeRepairJournal::create(path, *direct);
  ASSERT_OK(made);
  EcTreeRepairState state;
  state.issued = true;
  ASSERT_OK((*made)->append(state));
  made->reset();
  auto resumed = EcTreeRepairJournal::resume(path);
  ASSERT_OK(resumed);
  EXPECT_EQ((*resumed)->record().intent.mode, meta::EcFileRepairMode::HelperChainDirect);
  EXPECT_EQ(serde::serialize((*resumed)->record()), serde::serialize(*direct));
  EXPECT_TRUE((*resumed)->latest()->issued);
  EXPECT_FALSE((*resumed)->latest()->dataComplete);
  auto unknown = *direct;
  unknown.intent.mode = static_cast<meta::EcFileRepairMode>(5);
  EXPECT_FALSE(unknown.validate());
  const auto invalid = std::string("ECTREEREPAIR1\n") + serde::serialize(unknown);
  EXPECT_FALSE(decodeEcTreeRepairRun(invalid));
}

TEST(TestEcTreeRepairJournal, SharedLayoutSelectsTheProtocolAndReopensTheOriginalIntents) {
  meta::EcFileSessionRecord session;
  session.intent.object = {meta::InodeId(17), Uuid::random()};
  session.intent.birth = Uuid::random();
  session.intent.owner = {flat::Uid(1000), Uuid::random()};
  session.intent.session = Uuid::random();
  session.intent.rights = 3;
  meta::EcTreeRoot root;
  root.object = session.intent.object;
  root.birth = session.intent.birth;
  root.root = Uuid::random();
  root.epoch = 1;
  root.sequence = 7;
  const std::array<uint8_t, 10> order{10, 9, 8, 7, 6, 5, 4, 3, 2, 1};
  using Mode = meta::EcFileRepairMode;
  for (auto mode : {Mode::CentralSerial, Mode::ClientPipeline, Mode::HelperChain, Mode::HelperChainDirect}) {
    folly::test::TemporaryDirectory temp;
    const auto path = std::filesystem::path(temp.path().string()) / "repair";
    auto shared = prepareEcTreeRepair(session, root, "tree-repair", 0, 2049, mode, order, 2, EcFileRepairLayout::Shared);
    ASSERT_OK(shared);
    const bool helper = mode == Mode::HelperChain || mode == Mode::HelperChainDirect;
    EXPECT_EQ(shared->intent.version, helper ? meta::kEcSharedHelperRepairVersion : meta::kEcSharedFileRepairVersion);
    auto journal = EcTreeRepairJournal::create(path, *shared);
    ASSERT_OK(journal);
    EcTreeRepairState uncertain;
    uncertain.issued = true;
    ASSERT_OK((*journal)->append(uncertain));
    journal->reset();
    auto reopened = EcTreeRepairJournal::resume(path);
    ASSERT_OK(reopened);
    EXPECT_EQ(serde::serialize((*reopened)->record()), serde::serialize(*shared));
    ASSERT_TRUE((*reopened)->latest());
    EXPECT_TRUE((*reopened)->latest()->issued);
    EXPECT_FALSE((*reopened)->latest()->dataComplete);
    auto full = prepareEcTreeRepair(session, root, "tree-repair", 0, 2049, mode, order, 2);
    ASSERT_OK(full);
    EXPECT_EQ(full->intent.version, 1u);
  }
}

TEST(TestEcTreeRepairJournal, FixedSelectionSurvivesUnknownAndExclusiveResume) {
  meta::EcFileSessionRecord s;
  s.intent.object = {meta::InodeId(712), Uuid::random()};
  s.intent.birth = Uuid::random();
  s.intent.owner = {flat::Uid(701), Uuid::random()};
  s.intent.session = Uuid::random();
  s.intent.openRequest = Uuid::random();
  s.intent.rights = 3;
  meta::EcTreeRoot root;
  root.object = s.intent.object;
  root.birth = s.intent.birth;
  root.root = Uuid::random();
  root.sequence = 9;
  root.epoch = 2;
  root.visibleLength = 4096;
  std::array<uint8_t, 10> selected{2, 3, 4, 5, 6, 7, 8, 9, 10, 11};
  auto run = prepareEcTreeRepair(s, root, "tree-repair", 0, 3, meta::EcFileRepairMode::HelperChain, selected);
  ASSERT_OK(run);
  folly::test::TemporaryDirectory temp;
  auto path = std::filesystem::path(temp.path().string()) / "repair";
  auto created = EcTreeRepairJournal::create(path, *run);
  ASSERT_OK(created);
  auto journal = std::move(*created);
  EXPECT_FALSE(EcTreeRepairJournal::resume(path));
  EcTreeRepairState state;
  state.issued = true;
  ASSERT_OK(journal->append(state));
  // Issued with no response remains the original operation, never a new plan.
  journal.reset();
  auto resumed = EcTreeRepairJournal::resume(path);
  ASSERT_OK(resumed);
  EXPECT_EQ(serde::serialize((*resumed)->record()), serde::serialize(*run));
  EXPECT_TRUE((*resumed)->latest()->issued);
  auto duplicate = *run;
  duplicate.intent.selection.sourceOrder[1] = 2;
  EXPECT_FALSE(duplicate.validate());
  auto selectedMissing = *run;
  selectedMissing.intent.selection.sourceOrder[0] = 0;
  EXPECT_FALSE(selectedMissing.validate());
  auto wrongRights = s;
  wrongRights.intent.rights = meta::kEcSessionWrite;
  EXPECT_FALSE(
      prepareEcTreeRepair(wrongRights, root, "tree-repair", 0, 3, meta::EcFileRepairMode::ClientPipeline, selected));
  auto forged = state;
  forged.progress.sourceReleased = true;
  EXPECT_FALSE((*resumed)->append(forged));
}
TEST(TestEcTreeRepairJournal, FullLegacyPrefixCanPersistEveryRemainingTransitionExactlyOnce) {
  meta::EcFileSessionRecord session;
  session.intent.object = {meta::InodeId(714), Uuid::random()};
  session.intent.birth = Uuid::random();
  session.intent.owner = {flat::Uid(704), Uuid::random()};
  session.intent.session = Uuid::random();
  session.intent.rights = 3;
  meta::EcTreeRoot root;
  root.object = session.intent.object;
  root.birth = session.intent.birth;
  root.root = Uuid::random();
  auto run = prepareEcTreeRepair(session, root, "saturated", 0, 3, meta::EcFileRepairMode::ClientPipeline,
                                 {2, 3, 4, 5, 6, 7, 8, 9, 10, 11});
  ASSERT_OK(run);
  folly::test::TemporaryDirectory temp;
  const auto path = std::filesystem::path(temp.path().string()) / "repair";
  auto made = EcTreeRepairJournal::create(path, *run);
  ASSERT_OK(made);
  made->reset();
  EcTreeRepairState state;
  ASSERT_NO_FATAL_FAILURE(test::fillLegacyRepairJournal(path, state));
  const auto lastV1 = path / "state-00000000000000004095.data";
  const auto witness = path.parent_path() / "original-last-v1";
  std::filesystem::create_hard_link(lastV1, witness);
  auto resumed = EcTreeRepairJournal::resume(path);
  ASSERT_OK(resumed);
  auto journal = std::move(*resumed);
  ASSERT_EQ(journal->latest()->sequence, 4095);
  EXPECT_FALSE(EcTreeRepairJournal::inspectExisting(path));
  ASSERT_OK(journal->append(state));
  ASSERT_EQ(journal->latest()->sequence, 4095);
  state.issued = true;
  ASSERT_OK(journal->append(state));
  auto &record = state.progress.record.emplace();
  record.intent = run->intent;
  auto &child = record.child;
  child.birth = run->birth;
  child.owner = run->intent.owner;
  child.session = run->intent.session;
  child.intent.object = run->intent.object;
  child.intent.parent = run->intent.operation;
  child.intent.child = run->intent.child;
  child.intent.sourcePin = run->intent.sourcePin;
  child.intent.plan = run->intent.selection.planId;
  child.intent.nodeIds = run->intent.nodeIds;
  child.sourceRoot = run->intent.expectedRoot;
  child.sourceSequence = run->intent.expectedSequence;
  child.epoch = run->intent.expectedEpoch;
  child.source.kind = meta::EcTreeSlotKind::Data;
  child.targetRevision = 1;
  ASSERT_OK(journal->append(state));
  // Enumerate the observations independently of the validator. Bits 0, 1
  // and 2 stand for output closing, output drained and source released.
  auto phases = [&](EcTreeRepairState sample, std::initializer_list<unsigned> allowed) {
    for (unsigned bits = 0; bits < 8; ++bits) {
      sample.progress.outputClosing = (bits & 1) != 0;
      sample.progress.outputDrained = (bits & 2) != 0;
      sample.progress.sourceReleased = (bits & 4) != 0;
      const bool expected = std::find(allowed.begin(), allowed.end(), bits) != allowed.end();
      EXPECT_EQ(bool(sample.validate(*run)), expected)
          << "repair state " << (sample.progress.record ? int(sample.progress.record->state) : 0) << " bits " << bits;
    }
  };
  phases(EcTreeRepairState{}, {0});
  phases(state, {0, 1, 3});
  state.dataComplete = true;
  ASSERT_OK(journal->append(state));
  {
    auto published = state;
    published.progress.record->state = meta::EcFileRepairState::Published;
    published.progress.record->child.state = meta::EcFileChildState::Published;
    published.progress.record->child.publishedRoot = root;
    published.progress.outputDrained = true;
    phases(published, {2, 6});
    auto changed = published;
    changed.progress.record->child.publishedRoot->root = Uuid::random();
    changed.progress.sourceReleased = true;
    EXPECT_FALSE(changed.checkAdvance(published));
  }
  // An abort can logically fence the repair before T0 starts.
  record.state = meta::EcFileRepairState::Aborted;
  child.state = meta::EcFileChildState::Fenced;
  phases(state, {0, 1, 2, 3, 6});
  ASSERT_OK(journal->append(state));
  state.progress.outputClosing = true;
  ASSERT_OK(journal->append(state));
  auto stale = state;
  stale.progress.outputClosing = false;
  EXPECT_FALSE(journal->append(stale));
  state.progress.outputDrained = true;
  ASSERT_OK(journal->append(state));
  state.progress.outputClosing = false;
  ASSERT_OK(journal->append(state));
  state.progress.sourceReleased = true;
  ASSERT_OK(journal->append(state));
  ASSERT_EQ(journal->latest()->sequence, 4103);
  ASSERT_EQ(journal->latest()->version, 2);
  for (int attempt = 0; attempt < 32; ++attempt) ASSERT_OK(journal->append(state));
  ASSERT_EQ(journal->latest()->sequence, 4103);
  EXPECT_FALSE(std::filesystem::exists(path / "state-00000000000000004104.data"));
  journal.reset();
  auto inspection = EcTreeRepairJournal::inspectExisting(path);
  ASSERT_OK(inspection);
  EXPECT_TRUE((*inspection)->latest()->sameObservation(state));
  EXPECT_FALSE((*inspection)->append(state));
  EXPECT_FALSE(EcTreeRepairJournal::resume(path));
  inspection->reset();
  auto reopened = EcTreeRepairJournal::resume(path);
  ASSERT_OK(reopened);
  EXPECT_EQ(serde::serialize((*reopened)->record()), serde::serialize(*run));
  EXPECT_TRUE((*reopened)->latest()->sameObservation(state));
  EXPECT_TRUE(std::filesystem::equivalent(lastV1, witness));
  EcTreeRepairState original;
  original.sequence = 4095;
  const auto bytes = std::string("ECTREEREPAIRSTATE1\n") + serde::serialize(original);
  std::ifstream stream(witness, std::ios::binary);
  EXPECT_EQ(std::string(std::istreambuf_iterator<char>(stream), {}), bytes);
}
}  // namespace hf3fs::client::ec
