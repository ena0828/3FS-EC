#pragma once

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <sstream>
#include <string>
#include <utility>
#include <folly/ScopeGuard.h>

#include "common/kv/IKVEngine.h"
#include "common/kv/KeyPrefix.h"
#include "fdb/FDBTransaction.h"
#include "meta/store/EcFileTreeTxnBudget.h"
#include "tests/GtestHelpers.h"
#include "tests/meta/EcMountedTruncateFault.h"
#include "tests/meta/EcRmwBindConflictFault.h"
#include "tests/meta/EcRootCommitOrder.h"

namespace hf3fs::meta::server::detail {
// Test-owned, fixed-capacity observation. Event reports contain no keys, values,
// credentials or RPC fields. Report only after all Meta/Storage work has joined.
class EcNativeTxnObservation {
 public:
  EcRootCommitOrder rootOrder;
  using Budget = EcFileTreeTxnBudget;
  enum class Work { Rmw, Session, SessionRead, SessionReadWrite };
  static constexpr uint32_t kSessionBit = uint32_t{1} << 4;
  enum class RawCommit : uint8_t { NotCalled, Unconfirmed, Succeeded, Failed };
  struct Event {
    uint64_t rawId = 0;
    uint64_t rawAttempt = 1;
    Budget::Snapshot budget{};
    uint32_t rawCommitCalls = 0;
    RawCommit rawCommit = RawCommit::NotCalled;
    uint32_t rawError = StatusCode::kOK;
    // Preserve the actual FDB success when a test deliberately loses its ACK.
    bool deliberatelyLostCommitAck = false;
    bool approximateAttempted = false;
    bool approximateAvailable = false;
    int64_t approximateBytes = -1;
    uint32_t approximateError = StatusCode::kOK;
    int64_t rawLifetimeMicros = 0;
    int64_t approximateMicros = 0;
    int64_t commitMicros = 0;
    uint32_t writtenFamilies = 0;
    uint64_t pointReads = 0;
  };
  static constexpr size_t kCapacity = 4096;
  uint64_t nextId() noexcept { return created_.fetch_add(1, std::memory_order_relaxed) + 1; }
  void started() noexcept { active_.fetch_add(1, std::memory_order_relaxed); }
  void ended() noexcept { active_.fetch_sub(1, std::memory_order_relaxed); }
  void record(Event event) noexcept {
    const size_t i = reserved_.fetch_add(1, std::memory_order_relaxed);
    if (i >= kCapacity) {
      dropped_.fetch_add(1, std::memory_order_relaxed);
      return;
    }
    events_[i] = event;
    mutationBytes_.fetch_add(event.budget.usage.mutationBytes, std::memory_order_relaxed);
    completed_.fetch_add(1, std::memory_order_release);
  }
  // Sample around a synchronous RPC on an otherwise idle fixture. Include
  // abandoned transactions, whose tentative writes never reach FDB commit.
  auto budgetTotals() const noexcept {
    return std::pair{completed_.load(std::memory_order_acquire), mutationBytes_.load(std::memory_order_relaxed)};
  }
  void report(bool expectWork, Work work = Work::Rmw) const {
    const auto count = reserved_.load(std::memory_order_acquire);
    const auto active = active_.load(std::memory_order_acquire);
    const auto complete = completed_.load(std::memory_order_acquire);
    EXPECT_EQ(active, 0u) << "report requires all owned transaction work joined";
    EXPECT_EQ(dropped_.load(), 0u) << "bounded measurement overflow is not a successful measurement";
    EXPECT_EQ(complete, std::min(count, kCapacity));
    if (active || complete != std::min(count, kCapacity)) {
      // Do not inspect rows that may still be written, even after a failed
      // lifecycle assertion. The failed expectation already invalidates this run.
      ::testing::Test::RecordProperty("ec_txn_observation_trace_incomplete", "true");
      return;
    }
    size_t rmw = 0, sessions = 0, ranges = 0;
    std::array<size_t, 5> totals{}, operations{}, mutationsAndConflicts{};
    std::array<int64_t, 5> approximate{};
    approximate.fill(-1);
    std::array<size_t, 5> approximateCounts{};
    std::ostringstream trace, reads;
    reads << "raw,raw_attempt,point_reads\n";
    trace << "raw,raw_attempt,budget_attempt,point,profile,limit_bytes,limit_ops,read,mutation,conflict,ops,"
             "poison,budget_commit,budget_error,raw_commit_calls,raw_commit,raw_error,approx_attempted,"
             "approx_available,approx_bytes,approx_error,raw_lifetime_us,approx_us,commit_us,write_call_families,"
             "deliberately_lost_commit_ack\n";
    for (size_t i = 0; i < std::min(count, kCapacity); ++i) {
      const auto &e = events_[i];
      reads << e.rawId << ',' << e.rawAttempt << ',' << e.pointReads << '\n';
      const auto &b = e.budget;
      const size_t profile = static_cast<size_t>(b.profile);
      EXPECT_LT(profile, totals.size());
      if (profile < totals.size()) {
        totals[profile] = std::max(totals[profile], b.usage.totalBytes());
        operations[profile] = std::max(operations[profile], b.usage.keyOperations);
        mutationsAndConflicts[profile] = std::max(mutationsAndConflicts[profile], b.usage.mutationAndConflictBytes());
        if (e.approximateAvailable) {
          approximate[profile] = std::max(approximate[profile], e.approximateBytes);
          ++approximateCounts[profile];
        }
      }
      if (b.profile == Budget::Profile::Rmw) ++rmw;
      EXPECT_LE(b.usage.totalBytes(), b.limits.bytes);
      EXPECT_LE(b.usage.keyOperations, b.limits.keyOperations);
      if (b.commitOutcome == Budget::CommitOutcome::Succeeded) {
        if (e.rawCommit == RawCommit::Succeeded && (e.writtenFamilies & kSessionBit)) {
          sessions += b.profile == Budget::Profile::W0;
          ranges += b.profile == Budget::Profile::Range;
        }
        EXPECT_FALSE(e.deliberatelyLostCommitAck);
        EXPECT_EQ(e.rawCommitCalls, 1u);
        EXPECT_EQ(e.rawCommit, RawCommit::Succeeded);
        EXPECT_TRUE(e.approximateAttempted);
        EXPECT_TRUE(e.approximateAvailable) << "successful native commit lacks an engine estimate";
        EXPECT_GE(e.approximateBytes, 0);
        EXPECT_EQ(e.approximateError, StatusCode::kOK);
      } else if (b.commitOutcome == Budget::CommitOutcome::Failed) {
        if (e.deliberatelyLostCommitAck) {
          EXPECT_EQ(e.rawCommitCalls, 1u);
          EXPECT_EQ(e.rawCommit, RawCommit::Succeeded);
          EXPECT_EQ(e.rawError, StatusCode::kOK);
          EXPECT_EQ(b.commitError, TransactionCode::kMaybeCommitted);
        } else {
          EXPECT_EQ(e.rawCommit, RawCommit::Failed);
          EXPECT_EQ(b.commitError, e.rawError);
        }
      } else if (b.commitOutcome == Budget::CommitOutcome::Rejected) {
        EXPECT_EQ(e.rawCommitCalls, 0u);
      }
      trace << e.rawId << ',' << e.rawAttempt << ',' << b.attempt << ',' << unsigned(b.point) << ',' << profile << ','
            << b.limits.bytes << ',' << b.limits.keyOperations << ',' << b.usage.readBytes << ','
            << b.usage.mutationBytes << ',' << b.usage.conflictBytes << ',' << b.usage.keyOperations << ','
            << b.poisoned << ',' << unsigned(b.commitOutcome) << ',' << b.commitError << ',' << e.rawCommitCalls << ','
            << unsigned(e.rawCommit) << ',' << e.rawError << ',' << e.approximateAttempted << ','
            << e.approximateAvailable << ',' << e.approximateBytes << ',' << e.approximateError << ','
            << e.rawLifetimeMicros << ',' << e.approximateMicros << ',' << e.commitMicros << ',' << e.writtenFamilies
            << ',' << e.deliberatelyLostCommitAck << '\n';
    }
    if (expectWork) {
      if (work == Work::Rmw || work == Work::SessionReadWrite) {
        EXPECT_GT(rmw, 0u) << "no actual outer Rmw wrapper was observed";
      } else {
        EXPECT_EQ(rmw, 0u) << "unexpected data mutation wrapper during session recovery";
      }
      if (work != Work::Rmw) {
        EXPECT_GT(sessions, 0u) << "no committed W0 session write";
        if (work != Work::Session) {
          EXPECT_GE(ranges, 2u) << "missing committed read acquisition or release";
        }
      }
    }
    ::testing::Test::RecordProperty("ec_txn_w0_session_commits", std::to_string(sessions));
    ::testing::Test::RecordProperty("ec_txn_range_session_commits", std::to_string(ranges));
    ::testing::Test::RecordProperty("ec_txn_observation_event_count", std::to_string(count));
    ::testing::Test::RecordProperty("ec_txn_observation_events_dropped", std::to_string(dropped_.load()));
    ::testing::Test::RecordProperty("ec_txn_observation_rmw_events", std::to_string(rmw));
    ::testing::Test::RecordProperty("ec_txn_observation_trace_csv", trace.str());
    ::testing::Test::RecordProperty("ec_txn_point_reads_csv", reads.str());
    for (size_t p = 0; p < totals.size(); ++p) {
      const auto label = "ec_txn_observation_profile_" + std::to_string(p);
      ::testing::Test::RecordProperty(label + "_max_total_bytes", std::to_string(totals[p]));
      ::testing::Test::RecordProperty(label + "_max_operations", std::to_string(operations[p]));
      ::testing::Test::RecordProperty(label + "_max_mutation_conflict_bytes", std::to_string(mutationsAndConflicts[p]));
      ::testing::Test::RecordProperty(label + "_max_fdb_approximate_bytes", std::to_string(approximate[p]));
      ::testing::Test::RecordProperty(label + "_fdb_approximate_samples", std::to_string(approximateCounts[p]));
    }
  }

 private:
  std::array<Event, kCapacity> events_{};
  std::atomic<uint64_t> created_{0};
  std::atomic<size_t> mutationBytes_{0};
  std::atomic<size_t> active_{0}, reserved_{0}, completed_{0}, dropped_{0};
};

class EcObservedNativeTransaction final : public kv::IReadWriteTransaction,
                                          public EcFileTreeTxnBudget::SnapshotObserver {
 public:
  using Clock = std::chrono::steady_clock;
  EcObservedNativeTransaction(std::unique_ptr<kv::IReadWriteTransaction> inner,
                              std::shared_ptr<EcNativeTxnObservation> observation,
                              std::shared_ptr<EcMountedTruncateFault> fault = nullptr,
                               std::shared_ptr<kv::IKVEngine> rawEngine = nullptr,
                               std::shared_ptr<EcRmwBindConflictFault> bindFault = nullptr)
      : inner_(std::move(inner)),
        observation_(std::move(observation)),
        fault_(std::move(fault)),
        rawEngine_(std::move(rawEngine)),
        bindFault_(std::move(bindFault)) {
    event_.rawId = observation_->nextId();
    observation_->started();
  }
  ~EcObservedNativeTransaction() override {
    inner_.reset();
    observation_->ended();
  }
  void observeEcTreeBudget(const EcFileTreeTxnBudget::Snapshot &snapshot) noexcept override {
    auto copy = event_;
    copy.budget = snapshot;
    copy.pointReads = pointReads_.load(std::memory_order_relaxed);
    copy.rawLifetimeMicros = micros(Clock::now() - started_);
    observation_->record(copy);
  }
  void setReadVersion(int64_t v) override { inner_->setReadVersion(v); }
  CoTryTask<std::optional<String>> snapshotGet(std::string_view k) override { return inner_->snapshotGet(k); }
  CoTryTask<std::optional<String>> get(std::string_view k) override {
    observation_->rootOrder.get(rootCandidate_, k);
    pointReads_.fetch_add(1, std::memory_order_relaxed);
    return inner_->get(k);
  }
  CoTryTask<GetRangeResult> snapshotGetRange(const KeySelector &a, const KeySelector &b, int32_t n) override {
    return inner_->snapshotGetRange(a, b, n);
  }
  CoTryTask<GetRangeResult> getRange(const KeySelector &a, const KeySelector &b, int32_t n) override {
    return inner_->getRange(a, b, n);
  }
  CoTryTask<void> cancel() override { return inner_->cancel(); }
  void reset() override {
    inner_->reset();
    const auto id = event_.rawId, nextAttempt = event_.rawAttempt + 1;
    event_ = {};
    pointReads_.store(0, std::memory_order_relaxed);
    rootCandidate_ = {};
    event_.rawId = id;
    event_.rawAttempt = nextAttempt;
    started_ = Clock::now();
    faultToken_ = 0;
    bindFaultToken_ = 0;
    wroteAllocation_ = false;
  }
  CoTryTask<void> addReadConflict(std::string_view k) override { return inner_->addReadConflict(k); }
  CoTryTask<void> addReadConflictRange(std::string_view a, std::string_view b) override {
    return inner_->addReadConflictRange(a, b);
  }
  CoTryTask<void> set(std::string_view k, std::string_view v) override {
    recordFamily(k);
    observation_->rootOrder.set(rootCandidate_, k, v);
    if (bindFault_) {
      if (k.starts_with(kv::toStr(kv::KeyPrefix::EcV2Allocation))) wroteAllocation_ = true;
      try {
        const auto selected = bindFault_->selectSet(k, v);
        if (selected) bindFaultToken_ = *selected;
      } catch (...) {
        bindFaultToken_ = 0;
        bindFault_->setupFailed(StatusCode::kIOError);
      }
    }
    if (fault_) {
      try {
        const auto selected = fault_->selectSet(k, v);
        if (selected) faultToken_ = *selected;
      } catch (...) {
        fault_->setupFailed(StatusCode::kIOError);
      }
    }
    return inner_->set(k, v);
  }
  CoTryTask<void> clear(std::string_view k) override {
    recordFamily(k);
    return inner_->clear(k);
  }
  CoTryTask<void> setVersionstampedKey(std::string_view k, uint32_t o, std::string_view v) override {
    return inner_->setVersionstampedKey(k, o, v);
  }
  CoTryTask<void> setVersionstampedValue(std::string_view k, std::string_view v, uint32_t o) override {
    return inner_->setVersionstampedValue(k, v, o);
  }
  CoTryTask<void> commit() override {
    ++event_.rawCommitCalls;
    const auto bindAttempt = bindFault_ ? bindFault_->beginCommit(bindFaultToken_, wroteAllocation_)
                                       : std::optional<EcRmwBindConflictFault::Attempt>{};
    bool bindFinished = false, bindPrepared = false;
    auto finishBind = folly::makeGuard([&] {
      if (bindAttempt && !bindFinished) bindFault_->abandon(*bindAttempt);
    });
    if (bindAttempt) {
      try {
        if (rawEngine_ && dynamic_cast<kv::FDBTransaction *>(inner_.get())) {
          auto prepared = co_await bindFault_->beforeCommit(*rawEngine_, *bindAttempt);
          if (prepared) bindPrepared = true;
          else bindFault_->setupFailed(prepared.error().code());
        } else {
          bindFault_->setupFailed(StatusCode::kInvalidArg);
        }
      } catch (...) {
        bindFault_->setupFailed(StatusCode::kIOError);
      }
    }
    bool injected = false;
    if (fault_ && faultToken_) {
      try {
        if (rawEngine_ && dynamic_cast<kv::FDBTransaction *>(inner_.get())) {
          auto prepared = co_await fault_->beforeCommit(*inner_, *rawEngine_, faultToken_);
          if (prepared) injected = *prepared;
          else fault_->setupFailed(prepared.error().code());
        } else {
          fault_->setupFailed(StatusCode::kInvalidArg);
        }
      } catch (...) {
        fault_->setupFailed(StatusCode::kIOError);
      }
    }
    event_.approximateAttempted = true;
    const auto measuring = Clock::now();
    try {
      auto *fdb = dynamic_cast<kv::FDBTransaction *>(inner_.get());
      if (fdb) {
        auto size = co_await fdb->getApproximateSize();
        if (size && *size >= 0) {
          event_.approximateAvailable = true;
          event_.approximateBytes = *size;
        } else {
          event_.approximateError = size ? StatusCode::kDataCorruption : size.error().code();
        }
      } else {
        event_.approximateError = StatusCode::kNotImplemented;
      }
    } catch (...) {
      // The diagnostic never substitutes for the original commit outcome.
      // A successful commit with missing measurement fails report validation.
      event_.approximateError = StatusCode::kIOError;
    }
    event_.approximateMicros = micros(Clock::now() - measuring);
    event_.rawCommit = EcNativeTxnObservation::RawCommit::Unconfirmed;
    auto &order = observation_->rootOrder;
    const auto turn = order.arrive(rootCandidate_, event_.rawId, event_.writtenFamilies);
    if (turn != EcRootCommitOrder::kNone) co_await order.release[turn];
    const auto committing = Clock::now();
    try {
      auto result = co_await inner_->commit();
      event_.commitMicros = micros(Clock::now() - committing);
      event_.rawCommit =
          result ? EcNativeTxnObservation::RawCommit::Succeeded : EcNativeTxnObservation::RawCommit::Failed;
      if (!result) event_.rawError = result.error().code();
      if (turn != EcRootCommitOrder::kNone) order.finish(turn, result ? StatusCode::kOK : result.error().code());
      if (fault_) fault_->originalCommitted(injected, result ? StatusCode::kOK : result.error().code());
      if (bindAttempt) {
        const bool lost = bindFault_->finish(*bindAttempt, result ? StatusCode::kOK : result.error().code(), bindPrepared);
        bindFinished = true;
        if (lost) {
          event_.deliberatelyLostCommitAck = true;
          co_return makeError(TransactionCode::kMaybeCommitted);
        }
      }
      co_return result;
    } catch (...) {
      event_.commitMicros = micros(Clock::now() - committing);
      throw;
    }
  }
  int64_t getCommittedVersion() override { return inner_->getCommittedVersion(); }

 private:
  static int64_t micros(Clock::duration elapsed) noexcept {
    return std::chrono::duration_cast<std::chrono::microseconds>(elapsed).count();
  }
  void recordFamily(std::string_view key) noexcept {
    // Bit positions record write calls, not commit/persistence proof or full IDs.
    constexpr std::array families{kv::KeyPrefix::EcFileExecution,
                                  kv::KeyPrefix::EcManifest,
                                  kv::KeyPrefix::EcTreeEdit,
                                  kv::KeyPrefix::EcTreeRoot,
                                  kv::KeyPrefix::EcFileSession,
                                  kv::KeyPrefix::EcTreeSourcePin};
    static_assert(families[4] == kv::KeyPrefix::EcFileSession && EcNativeTxnObservation::kSessionBit == (1u << 4));
    for (size_t i = 0; i < families.size(); ++i)
      if (key.starts_with(kv::toStr(families[i]))) event_.writtenFamilies |= uint32_t{1} << i;
  }
  std::unique_ptr<kv::IReadWriteTransaction> inner_;
  std::shared_ptr<EcNativeTxnObservation> observation_;
  std::shared_ptr<EcMountedTruncateFault> fault_;
  std::shared_ptr<kv::IKVEngine> rawEngine_;
  std::shared_ptr<EcRmwBindConflictFault> bindFault_;
  uint64_t faultToken_ = 0;
  uint64_t bindFaultToken_ = 0;
  bool wroteAllocation_ = false;
  EcRootCommitOrder::Candidate rootCandidate_;
  EcNativeTxnObservation::Event event_;
  // Calls forwarded per raw attempt. Logical budget charges include hits.
  std::atomic<uint64_t> pointReads_{0};
  Clock::time_point started_ = Clock::now();
};

class EcObservedNativeEngine final : public kv::IKVEngine {
 public:
  EcObservedNativeEngine(std::shared_ptr<kv::IKVEngine> inner,
                         std::shared_ptr<EcNativeTxnObservation> observation,
                         std::shared_ptr<EcMountedTruncateFault> fault = nullptr,
                         std::shared_ptr<EcRmwBindConflictFault> bindFault = nullptr)
      : inner_(std::move(inner)),
        observation_(std::move(observation)),
        fault_(std::move(fault)),
        bindFault_(std::move(bindFault)) {}
  std::unique_ptr<kv::IReadOnlyTransaction> createReadonlyTransaction() override {
    // Preserve the engine's read-only factory semantics. RMW service budgets
    // use createReadWriteTransaction even for their committed observations.
    return inner_->createReadonlyTransaction();
  }
  std::unique_ptr<kv::IReadWriteTransaction> createReadWriteTransaction() override {
    auto inner = inner_->createReadWriteTransaction();
    if (!inner) return nullptr;
    return std::make_unique<EcObservedNativeTransaction>(std::move(inner), observation_, fault_, inner_, bindFault_);
  }

 private:
  std::shared_ptr<kv::IKVEngine> inner_;
  std::shared_ptr<EcNativeTxnObservation> observation_;
  std::shared_ptr<EcMountedTruncateFault> fault_;
  std::shared_ptr<EcRmwBindConflictFault> bindFault_;
};
}  // namespace hf3fs::meta::server::detail
