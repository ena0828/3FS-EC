#include <algorithm>
#include <atomic>
#include <folly/ScopeGuard.h>
#include <folly/experimental/coro/Baton.h>
#include <folly/experimental/coro/BlockingWait.h>
#include <folly/experimental/coro/CurrentExecutor.h>
#include <folly/experimental/coro/Sleep.h>
#include <functional>
#include <future>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <thread>
#include <type_traits>

#include "client/ec/EcRepairPipeline.h"
#include "common/utils/SemaphoreGuard.h"
#include "fbs/storage/Common.h"
#include "storage/ec_repair/EcClientBlock.h"
#include "storage/ec_repair/EcClientBlockSlot.h"
#include "storage/ec_repair/EcHelperAuthorization.h"
#include "tests/EcRepairTestData.h"

namespace hf3fs::client::ec {
namespace {
using namespace hf3fs::storage;
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

// Scheduler-only transport. Helper mode computes in this test process and is
// deliberately not evidence of native RPC, authentication, durability or drain.
class TestTransport final : public EcRepairTransport {
 public:
  explicit TestTransport(repair_test::Data value)
      : data(std::move(value)) {}
  enum class FaultAt { None, Begin, Read, Append, Seal, Direct };
  enum class FaultKind { BadAlloc, Standard, Status, NonStandard };
  repair_test::Data data;
  std::atomic<size_t> begun{0}, reads{0}, helperCalls{0}, seals{0}, active{0}, appends{0}, faults{0};
  std::atomic<size_t> appendCalls{0}, directCalls{0}, directWrites{0};
  bool allowDirect = false;
  bool holdDirectAcrossException = false;
  folly::coro::Baton secondDirectEntered, releaseSecondDirect;
  FaultAt faultAt = FaultAt::None;
  std::optional<uint32_t> faultAppendBlock;
  FaultKind faultKind = FaultKind::BadAlloc;
  bool holdReadAcrossAppendException = false;
  folly::coro::Baton secondReadEntered, releaseSecondRead, exceptionEntered;
  void inject(FaultAt point) {
    if (point != faultAt) return;
    ++faults;
    exceptionEntered.post();
    switch (faultKind) {
      case FaultKind::BadAlloc:
        throw std::bad_alloc();
      case FaultKind::Standard:
        throw std::runtime_error("injected mutation completion exception");
      case FaultKind::Status:
        throw StatusException(Status(StatusCode::kDataCorruption, "injected status exception"));
      case FaultKind::NonStandard:
        throw 17;
    }
  }
  std::atomic<uint32_t> startedBlocks{0};
  std::atomic<bool> holdFirstAppend{false}, firstAppendEntered{false};
  std::atomic<bool> holdSecondRead{false}, corruptFirstAfterSecondStarts{false};
  std::atomic<bool> failAppend{false};
  std::optional<Status> firstAppendErrorAfterWrite;
  bool allowHelper = true;
  enum class ConcurrentReadFailure { None, Timeout, ThrowAfterYield };
  ConcurrentReadFailure readFailureDuringAppend = ConcurrentReadFailure::None;
  std::function<CoTryTask<void>(uint8_t, uint32_t)> beforeRead;
  std::function<void(EcRepairBlock &)> onHelperReturn;
  folly::coro::Baton appendWaiting, readFailureReturning;
  std::mutex mutex;
  std::array<std::string, 2> written;
  uint32_t resumeBlock = 0;

  bool supportsHelperChain() const override { return allowHelper; }
  bool supportsHelperDirect() const override { return allowDirect; }
  uint32_t clientResumeBlock() const override { return resumeBlock; }
  CoTryTask<void> begin(Plan, uint8_t, EcRepairControl) override {
    ++begun;  // Models an entered mutation, not evidence of a real remote commit.
    inject(FaultAt::Begin);
    co_return Void{};
  }
  CoTryTask<std::string> read(Plan plan, uint8_t source, uint32_t block, EcRepairControl control) override {
    ++active;
    SCOPE_EXIT { --active; };
    ++reads;
    if (beforeRead) {
      auto admitted = co_await beforeRead(source, block);
      CO_RETURN_ON_ERROR(admitted);
    }
    if (holdReadAcrossAppendException && block == 1 && source == 0) {
      secondReadEntered.post();
      co_await releaseSecondRead;
    }
    inject(FaultAt::Read);
    startedBlocks.fetch_or(uint32_t{1} << block);
    if (readFailureDuringAppend != ConcurrentReadFailure::None && block == 1 && source == 0) {
      co_await appendWaiting;
      if (readFailureDuringAppend == ConcurrentReadFailure::ThrowAfterYield) {
        co_await folly::coro::co_reschedule_on_current_executor;
        readFailureReturning.post();
        throw std::bad_alloc();
      }
      readFailureReturning.post();
      co_return makeError(StorageClientCode::kTimeout, "read failed before append settled");
    }
    if (source == 0 && block == 0 && corruptFirstAfterSecondStarts) {
      while (!(startedBlocks.load() & 2)) {
        if (Clock::now() >= control.deadline) co_return makeError(StorageClientCode::kTimeout);
        co_await folly::coro::sleep(1ms);
      }
    }
    while (block == 1 && source == 0 && holdSecondRead) {
      if (Clock::now() >= control.deadline) co_return makeError(StorageClientCode::kTimeout);
      co_await folly::coro::sleep(1ms);
    }
    auto bytes = repair_test::blockBytes(data, plan->input().sources[source], block);
    if (source == 0 && block == 0 && corruptFirstAfterSecondStarts) bytes[0] ^= 1;
    co_return bytes;
  }
  CoTryTask<void> append(Plan plan,
                         uint8_t target,
                         uint32_t block,
                         std::string bytes,
                         EcRepairControl control) override {
    ++appendCalls;
    ++active;
    SCOPE_EXIT { --active; };
    if (block == 0 && target == 0) firstAppendEntered = true;
    if (holdReadAcrossAppendException && block == 0 && target == 0) co_await secondReadEntered;
    if (readFailureDuringAppend != ConcurrentReadFailure::None && block == 0 && target == 0) {
      appendWaiting.post();
      co_await readFailureReturning;
      // Let the single executor thread unwind the read and record its error
      // before the submitted append returns, fails or throws.
      co_await folly::coro::co_reschedule_on_current_executor;
    }
    while (block == 0 && target == 0 && holdFirstAppend) {
      if (Clock::now() >= control.deadline) co_return makeError(StorageClientCode::kTimeout);
      co_await folly::coro::sleep(1ms);
    }
    if (failAppend) co_return makeError(StorageCode::kEcSealOutcomeUnknown, "append completion was not acknowledged");
    const auto &fragment = plan->input().targets[target];
    CO_RETURN_ON_ERROR(verifyEcIntegrityBlock(fragment.identity, fragment.integrity, block, bytes));
    std::lock_guard lock(mutex);
    if (written[target].size() != size_t(block) * kEcIntegrityBlockBytes) co_return makeError(StatusCode::kInvalidArg);
    written[target] += bytes;
    ++appends;  // Mutate the scheduler substitute before throwing its completion.
    if (block == 0 && target == 0 && firstAppendErrorAfterWrite)
      co_return makeError(std::move(*firstAppendErrorAfterWrite));
    if (!faultAppendBlock || *faultAppendBlock == block) inject(FaultAt::Append);
    co_return Void{};
  }
  CoTryTask<EcFragmentReceiptV2> seal(Plan plan, uint8_t target, EcRepairControl) override {
    ++seals;
    std::lock_guard lock(mutex);
    if (written[target] != data.shards[plan->input().targets[target].identity.shard])
      co_return makeError(StatusCode::kDataCorruption);
    inject(FaultAt::Seal);
    co_return repair_test::receipt(plan->input().targets[target]);
  }
  CoTryTask<EcRepairBlock> helperBlock(Plan plan, uint32_t index, EcRepairControl) override {
    ++helperCalls;
    auto result = EcRepairBlockCore::begin(*plan, index);
    CO_RETURN_ON_ERROR(result);
    for (uint8_t hop = 0; hop != 10; ++hop) {
      result = EcRepairBlockCore::advance(*plan,
                                          hop,
                                          std::move(*result),
                                          repair_test::blockBytes(data, plan->input().sources[hop], index));
      CO_RETURN_ON_ERROR(result);
    }
    if (onHelperReturn) onHelperReturn(*result);
    co_return std::move(*result);
  }
  CoTryTask<void> helperDirectBlock(Plan plan, uint32_t index, EcRepairControl control) override {
    ++directCalls;
    ++active;
    SCOPE_EXIT { --active; };
    if (holdDirectAcrossException && index == 1) {
      secondDirectEntered.post();
      co_await releaseSecondDirect;
    }
    if (holdDirectAcrossException && index == 0) co_await secondDirectEntered;
    auto block = co_await helperBlock(plan, index, control);
    CO_RETURN_ON_ERROR(block);
    // A scheduler substitute for target-side prefix arbitration. It is not
    // evidence of native direct RPC, target persistence or capability checks.
    for (uint8_t target = 0; target != block->targetCount; ++target) {
      bool writtenBlock = false;
      while (!writtenBlock) {
        if (control.cancellation.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
        if (Clock::now() >= control.deadline) co_return makeError(StorageClientCode::kTimeout);
        {
          std::lock_guard lock(mutex);
          const size_t offset = size_t(index) * kEcIntegrityBlockBytes;
          if (written[target].size() == offset) {
            written[target] += block->outputs[target];
            ++directWrites;
            writtenBlock = true;
          } else if (written[target].size() > offset) {
            if (written[target].substr(offset, block->outputs[target].size()) != block->outputs[target])
              co_return makeError(StatusCode::kDataCorruption);
            writtenBlock = true;
          }
        }
        if (!writtenBlock) co_await folly::coro::sleep(1ms);
      }
      inject(FaultAt::Direct);
    }
    co_return Void{};
  }
};

EcRepairControl control() { return {Clock::now() + 5s, {}}; }
bool waitFor(const std::function<bool()> &predicate) {
  const auto until = Clock::now() + 2s;
  while (!predicate() && Clock::now() < until) std::this_thread::sleep_for(1ms);
  return predicate();
}

// Hold individual sources in the first batch. All reads, including later
// batches, participate in the high-water counter.
struct BatchReadGate {
  explicit BatchReadGate(std::array<uint8_t, 4> firstBatch) : quota(firstBatch) {}

  std::array<uint8_t, 4> quota;
  std::array<std::array<folly::coro::Baton, 4>, 4> release;
  std::array<std::atomic<unsigned>, 4> entered{}, returned{};
  std::atomic<unsigned> inFlight{0}, peak{0};

  CoTask<void> wait(uint8_t source, uint32_t block) {
    auto count = ++inFlight;
    auto prior = peak.load();
    while (prior < count && !peak.compare_exchange_weak(prior, count)) {}
    SCOPE_EXIT { --inFlight; };
    if (source < quota.at(block)) {
      entered[block].fetch_or(1u << source);
      co_await release[block][source];
      returned[block].fetch_or(1u << source);
    }
    co_return;
  }
  bool full() const {
    for (size_t block = 0; block < quota.size(); ++block) {
      if (entered[block] != (1u << quota[block]) - 1) return false;
    }
    return true;
  }
  void releaseAll() {
    for (auto &block : release)
      for (auto &source : block) source.post();
  }
};

TEST(TestEcRepairPipeline, ShortStripesShareWindowAndUsePlanSourceOrder) {
  // Each released continuation completes before the executor can resume the
  // next one. The held read tasks themselves overlap on this single thread.
  folly::CPUThreadPoolExecutor executor(1);
  struct Case {
    uint32_t bytes;
    uint8_t window;
    std::array<uint8_t, 4> quota;
  };
  for (const Case &c : {Case{31, 1, {1}}, Case{31, 2, {2}}, Case{31, 4, {4}},
                        Case{kEcIntegrityBlockBytes + 31, 3, {2, 1}},
                        Case{kEcIntegrityBlockBytes + 31, 4, {2, 2}},
                        Case{2 * kEcIntegrityBlockBytes + 31, 4, {2, 1, 1}}}) {
    SCOPED_TRACE(::testing::Message() << "bytes=" << c.bytes << " window=" << int(c.window));
    auto data = repair_test::makeData(c.bytes, {0, 11}, c.window);
    auto plan = EcRepairPlan::create(data.input);
    ASSERT_OK(plan);
    BatchReadGate gate{c.quota};
    auto transport = std::make_shared<TestTransport>(data);
    transport->beforeRead = [&](uint8_t source, uint32_t block) -> CoTryTask<void> {
      co_await gate.wait(source, block);
      co_return Void{};
    };
    std::optional<Result<EcRepairSealed>> result;
    std::atomic<bool> done{false};
    std::thread runner([&] {
      result = folly::coro::blockingWait(EcRepairPipeline::run(*plan, transport, EcRepairMode::ClientPipeline,
                                                              control(), executor));
      done = true;
    });
    SCOPE_EXIT { gate.releaseAll(); runner.join(); };
    ASSERT_TRUE(waitFor([&] { return gate.full(); }));
    EXPECT_EQ(gate.inFlight.load(), c.window);
    EXPECT_EQ(transport->reads.load(), c.window);
    EXPECT_EQ(transport->appends.load(), 0);
    // Later source slots return before earlier ones. The fixture assigns
    // shards in descending order and computes expected bytes independently.
    for (size_t block = 0; block < c.quota.size(); ++block) {
      for (int source = c.quota[block] - 1; source >= 0; --source) {
        gate.release[block][source].post();
        ASSERT_TRUE(waitFor([&] { return (gate.returned[block].load() & (1u << source)) != 0; }));
      }
    }
    ASSERT_TRUE(waitFor([&] { return done.load(); }));
    ASSERT_TRUE(result.has_value());
    ASSERT_OK(*result);
    EXPECT_EQ(gate.inFlight.load(), 0);
    EXPECT_EQ(gate.peak.load(), c.window);
    EXPECT_EQ(transport->reads.load(), 10u * (*plan)->blockCount());
    EXPECT_EQ(transport->written[0], data.shards[0]);
    EXPECT_EQ(transport->written[1], data.shards[11]);
  }
}

TEST(TestEcRepairPipeline, RegularStripeReadsEachBoundSourceOnceInStaggeredOrder) {
  folly::CPUThreadPoolExecutor executor(4);
  for (uint8_t window : {2, 3, 4}) {
    for (auto order : {EcClientSourceOrder::Plan, EcClientSourceOrder::Staggered}) {
      const auto data = repair_test::makeData(5 * kEcIntegrityBlockBytes + 31, {0, 11}, window);
      auto plan = EcRepairPlan::create(data.input);
      ASSERT_OK(plan);
      auto transport = std::make_shared<TestTransport>(data);
      std::array<std::vector<uint8_t>, 6> reads;
      std::mutex mutex;
      transport->beforeRead = [&](uint8_t source, uint32_t block) -> CoTryTask<void> {
        {
          std::lock_guard lock(mutex);
          reads.at(block).push_back(source);
        }
        co_return Void{};
      };
      EcRepairObservation observation;
      auto result = folly::coro::blockingWait(
          EcRepairPipeline::run(*plan, transport, EcRepairMode::ClientPipeline, control(), executor, &observation,
                                EcRepairDelivery::ClientAppend, order));
      ASSERT_OK(result);
      std::array<uint64_t, 10> firstReads{};
      for (size_t block = 0; block < reads.size(); ++block) {
        const size_t start = order == EcClientSourceOrder::Staggered && window >= 3 ? (block % window) * 10 / window : 0;
        ASSERT_EQ(reads[block].size(), 10);
        ++firstReads.at(reads[block].front());
        for (size_t i = 0; i < 10; ++i) EXPECT_EQ(reads[block][i], (start + i) % 10);
      }
      EXPECT_EQ(observation.snapshot().clientFirstValidatedSource, firstReads);
      EXPECT_EQ(transport->written[0], data.shards[0]);
      EXPECT_EQ(transport->written[1], data.shards[11]);
    }
  }
}

// Check the admitted operations independently of the scheduler's own counters.
// Keep the old transport's independent codeword, per-target offset and Seal
// checks. In particular, a returned write is not the same as a submitted write.
struct WriteFirstProbe final : EcRepairTransport {
  explicit WriteFirstProbe(const repair_test::Data &data, uint32_t first = 0)
      : io(data) {
    io.resumeBlock = first;
    for (uint8_t i = 0; i < data.input.targetCount; ++i)
      io.written[i] = data.shards[data.input.targets[i].identity.shard].substr(0, size_t(first) * kEcIntegrityBlockBytes);
  }

  TestTransport io;
  std::function<void(bool, uint8_t, uint32_t)> atFactory;
  std::function<CoTryTask<void>(uint8_t, uint32_t)> beforeAppend;
  std::atomic<unsigned> reads{}, writes{}, active{}, peak{}, violations{};
  std::array<std::atomic<unsigned>, kEcIntegrityMaxBlocks> issued{}, confirmed{};

  bool supportsHelperChain() const override { return io.supportsHelperChain(); }
  uint32_t clientResumeBlock() const override { return io.resumeBlock; }
  CoTryTask<void> begin(Plan plan, uint8_t t, EcRepairControl c) override { return io.begin(plan, t, c); }
  CoTryTask<EcFragmentReceiptV2> seal(Plan plan, uint8_t t, EcRepairControl c) override {
    if (active || (plan->blockCount() > io.resumeBlock &&
                   confirmed.at(plan->blockCount() - 1) != ((1u << plan->input().targetCount) - 1)))
      ++violations;
    return io.seal(plan, t, c);
  }
  CoTryTask<EcRepairBlock> helperBlock(Plan plan, uint32_t b, EcRepairControl c) override {
    return io.helperBlock(plan, b, c);
  }

  void admit(bool write, uint8_t index, uint32_t block) {
    const auto distance = write ? 1u : unsigned(io.data.input.maxBlocksInFlight);
    const auto all = (1u << io.data.input.targetCount) - 1;
    if (block < io.resumeBlock || (block >= io.resumeBlock + distance && confirmed.at(block - distance) != all))
      ++violations;
    const auto bit = 1u << (write ? 10 + index : index);
    if (issued.at(block).fetch_or(bit) & bit) ++violations;
    if (atFactory) atFactory(write, index, block);
  }
  void enter() {
    const auto n = ++active;
    auto high = peak.load();
    while (n > high && !peak.compare_exchange_weak(high, n)) {}
  }

  // These two virtual functions intentionally are not coroutines. The test can
  // throw while making the task, before the first suspension point exists.
  CoTryTask<std::string> read(Plan plan, uint8_t s, uint32_t b, EcRepairControl c) override {
    ++reads;
    admit(false, s, b);
    return readTask(plan, s, b, c);
  }
  CoTryTask<void> append(Plan plan, uint8_t t, uint32_t b, std::string data, EcRepairControl c) override {
    ++writes;
    admit(true, t, b);
    return appendTask(plan, t, b, std::move(data), c);
  }
  CoTryTask<std::string> readTask(Plan plan, uint8_t s, uint32_t b, EcRepairControl c) {
    enter();
    SCOPE_EXIT { --active; };
    co_return co_await io.read(plan, s, b, c);
  }
  CoTryTask<void> appendTask(Plan plan, uint8_t t, uint32_t b, std::string data, EcRepairControl c) {
    enter();
    SCOPE_EXIT { --active; };
    if (beforeAppend) {
      auto allowed = co_await beforeAppend(t, b);
      CO_RETURN_ON_ERROR(allowed);
    }
    auto result = co_await io.append(plan, t, b, std::move(data), c);
    CO_RETURN_ON_ERROR(result);
    confirmed.at(b).fetch_or(1u << t);
    co_return Void{};
  }

  void checkJoined() const {
    EXPECT_EQ(active.load(), 0u);
    EXPECT_EQ(io.active.load(), 0u);
    EXPECT_EQ(violations.load(), 0u);
    EXPECT_LE(peak.load(), io.data.input.maxBlocksInFlight);
  }
  void checkSuccess(uint32_t blocks) const {
    checkJoined();
    const auto targets = io.data.input.targetCount;
    EXPECT_EQ(io.begun.load(), targets);
    EXPECT_EQ(io.seals.load(), targets);
    EXPECT_EQ(reads.load(), 10u * (blocks - io.resumeBlock));
    EXPECT_EQ(writes.load(), targets * (blocks - io.resumeBlock));
    for (uint32_t b = io.resumeBlock; b < blocks; ++b) {
      EXPECT_EQ(issued[b].load(), (1u << (10 + targets)) - 1);
      EXPECT_EQ(confirmed[b].load(), (1u << targets) - 1);
    }
    for (uint8_t i = 0; i < targets; ++i)
      EXPECT_EQ(io.written[i], io.data.shards[io.data.input.targets[i].identity.shard]);
  }
};

auto runWriteFirst(const EcRepairTransport::Plan &plan,
                   const std::shared_ptr<WriteFirstProbe> &probe,
                   folly::CPUThreadPoolExecutor &executor,
                   EcRepairControl options = control(),
                   EcRepairObservation *observation = nullptr) {
  return folly::coro::blockingWait(EcRepairPipeline::run(
      plan, probe, EcRepairMode::ClientPipeline, options, executor, observation, EcRepairDelivery::ClientAppend,
      EcClientSourceOrder::BlockFirst, EcClientAppendPolicy::WriteFirst));
}

TEST(TestEcRepairPipeline, WriteFirstRejectsIncompatibleStrategiesBeforeBegin) {
  folly::CPUThreadPoolExecutor executor(1);
  auto data = repair_test::makeData(17);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  auto peer = std::make_shared<TestTransport>(data);
  peer->allowDirect = true;
  const auto reject = [&](EcRepairMode mode, EcRepairDelivery delivery, EcClientSourceOrder order,
                          EcClientAppendPolicy policy = EcClientAppendPolicy::WriteFirst) {
    auto result = folly::coro::blockingWait(
        EcRepairPipeline::run(*plan, peer, mode, control(), executor, nullptr, delivery, order, policy));
    ASSERT_ERROR(result, StatusCode::kInvalidArg);
  };
  reject(EcRepairMode::ClientPipeline, EcRepairDelivery::ClientAppend, EcClientSourceOrder::Plan);
  reject(EcRepairMode::ClientPipeline, EcRepairDelivery::ClientAppend, EcClientSourceOrder::Staggered);
  reject(EcRepairMode::ClientPipeline, EcRepairDelivery::HelperDirect, EcClientSourceOrder::BlockFirst);
  reject(EcRepairMode::CentralSerial, EcRepairDelivery::ClientAppend, EcClientSourceOrder::Plan);
  reject(EcRepairMode::HelperChain, EcRepairDelivery::ClientAppend, EcClientSourceOrder::Plan);
  reject(EcRepairMode::HelperChain, EcRepairDelivery::HelperDirect, EcClientSourceOrder::Plan);
  reject(EcRepairMode::ClientPipeline, EcRepairDelivery::ClientAppend, EcClientSourceOrder::BlockFirst,
         static_cast<EcClientAppendPolicy>(77));
  EXPECT_EQ(peer->begun.load(), 0u);
  EXPECT_EQ(peer->directCalls.load(), 0u);
}

TEST(TestEcRepairPipeline, WriteFirstRespectsEverySuffixAndSingleTargetFallback) {
  folly::CPUThreadPoolExecutor executor(4);
  for (auto missing : {std::vector<uint16_t>{10}, std::vector<uint16_t>{1, 6}, std::vector<uint16_t>{11, 10}}) {
    auto data = repair_test::makeData(2 * kEcIntegrityBlockBytes + 1, missing);
    for (uint8_t width : {1, 2, 3, 4}) {
      data.input.maxBlocksInFlight = width;
      auto plan = EcRepairPlan::create(data.input);
      ASSERT_OK(plan);
      const auto blocks = (*plan)->blockCount();
      for (uint32_t first = 0; first <= blocks; ++first) {
        SCOPED_TRACE(::testing::Message() << "targets=" << missing.size() << " W=" << int(width) << " first=" << first);
        auto probe = std::make_shared<WriteFirstProbe>(data, first);
        EcRepairObservation observation;
        auto result = runWriteFirst(*plan, probe, executor, control(), &observation);
        ASSERT_OK(result);
        EXPECT_EQ(result->blocks, blocks);
        probe->checkSuccess(blocks);
        const auto sample = observation.snapshot();
        EXPECT_EQ(sample.at(EcRepairPoint::BlockActor).succeeded, blocks - first);
        EXPECT_EQ(sample.at(EcRepairPoint::OrderedAppendWait).succeeded, blocks - first);
        EXPECT_EQ(sample.at(EcRepairPoint::ClientBlockAdvance).succeeded, (blocks - first) * 10u);
        for (const auto &point : sample.points) {
          EXPECT_EQ(point.entered, point.finished);
          EXPECT_EQ(point.active, 0u);
        }
      }
    }
  }
}

// Two independent gates let the test release exactly one of the W=2 readers
// while preserving a ready next column and an available next read.
struct WriteFirstGates {
  folly::coro::Baton head, future;
  std::array<folly::coro::Baton, 2> write;
  std::atomic<unsigned> entered{}, waiting{};

  void install(WriteFirstProbe &probe, uint32_t first = 0) {
    probe.io.beforeRead = [this, first](uint8_t s, uint32_t b) -> CoTryTask<void> {
      if (s == 0 && b == first) {
        waiting.fetch_or(1);
        co_await head;
      }
      if (s == 0 && b == first + 1) {
        waiting.fetch_or(2);
        co_await future;
      }
      co_return Void{};
    };
    probe.beforeAppend = [this, first](uint8_t t, uint32_t b) -> CoTryTask<void> {
      if (b == first) {
        entered.fetch_or(1u << t);
        co_await write.at(t);
      }
      co_return Void{};
    };
  }
  void release() {
    head.post();
    future.post();
    for (auto &gate : write) gate.post();
  }
};

TEST(TestEcRepairPipeline, WriteFirstTakesTheNextFreeReaderBeforeRefillingAndWaitsForBothTargets) {
  folly::CPUThreadPoolExecutor executor(1);
  auto data = repair_test::makeData(4 * kEcIntegrityBlockBytes + 13, {0, 11}, 2);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  for (unsigned slow : {0u, 1u}) {
    SCOPED_TRACE(slow);
    auto probe = std::make_shared<WriteFirstProbe>(data, 1);
    WriteFirstGates gates;
    gates.install(*probe, 1);
    auto task = std::async(std::launch::async, [&] { return runWriteFirst(*plan, probe, executor); });
    SCOPE_EXIT { gates.release(); };
    ASSERT_TRUE(waitFor([&] { return gates.waiting == 3; }));
    EXPECT_EQ(probe->reads.load(), 11u);
    EXPECT_EQ(probe->writes.load(), 0u);
    gates.head.post();
    ASSERT_TRUE(waitFor([&] { return gates.entered != 0; }));
    EXPECT_NE(gates.entered.load(), 3u);
    EXPECT_EQ(probe->active.load(), 2u);
    gates.future.post();
    ASSERT_TRUE(waitFor([&] { return gates.entered == 3; }));
    // Sequential, read-until-exhausted and speculative W+1 scheduling each
    // violate at least one of these admission or occupancy checks.
    EXPECT_EQ(probe->reads.load(), 11u);
    EXPECT_EQ(probe->peak.load(), 2u);
    EXPECT_EQ(probe->active.load(), 2u);
    gates.write[1 - slow].post();
    ASSERT_TRUE(waitFor([&] { return probe->reads == 20 && probe->active == 1; }));
    EXPECT_EQ(probe->confirmed[1].load(), 1u << (1 - slow));
    EXPECT_EQ(probe->writes.load(), 2u);
    EXPECT_EQ(probe->issued[3].load(), 0u);
    EXPECT_EQ(probe->io.seals.load(), 0u);
    EXPECT_EQ(task.wait_for(0ms), std::future_status::timeout);
    gates.write[slow].post();
    ASSERT_EQ(task.wait_for(2s), std::future_status::ready);
    auto result = task.get();
    ASSERT_OK(result);
    probe->checkSuccess((*plan)->blockCount());
  }
}

TEST(TestEcRepairPipeline, WriteFirstWakesParkedWorkersAndJoinsConcurrentReplies) {
  auto data = repair_test::makeData(5 * kEcIntegrityBlockBytes + 7, {10, 11}, 4);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  for (unsigned threads : {1u, 4u}) {
    SCOPED_TRACE(threads);
    folly::CPUThreadPoolExecutor executor(threads);
    auto probe = std::make_shared<WriteFirstProbe>(data);
    WriteFirstGates gates;
    gates.install(*probe);
    gates.future.post();
    EcRepairObservation observation;
    auto task = std::async(std::launch::async, [&] {
      return runWriteFirst(*plan, probe, executor, control(), &observation);
    });
    SCOPE_EXIT { gates.release(); };
    // Three workers have no more admissible reads. The last returning reader
    // must also wake a second writer, even on the one-thread executor.
    ASSERT_TRUE(waitFor([&] {
      return gates.waiting == 3 && probe->active == 1 &&
             observation.snapshot().at(EcRepairPoint::ClientBlockAdvance).succeeded == 39;
    }));
    EXPECT_EQ(probe->reads.load(), 40u);
    EXPECT_EQ(probe->writes.load(), 0u);
    gates.head.post();
    ASSERT_TRUE(waitFor([&] { return gates.entered == 3; }));
    EXPECT_EQ(probe->active.load(), 2u);
    EXPECT_EQ(probe->reads.load(), 40u);
    std::promise<void> go;
    auto start = go.get_future().share();
    std::thread other([&] {
      start.wait();
      gates.write[0].post();
    });
    go.set_value();
    gates.write[1].post();
    other.join();
    ASSERT_EQ(task.wait_for(2s), std::future_status::ready);
    auto result = task.get();
    ASSERT_OK(result);
    probe->checkSuccess((*plan)->blockCount());
  }
}

TEST(TestEcRepairPipeline, WriteFirstRejectsNewWorkAfterCancellationOrExpiryButJoinsTheWriter) {
  folly::CPUThreadPoolExecutor executor(1);
  auto data = repair_test::makeData(2 * kEcIntegrityBlockBytes + 3, {0, 11}, 2);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  for (bool expired : {false, true}) {
    SCOPED_TRACE(expired);
    auto probe = std::make_shared<WriteFirstProbe>(data);
    WriteFirstGates gates;
    gates.install(*probe);
    CancellationSource stop;
    auto options = control();
    options.cancellation = stop.getToken();
    if (expired) options.deadline = Clock::now() + 1s;
    auto task = std::async(std::launch::async, [&] { return runWriteFirst(*plan, probe, executor, options); });
    SCOPE_EXIT { gates.release(); };
    ASSERT_TRUE(waitFor([&] { return gates.waiting == 3; }));
    gates.head.post();
    ASSERT_TRUE(waitFor([&] { return gates.entered != 0; }));
    ASSERT_LT(Clock::now(), options.deadline);
    if (expired)
      std::this_thread::sleep_until(options.deadline);
    else
      stop.requestCancellation();
    gates.future.post();
    ASSERT_TRUE(waitFor([&] { return probe->active == 1; }));
    EXPECT_EQ(task.wait_for(0ms), std::future_status::timeout);
    gates.release();
    ASSERT_EQ(task.wait_for(2s), std::future_status::ready);
    auto result = task.get();
    ASSERT_ERROR(result, expired ? StorageClientCode::kTimeout : StorageClientCode::kRequestCanceled);
    EXPECT_EQ(probe->reads.load(), 11u);
    EXPECT_EQ(probe->writes.load(), 1u);
    EXPECT_EQ(probe->io.appends.load(), 1u);
    EXPECT_EQ(probe->io.seals.load(), 0u);
    probe->checkJoined();
  }
}

// Once a gated operation exits its task, drain its current executor callback
// before releasing the last outstanding operation. No sleep establishes order.
bool writeFirstFence(folly::CPUThreadPoolExecutor &executor) {
  auto marker = std::make_shared<std::promise<void>>();
  auto reached = marker->get_future();
  executor.add([marker] { marker->set_value(); });
  return reached.wait_for(2s) == std::future_status::ready;
}

TEST(TestEcRepairPipeline, WriteFirstLaterMutatingExceptionOutranksReadOrWriteFailure) {
  folly::CPUThreadPoolExecutor executor(1);
  auto data = repair_test::makeData(2 * kEcIntegrityBlockBytes + 3, {0, 11}, 2);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  for (bool readFails : {true, false}) {
    SCOPED_TRACE(readFails);
    auto probe = std::make_shared<WriteFirstProbe>(data);
    probe->io.faultAt = TestTransport::FaultAt::Append;
    probe->io.faultAppendBlock = 0;
    WriteFirstGates gates;
    gates.install(*probe);
    if (readFails) {
      probe->io.beforeRead = [&](uint8_t s, uint32_t b) -> CoTryTask<void> {
        if (b == 0 && s == 0) {
          gates.waiting.fetch_or(1);
          co_await gates.head;
        }
        if (b == 1 && s == 0) {
          gates.waiting.fetch_or(2);
          co_await gates.future;
          co_return makeError(StatusCode::kDataCorruption);
        }
        co_return Void{};
      };
    } else {
      probe->beforeAppend = [&](uint8_t t, uint32_t b) -> CoTryTask<void> {
        if (b == 0) {
          gates.entered.fetch_or(1u << t);
          co_await gates.write.at(t);
          if (t == 0) co_return makeError(StatusCode::kDataCorruption);
        }
        co_return Void{};
      };
    }
    auto task = std::async(std::launch::async, [&] { return runWriteFirst(*plan, probe, executor); });
    SCOPE_EXIT { gates.release(); };
    ASSERT_TRUE(waitFor([&] { return gates.waiting == 3; }));
    gates.head.post();
    ASSERT_TRUE(waitFor([&] { return gates.entered != 0; }));
    gates.future.post();
    if (!readFails) {
      ASSERT_TRUE(waitFor([&] { return gates.entered == 3; }));
      gates.write[0].post();
    }
    ASSERT_TRUE(waitFor([&] { return probe->active == 1; }));
    ASSERT_TRUE(writeFirstFence(executor));
    EXPECT_EQ(task.wait_for(0ms), std::future_status::timeout);
    // The surviving Append changes the fixture's bytes and then throws.
    gates.release();
    ASSERT_EQ(task.wait_for(2s), std::future_status::ready);
    auto result = task.get();
    ASSERT_ERROR(result, StorageCode::kEcSealOutcomeUnknown);
    ASSERT_TRUE(result.error().hasPayload());
    const auto cause = result.error().payload<Status>();
    ASSERT_NE(cause, nullptr);
    EXPECT_EQ(cause->code(), StatusCode::kNotEnoughMemory);
    EXPECT_EQ(probe->io.faults.load(), 1u);
    EXPECT_EQ(probe->io.appends.load(), 1u);
    EXPECT_EQ(probe->writes.load(), readFails ? 1u : 2u);
    EXPECT_EQ(probe->reads.load(), 11u);
    EXPECT_EQ(probe->io.seals.load(), 0u);
    probe->checkJoined();
  }
}

TEST(TestEcRepairPipeline, WriteFirstFactoryThrowStillJoinsAnEnteredPeer) {
  folly::CPUThreadPoolExecutor executor(1);
  auto data = repair_test::makeData(17, {3, 7}, 2);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  for (bool mutation : {false, true}) {
    SCOPED_TRACE(mutation);
    auto probe = std::make_shared<WriteFirstProbe>(data);
    folly::coro::Baton release;
    std::atomic<bool> held{}, thrown{};
    auto pause = [&](uint8_t, uint32_t) -> CoTryTask<void> {
      held = true;
      co_await release;
      co_return Void{};
    };
    if (mutation)
      probe->beforeAppend = pause;
    else
      probe->io.beforeRead = pause;
    probe->atFactory = [&](bool write, uint8_t, uint32_t) {
      if (write == mutation && (write ? probe->writes.load() : probe->reads.load()) == 2) {
        thrown = true;
        throw std::bad_alloc();
      }
    };
    auto task = std::async(std::launch::async, [&] { return runWriteFirst(*plan, probe, executor); });
    SCOPE_EXIT { release.post(); };
    ASSERT_TRUE(waitFor([&] { return held && thrown; }));
    ASSERT_TRUE(writeFirstFence(executor));
    EXPECT_EQ(task.wait_for(0ms), std::future_status::timeout);
    EXPECT_EQ(probe->active.load(), 1u);
    release.post();
    ASSERT_EQ(task.wait_for(2s), std::future_status::ready);
    auto result = task.get();
    if (mutation) {
      ASSERT_ERROR(result, StorageCode::kEcSealOutcomeUnknown);
      ASSERT_TRUE(result.error().hasPayload());
      const auto cause = result.error().payload<Status>();
      ASSERT_NE(cause, nullptr);
      EXPECT_EQ(cause->code(), StatusCode::kNotEnoughMemory);
    } else {
      ASSERT_ERROR(result, StatusCode::kNotEnoughMemory);
    }
    EXPECT_EQ(probe->reads.load(), mutation ? 10u : 2u);
    EXPECT_EQ(probe->writes.load(), mutation ? 2u : 0u);
    EXPECT_EQ(probe->io.appends.load(), mutation ? 1u : 0u);
    EXPECT_EQ(probe->io.seals.load(), 0u);
    probe->checkJoined();
  }
}

TEST(TestEcRepairPipeline, WriteFirstCanReenterOnTheSameSingleThreadExecutor) {
  folly::CPUThreadPoolExecutor executor(1);
  auto data = repair_test::makeData(37, {1, 10}, 2);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  auto outer = std::make_shared<WriteFirstProbe>(data);
  auto inner = std::make_shared<WriteFirstProbe>(data);
  folly::coro::Baton peerEntered;
  outer->beforeAppend = [&](uint8_t t, uint32_t) -> CoTryTask<void> {
    if (t == 0) {
      co_await peerEntered;
      auto result = co_await EcRepairPipeline::run(
          *plan, inner, EcRepairMode::ClientPipeline, control(), executor, nullptr, EcRepairDelivery::ClientAppend,
          EcClientSourceOrder::BlockFirst, EcClientAppendPolicy::WriteFirst);
      CO_RETURN_ON_ERROR(result);
    } else {
      peerEntered.post();
    }
    co_return Void{};
  };
  auto task = std::async(std::launch::async, [&] { return runWriteFirst(*plan, outer, executor); });
  SCOPE_EXIT { peerEntered.post(); };
  ASSERT_EQ(task.wait_for(2s), std::future_status::ready);
  auto result = task.get();
  ASSERT_OK(result);
  outer->checkSuccess(1);
  inner->checkSuccess(1);
}

TEST(TestEcRepairPipeline, WriteFirstFailedSecondColumnWakesIdleWorkersWithoutAdvancing) {
  folly::CPUThreadPoolExecutor executor(1);
  auto data = repair_test::makeData(5 * kEcIntegrityBlockBytes + 9, {8, 11}, 4);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  auto probe = std::make_shared<WriteFirstProbe>(data);
  folly::coro::Baton reply;
  probe->beforeAppend = [&](uint8_t t, uint32_t b) -> CoTryTask<void> {
    if (b == 1 && t == 0) {
      co_await reply;
      co_return makeError(StatusCode::kDataCorruption);
    }
    co_return Void{};
  };
  EcRepairObservation observation;
  auto task = std::async(std::launch::async, [&] {
    return runWriteFirst(*plan, probe, executor, control(), &observation);
  });
  SCOPE_EXIT { reply.post(); };
  ASSERT_TRUE(waitFor([&] {
    return probe->confirmed[1] == 2 && probe->active == 1 &&
           observation.snapshot().at(EcRepairPoint::ClientBlockAdvance).succeeded == 50;
  }));
  ASSERT_TRUE(writeFirstFence(executor));
  EXPECT_EQ(probe->reads.load(), 50u);
  EXPECT_EQ(probe->writes.load(), 4u);
  EXPECT_EQ(probe->issued[5].load(), 0u);
  reply.post();
  ASSERT_EQ(task.wait_for(2s), std::future_status::ready);
  auto result = task.get();
  ASSERT_ERROR(result, StatusCode::kDataCorruption);
  EXPECT_EQ(probe->reads.load(), 50u);
  EXPECT_EQ(probe->writes.load(), 4u);
  EXPECT_EQ(probe->io.appends.load(), 3u);
  EXPECT_EQ(probe->io.seals.load(), 0u);
  probe->checkJoined();
  const auto sample = observation.snapshot();
  EXPECT_EQ(sample.at(EcRepairPoint::BlockActor).succeeded, 1u);
  for (const auto &point : sample.points) {
    EXPECT_EQ(point.entered, point.finished);
    EXPECT_EQ(point.active, 0u);
  }
}

TEST(TestEcRepairPipeline, WriteFirstKeepsBothSequentialEntryPointsOrdered) {
  folly::CPUThreadPoolExecutor executor(1);
  auto data = repair_test::makeData(17, {0, 11}, 4);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  for (bool explicitPolicy : {false, true}) {
    SCOPED_TRACE(explicitPolicy);
    auto probe = std::make_shared<WriteFirstProbe>(data);
    folly::coro::Baton reply;
    std::atomic<bool> entered{};
    probe->beforeAppend = [&](uint8_t t, uint32_t) -> CoTryTask<void> {
      if (t == 0) {
        entered = true;
        co_await reply;
      }
      co_return Void{};
    };
    auto task = std::async(std::launch::async, [&] {
      const auto mode = EcRepairMode::ClientPipeline;
      const auto delivery = EcRepairDelivery::ClientAppend;
      const auto order = EcClientSourceOrder::BlockFirst;
      if (explicitPolicy) {
        return folly::coro::blockingWait(EcRepairPipeline::run(
            *plan, probe, mode, control(), executor, nullptr, delivery, order, EcClientAppendPolicy::Sequential));
      }
      return folly::coro::blockingWait(
          EcRepairPipeline::run(*plan, probe, mode, control(), executor, nullptr, delivery, order));
    });
    SCOPE_EXIT { reply.post(); };
    ASSERT_TRUE(waitFor([&] { return entered.load(); }));
    ASSERT_TRUE(writeFirstFence(executor));
    EXPECT_EQ(probe->writes.load(), 1u);
    EXPECT_EQ(probe->io.appends.load(), 0u);
    reply.post();
    ASSERT_EQ(task.wait_for(2s), std::future_status::ready);
    auto result = task.get();
    ASSERT_OK(result);
    probe->checkSuccess(1);
  }
}

TEST(TestEcRepairPipeline, WriteFirstReschedulesAcrossTheFullBlockTableAndOneByteTail) {
  folly::CPUThreadPoolExecutor executor(4);
  auto data = repair_test::makeData(15 * kEcIntegrityBlockBytes + 1, {9, 11}, 4);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  auto probe = std::make_shared<WriteFirstProbe>(data);
  auto yield = [](uint8_t slot, uint32_t b) -> CoTryTask<void> {
    if ((slot + b) % 2) co_await folly::coro::co_reschedule_on_current_executor;
    co_return Void{};
  };
  probe->io.beforeRead = yield;
  probe->beforeAppend = yield;
  auto result = runWriteFirst(*plan, probe, executor);
  ASSERT_OK(result);
  probe->checkSuccess(16);
}

TEST(TestEcRepairPipeline, BlockFirstConsumesAvailableSourcesAndKeepsTheAppendWindowBounded) {
  folly::CPUThreadPoolExecutor executor(4);
  auto data = repair_test::makeData(5 * kEcIntegrityBlockBytes + 17, {0, 11}, 4);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  auto transport = std::make_shared<TestTransport>(data);
  BatchReadGate gate{{4}};
  std::array<std::array<std::atomic<unsigned>, 10>, 6> seen{};
  transport->beforeRead = [&](uint8_t source, uint32_t block) -> CoTryTask<void> {
    ++seen.at(block).at(source);
    if (block < 4) co_await gate.wait(source, block);
    co_return Void{};
  };
  EcRepairObservation observation;
  std::optional<Result<EcRepairSealed>> result;
  std::atomic<bool> done{false};
  std::thread runner([&] {
    result = folly::coro::blockingWait(
        EcRepairPipeline::run(*plan, transport, EcRepairMode::ClientPipeline, control(), executor, &observation,
                              EcRepairDelivery::ClientAppend, EcClientSourceOrder::BlockFirst));
    done = true;
  });
  SCOPE_EXIT { gate.releaseAll(); runner.join(); };
  ASSERT_TRUE(waitFor([&] { return gate.full(); }));
  EXPECT_EQ(gate.inFlight.load(), 4u);
  EXPECT_EQ(transport->reads.load(), 4u);
  // A slow source cannot prevent refill by a different worker. Hold the
  // first source until all other blocks in this window are ready to append.
  gate.release[0][3].post();
  ASSERT_TRUE(waitFor([&] { return seen[1][0].load() == 1; }));
  gate.release[0][2].post();
  gate.release[0][1].post();
  ASSERT_TRUE(waitFor([&] { return transport->reads.load() == 40 && transport->active.load() == 1; }));
  EXPECT_EQ(transport->appends.load(), 0u);
  EXPECT_EQ(transport->startedBlocks.load(), 15u);
  EXPECT_FALSE(done.load());
  gate.release[0][0].post();
  ASSERT_TRUE(waitFor([&] { return done.load(); }));
  ASSERT_OK(*result);
  const auto sample = observation.snapshot();
  EXPECT_EQ(sample.at(EcRepairPoint::BlockActor).peakActive, 4u);
  EXPECT_EQ(sample.at(EcRepairPoint::BlockActor).succeeded, 6u);
  EXPECT_EQ(sample.at(EcRepairPoint::ClientBlockAdvance).succeeded, 60u);
  EXPECT_EQ(transport->written[0], data.shards[0]);
  EXPECT_EQ(transport->written[1], data.shards[11]);
  for (auto &block : seen)
    for (auto &count : block) EXPECT_EQ(count.load(), 1u);
}

TEST(TestEcRepairPipeline, WriteFirstConservesTheWholeBudgetAcrossMixedOperations) {
  folly::CPUThreadPoolExecutor executor(1);
  auto data = repair_test::makeData(4 * kEcIntegrityBlockBytes + 17, {0, 11}, 4);
  for (uint8_t width : {2, 3, 4}) {
    SCOPED_TRACE(int(width));
    data.input.maxBlocksInFlight = width;
    auto plan = EcRepairPlan::create(data.input);
    ASSERT_OK(plan);
    auto probe = std::make_shared<WriteFirstProbe>(data);
    BatchReadGate reads{{width, uint8_t(width - 1)}};
    WriteFirstGates writes;
    writes.install(*probe);
    probe->io.beforeRead = [&](uint8_t source, uint32_t block) -> CoTryTask<void> {
      if (block < 2) co_await reads.wait(source, block);
      co_return Void{};
    };
    auto task = std::async(std::launch::async, [&] { return runWriteFirst(*plan, probe, executor); });
    SCOPE_EXIT {
      reads.releaseAll();
      writes.release();
    };
    ASSERT_TRUE(waitFor([&] { return reads.entered[0] == (1u << width) - 1; }));
    ASSERT_TRUE(writeFirstFence(executor));
    EXPECT_EQ(probe->reads.load(), width);
    EXPECT_EQ(probe->active.load(), width);
    EXPECT_EQ(probe->writes.load(), 0u);

    // Retain one read of column zero. Every other worker must refill into
    // column one. Its first W-1 reads stay suspended, leaving no spare worker.
    for (unsigned s = 1; s < width; ++s) reads.release[0][s].post();
    ASSERT_TRUE(waitFor([&] { return reads.full(); }));
    EXPECT_EQ(probe->reads.load(), 9u + width);
    EXPECT_EQ(reads.inFlight.load(), width);
    reads.release[0][0].post();
    ASSERT_TRUE(waitFor([&] { return writes.entered != 0; }));
    ASSERT_TRUE(writeFirstFence(executor));
    EXPECT_EQ(probe->writes.load(), 1u);
    EXPECT_EQ(reads.inFlight.load(), width - 1u);
    EXPECT_EQ(probe->active.load(), width);

    // The very next free worker is the second writer. There must be both
    // W-2 outstanding reads and two independent writes, consuming W in total.
    reads.release[1][0].post();
    ASSERT_TRUE(waitFor([&] { return writes.entered == 3; }));
    ASSERT_TRUE(writeFirstFence(executor));
    EXPECT_EQ(reads.inFlight.load(), width - 2u);
    EXPECT_EQ(probe->active.load(), width);
    EXPECT_EQ(probe->peak.load(), width);
    EXPECT_EQ(probe->reads.load(), 9u + width);
    EXPECT_EQ(probe->writes.load(), 2u);
    reads.releaseAll();
    if (width > 2) {
      ASSERT_TRUE(waitFor([&] { return probe->reads == 10u * width && probe->active == 2; }));
      ASSERT_TRUE(writeFirstFence(executor));
      EXPECT_EQ(probe->issued[width].load(), 0u);
      EXPECT_EQ(probe->writes.load(), 2u);
    }
    writes.release();
    ASSERT_EQ(task.wait_for(2s), std::future_status::ready);
    auto result = task.get();
    ASSERT_OK(result);
    probe->checkSuccess((*plan)->blockCount());
  }
}

TEST(TestEcRepairPipeline, BlockFirstRefillsReadersBehindCompletedBlocks) {
  folly::CPUThreadPoolExecutor executor(1);
  auto data = repair_test::makeData(5 * kEcIntegrityBlockBytes + 17, {0, 11}, 4);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  auto transport = std::make_shared<TestTransport>(data);
  BatchReadGate gate{{1, 0, 3}};
  transport->beforeRead = [&](uint8_t source, uint32_t block) -> CoTryTask<void> {
    if (block < gate.quota.size()) co_await gate.wait(source, block);
    co_return Void{};
  };
  EcRepairObservation observation;
  std::optional<Result<EcRepairSealed>> result;
  std::thread runner([&] {
    result = folly::coro::blockingWait(
        EcRepairPipeline::run(*plan, transport, EcRepairMode::ClientPipeline, control(), executor, &observation,
                              EcRepairDelivery::ClientAppend, EcClientSourceOrder::BlockFirst));
  });
  SCOPE_EXIT {
    gate.releaseAll();
    if (runner.joinable()) runner.join();
  };
  // One read of block zero is still pending. Block one is complete. If its
  // final reader waits for append, only two readers can reach block two.
  ASSERT_TRUE(waitFor([&] { return gate.full(); }));
  EXPECT_EQ(gate.inFlight.load(), 4u);
  EXPECT_EQ(transport->reads.load(), 23u);
  EXPECT_EQ(observation.snapshot().at(EcRepairPoint::OrderedAppendWait).active, 1u);
  for (unsigned i = 0; i < 3; ++i) gate.release[2][i].post();
  ASSERT_TRUE(waitFor([&] { return observation.snapshot().at(EcRepairPoint::OrderedAppendWait).active == 3; }));
  EXPECT_EQ(transport->reads.load(), 40u);
  EXPECT_EQ(transport->appends.load(), 0u);
  EXPECT_EQ(transport->startedBlocks.load(), 15u);
  gate.release[0][0].post();
  runner.join();
  ASSERT_OK(*result);
  const auto sample = observation.snapshot();
  EXPECT_EQ(sample.at(EcRepairPoint::BlockActor).peakActive, 4u);
  EXPECT_EQ(sample.at(EcRepairPoint::OrderedAppendWait).entered, 6u);
  EXPECT_EQ(sample.at(EcRepairPoint::OrderedAppendWait).succeeded, 6u);
  EXPECT_EQ(transport->reads.load(), 60u);
  EXPECT_EQ(transport->appends.load(), 12u);
  EXPECT_EQ(transport->seals.load(), 2u);
  EXPECT_EQ(transport->written[0], data.shards[0]);
  EXPECT_EQ(transport->written[1], data.shards[11]);
}

TEST(TestEcRepairPipeline, ClientSuffixKeepsOriginalBlockNumbersAndAlwaysSeals) {
  folly::CPUThreadPoolExecutor executor(4);
  auto data = repair_test::makeData(5 * kEcIntegrityBlockBytes + 37, {0, 11});
  for (uint8_t width : {1, 2, 3, 4}) {
    data.input.maxBlocksInFlight = width;
    auto plan = EcRepairPlan::create(data.input);
    ASSERT_OK(plan);
    const uint32_t count = (*plan)->blockCount();
    for (auto order : {EcClientSourceOrder::Plan, EcClientSourceOrder::Staggered, EcClientSourceOrder::BlockFirst}) {
      for (uint32_t first = 0; first <= count; ++first) {
        SCOPED_TRACE(::testing::Message() << "W=" << int(width) << " order=" << int(order) << " first=" << first);
        auto t = std::make_shared<TestTransport>(data);
        t->resumeBlock = first;
        for (uint8_t i = 0; i < 2; ++i)
          t->written[i] = data.shards[(*plan)->targets()[i]].substr(0, size_t(first) * kEcIntegrityBlockBytes);
        EcRepairObservation observation;
        auto result = folly::coro::blockingWait(EcRepairPipeline::run(
            *plan, t, EcRepairMode::ClientPipeline, control(), executor, &observation,
            EcRepairDelivery::ClientAppend, order));
        ASSERT_OK(result);
        EXPECT_EQ(result->blocks, count);
        EXPECT_EQ(t->begun.load(), 2u);
        EXPECT_EQ(t->reads.load(), 10 * (count - first));
        EXPECT_EQ(t->startedBlocks.load(), (1u << count) - (1u << first));
        EXPECT_EQ(t->appends.load(), 2 * (count - first));
        EXPECT_EQ(t->seals.load(), 2u);
        EXPECT_EQ(t->written[0], data.shards[0]);
        EXPECT_EQ(t->written[1], data.shards[11]);
        const auto sample = observation.snapshot();
        EXPECT_EQ(sample.at(EcRepairPoint::BlockActor).succeeded, count - first);
        EXPECT_LE(sample.at(EcRepairPoint::BlockActor).peakActive, width);
        EXPECT_EQ(sample.at(EcRepairPoint::OrderedAppendWait).succeeded, count - first);
      }
    }
  }
}

TEST(TestEcRepairPipeline, ClientSuffixRejectsInvalidCountsAndFailedRevalidation) {
  folly::CPUThreadPoolExecutor executor(1);
  const auto data = repair_test::makeData(kEcIntegrityBlockBytes + 37, {0});
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  for (uint32_t first : {2u, 3u, UINT32_MAX}) {
    auto t = std::make_shared<TestTransport>(data);
    t->resumeBlock = first;
    t->written[0] = data.shards[0];
    t->written[0].back() ^= 1;
    auto result = folly::coro::blockingWait(EcRepairPipeline::run(
        *plan, t, EcRepairMode::ClientPipeline, control(), executor, nullptr,
        EcRepairDelivery::ClientAppend, EcClientSourceOrder::BlockFirst));
    if (first == (*plan)->blockCount()) {
      ASSERT_ERROR(result, StatusCode::kDataCorruption);
      EXPECT_EQ(t->seals.load(), 1u);
    } else {
      ASSERT_ERROR(result, StorageCode::kEcSealOutcomeUnknown);
      EXPECT_EQ(t->seals.load(), 0u);
    }
    EXPECT_EQ(t->reads.load(), 0u);
    EXPECT_EQ(t->appends.load(), 0u);
  }
}

TEST(TestEcRepairPipeline, BlockFirstAdmissionIsRelativeToTheReconciledPrefix) {
  folly::CPUThreadPoolExecutor executor(1);
  const auto data = repair_test::makeData(8 * kEcIntegrityBlockBytes + 37, {0}, 4);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  auto t = std::make_shared<TestTransport>(data);
  t->resumeBlock = 4;
  t->written[0] = data.shards[0].substr(0, size_t(4) * kEcIntegrityBlockBytes);
  folly::coro::Baton release;
  t->beforeRead = [&](uint8_t source, uint32_t block) -> CoTryTask<void> {
    if (block == 4 && source == 0) co_await release;
    co_return Void{};
  };
  EcRepairObservation observation;
  std::optional<Result<EcRepairSealed>> result;
  std::thread runner([&] {
    result = folly::coro::blockingWait(EcRepairPipeline::run(
        *plan, t, EcRepairMode::ClientPipeline, control(), executor, &observation,
        EcRepairDelivery::ClientAppend, EcClientSourceOrder::BlockFirst));
  });
  SCOPE_EXIT {
    release.post();
    if (runner.joinable()) runner.join();
  };
  ASSERT_TRUE(waitFor([&] { return observation.snapshot().at(EcRepairPoint::OrderedAppendWait).active == 3; }));
  EXPECT_EQ(t->reads.load(), 40u);
  EXPECT_EQ(t->appends.load(), 0u);
  EXPECT_EQ(t->startedBlocks.load(), 0xf0u);
  release.post();
  runner.join();
  ASSERT_OK(*result);
  EXPECT_EQ(t->reads.load(), 50u);
  EXPECT_EQ(t->appends.load(), 5u);
  EXPECT_EQ(t->seals.load(), 1u);
  EXPECT_EQ(t->written[0], data.shards[0]);
}

TEST(TestEcRepairPipeline, BlockFirstJoinsParkedBlocksOnFailureAndCancellation) {
  folly::CPUThreadPoolExecutor executor(4);
  auto data = repair_test::makeData(4 * kEcIntegrityBlockBytes + 17, {0, 11}, 4);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  enum class Fault { Read, Cancel, Append };
  for (auto fault : {Fault::Read, Fault::Cancel, Fault::Append}) {
    SCOPED_TRACE(int(fault));
    auto transport = std::make_shared<TestTransport>(data);
    folly::coro::Baton release;
    transport->beforeRead = [&](uint8_t source, uint32_t block) -> CoTryTask<void> {
      if (source == 0 && block == 0) {
        co_await release;
        if (fault == Fault::Read) co_return makeError(StorageClientCode::kTimeout);
      }
      co_return Void{};
    };
    if (fault == Fault::Append) {
      transport->faultAt = TestTransport::FaultAt::Append;
      transport->faultAppendBlock = 1;  // First mutation of a handed-off block.
    }
    CancellationSource cancel;
    EcRepairObservation observation;
    std::optional<Result<EcRepairSealed>> result;
    std::thread runner([&] {
      result = folly::coro::blockingWait(EcRepairPipeline::run(*plan, transport, EcRepairMode::ClientPipeline,
                                                              {Clock::now() + 5s, cancel.getToken()}, executor,
                                                              &observation, EcRepairDelivery::ClientAppend,
                                                              EcClientSourceOrder::BlockFirst));
    });
    SCOPE_EXIT {
      release.post();
      if (runner.joinable()) runner.join();
    };
    ASSERT_TRUE(waitFor([&] { return observation.snapshot().at(EcRepairPoint::OrderedAppendWait).active == 3; }));
    if (fault == Fault::Cancel) cancel.requestCancellation();
    release.post();
    runner.join();
    ASSERT_FALSE(*result);
    const auto sample = observation.snapshot();
    if (fault == Fault::Append) {
      ASSERT_ERROR(*result, StorageCode::kEcSealOutcomeUnknown);
      EXPECT_EQ(transport->appends.load(), 3u);
      EXPECT_EQ(sample.at(EcRepairPoint::BlockActor).succeeded, 1u);
    } else {
      ASSERT_ERROR(*result, fault == Fault::Read ? StorageClientCode::kTimeout : StorageClientCode::kRequestCanceled);
      EXPECT_EQ(transport->appends.load(), 0u);
      EXPECT_EQ(sample.at(EcRepairPoint::BlockActor).succeeded, 0u);
    }
    EXPECT_EQ(transport->seals.load(), 0u);
    EXPECT_EQ(transport->active.load(), 0u);
    for (const auto &point : sample.points) EXPECT_EQ(point.entered, point.finished);
  }
}

TEST(TestEcRepairPipeline, BlockFirstAllErasureSetsAndWindowsMatchIndependentCodewords) {
  folly::CPUThreadPoolExecutor executor(4);
  size_t cases = 0;
  for (uint16_t first = 0; first != 12; ++first) {
    for (uint16_t second = first; second != 12; ++second) {
      std::vector<uint16_t> missing{first};
      if (second != first) missing.push_back(second);
      for (uint8_t width = 1; width <= 4; ++width) {
        SCOPED_TRACE(::testing::Message() << first << "/" << second << " W=" << int(width));
        auto data = repair_test::makeData(257, missing, width);
        auto plan = EcRepairPlan::create(data.input);
        ASSERT_OK(plan);
        auto transport = std::make_shared<TestTransport>(data);
        auto result = folly::coro::blockingWait(
            EcRepairPipeline::run(*plan, transport, EcRepairMode::ClientPipeline, control(), executor, nullptr,
                                  EcRepairDelivery::ClientAppend, EcClientSourceOrder::BlockFirst));
        ASSERT_OK(result);
        for (size_t i = 0; i != missing.size(); ++i) EXPECT_EQ(transport->written[i], data.shards[missing[i]]);
        EXPECT_EQ(transport->reads.load(), 10u);
        EXPECT_EQ(transport->active.load(), 0u);
        ++cases;
      }
    }
  }
  EXPECT_EQ(cases, 312u);

  // Exercise the final window and a short last block in the largest table.
  for (const auto &missing : {std::vector<uint16_t>{0}, std::vector<uint16_t>{0, 11}}) {
    for (uint8_t width : {1, 4}) {
      SCOPED_TRACE(::testing::Message() << "targets=" << missing.size() << " W=" << int(width));
      auto data = repair_test::makeData(15 * kEcIntegrityBlockBytes + 17, missing, width);
      auto plan = EcRepairPlan::create(data.input);
      ASSERT_OK(plan);
      auto transport = std::make_shared<TestTransport>(data);
      EcRepairObservation observation;
      auto result = folly::coro::blockingWait(
          EcRepairPipeline::run(*plan, transport, EcRepairMode::ClientPipeline, control(), executor, &observation,
                                EcRepairDelivery::ClientAppend, EcClientSourceOrder::BlockFirst));
      ASSERT_OK(result);
      for (size_t i = 0; i != missing.size(); ++i) EXPECT_EQ(transport->written[i], data.shards[missing[i]]);
      EXPECT_EQ(transport->reads.load(), 160u);
      EXPECT_EQ(transport->appends.load(), 16 * missing.size());
      EXPECT_EQ(transport->active.load(), 0u);
      const auto sample = observation.snapshot();
      EXPECT_LE(sample.at(EcRepairPoint::BlockActor).peakActive, width);
      EXPECT_EQ(sample.at(EcRepairPoint::ClientBlockAdvance).succeeded, 160u);
      uint64_t first = 0;
      for (auto n : sample.clientFirstValidatedSource) first += n;
      EXPECT_EQ(first, 16u);
    }
  }
}

TEST(TestEcRepairPipeline, BlockFirstPreservesSuppliedBytesAndCanonicalLastShardPadding) {
  constexpr uint32_t width = kEcIntegrityBlockBytes + 31;
  std::string payload(9 * width + 17, '\0');
  for (size_t i = 0; i < payload.size(); i += 13) payload[i] = char(i / 13);
  payload.back() = char(0xff);
  ASSERT_THROW(repair_test::makeData(width, {9, 10}, 3, payload.size() - 1, payload), std::invalid_argument);
  const auto data = repair_test::makeData(width, {9, 10}, 3, payload.size(), payload);
  ASSERT_EQ(data.logical, payload);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  auto transport = std::make_shared<TestTransport>(data);
  folly::CPUThreadPoolExecutor executor(3);
  auto result = folly::coro::blockingWait(
      EcRepairPipeline::run(*plan, transport, EcRepairMode::ClientPipeline, control(), executor, nullptr,
                            EcRepairDelivery::ClientAppend, EcClientSourceOrder::BlockFirst));
  ASSERT_OK(result);
  EXPECT_EQ(transport->written[0], payload.substr(9 * width) + std::string(width - 17, '\0'));
  EXPECT_EQ(transport->written[1], data.shards[10]);
}

// The full physical codeword and its descriptors agree. The logical extent
// and its SHA exclude the final nonzero byte of the input.
repair_test::Data nonzeroRepairTail(uint32_t width, std::vector<uint16_t> missing, uint32_t logical) {
  const std::string payload(logical, 'X');
  auto original = repair_test::makeData(width, missing, 2, logical, payload);
  auto data = repair_test::makeData(width, missing, 2, logical + 1, payload + '!');
  data.logical = payload;
  data.input.logicalLength = logical;
  data.input.logicalSha256 = original.input.logicalSha256;
  return data;
}

void checkRepairPrefix(uint32_t width, const std::vector<uint16_t> &missing, uint32_t logical) {
  SCOPED_TRACE(::testing::Message() << width << "/" << logical << "/" << missing[0] << "/" << missing.back());
  auto data = repair_test::makeData(width, missing, 4, logical ? logical : uint64_t{10} * width);
  // The zero field denotes an unknown boundary. Keep the full nonzero input.
  if (!logical) data.input.logicalLength = 0;
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  for (uint32_t b = 0; b < (*plan)->blockCount(); ++b) {
    auto step = EcRepairBlockCore::begin(**plan, b);
    ASSERT_OK(step);
    auto expected = *step;
    ec_client_detail::BlockSlot slot;
    slot.block = EcRepairBlockCore::begin(**plan, b);
    ASSERT_OK(slot.block);
    for (uint8_t p = 0; p < 10; ++p) {
      const auto &source = data.input.sources[p];
      const auto full = repair_test::blockBytes(data, source, b);
      // This public arithmetic route always runs on the full original block.
      auto delta = EcCodec::contribute((*plan)->healthy(), (*plan)->targets(), source.identity.shard, full);
      ASSERT_OK(delta);
      ASSERT_EQ(delta->size(), missing.size());
      for (size_t row = 0; row < missing.size(); ++row) {
        ASSERT_EQ((*delta)[row].size(), full.size());
        for (size_t j = 0; j < full.size(); ++j) expected.outputs[row][j] ^= (*delta)[row][j];
      }
      expected.contributorMask |= uint16_t{1} << p;
      ++expected.nextHelper;
      step = EcRepairBlockCore::advance(**plan, p, std::move(*step), full);
      ASSERT_OK(step);
      ASSERT_EQ(step->outputs, expected.outputs);
      ASSERT_EQ(step->contributorMask, expected.contributorMask);
      ASSERT_EQ(step->nextHelper, expected.nextHelper);
      auto digest = EcRepairBlockCore::digestPacket(**plan, *step);
      auto gold = EcRepairBlockCore::digestPacket(**plan, expected);
      ASSERT_OK(digest);
      ASSERT_OK(gold);
      ASSERT_EQ(*digest, *gold);
      const uint8_t other = 9 - p;
      const auto reversed = repair_test::blockBytes(data, data.input.sources[other], b);
      ASSERT_RESULT_EQ(p + 1, slot.accumulate(**plan, b, other, reversed));
    }
    ASSERT_OK(EcRepairBlockCore::validateComplete(**plan, *step));
    ASSERT_OK(slot.block);
    ASSERT_OK(EcRepairBlockCore::validateComplete(**plan, *slot.block));
    ASSERT_EQ(step->outputs, slot.block->outputs);
    for (size_t row = 0; row < missing.size(); ++row) {
      // makeData uses independent polynomial reduction for the reference codeword.
      const auto bytes = repair_test::blockBytes(data, data.input.targets[row], b);
      ASSERT_EQ(bytes, step->outputs[row]);
    }
  }
}

TEST(TestEcRepairPipeline, VerifiedPrefixPreservesEveryPartialSumAndPacketDigest) {
  for (uint16_t a = 0; a < 12; ++a) {
    for (uint16_t b = a; b < 12; ++b) {
      const auto missing = a == b ? std::vector<uint16_t>{a} : std::vector<uint16_t>{b, a};
      for (uint32_t logical : {0u, 1u, 63u, 64u, 65u, 128u, 129u, 130u, 193u, 1225u, 1290u}) {
        ASSERT_NO_FATAL_FAILURE(checkRepairPrefix(129, missing, logical));
      }
    }
  }
  constexpr uint32_t B = kEcIntegrityBlockBytes;
  for (const auto &missing : std::vector<std::vector<uint16_t>>{{0, 11}, {10, 11}, {0, 9}, {11}}) {
    for (uint32_t length : {B, B + 1, B + 63, B + 64, B + 65, 2 * B + 65, 9 * (B + 65) + B + 1}) {
      ASSERT_NO_FATAL_FAILURE(checkRepairPrefix(B + 65, missing, length));
    }
  }
  ASSERT_NO_FATAL_FAILURE(checkRepairPrefix(16 * B, {0, 11}, 2 * B));
}

TEST(TestEcRepairPipeline, VerifiedPrefixStillChecksFirstExcludedByteOfSecondBlock) {
  constexpr uint32_t B = kEcIntegrityBlockBytes;
  for (uint32_t logical : {B, B + 1, B + 63, B + 64}) {
    for (uint16_t shard : {0, 10}) {
      SCOPED_TRACE(::testing::Message() << logical << "/" << shard);
      auto data = nonzeroRepairTail(B + 65, {9, 11}, logical);
      auto &sources = data.input.sources;
      auto which = std::find_if(sources.begin(), sources.end(), [shard](const auto &s) {
        return s.identity.shard == shard;
      });
      ASSERT_NE(which, sources.end());
      if (which != sources.begin()) std::iter_swap(which, sources.begin());
      auto plan = EcRepairPlan::create(data.input);
      ASSERT_OK(plan);
      const auto &selected = sources.front();
      const auto bytes = repair_test::blockBytes(data, selected, 1);
      ASSERT_OK(verifyEcIntegrityBlock(selected.identity, selected.integrity, 1, bytes));
      ASSERT_NE(bytes[logical - B], 0);
      ec_client_detail::BlockSlot slot;
      slot.block = EcRepairBlockCore::begin(**plan, 1);
      ASSERT_OK(slot.block);
      const auto before = *slot.block;
      ASSERT_ERROR(EcRepairBlockCore::advance(**plan, 0, before, bytes), StatusCode::kDataCorruption);
      ASSERT_ERROR(slot.accumulate(**plan, 1, 0, bytes), StatusCode::kDataCorruption);
      ASSERT_OK(slot.block);
      ASSERT_EQ(slot.block->outputs, before.outputs);
      ASSERT_EQ(slot.block->contributorMask, 0u);
      ASSERT_EQ(slot.block->nextHelper, 0u);
    }
  }
}

TEST(TestEcRepairPipeline, RejectsNonzeroRepairSourceTailsBeforeAppend) {
  using Mode = EcRepairMode;
  using Order = EcClientSourceOrder;
  using Delivery = EcRepairDelivery;
  struct Trial {
    uint16_t source;
    std::vector<uint16_t> missing;
    uint32_t logical;
  };
  struct TailPath {
    Mode mode;
    Order order = Order::Plan;
    Delivery delivery = Delivery::ClientAppend;
  };
  folly::CPUThreadPoolExecutor executor(2);
  for (const auto &trial : {Trial{11, {0, 1}, 1}, Trial{10, {0, 11}, 1},
                            Trial{1, {10, 11}, 3}, Trial{9, {10, 11}, 18}}) {
    SCOPED_TRACE(trial.source);
    auto data = nonzeroRepairTail(2, trial.missing, trial.logical);
    auto &sources = data.input.sources;
    auto found = std::find_if(sources.begin(), sources.end(), [&](const auto &f) {
      return f.identity.shard == trial.source;
    });
    ASSERT_NE(found, sources.end());
    if (found != sources.begin()) std::iter_swap(sources.begin(), found);
    auto plan = EcRepairPlan::create(data.input);
    ASSERT_OK(plan);
    const auto bytes = repair_test::blockBytes(data, sources.front(), 0);
    ASSERT_OK(verifyEcIntegrityBlock(sources.front().identity, sources.front().integrity, 0, bytes));
    auto first = EcRepairBlockCore::begin(**plan, 0);
    ASSERT_OK(first);
    // Isolate a single contribution, before target validation could fail.
    ASSERT_ERROR(EcRepairBlockCore::advance(**plan, 0, *first, bytes), StatusCode::kDataCorruption);
    ASSERT_ERROR(accumulateClientSource(**plan, 0, *first, bytes), StatusCode::kDataCorruption);
    ec_client_detail::BlockSlot slot;
    slot.block = EcRepairBlockCore::begin(**plan, 0);
    ASSERT_OK(slot.block);
    ASSERT_ERROR(slot.accumulate(**plan, 0, 0, bytes), StatusCode::kDataCorruption);
    ASSERT_OK(slot.block);
    EXPECT_EQ(slot.block->contributorMask, 0u);
    for (auto path : {TailPath{Mode::CentralSerial}, TailPath{Mode::ClientPipeline},
                      TailPath{Mode::ClientPipeline, Order::BlockFirst}, TailPath{Mode::HelperChain},
                      TailPath{Mode::HelperChain, Order::Plan, Delivery::HelperDirect}}) {
      SCOPED_TRACE(::testing::Message() << int(path.mode) << "/" << int(path.order) << "/" << int(path.delivery));
      auto transport = std::make_shared<TestTransport>(data);
      transport->allowDirect = true;
      auto result = folly::coro::blockingWait(
          EcRepairPipeline::run(*plan, transport, path.mode, control(), executor, nullptr, path.delivery, path.order));
      ASSERT_ERROR(result, StatusCode::kDataCorruption);
      EXPECT_EQ(transport->appendCalls.load(), 0u);
      EXPECT_EQ(transport->directWrites.load(), 0u);
      EXPECT_EQ(transport->seals.load(), 0u);
      EXPECT_EQ(transport->active.load(), 0u);
    }
  }
}

TEST(TestEcRepairPipeline, RejectsNonzeroCompletedTailsInBothRepresentations) {
  constexpr uint32_t B = kEcIntegrityBlockBytes;
  struct Trial {
    uint16_t target;
    uint32_t logical;
  };
  // Isolate target validation from any earlier source checks.
  // Check both the first and the last byte of a short final block.
  for (auto trial : {Trial{0, B}, Trial{1, 2 * B + 13}, Trial{10, B + 6}, Trial{11, B}}) {
    SCOPED_TRACE(trial.target);
    auto data = nonzeroRepairTail(B + 7, {trial.target}, trial.logical);
    auto plan = EcRepairPlan::create(data.input);
    ASSERT_OK(plan);
    auto result = EcRepairBlockCore::begin(**plan, 1);
    ASSERT_OK(result);
    const auto &target = data.input.targets[0];
    result->nextHelper = 10;
    result->contributorMask = 0x3ff;
    result->outputs[0] = repair_test::blockBytes(data, target, 1);
    ASSERT_OK(verifyEcIntegrityBlock(target.identity, target.integrity, 1, result->outputs[0]));
    ASSERT_OK(EcRepairBlockCore::validate(**plan, *result, 10));
    ASSERT_ERROR(EcRepairBlockCore::validateComplete(**plan, *result), StatusCode::kDataCorruption);
    ASSERT_ERROR(EcRepairBlockCore::validateComplete(**plan, helperPacket(*result)), StatusCode::kDataCorruption);
  }
}

TEST(TestEcRepairPipeline, PreservesPartialParityAndUnknownLogicalLength) {
  constexpr uint32_t B = kEcIntegrityBlockBytes, width = B + 7;
  folly::CPUThreadPoolExecutor executor(2);
  for (uint32_t logical : {0u, B, B + 1, width, width + 1}) {
    SCOPED_TRACE(logical);
    // For width + 1, row 1 ends at byte 1, while both parity rows
    // still have nonzero bytes through the last byte of row 0.
    const std::string payload(logical, 'X');
    auto data = repair_test::makeData(width, {1, 10}, 2, logical, payload);
    auto plan = EcRepairPlan::create(data.input);
    ASSERT_OK(plan);
    for (const auto mode : {EcRepairMode::CentralSerial, EcRepairMode::ClientPipeline, EcRepairMode::HelperChain}) {
      auto transport = std::make_shared<TestTransport>(data);
      auto result = folly::coro::blockingWait(EcRepairPipeline::run(*plan, transport, mode, control(), executor));
      ASSERT_OK(result);
      EXPECT_EQ(transport->written[0], data.shards[1]);
      EXPECT_EQ(transport->written[1], data.shards[10]);
    }
  }
  // Length zero also represents an unknown boundary in block-only plans.
  // Preserve nonzero contributions and both completed outputs in that case.
  auto opaque = repair_test::makeData(2, {0, 11}, 2, 2, "X!");
  opaque.input.logicalLength = 0;
  auto plan = EcRepairPlan::create(opaque.input);
  ASSERT_OK(plan);
  auto transport = std::make_shared<TestTransport>(opaque);
  auto result = folly::coro::blockingWait(
      EcRepairPipeline::run(*plan, transport, EcRepairMode::ClientPipeline, control(), executor, nullptr,
                            EcRepairDelivery::ClientAppend, EcClientSourceOrder::BlockFirst));
  ASSERT_OK(result);
  EXPECT_EQ(transport->written[0], opaque.shards[0]);
  EXPECT_EQ(transport->written[1], opaque.shards[11]);
}

TEST(TestEcRepairPipeline, LocalCompletionOrderCannotWeakenHelperPrefixChecks) {
  auto data = repair_test::makeData(257);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  auto first = EcRepairBlockCore::begin(**plan, 0);
  ASSERT_OK(first);
  auto piece = [&](uint8_t i) { return repair_test::blockBytes(data, (*plan)->input().sources[i], 0); };
  auto next = accumulateClientSource(**plan, 9, *first, piece(9));
  ASSERT_OK(next);
  ASSERT_ERROR(EcRepairBlockCore::validate(**plan, *next, 1), StatusCode::kInvalidArg);
  ASSERT_ERROR(EcRepairBlockCore::advance(**plan, 1, *next, piece(1)), StatusCode::kInvalidArg);
  ASSERT_ERROR(accumulateClientSource(**plan, 9, *next, piece(9)), StatusCode::kInvalidArg);
  ASSERT_ERROR(accumulateClientSource(**plan, 10, *next, piece(0)), StatusCode::kInvalidArg);
  auto bad = *next;
  bad.contributorMask |= 1u << 10;
  ++bad.nextHelper;
  ASSERT_ERROR(accumulateClientSource(**plan, 0, bad, piece(0)), StatusCode::kInvalidArg);
  bad = *next;
  bad.nextHelper = 2;
  ASSERT_ERROR(accumulateClientSource(**plan, 0, bad, piece(0)), StatusCode::kInvalidArg);
  auto corrupt = piece(0);
  corrupt.front() ^= 1;
  EXPECT_FALSE(accumulateClientSource(**plan, 0, *next, corrupt));
  for (uint8_t i : {7, 1, 0, 8, 3, 2, 5, 6, 4}) {
    next = accumulateClientSource(**plan, i, std::move(*next), piece(i));
    ASSERT_OK(next);
  }
  ASSERT_OK(EcRepairBlockCore::validateComplete(**plan, *next));
  EXPECT_EQ(next->outputs[0], data.shards[0]);
  EXPECT_EQ(next->outputs[1], data.shards[11]);

  // A valid read ticket alone cannot authorize an update to another block
  // or plan, even with identical source bytes and matching block lengths.
  auto pair = repair_test::makeData(2 * kEcIntegrityBlockBytes);
  auto original = EcRepairPlan::create(pair.input);
  ASSERT_OK(original);
  ++pair.input.baseRevision;
  auto changed = EcRepairPlan::create(pair.input);
  ASSERT_OK(changed);
  ec_client_detail::BlockSlot slot;
  slot.block = EcRepairBlockCore::begin(**original, 0);
  ASSERT_OK(slot.block);
  const auto source = [&](uint8_t pos, uint32_t index) {
    return repair_test::blockBytes(pair, (*original)->input().sources[pos], index);
  };
  const auto bytes = source(9, 0);
  ASSERT_ERROR(slot.accumulate(**original, 0, 10, bytes), StatusCode::kInvalidArg);
  ASSERT_ERROR(slot.accumulate(**original, 1, 9, source(9, 1)), StatusCode::kInvalidArg);
  ASSERT_ERROR(slot.accumulate(**changed, 0, 9, bytes), StatusCode::kInvalidArg);
  ASSERT_ERROR(slot.accumulate(**original, 0, 9, source(9, 1)), StatusCode::kDataCorruption);
  ASSERT_ERROR(slot.accumulate(**original, 0, 9, std::string_view(bytes).substr(1)), StatusCode::kInvalidArg);
  ASSERT_RESULT_EQ(1, slot.accumulate(**original, 0, 9, bytes));
  ASSERT_ERROR(slot.accumulate(**original, 0, 9, bytes), StatusCode::kInvalidArg);
  ASSERT_ERROR(EcRepairBlockCore::validate(**original, *slot.block, 1), StatusCode::kInvalidArg);
  for (uint8_t i = 0; i != 9; ++i) {
    ASSERT_RESULT_EQ(i + 2, slot.accumulate(**original, 0, i, source(i, 0)));
  }
  ASSERT_OK(EcRepairBlockCore::validateComplete(**original, *slot.block));
  EXPECT_EQ(slot.block->outputs[0], pair.shards[0].substr(0, kEcIntegrityBlockBytes));
  EXPECT_EQ(slot.block->outputs[1], pair.shards[11].substr(0, kEcIntegrityBlockBytes));

  // Release ten readers together. A corrupt contribution cannot change
  // either accumulator, even with other valid contributions in flight.
  ec_client_detail::BlockSlot concurrent;
  concurrent.block = EcRepairBlockCore::begin(**original, 1);
  ASSERT_OK(concurrent.block);
  std::promise<void> start;
  auto begin = start.get_future().share();
  std::array<std::future<Result<uint8_t>>, 10> workers;
  constexpr uint8_t corruptSource = 4;
  for (uint8_t i = 0; i != workers.size(); ++i) {
    workers[i] = std::async(std::launch::async, [&, i, begin]() -> Result<uint8_t> {
      std::string block = source(i, 1);
      if (i == corruptSource) block.back() ^= 1;
      if (begin.wait_for(5s) != std::future_status::ready) return makeError(StorageClientCode::kTimeout);
      return concurrent.accumulate(**original, 1, i, block);
    });
  }
  start.set_value();
  uint16_t counts = 0;
  for (uint8_t i = 0; i != workers.size(); ++i) {
    auto count = workers[i].get();
    if (i == corruptSource) {
      ASSERT_ERROR(count, StatusCode::kDataCorruption);
    } else {
      ASSERT_OK(count);
      ASSERT_GE(*count, 1u);
      ASSERT_LT(*count, 10u);
      counts |= uint16_t{1} << *count;
    }
  }
  ASSERT_EQ(counts, 0x3feu);
  ASSERT_OK(concurrent.block);
  ASSERT_EQ(concurrent.block->contributorMask, 0x3ffu ^ (1u << corruptSource));
  ASSERT_RESULT_EQ(10, concurrent.accumulate(**original, 1, corruptSource, source(corruptSource, 1)));
  ASSERT_OK(EcRepairBlockCore::validateComplete(**original, *concurrent.block));
  EXPECT_EQ(concurrent.block->outputs[0], pair.shards[0].substr(kEcIntegrityBlockBytes));
  EXPECT_EQ(concurrent.block->outputs[1], pair.shards[11].substr(kEcIntegrityBlockBytes));
}

TEST(TestEcRepairPipeline, BlockFirstJoinsFailuresAndPreservesUnconfirmedAppends) {
  folly::CPUThreadPoolExecutor executor(1);
  auto data = repair_test::makeData(2 * kEcIntegrityBlockBytes + 7, {0}, 2);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  for (int mode = 0; mode < 4; ++mode) {
    SCOPED_TRACE(mode);
    auto transport = std::make_shared<TestTransport>(data);
    if (mode == 0) {
      transport->readFailureDuringAppend = TestTransport::ConcurrentReadFailure::Timeout;
      transport->failAppend = true;
    }
    if (mode == 1) transport->corruptFirstAfterSecondStarts = true;
    if (mode == 2) transport->faultAt = TestTransport::FaultAt::Read;
    CancellationSource cancel;
    if (mode == 3) {
      transport->beforeRead = [&](uint8_t, uint32_t) -> CoTryTask<void> {
        cancel.requestCancellation();
        co_return Void{};
      };
    }
    EcRepairObservation observation;
    const EcRepairControl ctl{Clock::now() + 5s, cancel.getToken()};
    auto result = folly::coro::blockingWait(
        EcRepairPipeline::run(*plan, transport, EcRepairMode::ClientPipeline, ctl, executor, &observation,
                              EcRepairDelivery::ClientAppend, EcClientSourceOrder::BlockFirst));
    ASSERT_FALSE(result);
    if (mode == 0) {
      ASSERT_ERROR(result, StorageCode::kEcSealOutcomeUnknown);
      EXPECT_TRUE(transport->firstAppendEntered.load());
    } else {
      EXPECT_EQ(transport->appends.load(), 0u);
      if (mode == 1) EXPECT_EQ(transport->startedBlocks.load(), 3u);
      if (mode == 2) { ASSERT_ERROR(result, StatusCode::kNotEnoughMemory); }
      if (mode == 3) { ASSERT_ERROR(result, StorageClientCode::kRequestCanceled); }
    }
    EXPECT_EQ(transport->active.load(), 0u);
    EXPECT_EQ(transport->seals.load(), 0u);
    for (const auto &point : observation.snapshot().points) EXPECT_EQ(point.entered, point.finished);
  }
}

TEST(TestEcRepairPipeline, BlockFirstPreservesUnconfirmedAppendWithoutMessage) {
  // Losing the payload or copying it would both change the original outcome.
  struct Cause {
    Cause() = default;
    Cause(const Cause &) { throw std::bad_alloc(); }
  };
  folly::CPUThreadPoolExecutor executor(1);
  auto data = repair_test::makeData(kEcIntegrityBlockBytes + 7, {0, 11}, 2);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  for (auto order : {EcClientSourceOrder::Plan, EcClientSourceOrder::BlockFirst}) {
    for (bool withCause : {false, true}) {
      SCOPED_TRACE(::testing::Message() << int(order) << "/" << withCause);
      auto peer = std::make_shared<TestTransport>(data);
      peer->firstAppendErrorAfterWrite.emplace(StorageCode::kEcSealOutcomeUnknown);
      if (withCause) peer->firstAppendErrorAfterWrite->emplacePayload<Cause>();
      peer->readFailureDuringAppend = TestTransport::ConcurrentReadFailure::Timeout;
      auto result = folly::coro::blockingWait(
          EcRepairPipeline::run(*plan, peer, EcRepairMode::ClientPipeline, control(), executor, nullptr,
                                EcRepairDelivery::ClientAppend, order));
      ASSERT_ERROR(result, StorageCode::kEcSealOutcomeUnknown);
      EXPECT_TRUE(result.error().message().empty());
      ASSERT_EQ(result.error().hasPayload(), withCause);
      if (withCause) {
        EXPECT_NE(result.error().payload<Cause>(), nullptr);
      }
      EXPECT_EQ(peer->startedBlocks.load(), 3u);
      EXPECT_EQ(peer->appendCalls.load(), 1u);
      EXPECT_EQ(peer->written[0], data.shards[0].substr(0, kEcIntegrityBlockBytes));
      EXPECT_TRUE(peer->written[1].empty());
      EXPECT_EQ(peer->seals.load(), 0u);
      EXPECT_EQ(peer->active.load(), 0u);
    }
  }
}

TEST(TestEcRepairPipeline, ReadExceptionsWakeParkedWorkersAndKeepDiagnostics) {
  folly::CPUThreadPoolExecutor executor(1);
  auto data = repair_test::makeData(2 * kEcIntegrityBlockBytes + 7, {0, 11}, 2);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  struct Entry {
    EcRepairMode mode;
    EcClientSourceOrder order;
    EcClientAppendPolicy policy;
  };
  const Entry entries[] = {
      {EcRepairMode::CentralSerial, EcClientSourceOrder::Plan, EcClientAppendPolicy::Sequential},
      {EcRepairMode::ClientPipeline, EcClientSourceOrder::Plan, EcClientAppendPolicy::Sequential},
      {EcRepairMode::ClientPipeline, EcClientSourceOrder::BlockFirst, EcClientAppendPolicy::Sequential},
      {EcRepairMode::ClientPipeline, EcClientSourceOrder::BlockFirst, EcClientAppendPolicy::WriteFirst}};
  for (const auto &entry : entries) {
    for (bool standard : {false, true}) {
      SCOPED_TRACE(::testing::Message() << int(entry.mode) << "/" << int(entry.order) << "/" << int(entry.policy)
                                       << "/" << standard);
      const bool serial = entry.mode == EcRepairMode::CentralSerial;
      auto peer = std::make_shared<TestTransport>(data);
      folly::coro::Baton release;
      peer->beforeRead = [&](uint8_t source, uint32_t block) -> CoTryTask<void> {
        if (source == 0 && block == 0) {
          co_await release;
          if (standard) throw std::runtime_error("read failed");
          throw 17;
        }
        co_return Void{};
      };
      EcRepairObservation observation;
      auto task = std::async(std::launch::async, [&] {
        return folly::coro::blockingWait(EcRepairPipeline::run(*plan, peer, entry.mode, control(), executor,
                                                               &observation, EcRepairDelivery::ClientAppend,
                                                               entry.order, entry.policy));
      });
      SCOPE_EXIT { release.post(); };
      if (!serial) {
        // The second column is complete. Its worker now needs either the first
        // append, a free column, or the first column's compute notification.
        ASSERT_TRUE(waitFor([&] { return observation.snapshot().at(EcRepairPoint::OrderedAppendWait).active == 1; }));
        ASSERT_TRUE(writeFirstFence(executor));
        EXPECT_EQ(task.wait_for(0ms), std::future_status::timeout);
      }
      release.post();
      ASSERT_EQ(task.wait_for(2s), std::future_status::ready);
      auto result = task.get();
      ASSERT_ERROR(result, StatusCode::kIOError);
      if (serial) {
        EXPECT_EQ(result.error().message(), standard ? "EC repair raised an exception; retain stages for reconciliation"
                                                     : "EC repair raised an unknown exception; retain stages");
      } else {
        EXPECT_EQ(result.error().message(), standard ? "EC repair child raised an exception"
                                                     : "EC repair child raised an unknown exception");
      }
      EXPECT_EQ(peer->active.load(), 0u);
      EXPECT_EQ(peer->appendCalls.load(), 0u);
      EXPECT_EQ(peer->seals.load(), 0u);
      const auto sample = observation.snapshot();
      EXPECT_EQ(sample.at(EcRepairPoint::OrderedAppendWait).entered, serial ? 0u : 1u);
      EXPECT_EQ(sample.at(EcRepairPoint::OrderedAppendWait).succeeded, 0u);
      for (const auto &point : sample.points) {
        EXPECT_EQ(point.active, 0u);
        EXPECT_EQ(point.entered, point.finished);
      }
    }
  }
}

TEST(TestEcRepairPipeline, BatchedReadExceptionJoinsBothActorsAndPreservesSourceErrorOrder) {
  // One executor thread makes release of the other actor run after the first
  // actor's error has unwound. Batons still let all four reads enter.
  folly::CPUThreadPoolExecutor executor(1);
  auto data = repair_test::makeData(kEcIntegrityBlockBytes + 7, {0}, 4);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  for (bool earlierSourceFails : {false, true}) {
    BatchReadGate gate{{2, 2}};
    auto transport = std::make_shared<TestTransport>(data);
    transport->beforeRead = [&](uint8_t source, uint32_t block) -> CoTryTask<void> {
      co_await gate.wait(source, block);
      if (block == 0 && source == 1) throw std::bad_alloc();
      if (block == 0 && source == 0 && earlierSourceFails)
        co_return makeError(StatusCode::kDataCorruption, "earlier source failed");
      co_return Void{};
    };
    EcRepairObservation observation;
    std::optional<Result<EcRepairSealed>> result;
    std::atomic<bool> done{false};
    std::thread runner([&] {
      result = folly::coro::blockingWait(EcRepairPipeline::run(*plan, transport, EcRepairMode::ClientPipeline,
                                                              control(), executor, &observation));
      done = true;
    });
    SCOPE_EXIT { gate.releaseAll(); runner.join(); };
    ASSERT_TRUE(waitFor([&] { return gate.full(); }));
    gate.release[0][1].post();
    ASSERT_TRUE(waitFor([&] { return transport->active.load() == 3; }));
    EXPECT_EQ(observation.snapshot().at(EcRepairPoint::BlockActor).finished, 0);
    gate.release[0][0].post();
    ASSERT_TRUE(waitFor([&] { return observation.snapshot().at(EcRepairPoint::BlockActor).finished == 1; }));
    EXPECT_FALSE(done);
    EXPECT_EQ(gate.inFlight.load(), 2);
    gate.releaseAll();
    ASSERT_TRUE(waitFor([&] { return done.load(); }));
    ASSERT_TRUE(result.has_value());
    ASSERT_ERROR(*result, earlierSourceFails ? StatusCode::kDataCorruption : StatusCode::kNotEnoughMemory);
    EXPECT_EQ(transport->active.load(), 0);
    EXPECT_EQ(transport->reads.load(), 4);
    EXPECT_EQ(transport->appends.load(), 0);
    EXPECT_EQ(transport->seals.load(), 0);
  }
}

TEST(TestEcRepairPipeline, BatchedReadCancellationJoinsSubmittedReadsWithoutRefill) {
  folly::CPUThreadPoolExecutor executor(2);
  auto data = repair_test::makeData(31, {0}, 4);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  BatchReadGate gate{{4}};
  auto transport = std::make_shared<TestTransport>(data);
  transport->beforeRead = [&](uint8_t source, uint32_t block) -> CoTryTask<void> {
    co_await gate.wait(source, block);
    // This result returns after cancellation. The serial policy checks the
    // control before moving on from source zero to this later source.
    if (source == 2) co_return makeError(StatusCode::kDataCorruption, "late source failure");
    co_return Void{};
  };
  CancellationSource cancel;
  auto options = control();
  options.cancellation = cancel.getToken();
  std::optional<Result<EcRepairSealed>> result;
  std::atomic<bool> done{false};
  std::thread runner([&] {
    result = folly::coro::blockingWait(EcRepairPipeline::run(*plan, transport, EcRepairMode::ClientPipeline,
                                                            options, executor));
    done = true;
  });
  SCOPE_EXIT { gate.releaseAll(); runner.join(); };
  ASSERT_TRUE(waitFor([&] { return gate.full(); }));
  cancel.requestCancellation();
  for (unsigned source = 0; source < 3; ++source) gate.release[0][source].post();
  ASSERT_TRUE(waitFor([&] { return transport->active.load() == 1; }));
  EXPECT_FALSE(done);
  gate.releaseAll();
  ASSERT_TRUE(waitFor([&] { return done.load(); }));
  ASSERT_TRUE(result.has_value());
  ASSERT_ERROR(*result, StorageClientCode::kRequestCanceled);
  EXPECT_EQ(transport->reads.load(), 4);
  EXPECT_EQ(transport->active.load(), 0);
  EXPECT_EQ(transport->appends.load(), 0);
  EXPECT_EQ(transport->seals.load(), 0);
}

void mutationExceptionCase(TestTransport::FaultAt point) {
  folly::CPUThreadPoolExecutor executor(2);
  auto data = repair_test::makeData(31, {0});
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  for (auto mode : {EcRepairMode::CentralSerial, EcRepairMode::ClientPipeline, EcRepairMode::HelperChain}) {
    for (auto kind : {TestTransport::FaultKind::BadAlloc,
                      TestTransport::FaultKind::Standard,
                      TestTransport::FaultKind::Status,
                      TestTransport::FaultKind::NonStandard}) {
      auto transport = std::make_shared<TestTransport>(data);
      transport->faultAt = point;
      transport->faultKind = kind;
      auto result = folly::coro::blockingWait(EcRepairPipeline::run(*plan, transport, mode, control(), executor));
      ASSERT_ERROR(result, StorageCode::kEcSealOutcomeUnknown);
      ASSERT_TRUE(result.error().hasPayload());
      const auto cause = result.error().payload<Status>();
      ASSERT_NE(cause, nullptr);
      EXPECT_EQ(cause->code(),
                kind == TestTransport::FaultKind::BadAlloc ? StatusCode::kNotEnoughMemory
                : kind == TestTransport::FaultKind::Status ? StatusCode::kDataCorruption
                                                           : StatusCode::kIOError);
      EXPECT_FALSE(cause->message().empty());
      EXPECT_EQ(transport->faults.load(), 1);
      EXPECT_EQ(transport->begun.load(), 1);
      EXPECT_EQ(transport->active.load(), 0);
      EXPECT_EQ(transport->appends.load(), point == TestTransport::FaultAt::Begin ? 0 : 1);
      EXPECT_EQ(transport->seals.load(), point == TestTransport::FaultAt::Seal ? 1 : 0);
    }
  }
}

TEST(TestEcRepairPipeline, EnteredBeginExceptionsRetainUnknownOutcomeAndCause) {
  mutationExceptionCase(TestTransport::FaultAt::Begin);
}
TEST(TestEcRepairPipeline, EnteredAppendExceptionsRetainUnknownOutcomeAndCause) {
  mutationExceptionCase(TestTransport::FaultAt::Append);
}
TEST(TestEcRepairPipeline, EnteredSealExceptionsRetainUnknownOutcomeAndCause) {
  mutationExceptionCase(TestTransport::FaultAt::Seal);
}

TEST(TestEcRepairPipeline, ReadAllocationFailureIsNotClassifiedAsUnknownMutation) {
  folly::CPUThreadPoolExecutor executor(2);
  auto data = repair_test::makeData(31, {0});
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  for (auto mode : {EcRepairMode::CentralSerial, EcRepairMode::ClientPipeline}) {
    auto transport = std::make_shared<TestTransport>(data);
    transport->faultAt = TestTransport::FaultAt::Read;
    auto result = folly::coro::blockingWait(EcRepairPipeline::run(*plan, transport, mode, control(), executor));
    ASSERT_ERROR(result, StatusCode::kNotEnoughMemory);
    EXPECT_EQ(transport->begun.load(), 1);  // This earlier Begin returned a known success.
    EXPECT_EQ(transport->appends.load(), 0);
    EXPECT_EQ(transport->seals.load(), 0);
    EXPECT_EQ(transport->active.load(), 0);
  }
}

TEST(TestEcRepairPipeline, AppendExceptionStillJoinsAnotherStartedRead) {
  folly::CPUThreadPoolExecutor executor(2);
  auto data = repair_test::makeData(kEcIntegrityBlockBytes + 7, {0}, 2);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  auto transport = std::make_shared<TestTransport>(data);
  transport->faultAt = TestTransport::FaultAt::Append;
  transport->holdReadAcrossAppendException = true;
  EcRepairObservation observation;
  std::optional<Result<EcRepairSealed>> result;
  std::atomic<bool> done{false};
  std::thread runner([&] {
    result = folly::coro::blockingWait(
        EcRepairPipeline::run(*plan, transport, EcRepairMode::ClientPipeline, control(), executor, &observation));
    done = true;
  });
  SCOPE_EXIT {
    transport->releaseSecondRead.post();
    runner.join();
  };
  folly::coro::blockingWait([&]() -> CoTask<void> { co_await transport->exceptionEntered; }());
  EXPECT_FALSE(done);
  EXPECT_GE(transport->active.load(), 1);
  transport->releaseSecondRead.post();
  ASSERT_TRUE(waitFor([&] { return done.load(); }));
  ASSERT_TRUE(result.has_value());
  const auto sample = observation.snapshot();
  EXPECT_FALSE(sample.overflow);
  EXPECT_FALSE(sample.clockAnomaly);
  for (const auto &point : sample.points) {
    EXPECT_EQ(point.active, 0);
    EXPECT_EQ(point.entered, point.finished);
  }
  const auto &actors = sample.at(EcRepairPoint::BlockActor);
  EXPECT_LE(actors.peakActive, 2);
  EXPECT_GE(actors.entered, 1);
  ASSERT_ERROR(*result, StorageCode::kEcSealOutcomeUnknown);
  EXPECT_EQ(transport->active.load(), 0);
  EXPECT_EQ(transport->seals.load(), 0);
}

TEST(TestEcRepairPipeline, AllThreeModesMatchIndependentSingleAndDoubleTargets) {
  folly::CPUThreadPoolExecutor executor(2);
  for (auto missing : {std::vector<uint16_t>{10}, std::vector<uint16_t>{0, 11}}) {
    const auto data = repair_test::makeData(kEcIntegrityBlockBytes + 13, missing);
    auto plan = EcRepairPlan::create(data.input);
    ASSERT_OK(plan);
    for (const auto mode : {EcRepairMode::CentralSerial, EcRepairMode::ClientPipeline, EcRepairMode::HelperChain}) {
      auto transport = std::make_shared<TestTransport>(data);
      EcRepairObservation observation;
      auto result = folly::coro::blockingWait(EcRepairPipeline::run(*plan, transport, mode, control(), executor, &observation));
      ASSERT_OK(result);
      const auto sample = observation.snapshot();
      const auto &actors = sample.at(EcRepairPoint::BlockActor);
      EXPECT_EQ(actors.entered, mode == EcRepairMode::CentralSerial ? 0 : 2);
      EXPECT_EQ(actors.finished, actors.entered);
      EXPECT_EQ(actors.succeeded, actors.entered);
      EXPECT_EQ(actors.active, 0);
      EXPECT_EQ(sample.at(EcRepairPoint::CentralCodecRecover).entered, mode == EcRepairMode::CentralSerial ? 1 : 0);
      EXPECT_EQ(sample.at(EcRepairPoint::ClientBlockAdvance).entered, mode == EcRepairMode::ClientPipeline ? 20 : 0);
      for (auto point : {EcRepairPoint::CentralCodecRecover, EcRepairPoint::ClientBlockAdvance}) {
        EXPECT_EQ(sample.at(point).succeeded, sample.at(point).entered);
        EXPECT_EQ(sample.at(point).finished, sample.at(point).entered);
        EXPECT_EQ(sample.at(point).active, 0);
      }
      EXPECT_EQ(sample.at(EcRepairPoint::NativeRead).apiInvocations, 0); // Fake transport is not native RPC evidence.
      EXPECT_EQ(result->mode, mode);
      EXPECT_EQ(result->targetCount, missing.size());
      EXPECT_EQ(transport->seals.load(), missing.size());
      EXPECT_EQ(transport->active.load(), 0);
      EXPECT_EQ(transport->helperCalls.load(), mode == EcRepairMode::HelperChain ? 2 : 0);
      EXPECT_EQ(transport->reads.load(), mode == EcRepairMode::HelperChain ? 0 : 20);
      for (size_t target = 0; target != missing.size(); ++target)
        EXPECT_EQ(transport->written[target], data.shards[missing[target]]);
    }
  }
}

TEST(TestEcRepairPipeline, HelperReturnChecksTheEntireReplyBeforeEitherTargetAdvances) {
  enum class Event { Duplicate, CorruptSecond, Cancel };
  folly::CPUThreadPoolExecutor executor(1);
  const auto data = repair_test::makeData(kEcIntegrityBlockBytes + 13, {0, 11}, 1);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  for (auto event : {Event::Duplicate, Event::CorruptSecond, Event::Cancel}) {
    SCOPED_TRACE(int(event));
    auto transport = std::make_shared<TestTransport>(data);
    CancellationSource stop;
    auto options = control();
    options.cancellation = stop.getToken();
    std::optional<EcRepairBlock> first;
    transport->onHelperReturn = [&](EcRepairBlock &block) {
      if (!block.blockIndex) {
        first = block;
        return;
      }
      ASSERT_TRUE(first);
      if (event == Event::Duplicate) {
        block = *first;  // Valid for the plan, but not for this invocation.
        ASSERT_OK(EcRepairBlockCore::validateComplete(**plan, block));
      } else if (event == Event::CorruptSecond) {
        ASSERT_EQ(block.outputs[1].size(), 13u);
        block.outputs[1].back() ^= 1;
      } else {
        stop.requestCancellation();
      }
    };
    EcRepairObservation observation;
    auto result = folly::coro::blockingWait(
        EcRepairPipeline::run(*plan, transport, EcRepairMode::HelperChain, options, executor, &observation));
    ASSERT_ERROR(result, event == Event::Cancel ? StorageClientCode::kRequestCanceled : StatusCode::kDataCorruption);
    EXPECT_EQ(transport->helperCalls.load(), 2u);
    EXPECT_EQ(transport->reads.load(), 0u);
    EXPECT_EQ(transport->appendCalls.load(), 2u);
    EXPECT_EQ(transport->seals.load(), 0u);
    EXPECT_EQ(transport->active.load(), 0u);
    for (size_t target = 0; target != 2; ++target)
      EXPECT_EQ(transport->written[target], repair_test::blockBytes(data, data.input.targets[target], 0));
    const auto sample = observation.snapshot();
    EXPECT_EQ(sample.at(EcRepairPoint::OrderedAppendWait).entered, 1u);
    EXPECT_EQ(sample.at(EcRepairPoint::BlockActor).finished, 2u);
    EXPECT_EQ(sample.at(EcRepairPoint::BlockActor).succeeded, 1u);
  }
}

TEST(TestEcRepairPipeline, HelperReturnDistinguishesOrderedHandoffFromFailureWakeup) {
  folly::CPUThreadPoolExecutor executor(1);
  const auto data = repair_test::makeData(kEcIntegrityBlockBytes + 13, {0, 11}, 2);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  for (bool fail : {false, true}) {
    SCOPED_TRACE(fail);
    auto probe = std::make_shared<WriteFirstProbe>(data);
    probe->io.failAppend = fail;
    EcRepairObservation observation;
    const auto options = control();
    probe->beforeAppend = [&](uint8_t target, uint32_t block) -> CoTryTask<void> {
      if (block == 0 && target == 0) {
        // Give the short tail a turn on the same executor. Release the first
        // append only once the tail is waiting for its predecessor.
        while (!observation.snapshot().at(EcRepairPoint::OrderedAppendWait).active) {
          if (Clock::now() >= options.deadline) co_return makeError(StorageClientCode::kTimeout);
          co_await folly::coro::co_reschedule_on_current_executor;
        }
      }
      co_return Void{};
    };
    auto result = folly::coro::blockingWait(
        EcRepairPipeline::run(*plan, probe, EcRepairMode::HelperChain, options, executor, &observation));
    if (fail) {
      ASSERT_ERROR(result, StorageCode::kEcSealOutcomeUnknown);
    } else {
      ASSERT_OK(result);
      EXPECT_EQ(probe->io.written[0], data.shards[0]);
      EXPECT_EQ(probe->io.written[1], data.shards[11]);
    }
    probe->checkJoined();
    EXPECT_EQ(probe->io.helperCalls.load(), 2u);
    EXPECT_EQ(probe->io.appendCalls.load(), fail ? 1u : 4u);
    EXPECT_EQ(probe->io.seals.load(), fail ? 0u : 2u);
    const auto sample = observation.snapshot();
    const auto &wait = sample.at(EcRepairPoint::OrderedAppendWait);
    EXPECT_EQ(wait.entered, 2u);
    EXPECT_EQ(wait.finished, 2u);
    EXPECT_EQ(wait.active, 0u);
    EXPECT_EQ(wait.succeeded, fail ? 1u : 2u);
  }
}

TEST(TestEcRepairPipeline, WindowOverlapsReadWithAppendAndBoundsLaterBlocks) {
  folly::CPUThreadPoolExecutor executor(2);
  auto data = repair_test::makeData(2 * kEcIntegrityBlockBytes + 7, {0}, 2);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  auto transport = std::make_shared<TestTransport>(data);
  transport->holdFirstAppend = true;
  EcRepairObservation observation;
  std::optional<Result<EcRepairSealed>> result;
  std::atomic<bool> done{false};
  std::thread runner([&] {
    result = folly::coro::blockingWait(
        EcRepairPipeline::run(*plan, transport, EcRepairMode::ClientPipeline, control(), executor, &observation));
    done = true;
  });
  SCOPE_EXIT {
    transport->holdFirstAppend = false;
    runner.join();
  };
  ASSERT_TRUE(waitFor([&] { return transport->firstAppendEntered && (transport->startedBlocks.load() & 2); }));
  EXPECT_FALSE(done);
  EXPECT_EQ(observation.snapshot().at(EcRepairPoint::BlockActor).active, 2);
  EXPECT_EQ(transport->startedBlocks.load(), 3);  // Block 2 has no window slot yet.
  transport->holdFirstAppend = false;
  ASSERT_TRUE(waitFor([&] { return done.load(); }));
  ASSERT_TRUE(result.has_value());
  const auto sample = observation.snapshot();
  EXPECT_FALSE(sample.overflow);
  EXPECT_FALSE(sample.clockAnomaly);
  for (const auto &point : sample.points) {
    EXPECT_EQ(point.active, 0);
    EXPECT_EQ(point.entered, point.finished);
  }
  const auto &actors = sample.at(EcRepairPoint::BlockActor);
  EXPECT_LE(actors.peakActive, 2);
  EXPECT_GE(actors.entered, 1);
  ASSERT_OK(*result);
  EXPECT_EQ(actors.entered, 3);
  EXPECT_EQ(actors.succeeded, 3);
  EXPECT_EQ(actors.peakActive, 2);
  EXPECT_EQ(sample.at(EcRepairPoint::OrderedAppendWait).entered, 3);
}

TEST(TestEcRepairPipeline, CancellationRetainsSubmittedAppendAndDoesNotSeal) {
  folly::CPUThreadPoolExecutor executor(2);
  auto data = repair_test::makeData(kEcIntegrityBlockBytes + 7, {0}, 2);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  auto transport = std::make_shared<TestTransport>(data);
  transport->holdFirstAppend = true;
  CancellationSource stop;
  auto options = control();
  options.cancellation = stop.getToken();
  EcRepairObservation observation;
  std::optional<Result<EcRepairSealed>> result;
  std::atomic<bool> done{false};
  std::thread runner([&] {
    result = folly::coro::blockingWait(
        EcRepairPipeline::run(*plan, transport, EcRepairMode::ClientPipeline, options, executor, &observation));
    done = true;
  });
  SCOPE_EXIT {
    transport->holdFirstAppend = false;
    runner.join();
  };
  ASSERT_TRUE(waitFor([&] { return transport->firstAppendEntered.load(); }));
  stop.requestCancellation();
  std::this_thread::sleep_for(10ms);
  EXPECT_FALSE(done);
  EXPECT_GE(transport->active.load(), 1);
  EXPECT_GE(observation.snapshot().at(EcRepairPoint::BlockActor).active, 1);
  transport->holdFirstAppend = false;
  ASSERT_TRUE(waitFor([&] { return done.load(); }));
  ASSERT_TRUE(result.has_value());
  const auto sample = observation.snapshot();
  EXPECT_FALSE(sample.overflow);
  EXPECT_FALSE(sample.clockAnomaly);
  for (const auto &point : sample.points) {
    EXPECT_EQ(point.active, 0);
    EXPECT_EQ(point.entered, point.finished);
  }
  const auto &actors = sample.at(EcRepairPoint::BlockActor);
  EXPECT_LE(actors.peakActive, 2);
  EXPECT_GE(actors.entered, 1);
  ASSERT_FALSE(result->hasValue());
  EXPECT_LT(actors.succeeded, actors.entered);
  EXPECT_EQ(transport->seals.load(), 0);
  EXPECT_EQ(transport->active.load(), 0);
}

TEST(TestEcRepairPipeline, CorruptionFailureStillJoinsOtherInFlightRead) {
  folly::CPUThreadPoolExecutor executor(2);
  auto data = repair_test::makeData(kEcIntegrityBlockBytes + 7, {0}, 2);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  auto transport = std::make_shared<TestTransport>(data);
  transport->corruptFirstAfterSecondStarts = true;
  transport->holdSecondRead = true;
  EcRepairObservation observation;
  std::optional<Result<EcRepairSealed>> result;
  std::atomic<bool> done{false};
  std::thread runner([&] {
    result = folly::coro::blockingWait(
        EcRepairPipeline::run(*plan, transport, EcRepairMode::ClientPipeline, control(), executor, &observation));
    done = true;
  });
  SCOPE_EXIT {
    transport->holdSecondRead = false;
    runner.join();
  };
  ASSERT_TRUE(waitFor([&] { return transport->startedBlocks.load() == 3; }));
  std::this_thread::sleep_for(10ms);
  EXPECT_FALSE(done);
  transport->holdSecondRead = false;
  ASSERT_TRUE(waitFor([&] { return done.load(); }));
  ASSERT_TRUE(result.has_value());
  const auto sample = observation.snapshot();
  EXPECT_FALSE(sample.overflow);
  EXPECT_FALSE(sample.clockAnomaly);
  for (const auto &point : sample.points) {
    EXPECT_EQ(point.active, 0);
    EXPECT_EQ(point.entered, point.finished);
  }
  const auto &actors = sample.at(EcRepairPoint::BlockActor);
  EXPECT_LE(actors.peakActive, 2);
  EXPECT_GE(actors.entered, 1);
  ASSERT_ERROR(*result, StatusCode::kDataCorruption);
  EXPECT_EQ(transport->seals.load(), 0);
  EXPECT_EQ(transport->active.load(), 0);
}

TEST(TestEcRepairPipeline, UnsupportedHelperAndExpiredDeadlineMakeNoStorageMutation) {
  folly::CPUThreadPoolExecutor executor(1);
  auto data = repair_test::makeData(31);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  auto transport = std::make_shared<TestTransport>(data);
  transport->allowHelper = false;
  auto result = folly::coro::blockingWait(
      EcRepairPipeline::run(*plan, transport, EcRepairMode::HelperChain, control(), executor));
  ASSERT_ERROR(result, StatusCode::kNotImplemented);
  EXPECT_EQ(transport->begun.load(), 0);
  auto expired = control();
  expired.deadline = Clock::now();
  result = folly::coro::blockingWait(
      EcRepairPipeline::run(*plan, transport, EcRepairMode::ClientPipeline, expired, executor));
  ASSERT_ERROR(result, StorageClientCode::kTimeout);
  EXPECT_EQ(transport->begun.load(), 0);
}

TEST(TestEcRepairPipeline, LaterUnknownAppendOutranksEarlierReadFailure) {
  folly::CPUThreadPoolExecutor executor(1);
  auto data = repair_test::makeData(kEcIntegrityBlockBytes + 7, {0}, 2);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  auto transport = std::make_shared<TestTransport>(data);
  using ReadFailure = TestTransport::ConcurrentReadFailure;
  transport->readFailureDuringAppend = ReadFailure::Timeout;
  transport->failAppend = true;
  auto result = folly::coro::blockingWait(
      EcRepairPipeline::run(*plan, transport, EcRepairMode::ClientPipeline, control(), executor));
  ASSERT_ERROR(result, StorageCode::kEcSealOutcomeUnknown);
  EXPECT_TRUE(transport->firstAppendEntered.load());
  EXPECT_EQ(transport->startedBlocks.load(), 3);
  EXPECT_EQ(transport->seals.load(), 0);
  EXPECT_EQ(transport->active.load(), 0);

  // A known first-target success must preserve the sibling's error without
  // issuing a second mutation. An uncertain first write still takes priority.
  const auto pair = repair_test::makeData(kEcIntegrityBlockBytes + 7, {0, 11}, 2);
  auto twoTargets = EcRepairPlan::create(pair.input);
  ASSERT_OK(twoTargets);
  enum class Reply { Confirmed, Unknown, ThrowAfterWrite };
  for (auto order : {EcClientSourceOrder::Plan, EcClientSourceOrder::BlockFirst}) {
    for (auto failure : {ReadFailure::Timeout, ReadFailure::ThrowAfterYield}) {
      for (auto reply : {Reply::Confirmed, Reply::Unknown, Reply::ThrowAfterWrite}) {
        SCOPED_TRACE(::testing::Message() << int(order) << "/" << int(failure) << "/" << int(reply));
        auto peer = std::make_shared<TestTransport>(pair);
        peer->readFailureDuringAppend = failure;
        peer->failAppend = reply == Reply::Unknown;
        if (reply == Reply::ThrowAfterWrite) peer->faultAt = TestTransport::FaultAt::Append;
        EcRepairObservation observation;
        auto stopped = folly::coro::blockingWait(
            EcRepairPipeline::run(*twoTargets, peer, EcRepairMode::ClientPipeline, control(), executor,
                                  &observation, EcRepairDelivery::ClientAppend, order));
        if (reply == Reply::Confirmed) {
          ASSERT_ERROR(stopped, failure == ReadFailure::Timeout ? StorageClientCode::kTimeout
                                                               : StatusCode::kNotEnoughMemory);
        } else {
          ASSERT_ERROR(stopped, StorageCode::kEcSealOutcomeUnknown);
        }
        EXPECT_TRUE(peer->firstAppendEntered.load());
        EXPECT_EQ(peer->startedBlocks.load(), 3u);
        EXPECT_EQ(peer->appendCalls.load(), 1u);
        EXPECT_EQ(peer->appends.load(), reply == Reply::Unknown ? 0u : 1u);
        EXPECT_EQ(peer->written[0], pair.shards[0].substr(0, reply == Reply::Unknown ? 0 : kEcIntegrityBlockBytes));
        EXPECT_TRUE(peer->written[1].empty());
        EXPECT_EQ(peer->seals.load(), 0u);
        EXPECT_EQ(peer->active.load(), 0u);
        const auto sample = observation.snapshot();
        EXPECT_EQ(sample.at(EcRepairPoint::BlockActor).succeeded, 0u);
        for (const auto &point : sample.points) {
          EXPECT_EQ(point.active, 0u);
          EXPECT_EQ(point.entered, point.finished);
        }
      }
    }
  }
}

TEST(TestEcRepairPipeline, UnknownAppendOutcomeDoesNotSealOrDeleteAnyAllocation) {
  folly::CPUThreadPoolExecutor executor(2);
  auto data = repair_test::makeData(31);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  auto transport = std::make_shared<TestTransport>(data);
  transport->failAppend = true;
  auto result = folly::coro::blockingWait(
      EcRepairPipeline::run(*plan, transport, EcRepairMode::ClientPipeline, control(), executor));
  ASSERT_ERROR(result, StorageCode::kEcSealOutcomeUnknown);
  EXPECT_EQ(transport->begun.load(), 2);
  EXPECT_EQ(transport->seals.load(), 0);
  EXPECT_EQ(transport->active.load(), 0);
}

TEST(TestEcRepairPipeline, DirectDeliveryUsesWindowAndSealsWithoutClientAppend) {
  folly::CPUThreadPoolExecutor executor(2);
  for (const auto window : {1, 2, 4}) {
    for (const auto &missing : {std::vector<uint16_t>{0}, std::vector<uint16_t>{0, 11}}) {
      auto data = repair_test::makeData(4 * kEcIntegrityBlockBytes + 7, missing, window);
      auto plan = EcRepairPlan::create(data.input);
      ASSERT_OK(plan);
      auto transport = std::make_shared<TestTransport>(data);
      transport->allowDirect = true;
      EcRepairObservation observation;
      auto result = folly::coro::blockingWait(EcRepairPipeline::run(
          *plan, transport, EcRepairMode::HelperChain, control(), executor, &observation, EcRepairDelivery::HelperDirect));
      ASSERT_OK(result);
      EXPECT_EQ(result->delivery, EcRepairDelivery::HelperDirect);
      EXPECT_EQ(result->mode, EcRepairMode::HelperChain);
      EXPECT_EQ(transport->begun.load(), missing.size());
      EXPECT_EQ(transport->seals.load(), missing.size());
      EXPECT_EQ(transport->directCalls.load(), 5);
      EXPECT_EQ(transport->directWrites.load(), 5 * missing.size());
      EXPECT_EQ(transport->reads.load(), 0);
      EXPECT_EQ(transport->appends.load(), 0);
      EXPECT_EQ(transport->active.load(), 0);
      for (size_t target = 0; target != missing.size(); ++target)
        EXPECT_EQ(transport->written[target], data.shards[missing[target]]);
      const auto sample = observation.snapshot();
      EXPECT_EQ(sample.at(EcRepairPoint::BlockActor).entered, 5);
      EXPECT_LE(sample.at(EcRepairPoint::BlockActor).peakActive, window);
      EXPECT_EQ(sample.at(EcRepairPoint::OrderedAppendWait).entered, 0);
      EXPECT_EQ(sample.at(EcRepairPoint::ClientBlockAdvance).entered, 0);
      for (const auto &point : sample.points) {
        EXPECT_EQ(point.active, 0);
        EXPECT_EQ(point.entered, point.finished);
      }
    }
  }
}

TEST(TestEcRepairPipeline, DirectDeliveryRequiresExplicitSupportedHelperBeforeBegin) {
  folly::CPUThreadPoolExecutor executor(1);
  auto data = repair_test::makeData(31);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  auto transport = std::make_shared<TestTransport>(data);
  auto result = folly::coro::blockingWait(EcRepairPipeline::run(
      *plan, transport, EcRepairMode::HelperChain, control(), executor, nullptr, EcRepairDelivery::HelperDirect));
  ASSERT_ERROR(result, StatusCode::kNotImplemented);
  transport->allowDirect = true;
  for (auto mode : {EcRepairMode::CentralSerial, EcRepairMode::ClientPipeline}) {
    result = folly::coro::blockingWait(EcRepairPipeline::run(
        *plan, transport, mode, control(), executor, nullptr, EcRepairDelivery::HelperDirect));
    ASSERT_ERROR(result, StatusCode::kInvalidArg);
  }
  result = folly::coro::blockingWait(EcRepairPipeline::run(
      *plan, transport, EcRepairMode::HelperChain, control(), executor, nullptr, static_cast<EcRepairDelivery>(99)));
  ASSERT_ERROR(result, StatusCode::kInvalidArg);
  EXPECT_EQ(transport->begun.load(), 0);
  EXPECT_EQ(transport->directCalls.load(), 0);
  EXPECT_EQ(transport->appends.load(), 0);
}

TEST(TestEcRepairPipeline, PartialDirectMutationExceptionsStayUnknownAndDoNotSeal) {
  folly::CPUThreadPoolExecutor executor(1);
  auto data = repair_test::makeData(31);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  for (auto kind : {TestTransport::FaultKind::BadAlloc,
                    TestTransport::FaultKind::Standard,
                    TestTransport::FaultKind::Status,
                    TestTransport::FaultKind::NonStandard}) {
    auto transport = std::make_shared<TestTransport>(data);
    transport->allowDirect = true;
    transport->faultAt = TestTransport::FaultAt::Direct;
    transport->faultKind = kind;
    auto result = folly::coro::blockingWait(EcRepairPipeline::run(
        *plan, transport, EcRepairMode::HelperChain, control(), executor, nullptr, EcRepairDelivery::HelperDirect));
    ASSERT_ERROR(result, StorageCode::kEcSealOutcomeUnknown);
    EXPECT_TRUE(result.error().hasPayload());
    EXPECT_EQ(transport->begun.load(), 2);
    EXPECT_EQ(transport->directWrites.load(), 1);
    EXPECT_FALSE(transport->written[0].empty());
    EXPECT_TRUE(transport->written[1].empty());
    EXPECT_EQ(transport->seals.load(), 0);
    EXPECT_EQ(transport->appends.load(), 0);
    EXPECT_EQ(transport->active.load(), 0);
  }
}

TEST(TestEcRepairPipeline, DirectMutationFailureJoinsOtherStartedDirectBlock) {
  folly::CPUThreadPoolExecutor executor(2);
  auto data = repair_test::makeData(kEcIntegrityBlockBytes + 7, {0}, 2);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  auto transport = std::make_shared<TestTransport>(data);
  transport->allowDirect = true;
  transport->holdDirectAcrossException = true;
  transport->faultAt = TestTransport::FaultAt::Direct;
  EcRepairObservation observation;
  std::optional<Result<EcRepairSealed>> result;
  std::atomic<bool> done{false};
  std::thread runner([&] {
    result = folly::coro::blockingWait(EcRepairPipeline::run(
        *plan, transport, EcRepairMode::HelperChain, control(), executor, &observation, EcRepairDelivery::HelperDirect));
    done = true;
  });
  SCOPE_EXIT {
    transport->releaseSecondDirect.post();
    runner.join();
  };
  ASSERT_TRUE(waitFor([&] { return transport->faults.load() != 0; }));
  EXPECT_FALSE(done.load());
  EXPECT_GE(transport->active.load(), 1);
  transport->releaseSecondDirect.post();
  ASSERT_TRUE(waitFor([&] { return done.load(); }));
  ASSERT_TRUE(result.has_value());
  ASSERT_ERROR(*result, StorageCode::kEcSealOutcomeUnknown);
  EXPECT_EQ(transport->directCalls.load(), 2);
  EXPECT_EQ(transport->seals.load(), 0);
  EXPECT_EQ(transport->appends.load(), 0);
  EXPECT_EQ(transport->active.load(), 0);
  const auto sample = observation.snapshot();
  EXPECT_EQ(sample.at(EcRepairPoint::BlockActor).peakActive, 2);
  for (const auto &point : sample.points) {
    EXPECT_EQ(point.active, 0);
    EXPECT_EQ(point.entered, point.finished);
  }
}

TEST(TestEcRepairPipeline, ObservationSaturatesAndKeepsIndependentCallsSeparate) {
  EcRepairObservation observation;
  {
    EcRepairObservation::Scope scope(&observation, EcRepairPoint::NativeAppend);
    scope.noteInvocation(std::numeric_limits<uint64_t>::max());
    scope.noteInvocation(7);
    scope.success();
  }
  const auto first = observation.snapshot();
  EXPECT_TRUE(first.overflow);
  EXPECT_EQ(first.at(EcRepairPoint::NativeAppend).submittedPayloadBytes, std::numeric_limits<uint64_t>::max());
  EXPECT_EQ(first.at(EcRepairPoint::NativeAppend).apiInvocations, 2);
  EXPECT_EQ(first.at(EcRepairPoint::NativeAppend).active, 0);
  EcRepairObservation nextCall;
  const auto next = nextCall.snapshot();
  EXPECT_FALSE(next.overflow);
  for (const auto &point : next.points) EXPECT_EQ(point.entered, 0);
}

TEST(TestEcRepairPipeline, RpcObservationSeparatesHostClocksMissingErrorsAndOverflow) {
  using storage::client::EcRpcMethod;
  using storage::client::EcRpcObservation;
  static_assert(!std::is_copy_constructible_v<EcRepairObservation>);
  static_assert(!std::is_move_constructible_v<EcRepairObservation>);
  static_assert(!std::is_copy_constructible_v<EcRpcObservation>);
  static_assert(!std::is_move_constructible_v<EcRpcObservation>);
  serde::Timestamp ts;
  ts.clientCalled = 1000;
  ts.clientSerialized = 1010;
  ts.clientReceived = 1050;
  ts.clientWaked = 1060;
  // Deliberate cross-host offset: only each host's own sequence is relevant.
  ts.serverReceived = 900000;
  ts.serverWaked = 900005;
  ts.serverProcessed = 900015;
  ts.serverSerialized = 900020;
  EcRepairObservation phases;
  auto &observation = phases.selectedRepairRpc();
  {
    EcRpcObservation::Scope frame(&observation, EcRpcMethod::Read);
    EXPECT_EQ(observation.snapshot().at(EcRpcMethod::Read).active, 1);
    frame.messengerInvocation();
    frame.returned(false, ts);  // A decoded outer error can carry valid times.
  }
  auto sample = observation.snapshot();
  EXPECT_FALSE(sample.clockAnomaly);
  EXPECT_FALSE(sample.overflow);
  const auto &read = sample.at(EcRpcMethod::Read);
  EXPECT_EQ(read.entered, 1);
  EXPECT_EQ(read.finished, 1);
  EXPECT_EQ(read.active, 0);
  EXPECT_EQ(read.outerOk, 0);
  EXPECT_EQ(read.outerError, 1);
  EXPECT_EQ(read.messengerInvocations, 1);
  EXPECT_EQ(read.withoutMessenger, 0);
  EXPECT_EQ(read.client.valid, 1);
  EXPECT_EQ(read.server.valid, 1);
  EXPECT_EQ(read.client.spanNs, (std::array<uint64_t, 3>{10000, 40000, 10000}));
  EXPECT_EQ(read.server.spanNs, (std::array<uint64_t, 3>{5000, 10000, 5000}));

  {
    EcRpcObservation::Scope frame(&observation, EcRpcMethod::Append);
    // Exercise the SAME macro branch contract as callMessengerMethod. Release
    // builds disable injected errors, so their actual invocation must count.
    size_t calls = 0;
    const auto actual = [&] {
      frame.messengerInvocation();
      frame.callSizes()->request = {64, true, false};
      ++calls;
      return 7;
    };
    const auto result = FAULT_INJECTION_POINT(true, 5, actual());
#ifndef NDEBUG
    EXPECT_EQ(result, 5);
    EXPECT_EQ(calls, 0);
#else
    EXPECT_EQ(result, 7);
    EXPECT_EQ(calls, 1);
#endif
    frame.returned(false, serde::Timestamp{});  // Fault/no response is missing.
  }
  { EcRpcObservation::Scope localReject(&observation, EcRpcMethod::Append); }
  sample = observation.snapshot();
  const auto &append = sample.at(EcRpcMethod::Append);
  EXPECT_EQ(append.outerError, 1);
  EXPECT_EQ(append.withoutResult, 1);
  EXPECT_EQ(append.client.missing, 2);
  EXPECT_EQ(append.server.missing, 2);
  EXPECT_EQ(append.client.valid, 0);
  EXPECT_EQ(append.server.valid, 0);
  EXPECT_EQ(append.client.spanNs, (std::array<uint64_t, 3>{}));
#ifndef NDEBUG
  EXPECT_EQ(append.messengerInvocations, 0);
  EXPECT_EQ(append.withoutMessenger, 2);
  EXPECT_EQ(append.observedEncodedRequestFrames, 0);
  EXPECT_EQ(append.missingEncodedRequestFrames, 2);
#else
  EXPECT_EQ(append.messengerInvocations, 1);
  EXPECT_EQ(append.withoutMessenger, 1);
  EXPECT_EQ(append.observedEncodedRequestFrames, 1);
  EXPECT_EQ(append.requestFrameBytes, 64);
  EXPECT_EQ(append.missingEncodedRequestFrames, 1);
#endif
  EXPECT_EQ(append.observedEncodedResponseFrames, 0);
  EXPECT_EQ(append.missingEncodedResponseFrames, 2);

  using storage::client::EcRpcLimiter;
  Semaphore semaphore(1, 1);
  {
    EcRpcObservation::LimiterScope metric(&observation, EcRpcMethod::Read, EcRpcLimiter::PerServer);
    SemaphoreGuard permit(semaphore);  // Must be destroyed BEFORE metric.
    folly::coro::blockingWait(permit.coWait());
    metric.acquired();
    EXPECT_FALSE(semaphore.try_wait());
    const auto during = observation.snapshot().at(EcRpcMethod::Read).limiters[0];
    EXPECT_EQ(during.entered, 1);
    EXPECT_EQ(during.acquired, 1);
    EXPECT_EQ(during.active, 1);
    EXPECT_EQ(during.finished, 0);
  }
  ASSERT_TRUE(semaphore.try_wait());  // Real permit release, not just a counter.
  semaphore.signal();
  try {
    EcRpcObservation::LimiterScope metric(&observation, EcRpcMethod::Read, EcRpcLimiter::PerServer);
    SemaphoreGuard unacquired(semaphore);
    throw std::runtime_error("before acquire completed");
  } catch (const std::runtime_error &) {
  }
  const auto permit = observation.snapshot().at(EcRpcMethod::Read).limiters[0];
  EXPECT_EQ(permit.entered, 2);
  EXPECT_EQ(permit.acquired, 1);
  EXPECT_EQ(permit.finished, 2);
  EXPECT_EQ(permit.withoutPermit, 1);
  EXPECT_EQ(permit.active, 0);
  EXPECT_EQ(permit.peakActive, 1);
  {
    EcRpcObservation::LimiterScope disabled(nullptr, EcRpcMethod::Read, EcRpcLimiter::PerServer);
    disabled.acquired();
    EcRpcObservation::LimiterScope notApplicable(&observation, EcRpcMethod::Helper, EcRpcLimiter::PerServer);
    notApplicable.acquired();
  }
  EXPECT_EQ(observation.snapshot().at(EcRpcMethod::Helper).limiters[0].entered, 0);
  EXPECT_EQ(observation.snapshot().at(EcRpcMethod::Read).limiters[0].entered, 2);

  auto reversed = ts;
  reversed.clientSerialized = ts.clientCalled - 1;
  {
    EcRpcObservation::Scope frame(&observation, EcRpcMethod::Query);
    frame.returned(true, reversed);
  }
  sample = observation.snapshot();
  EXPECT_TRUE(sample.clockAnomaly);
  EXPECT_EQ(sample.at(EcRpcMethod::Query).client.reversed, 1);
  EXPECT_EQ(sample.at(EcRpcMethod::Query).client.valid, 0);
  EXPECT_EQ(sample.at(EcRpcMethod::Query).server.valid, 1);

  auto huge = ts;
  huge.serverSerialized = std::numeric_limits<int64_t>::max();
  {
    EcRpcObservation::Scope frame(&observation, EcRpcMethod::Seal);
    frame.returned(true, huge);
  }
  sample = observation.snapshot();
  EXPECT_TRUE(sample.overflow);
  EXPECT_EQ(sample.at(EcRpcMethod::Seal).server.outOfRange, 1);
  EXPECT_EQ(sample.at(EcRpcMethod::Seal).server.valid, 0);
  EXPECT_EQ(sample.at(EcRpcMethod::Seal).client.valid, 1);

  // Each duration is representable; only their aggregate saturates.
  EcRepairObservation summed;
  auto longSpan = ts;
  longSpan.clientCalled = 1;
  longSpan.clientSerialized = int64_t(1 + std::numeric_limits<uint64_t>::max() / 1000);
  longSpan.clientReceived = longSpan.clientSerialized;
  longSpan.clientWaked = longSpan.clientSerialized;
  for (auto *group : {&summed.selectedRepairRpc(), &summed.healthyCopyRpc()}) {
    EcRpcObservation::Scope frame(group, EcRpcMethod::Helper);
    frame.returned(true, longSpan);
  }
  const auto sum = summed.storageRpc().snapshot();
  EXPECT_TRUE(sum.overflow);
  EXPECT_FALSE(summed.selectedRepairRpc().snapshot().overflow);
  EXPECT_FALSE(summed.healthyCopyRpc().snapshot().overflow);
  EXPECT_EQ(sum.at(EcRpcMethod::Helper).client.valid, 2);
  EXPECT_EQ(sum.at(EcRpcMethod::Helper).client.outOfRange, 0);
  EXPECT_EQ(sum.at(EcRpcMethod::Helper).client.spanNs[0], std::numeric_limits<uint64_t>::max());
  EXPECT_EQ(sum.at(EcRpcMethod::Helper).client.spanNs[1], 0);  // Valid equal timestamps.
  EXPECT_EQ(sum.at(EcRpcMethod::Helper).active, 0);
  // The same method belongs to two actual caller phases. It is not classified
  // by method name, and a returned error retains the selected-repair sample.
  {
    EcRpcObservation::Scope copy(&phases.healthyCopyRpc(), EcRpcMethod::Read);
    copy.messengerInvocation();
    copy.returned(true, ts);
  }
  const auto grouped = phases.snapshot();
  const auto &totalRead = grouped.storageRpc.at(EcRpcMethod::Read);
  EXPECT_EQ(totalRead.entered, 2);
  EXPECT_EQ(totalRead.finished, 2);
  EXPECT_EQ(totalRead.active, 0);
  EXPECT_EQ(totalRead.outerError, 1);
  EXPECT_EQ(totalRead.outerOk, 1);
  EXPECT_EQ(grouped.selectedRepairRpc.at(EcRpcMethod::Read).outerError, 1);
  EXPECT_EQ(grouped.healthyCopyRpc.at(EcRpcMethod::Read).outerError, 0);
  EXPECT_EQ(grouped.healthyCopyRpc.at(EcRpcMethod::Read).outerOk, 1);
  EXPECT_EQ(totalRead.client.spanNs, (std::array<uint64_t, 3>{20000, 80000, 20000}));
  EXPECT_EQ(totalRead.server.spanNs, (std::array<uint64_t, 3>{10000, 20000, 10000}));
  // Fault, missing result, bad clocks and permit exits above update both sinks
  // once. Healthy copy has not entered any of these method/limiter slots.
  const auto &totalAppend = grouped.storageRpc.at(EcRpcMethod::Append);
  EXPECT_EQ(totalAppend.outerError, append.outerError);
  EXPECT_EQ(totalAppend.withoutResult, append.withoutResult);
  EXPECT_EQ(totalAppend.withoutMessenger, append.withoutMessenger);
  EXPECT_EQ(totalAppend.missingEncodedRequestFrames, append.missingEncodedRequestFrames);
  EXPECT_EQ(totalAppend.client.missing, append.client.missing);
  EXPECT_TRUE(grouped.storageRpc.clockAnomaly);
  EXPECT_TRUE(grouped.storageRpc.overflow);
  EXPECT_FALSE(grouped.healthyCopyRpc.clockAnomaly);
  EXPECT_FALSE(grouped.healthyCopyRpc.overflow);
  const auto &totalPermit = totalRead.limiters[0];
  EXPECT_EQ(totalPermit.entered, permit.entered);
  EXPECT_EQ(totalPermit.finished, permit.finished);
  EXPECT_EQ(totalPermit.acquiredWaitNs, permit.acquiredWaitNs);
  EXPECT_EQ(totalPermit.unacquiredSpanNs, permit.unacquiredSpanNs);
  EXPECT_EQ(totalPermit.heldNs, permit.heldNs);

  EcRepairObservation peaks;
  // Each phase has a peak of two, but their non-overlapping peaks must not be
  // summed to four. Both sinks receive the identical per-event clock sample.
  for (auto *group : {&peaks.selectedRepairRpc(), &peaks.healthyCopyRpc()}) {
    EcRpcObservation::LimiterScope first(group, EcRpcMethod::Read, EcRpcLimiter::Global);
    EcRpcObservation::LimiterScope second(group, EcRpcMethod::Read, EcRpcLimiter::Global);
    first.acquired();
  }
  // Conversely, simultaneous scopes in distinct phases are counted together.
  {
    EcRpcObservation::LimiterScope repair(&peaks.selectedRepairRpc(), EcRpcMethod::Begin, EcRpcLimiter::Global);
    EcRpcObservation::LimiterScope copy(&peaks.healthyCopyRpc(), EcRpcMethod::Begin, EcRpcLimiter::Global);
    EXPECT_EQ(peaks.storageRpc().snapshot().at(EcRpcMethod::Begin).limiters[1].active, 2);
  }
  const auto peakSamples = peaks.snapshot();
  for (auto method : {EcRpcMethod::Read, EcRpcMethod::Begin}) {
    const auto &total = peakSamples.storageRpc.at(method).limiters[1];
    const auto &repair = peakSamples.selectedRepairRpc.at(method).limiters[1];
    const auto &copy = peakSamples.healthyCopyRpc.at(method).limiters[1];
    EXPECT_EQ(total.active, 0);
    EXPECT_EQ(total.peakActive, 2);
    EXPECT_EQ(repair.peakActive, method == EcRpcMethod::Read ? 2 : 1);
    EXPECT_EQ(copy.peakActive, method == EcRpcMethod::Read ? 2 : 1);
    EXPECT_EQ(total.entered, repair.entered + copy.entered);
    EXPECT_EQ(total.finished, repair.finished + copy.finished);
    EXPECT_EQ(total.acquiredWaitNs, repair.acquiredWaitNs + copy.acquiredWaitNs);
    EXPECT_EQ(total.unacquiredSpanNs, repair.unacquiredSpanNs + copy.unacquiredSpanNs);
    EXPECT_EQ(total.heldNs, repair.heldNs + copy.heldNs);
  }
  EcRpcObservation nextCall;
  for (const auto &method : nextCall.snapshot().methods) EXPECT_EQ(method.entered, 0);
}

TEST(TestEcRepairPipeline, RpcFrameObservationCountsMissingErrorsExceptionsAndSaturates) {
  using storage::client::EcRpcMethod;
  using storage::client::EcRpcObservation;
  EcRepairObservation phases;
  auto &observation = phases.selectedRepairRpc();
  {
    EcRpcObservation::Scope disabled(nullptr, EcRpcMethod::Read);
    EcRpcObservation::Scope invalid(&observation, EcRpcMethod::Count);
    EXPECT_EQ(disabled.callSizes(), nullptr);
    EXPECT_EQ(invalid.callSizes(), nullptr);
  }
  { EcRpcObservation::Scope localReject(&observation, EcRpcMethod::Read); }
  {
    EcRpcObservation::Scope requestOnly(&observation, EcRpcMethod::Read);
    requestOnly.messengerInvocation();
    requestOnly.callSizes()->request = {100, true, true};
    requestOnly.returned(false, {});
  }
  {
    EcRpcObservation::Scope errorResponse(&observation, EcRpcMethod::Read);
    errorResponse.messengerInvocation();
    *errorResponse.callSizes() = {{120, true, false}, {40, true, true}};
    errorResponse.returned(false, {});
    errorResponse.returned(false, {});  // Result observation is idempotent; sizes gather on exit only.
  }
  for (bool encoded : {false, true}) {
    try {
      EcRpcObservation::Scope failed(&observation, EcRpcMethod::Read);
      failed.messengerInvocation();
      if (encoded) failed.callSizes()->request = {130, true, false};
      throw std::runtime_error("joined call exception");
    } catch (const std::runtime_error &) {
    }
  }
  auto read = observation.snapshot().at(EcRpcMethod::Read);
  EXPECT_EQ(read.finished, 5);
  EXPECT_EQ(read.active, 0);
  EXPECT_EQ(read.outerError, 2);
  EXPECT_EQ(read.withoutResult, 3);
  EXPECT_EQ(read.messengerInvocations, 4);
  EXPECT_EQ(read.withoutMessenger, 1);
  EXPECT_EQ(read.observedEncodedRequestFrames, 3);
  EXPECT_EQ(read.missingEncodedRequestFrames, 2);
  EXPECT_EQ(read.requestFrameBytes, 350);
  EXPECT_EQ(read.compressedRequestFrames, 1);
  EXPECT_EQ(read.observedEncodedResponseFrames, 1);
  EXPECT_EQ(read.missingEncodedResponseFrames, 4);
  EXPECT_EQ(read.responseFrameBytes, 40);
  EXPECT_EQ(read.compressedResponseFrames, 1);
  {
    EcRpcObservation::Scope copy(&phases.healthyCopyRpc(), EcRpcMethod::Read);
    copy.messengerInvocation();
    *copy.callSizes() = {{77, true, true}, {88, true, false}};
    copy.returned(true, {});
  }
  const auto grouped = phases.snapshot();
  const auto &total = grouped.storageRpc.at(EcRpcMethod::Read);
  const auto &copy = grouped.healthyCopyRpc.at(EcRpcMethod::Read);
  EXPECT_EQ(copy.entered, 1);
  EXPECT_EQ(copy.outerOk, 1);
  EXPECT_EQ(copy.withoutResult, 0);
  EXPECT_EQ(copy.requestFrameBytes, 77);
  EXPECT_EQ(copy.responseFrameBytes, 88);
  EXPECT_EQ(total.entered, 6);
  EXPECT_EQ(total.finished, 6);
  EXPECT_EQ(total.active, 0);
  EXPECT_EQ(total.outerError, 2);
  EXPECT_EQ(total.outerOk, 1);
  EXPECT_EQ(total.withoutResult, 3);
  EXPECT_EQ(total.messengerInvocations, 5);
  EXPECT_EQ(total.withoutMessenger, 1);
  EXPECT_EQ(total.observedEncodedRequestFrames, 4);
  EXPECT_EQ(total.observedEncodedResponseFrames, 2);
  EXPECT_EQ(total.missingEncodedRequestFrames, 2);
  EXPECT_EQ(total.missingEncodedResponseFrames, 4);
  EXPECT_EQ(total.requestFrameBytes, 427);
  EXPECT_EQ(total.responseFrameBytes, 128);
  EXPECT_EQ(total.compressedRequestFrames, 2);
  EXPECT_EQ(total.compressedResponseFrames, 1);
  for (auto bytes : {std::numeric_limits<uint64_t>::max(), uint64_t{1}}) {
    EcRpcObservation::Scope frame(&observation, EcRpcMethod::Helper);
    *frame.callSizes() = {{bytes, true, false}, {bytes, true, false}};
  }
  const auto saturated = observation.snapshot();
  EXPECT_TRUE(saturated.overflow);
  EXPECT_EQ(saturated.at(EcRpcMethod::Helper).requestFrameBytes, std::numeric_limits<uint64_t>::max());
  EXPECT_EQ(saturated.at(EcRpcMethod::Helper).responseFrameBytes, std::numeric_limits<uint64_t>::max());
  EXPECT_EQ(saturated.at(EcRpcMethod::Helper).observedEncodedRequestFrames, 2);
  EXPECT_EQ(saturated.at(EcRpcMethod::Helper).observedEncodedResponseFrames, 2);
  EXPECT_TRUE(phases.storageRpc().snapshot().overflow);
  EXPECT_FALSE(phases.healthyCopyRpc().snapshot().overflow);
  EXPECT_EQ(phases.storageRpc().snapshot().at(EcRpcMethod::Helper).requestFrameBytes,
            std::numeric_limits<uint64_t>::max());
  // Neither phase overflows, but their combined frame-byte total does.
  EcRepairObservation combined;
  {
    EcRpcObservation::Scope repair(&combined.selectedRepairRpc(), EcRpcMethod::Append);
    repair.callSizes()->request = {std::numeric_limits<uint64_t>::max() - 3, true, false};
  }
  {
    EcRpcObservation::Scope healthy(&combined.healthyCopyRpc(), EcRpcMethod::Append);
    healthy.callSizes()->request = {4, true, false};
  }
  const auto combinedSample = combined.snapshot();
  EXPECT_FALSE(combinedSample.selectedRepairRpc.overflow);
  EXPECT_FALSE(combinedSample.healthyCopyRpc.overflow);
  EXPECT_TRUE(combinedSample.storageRpc.overflow);
  EXPECT_EQ(combinedSample.storageRpc.at(EcRpcMethod::Append).requestFrameBytes,
            std::numeric_limits<uint64_t>::max());
  EXPECT_EQ(combinedSample.storageRpc.at(EcRpcMethod::Append).observedEncodedRequestFrames, 2);
}

}  // namespace
}  // namespace hf3fs::client::ec
