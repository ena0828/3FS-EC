#include <array>
#include <chrono>
#include <folly/experimental/coro/BlockingWait.h>
#include <gtest/gtest.h>
#include <limits>
#include <memory>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <thread>
#include <vector>

#include "client/storage/EcQueuedSend.h"
#include "common/net/Waiter.h"
#include "common/net/WriteItem.h"
#include "common/net/tcp/TcpSocket.h"
#include "common/utils/FdWrapper.h"
#include "fbs/storage/EcHelperDeadline.h"
#include "storage/ec_helper/EcHelperForward.h"
#include "tests/GtestHelpers.h"

namespace hf3fs::storage {
namespace {
using namespace std::chrono_literals;
using Clock = EcHelperDeadline::Clock;

TEST(TestEcHelperDeadline, PreservesLegacyWindowByDefault) {
  const auto arrival = Clock::time_point{1s};
  EXPECT_FALSE(EcHelperDeadline::fromSamples(100000, 0, arrival, 100000));
  EXPECT_FALSE(EcHelperDeadline::fromSamples(160001, 0, arrival, 100000));
  EXPECT_TRUE(EcHelperDeadline::fromSamples(160000, 0, arrival, 100000));
}

TEST(TestEcHelperDeadline, BoundedTransitClockErrorCannotExtendTheOriginatorsBudget) {
  const auto arrival = Clock::time_point{1s};
  const uint64_t origin = 1000000;
  for (auto ttl : {20, 99, 100, 101, 201, 59999, 60000}) {
    for (auto transit : {0, 1, 23, 100}) {
      for (int offset = -100; offset <= 100; ++offset) {
        const auto wire = origin + ttl;
        const auto wall = static_cast<uint64_t>(static_cast<int64_t>(origin) + transit + offset);
        const auto result = EcHelperDeadline::fromSamples(wire, 100, arrival, wall);
        const int expected = ttl - transit - offset - 100;
        ASSERT_EQ(expected > 0, result.has_value());
        if (result) {
          EXPECT_EQ(result->localDeadline - arrival, std::chrono::milliseconds(expected));
          EXPECT_LE(result->localDeadline - arrival, std::chrono::milliseconds(ttl - transit));
        }
      }
    }
  }
}

TEST(TestEcHelperDeadline, SharedBackwardStepConsumesTheTransitClockAllowance) {
  // Both hosts start at 100 s. After two seconds in transit, both clocks have
  // stepped back five seconds and still agree. The sender has 18 s remaining.
  const auto arrival = Clock::time_point{2s};
  const auto wire = 120000;
  const auto receivedWall = 97000;
  const auto elapsed = 18s;
  const auto wallAtOriginDeadline = receivedWall + 18000;
  const auto insufficient = EcHelperDeadline::fromSamples(wire, 0, arrival, receivedWall);
  const auto covered = EcHelperDeadline::fromSamples(wire, 5000, arrival, receivedWall);
  ASSERT_TRUE(insufficient);
  ASSERT_TRUE(covered);
  EXPECT_FALSE(insufficient->expired(arrival + elapsed, wallAtOriginDeadline));
  EXPECT_TRUE(covered->expired(arrival + elapsed, wallAtOriginDeadline));
  EXPECT_FALSE(covered->expired(arrival + elapsed - 1ms, wallAtOriginDeadline - 1));
}

TEST(TestEcHelperDeadline, QueueDelayAndClockStepsDoNotRenewAdmittedDeadline) {
  const auto arrival = Clock::time_point{1s};
  const auto result = EcHelperDeadline::fromSamples(160000, 2, arrival, 99998);
  ASSERT_TRUE(result);
  EXPECT_FALSE(result->expired(arrival + 59999ms, 159997));
  EXPECT_TRUE(result->expired(arrival + 60s, 99990));  // Wall clock stepped backwards.
  EXPECT_TRUE(result->expired(arrival + 1ms, 159998));  // Wall clock stepped forwards.
}

TEST(TestEcHelperDeadline, ForwardingCannotReturnLocalProcessingTimeToTheNextHop) {
  const auto arrival = Clock::time_point{1s};
  const auto budget = EcHelperDeadline::fromSamples(120000, 100, arrival, 100000, arrival + 10ms);
  ASSERT_TRUE(budget);
  EXPECT_TRUE(budget->canForward(arrival + 2010ms, 102000));
  EXPECT_FALSE(budget->canForward(arrival + 2010ms, 101999));
  EXPECT_FALSE(budget->canForward(arrival + 2010ms, 99000));
  EXPECT_TRUE(budget->canForward(arrival + 2010ms, 110000));
  EXPECT_FALSE(budget->canForward(arrival + 2010ms, 119900));
  EXPECT_FALSE(budget->canForward(budget->localDeadline, 119899));

  const auto boot = ecHelperBootMicros();
  ASSERT_TRUE(boot);
  auto clocked = EcHelperDeadline::fromBootDeadline(*boot + 20'000'000);
  ASSERT_TRUE(clocked);
  clocked->localDeadline = Clock::now() + 5s;
  const auto projected = ec_helper_detail::forwardBootDeadline(*clocked);
  ASSERT_GT(projected, *boot);
  const auto after = ecHelperBootMicros();
  ASSERT_TRUE(after);
  EXPECT_LE(projected, *after + 5'000'000);
  const client::EcWorkerWindow window{0, UINT64_MAX};
  const auto steadyFirst = ec_helper_detail::requestOptions(*clocked, net::Address::TCP, window);
  ASSERT_TRUE(steadyFirst);
  ASSERT_TRUE(steadyFirst->timeout);
  EXPECT_LE(steadyFirst->timeout->asUs(), 5s);
  EXPECT_EQ(steadyFirst->sendRetryTimes, 0u);
  EXPECT_FALSE(steadyFirst->requireRdma);
  clocked->localDeadline = Clock::now() + 40s;
  EXPECT_EQ(ec_helper_detail::forwardBootDeadline(*clocked), *clocked->bootDeadlineMicros);
  const auto bootFirst = ec_helper_detail::requestOptions(*clocked, net::Address::RDMA, window);
  ASSERT_TRUE(bootFirst);
  ASSERT_TRUE(bootFirst->timeout);
  EXPECT_LE(bootFirst->timeout->asUs(), 20s);
  EXPECT_EQ(bootFirst->sendRetryTimes, 0u);
  EXPECT_TRUE(bootFirst->requireRdma);
  clocked->bootDeadlineMicros = *boot;
  EXPECT_FALSE(ec_helper_detail::requestOptions(*clocked, net::Address::TCP, window));
  clocked->bootDeadlineMicros = *boot + 20'000'000;
  clocked->localDeadline = Clock::now();
  EXPECT_FALSE(ec_helper_detail::requestOptions(*clocked, net::Address::TCP, window));
  EXPECT_EQ(ec_helper_detail::forwardBootDeadline(*clocked), 0u);
}

TEST(TestEcHelperDeadline, ClockReadPreemptionAndSubmillisecondRoundingKeepValidHops) {
  const auto arrival = Clock::time_point{1s};
  const auto end = std::numeric_limits<uint64_t>::max();
  const auto budget = EcHelperDeadline::fromSamples(end, 0, arrival, end - 20, arrival + 3ms);
  ASSERT_TRUE(budget);
  EXPECT_TRUE(budget->canForward(arrival + 3999us, end - 20));
  EXPECT_TRUE(budget->canForward(arrival + 4ms, end - 19));
  EXPECT_FALSE(budget->canForward(arrival + 4ms, end - 20));
  EXPECT_FALSE(budget->canForward(arrival + 2ms, end - 20));
  EXPECT_FALSE(EcHelperDeadline::fromSamples(end, 0, arrival, end - 20, arrival - 1ms));
}

TEST(TestEcHelperDeadline, RejectsMalformedBudgetsWithoutUnsignedWraparound) {
  const auto arrival = Clock::time_point{1s};
  constexpr auto max = std::numeric_limits<uint64_t>::max();
  EXPECT_FALSE(EcHelperDeadline::fromSamples(0, 5, arrival, max));
  EXPECT_FALSE(EcHelperDeadline::fromSamples(max, 5, arrival, 0));
  EXPECT_FALSE(EcHelperDeadline::fromSamples(max, 5, arrival, max - 4));
  EXPECT_TRUE(EcHelperDeadline::fromSamples(max, 5, arrival, max - 6));
  EXPECT_EQ(EcHelperDeadline::forSend(Clock::now() - 1ms), 0u);
  EXPECT_EQ(EcHelperDeadline::forSend(Clock::time_point::min()), 0u);
  EXPECT_EQ(EcHelperDeadline::forSend(Clock::now() + 1s, 0), 0u);
  const auto boot = ecHelperBootMicros();
  ASSERT_TRUE(boot);
  EXPECT_EQ(EcHelperDeadline::forSend(Clock::now() + 1s, *boot + 1000), 0u);
  const auto limited = EcHelperDeadline::forSend(Clock::now() + 2s, max);
  EXPECT_GT(limited, 0u);
  EXPECT_LE(limited, EcHelperDeadline::wallMillis() + 2000);
}

// Bind real waiter entries and pass real serde frames through the same queue
// as Transport. No event thread or fixture-specific RPC hook is involved.
using QueueBudget = std::shared_ptr<const net::FirstWriteBudget>;

QueueBudget queueBudget(CancellationToken token = {}) {
  return std::make_shared<client::EcQueuedSend>(client::EcRequestControl{Clock::now() + 30s, std::move(token)});
}

struct QueueFrame {
  explicit QueueFrame(QueueBudget budget = {}) {
    item.firstWrite = std::move(budget);
    item.sendBy = Clock::now() + 30s;
    uuid = net::Waiter::instance().bind(item);
  }
  ~QueueFrame() { net::Waiter::instance().sendFail(uuid); }

  net::WriteList encode(uint32_t retries = 0, size_t length = 37) {
    const std::string payload(length, static_cast<char>(uuid & 255));
    serde::MessagePacket packet(payload);
    packet.uuid = uuid;
    packet.flags = serde::EssentialFlags::IsReq;
    net::CoreRequestOptions options;
    options.sendRetryTimes = retries;
    auto frame = net::WriteItem::createMessage(packet, options);
    frame->uuid = uuid;
    frame->guarded = bool(item.firstWrite);
    bytes.assign(reinterpret_cast<const char *>(frame->buf->buff()), frame->buf->length());
    net::WriteList list(std::move(frame));
    list.setTransport(nullptr);
    return list;
  }

  bool pending() const { return net::Waiter::instance().contains(uuid); }
  net::Waiter::Item item;
  size_t uuid;
  std::string bytes;
};

struct QueueBatch {
  explicit QueueBatch(net::WriteListWithProgress &queue, bool batch = true)
      : count(queue.toIOVec(vec.data(), vec.size(), bytes, guarded, batch, rejected)) {}
  std::string_view at(uint32_t i) const {
    return {static_cast<const char *>(vec.at(i).iov_base), vec.at(i).iov_len};
  }
  std::array<struct iovec, 64> vec{};
  size_t bytes = 0;
  bool guarded = false;
  net::WriteList rejected;
  uint32_t count;
};

TEST(TestEcHelperDeadline, QueuedMixedBatchDefersCancellationAndKeepsOrder) {
  CancellationSource source;
  auto canceled = queueBudget(source.getToken());
  QueueFrame head(canceled), plain, middle(canceled), first(queueBudget()), second(queueBudget()), tail(canceled);
  net::WriteListWithProgress queue;
  for (auto *entry : {&head, &plain, &middle, &first, &second, &tail}) queue.concat(entry->encode());
  source.requestCancellation();
  {
    QueueBatch batch(queue);
    ASSERT_EQ(batch.count, 3u);
    EXPECT_TRUE(batch.guarded);
    EXPECT_EQ(batch.at(0), plain.bytes);
    EXPECT_EQ(batch.at(1), first.bytes);
    EXPECT_EQ(batch.at(2), second.bytes);
    EXPECT_TRUE(head.pending() && middle.pending() && tail.pending());
    queue.advance(batch.bytes);
  }
  EXPECT_TRUE(queue.empty());
  for (auto *entry : {&head, &middle, &tail}) {
    EXPECT_FALSE(entry->pending());
    EXPECT_EQ(entry->item.status.code(), StorageClientCode::kRequestCanceled);
  }
  EXPECT_TRUE(plain.pending() && first.pending() && second.pending());
}

TEST(TestEcHelperDeadline, QueuedZeroProgressRechecksAndHonorsTheWinningTimeout) {
  auto &waiter = net::Waiter::instance();
  QueueFrame before(queueBudget());
  auto list = before.encode();
  ASSERT_FALSE(list.empty());
  ASSERT_EQ(waiter.firstWriteStatus(before.uuid, net::Waiter::FirstWriteCheck::Preview), StatusCode::kOK);
  ASSERT_FALSE(before.item.admittedToSocket);
  waiter.timeout(before.uuid);
  EXPECT_TRUE(before.item.rejectedBeforeSend);
  EXPECT_EQ(waiter.firstWriteStatus(before.uuid, net::Waiter::FirstWriteCheck::Socket), RPCCode::kSendFailed);
  EXPECT_FALSE(before.item.admittedToSocket);

  CancellationSource source;
  QueueFrame entry(queueBudget(source.getToken()));
  net::WriteListWithProgress queue;
  queue.concat(entry.encode());
  {
    QueueBatch batch(queue);
    ASSERT_EQ(batch.count, 1u);
    ASSERT_TRUE(entry.item.admittedToSocket);
    queue.advance(0);
  }
  source.requestCancellation();
  {
    QueueBatch batch(queue);
    EXPECT_EQ(batch.count, 0u);
    EXPECT_EQ(batch.bytes, 0u);
    EXPECT_TRUE(queue.empty());
    ASSERT_TRUE(entry.pending());
    net::Waiter::instance().timeout(entry.uuid);
  }
  EXPECT_EQ(entry.item.status.code(), RPCCode::kTimeout);
  EXPECT_FALSE(entry.item.rejectedBeforeSend);
  EXPECT_FALSE(entry.pending());
}

TEST(TestEcHelperDeadline, QueuedWritesCheckBootLegacyAndNativeCutoffs) {
  auto control = client::EcRequestControl{Clock::now() + 30s, {}};
  control.helperBootDeadlineMicros = 0;
  QueueFrame boot(std::make_shared<client::EcQueuedSend>(control));
  const auto wall = EcHelperDeadline::wallMillis();
  const auto legacy = EcHelperDeadline::fromSamples(wall + 30000, 0, Clock::now(), wall + 5000);
  ASSERT_TRUE(legacy);
  ASSERT_FALSE(legacy->expired());
  ASSERT_FALSE(legacy->canForward());
  QueueFrame rollback(std::make_shared<client::EcQueuedSend>(*legacy, client::EcWorkerWindow{0, UINT64_MAX}));
  QueueFrame native(queueBudget());
  native.item.sendBy = Clock::now() - 1ms;
  net::WriteListWithProgress queue;
  for (auto *entry : {&boot, &rollback, &native}) queue.concat(entry->encode());
  {
    QueueBatch batch(queue);
    EXPECT_EQ(batch.count, 0u);
    EXPECT_TRUE(queue.empty());
  }
  for (auto *entry : {&boot, &rollback, &native}) {
    EXPECT_EQ(entry->item.status.code(), RPCCode::kTimeout);
    EXPECT_TRUE(entry->item.rejectedBeforeSend);
    EXPECT_FALSE(entry->pending());
  }

  // A successful preview does not grant a queued frame permission to
  // start after expiry. A frame with positive progress must still finish.
  const auto start = std::chrono::system_clock::now();
  const auto end = std::chrono::floor<std::chrono::seconds>(start) + 2s;
  const auto expires = static_cast<uint64_t>(end.time_since_epoch().count());
  const client::EcWorkerWindow worker{expires - 60, expires};
  EXPECT_FALSE(worker.contains(worker.issuedAtSeconds - 1));
  EXPECT_TRUE(worker.contains(worker.issuedAtSeconds));
  EXPECT_TRUE(worker.contains(expires - 1));
  EXPECT_FALSE(worker.contains(expires));
  control.helperBootDeadlineMicros.reset();
  control.workerWindow = worker;
  auto budget = std::make_shared<client::EcQueuedSend>(control);
  QueueFrame partial(budget), waiting(budget), plain;
  const auto origin = ecHelperBootMicros();
  ASSERT_TRUE(origin);
  const auto clocked = EcHelperDeadline::fromBootDeadline(*origin + 20'000'000);
  ASSERT_TRUE(clocked);
  const auto forwarded = ec_helper_detail::requestOptions(*clocked, net::Address::TCP, worker);
  ASSERT_OK(forwarded);
  QueueFrame helper(forwarded->firstWrite);
  control.workerWindow = client::EcWorkerWindow{expires + 30, expires + 60};
  QueueFrame early(std::make_shared<client::EcQueuedSend>(control));
  control.workerWindow.reset();
  queue.concat(partial.encode());
  {
    QueueBatch batch(queue);
    ASSERT_EQ(batch.count, 1u);
    ASSERT_GT(batch.bytes, 1u);
    queue.advance(1);
  }
  queue.concat(waiting.encode());
  queue.concat(helper.encode());
  queue.concat(early.encode());
  queue.concat(plain.encode());
  auto &waiter = net::Waiter::instance();
  ASSERT_EQ(waiter.firstWriteStatus(waiting.uuid, net::Waiter::FirstWriteCheck::Preview), StatusCode::kOK);
  ASSERT_EQ(waiter.firstWriteStatus(helper.uuid, net::Waiter::FirstWriteCheck::Preview), StatusCode::kOK);
  ASSERT_FALSE(waiting.item.admittedToSocket);
  std::this_thread::sleep_for(end - std::chrono::system_clock::now() + 5ms);
  ASSERT_FALSE(worker.active());
  ASSERT_FALSE(clocked->expired());
  {
    QueueBatch batch(queue);
    RecordProperty("worker_after_expiry_frames", static_cast<int>(batch.count));
    EXPECT_EQ(batch.count, 2u);
    if (batch.count == 2) {
      EXPECT_EQ(batch.at(0), std::string_view(partial.bytes).substr(1));
      EXPECT_EQ(batch.at(1), plain.bytes);
    }
    EXPECT_EQ(batch.bytes, partial.bytes.size() - 1 + plain.bytes.size());
    queue.advance(batch.bytes);
  }
  EXPECT_TRUE(queue.empty());
  EXPECT_TRUE(partial.pending() && plain.pending());
  for (auto *entry : {&waiting, &early, &helper}) {
    EXPECT_FALSE(entry->pending());
    EXPECT_FALSE(entry->item.admittedToSocket);
    EXPECT_TRUE(entry->item.rejectedBeforeSend);
    EXPECT_EQ(entry->item.status.code(), StatusCode::kAuthenticationFail);
  }

  // The credential can leave either end of its interval while a forward
  // waits for its first byte. The transport deadline is still far away.
  const auto old = EcHelperDeadline::receive(EcHelperDeadline::wallMillis() + 30000, 0);
  ASSERT_TRUE(old);
  for (const auto *hop : {&*clocked, &*old}) {
    for (const auto type : {net::Address::TCP, net::Address::RDMA}) {
      auto tick = std::make_shared<std::atomic<uint64_t>>(1000);
      auto opts = ec_helper_detail::requestOptions(*hop, type, {1000, 1002}, tick);
      ASSERT_OK(opts);
      ASSERT_TRUE(opts->firstWrite);
      for (uint64_t rejected : {999u, 1002u}) {
        tick->store(1001);
        QueueFrame frame(opts->firstWrite);
        queue.concat(frame.encode());
        ASSERT_EQ(waiter.firstWriteStatus(frame.uuid, net::Waiter::FirstWriteCheck::Preview), StatusCode::kOK);
        tick->store(rejected);
        {
          QueueBatch batch(queue);
          EXPECT_EQ(batch.count, 0u);
          EXPECT_TRUE(queue.empty());
        }
        EXPECT_TRUE(frame.item.rejectedBeforeSend);
        EXPECT_EQ(frame.item.status.code(), StatusCode::kAuthenticationFail);
      }
    }
  }

  // A scheduled expiration must not round down into a still-live tick.
  const auto join = [](net::Waiter::Item &item) -> folly::coro::Task<void> { co_await item.baton; };
  for (const auto fraction : {1us, 500us, 999us}) {
    QueueFrame subTick(queueBudget());
    const auto limit = std::chrono::ceil<std::chrono::milliseconds>(Clock::now()) + 2ms + fraction;
    subTick.item.sendBy = limit;
    net::Waiter::instance().scheduleAt(subTick.uuid, limit);
    folly::coro::blockingWait(join(subTick.item));
    EXPECT_GE(Clock::now(), limit);
    EXPECT_EQ(subTick.item.status.code(), RPCCode::kTimeout);
    EXPECT_FALSE(subTick.pending());
  }
}

TEST(TestEcHelperDeadline, QueuedRetirementExaminesOnlyOneBatchAtATime) {
  QueueFrame first, last;
  CancellationSource source;
  auto canceled = queueBudget(source.getToken());
  source.requestCancellation();
  std::vector<std::unique_ptr<QueueFrame>> stale;
  net::WriteListWithProgress queue;
  queue.concat(first.encode());
  for (unsigned i = 0; i != 128; ++i) {
    stale.emplace_back(std::make_unique<QueueFrame>(canceled));
    queue.concat(stale.back()->encode());
  }
  {
    QueueBatch batch(queue);
    ASSERT_EQ(batch.count, 1u);
    EXPECT_EQ(batch.at(0), first.bytes);
    EXPECT_FALSE(batch.guarded);
    queue.advance(batch.bytes);
  }
  EXPECT_FALSE(stale.at(62)->pending());
  EXPECT_TRUE(stale.at(63)->pending());
  queue.concat(last.encode());
  {
    QueueBatch batch(queue);
    EXPECT_EQ(batch.count, 0u);
    EXPECT_FALSE(queue.empty());
  }
  EXPECT_FALSE(stale.at(126)->pending());
  EXPECT_TRUE(stale.at(127)->pending());
  {
    QueueBatch batch(queue);
    ASSERT_EQ(batch.count, 1u);
    EXPECT_EQ(batch.at(0), last.bytes);
    queue.advance(batch.bytes);
  }
  EXPECT_FALSE(stale.at(127)->pending());
  EXPECT_TRUE(queue.empty());
}

TEST(TestEcHelperDeadline, QueuedNonBatchingSocketKeepsPerFrameAdmission) {
  QueueFrame plain, first(queueBudget()), second(queueBudget());
  net::WriteListWithProgress queue;
  for (auto *entry : {&plain, &first, &second}) queue.concat(entry->encode());
  for (auto *entry : {&plain, &first, &second}) {
    QueueBatch batch(queue, false);
    ASSERT_EQ(batch.count, 1u);
    EXPECT_EQ(batch.at(0), entry->bytes);
    EXPECT_EQ(batch.guarded, entry != &plain);
    queue.advance(batch.bytes);
  }
  EXPECT_TRUE(queue.empty());

  // A partial controlled frame remains isolated from an ordinary successor.
  QueueFrame partial(queueBudget()), tail;
  queue.concat(partial.encode());
  queue.concat(tail.encode());
  queue.advance(1);
  net::Waiter::instance().timeout(partial.uuid);
  {
    QueueBatch batch(queue, false);
    ASSERT_EQ(batch.count, 1u);
    ASSERT_TRUE(batch.guarded);
    EXPECT_EQ(batch.at(0), std::string_view(partial.bytes).substr(1));
    queue.advance(batch.bytes);
  }
  {
    QueueBatch batch(queue, false);
    ASSERT_EQ(batch.count, 1u);
    EXPECT_FALSE(batch.guarded);
    EXPECT_EQ(batch.at(0), tail.bytes);
    queue.advance(batch.bytes);
  }
  EXPECT_TRUE(queue.empty());
}

TEST(TestEcHelperDeadline, QueuedRetryPreservesLimitsAndCancellation) {
  for (uint32_t retries : {0u, 1u, 2u}) {
    QueueFrame ordinary;
    net::WriteList list = ordinary.encode(retries);
    for (uint32_t attempt = 0; attempt < retries; ++attempt) {
      auto again = list.extractForRetry();
      EXPECT_FALSE(again.empty());
      EXPECT_TRUE(ordinary.pending());
      list.concat(std::move(again));
    }
    EXPECT_TRUE(list.extractForRetry().empty());
    EXPECT_EQ(ordinary.item.status.code(), RPCCode::kSendFailed);
    EXPECT_FALSE(ordinary.pending());
  }
  QueueFrame retired(queueBudget());
  auto expired = retired.encode(2);
  net::Waiter::instance().timeout(retired.uuid);
  EXPECT_TRUE(expired.extractForRetry().empty());
  EXPECT_EQ(retired.item.status.code(), RPCCode::kTimeout);
  EXPECT_TRUE(retired.item.rejectedBeforeSend);

  CancellationSource source;
  QueueFrame read(queueBudget(source.getToken()));
  auto list = read.encode(1).extractForRetry();
  ASSERT_FALSE(list.empty());
  source.requestCancellation();
  net::WriteListWithProgress queue;
  list.setTransport(nullptr);
  queue.concat(std::move(list));
  {
    QueueBatch batch(queue);
    EXPECT_EQ(batch.count, 0u);
    EXPECT_TRUE(queue.empty());
  }
  EXPECT_EQ(read.item.status.code(), StorageClientCode::kRequestCanceled);
  EXPECT_TRUE(read.item.rejectedBeforeSend);
}

TEST(TestEcHelperDeadline, QueuedShortWriteCompletesOnlyTheStartedFrame) {
  int fd[2];
  ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, fd), 0);
  net::TcpSocket socket(fd[0]);
  FdWrapper peer(fd[1]);
  const int capacity = 4096;
  ASSERT_EQ(::setsockopt(socket.fd(), SOL_SOCKET, SO_SNDBUF, &capacity, sizeof(capacity)), 0);
  CancellationSource source;
  auto budget = queueBudget(source.getToken());
  QueueFrame started(budget), untouched(budget);
  net::WriteListWithProgress queue;
  queue.concat(started.encode(0, 65536));
  queue.concat(untouched.encode());
  std::string received;
  for (unsigned turn = 0; turn != 128 && !queue.empty(); ++turn) {
    QueueBatch batch(queue);
    ASSERT_EQ(batch.count, turn ? 1u : 2u);
    EXPECT_TRUE(batch.guarded);
    bool rescan = false;
    auto sent = socket.sendBatch(batch.vec.data(), batch.count, &rescan);
    ASSERT_OK(sent);
    ASSERT_GT(*sent, 0u);
    ASSERT_TRUE(rescan);
    if (turn == 0) {
      ASSERT_LT(*sent, started.bytes.size());
      source.requestCancellation();
      net::Waiter::instance().timeout(started.uuid);
    }
    queue.advance(*sent);
    const auto before = received.size();
    received.resize(before + *sent);
    ASSERT_EQ(::recv(peer, received.data() + before, *sent, 0), ssize_t(*sent));
  }
  EXPECT_TRUE(queue.empty());
  EXPECT_EQ(received, started.bytes);
  EXPECT_EQ(started.item.status.code(), RPCCode::kTimeout);
  EXPECT_EQ(untouched.item.status.code(), StorageClientCode::kRequestCanceled);
}

}  // namespace
}  // namespace hf3fs::storage
