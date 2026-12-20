#include <atomic>
#include <fstream>
#include <latch>
#include <stdexcept>
#include <sys/stat.h>
#include <sys/uio.h>
#include <thread>

#include "client/storage/EcQueuedSend.h"
#include "common/net/Waiter.h"
#include "common/net/WriteItem.h"
#include "storage/ec_helper/EcHelperHopClock.h"
#include "tests/EcRepairTestData.h"

namespace hf3fs::storage {
namespace {
using namespace std::chrono_literals;
using Steady = EcHelperDeadline::Clock;

struct LocalCredentials {
  EcHelperCapability helper;
  EcCapabilityV2 read;
};

class TestEcHelperHopClock : public ::testing::Test {
 protected:
  void SetUp() override {
    std::array<uint8_t, 32> bytes{};
    for (size_t i = 0; i != bytes.size(); ++i) bytes[i] = i + 31;
    dataKey = std::make_shared<EcCapabilityKey>(bytes);
    const auto path = directory.path() / "helper-clock.key";
    std::ofstream file(path.string(), std::ios::binary);
    file.write(reinterpret_cast<const char *>(bytes.data()), bytes.size());
    file.close();
    ASSERT_TRUE(file.good());
    ASSERT_EQ(::chmod(path.c_str(), 0600), 0);
    auto loaded = EcHelperKey::loadFile(std::filesystem::path(path.string()));
    ASSERT_OK(loaded);
    helperKey = std::move(*loaded);
    auto made = EcRepairPlan::create(data.input);
    ASSERT_OK(made);
    plan = std::move(*made);
    const auto &endpoint = data.input.sources[0].endpoint;
    local = {endpoint.engineUuid, endpoint.targetIncarnation, {endpoint.chainId, ChainVer(1)},
             endpoint.targetId, endpoint.nodeId};
    ASSERT_OK(resetRuntime());
    auto sampled = runtime->sampleStageClock({local.nodeId, Uuid::random(), 60'000'000});
    ASSERT_OK(sampled);
    sample = *sampled;
    auto issued = credentials(sample);
    ASSERT_OK(issued);
    grants = std::move(*issued);
  }

  Result<Void> resetRuntime() {
    const auto actual = ecHelperBootMicros();
    if (!actual) return makeError(StatusCode::kIOError);
    now = *actual;
    failure = 0;
    CHECK_RESULT(created, EcReadAuthorizationRuntime::create(dataKey, local.nodeId, 60'000'000, [this] {
      ++samples;
      if (failure == 1) return std::optional<uint64_t>{};
      if (failure == 2) throw std::runtime_error("controlled clock failure");
      return std::optional<uint64_t>{now.load()};
    }));
    runtime = std::move(created);
    return Void{};
  }

  // Issue all ten source D grants before deriving the local H batch. Every
  // sample and credential goes through its real signer and verification API.
  Result<LocalCredentials> credentials(const EcStageClockSample &localSample) const {
    std::array<EcCapabilityV2, 10> reads;
    for (size_t i = 0; i != reads.size(); ++i) {
      const auto &source = data.input.sources[i];
      EcGrantBindingV2 binding;
      binding.identity = source.identity;
      binding.fragmentOperationId = source.operationId;
      binding.engineUuid = source.endpoint.engineUuid;
      binding.targetIncarnation = source.endpoint.targetIncarnation;
      binding.nodeId = source.endpoint.nodeId;
      binding.chainId = source.endpoint.chainId;
      binding.targetId = source.endpoint.targetId;
      binding.expectedLength = source.integrity.wholeLength;
      binding.expectedCrc32c = source.integrity.wholeCrc32c;
      CHECK_RESULT(integrity, digestEcIntegrityV2(source.identity, source.integrity));
      binding.integrityDigest = integrity;
      binding.ownerUid = data.input.ownerUid;
      binding.clientNamespace = data.input.clientNamespace;
      binding.scopeObject = source.identity.object;
      binding.scopeKind = EcGrantScope::WriteOperation;
      binding.scopeId = data.input.operationId;
      EcStageClockSample current = localSample;
      if (i) {
        const EcStageClockReq request{binding.nodeId, Uuid::random(), 60'000'000};
        const EcDataWindow window{Uuid::random(), 1000 + i * 1'000'000'000,
                                 60'001'000 + i * 1'000'000'000};
        CHECK_RESULT(other, signEcStageClockSample(*dataKey, request, window));
        current = std::move(other);
      }
      CHECK_RESULT(clock, verifyEcStageClockSample(*dataKey, current, current.request));
      CHECK_RESULT(read, signEcStageGrant(*dataKey, clock, binding, uint16_t(EcGrantRightV2::ReadBlock), 120));
      reads[i] = std::move(read);
    }
    CHECK_RESULT(batch, digestEcHelperBatch(*plan, reads, nullptr));
    CHECK_RESULT(clock, verifyEcStageClockSample(*dataKey, localSample, localSample.request));
    CHECK_RESULT(helper, signEcReceiverHelperGrant(*helperKey, *plan, 0, 1, clock, 30, batch));
    return LocalCredentials{std::move(helper), std::move(reads[0])};
  }

  Result<EcHelperSource> source(const LocalCredentials &value) const {
    return EcHelperSource::verify(*plan, 0, 0, ChainVer(1), value.helper, value.read, *helperKey,
                                 dataKey, local, EcGrantTime::receiver(runtime->runtime(), now));
  }

  EcHelperDeadline budget(uint64_t end) const {
    const auto arrival = Steady::now();
    return {arrival, arrival + 50s, 0, arrival, 0, end};
  }

  folly::test::TemporaryDirectory directory;
  repair_test::Data data = repair_test::makeData(31);
  std::shared_ptr<const EcRepairPlan> plan;
  std::shared_ptr<const EcCapabilityKey> dataKey;
  std::unique_ptr<EcHelperKey> helperKey;
  EcLocalTargetV2 local;
  std::atomic<uint64_t> now{0};
  std::atomic<unsigned> failure{0}, samples{0}, wallReads{0};
  const std::function<uint64_t()> wall = [this] { ++wallReads; return uint64_t{1000}; };
  std::shared_ptr<EcReadAuthorizationRuntime> runtime;
  EcStageClockSample sample;
  LocalCredentials grants;
};

TEST_F(TestEcHelperHopClock, ReceiverSampleAndSourceRecheckRetainLocalIdentityWithoutWallReads) {
  EcHelperHopClock clock(grants.helper, runtime, wall);
  auto sampled = clock.sample();
  ASSERT_OK(sampled);
  EXPECT_TRUE(sampled->isReceiver);
  EXPECT_EQ(sampled->runtime, runtime->runtime());
  EXPECT_EQ(sampled->now, now.load());
  auto verified = source(grants);
  ASSERT_OK(verified);
  ASSERT_OK(verified->recheck(helperKey.get(), dataKey.get(), local, *sampled));
  EXPECT_EQ(verified->expires(), grants.helper.claims.receiver.expiresBootMicros);
  const auto start = grants.helper.claims.receiver.issuedBootMicros;
  const auto end = verified->expires();
  ASSERT_ERROR(EcHelperSource::verify(*plan, 0, 0, ChainVer(1), grants.helper, grants.read, *helperKey,
                                      dataKey, local, EcGrantTime(start)), StatusCode::kAuthenticationFail);
  ASSERT_OK(verified->recheck(helperKey.get(), dataKey.get(), local,
                            EcGrantTime::receiver(runtime->runtime(), end - 1)));
  for (const auto &at : {EcGrantTime(start), EcGrantTime::receiver(Uuid::random(), start),
                         EcGrantTime::receiver(runtime->runtime(), start - 1),
                         EcGrantTime::receiver(runtime->runtime(), end)})
    ASSERT_ERROR(verified->recheck(helperKey.get(), dataKey.get(), local, at), StatusCode::kAuthenticationFail);
  ASSERT_ERROR(verified->recheck(nullptr, dataKey.get(), local, *sampled), StatusCode::kAuthenticationFail);
  std::array<uint8_t, 32> otherBytes{};
  EcCapabilityKey otherKey(otherBytes);
  ASSERT_ERROR(verified->recheck(helperKey.get(), &otherKey, local, *sampled), StatusCode::kAuthenticationFail);
  for (unsigned change = 0; change != 5; ++change) {
    auto current = local;
    if (change == 0) ++current.vChainId.chainVer;
    if (change == 1) current.targetId = TargetId(1);
    if (change == 2) current.nodeId = NodeId(1);
    if (change == 3) current.engineUuid = Uuid::random();
    if (change == 4) current.targetIncarnation = Uuid::random();
    ASSERT_ERROR(verified->recheck(helperKey.get(), dataKey.get(), current, *sampled),
                 StorageClientCode::kRoutingVersionMismatch);
  }
  ASSERT_ERROR(clock.sample(1000), StatusCode::kAuthenticationFail);
  EcHelperHopClock missing(grants.helper, {}, wall);
  ASSERT_ERROR(missing.sample(), StatusCode::kAuthenticationFail);
  ASSERT_FALSE(missing.fence());
  EXPECT_EQ(wallReads.load(), 0u);

  auto oldClaims = makeEcHelperClaims(*plan, 0, 1, 1000, 30);
  ASSERT_OK(oldClaims);
  auto old = signEcHelperGrant(*helperKey, *oldClaims, 1000);
  ASSERT_OK(old);
  EcHelperHopClock legacy(*old, runtime, wall);
  auto oldTime = legacy.sample();
  ASSERT_OK(oldTime);
  EXPECT_FALSE(oldTime->isReceiver);
  EXPECT_EQ(oldTime->now, 1000u);
  ASSERT_OK(legacy.sample(1001));
  EXPECT_EQ(wallReads.load(), 1u);
  EXPECT_FALSE(legacy.fence());
}

TEST_F(TestEcHelperHopClock, ConstrainUsesMinimumWithoutRenewalAndRejectsMissingBudgetOrPolicyMismatch) {
  EcHelperHopClock clock(grants.helper, runtime, wall);
  auto verified = source(grants);
  ASSERT_OK(verified);
  auto limit = budget(now + 50'000'000);
  limit.localDeadline = Steady::now() + 5s;
  const auto initialSteady = limit.localDeadline;
  ASSERT_OK(clock.constrain(limit, *verified, dataKey.get()));
  EXPECT_EQ(*limit.bootDeadlineMicros, verified->expires());
  EXPECT_EQ(limit.localDeadline, initialSteady);
  ASSERT_OK(clock.constrain(limit, *verified, dataKey.get()));
  EXPECT_EQ(*limit.bootDeadlineMicros, verified->expires());
  EXPECT_EQ(limit.localDeadline, initialSteady);
  auto earlier = budget(now + 10'000'000);
  const auto initialBoot = earlier.bootDeadlineMicros;
  const auto initialLongSteady = earlier.localDeadline;
  ASSERT_OK(clock.constrain(earlier, *verified, dataKey.get()));
  EXPECT_EQ(earlier.bootDeadlineMicros, initialBoot);
  EXPECT_LE(earlier.localDeadline, initialLongSteady);

  auto noBudget = limit;
  noBudget.bootDeadlineMicros.reset();
  ASSERT_ERROR(clock.constrain(noBudget, *verified, dataKey.get()), StatusCode::kAuthenticationFail);
  ASSERT_ERROR(clock.constrain(limit, *verified, nullptr), StatusCode::kAuthenticationFail);
  auto second = EcReadAuthorizationRuntime::create(dataKey, local.nodeId, 60'000'000, [this] {
    return std::optional<uint64_t>{now.load()};
  });
  ASSERT_OK(second);
  EcHelperHopClock restarted(grants.helper, *second, wall);
  ASSERT_ERROR(restarted.constrain(limit, *verified, dataKey.get()), StatusCode::kAuthenticationFail);

  // A correctly signed D can still exceed the receiver's configured policy.
  // Its H remains only 30 s; checking only the H would miss this rejection.
  auto request = sample.request;
  request.nonce = Uuid::random();
  request.lifetimeMicros = 61'000'000;
  auto window = sample.window;
  window.expiresBootMicros = window.issuedBootMicros + request.lifetimeMicros;
  auto oversized = signEcStageClockSample(*dataKey, request, window);
  ASSERT_OK(oversized);
  auto issued = credentials(*oversized);
  ASSERT_OK(issued);
  auto longSource = source(*issued);
  ASSERT_OK(longSource);
  EcHelperHopClock policy(issued->helper, runtime, wall);
  ASSERT_ERROR(policy.constrain(limit, *longSource, dataKey.get()), StatusCode::kAuthenticationFail);
  EXPECT_EQ(wallReads.load(), 0u);
}

TEST_F(TestEcHelperHopClock, ScopeWaitRoundsDownAndHonorsBothOriginalDeadlines) {
  EcHelperHopClock clock(grants.helper, runtime, wall);
  const auto end = grants.helper.claims.receiver.expiresBootMicros;
  auto limit = budget(end);
  EcHelperProofActivation activation;
  activation.slept = 10s;
  // Legacy activation accounting must not restore the extra scope-wait
  // allowance of a receiver-clock hop, even while its H remains valid.
  auto elapsedExtraWait = limit;
  elapsedExtraWait.receivedAt = Steady::now() - 2s;
  auto noExtra = clock.scopeWait(elapsedExtraWait, 1000, activation, UINT64_MAX);
  ASSERT_OK(noExtra);
  EXPECT_EQ(*noExtra, 0u);
  now = end - 1000;
  auto submillisecond = clock.scopeWait(limit, 1000, activation, 0);
  ASSERT_OK(submillisecond);
  EXPECT_EQ(*submillisecond, 0u);
  now = end - 1;
  auto fractional = clock.scopeWait(limit, 1000, activation, 0);
  ASSERT_OK(fractional);
  EXPECT_EQ(*fractional, 0u);
  auto pastSteady = limit;
  pastSteady.localDeadline = Steady::now() - 1ms;
  ASSERT_ERROR(clock.scopeWait(pastSteady, 1000, activation, UINT64_MAX), StorageClientCode::kTimeout);
  auto noTicketBudget = limit;
  noTicketBudget.bootDeadlineMicros.reset();
  ASSERT_ERROR(clock.scopeWait(noTicketBudget, 1000, activation, UINT64_MAX), StorageClientCode::kTimeout);
  now = end;
  ASSERT_ERROR(clock.scopeWait(limit, 1000, activation, UINT64_MAX), StorageClientCode::kTimeout);
  EXPECT_EQ(wallReads.load(), 0u);
}

TEST(TestEcReceiverClockFence, OverlappingSamplesKeepTheLaterReadingAndNeverReopenAClosedFence) {
  EcReceiverClockFence fence;
  ASSERT_EQ(fence.observe([] { return std::optional<uint64_t>{100}; }), 100u);
  std::latch entered(1), release(1);
  std::optional<uint64_t> slow;
  std::thread reader([&] {
    slow = fence.observe([&] {
      entered.count_down();
      release.wait();
      return std::optional<uint64_t>{150};
    });
  });
  entered.wait();
  const auto fast = fence.observe([] { return std::optional<uint64_t>{200}; });
  release.count_down();
  reader.join();
  EXPECT_EQ(fast, 200u);
  EXPECT_EQ(slow, 200u);
  EXPECT_TRUE(fence.active());

  std::latch enteredAgain(1), releaseAgain(1);
  std::thread closingReader([&] {
    slow = fence.observe([&] {
      enteredAgain.count_down();
      releaseAgain.wait();
      return std::optional<uint64_t>{300};
    });
  });
  enteredAgain.wait();
  fence.close();
  releaseAgain.count_down();
  closingReader.join();
  EXPECT_FALSE(slow);
  unsigned calls = 0;
  EXPECT_FALSE(fence.observe([&] { ++calls; return std::optional<uint64_t>{400}; }));
  EXPECT_EQ(calls, 0u);
}

// Use the real first-write queue and Waiter lifecycle. Positive socket
// progress must finish its frame even after the runtime closes the fence.
struct ReceiverQueueFrame {
  explicit ReceiverQueueFrame(std::shared_ptr<const net::FirstWriteBudget> budget = {}) {
    item.firstWrite = std::move(budget);
    item.sendBy = Steady::now() + 50s;
    uuid = net::Waiter::instance().bind(item);
  }
  ~ReceiverQueueFrame() { net::Waiter::instance().sendFail(uuid); }
  net::WriteList encode() {
    const std::string payload(37, static_cast<char>(uuid & 255));
    serde::MessagePacket packet(payload);
    packet.uuid = uuid;
    packet.flags = serde::EssentialFlags::IsReq;
    auto frame = net::WriteItem::createMessage(packet, net::CoreRequestOptions{});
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
struct ReceiverQueueBatch {
  explicit ReceiverQueueBatch(net::WriteListWithProgress &queue)
      : count(queue.toIOVec(vec.data(), vec.size(), bytes, guarded, true, rejected)) {}
  std::string_view at(size_t i) const {
    return {static_cast<const char *>(vec.at(i).iov_base), vec.at(i).iov_len};
  }
  std::array<struct iovec, 16> vec{};
  size_t bytes = 0;
  bool guarded = false;
  net::WriteList rejected;
  uint32_t count;
};

TEST_F(TestEcHelperHopClock, RuntimeStopAndClockFailureRejectUnsentFramesWhileStartedFramesFinish) {
  for (unsigned fault = 0; fault != 4; ++fault) {
    SCOPED_TRACE(fault);
    ASSERT_OK(resetRuntime());
    auto currentSample = runtime->sampleStageClock({local.nodeId, Uuid::random(), 60'000'000});
    ASSERT_OK(currentSample);
    auto issued = credentials(*currentSample);
    ASSERT_OK(issued);
    auto verified = source(*issued);
    ASSERT_OK(verified);
    EcHelperHopClock clock(issued->helper, runtime, wall);
    auto limit = budget(now + 50'000'000);
    ASSERT_OK(clock.constrain(limit, *verified, dataKey.get()));
    auto queued = std::make_shared<client::EcQueuedSend>(limit, clock.fence());
    ReceiverQueueFrame partial(queued), waiting(queued), plain;
    net::WriteListWithProgress queue;
    queue.concat(partial.encode());
    {
      ReceiverQueueBatch batch(queue);
      ASSERT_EQ(batch.count, 1u);
      ASSERT_GT(batch.bytes, 1u);
      queue.advance(1);
    }
    queue.concat(waiting.encode());
    queue.concat(plain.encode());
    ASSERT_EQ(net::Waiter::instance().firstWriteStatus(waiting.uuid, net::Waiter::FirstWriteCheck::Preview),
              StatusCode::kOK);
    EXPECT_FALSE(waiting.item.admittedToSocket);
    if (!fault) {
      runtime->stop();
      ASSERT_ERROR(clock.sample(), StorageClientCode::kRequestCanceled);
    } else {
      if (fault == 3) --now;
      else failure = fault;
      ASSERT_ERROR(clock.sample(), StorageCode::kEcReadClockInvalid);
    }
    EXPECT_FALSE(clock.fence()->active());
    ASSERT_ERROR(queued->remaining(), RPCCode::kTimeout);
    {
      ReceiverQueueBatch batch(queue);
      ASSERT_EQ(batch.count, 2u);
      EXPECT_EQ(batch.at(0), std::string_view(partial.bytes).substr(1));
      EXPECT_EQ(batch.at(1), plain.bytes);
      EXPECT_TRUE(waiting.pending());
      queue.advance(batch.bytes);
    }
    EXPECT_TRUE(queue.empty());
    EXPECT_FALSE(waiting.pending());
    EXPECT_EQ(waiting.item.status.code(), RPCCode::kTimeout);
    EXPECT_TRUE(waiting.item.rejectedBeforeSend);
    EXPECT_TRUE(partial.pending());
    EXPECT_TRUE(plain.pending());
    failure = 0;
    now += 60'000'000;
    if (fault) ASSERT_ERROR(clock.sample(), StorageCode::kEcReadClockInvalid);
    else ASSERT_ERROR(clock.sample(), StorageClientCode::kRequestCanceled);
  }
  EXPECT_EQ(wallReads.load(), 0u);
}

TEST_F(TestEcHelperHopClock, QueuedReceiverSendRejectsMissingBudgetAndAlreadyConsumedDeadlines) {
  auto limit = budget(now + 50'000'000);
  client::EcQueuedSend noFence(limit, std::shared_ptr<EcReceiverClockFence>{});
  ASSERT_ERROR(noFence.remaining(), RPCCode::kTimeout);
  limit.bootDeadlineMicros.reset();
  client::EcQueuedSend noBoot(limit, runtime->sendFence());
  ASSERT_ERROR(noBoot.remaining(), RPCCode::kTimeout);
  limit.bootDeadlineMicros = 1;
  client::EcQueuedSend expiredBoot(limit, runtime->sendFence());
  ASSERT_ERROR(expiredBoot.remaining(), RPCCode::kTimeout);
  limit.bootDeadlineMicros = UINT64_MAX - 1;
  limit.localDeadline = Steady::now() - 1ms;
  client::EcQueuedSend expiredSteady(limit, runtime->sendFence());
  ASSERT_ERROR(expiredSteady.remaining(), RPCCode::kTimeout);
  EXPECT_EQ(wallReads.load(), 0u);
}

}  // namespace
}  // namespace hf3fs::storage
