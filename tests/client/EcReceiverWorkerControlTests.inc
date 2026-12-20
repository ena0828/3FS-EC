#include <array>
#include <sys/uio.h>

#include "client/storage/EcQueuedSend.h"
#include "client/storage/EcRmwTransport.h"
#include "common/net/Waiter.h"
#include "common/net/WriteItem.h"

namespace hf3fs::storage::client::test {
namespace {
using ReceiverSteady = std::chrono::steady_clock;

EcRequestControl receiverWorkerControl(CancellationToken cancellation = {}) {
  EcRequestControl control{ReceiverSteady::now() + std::chrono::seconds(30), std::move(cancellation)};
  control.workerReceiver = std::make_shared<EcReceiverClockFence>();
  const auto boot = ecHelperBootMicros();
  control.helperBootDeadlineMicros = boot ? *boot + 20'000'000 : 0;
  return control;
}

TEST(TestEcReceiverWorkerControl, SnapshotOwnsOnlyFenceAndKeepsFixedLocalLimits) {
  auto control = receiverWorkerControl();
  auto fence = control.workerReceiver;
  std::weak_ptr<EcReceiverClockFence> weak = fence;
  auto budget = std::make_shared<EcQueuedSend>(control);
  auto before = budget->remaining();
  ASSERT_TRUE(before);
  EXPECT_GT(*before, Duration::zero());
  EXPECT_LE(*before, 20_s);
  const auto originalBoot = control.helperBootDeadlineMicros;
  const auto originalSteady = control.deadline;

  // The network owns an immutable snapshot, not the caller's control or job.
  control.helperBootDeadlineMicros = 0;
  control.deadline = {};
  control.workerReceiver.reset();
  fence.reset();
  ASSERT_FALSE(weak.expired());
  auto later = budget->remaining();
  ASSERT_TRUE(later);
  EXPECT_LE(*later, *before);
  EXPECT_GT(*originalBoot, 0u);
  EXPECT_GT(originalSteady, ReceiverSteady::now());
  weak.lock()->close();
  auto closed = budget->remaining();
  ASSERT_FALSE(closed);
  EXPECT_EQ(closed.error().code(), RPCCode::kTimeout);
  budget.reset();
  EXPECT_TRUE(weak.expired());
}

TEST(TestEcReceiverWorkerControl, RejectsMixedDomainsMissingBootAndExpiredLocalBounds) {
  auto control = receiverWorkerControl();
  control.workerWindow = EcWorkerWindow{0, UINT64_MAX};
  auto mixed = EcQueuedSend(control).remaining();
  ASSERT_FALSE(mixed);
  EXPECT_EQ(mixed.error().code(), StatusCode::kInvalidArg);
  control.workerWindow.reset();
  control.helperBootDeadlineMicros.reset();
  auto missing = EcQueuedSend(control).remaining();
  ASSERT_FALSE(missing);
  EXPECT_EQ(missing.error().code(), StatusCode::kInvalidArg);
  control.helperBootDeadlineMicros = 0;
  auto expiredBoot = EcQueuedSend(control).remaining();
  ASSERT_FALSE(expiredBoot);
  EXPECT_EQ(expiredBoot.error().code(), RPCCode::kTimeout);
  control = receiverWorkerControl();
  control.deadline = ReceiverSteady::now() - std::chrono::seconds(1);
  auto expiredSteady = EcQueuedSend(control).remaining();
  ASSERT_FALSE(expiredSteady);
  EXPECT_EQ(expiredSteady.error().code(), RPCCode::kTimeout);

  control = receiverWorkerControl();
  auto legacy = EcHelperDeadline::receive(EcHelperDeadline::wallMillis() + 30'000, 0);
  ASSERT_TRUE(legacy);
  auto mixedForward = EcQueuedSend(control, &*legacy).remaining();
  ASSERT_FALSE(mixedForward);
  EXPECT_EQ(mixedForward.error().code(), StatusCode::kInvalidArg);
  // A helper's existing local BOOT limit does not itself require a receiver fence.
  control.workerReceiver.reset();
  ASSERT_TRUE(EcQueuedSend(control).remaining());
  control.workerWindow = EcWorkerWindow{0, UINT64_MAX};
  ASSERT_TRUE(EcQueuedSend(control).remaining());
}

struct ReceiverWorkerFrame {
  explicit ReceiverWorkerFrame(std::shared_ptr<const net::FirstWriteBudget> budget = {}) {
    item.firstWrite = std::move(budget);
    item.sendBy = ReceiverSteady::now() + std::chrono::seconds(30);
    uuid = net::Waiter::instance().bind(item);
  }
  ~ReceiverWorkerFrame() { net::Waiter::instance().sendFail(uuid); }
  net::WriteList encode() {
    const std::string payload(37, static_cast<char>(uuid & 255));
    serde::MessagePacket packet(payload);
    packet.uuid = uuid;
    packet.flags = serde::EssentialFlags::IsReq;
    net::CoreRequestOptions options;
    options.sendRetryTimes = 0;
    auto frame = net::WriteItem::createMessage(packet, options);
    frame->uuid = uuid;
    frame->guarded = bool(item.firstWrite);
    bytes.assign(reinterpret_cast<const char *>(frame->buf->buff()), frame->buf->length());
    net::WriteList list(std::move(frame));
    list.setTransport(nullptr);
    return list;
  }
  net::Waiter::Item item;
  size_t uuid;
  std::string bytes;
};
struct ReceiverWorkerBatch {
  explicit ReceiverWorkerBatch(net::WriteListWithProgress &queue)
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

TEST(TestEcReceiverWorkerControl, RealQueueRejectsUnsentFramesAndFinishesAlreadyStartedBytes) {
  for (unsigned fault = 0; fault != 3; ++fault) {
    SCOPED_TRACE(fault);
    CancellationSource cancellation;
    auto control = receiverWorkerControl(cancellation.getToken());
    auto budget = std::make_shared<EcQueuedSend>(control);
    ASSERT_TRUE(budget->remaining());
    ReceiverWorkerFrame partial(budget), waiting(budget), plain;
    net::WriteListWithProgress queue;
    queue.concat(partial.encode());
    {
      ReceiverWorkerBatch batch(queue);
      ASSERT_EQ(batch.count, 1u);
      ASSERT_GT(batch.bytes, 1u);
      queue.advance(1);
    }
    queue.concat(waiting.encode());
    queue.concat(plain.encode());
    ASSERT_EQ(net::Waiter::instance().firstWriteStatus(waiting.uuid, net::Waiter::FirstWriteCheck::Preview),
              StatusCode::kOK);
    EXPECT_FALSE(waiting.item.admittedToSocket);
    if (fault == 0) control.workerReceiver->close();
    else if (fault == 1) cancellation.requestCancellation();
    else {
      // Production already sampled real BOOTTIME. A rollback closes the same
      // fence permanently; this injects a scalar, never a network callback.
      EXPECT_FALSE(control.workerReceiver->observe([] { return std::optional<uint64_t>{0}; }));
      EXPECT_FALSE(control.workerReceiver->active());
    }
    const auto expected = fault == 1 ? StorageClientCode::kRequestCanceled : RPCCode::kTimeout;
    {
      ReceiverWorkerBatch batch(queue);
      ASSERT_EQ(batch.count, 2u);
      EXPECT_EQ(batch.at(0), std::string_view(partial.bytes).substr(1));
      EXPECT_EQ(batch.at(1), plain.bytes);
      EXPECT_TRUE(net::Waiter::instance().contains(waiting.uuid));
      queue.advance(batch.bytes);
    }
    EXPECT_TRUE(queue.empty());
    EXPECT_FALSE(net::Waiter::instance().contains(waiting.uuid));
    EXPECT_TRUE(waiting.item.rejectedBeforeSend);
    EXPECT_FALSE(waiting.item.admittedToSocket);
    EXPECT_EQ(waiting.item.status.code(), expected);
    EXPECT_TRUE(net::Waiter::instance().contains(partial.uuid));
    EXPECT_TRUE(net::Waiter::instance().contains(plain.uuid));
    EXPECT_FALSE(budget->remaining());
  }
}

TEST(TestEcReceiverWorkerControl, RmwBindKeepsFirstWriteBudgetAndOtherCallsRejectWorkerFence) {
  auto control = receiverWorkerControl();
  const auto tcp = address(9500, net::Address::TCP);
  auto options = ec_rmw_detail::requestOptions(tcp, control, true);
  ASSERT_TRUE(options);
  ASSERT_TRUE(options->firstWrite);
  ASSERT_TRUE(options->timeout);
  EXPECT_LE(*options->timeout, 20_s);
  EXPECT_EQ(options->sendRetryTimes, 0u);
  EXPECT_FALSE(options->requireRdma);
  auto unrelated = ec_rmw_detail::requestOptions(tcp, control, false);
  ASSERT_FALSE(unrelated);
  EXPECT_EQ(unrelated.error().code(), StatusCode::kInvalidArg);

  net::Client::Config config;
  auto transport = std::make_shared<EcRmwTransport>(config);  // Never starts a network client.
  const auto rejected = [](const auto &result, status_code_t code) {
    ASSERT_FALSE(result);
    EXPECT_EQ(result.error().code(), code);
  };
  rejected(blockingWait(transport->install(tcp, {}, control)), StatusCode::kInvalidArg);
  rejected(blockingWait(transport->put(tcp, {}, control)), StatusCode::kInvalidArg);
  rejected(blockingWait(transport->action(tcp, {}, control)), StatusCode::kInvalidArg);
  auto mixed = control;
  mixed.workerWindow = EcWorkerWindow{0, UINT64_MAX};
  rejected(blockingWait(transport->bind(tcp, {}, mixed)), StatusCode::kInvalidArg);
  mixed = control;
  mixed.helperBootDeadlineMicros.reset();
  rejected(blockingWait(transport->bind(tcp, {}, mixed)), StatusCode::kInvalidArg);
  control.workerReceiver->close();
  rejected(options->firstWrite->remaining(), RPCCode::kTimeout);
  // No dispatch occurred, so a local failure must not claim unknown commit.
  rejected(blockingWait(transport->bind(tcp, {}, control)), StorageClientCode::kTimeout);
  control = receiverWorkerControl();
  CancellationSource cancellation;
  control.cancellation = cancellation.getToken();
  cancellation.requestCancellation();
  rejected(blockingWait(transport->bind(tcp, {}, control)), StorageClientCode::kRequestCanceled);
}

TEST(TestEcReceiverWorkerControl, StorageRestrictsWorkerFenceToSixD3Operations) {
  StorageClient::Config config;
  hf3fs::tests::FakeMgmtdClient mgmtd;
  auto client = std::make_unique<StorageClientImpl>(ClientId{Uuid::zero(), "receiver-worker-control"}, config, mgmtd);
  auto control = receiverWorkerControl();
  const auto rejected = [](const auto &result, status_code_t code) {
    ASSERT_FALSE(result);
    EXPECT_EQ(result.error().code(), code);
  };
  // These are local-control tests with deliberately incomplete requests. An
  // accepted control reaches NotInitialized, not authentication or data I/O.
  const auto exercise = [&](uint16_t version, const EcRequestControl &selected, status_code_t code) {
    EcReadBlockV2Req read; read.grant.claims.version = version;
    EcBeginStageV2Req begin; begin.grant.claims.version = version;
    EcAppendStageV2Req append; append.grant.claims.version = version;
    EcQueryStageV2Req query; query.grant.claims.version = version;
    EcReconcileStageV2Req reconcile; reconcile.grant.claims.version = version;
    EcSealStageV2Req seal; seal.grant.claims.version = version;
    rejected(blockingWait(client->readEcBlockV2Controlled(read, selected)), code);
    rejected(blockingWait(client->beginEcStageV2Controlled(begin, selected)), code);
    rejected(blockingWait(client->appendEcStageV2Controlled(append, selected)), code);
    rejected(blockingWait(client->queryEcStageV2Controlled(query, selected)), code);
    rejected(blockingWait(client->reconcileEcStageV2Controlled(reconcile, selected)), code);
    rejected(blockingWait(client->sealEcStageV2Controlled(seal, selected)), code);
  };
  exercise(kEcReceiverGrantVersion, control, StorageClientCode::kNotInitialized);
  exercise(kEcGrantVersionV2, control, StatusCode::kInvalidArg);
  auto mixed = control;
  mixed.workerWindow = EcWorkerWindow{0, UINT64_MAX};
  exercise(kEcReceiverGrantVersion, mixed, StatusCode::kInvalidArg);
  mixed.workerReceiver.reset();
  exercise(kEcReceiverGrantVersion, mixed, StatusCode::kInvalidArg);
  exercise(kEcGrantVersionV2, mixed, StorageClientCode::kNotInitialized);
  mixed = control;
  mixed.helperBootDeadlineMicros.reset();
  exercise(kEcReceiverGrantVersion, mixed, StatusCode::kInvalidArg);
  rejected(blockingWait(client->readEcBlockBoundV2Controlled({}, control)), StatusCode::kInvalidArg);
  rejected(blockingWait(client->readbackEcReplacementV2Controlled({}, control)), StatusCode::kInvalidArg);
  rejected(blockingWait(client->sampleEcStageClockControlled({}, control)), StatusCode::kInvalidArg);
  control.workerReceiver->close();
  exercise(kEcReceiverGrantVersion, control, StorageClientCode::kTimeout);
}

}  // namespace
}  // namespace hf3fs::storage::client::test
