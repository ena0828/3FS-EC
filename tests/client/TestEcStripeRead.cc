#include <algorithm>
#include <atomic>
#include <bit>
#include <folly/ScopeGuard.h>
#include <folly/experimental/coro/BlockingWait.h>
#include <folly/experimental/coro/Sleep.h>
#include <gtest/gtest.h>
#include <thread>

#include "client/ec/EcStripeRead.h"
#include "fbs/storage/EcStageClock.h"

namespace hf3fs::client::ec::test {
namespace {
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

// A controlled, owned transport; these tests do not claim RPC authentication
// or native-service coverage. In-flight cancellation models TCP: a dispatched
// response remains alive until its gate opens or its finite deadline expires.
class GatedTransport final : public EcReadTransport {
 public:
  std::atomic<uint16_t> blocked{0};
  std::atomic<uint16_t> failed{0};
  std::atomic<uint16_t> corrupt{0};
  std::atomic<size_t> started{0};
  std::atomic<size_t> active{0};
  std::atomic<uint16_t> attemptedMask{0};
  size_t releaseAfter = 11;

  static std::string bytes(uint16_t shard) { return std::string(128, char('a' + shard)); }

  CoTryTask<storage::EcReadResult> read(storage::EcAuthorizedReadReq wire, EcReadControl control) override {
    ++active;
    SCOPE_EXIT { --active; };
    ++started;
    const auto &request = wire.request;
    const uint16_t bit = uint16_t(1u << request.identity.shard);
    attemptedMask.fetch_or(bit);
    while (started.load() < releaseAfter || (blocked.load() & bit)) {
      if (Clock::now() >= control.deadline) co_return makeError(StorageClientCode::kTimeout);
      co_await folly::coro::sleep(1ms);
    }
    if (failed.load() & bit) co_return makeError(StorageClientCode::kCommError);
    storage::EcReadResult result;
    result.receipt.identity = request.identity;
    result.receipt.vChainId = request.vChainId;
    result.receipt.targetId = request.targetId;
    result.receipt.operationId = request.operationId;
    result.receipt.length = request.expectedLength;
    result.receipt.checksum = request.checksum;
    result.payload.data = bytes(request.identity.shard);
    if (corrupt.load() & bit) result.payload.data[0] ^= 1;
    co_return result;
  }
};

EcStripeReadInput input() {
  EcStripeReadInput result;
  auto &manifest = result.manifest;
  manifest.object.inode = meta::InodeId(12345);
  manifest.object.incarnation = Uuid::random();
  manifest.stripe = 3;
  manifest.generation = 7;
  manifest.revision = 9;
  manifest.logicalLength = 1280;
  for (size_t index = 0; index != 12; ++index) {
    auto &fragment = manifest.fragments[index];
    fragment.identity.object = manifest.object.incarnation;
    fragment.identity.stripe = manifest.stripe;
    fragment.identity.generation = manifest.generation;
    fragment.identity.shard = uint16_t(index);
    fragment.identity.allocation = Uuid::random();
    fragment.operation = Uuid::random();
    fragment.placement.chain = storage::ChainId(100 + index);
    fragment.placement.target = storage::TargetId(200 + index);
    fragment.placement.node = flat::NodeId(300 + index);
    auto descriptor = storage::computeEcIntegrity(fragment.identity, GatedTransport::bytes(uint16_t(index)));
    EXPECT_TRUE(descriptor);
    fragment.integrity = *descriptor;
    auto &request = result.requests[index].request;
    request.identity = fragment.identity;
    request.operationId = fragment.operation;
    request.vChainId = {fragment.placement.chain, storage::ChainVer(1)};
    request.targetId = fragment.placement.target;
    request.expectedLength = 128;
    request.checksum.type = storage::ChecksumType::CRC32C;
    request.checksum.value = ~fragment.integrity.wholeCrc32c;
  }
  return result;
}

EcStripeReadOptions options(std::chrono::milliseconds timeout = 2s) {
  EcStripeReadOptions value;
  value.deadline = Clock::now() + timeout;
  value.hedgeAfter = 500ms;
  return value;
}

bool waitStarted(const GatedTransport &transport, size_t count) {
  const auto deadline = Clock::now() + 1s;
  while (transport.started.load() < count && Clock::now() < deadline) std::this_thread::sleep_for(1ms);
  return transport.started.load() >= count;
}

using FragmentGrants = std::array<std::optional<storage::EcCapability>, 12>;
void issueReadGrants(const meta::EcManifest &manifest, FragmentGrants &grants, bool legacy = false) {
  std::array<uint8_t, 32> secret{42};
  storage::EcCapabilityKey key(secret);
  storage::EcGrantClaims c;
  c.scopeObject = manifest.object.incarnation;
  c.scopeId = Uuid::random();
  c.clientUuid = Uuid::random();
  c.rights = uint8_t(storage::EcGrantRight::Read);
  for (size_t i = 0; i < grants.size(); ++i) {
    const auto &f = manifest.fragments[i];
    c.identity = f.identity;
    c.fragmentOperationId = f.operation;
    c.chainId = f.placement.chain;
    c.targetId = f.placement.target;
    c.nodeId = f.placement.node;
    c.expectedLength = f.integrity.wholeLength;
    c.expectedCrc32c = f.integrity.wholeCrc32c;
    if (legacy) {
      c.grantId = Uuid::random();
      c.issuedAtSeconds = 10;
      c.expiresAtSeconds = 20;
      auto signedGrant = storage::signEcGrant(key, c, 10);
      ASSERT_TRUE(signedGrant);
      grants[i] = *signedGrant;
      continue;
    }
    storage::EcStageClockReq request{c.nodeId, Uuid::random(), 1000};
    auto sample = storage::signEcStageClockSample(key, request, {Uuid::random(), 4000, 5000});
    ASSERT_TRUE(sample);
    auto verified = storage::verifyEcStageClockSample(key, *sample, request);
    ASSERT_TRUE(verified);
    auto grant = storage::signEcReceiverFragmentGrant(key, *verified, c, c.rights, 1);
    ASSERT_TRUE(grant);
    grants[i] = *grant;
  }
}

TEST(TestEcStripeRead, OmitsExactlyTheUnavailableCandidatesForEverySingleAndDoubleLoss) {
  folly::CPUThreadPoolExecutor executor(2);
  auto transport = std::make_shared<GatedTransport>();
  EcStripeRead reader(transport, executor, {});
  SCOPE_EXIT { folly::coro::blockingWait(reader.close()); };
  const auto source = input();
  FragmentGrants all;
  ASSERT_NO_FATAL_FAILURE(issueReadGrants(source.manifest, all));
  size_t rounds = 0;
  for (uint16_t missing = 1; missing <= meta::kEcAllShards; ++missing) {
    if (std::popcount(missing) > 2) continue;
    SCOPED_TRACE(missing);
    auto candidate = source;
    auto partial = all;
    for (size_t i = 0; i < partial.size(); ++i) {
      if (!(missing & (1u << i))) continue;
      partial[i].reset();
      candidate.requests[i] = storage::EcAuthorizedReadReq{};
    }
    ASSERT_TRUE(candidate.setGrants(partial));
    const uint16_t expected = meta::kEcAllShards ^ missing;
    ASSERT_EQ(candidate.available, expected);
    transport->releaseAfter = std::popcount(expected);
    transport->started = 0;
    transport->attemptedMask = 0;
    auto opts = options();
    std::reverse(opts.order.begin(), opts.order.end());
    auto handle = reader.start(std::move(candidate), opts);
    ASSERT_TRUE(handle);
    auto result = folly::coro::blockingWait(handle->takeReady());
    ASSERT_TRUE(result);
    folly::coro::blockingWait(handle->waitLocalCleanup());
    EXPECT_EQ(transport->attemptedMask.load(), expected);
    EXPECT_EQ(transport->started.load(), transport->releaseAfter);
    EXPECT_EQ(result->attempted, transport->releaseAfter);
    EXPECT_EQ(result->rejected, 0u);
    uint16_t selected = 0;
    for (const auto &shard : result->shards) selected |= uint16_t{1} << shard.index;
    EXPECT_EQ(std::popcount(selected), 10);
    EXPECT_EQ(selected & missing, 0);
    ++rounds;
  }
  EXPECT_EQ(rounds, 78u);
}

TEST(TestEcStripeRead, InvalidPartialCredentialsCannotChangeASelectionOrStartIo) {
  auto source = input();
  FragmentGrants all, legacy;
  ASSERT_NO_FATAL_FAILURE(issueReadGrants(source.manifest, all));
  ASSERT_NO_FATAL_FAILURE(issueReadGrants(source.manifest, legacy, true));
  ASSERT_TRUE(source.setGrants(legacy));
  legacy[0].reset();
  EXPECT_FALSE(source.setGrants(legacy));
  auto partial = all;
  partial[1] = legacy[1];
  EXPECT_FALSE(source.setGrants(partial));
  partial = all;
  partial[0].reset();
  partial[2].reset();
  ASSERT_TRUE(source.setGrants(partial));
  auto reject = [&](auto mutate) {
    auto wrong = partial;
    mutate(wrong[11]->claims);
    EXPECT_FALSE(source.setGrants(wrong));
    EXPECT_EQ(source.available, meta::kEcAllShards ^ 5);
    EXPECT_EQ(serde::serialize(source.requests[11].grant), serde::serialize(*all[11]));
  };
  reject([](auto &c) { c.scopeId = Uuid::random(); });
  reject([](auto &c) { c.clientUuid = Uuid::random(); });
  reject([](auto &c) { c.identity.allocation = Uuid::random(); });
  reject([](auto &c) { c.nodeId = flat::NodeId(99); });
  reject([](auto &c) { c.receiver.runtime = Uuid::zero(); });
  reject([](auto &c) { c.rights |= uint8_t(storage::EcGrantRight::Create); });
  partial[11].reset();
  EXPECT_FALSE(source.setGrants(partial));
  folly::CPUThreadPoolExecutor executor(2);
  auto transport = std::make_shared<GatedTransport>();
  EcStripeRead reader(transport, executor, {});
  SCOPE_EXIT { folly::coro::blockingWait(reader.close()); };
  auto extra = source;
  extra.requests[2].grant = *all[2];
  EXPECT_FALSE(reader.start(std::move(extra), options()));
  auto forged = source;
  forged.available |= 0x8000;
  EXPECT_FALSE(reader.start(std::move(forged), options()));
  ++source.manifest.fragments[0].identity.generation;
  EXPECT_FALSE(reader.start(std::move(source), options()));
  EXPECT_EQ(transport->started.load(), 0u);
}

TEST(TestEcStripeRead, TenValidReturnWhileEleventhOwnsItsBuffers) {
  folly::CPUThreadPoolExecutor executor(2);
  auto transport = std::make_shared<GatedTransport>();
  transport->blocked = 1u << 10;
  EcStripeRead reader(transport, executor, {});
  SCOPE_EXIT { folly::coro::blockingWait(reader.close()); };
  auto started = reader.start(input(), options());
  ASSERT_TRUE(started);
  auto handle = std::move(*started);
  {
    auto result = folly::coro::blockingWait(handle.takeReady());
    ASSERT_TRUE(result);
    EXPECT_EQ(result->attempted, 11);
    EXPECT_EQ(result->rejected, 0);
    EXPECT_TRUE(handle.ready());
    EXPECT_FALSE(handle.localCleanupComplete());
    EXPECT_EQ(transport->active.load(), 1);
    EXPECT_EQ(reader.snapshot().activeOperations, 1);
    EXPECT_EQ(reader.snapshot().activeRequests, 1);
    for (const auto &shard : result->shards) {
      EXPECT_LT(shard.index, 10);
      EXPECT_EQ(shard.result.payload.data, GatedTransport::bytes(shard.index));
    }
    transport->blocked = 0;
    folly::coro::blockingWait(handle.waitLocalCleanup());
    EXPECT_TRUE(handle.localCleanupComplete());
    EXPECT_EQ(reader.snapshot().activeOperations, 0);
    EXPECT_EQ(reader.snapshot().activeRequests, 0);
    EXPECT_GT(reader.snapshot().reservedPayloadBytes, 0);  // Output still owns bytes.
  }
  EXPECT_EQ(reader.snapshot().reservedPayloadBytes, 0);
}

TEST(TestEcStripeRead, InvalidFastResponseStartsTwelfthAndNeverCountsAsValid) {
  folly::CPUThreadPoolExecutor executor(2);
  auto transport = std::make_shared<GatedTransport>();
  transport->blocked = 1u << 10;
  transport->corrupt = 1u << 0;
  EcStripeRead reader(transport, executor, {});
  SCOPE_EXIT { folly::coro::blockingWait(reader.close()); };
  auto started = reader.start(input(), options());
  ASSERT_TRUE(started);
  auto handle = std::move(*started);
  auto result = folly::coro::blockingWait(handle.takeReady());
  ASSERT_TRUE(result);
  EXPECT_EQ(result->attempted, 12);
  EXPECT_EQ(result->rejected, 1);
  bool sawTwelfth = false;
  for (const auto &shard : result->shards) {
    EXPECT_NE(shard.index, 0);
    EXPECT_NE(shard.index, 10);
    sawTwelfth |= shard.index == 11;
  }
  EXPECT_TRUE(sawTwelfth);
  EXPECT_FALSE(handle.localCleanupComplete());
  transport->blocked = 0;
  folly::coro::blockingWait(handle.waitLocalCleanup());
}

TEST(TestEcStripeRead, ReplacementAndSelfMoveRetainOutputChargeAcrossLateCleanupAndClose) {
  folly::CPUThreadPoolExecutor executor(2);
  auto oldTransport = std::make_shared<GatedTransport>();
  auto newTransport = std::make_shared<GatedTransport>();
  newTransport->blocked = 1u << 10;
  EcStripeRead oldReader(oldTransport, executor, {});
  EcStripeRead newReader(newTransport, executor, {});
  SCOPE_EXIT {
    oldTransport->blocked = 0;
    newTransport->blocked = 0;
    folly::coro::blockingWait(oldReader.close());
    folly::coro::blockingWait(newReader.close());
  };
  {
    auto oldStarted = oldReader.start(input(), options());
    ASSERT_TRUE(oldStarted);
    auto oldOutput = folly::coro::blockingWait(oldStarted->takeReady());
    ASSERT_TRUE(oldOutput);
    folly::coro::blockingWait(oldStarted->waitLocalCleanup());
    EXPECT_EQ(oldReader.snapshot().reservedPayloadBytes, 12 * 128);

    auto newStarted = newReader.start(input(), options());
    ASSERT_TRUE(newStarted);
    auto newOutput = folly::coro::blockingWait(newStarted->takeReady());
    ASSERT_TRUE(newOutput);
    ASSERT_FALSE(newStarted->localCleanupComplete());
    const auto replacementObject = newOutput->manifest.object.incarnation;
    const auto replacementElapsed = newOutput->quorumElapsed;
    EXPECT_EQ(newReader.snapshot().reservedPayloadBytes, 12 * 128);

    EcStripeSelection replacement(std::move(*newOutput));
    *oldOutput = std::move(replacement);
    EXPECT_EQ(oldReader.snapshot().reservedPayloadBytes, 0);
    EXPECT_EQ(newReader.snapshot().reservedPayloadBytes, 12 * 128);
    EXPECT_EQ(oldOutput->manifest.object.incarnation, replacementObject);
    EXPECT_EQ(oldOutput->attempted, 11);
    EXPECT_EQ(oldOutput->rejected, 0);
    EXPECT_EQ(oldOutput->quorumElapsed, replacementElapsed);
    auto &sameOutput = *oldOutput;
    *oldOutput = std::move(sameOutput);
    EXPECT_EQ(oldOutput->manifest.object.incarnation, replacementObject);
    EXPECT_EQ(newReader.snapshot().reservedPayloadBytes, 12 * 128);
    for (const auto &shard : oldOutput->shards)
      EXPECT_EQ(shard.result.payload.data, GatedTransport::bytes(shard.index));

    newTransport->blocked = 0;
    folly::coro::blockingWait(newStarted->waitLocalCleanup());
    folly::coro::blockingWait(oldReader.close());
    folly::coro::blockingWait(newReader.close());
    EXPECT_EQ(oldReader.snapshot().activeRequests, 0);
    EXPECT_EQ(newReader.snapshot().activeRequests, 0);
    EXPECT_EQ(newReader.snapshot().reservedPayloadBytes, 12 * 128);
  }
  EXPECT_EQ(oldReader.snapshot().reservedPayloadBytes, 0);
  EXPECT_EQ(newReader.snapshot().reservedPayloadBytes, 0);
}

TEST(TestEcStripeRead, DeadlineRetainsAttemptsUntilTheirFiniteCompletion) {
  folly::CPUThreadPoolExecutor executor(2);
  auto transport = std::make_shared<GatedTransport>();
  transport->blocked = 0xfff;
  EcStripeRead reader(transport, executor, {});
  SCOPE_EXIT { folly::coro::blockingWait(reader.close()); };
  auto config = options(100ms);
  config.hedgeAfter = 10ms;
  auto started = reader.start(input(), config);
  ASSERT_TRUE(started);
  auto handle = std::move(*started);
  auto result = folly::coro::blockingWait(handle.takeReady());
  ASSERT_FALSE(result);
  EXPECT_EQ(result.error().code(), StorageClientCode::kTimeout);
  folly::coro::blockingWait(handle.waitLocalCleanup());
  EXPECT_EQ(transport->active.load(), 0);
  EXPECT_EQ(reader.snapshot().activeRequests, 0);
  EXPECT_EQ(reader.snapshot().reservedPayloadBytes, 0);
}

TEST(TestEcStripeRead, CancelDoesNotDropAlreadyDispatchedRequestFrames) {
  folly::CPUThreadPoolExecutor executor(2);
  auto transport = std::make_shared<GatedTransport>();
  transport->blocked = 0xfff;
  EcStripeRead reader(transport, executor, {});
  SCOPE_EXIT { folly::coro::blockingWait(reader.close()); };
  auto started = reader.start(input(), options());
  ASSERT_TRUE(started);
  auto handle = std::move(*started);
  ASSERT_TRUE(waitStarted(*transport, 11));
  handle.cancel();
  auto result = folly::coro::blockingWait(handle.takeReady());
  ASSERT_FALSE(result);
  EXPECT_EQ(result.error().code(), StorageClientCode::kRequestCanceled);
  EXPECT_FALSE(handle.localCleanupComplete());
  EXPECT_EQ(transport->active.load(), 11);
  transport->blocked = 0;
  folly::coro::blockingWait(handle.waitLocalCleanup());
  EXPECT_EQ(reader.snapshot().activeRequests, 0);
}

TEST(TestEcStripeRead, DroppedHandleAndCloseJoinManagerOwnedAttempts) {
  folly::CPUThreadPoolExecutor executor(2);
  auto transport = std::make_shared<GatedTransport>();
  transport->blocked = 0xfff;
  EcStripeRead reader(transport, executor, {});
  SCOPE_EXIT { folly::coro::blockingWait(reader.close()); };
  {
    auto started = reader.start(input(), options(150ms));
    ASSERT_TRUE(started);
    ASSERT_TRUE(waitStarted(*transport, 11));
  }
  EXPECT_GT(reader.snapshot().activeOperations, 0);
  folly::coro::blockingWait(reader.close());
  EXPECT_EQ(reader.snapshot().activeRequests, 0);
  EXPECT_EQ(reader.snapshot().activeOperations, 0);
  EXPECT_EQ(reader.snapshot().reservedPayloadBytes, 0);
  auto rejected = reader.start(input(), options());
  ASSERT_FALSE(rejected);
  EXPECT_EQ(rejected.error().code(), StorageClientCode::kResourceBusy);
}

TEST(TestEcStripeRead, RejectsMixedManifestAndAdmissionBudgetBeforeDispatch) {
  folly::CPUThreadPoolExecutor executor(2);
  auto transport = std::make_shared<GatedTransport>();
  EcStripeRead reader(transport, executor, {1, 1, 60s});
  SCOPE_EXIT { folly::coro::blockingWait(reader.close()); };
  auto mixed = input();
  ++mixed.requests[0].request.identity.generation;
  auto invalid = reader.start(std::move(mixed), options());
  ASSERT_FALSE(invalid);
  EXPECT_EQ(invalid.error().code(), StatusCode::kInvalidArg);
  auto exhausted = reader.start(input(), options());
  ASSERT_FALSE(exhausted);
  EXPECT_EQ(exhausted.error().code(), StorageClientCode::kResourceBusy);
  EXPECT_EQ(transport->started.load(), 0);
}

}  // namespace
}  // namespace hf3fs::client::ec::test
