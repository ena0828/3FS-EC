#include <atomic>
#include <barrier>
#include <folly/ScopeGuard.h>
#include <folly/experimental/coro/BlockingWait.h>
#include <folly/experimental/coro/Sleep.h>
#include <gtest/gtest.h>
#include <new>
#include <optional>
#include <stdexcept>
#include <thread>

#include "client/ec/EcBlockRead.h"
#include "client/ec/detail/EcQuorumRead.h"

namespace hf3fs::client::ec::test {
namespace {
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;
using folly::coro::blockingWait;

// Owned, controlled responses, not an authentication or TCP substitute. These
// descriptors/grant claims are trusted test inputs; the native fixture signs
// actual grants and traverses StorageSerde separately.
class BlockTransport final : public EcBlockReadTransport {
 public:
  enum class Corruption { None, Bytes, Instance, Operation, Block, Length, Root };
  std::atomic<uint16_t> blocked{1u << 10};
  Corruption corruptFirst = Corruption::None;
  size_t releaseAfterStarts = 11;
  std::atomic<size_t> started{0}, active{0};
  static std::string bytes(uint16_t shard, size_t length) { return std::string(length, char('a' + shard)); }
  CoTryTask<storage::EcReadBlockResultV2> read(storage::EcReadBlockV2Req wire, EcReadControl control) override {
    ++active;
    SCOPE_EXIT { --active; };
    ++started;
    const auto &request = wire.request;
    const auto shard = request.identity.shard;
    while (started.load() < releaseAfterStarts || (blocked.load() & (1u << shard))) {
      if (Clock::now() >= control.deadline) co_return makeError(StorageClientCode::kTimeout);
      co_await folly::coro::sleep(1ms);
    }
    storage::EcReadBlockResultV2 result;
    result.receipt.identity = request.identity;
    result.receipt.operationId = request.operationId;
    result.receipt.engineUuid = wire.grant.claims.engineUuid;
    result.receipt.targetIncarnation = wire.grant.claims.targetIncarnation;
    result.receipt.vChainId = request.vChainId;
    result.receipt.targetId = request.targetId;
    result.receipt.length = request.integrity.wholeLength;
    result.receipt.crc32c = request.integrity.wholeCrc32c;
    result.receipt.integrityRoot = request.integrity.root;
    result.blockIndex = wire.blockIndex;
    result.payload.data = bytes(shard, request.integrity.blocks[wire.blockIndex].validLength);
    if (shard == 0) {
      switch (corruptFirst) {
        case Corruption::None:
          break;
        case Corruption::Bytes:
          result.payload.data[0] ^= 1;
          break;
        case Corruption::Instance:
          result.receipt.engineUuid = Uuid::random();
          break;
        case Corruption::Operation:
          result.receipt.operationId = Uuid::random();
          break;
        case Corruption::Block:
          ++result.blockIndex;
          break;
        case Corruption::Length:
          result.payload.data.push_back('x');
          break;
        case Corruption::Root:
          result.receipt.integrityRoot[0] ^= 1;
          break;
      }
    }
    co_return result;
  }
};

EcBlockReadInput input(uint32_t length = 128, uint32_t block = 0, uint16_t firstZero = 10) {
  meta::EcV2PinnedRead pinned;
  auto &manifest = pinned.manifest;
  manifest.object.inode = meta::InodeId(12345);
  manifest.object.incarnation = Uuid::random();
  manifest.stripe = 3;
  manifest.generation = 7;
  manifest.revision = 9;
  manifest.logicalLength = firstZero ? uint64_t(length) * firstZero : 1;
  auto &snapshot = pinned.snapshot;
  snapshot.object = manifest.object;
  snapshot.pin = Uuid::random();
  snapshot.stripe = manifest.stripe;
  snapshot.generation = manifest.generation;
  snapshot.revision = manifest.revision;
  snapshot.owner = {flat::Uid(1000), Uuid::random()};
  std::array<storage::EcCapabilityV2, 12> grants;
  std::array<storage::VersionedChainId, 12> routes;
  std::array<storage::EcScopeEndpoint, 12> endpoints;
  for (size_t i = 0; i != 12; ++i) {
    auto &fragment = manifest.fragments[i];
    fragment.identity.object = manifest.object.incarnation;
    fragment.identity.stripe = manifest.stripe;
    fragment.identity.generation = manifest.generation;
    fragment.identity.shard = uint16_t(i);
    fragment.identity.allocation = Uuid::random();
    fragment.operation = Uuid::random();
    fragment.placement = {storage::ChainId(100 + i), storage::TargetId(200 + i), flat::NodeId(300 + i)};
    const auto data = i >= firstZero && i < 10 ? std::string(length, '\0') : BlockTransport::bytes(uint16_t(i), length);
    auto descriptor = storage::computeEcIntegrity(fragment.identity, data);
    EXPECT_TRUE(descriptor);
    fragment.integrity = *descriptor;
    auto &mapping = snapshot.endpoints[i];
    mapping.identity = fragment.identity;
    mapping.operation = fragment.operation;
    mapping.endpoint = {fragment.placement, Uuid::random(), Uuid::random()};
    endpoints[i] = mapping.endpoint.controlEndpoint();
    routes[i] = {fragment.placement.chain, storage::ChainVer(1)};
    auto &claims = grants[i].claims;
    claims.identity = fragment.identity;
    claims.fragmentOperationId = fragment.operation;
    claims.engineUuid = endpoints[i].engineUuid;
    claims.targetIncarnation = endpoints[i].targetIncarnation;
    claims.chainId = endpoints[i].chainId;
    claims.targetId = endpoints[i].targetId;
    claims.nodeId = endpoints[i].nodeId;
    claims.expectedLength = length;
    claims.expectedCrc32c = fragment.integrity.wholeCrc32c;
    claims.integrityDigest = *storage::digestEcIntegrityV2(fragment.identity, fragment.integrity);
    claims.ownerUid = snapshot.owner.uid;
    claims.clientNamespace = snapshot.owner.client;
    claims.scopeObject = manifest.object.incarnation;
    claims.scopeKind = storage::EcGrantScope::ReadPin;
    claims.scopeId = snapshot.pin;
    claims.grantId = Uuid::random();
    claims.rights = uint16_t(storage::EcGrantRightV2::ReadBlock);
    claims.issuedAtSeconds = 1000;
    claims.expiresAtSeconds = 1100;
  }
  snapshot.endpointSetDigest = *storage::computeEcScopeEndpointDigest(endpoints);
  auto result = makeEcBlockReadInput(std::move(pinned), grants, routes, block);
  EXPECT_TRUE(result);
  return std::move(*result);
}
EcStripeReadOptions options(std::chrono::milliseconds timeout = 3s) {
  EcStripeReadOptions value;
  value.deadline = Clock::now() + timeout;
  value.hedgeAfter = 500ms;
  return value;
}
bool waitStarted(const BlockTransport &transport, size_t count) {
  const auto limit = Clock::now() + 1s;
  while (transport.started.load() < count && Clock::now() < limit) std::this_thread::sleep_for(1ms);
  return transport.started.load() >= count;
}

TEST(TestEcBlockRead, ReceiverInputKeepsDescriptionSeparateAndRechecksEveryBinding) {
  const auto original = input();
  meta::EcReceiverReadDescriptor descriptor;
  descriptor.manifest = original.pinned.manifest;
  descriptor.snapshot = original.pinned.snapshot;
  descriptor.contentSha256[0] = 1;
  std::array<storage::VersionedChainId, 12> routes;
  for (size_t i = 0; i < routes.size(); ++i) routes[i] = original.requests[i].request.vChainId;
  auto fixed = makeEcReceiverBlockReadInput(descriptor, routes, 0);
  ASSERT_TRUE(fixed) << fixed.error().describe();
  ASSERT_TRUE(fixed->receiverDescriptor);
  for (const auto &request : fixed->requests) EXPECT_TRUE(request.grant.claims.grantId.is_nil());
  folly::CPUThreadPoolExecutor pool(1);
  auto transport = std::make_shared<BlockTransport>();
  EcBlockRead reader(transport, pool, {});
  SCOPE_EXIT { blockingWait(reader.close()); };
  for (size_t i = 0; i < routes.size(); ++i) {
    SCOPED_TRACE(i);
    auto changed = *fixed;
    changed.receiverRequests[i].operationId = Uuid::random();
    EXPECT_FALSE(reader.start(std::move(changed), options()));
    changed = *fixed;
    changed.receiverBindings[i].descriptorDigest[0] ^= 1;
    EXPECT_FALSE(reader.start(std::move(changed), options()));
  }
  auto changed = *fixed;
  changed.receiverDescriptor->contentSha256[0] ^= 1;
  EXPECT_FALSE(reader.start(std::move(changed), options()));
  EXPECT_EQ(transport->started.load(), 0u);
}

TEST(TestEcBlockRead, BatchBuildsTheSameRequestsAsIndividualReadsWithFreshTags) {
  auto batch = input(storage::kEcIntegrityBlockBytes + 13, 1);
  for (size_t i = 0; i < batch.requests.size(); ++i) {
    SCOPED_TRACE(i);
    const auto &request = batch.requests[i];
    const auto &fragment = batch.pinned.manifest.fragments[i];
    EcBlockBinding binding{fragment.identity,
                           fragment.operation,
                           batch.pinned.snapshot.endpoints[i].endpoint.controlEndpoint(),
                           fragment.integrity};
    auto single = makeEcReadBlockRequest(binding, request.grant, request.request.vChainId, 1);
    ASSERT_TRUE(single);
    const auto &id = request.request.tag.clientId.uuid;
    ASSERT_FALSE(id.is_nil());
    for (size_t j = 0; j < i; ++j) EXPECT_NE(batch.requests[j].request.tag.clientId.uuid, id);
    // Normalize only the random UUID, not any other field of the request.
    single->request.tag.clientId.uuid = id;
    EXPECT_EQ(serde::serialize(*single), serde::serialize(request));
  }
}

TEST(TestEcBlockRead, QuorumFirstReadsTenHealthySourcesAndReplacesCorruption) {
  folly::CPUThreadPoolExecutor executor(2);
  for (bool corrupt : {false, true}) {
    auto transport = std::make_shared<BlockTransport>();
    transport->releaseAfterStarts = 10;
    transport->blocked = 0;
    if (corrupt) transport->corruptFirst = BlockTransport::Corruption::Bytes;
    EcBlockRead reader(transport, executor, {});
    SCOPE_EXIT { blockingWait(reader.close()); };
    auto policy = options(10s);
    policy.quorumFirst = true;
    policy.hedgeAfter = 3s;
    auto started = reader.start(input(), policy);
    ASSERT_TRUE(started);
    auto selected = blockingWait(started->takeReady());
    ASSERT_TRUE(selected);
    EXPECT_EQ(selected->attempted, corrupt ? 11u : 10u);
    EXPECT_EQ(selected->rejected, corrupt ? 1u : 0u);
    blockingWait(started->waitLocalCleanup());
    EXPECT_EQ(transport->started.load(), selected->attempted);
  }
}

TEST(TestEcBlockRead, QuorumFirstHedgesTwoStalledSourcesAndJoinsThem) {
  folly::CPUThreadPoolExecutor executor(2);
  for (bool shortDeadline : {false, true}) {
    auto transport = std::make_shared<BlockTransport>();
    transport->releaseAfterStarts = shortDeadline ? 12 : 10;
    transport->blocked = (1u << 0) | (1u << 1);
    EcBlockRead reader(transport, executor, {});
    SCOPE_EXIT {
      transport->blocked = 0;
      blockingWait(reader.close());
    };
    auto policy = options(2s);
    policy.quorumFirst = true;
    policy.hedgeAfter = shortDeadline ? 3s : 25ms;
    auto started = reader.start(input(), policy);
    ASSERT_TRUE(started);
    auto selected = blockingWait(started->takeReady());
    ASSERT_TRUE(selected);
    EXPECT_EQ(selected->attempted, 12u);
    EXPECT_EQ(selected->rejected, 0u);
    EXPECT_EQ(reader.snapshot().activeRequests, 2u);
    transport->blocked = 0;
    blockingWait(started->waitLocalCleanup());
    EXPECT_EQ(reader.snapshot().activeRequests, 0u);
  }
}

TEST(TestEcBlockRead, VerifiedPaddingHedgesTwoStalledRowsAndKeepsTheExistingLease) {
  folly::CPUThreadPoolExecutor executor(2);
  auto transport = std::make_shared<BlockTransport>();
  transport->blocked = 3;
  transport->releaseAfterStarts = 2;
  EcBlockRead::Limits limits;
  limits.maxPayloadBytes = 12 * 128;
  EcBlockRead reader(transport, executor, limits);
  SCOPE_EXIT {
    transport->blocked = 0;
    blockingWait(reader.close());
  };
  auto policy = options(5s);
  policy.quorumFirst = true;
  policy.hedgeAfter = 25ms;
  policy.order = {9, 0, 6, 5, 1, 4, 3, 2, 8, 7, 11, 10};
  auto fixed = input(128, 0, 2);
  fixed.verifiedPadding = true;
  auto handle = reader.start(fixed, policy);
  ASSERT_TRUE(handle);
  {
    auto ready = blockingWait(handle->takeReady());
    ASSERT_TRUE(ready);
    EcBlockSelection data;
    data = std::move(*ready);
    ASSERT_EQ(data.responseCount, 2u);
    EXPECT_EQ(data.attempted, 4u);
    EXPECT_EQ(data.rejected, 0u);
    EXPECT_EQ((1u << data.shards[0].index) | (1u << data.shards[1].index), 3u << 10);
    EXPECT_EQ(reader.snapshot().reservedPayloadBytes, 12 * 128);
    EXPECT_EQ(reader.snapshot().activeRequests, 2u);
    auto busy = reader.start(fixed, options());
    ASSERT_FALSE(busy);
    EXPECT_EQ(busy.error().code(), StorageClientCode::kResourceBusy);
    transport->blocked = 0;
    blockingWait(handle->waitLocalCleanup());
    EXPECT_EQ(reader.snapshot().reservedPayloadBytes, 10 * 128);
    EXPECT_EQ(reader.snapshot().activeRequests, 0u);
  }
  EXPECT_EQ(reader.snapshot().reservedPayloadBytes, 0u);
  EXPECT_EQ(transport->started.load(), 4u);
}

TEST(TestEcBlockRead, VerifiedZeroColumnHasNoSyntheticReceiptsAndCannotSkipAdmission) {
  folly::CPUThreadPoolExecutor executor(2);
  auto transport = std::make_shared<BlockTransport>();
  EcBlockRead reader(transport, executor, {});
  SCOPE_EXIT { blockingWait(reader.close()); };
  auto fixed = input(65543, 1, 0);
  fixed.verifiedPadding = true;
  auto invalid = options();
  invalid.order[11] = 1;
  EXPECT_FALSE(reader.start(fixed, invalid));
  EXPECT_FALSE(reader.start(fixed, options(0ms)));
  auto handle = reader.start(fixed, options());
  ASSERT_TRUE(handle);
  {
    auto ready = blockingWait(handle->takeReady());
    ASSERT_TRUE(ready);
    EXPECT_EQ(ready->responseCount, 0u);
    EXPECT_EQ(ready->attempted, 0u);
    EXPECT_EQ(ready->rejected, 0u);
    EXPECT_EQ(transport->started.load(), 0u);
    blockingWait(handle->waitLocalCleanup());
    EXPECT_EQ(reader.snapshot().reservedPayloadBytes, 70u);
  }
  EXPECT_EQ(reader.snapshot().reservedPayloadBytes, 0u);
  blockingWait(reader.close());
  EXPECT_FALSE(reader.start(fixed, options()));
}

TEST(TestEcBlockRead, OutputAndLateCleanupOwnSeparateContinuousCharges) {
  folly::CPUThreadPoolExecutor executor(2);
  auto transport = std::make_shared<BlockTransport>();
  EcBlockRead reader(transport, executor, {});
  SCOPE_EXIT {
    transport->blocked = 0;
    blockingWait(reader.close());
  };
  auto started = reader.start(input(), options());
  ASSERT_TRUE(started);
  auto handle = std::move(*started);
  {
    auto result = blockingWait(handle.takeReady());
    ASSERT_TRUE(result);
    EXPECT_EQ(result->attempted, 11);
    EXPECT_FALSE(handle.localCleanupComplete());
    EXPECT_EQ(reader.snapshot().reservedPayloadBytes, 12 * 128);
    EXPECT_EQ(reader.snapshot().activeRequests, 1);
    for (const auto &block : result->shards)
      EXPECT_EQ(block.result.payload.data, BlockTransport::bytes(block.index, 128));
  }
  EXPECT_EQ(reader.snapshot().reservedPayloadBytes, 2 * 128);
  transport->blocked = 0;
  blockingWait(handle.waitLocalCleanup());
  EXPECT_EQ(reader.snapshot().reservedPayloadBytes, 0);
}

TEST(TestEcBlockRead, CleanupFirstRetainsOnlyTenOutputBlocksIncludingShortTail) {
  folly::CPUThreadPoolExecutor executor(2);
  for (const auto [length, block, expected] : {std::array<uint32_t, 3>{65536, 0, 65536}, {65543, 1, 7}}) {
    auto transport = std::make_shared<BlockTransport>();
    EcBlockRead reader(transport, executor, {});
    SCOPE_EXIT {
      transport->blocked = 0;
      blockingWait(reader.close());
    };
    auto started = reader.start(input(length, block), options());
    ASSERT_TRUE(started);
    {
      auto result = blockingWait(started->takeReady());
      ASSERT_TRUE(result);
      EXPECT_EQ(reader.snapshot().reservedPayloadBytes, 12 * expected);
      transport->blocked = 0;
      blockingWait(started->waitLocalCleanup());
      EXPECT_EQ(reader.snapshot().reservedPayloadBytes, 10 * expected);
      for (const auto &shard : result->shards) EXPECT_EQ(shard.result.payload.data.size(), expected);
      EcBlockSelection replacement;
      replacement = std::move(*result);
      EXPECT_EQ(reader.snapshot().reservedPayloadBytes, 10 * expected);
    }
    EXPECT_EQ(reader.snapshot().reservedPayloadBytes, 0);
  }
}

template <class Selection, class CheckCharges>
void checkNonemptySelectionReplacement(Selection &dst, Selection &src, size_t bytes, CheckCharges checkCharges) {
  ASSERT_EQ(dst.responseCount, 10u);
  ASSERT_EQ(src.responseCount, 10u);
  std::array<size_t, 10> capacities{};
  std::array<uint16_t, 10> indices{};
  for (size_t i = 0; i != src.shards.size(); ++i) {
    capacities[i] = src.shards[i].result.payload.data.capacity();
    indices[i] = src.shards[i].index;
    ASSERT_GT(dst.shards[i].result.payload.data.capacity(), capacities[i]);
  }
  dst = std::move(src);
  auto check = [&] {
    checkCharges();
    EXPECT_EQ(dst.responseCount, 10u);
    for (size_t i = 0; i != dst.shards.size(); ++i) {
      SCOPED_TRACE(i);
      const auto &value = dst.shards[i].result.payload.data;
      EXPECT_EQ(dst.shards[i].index, indices[i]);
      EXPECT_TRUE(value == BlockTransport::bytes(indices[i], bytes));
      EXPECT_EQ(value.capacity(), capacities[i]);
      EXPECT_LE(src.shards[i].result.payload.data.capacity(), std::string{}.capacity());
    }
  };
  check();
  auto &alias = dst;
  dst = std::move(alias);
  check();
}

TEST(TestEcBlockRead, ReplacingOwnedBlocksDiscardsOriginalStorage) {
  folly::CPUThreadPoolExecutor executor(2);
  auto transport = std::make_shared<BlockTransport>();
  transport->blocked = 0;
  transport->releaseAfterStarts = 0;
  EcBlockRead first(transport, executor, {}), second(transport, executor, {});
  SCOPE_EXIT {
    blockingWait(first.close());
    blockingWait(second.close());
  };
  for (const auto row : {std::array<uint32_t, 3>{65543, 1, 7}, {4096, 0, 4096}}) {
    const auto length = row[0], block = row[1], bytes = row[2];
    SCOPED_TRACE(bytes);
    auto incoming = second.start(input(length, block), options(10s));
    ASSERT_TRUE(incoming);
    auto src = blockingWait(incoming->takeReady());
    ASSERT_TRUE(src);
    blockingWait(incoming->waitLocalCleanup());
    const auto pin = src->pinned.snapshot.pin;
    ASSERT_EQ(second.snapshot().reservedPayloadBytes, 10u * bytes);
    {
      auto prior = first.start(input(65536), options(10s));
      ASSERT_TRUE(prior);
      auto dst = blockingWait(prior->takeReady());
      ASSERT_TRUE(dst);
      blockingWait(prior->waitLocalCleanup());
      ASSERT_EQ(first.snapshot().reservedPayloadBytes, 10u * 65536);
      ASSERT_NO_FATAL_FAILURE(checkNonemptySelectionReplacement(*dst, *src, bytes, [&] {
        EXPECT_EQ(first.snapshot().reservedPayloadBytes, 0u);
        EXPECT_EQ(second.snapshot().reservedPayloadBytes, 10u * bytes);
        EXPECT_EQ(dst->pinned.snapshot.pin, pin);
        EXPECT_EQ(dst->blockIndex, block);
      }));
    }
    EXPECT_EQ(first.snapshot().reservedPayloadBytes, 0u);
    EXPECT_EQ(second.snapshot().reservedPayloadBytes, 0u);
  }
}

TEST(TestEcBlockRead, ReplacingInternalSelectionDiscardsOriginalStorage) {
  using Selection = detail::EcQuorumSelection<storage::EcReadBlockResultV2>;
  auto make = [](const std::shared_ptr<detail::EcReadBudget> &budget, size_t bytes) {
    Selection result;
    result.responseCount = result.shards.size();
    result.reservation = std::make_shared<detail::EcReadReservation>(budget, result.responseCount * bytes);
    for (uint16_t i = 0; i != result.shards.size(); ++i) {
      result.shards[i].index = i;
      result.shards[i].result.payload.data = BlockTransport::bytes(i, bytes);
    }
    return result;
  };
  auto first = std::make_shared<detail::EcReadBudget>();
  auto second = std::make_shared<detail::EcReadBudget>();
  for (size_t bytes : {7u, 4096u}) {
    SCOPED_TRACE(bytes);
    auto src = make(second, bytes);
    {
      auto dst = make(first, 65536);
      ASSERT_EQ(first->bytes.load(), 10u * 65536);
      ASSERT_EQ(second->bytes.load(), 10u * bytes);
      ASSERT_NO_FATAL_FAILURE(checkNonemptySelectionReplacement(dst, src, bytes, [&] {
        EXPECT_EQ(first->bytes.load(), 0u);
        EXPECT_EQ(second->bytes.load(), 10u * bytes);
      }));
    }
    EXPECT_EQ(first->bytes.load(), 0u);
    EXPECT_EQ(second->bytes.load(), 0u);
  }
}

TEST(TestEcBlockRead, ConcurrentAdmissionCannotPassThroughLeaseSplitOrDoubleRelease) {
  folly::CPUThreadPoolExecutor executor(4);
  auto transport = std::make_shared<BlockTransport>();
  EcBlockRead reader(transport, executor, {3, 14 * 128, 60s});
  SCOPE_EXIT {
    transport->blocked = 0;
    blockingWait(reader.close());
  };
  auto fixed = input();
  auto started = reader.start(fixed, options());
  ASSERT_TRUE(started);
  {
    auto output = blockingWait(started->takeReady());
    ASSERT_TRUE(output);
    EXPECT_EQ(reader.snapshot().reservedPayloadBytes, 12 * 128);
    EXPECT_FALSE(reader.start(fixed, options()));  // Output plus in-flight loser still occupy twelve.
  }
  ASSERT_EQ(reader.snapshot().reservedPayloadBytes, 2 * 128);
  transport->blocked = 0xfff;
  std::barrier go(3);
  std::array<std::optional<Result<EcBlockReadHandle>>, 2> races;
  auto compete = [&](size_t index) {
    go.arrive_and_wait();
    races[index].emplace(reader.start(fixed, options()));
  };
  std::thread first(compete, 0), second(compete, 1);
  go.arrive_and_wait();
  first.join();
  second.join();
  const unsigned accepted = unsigned(bool(*races[0])) + unsigned(bool(*races[1]));
  ASSERT_EQ(accepted, 1);
  EXPECT_EQ(reader.snapshot().reservedPayloadBytes, 14 * 128);
  for (auto &race : races) {
    if (!*race) EXPECT_EQ(race->error().code(), StorageClientCode::kResourceBusy);
  }
  // Closing joins the still-owned attempts; no result/pin is released by a
  // transport cancellation alone. Destruction after join must not double-free.
  transport->blocked = 0;
  blockingWait(reader.close());
  races = {};
  started = makeError(StatusCode::kUnknown);
  EXPECT_EQ(reader.snapshot().reservedPayloadBytes, 0);
  EXPECT_EQ(reader.snapshot().activeRequests, 0);
}

TEST(TestEcBlockRead, EveryInvalidResponseIsExcludedBeforeQuorum) {
  folly::CPUThreadPoolExecutor executor(2);
  for (const auto corruption : {BlockTransport::Corruption::Bytes,
                                BlockTransport::Corruption::Instance,
                                BlockTransport::Corruption::Operation,
                                BlockTransport::Corruption::Block,
                                BlockTransport::Corruption::Length,
                                BlockTransport::Corruption::Root}) {
    auto transport = std::make_shared<BlockTransport>();
    transport->corruptFirst = corruption;
    EcBlockRead reader(transport, executor, {});
    SCOPE_EXIT {
      transport->blocked = 0;
      blockingWait(reader.close());
    };
    auto started = reader.start(input(), options());
    ASSERT_TRUE(started);
    auto result = blockingWait(started->takeReady());
    ASSERT_TRUE(result);
    EXPECT_EQ(result->attempted, 12);
    EXPECT_EQ(result->rejected, 1);
    bool twelfth = false;
    for (const auto &block : result->shards) {
      EXPECT_NE(block.index, 0);
      EXPECT_NE(block.index, 10);
      twelfth |= block.index == 11;
    }
    EXPECT_TRUE(twelfth);
  }
}

TEST(TestEcBlockRead, RejectsChangedScopeInstanceDescriptorAndRangeBeforeDispatch) {
  folly::CPUThreadPoolExecutor executor(2);
  auto transport = std::make_shared<BlockTransport>();
  EcBlockRead reader(transport, executor, {});
  SCOPE_EXIT { blockingWait(reader.close()); };
  auto fixed = input();
  for (size_t kind = 0; kind != 7; ++kind) {
    auto changed = fixed;
    switch (kind) {
      case 0:
        changed.pinned.snapshot.endpoints[0].endpoint.engineUuid = Uuid::random();
        break;
      case 1:
        changed.pinned.snapshot.endpointSetDigest[0] ^= 1;
        break;
      case 2:
        changed.requests[0].grant.claims.scopeId = Uuid::random();
        break;
      case 3:
        changed.requests[0].request.integrity.root[0] ^= 1;
        break;
      case 4:
        ++changed.blockIndex;
        break;
      case 5:
        changed.requests[0].request.operationId = Uuid::random();
        break;
      case 6:
        changed.requests[0].grant.claims.rights = uint16_t(storage::EcGrantRightV2::Append);
        break;
    }
    EXPECT_FALSE(reader.start(std::move(changed), options()));
  }
  // Factory construction checks every binding, including unused parity.
  // start() must independently catch the same faults introduced afterwards.
  const auto rejected = [&](const EcBlockReadInput &changed, status_code_t factory, status_code_t admission) {
    std::array<storage::EcCapabilityV2, 12> grants;
    std::array<storage::VersionedChainId, 12> routes;
    for (size_t i = 0; i < grants.size(); ++i) {
      grants[i] = changed.requests[i].grant;
      routes[i] = changed.requests[i].request.vChainId;
    }
    auto built = makeEcBlockReadInput(changed.pinned, grants, routes, changed.blockIndex);
    ASSERT_FALSE(built);
    EXPECT_EQ(built.error().code(), factory);
    auto started = reader.start(changed, options());
    ASSERT_FALSE(started);
    EXPECT_EQ(started.error().code(), admission);
  };
  for (size_t i = 0; i < fixed.requests.size(); ++i) {
    SCOPED_TRACE(i);
    auto changed = fixed;
    changed.requests[i].grant.claims.integrityDigest[0] ^= 1;
    rejected(changed, StatusCode::kInvalidArg, StatusCode::kInvalidArg);
    changed = fixed;
    auto &descriptor = changed.pinned.manifest.fragments[i].integrity;
    descriptor.root[0] ^= 1;
    changed.requests[i].request.integrity = descriptor;
    rejected(changed, StatusCode::kDataCorruption, StatusCode::kDataCorruption);
    // The factory checks bindings before assembling the snapshot. Admission
    // starts with the snapshot header, even if a later descriptor is corrupt.
    ++changed.pinned.snapshot.revision;
    rejected(changed, StatusCode::kDataCorruption, StatusCode::kInvalidArg);
  }
  EXPECT_EQ(transport->started.load(), 0);
  EXPECT_EQ(reader.snapshot().reservedPayloadBytes, 0);
}

class PendingCloseReads final : public EcBlockReadTransport {
 public:
  EcBlockRead *owner = nullptr;
  std::atomic<unsigned> entered{0}, cancelled{0}, charged{0};
  folly::coro::Baton release;

  CoTryTask<storage::EcReadBlockResultV2> read(storage::EcReadBlockV2Req, EcReadControl control) override {
    folly::CancellationCallback stopped(control.cancellation, [this] {
      // Synchronous re-entry must not acquire a lock held by the closer.
      auto snap = owner->snapshot();
      if (snap.activeOperations == 3 && snap.activeRequests == 33 && snap.reservedPayloadBytes == 3 * 12 * 128)
        ++charged;
      ++cancelled;
    });
    ++entered;
    // A dispatched request can still own buffers after cancellation.
    co_await release;
    co_return makeError(StorageClientCode::kRequestCanceled);
  }
};

TEST(TestEcBlockRead, ConcurrentCloseRetainsThreeOperationsThroughReentrantCancellation) {
  folly::CPUThreadPoolExecutor pool(1);
  auto transport = std::make_shared<PendingCloseReads>();
  EcBlockRead reader(transport, pool, {});
  transport->owner = &reader;
  std::atomic<unsigned> started{0}, returned{0};
  auto close = [&]() -> CoTask<void> {
    ++started;
    co_await reader.close();
    ++returned;
  };
  folly::coro::AsyncScope waiting;
  bool joined = false;
  SCOPE_EXIT {
    transport->release.post();
    if (!joined) blockingWait(waiting.joinAsync());
    blockingWait(reader.close());
  };
  auto opt = options(30s);
  opt.hedgeAfter = 20s;
  auto a = reader.start(input(), opt);
  auto b = reader.start(input(), opt);
  auto c = reader.start(input(), opt);
  ASSERT_TRUE(a && b && c);
  const auto until = [](auto predicate) {
    const auto expiry = Clock::now() + 5s;
    while (!predicate() && Clock::now() < expiry) std::this_thread::sleep_for(1ms);
    return predicate();
  };
  ASSERT_TRUE(until([&] { return transport->entered == 33; }));
  waiting.add(close().scheduleOn(&pool));
  waiting.add(close().scheduleOn(&pool));
  ASSERT_TRUE(until([&] {
    return started == 2 && transport->cancelled == 33 && a->ready() && b->ready() && c->ready();
  }));
  EXPECT_EQ(transport->charged.load(), 33);
  EXPECT_EQ(returned.load(), 0);
  EXPECT_FALSE(reader.start(input(), options()));
  for (auto *handle : {&*a, &*b, &*c}) {
    auto value = blockingWait(handle->takeReady());
    ASSERT_FALSE(value);
    EXPECT_EQ(value.error().code(), StorageClientCode::kRequestCanceled);
    EXPECT_FALSE(handle->localCleanupComplete());
  }
  EXPECT_EQ(reader.snapshot().reservedPayloadBytes, 3 * 12 * 128);
  transport->release.post();
  blockingWait(waiting.joinAsync());
  joined = true;
  EXPECT_EQ(returned.load(), 2);
  EXPECT_TRUE(a->localCleanupComplete() && b->localCleanupComplete() && c->localCleanupComplete());
  const auto final = reader.snapshot();
  EXPECT_EQ(final.activeOperations, 0);
  EXPECT_EQ(final.activeRequests, 0);
  EXPECT_EQ(final.reservedPayloadBytes, 0);
}

TEST(TestEcBlockRead, CancelAndAbandonedOutputKeepRequestsUntilLocalJoin) {
  folly::CPUThreadPoolExecutor executor(2);
  auto transport = std::make_shared<BlockTransport>();
  transport->blocked = 0xfff;
  EcBlockRead reader(transport, executor, {});
  SCOPE_EXIT {
    transport->blocked = 0;
    blockingWait(reader.close());
  };
  {
    auto started = reader.start(input(), options());
    ASSERT_TRUE(started);
    ASSERT_TRUE(waitStarted(*transport, 11));
    started->cancel();
    auto result = blockingWait(started->takeReady());
    ASSERT_FALSE(result);
    EXPECT_EQ(result.error().code(), StorageClientCode::kRequestCanceled);
    EXPECT_FALSE(started->localCleanupComplete());
    EXPECT_EQ(reader.snapshot().reservedPayloadBytes, 12 * 128);
  }
  transport->blocked = 0;
  blockingWait(reader.close());
  EXPECT_EQ(reader.snapshot().reservedPayloadBytes, 0);
  EXPECT_EQ(reader.snapshot().activeOperations, 0);
}

TEST(TestEcBlockRead, FiniteDeadlineAndDroppedReadyHandleReleaseAllLeases) {
  folly::CPUThreadPoolExecutor executor(2);
  auto transport = std::make_shared<BlockTransport>();
  transport->blocked = 0xfff;
  EcBlockRead reader(transport, executor, {});
  SCOPE_EXIT {
    transport->blocked = 0;
    blockingWait(reader.close());
  };
  {
    auto config = options(100ms);
    config.hedgeAfter = 10ms;
    auto started = reader.start(input(), config);
    ASSERT_TRUE(started);
    auto result = blockingWait(started->takeReady());
    ASSERT_FALSE(result);
    EXPECT_EQ(result.error().code(), StorageClientCode::kTimeout);
    blockingWait(started->waitLocalCleanup());
    EXPECT_EQ(reader.snapshot().reservedPayloadBytes, 0);
  }
  transport->blocked = 1u << 10;
  {
    auto started = reader.start(input(), options());
    ASSERT_TRUE(started);
    const auto limit = Clock::now() + 1s;
    while (!started->ready() && Clock::now() < limit) std::this_thread::sleep_for(1ms);
    ASSERT_TRUE(started->ready());
    EXPECT_EQ(reader.snapshot().reservedPayloadBytes, 12 * 128);
  }
  transport->blocked = 0;
  blockingWait(reader.close());
  EXPECT_EQ(reader.snapshot().reservedPayloadBytes, 0);
}

TEST(TestEcBlockRead, ConcurrentStartObservesFullChargeWhileQuorumPublishes) {
  folly::CPUThreadPoolExecutor executor(2);
  auto transport = std::make_shared<BlockTransport>();
  transport->blocked = 0xfff;
  EcBlockRead reader(transport, executor, {2, 12 * 128, 60s});
  SCOPE_EXIT {
    transport->blocked = 0;
    blockingWait(reader.close());
  };
  auto fixed = input();
  auto started = reader.start(fixed, options());
  ASSERT_TRUE(started);
  ASSERT_TRUE(waitStarted(*transport, 11));
  std::atomic<bool> stop{false};
  std::atomic<size_t> probes{0}, admitted{0}, badCharge{0};
  std::thread contender([&] {
    while (!stop.load()) {
      auto attempted = reader.start(fixed, options());
      if (attempted) ++admitted;
      if (reader.snapshot().reservedPayloadBytes != 12 * 128) ++badCharge;
      ++probes;
      std::this_thread::yield();
    }
  });
  SCOPE_EXIT {
    stop = true;
    if (contender.joinable()) contender.join();
  };
  const auto limit = Clock::now() + 1s;
  while (probes.load() == 0 && Clock::now() < limit) std::this_thread::sleep_for(1ms);
  transport->blocked = 1u << 10;
  auto result = blockingWait(started->takeReady());
  ASSERT_TRUE(result);
  stop = true;
  contender.join();
  EXPECT_GT(probes.load(), 0);
  EXPECT_EQ(admitted.load(), 0);
  EXPECT_EQ(badCharge.load(), 0);
  EXPECT_EQ(reader.snapshot().reservedPayloadBytes, 12 * 128);
}

TEST(TestEcBlockRead, FixedRepairSourceKeepsOriginalFragmentOperation) {
  auto fixed = input();
  const auto &fragment = fixed.pinned.manifest.fragments[0];
  EcBlockBinding binding{fragment.identity,
                         fragment.operation,
                         fixed.pinned.snapshot.endpoints[0].endpoint.controlEndpoint(),
                         fragment.integrity};
  auto grant = fixed.requests[0].grant;
  grant.claims.scopeKind = storage::EcGrantScope::WriteOperation;
  grant.claims.scopeId = Uuid::random();  // Repair scope differs from healthy fragment operation.
  auto request = makeEcReadBlockRequest(binding, grant, fixed.requests[0].request.vChainId, 0);
  ASSERT_TRUE(request);
  EXPECT_EQ(request->request.operationId, fragment.operation);
  grant.claims.fragmentOperationId = grant.claims.scopeId;
  EXPECT_FALSE(makeEcReadBlockRequest(binding, grant, fixed.requests[0].request.vChainId, 0));
}

// Exercise the same scheduling and cleanup kernel as both read policies.
// Counting what() keeps the allocation test local to this request.
struct QuorumFaultPolicy {
  enum class Input { Read, Validate, Exhaust, Select, Other };
  using Response = storage::EcReadBlockResultV2;
  static constexpr bool splitOutputReservation = true;
  struct NoMemory final : std::bad_alloc {
    explicit NoMemory(std::atomic<unsigned> &calls)
        : calls(calls) {}
    const char *what() const noexcept override {
      ++calls;
      return "read allocation failure";
    }
    std::atomic<unsigned> &calls;
  };
  std::atomic<unsigned> descriptions{0};
  bool available() const { return true; }
  Result<Void> validateInput(Input) const { return Void{}; }
  size_t payloadLength(Input) const { return 128; }
  size_t required(Input fault) {
    if (fault == Input::Select) throw NoMemory(descriptions);
    if (fault == Input::Other) throw std::runtime_error("selection diagnostic");
    return 10;
  }
  CoTryTask<Response> read(Input fault, uint16_t index, Clock::time_point, CancellationToken) {
    if ((fault == Input::Read && index == 0) || (fault == Input::Exhaust && index < 3))
      throw NoMemory(descriptions);
    co_return Response{};
  }
  Result<Void> validateResponse(Input fault, uint16_t index, const Response &) {
    if (fault == Input::Validate && index == 0) throw NoMemory(descriptions);
    return Void{};
  }
};

TEST(TestEcBlockRead, QuorumExceptionsSettleRequestsAndLeases) {
  using Fault = QuorumFaultPolicy::Input;
  folly::CPUThreadPoolExecutor pool(2);
  auto policy = std::make_shared<QuorumFaultPolicy>();
  detail::EcQuorumRead<QuorumFaultPolicy> reader(policy, pool, {1, 12 * 128, 60s});
  SCOPE_EXIT { blockingWait(reader.close()); };
  for (auto fault : {Fault::Read, Fault::Validate, Fault::Exhaust, Fault::Select, Fault::Other}) {
    SCOPED_TRACE(int(fault));
    detail::EcQuorumOptions opt;
    opt.deadline = Clock::now() + 30s;
    opt.hedgeAfter = 10s;
    opt.quorumFirst = true;
    auto handle = reader.start(fault, opt);
    ASSERT_TRUE(handle);
    {
      auto selected = blockingWait(handle->takeReady());
      if (fault == Fault::Read || fault == Fault::Validate) {
        ASSERT_TRUE(selected);
        EXPECT_EQ(selected->responseCount, 10u);
        EXPECT_EQ(selected->rejected, 1u);
        for (const auto &shard : selected->shards) EXPECT_NE(shard.index, 0u);
      } else {
        ASSERT_FALSE(selected);
        if (fault == Fault::Select) {
          EXPECT_EQ(selected.error().code(), StatusCode::kNotEnoughMemory);
        } else if (fault == Fault::Exhaust) {
          EXPECT_EQ(selected.error().code(), StorageClientCode::kChecksumMismatch);
        } else {
          EXPECT_EQ(selected.error().code(), StatusCode::kUnknown);
          EXPECT_EQ(selected.error().message(), "selection diagnostic");
        }
      }
    }
    blockingWait(handle->waitLocalCleanup());
    const auto final = reader.snapshot();
    EXPECT_EQ(final.activeOperations, 0u);
    EXPECT_EQ(final.activeRequests, 0u);
    EXPECT_EQ(final.reservedPayloadBytes, 0u);
    EXPECT_EQ(policy->descriptions.exchange(0), 0u);
  }
}
}  // namespace
}  // namespace hf3fs::client::ec::test
