#include <algorithm>
#include <array>
#include <cerrno>
#include <folly/experimental/coro/BlockingWait.h>
#include <gtest/gtest.h>
#include <vector>

#include "fuse/EcRingIo.h"
#include "tests/GtestHelpers.h"

namespace hf3fs::fuse {
namespace {
using folly::coro::blockingWait;
class RingMount {
 public:
  enum Fault { None, RejectOpen, ReadOversize, ReadCorrupt, WholeReadCorrupt, ReadThrow, WriteFail, WriteThrow, CloseFail, CloseThrow };
  Fault dataFault = None, closeFault = None;
  unsigned opens = 0, releases = 0;
  Uuid active = Uuid::zero();
  flat::Uid expectUid{123};
  std::weak_ptr<int> payloadLease;
  bool closedAfterPayload = false;
  uint8_t seenWrite = 0;
  std::optional<size_t> trailingDataLimit;
  bool interiorHole = false;
  bool sequence = false;
  uint32_t shard = 4096;
  uint64_t fileLength = 4096;
  std::optional<uint64_t> returnedBytes;
  struct FailedBlock {
    uint64_t offset, length;
  };
  std::optional<FailedBlock> failedBlock;
  unsigned reads = 0;

  CoTryTask<EcMountOpenResult> open(const meta::Inode &, const flat::UserInfo &user, int) {
    ++opens;
    if (dataFault == RejectOpen || user.uid != expectUid) co_return makeError(MetaCode::kNoPermission);
    active = Uuid::random();
    EcMountOpenResult result;
    result.handle.session = active;
    result.handle.shardBytes = shard;
    co_return result;
  }

  CoTryTask<EcMountReadResult> read(const EcMountHandle &, const flat::UserInfo &, uint64_t off, uint64_t len, bool) {
    ++reads;
    if (dataFault == ReadCorrupt) co_return makeError(StatusCode::kDataCorruption);
    if (dataFault == ReadThrow) throw StatusException(Status(StatusCode::kTokenStale));
    const auto clipped = dataFault == WholeReadCorrupt || failedBlock
                             ? std::min(len, fileLength > off ? fileLength - off : 0) : len;
    // Model a requested integrity block whose direct and recovery reads fail.
    // A request clipped to EOF does not depend on any data block.
    if (failedBlock && clipped && off < failedBlock->offset + failedBlock->length &&
        failedBlock->offset < off + clipped)
      co_return makeError(StatusCode::kDataCorruption);
    // Model valid block digests with an inconsistent whole-stripe digest.
    // A local read can succeed while verification of all logical data fails.
    if (dataFault == WholeReadCorrupt && off < fileLength && off % (uint64_t(shard) * 10) == 0 &&
        len >= std::min<uint64_t>(fileLength - off, uint64_t(shard) * 10))
      co_return makeError(StatusCode::kDataCorruption);
    auto budget = client::ec::EcFilePayloadBudget::create();
    CO_RETURN_ON_ERROR(budget);
    auto bytes = (*budget)->allocate(dataFault == ReadOversize ? len + 1 : returnedBytes.value_or(clipped));
    CO_RETURN_ON_ERROR(bytes);
    std::fill(bytes->bytes().begin(), bytes->bytes().end(), uint8_t(off));
    if (sequence)
      for (size_t i = 0; i < bytes->size(); ++i) bytes->bytes()[i] = uint8_t(off + i);
    EcMountReadResult result;
    auto lease = std::make_shared<int>(0);
    payloadLease = lease;
    result.admission = std::move(lease);
    result.data = std::move(*bytes);
    if (interiorHole)
      result.contiguousDataBytes.reset();
    else
      result.contiguousDataBytes = trailingDataLimit.value_or(result.data.size());
    result.length = fileLength;
    co_return result;
  }

  CoTryTask<uint64_t> write(const EcMountHandle &, const flat::UserInfo &, uint64_t, std::span<const uint8_t> bytes) {
    if (dataFault == WriteThrow) throw std::bad_alloc();
    if (dataFault == WriteFail) co_return makeError(StatusCode::kReadOnlyMode);
    seenWrite = bytes.empty() ? 0 : bytes.front();
    co_return bytes.size();
  }

  CoTryTask<Void> releaseRing(const EcMountHandle &handle, const flat::UserInfo &user) {
    ++releases;
    EXPECT_EQ(user.uid, expectUid);
    EXPECT_EQ(handle.session, active);
    closedAfterPayload = payloadLease.expired();
    if (closeFault == CloseThrow) throw StatusException(Status(StatusCode::kTokenMismatch));
    if (closeFault == CloseFail) co_return makeError(StatusCode::kIOError);
    co_return Void{};
  }
};
struct RingJob {
  RingMount mount;
  meta::Inode inode{};
  flat::UserInfo user{flat::Uid(123), flat::Gid(321)};
  unsigned maintenance = 0, observed = 0;
  std::optional<uint64_t> length;
  std::array<uint8_t, 8> buffer{};
  ssize_t run(bool read, size_t off, std::span<uint8_t> span, bool forbidReadHoles = false) {
    return blockingWait(runEcRingSqe(mount, inode, user, read, off, span, forbidReadHoles,
        [&](std::optional<uint64_t> value) { length = value; ++observed; }, [&] { ++maintenance; }));
  }
  std::vector<ssize_t> batch(const EcRingReadBatch &group, bool forbid = false, bool read = true) {
    const auto delivered = blockingWait(runEcRingSqe(mount, inode, user, read, group.offset(), {}, forbid,
        [&](std::optional<uint64_t> value) { length = value; ++observed; }, [&] { ++maintenance; }, &group));
    std::vector<ssize_t> results(group.count());
    group.complete(delivered, results);
    return results;
  }
};

TEST(TestEcRingIo, BatchStopsAtGapsOverflowLimitsAndStripeBoundaries) {
  EcRingReadBatch group;
  std::array<uint8_t, 8> dst{};
  EXPECT_FALSE(group.append(UINT64_MAX - 1, dst, 4096));
  EXPECT_FALSE(group.append(0, {}, 4096));
  EXPECT_FALSE(group.append(0, dst, 0));
  EXPECT_FALSE(group.append(40959, dst, 4096));
  ASSERT_TRUE(group.append(40944, dst, 4096));
  EXPECT_FALSE(group.append(40953, dst, 4096));
  EXPECT_FALSE(group.append(40951, dst, 4096));
  EXPECT_FALSE(group.append(40952, dst, 8192));
  ASSERT_TRUE(group.append(40952, dst, 4096));
  EXPECT_FALSE(group.append(40960, dst, 4096));
  EXPECT_EQ(group.bytes(), 16u);
  EXPECT_EQ(group.count(), 2u);
  EcRingReadBatch items;
  for (size_t i = 0; i < 16; ++i) ASSERT_TRUE(items.append(i * dst.size(), dst, 4096));
  EXPECT_FALSE(items.append(128, dst, 4096));
  std::vector<uint8_t> bytes(1u << 20);
  EcRingReadBatch large;
  ASSERT_TRUE(large.append(0, bytes, 1u << 20));
  EXPECT_FALSE(large.append(bytes.size(), dst, 1u << 20));

  EcRingReadBatch reverse(true);
  ASSERT_TRUE(reverse.append(40968, dst, 4096));
  EXPECT_FALSE(reverse.append(40959, dst, 4096));  // Gap before the first byte.
  ASSERT_TRUE(reverse.append(40960, dst, 4096));
  EXPECT_FALSE(reverse.append(40952, dst, 4096));  // Touches the previous stripe.
  EXPECT_FALSE(reverse.append(40959, dst, 4096));
  EXPECT_FALSE(reverse.append(40977, dst, 4096));
  EXPECT_FALSE(reverse.append(40960, dst, 8192));
  EXPECT_FALSE(reverse.append(UINT64_MAX - 1, dst, 4096));
  EXPECT_EQ(reverse.offset(), 40960u);
  EXPECT_EQ(reverse.bytes(), 16u);
  EXPECT_EQ(reverse.count(), 2u);

  EcRingReadBatch duplicate(true);
  auto half = std::span(bytes).first(bytes.size() / 2);
  ASSERT_TRUE(duplicate.append(0, half, 1u << 20));
  ASSERT_TRUE(duplicate.append(0, half, 1u << 20));
  EXPECT_FALSE(duplicate.append(0, dst, 1u << 20));
  EXPECT_EQ(duplicate.bytes(), half.size());
  EXPECT_EQ(duplicate.count(), 2u);
}

using RingItem = EcRingReadBatch::Item;

EcRingReadBatch collectReads(std::span<const RingItem> items, uint32_t shard,
                             bool covered = true, bool overlap = true, bool gaps = false) {
  EcRingReadBatch group(overlap, gaps);
  group.collect(shard, items.size(), covered, [&](size_t i) { return std::optional{items[i]}; });
  return group;
}

EcRingReadBatch joinReads(std::span<const RingItem> items, uint32_t shard, size_t limit = EcRingReadBatch::kMaxItems,
                          bool overlap = true, bool gaps = true) {
  EcRingReadBatch group(overlap, gaps);
  group.collectGroups(shard, limit, items.size(), true, [&](size_t i) -> std::optional<RingItem> {
    if (i < items.size()) return items[i];
    ADD_FAILURE() << "read beyond the claimed job";
    return std::nullopt;
  });
  return group;
}

TEST(TestEcRingIo, JoinsOnlyCompleteGroupsWithoutSplittingTheNextBlock) {
  constexpr uint32_t block = storage::kEcIntegrityBlockBytes;
  std::array<uint8_t, 4096> page{};
  std::array<RingItem, 8> items;
  for (size_t i = 0; i < items.size(); ++i) items[i] = {(i * 16 + (i < 4 ? 4 : 0)) * 1024, page};
  EXPECT_EQ(collectReads(items, 2 * block, true, true, true).count(), 4u);
  EXPECT_EQ(joinReads(items, 2 * block, 8, true, false).count(), 1u);
  EXPECT_EQ(joinReads(items, 2 * block, 6).count(), 4u);
  auto joined = joinReads(items, 2 * block, 8, false);
  EXPECT_EQ(joined.count(), 8u);
  EXPECT_EQ(joined.offset(), 4096u);
  EXPECT_EQ(joined.bytes(), 112u * 1024);
  std::reverse(items.begin(), items.end());
  EXPECT_EQ(joinReads(items, 2 * block, 8, false).count(), 1u);
  EXPECT_EQ(joinReads(items, 2 * block).count(), 8u);

  std::array<uint8_t, 1> one{};
  std::array<RingItem, 17> tail;
  tail.fill(RingItem{5, one});
  tail[0].pos = 3;
  // Taking the first fifteen overlapping reads of shard 1 would read its
  // block again for SQE 17. The whole job is visible, the batch is bounded.
  EXPECT_EQ(joinReads(tail, 5).count(), 1u);
  EXPECT_EQ(joinReads(std::span(tail).first(16), 5).count(), 16u);
  EXPECT_EQ(joinReads(std::span(tail).subspan(1), 5).count(), 16u);
}

TEST(TestEcRingIo, JoinedGapsRespectShortShardsEofAndCumulativeSpan) {
  std::array<uint8_t, 1> one{};
  constexpr uint32_t block = storage::kEcIntegrityBlockBytes;
  constexpr uint32_t shard = block + 5;
  std::array<RingItem, 2> pair{{{block - 3, one}, {block, one}}};
  EXPECT_EQ(joinReads(pair, shard).count(), 2u);
  pair[1].pos = block + 1;  // EOF at block + 1 would pull in a new block.
  EXPECT_EQ(joinReads(pair, shard).count(), 1u);
  pair[0].pos = block + 1;
  pair[1].pos = shard;
  EXPECT_EQ(joinReads(pair, shard).count(), 2u);
  ++pair[1].pos;
  EXPECT_EQ(joinReads(pair, shard).count(), 1u);
  pair = {{{0, one}, {block, one}}};
  EXPECT_EQ(joinReads(pair, shard).count(), 1u);
  pair = {{{10 * shard - 3, one}, {10 * shard, one}}};
  EXPECT_EQ(joinReads(pair, shard).count(), 1u);
  pair = {{{UINT64_MAX - 4, one}, {UINT64_MAX, one}}};
  EXPECT_EQ(joinReads(pair, shard).count(), 1u);

  // Two gaps spanning exactly one extra block. A third one is too much.
  std::array<uint8_t, block - 2> almost{};
  std::array<RingItem, 4> chain{{{1, one}, {block, almost}, {2 * block, one}, {3 * block, one}}};
  EXPECT_EQ(joinReads(chain, 4 * block).count(), 3u);
  chain[1].out = std::span(almost).first(almost.size() - 1);
  EXPECT_EQ(joinReads(chain, 4 * block).count(), 2u);
}

TEST(TestEcRingIo, CoveredPrefixRequiresCompleteCoverageAndOptIn) {
  std::array<uint8_t, 8> dst{};
  const auto byte = std::span(dst).first(1);
  std::array<RingItem, 8> items;
  std::array<unsigned, 8> page{0, 1, 2, 3, 4, 5, 6, 7};
  size_t permutations = 0;
  do {
    for (size_t i = 0; i < items.size(); ++i) items[i] = {page[i], byte};
    const auto full = collectReads(items, 4096);
    ASSERT_EQ(full.count(), items.size());
    ASSERT_EQ(full.offset(), 0u);
    ASSERT_EQ(full.bytes(), items.size());
    // Distinct single-byte requests cover a prefix's hull iff its width
    // equals the number of requests. This oracle does not sort or append.
    unsigned first = 8, last = 0;
    size_t expected = 0;
    for (size_t i = 0; i < 5; ++i) {
      first = std::min(first, page[i]);
      last = std::max(last, page[i]);
      if (last - first == i) expected = i + 1;
    }
    ASSERT_EQ(collectReads(std::span(items).first(5), 4096).count(), expected);
    ++permutations;
  } while (std::next_permutation(page.begin(), page.end()));
  EXPECT_EQ(permutations, 40320u);

  std::array<RingItem, 4> tail{{{0, byte}, {2, byte}, {1, byte}, {4, byte}}};
  EXPECT_EQ(collectReads(tail, 4096, false).count(), 1u);
  EXPECT_EQ(collectReads(tail, 4096, true, false).count(), 1u);
  EXPECT_EQ(collectReads(tail, 4096).count(), 3u);
  size_t lookups = 0;
  EcRingReadBatch stopped(true);
  stopped.collect(4096, 4, true, [&](size_t i) -> std::optional<RingItem> {
    ++lookups;
    if (i == 2) return std::nullopt;  // File, buffer or descriptor boundary.
    return tail[i];
  });
  EXPECT_EQ(stopped.count(), 1u);
  EXPECT_EQ(lookups, 3u);
}

TEST(TestEcRingIo, CoveredPrefixMatchesByteCoverageForOverlappingIntervals) {
  std::array<uint8_t, 8> destination{};
  std::array<RingItem, EcRingReadBatch::kMaxItems> items;
  uint32_t state = 0x28416d95;
  const auto next = [&] {
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    return state;
  };
  for (size_t trial = 0; trial < 32768; ++trial) {
    const uint64_t base = trial % 2 ? UINT64_MAX - 64 : 0;
    const size_t length = next() % items.size() + 1;
    std::array<bool, 64> occupied{};
    size_t first = occupied.size(), end = 0, best = 0, bestFirst = 0, bestEnd = 0;
    for (size_t i = 0; i < length; ++i) {
      const size_t start = next() % (8u << (trial % 3));
      const size_t bytes = next() % destination.size() + 1;
      items[i] = {base + start, std::span(destination).first(bytes)};
      first = std::min(first, start);
      end = std::max(end, start + bytes);
      std::fill_n(occupied.begin() + start, bytes, true);
      if (std::find(occupied.begin() + first, occupied.begin() + end, false) == occupied.begin() + end) {
        best = i + 1;
        bestFirst = first;
        bestEnd = end;
      }
    }
    const auto actual = collectReads(std::span(items).first(length), 4096);
    ASSERT_EQ(actual.count(), best) << trial;
    ASSERT_EQ(actual.offset(), base + bestFirst) << trial;
    ASSERT_EQ(actual.bytes(), bestEnd - bestFirst) << trial;
  }
}

TEST(TestEcRingIo, CoveredPrefixKeepsStripeByteAndItemLimits) {
  std::array<uint8_t, 4> dst{};
  const auto one = std::span(dst).first(1);
  constexpr size_t block = storage::kEcIntegrityBlockBytes;
  std::array<RingItem, 3> items{{{block - 4, one}, {block - 1, one}, {block - 3, dst}}};
  EXPECT_EQ(collectReads(items, 2 * block, false, true, true).count(), 2u);
  auto joined = collectReads(items, 2 * block, true, true, true);
  EXPECT_EQ(joined.count(), 3u);
  EXPECT_EQ(joined.bytes(), 5u);
  items[1].pos = block;
  items[2].out = std::span(dst).first(2);
  EXPECT_EQ(collectReads(items, 2 * block, true, true, true).count(), 1u);  // One byte still missing.
  items = {{{40958, one}, {40960, one}, {40959, one}}};
  EXPECT_EQ(collectReads(items, 4096).count(), 1u);
  items[1].pos = UINT64_MAX;
  EXPECT_EQ(collectReads(items, 4096).count(), 1u);
  items[1] = {40959, {}};
  EXPECT_EQ(collectReads(items, 4096).count(), 1u);
  std::vector<uint8_t> half(EcRingReadBatch::kMaxBytes / 2);
  items = {{{0, half}, {half.size() + 1, one}, {1, half}}};
  EXPECT_EQ(collectReads(items, 1u << 20).count(), 1u);  // Scatter would exceed the byte limit.
  items[2] = {2, std::span(half).first(half.size() - 1)};
  EXPECT_EQ(collectReads(items, 1u << 20).count(), 3u);
  std::array<RingItem, 17> many;
  for (size_t i = 0; i < many.size(); ++i) many[i] = {i, one};
  std::swap(many[1], many[2]);
  EXPECT_EQ(collectReads(many, 4096).count(), 16u);
}

TEST(TestEcRingIo, CoveredPrefixScattersOnlyVerifiedBytesInSubmissionOrder) {
  RingJob job;
  job.mount.sequence = true;
  auto out = std::span(job.buffer);
  const std::array<RingItem, 3> items{{{4, out.first(3)}, {10, out.subspan(1, 2)}, {7, out.subspan(2, 3)}}};
  auto group = collectReads(items, job.mount.shard);
  ASSERT_EQ(group.count(), 3u);
  for (size_t eof = 0; eof <= 13; ++eof) {
    job.buffer.fill(0xa5);
    auto expected = job.buffer;
    std::vector<ssize_t> completed(items.size());
    for (size_t i = 0; i < items.size(); ++i) {
      for (size_t j = 0; j < items[i].out.size() && items[i].pos + j < eof; ++j) {
        expected[i + j] = uint8_t(items[i].pos + j);
        ++completed[i];
      }
    }
    job.mount.fileLength = eof;
    job.mount.returnedBytes = std::clamp<size_t>(eof, 4, 12) - 4;
    EXPECT_EQ(job.batch(group), completed) << eof;
    EXPECT_EQ(job.buffer, expected) << eof;
    EXPECT_TRUE(job.mount.closedAfterPayload);
  }
  const auto before = job.buffer;
  job.mount.dataFault = RingMount::ReadCorrupt;
  EXPECT_EQ(job.batch(group), std::vector<ssize_t>(3, -ssize_t(StatusCode::kDataCorruption)));
  EXPECT_EQ(job.buffer, before);
  EXPECT_EQ(job.mount.opens, 15u);
  EXPECT_EQ(job.mount.releases, 15u);
}

TEST(TestEcRingIo, BatchGapsStayWithinOneIntegrityBlock) {
  RingJob job;
  constexpr uint32_t block = storage::kEcIntegrityBlockBytes;
  constexpr uint32_t shard = block + block / 2;
  const auto one = std::span(job.buffer).first(1);
  EcRingReadBatch forward(false, true);
  ASSERT_TRUE(forward.append(shard, one, shard));
  EXPECT_FALSE(forward.append(shard, one, shard));  // Overlap is a separate policy.
  ASSERT_TRUE(forward.append(shard + block - 1, one, shard));
  EXPECT_FALSE(forward.append(shard + 5, one, shard));
  EXPECT_FALSE(forward.append(shard + block, one, shard));  // Even an adjacent extension.
  EXPECT_EQ(forward.count(), 2u);
  EXPECT_EQ(forward.bytes(), block);

  EcRingReadBatch boundaries(true, true);
  ASSERT_TRUE(boundaries.append(shard + block - 2, one, shard));
  EXPECT_FALSE(boundaries.append(shard + block, one, shard));  // Same file-relative block, different shard block.
  EXPECT_FALSE(boundaries.append(shard, one, shard + 1));
  EXPECT_FALSE(boundaries.append(UINT64_MAX, one, shard));
  ASSERT_TRUE(boundaries.append(shard, one, shard));
  EcRingReadBatch small(true, true);
  ASSERT_TRUE(small.append(4094, one, 4096));
  EXPECT_FALSE(small.append(4097, one, 4096));  // Both shards have just block zero.
  EXPECT_FALSE(small.append(0, one, 4096));
  EcRingReadBatch head(true, true);
  ASSERT_TRUE(head.append(shard * 10, one, shard));
  EXPECT_FALSE(head.append(shard * 10 + 2, one, shard));

  // Compare the final aliased destinations to independent byte-wise SQE
  // execution, including EOF inside either gap and before the first SQE.
  job.mount.sequence = true;
  job.mount.shard = shard;
  EcRingReadBatch gaps(true, true);
  constexpr std::array<size_t, 3> offsets{37, 5, 18}, lengths{3, 4, 4}, destinations{0, 1, 4};
  for (size_t i = 0; i < offsets.size(); ++i)
    ASSERT_TRUE(gaps.append(offsets[i], std::span(job.buffer).subspan(destinations[i], lengths[i]), shard));
  ASSERT_EQ(gaps.offset(), 5u);
  ASSERT_EQ(gaps.bytes(), 35u);
  EXPECT_EQ(job.batch(gaps, true), std::vector<ssize_t>(3, -ssize_t(StatusCode::kInvalidArg)));
  EXPECT_EQ(job.batch(gaps, false, false), std::vector<ssize_t>(3, -ssize_t(StatusCode::kInvalidArg)));
  EXPECT_EQ(job.mount.opens, 0u);
  for (size_t eof = 4; eof <= 41; ++eof) {
    job.buffer.fill(88);
    auto expected = job.buffer;
    std::vector<ssize_t> completions(offsets.size());
    for (size_t i = 0; i < offsets.size(); ++i) {
      for (size_t j = 0; j < lengths[i] && offsets[i] + j < eof; ++j) {
        expected[destinations[i] + j] = uint8_t(offsets[i] + j);
        ++completions[i];
      }
    }
    job.mount.fileLength = eof;
    job.mount.returnedBytes = std::clamp<size_t>(eof, 5, 40) - 5;
    EXPECT_EQ(job.batch(gaps), completions) << eof;
    EXPECT_EQ(job.buffer, expected) << eof;
    EXPECT_EQ(job.length, eof);
    EXPECT_TRUE(job.mount.closedAfterPayload);
  }
  EXPECT_EQ(job.mount.opens, 38u);
  EXPECT_EQ(job.mount.reads, 38u);
  EXPECT_EQ(job.mount.releases, 38u);
  job.buffer.fill(77);
  const auto before = job.buffer;
  job.mount.returnedBytes = 12;  // Truncation inside an unrequested gap, before the recorded EOF.
  EXPECT_EQ(job.batch(gaps), std::vector<ssize_t>(3, -ssize_t(StatusCode::kDataCorruption)));
  job.mount.dataFault = RingMount::ReadCorrupt;
  EXPECT_EQ(job.batch(gaps), std::vector<ssize_t>(3, -ssize_t(StatusCode::kDataCorruption)));
  job.mount.shard = shard + 1;
  EXPECT_EQ(job.batch(gaps), std::vector<ssize_t>(3, -ssize_t(StatusCode::kTokenMismatch)));
  EXPECT_EQ(job.buffer, before);
  EXPECT_EQ(job.observed, 38u);
  EXPECT_EQ(job.mount.reads, 40u);
  EXPECT_EQ(job.mount.releases, 41u);
}

TEST(TestEcRingIo, BatchScattersShortReadsInOrderAndLeavesEveryTailIntact) {
  RingJob job;
  job.mount.sequence = true;
  EcRingReadBatch group;
  ASSERT_TRUE(group.append(5, std::span(job.buffer).first(3), job.mount.shard));
  ASSERT_TRUE(group.append(8, std::span(job.buffer).subspan(3, 3), job.mount.shard));
  ASSERT_TRUE(group.append(11, std::span(job.buffer).last(2), job.mount.shard));
  for (size_t n = 0; n <= 8; ++n) {
    job.buffer.fill(88);
    job.mount.fileLength = 5 + n;
    job.mount.returnedBytes = n;
    const auto result = job.batch(group);
    ASSERT_EQ(result.size(), 3u);
    for (ssize_t i = 0; i < 3; ++i)
      EXPECT_EQ(result[i], std::clamp<ssize_t>(static_cast<ssize_t>(n) - 3 * i, 0, i == 2 ? 2 : 3));
    for (size_t i = 0; i < 8; ++i) EXPECT_EQ(job.buffer[i], i < n ? 5 + i : 88u);
    EXPECT_TRUE(job.mount.closedAfterPayload);
    EXPECT_EQ(job.length, 5 + n);
  }
  EXPECT_EQ(job.mount.opens, 9u);
  EXPECT_EQ(job.mount.reads, 9u);
  EXPECT_EQ(job.mount.releases, 9u);

  // Both the file ranges and the registered destinations may overlap. The
  // first SQE can start beyond EOF while a later SQE still returns bytes.
  EcRingReadBatch overlap(true);
  constexpr std::array<size_t, 4> offsets{11, 8, 8, 6}, lengths{3, 5, 5, 2}, destinations{0, 2, 3, 1};
  for (size_t i = 0; i < offsets.size(); ++i)
    ASSERT_TRUE(overlap.append(offsets[i], std::span(job.buffer).subspan(destinations[i], lengths[i]), job.mount.shard));
  ASSERT_EQ(overlap.offset(), 6u);
  ASSERT_EQ(overlap.bytes(), 8u);
  for (size_t eof = 5; eof <= 15; ++eof) {
    job.buffer.fill(88);
    auto expected = job.buffer;
    std::vector<ssize_t> completions(offsets.size());
    for (size_t i = 0; i < offsets.size(); ++i) {
      for (size_t j = 0; j < lengths[i] && offsets[i] + j < eof; ++j) {
        expected[destinations[i] + j] = uint8_t(offsets[i] + j);
        ++completions[i];
      }
    }
    job.mount.fileLength = eof;
    job.mount.returnedBytes = std::clamp<size_t>(eof, 6, 14) - 6;
    EXPECT_EQ(job.batch(overlap), completions) << eof;
    EXPECT_EQ(job.buffer, expected) << eof;
    EXPECT_EQ(job.length, eof);
    EXPECT_TRUE(job.mount.closedAfterPayload);
  }
  EXPECT_EQ(job.mount.opens, 20u);
  EXPECT_EQ(job.mount.reads, 20u);
  EXPECT_EQ(job.mount.releases, 20u);
}

TEST(TestEcRingIo, BatchSharesOneSnapshotButReauthorizesTheNextGroup) {
  RingJob job;
  job.mount.sequence = true;
  job.mount.closeFault = RingMount::CloseFail;
  EcRingReadBatch group;
  ASSERT_TRUE(group.append(9, std::span(job.buffer).first(5), job.mount.shard));
  ASSERT_TRUE(group.append(14, std::span(job.buffer).subspan(3, 4), job.mount.shard));
  EXPECT_EQ(job.batch(group), (std::vector<ssize_t>{5, 4}));
  const std::array<uint8_t, 8> expected{9, 10, 11, 14, 15, 16, 17, 0};
  EXPECT_EQ(job.buffer, expected);
  EXPECT_EQ(job.maintenance, 1u);
  EXPECT_TRUE(job.mount.closedAfterPayload);
  job.mount.dataFault = RingMount::RejectOpen;
  EXPECT_EQ(job.batch(group), std::vector<ssize_t>(2, -ssize_t(MetaCode::kNoPermission)));
  EXPECT_EQ(job.mount.opens, 2u);
  EXPECT_EQ(job.mount.reads, 1u);
  EXPECT_EQ(job.mount.releases, 1u);
  EXPECT_EQ(job.buffer, expected);
}

TEST(TestEcRingIo, BatchRejectsUnverifiedRangesBeforeAnyCopy) {
  RingJob job;
  EcRingReadBatch group;
  job.buffer.fill(77);
  const auto before = job.buffer;
  ASSERT_TRUE(group.append(0, std::span(job.buffer).first(4), job.mount.shard));
  ASSERT_TRUE(group.append(4, std::span(job.buffer).last(4), job.mount.shard));
  job.mount.returnedBytes = 7;
  for (auto fault : {RingMount::None, RingMount::ReadOversize, RingMount::ReadCorrupt, RingMount::ReadThrow}) {
    job.mount.dataFault = fault;
    const auto status = fault == RingMount::ReadThrow ? StatusCode::kTokenStale : StatusCode::kDataCorruption;
    EXPECT_EQ(job.batch(group), std::vector<ssize_t>(2, -ssize_t(status)));
    EXPECT_EQ(job.buffer, before);
  }
  job.mount.shard *= 2;
  EXPECT_EQ(job.batch(group), std::vector<ssize_t>(2, -ssize_t(StatusCode::kTokenMismatch)));
  EXPECT_EQ(job.mount.opens, 5u);
  EXPECT_EQ(job.mount.reads, 4u);
  EXPECT_EQ(job.mount.releases, 5u);
  EXPECT_EQ(job.observed, 0u);

  EcRingReadBatch overlap(true);
  ASSERT_TRUE(overlap.append(2, std::span(job.buffer).last(4), job.mount.shard));
  ASSERT_TRUE(overlap.append(0, std::span(job.buffer).first(4), job.mount.shard));
  job.mount.returnedBytes = 5;
  for (auto fault : {RingMount::None, RingMount::ReadOversize, RingMount::ReadCorrupt}) {
    job.mount.dataFault = fault;
    EXPECT_EQ(job.batch(overlap), std::vector<ssize_t>(2, -ssize_t(StatusCode::kDataCorruption)));
    EXPECT_EQ(job.buffer, before);
  }
  EXPECT_EQ(job.observed, 0u);
  EXPECT_EQ(job.mount.releases, 8u);
}

// A conventional zero-fill batch is incompatible with a prefix-only job.
TEST(TestEcRingIo, BatchNeverCoalescesWritesOrHoleSensitiveReads) {
  RingJob job;
  EcRingReadBatch group;
  ASSERT_TRUE(group.append(0, std::span(job.buffer).first(4), job.mount.shard));
  ASSERT_TRUE(group.append(4, std::span(job.buffer).last(4), job.mount.shard));
  EXPECT_EQ(job.batch(group, false, false), std::vector<ssize_t>(2, -ssize_t(StatusCode::kInvalidArg)));
  EXPECT_EQ(job.batch(group, true), std::vector<ssize_t>(2, -ssize_t(StatusCode::kInvalidArg)));
  EcRingReadBatch reverse(true);
  ASSERT_TRUE(reverse.append(4, std::span(job.buffer).last(4), job.mount.shard));
  ASSERT_TRUE(reverse.append(2, std::span(job.buffer).first(4), job.mount.shard));
  EXPECT_EQ(job.batch(reverse, false, false), std::vector<ssize_t>(2, -ssize_t(StatusCode::kInvalidArg)));
  EXPECT_EQ(job.batch(reverse, true), std::vector<ssize_t>(2, -ssize_t(StatusCode::kInvalidArg)));
  EXPECT_EQ(job.mount.opens, 0u);
  job.mount.interiorHole = true;
  job.buffer.fill(16);
  EXPECT_EQ(job.batch(group), (std::vector<ssize_t>{4, 4}));
  EXPECT_EQ(job.buffer, (std::array<uint8_t, 8>{}));
}

TEST(TestEcRingIo, IdenticalPrefixStopsAtTheFirstDifferentRangeOrLookupBoundary) {
  std::array<uint8_t, 4> out{};
  for (bool gaps : {false, true}) {
    for (bool differentLength : {false, true}) {
      const RingItem next{differentLength ? 1u : 5u, std::span(out).first(differentLength ? 2u : 4u)};
      const std::array<RingItem, 4> items{{{1, out}, {1, out}, next, {1, out}}};
      // Expanding a range first would discard the two eligible requests.
      const auto expanded = collectReads(items, 4096, true, true, gaps);
      ASSERT_EQ(expanded.count(), items.size());
      EXPECT_FALSE(expanded.shouldBatch());
      EcRingReadBatch group(true, gaps);
      std::vector<size_t> visited;
      group.collectIdenticalPrefix(4096, items.size(), [&](size_t i) {
        visited.push_back(i);
        return std::optional{items.at(i)};
      });
      ASSERT_EQ(group.count(), 2u);
      EXPECT_TRUE(group.shouldBatch());
      EXPECT_EQ(group.offset(), 1u);
      EXPECT_EQ(group.bytes(), out.size());
      EXPECT_EQ(visited, (std::vector<size_t>{0, 1, 2}));

      EcRingReadBatch separated(true, gaps);
      separated.collectIdenticalPrefix(4096, 3, [&](size_t i) {
        return std::optional{items.at(i ? i + 1 : 0)};  // A, B, A: never skip B.
      });
      EXPECT_EQ(separated.count(), 1u);
      EXPECT_FALSE(separated.shouldBatch());
    }
  }
  EcRingReadBatch boundary(true);
  std::vector<size_t> visited;
  boundary.collectIdenticalPrefix(4096, 4, [&](size_t i) -> std::optional<RingItem> {
    visited.push_back(i);
    if (i == 2) return std::nullopt;  // Invalid buffer or a different inode ends the prefix.
    return RingItem{1, out};
  });
  EXPECT_EQ(boundary.count(), 2u);
  EXPECT_TRUE(boundary.shouldBatch());
  EXPECT_EQ(visited, (std::vector<size_t>{0, 1, 2}));
}

TEST(TestEcRingIo, IdenticalPrefixRetainsOverlapOptInAndScatterLimits) {
  std::array<uint8_t, 4> out{};
  const auto lookup = [&](size_t) { return std::optional{RingItem{1, out}}; };
  EcRingReadBatch disabled;
  disabled.collectIdenticalPrefix(4096, 3, lookup);
  EXPECT_EQ(disabled.count(), 1u);
  EXPECT_FALSE(disabled.shouldBatch());
  for (size_t limit : std::array<size_t, 4>{0, 1, 2, EcRingReadBatch::kMaxItems + 1}) {
    EcRingReadBatch group(true);
    group.collectIdenticalPrefix(4096, limit, lookup);
    const auto expected = std::min(limit, EcRingReadBatch::kMaxItems);
    EXPECT_EQ(group.count(), expected);
    EXPECT_EQ(group.shouldBatch(), expected > 1);
  }
  std::vector<uint8_t> half(EcRingReadBatch::kMaxBytes / 2);
  EcRingReadBatch bytes(true);
  bytes.collectIdenticalPrefix(EcRingReadBatch::kMaxBytes, 3,
                               [&](size_t) { return std::optional{RingItem{1, half}}; });
  EXPECT_EQ(bytes.count(), 2u);
  EXPECT_EQ(bytes.bytes(), half.size());
  EXPECT_TRUE(bytes.shouldBatch());
}

TEST(TestEcRingIo, IdenticalPrefixSharesOneReadWithoutSharingTheAdjacentFailure) {
  constexpr uint32_t block = storage::kEcIntegrityBlockBytes;
  using Holes = EcRingReadBatch::Holes;
  for (auto holes : {Holes::Stop, Holes::ZeroFill}) {
    for (unsigned failed : {0u, 1u, 2u}) {
      SCOPED_TRACE(failed);
      RingJob job;
      job.mount.shard = 2 * block;
      job.mount.fileLength = uint64_t(job.mount.shard) * 10;
      job.mount.sequence = true;
      if (failed) job.mount.failedBlock = RingMount::FailedBlock{failed == 1 ? 0u : block, block};
      std::array<std::array<uint8_t, 4>, 3> outputs;
      for (auto &out : outputs) out.fill(0x5a);
      auto expected = outputs;
      const std::array<RingItem, 3> items{{{block - 2, std::span(outputs[0]).first(2)},
          {block - 2, std::span(outputs[1]).first(2)}, {block, std::span(outputs[2]).first(2)}}};
      EcRingReadBatch group(true, false, holes);
      group.collectIdenticalPrefix(job.mount.shard, items.size(),
                                   [&](size_t i) { return std::optional{items.at(i)}; });
      ASSERT_EQ(group.count(), 2u);
      ASSERT_TRUE(group.shouldBatch());
      auto results = job.batch(group, holes == Holes::Stop);
      results.push_back(job.run(true, items[2].pos, items[2].out, holes == Holes::Stop));
      const auto error = -ssize_t(StatusCode::kDataCorruption);
      EXPECT_EQ(results, (std::vector<ssize_t>{failed == 1 ? error : 2, failed == 1 ? error : 2,
                                               failed == 2 ? error : 2}));
      for (size_t i = 0; i < items.size(); ++i) {
        if ((i < 2 && failed == 1) || (i == 2 && failed == 2)) continue;
        for (size_t j = 0; j < 2; ++j) expected[i][j] = uint8_t(items[i].pos + j);
      }
      EXPECT_EQ(outputs, expected);
      EXPECT_EQ(job.mount.opens, 2u);
      EXPECT_EQ(job.mount.reads, 2u);
      EXPECT_EQ(job.mount.releases, 2u);
      EXPECT_EQ(job.maintenance, 0u);
      EXPECT_TRUE(job.mount.closedAfterPayload);
    }
  }
}

TEST(TestEcRingIo, IdenticalPrefixPreservesShortReadAliasingAndTheFollowingEof) {
  constexpr uint32_t block = storage::kEcIntegrityBlockBytes;
  using Holes = EcRingReadBatch::Holes;
  for (auto holes : {Holes::Stop, Holes::ZeroFill}) {
    RingJob job;
    job.mount.shard = 2 * block;
    job.mount.fileLength = block;
    job.mount.sequence = true;
    job.mount.failedBlock = RingMount::FailedBlock{block, block};
    job.buffer.fill(0x5a);
    auto expected = job.buffer;
    expected[0] = expected[1] = uint8_t(block - 2);
    expected[2] = uint8_t(block - 1);
    const std::array<RingItem, 3> items{{{block - 2, std::span(job.buffer).first(4)},
        {block - 2, std::span(job.buffer).subspan(1, 4)}, {block + 2, std::span(job.buffer).last(2)}}};
    EcRingReadBatch group(true, false, holes);
    group.collectIdenticalPrefix(job.mount.shard, items.size(),
                                 [&](size_t i) { return std::optional{items.at(i)}; });
    ASSERT_EQ(group.count(), 2u);
    ASSERT_TRUE(group.shouldBatch());
    EXPECT_EQ(job.batch(group, holes == Holes::Stop), (std::vector<ssize_t>{2, 2}));
    EXPECT_EQ(job.run(true, items[2].pos, items[2].out, holes == Holes::Stop), 0);
    EXPECT_EQ(job.buffer, expected);
    EXPECT_EQ(job.mount.opens, 2u);
    EXPECT_EQ(job.mount.reads, 2u);
    EXPECT_EQ(job.mount.releases, 2u);
    EXPECT_TRUE(job.mount.closedAfterPayload);
  }
}

TEST(TestEcRingIo, IdenticalPrefixReauthorizesTheNextDistinctRange) {
  RingJob job;
  job.mount.closeFault = RingMount::CloseFail;
  const std::array<RingItem, 3> items{{{1, std::span(job.buffer).first(2)},
      {1, std::span(job.buffer).subspan(2, 2)}, {3, std::span(job.buffer).subspan(4, 2)}}};
  EcRingReadBatch group(true);
  group.collectIdenticalPrefix(job.mount.shard, items.size(),
                               [&](size_t i) { return std::optional{items.at(i)}; });
  ASSERT_EQ(group.count(), 2u);
  ASSERT_TRUE(group.shouldBatch());
  EXPECT_EQ(job.batch(group), (std::vector<ssize_t>{2, 2}));
  job.mount.dataFault = RingMount::RejectOpen;
  EXPECT_EQ(job.run(true, items[2].pos, items[2].out), -ssize_t(MetaCode::kNoPermission));
  EXPECT_EQ(job.mount.opens, 2u);
  EXPECT_EQ(job.mount.reads, 1u);
  EXPECT_EQ(job.mount.releases, 1u);
  EXPECT_EQ(job.maintenance, 1u);
  EXPECT_TRUE(job.mount.closedAfterPayload);
}

TEST(TestEcRingIo, BatchRequiresEveryRequestToCoverTheEntireGroup) {
  constexpr uint32_t shard = storage::kEcIntegrityBlockBytes;
  constexpr uint64_t stripe = uint64_t(shard) * 10;
  using Holes = EcRingReadBatch::Holes;
  RingJob job;
  auto out = std::span(job.buffer);
  for (auto holes : {Holes::Stop, Holes::ZeroFill}) {
    for (auto start : {uint64_t{0}, uint64_t{1}, stripe, stripe + 1}) {
      SCOPED_TRACE(start);
      EcRingReadBatch adjacent(false, false, holes);
      EXPECT_FALSE(adjacent.shouldBatch());
      ASSERT_TRUE(adjacent.append(start, out.first(1), shard));
      EXPECT_FALSE(adjacent.shouldBatch());
      ASSERT_TRUE(adjacent.append(start + 1, out.first(2), shard));
      EXPECT_FALSE(adjacent.shouldBatch());

      const std::array<RingItem, 4> items{{{start + 2, out.first(1)},
                                           {start, out.first(1)},
                                           {start + 1, out.first(1)},
                                           {start, out.first(3)}}};
      for (size_t count : {3u, 4u}) {
        EcRingReadBatch covered(true, true, holes);
        covered.collectGroups(shard, 16, count, true, [&](size_t i) { return std::optional{items.at(i)}; });
        ASSERT_EQ(covered.count(), count);
        EXPECT_EQ(covered.bytes(), 3u);
        EXPECT_FALSE(covered.shouldBatch());
      }

      EcRingReadBatch repeated(true, false, holes);
      for (size_t count = 1; count <= 3; ++count) {
        ASSERT_TRUE(repeated.append(start, out.first(3), shard));
        EXPECT_EQ(repeated.shouldBatch(), count > 1);
      }
      ASSERT_TRUE(repeated.append(start, out.first(2), shard));
      EXPECT_FALSE(repeated.shouldBatch());

      EcRingReadBatch interior(true, false, holes);
      ASSERT_TRUE(interior.append(start + 2, out.first(1), shard));
      ASSERT_TRUE(interior.append(start + 1, out.first(1), shard));
      EXPECT_FALSE(interior.shouldBatch());
    }
  }
}

TEST(TestEcRingIo, WholeStripeFailureDoesNotReachPartialOrEofRequestsThroughBatching) {
  using Holes = EcRingReadBatch::Holes;
  constexpr uint32_t shard = storage::kEcIntegrityBlockBytes;
  for (auto holes : {Holes::Stop, Holes::ZeroFill}) {
    for (uint64_t start : {uint64_t{0}, uint64_t(shard) * 10}) {
      SCOPED_TRACE(start);
      RingJob job;
      job.mount.shard = shard;
      job.mount.fileLength = start + 6;
      job.mount.sequence = true;
      job.mount.dataFault = RingMount::WholeReadCorrupt;
      std::array<std::array<uint8_t, 8>, 4> outputs;
      for (auto &out : outputs) out.fill(0x5a);
      const auto before = outputs;
      const std::array<RingItem, 4> items{{{start, std::span(outputs[0]).first(2)},
                                         {start + 2, std::span(outputs[1]).first(2)},
                                         {start + 6, std::span(outputs[2]).first(2)},
                                         {start, outputs[3]}}};
      EcRingReadBatch group(true, false, holes);
      group.collect(shard, items.size(), true, [&](size_t i) { return std::optional{items.at(i)}; });
      ASSERT_EQ(group.count(), items.size());
      ASSERT_EQ(group.bytes(), 8u);
      // Follow the ring's choice between a shared transfer and independent SQEs.
      std::vector<ssize_t> results;
      if (group.shouldBatch()) {
        results = job.batch(group, holes == Holes::Stop);
      } else {
        for (const auto &item : items) results.push_back(job.run(true, item.pos, item.out, holes == Holes::Stop));
      }
      EXPECT_EQ(results, (std::vector<ssize_t>{2, 2, 0, -ssize_t(StatusCode::kDataCorruption)}));
      auto expected = before;
      expected[0][0] = uint8_t(start);
      expected[0][1] = uint8_t(start + 1);
      expected[1][0] = uint8_t(start + 2);
      expected[1][1] = uint8_t(start + 3);
      EXPECT_EQ(outputs, expected);
      EXPECT_EQ(job.mount.opens, 4u);
      EXPECT_EQ(job.mount.releases, 4u);
      EXPECT_EQ(job.maintenance, 0u);
      EXPECT_TRUE(job.mount.closedAfterPayload);
    }
  }
}

TEST(TestEcRingIo, FailedBlockDoesNotReachAdjacentReadThroughBatching) {
  constexpr uint32_t block = storage::kEcIntegrityBlockBytes;
  using Holes = EcRingReadBatch::Holes;
  for (auto holes : {Holes::Stop, Holes::ZeroFill}) {
    for (uint32_t shard : {2 * block, block + block / 2}) {
      for (uint64_t boundary : {uint64_t(block), uint64_t(shard)}) {
        for (bool failLeft : {false, true}) {
          for (bool reverse : {false, true}) {
            SCOPED_TRACE(testing::Message() << shard << "," << boundary << "," << failLeft << "," << reverse);
            RingJob job;
            job.mount.shard = shard;
            job.mount.fileLength = uint64_t(shard) * 10;
            job.mount.sequence = true;
            const auto badByte = failLeft ? boundary - 1 : boundary;
            const auto badStart = badByte - badByte % shard + (badByte % shard) / block * block;
            job.mount.failedBlock = RingMount::FailedBlock{badStart, std::min<uint64_t>(block, shard - badStart % shard)};
            std::array<std::array<uint8_t, 8>, 2> outputs;
            for (auto &out : outputs) out.fill(0x5a);
            auto expected = outputs;
            const auto healthy = failLeft ? 1u : 0u;
            const auto goodStart = failLeft ? boundary : boundary - 2;
            expected[healthy][0] = uint8_t(goodStart);
            expected[healthy][1] = uint8_t(goodStart + 1);
            std::array<RingItem, 2> items{{{boundary - 2, std::span(outputs[0]).first(2)},
                                          {boundary, std::span(outputs[1]).first(2)}}};
            if (reverse) std::reverse(items.begin(), items.end());
            EcRingReadBatch group(true, true, holes);
            group.collectGroups(shard, items.size(), items.size(), true,
                                [&](size_t i) { return std::optional{items.at(i)}; });
            ASSERT_EQ(group.count(), items.size());
            ASSERT_EQ(group.offset(), boundary - 2);
            ASSERT_EQ(group.bytes(), 4u);
            std::vector<ssize_t> results, expectedResults;
            for (const auto &item : items)
              expectedResults.push_back((item.pos < boundary) == failLeft ? -ssize_t(StatusCode::kDataCorruption) : 2);
            if (group.shouldBatch()) {
              results = job.batch(group, holes == Holes::Stop);
            } else {
              for (const auto &item : items) results.push_back(job.run(true, item.pos, item.out, holes == Holes::Stop));
            }
            EXPECT_EQ(results, expectedResults);
            EXPECT_EQ(outputs, expected);
            EXPECT_EQ(job.mount.opens, 2u);
            EXPECT_EQ(job.mount.releases, 2u);
            EXPECT_EQ(job.observed, 1u);
            EXPECT_EQ(job.maintenance, 0u);
            EXPECT_TRUE(job.mount.closedAfterPayload);
          }
        }
      }
    }
  }
}

TEST(TestEcRingIo, FailedBlockDoesNotReachEofReadInTheSameBlock) {
  constexpr uint32_t block = storage::kEcIntegrityBlockBytes;
  using Holes = EcRingReadBatch::Holes;
  for (auto holes : {Holes::Stop, Holes::ZeroFill}) {
    for (bool reverse : {false, true}) {
      RingJob job;
      job.mount.shard = 2 * block;
      job.mount.fileLength = block + 8;
      job.mount.failedBlock = RingMount::FailedBlock{block, block};
      std::array<std::array<uint8_t, 8>, 2> outputs;
      for (auto &out : outputs) out.fill(0x5a);
      const auto before = outputs;
      std::array<RingItem, 2> items{{{block + 4, std::span(outputs[0]).first(4)},
                                    {block + 8, std::span(outputs[1]).first(4)}}};
      std::vector<ssize_t> expected{-ssize_t(StatusCode::kDataCorruption), 0};
      if (reverse) {
        std::reverse(items.begin(), items.end());
        std::reverse(expected.begin(), expected.end());
      }
      EcRingReadBatch group(true, true, holes);
      group.collectGroups(job.mount.shard, items.size(), items.size(), true,
                          [&](size_t i) { return std::optional{items.at(i)}; });
      ASSERT_EQ(group.count(), items.size());
      std::vector<ssize_t> results;
      if (group.shouldBatch()) {
        results = job.batch(group, holes == Holes::Stop);
      } else {
        for (const auto &item : items) results.push_back(job.run(true, item.pos, item.out, holes == Holes::Stop));
      }
      EXPECT_EQ(results, expected);
      EXPECT_EQ(outputs, before);
      EXPECT_EQ(job.mount.opens, 2u);
      EXPECT_EQ(job.mount.releases, 2u);
      EXPECT_EQ(job.observed, 1u);
      EXPECT_EQ(job.length, job.mount.fileLength);
      EXPECT_EQ(job.maintenance, 0u);
      EXPECT_TRUE(job.mount.closedAfterPayload);
    }
  }
}

TEST(TestEcRingIo, IdenticalRangesShareOneReadAndKeepPerRequestBufferBounds) {
  constexpr uint32_t block = storage::kEcIntegrityBlockBytes;
  constexpr uint32_t shard = 2 * block;
  using Holes = EcRingReadBatch::Holes;
  for (auto holes : {Holes::Stop, Holes::ZeroFill}) {
    for (uint64_t start : {uint64_t{1}, uint64_t(block - 2), uint64_t(shard) * 10 + 3}) {
      for (uint64_t visible : {0u, 2u, 4u}) {
        for (bool corrupt : {false, true}) {
          SCOPED_TRACE(testing::Message() << start << "," << visible << "," << corrupt);
          RingJob job;
          job.mount.shard = shard;
          job.mount.sequence = true;
          job.mount.fileLength = start + visible;
          job.mount.returnedBytes = visible;
          const auto badStart = start - start % shard + (start % shard) / block * block;
          if (corrupt) job.mount.failedBlock = RingMount::FailedBlock{badStart, block};
          job.buffer.fill(0x5a);
          auto expected = job.buffer;
          EcRingReadBatch group(true, true, holes);
          for (size_t i = 0; i < 3; ++i) {
            ASSERT_TRUE(group.append(start, std::span(job.buffer).subspan(i * 2, 4), shard));
            if (!corrupt)
              for (size_t j = 0; j < visible; ++j) expected[i * 2 + j] = uint8_t(start + j);
          }
          ASSERT_TRUE(group.shouldBatch());
          const auto result = corrupt && visible ? -ssize_t(StatusCode::kDataCorruption) : ssize_t(visible);
          EXPECT_EQ(job.batch(group, holes == Holes::Stop), std::vector<ssize_t>(3, result));
          EXPECT_EQ(job.buffer, expected);
          EXPECT_EQ(job.mount.opens, 1u);
          EXPECT_EQ(job.mount.reads, 1u);
          EXPECT_EQ(job.mount.releases, 1u);
          EXPECT_EQ(job.observed, result < 0 ? 0u : 1u);
          EXPECT_EQ(job.maintenance, 0u);
          EXPECT_TRUE(job.mount.closedAfterPayload);
        }
      }
    }
  }
}

TEST(TestEcRingIo, JoinedPrefixSharesErrorsBeforeCopyAndReportsCloseFailure) {
  constexpr uint32_t block = storage::kEcIntegrityBlockBytes;
  RingJob job;
  job.mount.shard = 2 * block;
  job.mount.sequence = true;
  job.mount.fileLength = block;
  job.mount.returnedBytes = 3;
  job.mount.trailingDataLimit = 1;
  job.buffer.fill(0x5a);
  const auto before = job.buffer;
  auto out = std::span(job.buffer);
  const std::array<RingItem, 2> items{{{block, out.first(2)}, {block - 3, out.subspan(1, 1)}}};
  EcRingReadBatch group(true, true, EcRingReadBatch::Holes::Stop);
  group.collectGroups(job.mount.shard, 16, 3, true, [&](size_t n) -> std::optional<RingItem> {
    EXPECT_LE(n, items.size());
    if (n >= items.size()) return std::nullopt;  // descriptor boundary
    return items[n];
  });
  ASSERT_EQ(group.count(), 2u);
  ASSERT_EQ(group.offset(), block - 3);
  ASSERT_EQ(group.bytes(), 5u);
  job.mount.dataFault = RingMount::ReadCorrupt;
  EXPECT_EQ(job.batch(group, true), std::vector<ssize_t>(2, -ssize_t(StatusCode::kDataCorruption)));
  EXPECT_EQ(job.observed, 0u);
  EXPECT_EQ(job.buffer, before);
  EXPECT_EQ(job.mount.releases, 1u);

  job.mount.dataFault = RingMount::None;
  job.mount.closeFault = RingMount::CloseFail;
  EXPECT_EQ(job.batch(group, true), (std::vector<ssize_t>{0, 1}));
  auto expected = before;
  expected[1] = uint8_t(block - 3);
  EXPECT_EQ(job.buffer, expected);
  EXPECT_EQ(job.observed, 1u);
  EXPECT_EQ(job.maintenance, 1u);
  EXPECT_EQ(job.mount.opens, 2u);
  EXPECT_EQ(job.mount.reads, 2u);
  EXPECT_EQ(job.mount.releases, 2u);
  EXPECT_TRUE(job.mount.closedAfterPayload);
}

TEST(TestEcRingIo, PrefixBatchClipsEveryCompletionAndCopyAtTheSameByte) {
  constexpr uint32_t block = storage::kEcIntegrityBlockBytes;
  constexpr uint32_t start = block - 8;
  RingJob job;
  job.mount.shard = 2 * block;
  job.mount.sequence = true;
  auto dst = std::span(job.buffer);
  // The destination spans alias. The first source byte is an explicit zero.
  const std::array<RingItem, 3> items{
      {{block, dst.first(4)}, {start, dst.subspan(1, 4)}, {block + 1, dst.subspan(2, 4)}}};
  EcRingReadBatch group(true, true, EcRingReadBatch::Holes::Stop);
  group.collectGroups(job.mount.shard, 16, items.size(), true, [&](size_t i) { return std::optional{items[i]}; });
  ASSERT_EQ(group.count(), 3u);
  ASSERT_EQ(group.offset(), start);
  ASSERT_EQ(group.bytes(), 13u);
  for (size_t visible = 0; visible <= group.bytes(); ++visible) {
    SCOPED_TRACE(visible);
    job.mount.fileLength = start + visible;
    job.mount.returnedBytes = visible;
    for (size_t data = 0; data <= visible; ++data) {
      SCOPED_TRACE(data);
      job.mount.trailingDataLimit = data;
      job.buffer.fill(77);
      auto expected = job.buffer;
      std::vector<ssize_t> counts;
      for (const auto &item : items) {
        size_t n = 0;
        while (n < item.out.size() && item.pos + n < start + data) {
          expected[item.out.data() - dst.data() + n] = uint8_t(item.pos + n);
          ++n;
        }
        counts.push_back(n);
      }
      EXPECT_EQ(job.batch(group, true), counts);
      EXPECT_EQ(job.buffer, expected);
      EXPECT_TRUE(job.mount.closedAfterPayload);
      EXPECT_EQ(job.length, job.mount.fileLength);
    }
  }
  EXPECT_EQ(job.mount.opens, 105u);
  EXPECT_EQ(job.mount.reads, 105u);
  EXPECT_EQ(job.mount.releases, 105u);
}

TEST(TestEcRingIo, PrefixBatchRejectsInconsistentEvidenceBeforeCopy) {
  RingJob job;
  EcRingReadBatch group(false, false, EcRingReadBatch::Holes::Stop);
  ASSERT_TRUE(group.append(4, std::span(job.buffer).first(4), job.mount.shard));
  ASSERT_TRUE(group.append(8, std::span(job.buffer).last(4), job.mount.shard));
  job.buffer.fill(9);
  const auto before = job.buffer;
  EXPECT_EQ(job.batch(group, false), std::vector<ssize_t>(2, -ssize_t(StatusCode::kInvalidArg)));
  EXPECT_EQ(job.batch(group, true, false), std::vector<ssize_t>(2, -ssize_t(StatusCode::kInvalidArg)));
  EXPECT_EQ(job.mount.opens, 0u);
  job.mount.interiorHole = true;
  EXPECT_EQ(job.batch(group, true), std::vector<ssize_t>(2, -ssize_t(ClientAgentCode::kHoleInIoOutcome)));
  job.mount.interiorHole = false;
  job.mount.trailingDataLimit = 9;
  EXPECT_EQ(job.batch(group, true), std::vector<ssize_t>(2, -ssize_t(StatusCode::kDataCorruption)));
  job.mount.trailingDataLimit = 3;
  job.mount.returnedBytes = 7;
  EXPECT_EQ(job.batch(group, true), std::vector<ssize_t>(2, -ssize_t(StatusCode::kDataCorruption)));
  job.mount.returnedBytes = 8;
  job.mount.fileLength = 11;
  EXPECT_EQ(job.batch(group, true), std::vector<ssize_t>(2, -ssize_t(StatusCode::kDataCorruption)));
  EXPECT_EQ(job.buffer, before);
  EXPECT_EQ(job.mount.releases, 4u);
  EXPECT_EQ(job.observed, 0u);
}

TEST(TestEcRingIo, OpenDenialHasNoTransferOrRelease) {
  RingJob job;
  job.mount.dataFault = RingMount::RejectOpen;
  EXPECT_EQ(job.run(true, 8, job.buffer), -ssize_t(MetaCode::kNoPermission));
  EXPECT_EQ(job.mount.releases, 0u);
  EXPECT_EQ(job.observed, 0u);
  EXPECT_EQ(job.maintenance, 0u);
}
TEST(TestEcRingIo, ThrownReadAndWriteStillReleaseAndKeepTheirActualStatus) {
  RingJob job;
  job.mount.dataFault = RingMount::ReadThrow;
  job.mount.closeFault = RingMount::CloseThrow;
  EXPECT_EQ(job.run(true, 8, job.buffer), -ssize_t(StatusCode::kTokenStale));
  job.mount.dataFault = RingMount::WriteThrow;
  EXPECT_EQ(job.run(false, 8, job.buffer), -ssize_t(StatusCode::kNotEnoughMemory));
  job.mount.dataFault = RingMount::WriteFail;
  job.mount.closeFault = RingMount::CloseFail;
  EXPECT_EQ(job.run(false, 8, job.buffer), -ssize_t(StatusCode::kReadOnlyMode));
  EXPECT_EQ(job.mount.releases, 3u);
  EXPECT_EQ(job.maintenance, 3u);
  EXPECT_EQ(job.observed, 0u);
}
TEST(TestEcRingIo, CloseErrorsPreserveDeliveredBytesAndOverlappingReadsKeepSubmissionOrder) {
  RingJob job;
  job.mount.closeFault = RingMount::CloseThrow;
  EXPECT_EQ(job.run(true, 1, std::span(job.buffer).first(5)), 5);
  EXPECT_TRUE(job.mount.closedAfterPayload);
  job.mount.closeFault = RingMount::CloseFail;
  EXPECT_EQ(job.run(true, 2, std::span(job.buffer).subspan(3, 4)), 4);
  EXPECT_TRUE(job.mount.closedAfterPayload);
  const std::array<uint8_t, 8> expected{1, 1, 1, 2, 2, 2, 2, 0};
  EXPECT_EQ(job.buffer, expected);
  EXPECT_EQ(job.length, 4096u);
  EXPECT_EQ(job.run(false, 0, job.buffer), 8);
  EXPECT_EQ(job.mount.seenWrite, 1u);
  EXPECT_FALSE(job.length);
  EXPECT_EQ(job.mount.opens, 3u);
  EXPECT_EQ(job.mount.releases, 3u);
  EXPECT_EQ(job.observed, 3u);
  EXPECT_EQ(job.maintenance, 3u);
}
TEST(TestEcRingIo, RejectsOversizedDataWithoutTouchingDestination) {
  RingJob job;
  job.buffer.fill(42);
  job.mount.dataFault = RingMount::ReadOversize;
  EXPECT_EQ(job.run(true, 8, job.buffer), -ssize_t(StatusCode::kDataCorruption));
  EXPECT_TRUE(std::all_of(job.buffer.begin(), job.buffer.end(), [](auto value) { return value == 42; }));
  EXPECT_TRUE(job.mount.closedAfterPayload);
  EXPECT_EQ(job.mount.releases, 1u);
  EXPECT_EQ(job.observed, 0u);
}

TEST(TestEcRingIo, CorruptReadKeepsRegisteredBytesAndClosesOriginalSession) {
  RingJob job;
  job.buffer.fill(42);
  job.mount.dataFault = RingMount::ReadCorrupt;
  EXPECT_EQ(job.run(true, 2, std::span(job.buffer).subspan(1, 4)), -ssize_t(StatusCode::kDataCorruption));
  EXPECT_TRUE(std::all_of(job.buffer.begin(), job.buffer.end(), [](uint8_t byte) { return byte == 42; }));
  EXPECT_EQ(job.mount.releases, 1u);
  EXPECT_EQ(job.observed, 0u);
}

TEST(TestEcRingIo, InteriorHoleReturnsNoDataWithoutTouchingDestinationOrLosingClose) {
  RingJob job;
  job.mount.interiorHole = true;
  job.buffer.fill(42);
  auto result = job.run(true, 0, job.buffer, true);
  ASSERT_EQ(result, -ssize_t(ClientAgentCode::kHoleInIoOutcome));
  EXPECT_EQ(StatusCode::toErrno(-result), ENODATA);
  EXPECT_TRUE(std::all_of(job.buffer.begin(), job.buffer.end(), [](uint8_t b) { return b == 42; }));
  EXPECT_EQ(job.observed, 0u);
  EXPECT_EQ(job.mount.releases, 1u);
  EXPECT_TRUE(job.mount.closedAfterPayload);
  EXPECT_EQ(job.run(true, 0, job.buffer), 8);
  EXPECT_TRUE(std::all_of(job.buffer.begin(), job.buffer.end(), [](uint8_t b) { return b == 0; }));
}

TEST(TestEcRingIo, TrailingHoleCopiesOnlyTheDataPrefixAndAllHoleCopiesNothing) {
  RingJob job;
  job.buffer.fill(42);
  job.mount.trailingDataLimit = 3;
  EXPECT_EQ(job.run(true, 0, job.buffer, true), 3);
  const std::array<uint8_t, 8> expected{0, 0, 0, 42, 42, 42, 42, 42};
  EXPECT_EQ(job.buffer, expected);
  EXPECT_EQ(job.length, 4096u);
  job.mount.trailingDataLimit = 0;
  EXPECT_EQ(job.run(true, 9, job.buffer, true), 0);
  EXPECT_EQ(job.buffer, expected);
  job.mount.trailingDataLimit.reset();
  EXPECT_EQ(job.run(true, 0, job.buffer, true), 8);
  EXPECT_TRUE(std::all_of(job.buffer.begin(), job.buffer.end(), [](uint8_t b) { return b == 0; }));
  EXPECT_EQ(job.mount.opens, 3u);
  EXPECT_EQ(job.mount.releases, 3u);
}
}  // namespace
}  // namespace hf3fs::fuse
