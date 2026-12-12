#include <algorithm>
#include <array>
#include <cerrno>
#include <folly/experimental/coro/BlockingWait.h>
#include <gtest/gtest.h>

#include "fuse/EcRingIo.h"
#include "tests/GtestHelpers.h"

namespace hf3fs::fuse {
namespace {
using folly::coro::blockingWait;
class RingMount {
 public:
  enum Fault { None, RejectOpen, ReadOversize, ReadCorrupt, ReadThrow, WriteFail, WriteThrow, CloseFail, CloseThrow };
  Fault dataFault = None, closeFault = None;
  unsigned opens = 0, releases = 0;
  Uuid active = Uuid::zero();
  flat::Uid expectUid{123};
  std::weak_ptr<int> payloadLease;
  bool closedAfterPayload = false;
  uint8_t seenWrite = 0;
  std::optional<size_t> trailingDataLimit;
  bool interiorHole = false;

  CoTryTask<EcMountOpenResult> open(const meta::Inode &, const flat::UserInfo &user, int) {
    ++opens;
    if (dataFault == RejectOpen || user.uid != expectUid) co_return makeError(MetaCode::kNoPermission);
    active = Uuid::random();
    EcMountOpenResult result;
    result.handle.session = active;
    co_return result;
  }

  CoTryTask<EcMountReadResult> read(const EcMountHandle &, const flat::UserInfo &, uint64_t off, uint64_t len, bool) {
    if (dataFault == ReadCorrupt) co_return makeError(StatusCode::kDataCorruption);
    if (dataFault == ReadThrow) throw StatusException(Status(StatusCode::kTokenStale));
    auto budget = client::ec::EcFilePayloadBudget::create();
    CO_RETURN_ON_ERROR(budget);
    auto bytes = (*budget)->allocate(dataFault == ReadOversize ? len + 1 : len);
    CO_RETURN_ON_ERROR(bytes);
    std::fill(bytes->bytes().begin(), bytes->bytes().end(), uint8_t(off));
    EcMountReadResult result;
    auto lease = std::make_shared<int>(0);
    payloadLease = lease;
    result.admission = std::move(lease);
    result.data = std::move(*bytes);
    if (interiorHole)
      result.contiguousDataBytes.reset();
    else
      result.contiguousDataBytes = trailingDataLimit.value_or(result.data.size());
    result.length = 4096;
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
};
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
