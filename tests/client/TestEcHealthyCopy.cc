#include <atomic>
#include <chrono>
#include <folly/ScopeGuard.h>
#include <folly/experimental/coro/Baton.h>
#include <folly/experimental/coro/BlockingWait.h>
#include <future>
#include <gtest/gtest.h>

#include "client/ec/detail/EcHealthyCopy.h"

namespace hf3fs::client::ec::test {
namespace {
using folly::coro::blockingWait;
using namespace std::chrono_literals;

TEST(EcHealthyCopy, OnlyAnAdjacentUnconfirmedBeginMayReachTheBarrier) {
  using storage::EcStageProgress;
  using storage::EcStageStateV2;
  using storage::kEcIntegrityBlockBytes;
  const auto check = [](EcStageStateV2 query, EcStageStateV2 begin) {
    EcStageProgress floor;
    ASSERT_TRUE(floor.observe(query));
    ASSERT_FALSE(floor.observe(begin));
    EXPECT_TRUE(detail::isUnconfirmedCopyPredecessor(floor, true, begin));
    EXPECT_FALSE(detail::isUnconfirmedCopyPredecessor(floor, false, begin));
    auto changed = begin;
    changed.needsReconcile = false;
    EXPECT_FALSE(detail::isUnconfirmedCopyPredecessor(floor, true, changed));
    EXPECT_FALSE(floor.observe(changed));
    EXPECT_FALSE(floor.confirms(changed));
    changed = begin;
    changed.pendingBlock = !begin.pendingBlock;
    EXPECT_FALSE(detail::isUnconfirmedCopyPredecessor(floor, true, changed));
    changed = begin;
    changed.state = 2;
    EXPECT_FALSE(detail::isUnconfirmedCopyPredecessor(floor, true, changed));
    changed = begin;
    --changed.revision;
    EXPECT_FALSE(detail::isUnconfirmedCopyPredecessor(floor, true, changed));
    changed.revision = query.revision;
    EXPECT_FALSE(detail::isUnconfirmedCopyPredecessor(floor, true, changed));
    EXPECT_FALSE(floor.observe(changed));
    EXPECT_FALSE(floor.confirms(query));
    query.needsReconcile = false;
    EXPECT_TRUE(floor.confirms(query));
  };
  for (uint32_t b = 0; b < storage::kEcIntegrityMaxBlocks; ++b) {
    EcStageStateV2 current;
    current.state = 1;
    current.revision = 1 + 2 * b;
    current.prefixBytes = b * kEcIntegrityBlockBytes;
    current.needsReconcile = true;
    auto pending = current;
    ++pending.revision;
    pending.pendingBlock = true;
    check(pending, current);
    for (const auto size : {1u, kEcIntegrityBlockBytes - 1, kEcIntegrityBlockBytes}) {
      auto complete = current;
      complete.revision += 2;
      complete.prefixBytes += size;
      check(complete, pending);
      auto sealed = complete;
      ++sealed.revision;
      sealed.state = 2;
      check(sealed, complete);
    }
  }
}

TEST(EcHealthyCopy, WindowBoundsAndExactSlots) {
  for (uint16_t mask : {1, 1 | (1 << 11)}) {
    for (uint32_t window = 0; window <= 5; ++window) {
      const bool valid = window >= 1 && window <= 4;
      std::array<unsigned, 12> seen{};
      unsigned active = 0, peak = 0;
      folly::coro::Baton gate;
      auto copy = [&](size_t slot) -> CoTryTask<Void> {
        ++seen[slot];
        peak = std::max(peak, ++active);
        if (active == window) gate.post();
        co_await gate;
        --active;
        co_return Void{};
      };
      auto work = std::async(std::launch::async, [&] { return blockingWait(detail::copyHealthyShards(mask, window, copy)); });
      SCOPE_EXIT { gate.post(); };
      ASSERT_EQ(work.wait_for(5s), std::future_status::ready);
      auto result = work.get();
      EXPECT_EQ(bool(result), valid);
      EXPECT_EQ(peak, valid ? window : 0);
      EXPECT_EQ(active, 0);
      for (size_t n = 0; n < seen.size(); ++n) EXPECT_EQ(seen[n], valid && !(mask & (1u << n)) ? 1u : 0u);
    }
  }
}

TEST(EcHealthyCopy, UnconfirmedWritesSurviveEveryCopyWindow) {
  // A missing reply may carry a cause even when it has no diagnostic text.
  // The serial fast path must return the same outcome as the concurrent path.
  for (uint32_t window = 1; window <= detail::kMaxHealthyCopyWindow; ++window) {
    for (bool throws : {false, true}) {
      SCOPED_TRACE(::testing::Message() << window << "/" << throws);
      unsigned failures = 0;
      auto copy = [&](size_t slot) -> CoTryTask<Void> {
        if (slot != 4) co_return Void{};
        ++failures;
        if (throws) throw std::bad_alloc();
        co_return makeError(StorageCode::kEcSealOutcomeUnknown, "", slot);
      };
      auto result = blockingWait(detail::copyHealthyShards(1 | (1u << 11), window, copy));
      ASSERT_FALSE(result);
      EXPECT_EQ(failures, 1u);
      ASSERT_EQ(result.error().code(), StorageCode::kEcSealOutcomeUnknown);
      EXPECT_TRUE(result.error().message().empty());
      if (!throws) {
        ASSERT_NE(result.error().payload<size_t>(), nullptr);
        EXPECT_EQ(*result.error().payload<size_t>(), 4u);
      }
    }
  }
}

TEST(EcHealthyCopy, JoinsAdmittedSiblingOnFailure) {
  for (bool throws : {false, true}) {
    std::promise<void> failing;
    auto observed = failing.get_future();
    folly::coro::Baton release;
    std::atomic<unsigned> entered{}, exited{};
    auto copy = [&](size_t slot) -> CoTryTask<Void> {
      ++entered;
      SCOPE_EXIT { ++exited; };
      if (slot == 1) {
        co_await release;
        co_return Void{};
      }
      if (slot == 2) {
        failing.set_value();
        if (throws) throw std::runtime_error("test copy failed");
        co_return makeError(StatusCode::kDataCorruption);
      }
      co_return Void{};
    };
    auto work = std::async(std::launch::async, [&] { return blockingWait(detail::copyHealthyShards(1, 2, copy)); });
    SCOPE_EXIT { release.post(); };
    ASSERT_EQ(observed.wait_for(5s), std::future_status::ready);
    EXPECT_EQ(work.wait_for(20ms), std::future_status::timeout);
    release.post();
    auto result = work.get();
    ASSERT_FALSE(result);
    EXPECT_EQ(result.error().code(), throws ? StorageCode::kEcSealOutcomeUnknown : StatusCode::kDataCorruption);
    EXPECT_EQ(entered, 2u);
    EXPECT_EQ(exited, 2u);
  }
}
}  // namespace
}  // namespace hf3fs::client::ec::test
