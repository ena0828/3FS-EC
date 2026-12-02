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
