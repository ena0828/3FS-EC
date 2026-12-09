#include <chrono>
#include <gtest/gtest.h>
#include <limits>

#include "fbs/storage/EcHelperDeadline.h"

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

TEST(TestEcHelperDeadline, BoundedOffsetsCannotExtendTheOriginatorsBudget) {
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

TEST(TestEcHelperDeadline, QueueDelayAndClockStepsDoNotRenewAdmittedDeadline) {
  const auto arrival = Clock::time_point{1s};
  const auto result = EcHelperDeadline::fromSamples(160000, 2, arrival, 99998);
  ASSERT_TRUE(result);
  EXPECT_FALSE(result->expired(arrival + 59999ms, 159997));
  EXPECT_TRUE(result->expired(arrival + 60s, 99990));  // Wall clock stepped backwards.
  EXPECT_TRUE(result->expired(arrival + 1ms, 159998));  // Wall clock stepped forwards.
}

TEST(TestEcHelperDeadline, RejectsMalformedBudgetsWithoutUnsignedWraparound) {
  const auto arrival = Clock::time_point{1s};
  constexpr auto max = std::numeric_limits<uint64_t>::max();
  EXPECT_FALSE(EcHelperDeadline::fromSamples(0, 5, arrival, max));
  EXPECT_FALSE(EcHelperDeadline::fromSamples(max, 5, arrival, 0));
  EXPECT_FALSE(EcHelperDeadline::fromSamples(max, 5, arrival, max - 4));
  EXPECT_TRUE(EcHelperDeadline::fromSamples(max, 5, arrival, max - 6));
  EXPECT_EQ(EcHelperDeadline::forSend(Clock::now() - 1ms), 0u);
}
}  // namespace
}  // namespace hf3fs::storage
