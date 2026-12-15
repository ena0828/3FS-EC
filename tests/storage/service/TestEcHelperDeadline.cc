#include <chrono>
#include <gtest/gtest.h>
#include <limits>

#include "fbs/storage/EcHelperDeadline.h"
#include "storage/ec_helper/EcHelperForward.h"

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
  const auto steadyFirst = ec_helper_detail::requestOptions(*clocked, net::Address::TCP);
  ASSERT_TRUE(steadyFirst);
  ASSERT_TRUE(steadyFirst->timeout);
  EXPECT_LE(steadyFirst->timeout->asUs(), 5s);
  EXPECT_EQ(steadyFirst->sendRetryTimes, 0u);
  EXPECT_FALSE(steadyFirst->requireRdma);
  clocked->localDeadline = Clock::now() + 40s;
  EXPECT_EQ(ec_helper_detail::forwardBootDeadline(*clocked), *clocked->bootDeadlineMicros);
  const auto bootFirst = ec_helper_detail::requestOptions(*clocked, net::Address::RDMA);
  ASSERT_TRUE(bootFirst);
  ASSERT_TRUE(bootFirst->timeout);
  EXPECT_LE(bootFirst->timeout->asUs(), 20s);
  EXPECT_EQ(bootFirst->sendRetryTimes, 0u);
  EXPECT_TRUE(bootFirst->requireRdma);
  clocked->bootDeadlineMicros = *boot;
  EXPECT_FALSE(ec_helper_detail::requestOptions(*clocked, net::Address::TCP));
  clocked->bootDeadlineMicros = *boot + 20'000'000;
  clocked->localDeadline = Clock::now();
  EXPECT_FALSE(ec_helper_detail::requestOptions(*clocked, net::Address::TCP));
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
}  // namespace
}  // namespace hf3fs::storage
