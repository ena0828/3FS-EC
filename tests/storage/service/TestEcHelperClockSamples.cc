#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <coroutine>
#include <deque>
#include <exception>
#include <folly/ScopeGuard.h>
#include <folly/experimental/coro/BlockingWait.h>
#include <future>
#include <fstream>
#include <gtest/gtest.h>
#include <limits>
#include <memory>
#include <new>
#include <sys/stat.h>
#include <sys/socket.h>
#include <thread>

#include "client/storage/EcHelperClockExchange.h"
#include "client/storage/EcRmwTransport.h"
#include "common/net/IOWorker.h"
#include "common/net/Transport.h"
#include "common/net/Waiter.h"
#include "common/serde/ClientContext.h"
#include "common/serde/Serde.h"
#include "common/utils/FdWrapper.h"
#include "common/utils/RobinHoodUtils.h"
#include "fbs/meta/Service.h"
#include "fbs/storage/Service.h"
#include "storage/ec_helper/EcHelperClockSamples.h"
#include "storage/ec_helper/EcHelperForward.h"
#include "storage/ec_helper/EcHelperProofActivation.h"
#include "storage/ec_repair/EcHelperAuthorization.h"
#include "storage/ec_scope/EcReadAuthorizationRuntime.h"
#include "tests/EcRepairTestData.h"
#include "tests/GtestHelpers.h"

namespace hf3fs::storage {
namespace {

EcHelperClockBinding proposal() {
  EcHelperClockBinding binding{};
  binding.planDigest.front() = 1;
  binding.block = 2;
  binding.position = 3;
  binding.mode = kEcHelperClockReturn;
  binding.budgetMicros = 1001;
  binding.nonce = Uuid::from(1, 2);
  return binding;
}

TEST(TestEcHelperClockSamples, OnlyConfirmsTheReturnedProposalWithinTheOriginalSenderBudget) {
  const auto base = proposal();
  const auto made = makeEcHelperClockBinding(base.planDigest, base.block, base.position, base.mode, 40'000);
  ASSERT_TRUE(made);
  EXPECT_EQ(made->budgetMicros, 35'000u);
  const auto longBudget = makeEcHelperClockBinding(base.planDigest, 0, 0, kEcHelperClockDirect, 100'000'000);
  ASSERT_TRUE(longBudget);
  EXPECT_EQ(longBudget->budgetMicros, kEcHelperClockMaxMicros);
  EXPECT_FALSE(makeEcHelperClockBinding(base.planDigest, 0, 0, kEcHelperClockReturn, 1));
  uint64_t now = 200;
  EcHelperClockSamples registry([&] { return now; });
  auto receipt = registry.prepare(*made);
  ASSERT_TRUE(receipt);
  EXPECT_TRUE(ecHelperClockCanConfirm(*made, *receipt, made->budgetMicros));
  EXPECT_FALSE(ecHelperClockCanConfirm(*made, *receipt, made->budgetMicros - 1));
  receipt->binding.nonce = Uuid::from(3, 4);
  EXPECT_FALSE(ecHelperClockCanConfirm(*made, *receipt, 100'000));
  receipt->binding = *made;
  receipt->ticket = Uuid::zero();
  EXPECT_FALSE(ecHelperClockCanConfirm(*made, *receipt, 100'000));
}

TEST(TestEcHelperClockSamples, PrepareReplayPreservesAnchorAndExpiryIsExclusive) {
  uint64_t now = 100;
  const auto binding = proposal();
  EcHelperClockSamples registry([&] { return now; });
  auto receipt = registry.prepare(binding);
  ASSERT_TRUE(receipt);
  // floor(1001 * 999000 / 1001000) = 999. Just before the deadline
  // the receiver can still accept this exact request.
  now = 1098;
  auto duplicate = registry.prepare(binding);
  ASSERT_TRUE(duplicate);
  EXPECT_EQ(duplicate->ticket, receipt->ticket);
  auto admitted = registry.consume(binding, receipt->ticket);
  ASSERT_TRUE(admitted);
  EXPECT_EQ(*admitted, 1099u);
  EXPECT_FALSE(registry.consume(binding, receipt->ticket));

  auto next = registry.prepare(binding);
  ASSERT_TRUE(next);
  EXPECT_NE(next->ticket, receipt->ticket);
  now += 999;
  const auto late = registry.consume(binding, next->ticket);
  ASSERT_FALSE(late);
  EXPECT_EQ(late.error().code(), StorageClientCode::kTimeout);
}

TEST(TestEcHelperClockSamples, RejectsBindingSubstitutionWithoutConsumingTheValidTicket) {
  EcHelperClockSamples registry([] { return 250u; });
  const auto base = proposal();
  auto receipt = registry.prepare(base);
  ASSERT_TRUE(receipt);
  auto changed = base;
  const auto rejects = [&] {
    EXPECT_FALSE(registry.consume(changed, receipt->ticket));
    EXPECT_FALSE(ecHelperClockCanConfirm(base, EcHelperClockConfirmation{changed, receipt->ticket}, 2000));
    changed = base;
  };
  changed.planDigest[0] ^= 1;
  changed.planDigest[1] = 2;
  rejects();
  ++changed.block;
  rejects();
  ++changed.position;
  rejects();
  changed.mode = kEcHelperClockDirect;
  EXPECT_FALSE(registry.prepare(changed));  // Same live nonce.
  rejects();
  ++changed.budgetMicros;
  rejects();
  --changed.budgetMicros;
  rejects();
  changed.nonce = Uuid::from(9, 8);
  rejects();
  EXPECT_TRUE(registry.consume(base, receipt->ticket));
}

TEST(TestEcHelperClockSamples, BoundsOutstandingSamplesAndRejectsOldTicketsAfterRestart) {
  uint64_t now = 100;
  const auto base = proposal();
  auto other = base;
  other.nonce = Uuid::from(3, 4);
  EcHelperClockSamples registry([&] { return now; }, 1);
  const auto first = registry.prepare(base);
  ASSERT_TRUE(first);
  const auto full = registry.prepare(other);
  ASSERT_FALSE(full);
  EXPECT_EQ(full.error().code(), StorageClientCode::kResourceBusy);
  EcHelperClockSamples restarted([&] { return now; }, 1);
  EXPECT_FALSE(restarted.consume(base, first->ticket));
  const auto fresh = restarted.prepare(base);
  ASSERT_TRUE(fresh);
  EXPECT_FALSE(restarted.consume(base, first->ticket));
  EXPECT_TRUE(restarted.consume(base, fresh->ticket));
  now += 999;
  EXPECT_TRUE(registry.prepare(other));
  EXPECT_FALSE(registry.consume(base, first->ticket));
}

TEST(TestEcHelperClockSamples, AtMostOneConcurrentExecutionConsumesTheReceipt) {
  EcHelperClockSamples registry([] { return 123u; });
  const auto base = proposal();
  const auto receipt = registry.prepare(base);
  ASSERT_TRUE(receipt);
  std::atomic<size_t> successes{0};
  std::array<std::thread, 8> consumers;
  for (auto &consumer : consumers) {
    consumer = std::thread([&] {
      if (registry.consume(base, receipt->ticket)) ++successes;
    });
  }
  for (auto &consumer : consumers) consumer.join();
  EXPECT_EQ(successes.load(), 1u);
}

TEST(TestEcHelperClockSamples, MalformedInputsUnusableTimeAndOverflowFailClosed) {
  std::optional<uint64_t> now;
  EcHelperClockSamples registry([&] { return now; });
  const auto base = proposal();
  EXPECT_FALSE(registry.prepare(base));
  now = 5000;
  auto bad = base;
  bad.budgetMicros = 0;
  EXPECT_FALSE(registry.prepare(bad));
  bad.budgetMicros = 1;  // Conservatively rounded duration vanishes.
  EXPECT_FALSE(registry.prepare(bad));
  bad.budgetMicros = kEcHelperClockMaxMicros + 1;
  EXPECT_FALSE(registry.prepare(bad));
  const auto receipt = registry.prepare(base);
  ASSERT_TRUE(receipt);
  now = 4999;
  EXPECT_FALSE(registry.consume(base, receipt->ticket));
  now = 5001;
  EXPECT_FALSE(registry.consume(base, receipt->ticket));
  now = std::numeric_limits<uint64_t>::max() - 100;
  EcHelperClockSamples overflow([&] { return now; });
  EXPECT_FALSE(overflow.prepare(base));
}

TEST(TestEcHelperClockSamples, ShortenedForwardIntervalsKeepTheFirstSampleIncludingRounding) {
  for (auto mode : {kEcHelperClockReturnCeiling, kEcHelperClockDirectCeiling}) {
    auto upper = proposal();
    upper.mode = mode;
    const auto exact = upper.operation();
    EXPECT_EQ(exact, mode == kEcHelperClockReturnCeiling ? kEcHelperClockReturn : kEcHelperClockDirect);
    EXPECT_FALSE(makeEcHelperClockBinding(upper.planDigest, upper.block, 0, mode, 1001));
    const auto made = makeEcHelperClockBinding(upper.planDigest, upper.block, upper.position, mode, 1001);
    ASSERT_TRUE(made);
    EXPECT_EQ(made->budgetMicros, 1001u);
    for (uint64_t elapsed : {0u, 997u, 998u, 999u}) {
      // d(1001) = 999, d(1000) = 998 but d(1) = 0. Subtracting a
      // separately rounded duration from the old deadline would be late.
      const uint64_t start = std::numeric_limits<uint64_t>::max() - 999;
      uint64_t now = start;
      EcHelperClockSamples registry([&] { return now; }, 1);
      auto receipt = registry.prepare(upper);
      ASSERT_TRUE(receipt);
      now += elapsed;
      auto final = upper;
      --final.budgetMicros;
      if (elapsed < 999) {
        auto repeated = registry.prepare(upper);
        ASSERT_TRUE(repeated);
        EXPECT_EQ(repeated->ticket, receipt->ticket);
        EXPECT_FALSE(registry.prepare(final));
      }
      auto result = registry.consume(final, receipt->ticket);
      if (elapsed < 998) {
        ASSERT_TRUE(result);
        EXPECT_EQ(*result, start + 998);
      } else {
        ASSERT_FALSE(result);
        EXPECT_EQ(result.error().code(), StorageClientCode::kTimeout);
      }
      EXPECT_FALSE(registry.consume(upper, receipt->ticket));
    }
  }
}

TEST(TestEcHelperClockSamples, OnlyTheIntervalMayShrinkOnAnInternalHop) {
  EcHelperClockSamples registry([] { return 100u; }, 1);
  auto upper = proposal();
  upper.mode = kEcHelperClockReturnCeiling;
  auto receipt = registry.prepare(upper);
  ASSERT_TRUE(receipt);
  auto shorter = upper;
  shorter.budgetMicros = 501;
  const auto reject = [&](auto change) {
    auto copy = shorter;
    change(copy);
    EXPECT_FALSE(registry.consume(copy, receipt->ticket));
  };
  reject([](auto &b) { b.mode = kEcHelperClockReturn; });
  reject([](auto &b) { b.mode = kEcHelperClockDirectCeiling; });
  reject([](auto &b) { b.position = 0; });
  reject([](auto &b) { ++b.position; });
  reject([](auto &b) { ++b.block; });
  reject([](auto &b) { ++b.planDigest[1]; });
  reject([](auto &b) { b.nonce = Uuid::from(9, 8); });
  reject([](auto &b) { b.budgetMicros = 1002; });
  EXPECT_TRUE(registry.consume(upper, receipt->ticket));
  auto next = registry.prepare(upper);
  ASSERT_TRUE(next);
  shorter.budgetMicros = 1;
  auto expired = registry.consume(shorter, next->ticket);
  ASSERT_FALSE(expired);
  EXPECT_EQ(expired.error().code(), StorageClientCode::kTimeout);
  EXPECT_FALSE(registry.consume(upper, next->ticket));
}

TEST(TestEcHelperClockSamples, LostPrepareReplyHoldsOnlyItsOriginalInterval) {
  const auto base = proposal();
  for (auto mode : {kEcHelperClockReturn, kEcHelperClockReturnCeiling}) {
    const auto first = makeEcHelperClockBinding(base.planDigest, base.block, base.position, mode, 300'000);
    ASSERT_TRUE(first);
    uint64_t now = 0;
    EcHelperClockSamples registry([&] { return now; }, 1);
    const auto lost = registry.prepare(*first);
    ASSERT_TRUE(lost);
    // No execute follows a lost reply. Until expiry the slot is occupied
    // for the entire proposed interval, including any unused headroom.
    const uint64_t end = mode == kEcHelperClockReturn ? 261'975 : 299'400;
    now = end - 1;
    const auto full = registry.prepare(base);
    ASSERT_FALSE(full);
    EXPECT_EQ(full.error().code(), StorageClientCode::kResourceBusy);
    now = end;
    EXPECT_TRUE(registry.prepare(base));
    EXPECT_FALSE(registry.consume(*first, lost->ticket));
  }
}

// Ticket binding is a second check after real H authentication. These tests
// use the public issuers and real keys; they do not forge an accepted grant or
// give the table responsibility for verifying the complete data batch.
class TestEcReceiverHelperClockSamples : public ::testing::Test {
 protected:
  void SetUp() override {
    std::array<uint8_t, 32> bytes{};
    for (size_t i = 0; i < bytes.size(); ++i) bytes[i] = i + 1;
    const auto path = directory.path() / "helper.key";
    std::ofstream output(path.string(), std::ios::binary);
    output.write(reinterpret_cast<const char *>(bytes.data()), bytes.size());
    output.close();
    ASSERT_TRUE(output.good());
    ASSERT_EQ(::chmod(path.c_str(), 0600), 0);
    auto loaded = EcHelperKey::loadFile(std::filesystem::path(path.string()));
    ASSERT_OK(loaded);
    key = std::move(*loaded);
    dataKey = std::make_shared<EcCapabilityKey>(bytes);
    auto data = repair_test::makeData(31);
    auto created = EcRepairPlan::create(data.input);
    ASSERT_OK(created);
    plan = *created;
    binding = proposal();
    binding.block = 0;
    binding.planDigest = plan->digest();
    node = plan->input().sources[binding.position].endpoint.nodeId;
    auto service = EcReadAuthorizationRuntime::create(dataKey, node, 1'000'000, [&] {
      return available ? std::optional<uint64_t>(now) : std::nullopt;
    });
    ASSERT_OK(service);
    runtime = *service;
    batch.front() = 7;
    auto issued = issue(batch);
    ASSERT_OK(issued);
    grant = *issued;
    ASSERT_OK(authenticate(grant));
  }
  Result<EcHelperCapability> issue(const EcSha256 &digest) {
    EcStageClockReq request{node, Uuid::random(), 1'000'000};
    CHECK_RESULT(sample, runtime->sampleStageClock(request));
    CHECK_RESULT(verified, verifyEcStageClockSample(*dataKey, sample, request));
    return signEcReceiverHelperGrant(*key, *plan, binding.position, 1, verified, 1, digest);
  }
  Result<Void> authenticate(const EcHelperCapability &value) {
    CHECK_RESULT(at, runtime->sampleGrantTime());
    return verifyEcClockSampleGrant(*key, value, binding, node, at);
  }

  folly::test::TemporaryDirectory directory;
  std::unique_ptr<EcHelperKey> key;
  std::shared_ptr<const EcCapabilityKey> dataKey;
  std::shared_ptr<const EcRepairPlan> plan;
  uint64_t now = 100;
  bool available = true;
  NodeId node{};
  EcHelperClockBinding binding;
  EcSha256 batch{};
  std::shared_ptr<EcReadAuthorizationRuntime> runtime;
  EcHelperCapability grant;
};

TEST_F(TestEcReceiverHelperClockSamples, SameLiveNonceAndTicketRequireTheCompleteAuthenticatedHelper) {
  EcHelperClockSamples registry([&] { return now; }, 1);
  const auto receipt = registry.prepare(binding, grant);
  ASSERT_OK(receipt);
  EXPECT_LE(serde::serialize(grant).size(), EcHelperClockSamples::kMaximumAuthorityBytes);
  auto other = issue(batch);
  ASSERT_OK(other);
  ASSERT_OK(authenticate(*other));
  EXPECT_NE(serde::serialize(grant), serde::serialize(*other));
  EXPECT_FALSE(registry.prepare(binding, *other));
  EXPECT_FALSE(registry.consume(binding, receipt->ticket, *other));
  auto changedBatch = batch;
  ++changedBatch.front();
  auto differentBatch = issue(changedBatch);
  ASSERT_OK(differentBatch);
  ASSERT_OK(authenticate(*differentBatch));
  EXPECT_FALSE(registry.prepare(binding, *differentBatch));
  EXPECT_FALSE(registry.consume(binding, receipt->ticket, *differentBatch));
  ++now;
  auto differentWindow = issue(batch);
  ASSERT_OK(differentWindow);
  ASSERT_OK(authenticate(*differentWindow));
  EXPECT_NE(grant.claims.receiver, differentWindow->claims.receiver);
  EXPECT_FALSE(registry.prepare(binding, *differentWindow));
  EXPECT_FALSE(registry.consume(binding, receipt->ticket, *differentWindow));

  // The signature is opaque in the type but still part of the table binding.
  // This altered wire is rejected by authentication AND by the table boundary.
  auto raw = serde::serialize(grant);
  ASSERT_FALSE(raw.empty());
  raw.back() ^= 1;
  EcHelperCapability altered;
  ASSERT_OK(serde::deserialize(altered, raw));
  EXPECT_FALSE(authenticate(altered));
  EXPECT_FALSE(registry.prepare(binding, altered));
  EXPECT_FALSE(registry.consume(binding, receipt->ticket, altered));
  EXPECT_FALSE(registry.prepare(binding));
  EXPECT_FALSE(registry.consume(binding, receipt->ticket));
  auto legacyClaims = makeEcHelperClaims(*plan, binding.position, 1, 1000, 30);
  ASSERT_OK(legacyClaims);
  auto legacy = signEcHelperGrant(*key, *legacyClaims, 1000);
  ASSERT_OK(legacy);
  EXPECT_FALSE(registry.consume(binding, receipt->ticket, *legacy));
  const auto repeated = registry.prepare(binding, grant);
  ASSERT_OK(repeated);
  EXPECT_EQ(repeated->ticket, receipt->ticket);
  const auto consumed = registry.consume(binding, receipt->ticket, grant);
  ASSERT_OK(consumed);
  EXPECT_EQ(*consumed, 1099u);  // All rejected substitutions left the anchor at 100.
  EXPECT_FALSE(registry.consume(binding, receipt->ticket, grant));
  EXPECT_NE(serde::toJsonString(grant).find("redacted"), std::string::npos);
  EcHelperClockPrepareReq request{binding, grant};
  EXPECT_NE(serde::toJsonString(request).find("redacted"), std::string::npos);
}

TEST_F(TestEcReceiverHelperClockSamples, ReceiverReplayAndCeilingShorteningKeepTheOriginalBootAnchor) {
  for (auto mode : {kEcHelperClockReturn, kEcHelperClockDirect,
                    kEcHelperClockReturnCeiling, kEcHelperClockDirectCeiling}) {
    for (bool atExpiry : {false, true}) {
      SCOPED_TRACE(mode);
      SCOPED_TRACE(atExpiry);
      binding.mode = mode;
      binding.nonce = Uuid::random();
      const auto start = now;
      EcHelperClockSamples registry([&] { return now; }, 1);
      ASSERT_OK(authenticate(grant));
      const auto receipt = registry.prepare(binding, grant);
      ASSERT_OK(receipt);
      auto shortened = binding;
      const uint64_t duration = ecHelperClockAllowsShortening(mode) ? 998 : 999;
      if (ecHelperClockAllowsShortening(mode)) --shortened.budgetMicros;
      now = start + duration - 1;
      const auto duplicate = registry.prepare(binding, grant);
      ASSERT_OK(duplicate);
      EXPECT_EQ(duplicate->ticket, receipt->ticket);
      if (atExpiry) ++now;
      ASSERT_OK(authenticate(grant));
      const auto end = registry.consume(shortened, receipt->ticket, grant);
      if (atExpiry) {
        ASSERT_FALSE(end);
        EXPECT_EQ(end.error().code(), StorageClientCode::kTimeout);
      } else {
        ASSERT_OK(end);
        EXPECT_EQ(*end, start + duration);
      }
      EXPECT_FALSE(registry.consume(binding, receipt->ticket, grant));
      ++now;
    }
  }
}

TEST_F(TestEcReceiverHelperClockSamples, LegacyAndReceiverTicketsCannotBeExchangedAndCapacityStaysBounded) {
  EcHelperClockSamples registry([&] { return now; }, 1);
  const auto legacy = registry.prepare(binding);
  ASSERT_OK(legacy);
  EXPECT_FALSE(registry.prepare(binding, grant));
  EXPECT_FALSE(registry.consume(binding, legacy->ticket, grant));
  ASSERT_OK(registry.consume(binding, legacy->ticket));
  auto current = registry.prepare(binding, grant);
  ASSERT_OK(current);
  auto another = binding;
  another.nonce = Uuid::random();
  ASSERT_ERROR(registry.prepare(another, grant), StorageClientCode::kResourceBusy);
  EcHelperClockSamples restarted([&] { return now; }, 1);
  EXPECT_FALSE(restarted.consume(binding, current->ticket, grant));
  ASSERT_OK(registry.consume(binding, current->ticket, grant));
}

TEST_F(TestEcReceiverHelperClockSamples, ConcurrentMismatchedHelpersCannotConsumeTheOneValidTicket) {
  EcHelperClockSamples registry([&] { return now; });
  const auto receipt = registry.prepare(binding, grant);
  ASSERT_OK(receipt);
  auto other = issue(batch);
  ASSERT_OK(other);
  ASSERT_OK(authenticate(*other));
  std::atomic<size_t> admitted{0}, substituted{0};
  std::array<std::thread, 8> consumers;
  for (auto &consumer : consumers) {
    consumer = std::thread([&] {
      if (registry.consume(binding, receipt->ticket, *other)) ++substituted;
      if (registry.consume(binding, receipt->ticket, grant)) ++admitted;
    });
  }
  for (auto &consumer : consumers) consumer.join();
  EXPECT_EQ(substituted.load(), 0u);
  EXPECT_EQ(admitted.load(), 1u);
}

TEST_F(TestEcReceiverHelperClockSamples, AuthenticationUsesReceiverDomainAndFailsAfterRuntimeLoss) {
  EXPECT_FALSE(verifyEcClockSampleGrant(*key, grant, binding, node, uint64_t{100}));
  EXPECT_FALSE(verifyEcClockSampleGrant(*key, grant, binding, node, uint64_t{9'000'000'000}));
  ASSERT_OK(authenticate(grant));
  auto restarted = EcReadAuthorizationRuntime::create(dataKey, node, 1'000'000, [&] { return now; });
  ASSERT_OK(restarted);
  auto otherTime = (*restarted)->sampleGrantTime();
  ASSERT_OK(otherTime);
  EXPECT_FALSE(verifyEcClockSampleGrant(*key, grant, binding, node, *otherTime));
  now = grant.claims.receiver.expiresBootMicros - 1;
  ASSERT_OK(authenticate(grant));
  ++now;
  EXPECT_FALSE(authenticate(grant));
  runtime->stop();
  EXPECT_FALSE(runtime->sampleGrantTime());
  EXPECT_FALSE(authenticate(grant));
}

TEST_F(TestEcReceiverHelperClockSamples, ClockFailureAndRollbackCloseAuthenticationWithoutBurningTheTicket) {
  for (bool regress : {false, true}) {
    SCOPED_TRACE(regress);
    auto service = EcReadAuthorizationRuntime::create(dataKey, node, 1'000'000, [&] {
      return available ? std::optional<uint64_t>(now) : std::nullopt;
    });
    ASSERT_OK(service);
    runtime = *service;
    auto issued = issue(batch);
    ASSERT_OK(issued);
    grant = *issued;
    EcHelperClockSamples registry([&] { return now; }, 1);
    auto receipt = registry.prepare(binding, grant);
    ASSERT_OK(receipt);
    const auto execute = [&]() -> Result<uint64_t> {
      RETURN_ON_ERROR(authenticate(grant));
      return registry.consume(binding, receipt->ticket, grant);
    };
    const auto sampled = now;
    if (regress) --now;
    else available = false;
    EXPECT_FALSE(execute());
    available = true;
    now = sampled + 1;
    EXPECT_FALSE(execute());
    // Inspect only the table's surviving state, without claiming this bypass
    // of the failed runtime is a valid Storage execution.
    auto unchanged = registry.prepare(binding, grant);
    ASSERT_OK(unchanged);
    EXPECT_EQ(unchanged->ticket, receipt->ticket);
    const auto remaining = registry.consume(binding, receipt->ticket, grant);
    ASSERT_OK(remaining);
    EXPECT_EQ(*remaining, sampled + 999);
    ++now;
  }
}

TEST(TestEcHelperClockSamples, ForwarderNarrowsOnlyAnExactReplyUsingTheOriginalDeadline) {
  const auto base = proposal();
  for (bool change : {false, true}) {
    const auto start = ecHelperBootMicros();
    ASSERT_TRUE(start);
    const auto deadline = *start + 3'000'000;
    uint64_t afterWait = 0;
    std::vector<EcHelperClockBinding> proposals;
    auto delayed = [&](const EcHelperClockPrepareReq &req) -> CoTryTask<EcHelperClockPrepareRsp> {
      proposals.push_back(req.binding);
      auto echo = req.binding;
      if (change) --echo.budgetMicros;
      std::this_thread::sleep_for(std::chrono::milliseconds(60));
      afterWait = ecHelperClockRemainingMicros(deadline);
      co_return EcHelperClockPrepareRsp{.result = EcHelperClockConfirmation{echo, Uuid::from(1, 2)}};
    };
    auto result = folly::coro::blockingWait(client::prepareEcHelperClockExchange(
        deadline, base.planDigest, base.block, base.position, kEcHelperClockDirectCeiling, EcHelperCapability{}, delayed));
    ASSERT_EQ(proposals.size(), 1u);
    if (change) {
      ASSERT_FALSE(result);
      EXPECT_EQ(result.error().code(), StatusCode::kTokenMismatch);
    } else {
      ASSERT_TRUE(result);
      EXPECT_LE(result->binding.budgetMicros, afterWait);
      EXPECT_LT(result->binding.budgetMicros, proposals[0].budgetMicros);
      proposals[0].budgetMicros = result->binding.budgetMicros;
      EXPECT_EQ(result->binding, proposals[0]);
    }
  }
}

TEST(TestEcHelperClockSamples, LatePreparationMaySpendOneFreshProposal) {
  const auto base = proposal();
  std::vector<EcHelperClockBinding> proposals;
  auto delayed = [&](const EcHelperClockPrepareReq &req) -> CoTryTask<EcHelperClockPrepareRsp> {
    proposals.push_back(req.binding);
    if (proposals.size() == 1) std::this_thread::sleep_for(std::chrono::milliseconds(80));
    co_return EcHelperClockPrepareRsp{.result = EcHelperClockConfirmation{req.binding, Uuid::random()}};
  };
  auto now = ecHelperBootMicros();
  ASSERT_TRUE(now);
  auto result = folly::coro::blockingWait(client::prepareEcHelperClockExchange(
      *now + 3'000'000, base.planDigest, base.block, base.position, base.mode, EcHelperCapability{}, delayed));
  ASSERT_TRUE(result);
  ASSERT_EQ(proposals.size(), 2u);
  EXPECT_NE(proposals[0].nonce, proposals[1].nonce);
  EXPECT_LT(proposals[1].budgetMicros, proposals[0].budgetMicros);
  EXPECT_EQ(result->binding, proposals[1]);
}

TEST(TestEcHelperClockSamples, FailedOrUnmatchedProbeDoesNotIssueAnotherProposal) {
  const auto base = proposal();
  for (bool busy : {false, true}) {
    size_t calls = 0;
    auto rejected = [&](const EcHelperClockPrepareReq &req) -> CoTryTask<EcHelperClockPrepareRsp> {
      ++calls;
      if (busy) co_return EcHelperClockPrepareRsp{.result = makeError(StorageClientCode::kResourceBusy)};
      auto stale = req.binding;
      stale.nonce = Uuid::random();
      co_return EcHelperClockPrepareRsp{.result = EcHelperClockConfirmation{stale, Uuid::random()}};
    };
    auto now = ecHelperBootMicros();
    ASSERT_TRUE(now);
    auto result = folly::coro::blockingWait(client::prepareEcHelperClockExchange(
        *now + 3'000'000, base.planDigest, base.block, base.position, base.mode, EcHelperCapability{}, rejected));
    ASSERT_FALSE(result);
    EXPECT_EQ(result.error().code(), busy ? StorageClientCode::kResourceBusy : StatusCode::kTokenMismatch);
    EXPECT_EQ(calls, 1u);
  }
}

TEST(TestEcHelperClockSamples, ActivationDelayRoundsUpAndUnknownFormatsKeepTheFullTick) {
  using namespace std::chrono_literals;
  using Wall = std::chrono::system_clock;
  constexpr auto start = Wall::time_point{999s};
  for (auto t = 0ms; t < 1s; t += 1ms) {
    for (const auto extra : {0us, 1us, 999us}) {
      const auto delay = ecGrantDelay(ecGrantRefusal(999, start + t + extra));
      ASSERT_TRUE(delay);
      ASSERT_EQ(*delay, std::min(1000ms, 1002ms - t));
      ASSERT_GE(*delay, 1s - t - extra);
    }
  }
  EXPECT_EQ(ecGrantDelay(ecGrantRefusal(999, start + 1s)), 1000ms);
  EXPECT_EQ(ecGrantDelay(ecGrantRefusal(999, start - 1us)), 1000ms);
  EXPECT_EQ(ecGrantDelay(Status(StorageCode::kEcGrantAwaitingActivation)), 1000ms);
  for (const auto *bad : {"", "0", "-1", "+4", "2", "0004", "1001", "10000", "10 ", "3.5", "40ms"}) {
    const auto message = fmt::format("{}{}", kEcGrantDelayPrefix, bad);
    EXPECT_EQ(ecGrantDelay(Status(StorageCode::kEcGrantAwaitingActivation, message)), 1000ms);
  }
  const auto valid = ecGrantRefusal(999, start + 977ms);
  EXPECT_FALSE(ecGrantDelay(Status(StatusCode::kAuthenticationFail, valid.message())));
  EXPECT_FALSE(ecGrantDelay(Status(StorageClientCode::kTimeout, valid.message())));
}

TEST(TestEcHelperClockSamples, CrossingWithoutASecondClockReadingConsumesAShortProposal) {
  using namespace std::chrono_literals;
  using Wall = std::chrono::system_clock;
  constexpr auto sampled = Wall::time_point{999s + 999ms};
  constexpr auto phase = sampled + 1ms;
  constexpr auto second = std::chrono::floor<std::chrono::seconds>(sampled).time_since_epoch().count();
  const auto refusal = ecGrantRefusal(second, phase);
  ASSERT_EQ(ecGrantDelay(refusal), 1000ms);

  const auto base = proposal();
  size_t calls = 0;
  auto prepare = [&](const EcHelperClockPrepareReq &r) -> CoTryTask<EcHelperClockPrepareRsp> {
    if (++calls == 1) co_return EcHelperClockPrepareRsp{.result = makeError(refusal)};
    co_return EcHelperClockPrepareRsp{.result = EcHelperClockConfirmation{r.binding, Uuid::random()}};
  };
  const auto start = ecHelperBootMicros();
  ASSERT_TRUE(start);
  const auto result = folly::coro::blockingWait(client::prepareEcHelperClockExchange(
      *start + 250'000, base.planDigest, base.block, base.position, base.mode, EcHelperCapability{}, prepare));
  ASSERT_FALSE(result);
  EXPECT_EQ(result.error().code(), StorageClientCode::kTimeout);
  EXPECT_EQ(calls, 1u);
}

TEST(TestEcHelperClockSamples, RelativeDelayLeavesRoomForOneFreshShortProposal) {
  using namespace std::chrono_literals;
  const auto base = proposal();
  for (const auto phase : {100ms, 960ms}) {
    std::vector<EcHelperClockBinding> seen;
    auto prepare = [&](const EcHelperClockPrepareReq &r) -> CoTryTask<EcHelperClockPrepareRsp> {
      seen.push_back(r.binding);
      if (seen.size() == 1) {
        const auto clock = std::chrono::system_clock::time_point{999s + phase};
        co_return EcHelperClockPrepareRsp{.result = makeError(ecGrantRefusal(999, clock))};
      }
      co_return EcHelperClockPrepareRsp{.result = EcHelperClockConfirmation{r.binding, Uuid::random()}};
    };
    const auto start = ecHelperBootMicros();
    ASSERT_TRUE(start);
    auto result = folly::coro::blockingWait(client::prepareEcHelperClockExchange(
        *start + 600'000, base.planDigest, base.block, base.position, base.mode, EcHelperCapability{}, prepare));
    if (phase == 100ms) {
      ASSERT_FALSE(result);
      EXPECT_EQ(result.error().code(), StorageClientCode::kTimeout);
      EXPECT_EQ(seen.size(), 1u);
    } else {
      ASSERT_TRUE(result);
      ASSERT_EQ(seen.size(), 2u);
      EXPECT_NE(seen[0].nonce, seen[1].nonce);
      EXPECT_EQ(result->binding, seen[1]);
      EXPECT_LT(seen[1].budgetMicros + 39'000, seen[0].budgetMicros);
    }
  }
}

TEST(TestEcHelperClockSamples, OnlyConfirmedAdjacentSecondCanShortenAnOtherwiseMissingHint) {
  using namespace std::chrono_literals;
  using Wall = std::chrono::system_clock;
  constexpr auto boundary = Wall::time_point{1000s};
  unsigned reads = 0;
  uint64_t now = 1000;
  const auto read = [&] {
    ++reads;
    return now;
  };
  EXPECT_EQ(ecGrantDelay(ecGrantRefusalAfterCheck(999, read, boundary - 40ms)), 42ms);
  EXPECT_EQ(ecGrantDelay(ecGrantRefusalAfterCheck(999, read, boundary - 1001ms)), 1000ms);
  EXPECT_EQ(ecGrantDelay(ecGrantRefusalAfterCheck(999, read, boundary + 1s)), 1000ms);
  EXPECT_EQ(ecGrantDelay(ecGrantRefusalAfterCheck(999, read, Wall::time_point{} - 1us)), 1000ms);
  EXPECT_EQ(reads, 0u);
  for (uint64_t rejected : {998, 999, 1001}) {
    now = rejected;
    EXPECT_EQ(ecGrantDelay(ecGrantRefusalAfterCheck(999, read, boundary)), 1000ms);
  }
  now = 1000;
  const auto refusal = ecGrantRefusalAfterCheck(999, read, boundary);
  EXPECT_EQ(refusal.code(), StorageCode::kEcGrantAwaitingActivation);
  EXPECT_EQ(ecGrantDelay(refusal), 3ms);
  EXPECT_EQ(reads, 4u);
}

TEST(TestEcHelperClockSamples, ConfirmedCrossingPreservesTheOriginalBudgetAndAttemptLimit) {
  using namespace std::chrono_literals;
  const auto base = proposal();
  const auto phase = std::chrono::system_clock::time_point{1000s};
  for (bool active : {false, true}) {
    std::vector<EcHelperClockBinding> seen;
    const auto prepare = [&](const EcHelperClockPrepareReq &r) -> CoTryTask<EcHelperClockPrepareRsp> {
      seen.push_back(r.binding);
      if (seen.size() == 1 || !active) {
        const auto refusal = ecGrantRefusalAfterCheck(999, [] { return 1000u; }, phase);
        co_return EcHelperClockPrepareRsp{.result = makeError(refusal)};
      }
      co_return EcHelperClockPrepareRsp{.result = EcHelperClockConfirmation{r.binding, Uuid::random()}};
    };
    const auto start = ecHelperBootMicros();
    ASSERT_TRUE(start);
    const auto result = folly::coro::blockingWait(client::prepareEcHelperClockExchange(
        *start + 250'000, base.planDigest, base.block, base.position, base.mode, EcHelperCapability{}, prepare));
    ASSERT_EQ(seen.size(), 2u);
    EXPECT_NE(seen[0].nonce, seen[1].nonce);
    EXPECT_LT(seen[1].budgetMicros, seen[0].budgetMicros);
    if (active) {
      ASSERT_TRUE(result);
      EXPECT_EQ(result->binding, seen[1]);
    } else {
      ASSERT_FALSE(result);
      EXPECT_EQ(result.error().code(), StatusCode::kAuthenticationFail);
    }
  }
}

TEST(TestEcHelperClockSamples, ActivationReproposalConsumesTheSameTwoAttemptBudget) {
  const auto base = proposal();
  std::vector<EcHelperClockBinding> seen;
  auto prepare = [&](const EcHelperClockPrepareReq &r) -> CoTryTask<EcHelperClockPrepareRsp> {
    seen.push_back(r.binding);
    if (seen.size() == 1) co_return EcHelperClockPrepareRsp{.result = makeError(StorageCode::kEcGrantAwaitingActivation)};
    // The second reply is genuine but too late to confirm. No third nonce.
    std::this_thread::sleep_for(std::chrono::milliseconds(80));
    co_return EcHelperClockPrepareRsp{.result = EcHelperClockConfirmation{r.binding, Uuid::random()}};
  };
  const auto now = ecHelperBootMicros();
  ASSERT_TRUE(now);
  auto result = folly::coro::blockingWait(client::prepareEcHelperClockExchange(
      *now + 4'000'000, base.planDigest, base.block, base.position, base.mode, EcHelperCapability{}, prepare));
  ASSERT_FALSE(result);
  EXPECT_EQ(result.error().code(), StorageClientCode::kTimeout);
  ASSERT_EQ(seen.size(), 2u);
  EXPECT_NE(seen[0].nonce, seen[1].nonce);
  EXPECT_LT(seen[1].budgetMicros, seen[0].budgetMicros);
}

TEST(TestEcHelperClockSamples, ActivationWaitHasABoundAndReturnsItsSlotOnCancellation) {
  const auto base = proposal();
  auto &slots = client::ecHelperClockActivationWaiters();
  size_t held = 0;
  SCOPE_EXIT { while (held) { --held; slots.signal(); } };
  while (slots.try_wait()) ++held;
  ASSERT_EQ(held, 8u);
  CancellationSource stop;
  std::promise<void> refused;
  auto entered = refused.get_future();
  std::atomic<size_t> probes{0};
  auto prepare = [&](const EcHelperClockPrepareReq &) -> CoTryTask<EcHelperClockPrepareRsp> {
    if (++probes == 2) refused.set_value();
    co_return EcHelperClockPrepareRsp{.result = makeError(StorageCode::kEcGrantAwaitingActivation)};
  };
  const auto now = ecHelperBootMicros();
  ASSERT_TRUE(now);
  auto run = [&] { return folly::coro::blockingWait(client::prepareEcHelperClockExchange(*now + 20'000'000,
      base.planDigest, base.block, base.position, base.mode, EcHelperCapability{}, prepare, stop.getToken())); };
  auto full = run();
  ASSERT_FALSE(full);
  EXPECT_EQ(full.error().code(), StorageClientCode::kResourceBusy);
  EXPECT_EQ(probes.load(), 1u);
  slots.signal();
  --held;
  auto pending = std::async(std::launch::async, run);
  SCOPE_EXIT { stop.requestCancellation(); };
  ASSERT_EQ(entered.wait_for(std::chrono::seconds(5)), std::future_status::ready);
  stop.requestCancellation();
  auto cancelled = pending.get();
  ASSERT_FALSE(cancelled);
  EXPECT_EQ(cancelled.error().code(), StorageClientCode::kRequestCanceled);
  EXPECT_EQ(probes.load(), 2u);
  ASSERT_TRUE(slots.try_wait());
  ++held;
}

TEST(TestEcHelperClockSamples, FinalHandoffSamplesAfterLocalFencesAndPreservesTheDeadline) {
  const auto boot = ecHelperBootMicros();
  ASSERT_TRUE(boot);
  auto budget = EcHelperDeadline::fromBootDeadline(*boot + 10'000'000);
  ASSERT_TRUE(budget);
  EcHelperDirectStamp stamp;
  stamp.issuedAtSeconds = 1002;
  stamp.expiresAtSeconds = 1003;
  for (uint64_t after : {1001u, 1002u, 1003u}) {
    SCOPED_TRACE(after);
    uint64_t current = 1002;
    size_t samples = 0, checked = 0;
    const auto clock = [&] { ++samples; return current; };
    const auto fences = [&]() -> Result<Void> {
      // Advance to expiry or step back while waiting for the local locks.
      EXPECT_EQ(samples, 0u);
      current = after;
      return Void{};
    };
    const auto live = [&](uint64_t now) -> Result<Void> {
      EXPECT_EQ(now, after);
      ++checked;
      return Void{};
    };
    const auto result = ec_helper_detail::recheckFinalHandoff(stamp, *budget, clock, fences, live);
    EXPECT_EQ(samples, 1u);
    EXPECT_EQ(checked, 1u);
    EXPECT_EQ(bool(result), after == 1002);
    if (!result) EXPECT_EQ(result.error().code(), StatusCode::kAuthenticationFail);
  }
  const auto clock = [] { return uint64_t{1002}; };
  const auto active = [](uint64_t) -> Result<Void> { return Void{}; };
  const auto expired = [&]() -> Result<Void> {
    budget->localDeadline = EcHelperDeadline::Clock::now();
    return Void{};
  };
  ASSERT_ERROR(ec_helper_detail::recheckFinalHandoff(stamp, *budget, clock, expired, active),
               StorageClientCode::kTimeout);
}

TEST(TestEcHelperClockSamples, FrozenProofClockStopsAtTheObservationHorizon) {
  const auto boot = ecHelperBootMicros();
  ASSERT_TRUE(boot);
  const auto budget = EcHelperDeadline::fromBootDeadline(*boot + 5'000'000);
  ASSERT_TRUE(budget);
  constexpr uint64_t issued = 1001;
  size_t samples = 0;
  const auto clock = [&] { ++samples; return uint64_t{1000}; };
  std::vector<uint64_t> proofTimes, liveTimes;
  const auto verify = [&](uint64_t at, uint64_t actual) -> Result<Void> {
    EXPECT_EQ(actual, 1000u);
    proofTimes.push_back(at);
    if (at < issued) return makeError(StatusCode::kAuthenticationFail);
    return Void{};
  };
  const auto live = [&](uint64_t at) -> Result<Void> {
    liveTimes.push_back(at);
    return Void{};
  };
  const auto result = folly::coro::blockingWait(verifyEcHelperProofWhenActive(*budget, issued, clock, verify, live));
  ASSERT_FALSE(result);
  EXPECT_EQ(result.error().code(), StatusCode::kAuthenticationFail);
  EXPECT_GT(samples, 2u);
  EXPECT_EQ(proofTimes, (std::vector<uint64_t>{issued}));
  EXPECT_EQ(liveTimes, (std::vector<uint64_t>{1000}));
}

TEST(TestEcHelperClockSamples, ProofWaitRequiresLiveAuthorityAuthenticProofAndSharedCapacity) {
  const auto boot = ecHelperBootMicros();
  ASSERT_TRUE(boot);
  const auto budget = EcHelperDeadline::fromBootDeadline(*boot + 10'000'000);
  ASSERT_TRUE(budget);
  auto &slots = client::ecHelperClockActivationWaiters();
  size_t held = 0;
  SCOPE_EXIT { while (held) { --held; slots.signal(); } };
  while (slots.try_wait()) ++held;
  ASSERT_EQ(held, 8u);
  const auto clock = [] { return uint64_t{1000}; };
  bool authentic = true, live = true;
  size_t verified = 0;
  const auto verify = [&](uint64_t at, uint64_t) -> Result<Void> {
    ++verified;
    if (!authentic || at != 1001) return makeError(StatusCode::kAuthenticationFail);
    return Void{};
  };
  const auto checkLive = [&](uint64_t) -> Result<Void> {
    if (!live) return makeError(StorageCode::kTargetStateInvalid);
    return Void{};
  };
  const auto run = [&](const EcHelperDeadline &d) {
    return folly::coro::blockingWait(verifyEcHelperProofWhenActive(d, 1001, clock, verify, checkLive));
  };
  live = false;
  const auto fenced = run(*budget);
  ASSERT_FALSE(fenced);
  EXPECT_EQ(fenced.error().code(), StorageCode::kTargetStateInvalid);
  EXPECT_EQ(verified, 0u);
  live = true;
  authentic = false;
  const auto invalid = run(*budget);
  ASSERT_FALSE(invalid);
  EXPECT_EQ(invalid.error().code(), StatusCode::kAuthenticationFail);
  authentic = true;
  const auto busy = run(*budget);
  ASSERT_FALSE(busy);
  EXPECT_EQ(busy.error().code(), StorageClientCode::kResourceBusy);
  const auto legacy = EcHelperDeadline::receive(EcHelperDeadline::wallMillis() + 5'000, 0);
  ASSERT_TRUE(legacy);
  const auto old = run(*legacy);
  ASSERT_FALSE(old);
  EXPECT_EQ(old.error().code(), StatusCode::kAuthenticationFail);
}

TEST(TestEcHelperClockSamples, ShortProofBudgetMayCatchUpButNeverExtends) {
  using namespace std::chrono_literals;
  // The long observation exceeds the default 250 ms follower cap. The
  // shorter observations retain the original catch-up and timeout cases.
  for (const size_t activationSample : {0u, 4u, 14u}) {
    const bool catches = activationSample != 0;
    const auto boot = ecHelperBootMicros();
    ASSERT_TRUE(boot);
    const auto budget = EcHelperDeadline::fromBootDeadline(*boot + (catches ? 800'000 : 60'000));
    ASSERT_TRUE(budget);
    size_t samples = 0;
    const auto clock = [&] { return ++samples >= activationSample && catches ? uint64_t{1001} : uint64_t{1000}; };
    std::vector<uint64_t> checked;
    const auto verify = [&](uint64_t at, uint64_t actual) -> Result<Void> {
      EXPECT_EQ(at, 1001u);
      checked.push_back(actual);
      return Void{};
    };
    const auto live = [](uint64_t) -> Result<Void> { return Void{}; };
    auto result = folly::coro::blockingWait(verifyEcHelperProofWhenActive(*budget, 1001, clock, verify, live));
    if (catches) {
      ASSERT_TRUE(result);
      EXPECT_EQ(checked, (std::vector<uint64_t>{1000, 1001}));
      ASSERT_GT(result->slept, 0ms);
      EXPECT_LE(result->slept, EcHelperDeadline::Clock::now() - budget->receivedAt);
      if (activationSample == 14) {
        ASSERT_GT(result->slept, 250ms);
        auto wait = result->scopeWait(*budget, 250, 1002, 1001);
        ASSERT_TRUE(wait);
        EXPECT_GT(*wait, 0u);
        EXPECT_LE(*wait, 250u);
        const auto nonwaiting = result->scopeWait(*budget, 0, 1002, 1001);
        ASSERT_TRUE(nonwaiting);
        EXPECT_EQ(*nonwaiting, 0u);

        auto queued = *budget;
        queued.receivedAt -= 250ms;
        const auto consumed = result->scopeWait(queued, 250, 1002, 1001);
        ASSERT_TRUE(consumed);
        EXPECT_EQ(*consumed, 0u);
        const auto expired = result->scopeWait(*budget, 250, 1001, 1001);
        ASSERT_FALSE(expired);
        EXPECT_EQ(expired.error().code(), StatusCode::kAuthenticationFail);
        auto shorter = *budget;
        const auto now = ecHelperBootMicros();
        ASSERT_TRUE(now);
        shorter.bootDeadlineMicros = *now + 100'000;
        const auto bounded = result->scopeWait(shorter, 250, 1002, 1001);
        ASSERT_TRUE(bounded);
        EXPECT_LT(*bounded, 100u);
        shorter.localDeadline = EcHelperDeadline::Clock::now();
        const auto late = result->scopeWait(shorter, 250, 1002, 1001);
        ASSERT_FALSE(late);
        EXPECT_EQ(late.error().code(), StorageClientCode::kTimeout);
      }
    } else {
      ASSERT_FALSE(result);
      EXPECT_EQ(result.error().code(), StorageClientCode::kTimeout);
      EXPECT_EQ(checked, (std::vector<uint64_t>{1000}));
    }
  }
}

TEST(TestEcHelperClockSamples, ProofClockRollbackCancellationAndNewFenceStopAdmission) {
  enum Event { rollback, cancellation, fence };
  for (auto event : {rollback, cancellation, fence}) {
    const auto boot = ecHelperBootMicros();
    ASSERT_TRUE(boot);
    const auto budget = EcHelperDeadline::fromBootDeadline(*boot + 3'000'000);
    ASSERT_TRUE(budget);
    CancellationSource cancel;
    size_t samples = 0, proofChecks = 0;
    const auto clock = [&] {
      if (++samples <= 2) return uint64_t{1000};
      if (event == cancellation) cancel.requestCancellation();
      return event == rollback ? uint64_t{999} : event == fence ? uint64_t{1001} : uint64_t{1000};
    };
    const auto verify = [&](uint64_t, uint64_t) -> Result<Void> { ++proofChecks; return Void{}; };
    const auto live = [&](uint64_t at) -> Result<Void> {
      if (event == fence && at == 1001) return makeError(StorageCode::kTargetStateInvalid);
      return Void{};
    };
    const auto result = folly::coro::blockingWait(
        verifyEcHelperProofWhenActive(*budget, 1001, clock, verify, live, cancel.getToken()));
    ASSERT_FALSE(result);
    if (event == rollback) EXPECT_EQ(result.error().code(), StatusCode::kAuthenticationFail);
    if (event == cancellation) EXPECT_EQ(result.error().code(), StorageClientCode::kRequestCanceled);
    if (event == fence) EXPECT_EQ(result.error().code(), StorageCode::kTargetStateInvalid);
    EXPECT_EQ(proofChecks, 1u);
  }
}

TEST(TestEcHelperClockSamples, WireRoundTripPreservesTheBindingAndRedactsTheTicket) {
  const auto binding = proposal();
  const EcHelperClockConfirmation receipt{binding, Uuid::from(8, 9)};
  const auto rejectsLegacy = [&](auto &wrapped) {
    wrapped.confirmation = receipt;
    wrapped.forwardMac[2] = 77;
    const auto raw = serde::serialize(wrapped);
    std::decay_t<decltype(wrapped)> decoded{};
    EXPECT_NE(serde::toJsonString(wrapped).find("redacted"), std::string::npos);
    std::decay_t<decltype(wrapped.request)> legacy{};
    EXPECT_FALSE(serde::deserialize(legacy, raw));
    EXPECT_FALSE(serde::deserialize(decoded, serde::serialize(legacy)));
  };
  EcClockedHelperReq regular{};
  rejectsLegacy(regular);
  EcClockedHelperDirectReq direct{};
  rejectsLegacy(direct);
  EcHelperClockPrepareReq request{binding, {}};
  EcHelperClockPrepareReq decoded{};
  ASSERT_TRUE(serde::deserialize(decoded, serde::serialize(request)));
  EXPECT_TRUE(decoded.binding == binding);
  EcHelperClockPrepareRsp reply;
  reply.result = receipt;
  EcHelperClockPrepareRsp answer;
  ASSERT_TRUE(serde::deserialize(answer, serde::serialize(reply)));
  ASSERT_TRUE(answer.result);
  EXPECT_TRUE(ecHelperClockCanConfirm(binding, *answer.result, binding.budgetMicros));
}

// Do not register a writable event. Only the test releases the actual MPSC
// queue. No server, data engine, credentials or fault injection are involved.
class HeldTransport final : public net::Transport {
 public:
  HeldTransport(int fd, net::IOWorker &worker)
      : Transport(std::make_unique<net::TcpSocket>(fd), worker, net::Address{0, 0, net::Address::TCP}) {}
  void drain() { doWrite(false); }
};

class TestEcSendQueue : public testing::Test {
 protected:
  void SetUp() override {
    ASSERT_OK(worker_.start("SendQ"));
    int fd[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, fd), 0);
    peer_ = fd[1];
    held_ = std::make_shared<HeldTransport>(fd[0], worker_);
  }

  void assertNoBytes() {
    uint8_t byte;
    ASSERT_EQ(::recv(peer_, &byte, 1, MSG_PEEK), -1);
    ASSERT_TRUE(errno == EAGAIN || errno == EWOULDBLOCK);
  }

  void heldAppend(const net::UserRequestOptions &opts) {
    serde::ClientContext ctx(held_);
    EcAppendStageV2Req append;
    append.payload.data.assign(4096, 'x');
    ASSERT_ERROR(folly::coro::blockingWait(StorageSerde<>::appendEcStageV2(ctx, append, &opts)), RPCCode::kTimeout);
    ASSERT_NO_FATAL_FAILURE(assertNoBytes());
  }

  void expectFrame() {
    std::array<uint8_t, 32768> data{};
    const auto n = ::recv(peer_, data.data(), data.size(), 0);
    ASSERT_GT(n, ssize_t(net::kMessageHeaderSize));
    const auto header = net::MessageHeader::load(data.data());
    ASSERT_TRUE(header.isSerdeMessage());
    ASSERT_EQ(net::kMessageHeaderSize + header.size, size_t(n));
    ASSERT_EQ(header.checksum,
              net::Checksum::calcSerde(data.data() + net::kMessageHeaderSize, header.size, header.isCompressed()));
    ASSERT_NO_FATAL_FAILURE(assertNoBytes());
  }

  CPUExecutorGroup proc_{1, "SendQP"}, io_{1, "SendQI"};
  folly::IOThreadPoolExecutor conn_{1};
  serde::Services services_;
  net::Processor::Config processorConfig_;
  net::Processor processor_{services_, proc_, processorConfig_};
  net::IOWorker::Config workerConfig_;
  net::IOWorker worker_{processor_, io_, conn_, workerConfig_};
  FdWrapper peer_;
  std::shared_ptr<HeldTransport> held_;
};

TEST_F(TestEcSendQueue, ClockedAppendRetiresBeforeFirstByte) {
  const auto boot = ecHelperBootMicros();
  ASSERT_TRUE(boot);
  const auto budget = EcHelperDeadline::fromBootDeadline(*boot + 100000);
  ASSERT_TRUE(budget);
  auto opts = ec_helper_detail::requestOptions(*budget, net::Address::TCP, {0, UINT64_MAX});
  ASSERT_OK(opts);
  ASSERT_NO_FATAL_FAILURE(heldAppend(*opts));
  std::this_thread::sleep_until(budget->localDeadline);
  ASSERT_TRUE(budget->expired());
  held_->drain();
  ASSERT_NO_FATAL_FAILURE(assertNoBytes());
}

TEST_F(TestEcSendQueue, LegacyRetiredUuidCannotStartEvenWithTimeLeft) {
  const auto budget = EcHelperDeadline::receive(EcHelperDeadline::wallMillis() + 30000, 0);
  ASSERT_TRUE(budget);
  auto opts = ec_helper_detail::requestOptions(*budget, net::Address::TCP, {0, UINT64_MAX});
  ASSERT_OK(opts);
  opts->timeout = 25_ms;
  ASSERT_NO_FATAL_FAILURE(heldAppend(*opts));
  ASSERT_FALSE(budget->expired());
  held_->drain();
  ASSERT_NO_FATAL_FAILURE(assertNoBytes());
}

TEST_F(TestEcSendQueue, RmwSubmitAndBindRetireBeforeFirstByte) {
  using namespace std::chrono_literals;
  using Policy = client::EcRequestControl::TransportPolicy;
  const net::Address tcp{0, 0, net::Address::TCP};
  const net::Address rdma{0, 0, net::Address::RDMA};
  CancellationSource source;
  client::EcRequestControl control{std::chrono::steady_clock::now() + 30s, source.getToken(), Policy::TcpOnly};
  serde::ClientContext context(held_);
  for (bool metaControl : {false, true}) {
    auto opts = client::ec_rmw_detail::requestOptions(tcp, control, metaControl);
    ASSERT_OK(opts);
    ASSERT_FALSE(opts->requireRdma);
    ASSERT_TRUE(opts->firstWrite);
    ASSERT_EQ(opts->sendRetryTimes, 0u);
    opts->timeout = 25_ms;
    if (metaControl) {
      meta::BindEcRmwOutputReq bind{};
      ASSERT_ERROR(folly::coro::blockingWait(meta::MetaSerde<>::bindEcRmwOutput(context, bind, &*opts, nullptr)),
                   RPCCode::kTimeout);
    } else {
      EcRmwActionReq submit{};
      submit.action = EcRmwActionRequest::Submit;
      ASSERT_ERROR(folly::coro::blockingWait(StorageSerde<>::actionEcRmw(context, submit, &*opts, nullptr)),
                   RPCCode::kTimeout);
    }
  }
  ASSERT_NO_FATAL_FAILURE(assertNoBytes());
  held_->drain();
  ASSERT_NO_FATAL_FAILURE(assertNoBytes());

  control.transport = Policy::RdmaOnly;
  ASSERT_ERROR(client::ec_rmw_detail::requestOptions(tcp, control, false), StatusCode::kInvalidArg);
  ASSERT_ERROR(client::ec_rmw_detail::requestOptions(rdma, control, true), StatusCode::kInvalidArg);
  auto storage = client::ec_rmw_detail::requestOptions(rdma, control, false);
  ASSERT_OK(storage);
  ASSERT_TRUE(storage->requireRdma && storage->firstWrite);
  source.requestCancellation();
  ASSERT_ERROR(storage->firstWrite->remaining(), StorageClientCode::kRequestCanceled);
}

TEST_F(TestEcSendQueue, DefaultOptionsKeepOriginalQueueSemantics) {
  net::UserRequestOptions opts;
  opts.timeout = 25_ms;
  opts.sendRetryTimes = 0;
  ASSERT_NO_FATAL_FAILURE(heldAppend(opts));
  held_->drain();
  ASSERT_NO_FATAL_FAILURE(expectFrame());
}

// Use a raw Baton waiter: the probe must run in post(), without an executor
// moving the continuation to a different thread and hiding a locked shard.
struct InlineCleanupProbe {
  struct promise_type {
    InlineCleanupProbe get_return_object() noexcept { return {}; }
    std::suspend_never initial_suspend() noexcept { return {}; }
    std::suspend_never final_suspend() noexcept { return {}; }
    void return_void() noexcept {}
    void unhandled_exception() noexcept { std::terminate(); }
  };
};

template <class F>
InlineCleanupProbe observeCleanup(net::Waiter::Item &item, F onWake) {
  co_await item.baton;
  onWake();
}

struct BoundCleanupWaiter {
  net::Waiter::Item item;
  const size_t uuid = net::Waiter::instance().bind(item);

  explicit BoundCleanupWaiter(const net::TransportPtr &connection) {
    EXPECT_TRUE(net::Waiter::instance().setTransport(uuid, connection));
  }
  ~BoundCleanupWaiter() { net::Waiter::instance().sendFail(uuid); }
};

TEST_F(TestEcSendQueue, StopRejectsUnsubmittedBatchAndRetry) {
  const net::Address addr{htonl(INADDR_LOOPBACK), 0, net::Address::TCP};
  auto frame = [](size_t uuid) {
    const std::string payload(37, 'x');
    serde::MessagePacket packet(payload);
    packet.uuid = uuid;
    packet.flags = serde::EssentialFlags::IsReq;
    auto item = net::WriteItem::createMessage(packet, {});
    item->uuid = uuid;
    return net::WriteList(std::move(item));
  };
  BoundCleanupWaiter first(nullptr), second(nullptr), retry(nullptr);
  auto batch = frame(first.uuid);
  batch.concat(frame(second.uuid));
  worker_.stopAndJoin();
  worker_.sendAsync(addr, std::move(batch));
  worker_.retryAsync(addr, frame(retry.uuid));
  for (const auto *row : {&first, &second, &retry}) {
    EXPECT_FALSE(net::Waiter::instance().contains(row->uuid));
    ASSERT_TRUE(row->item.baton.ready());
    EXPECT_EQ(row->item.status.code(), RPCCode::kSendFailed);
    EXPECT_FALSE(row->item.transport);
    EXPECT_FALSE(row->item.admittedToSocket);
  }
}

TEST_F(TestEcSendQueue, ConnectionFactoryRunsOnlyOnMissAndCanDecline) {
  const net::Address addr{htonl(INADDR_LOOPBACK), 0, net::Address::TCP};
  net::TransportPool pool(workerConfig_.transport_pool());
  unsigned calls = 0;
  auto create = [&](net::Address server) -> net::TransportPtr {
    EXPECT_EQ(server, addr);
    ++calls;
    if (calls == 1) return {};
    if (calls == 2) throw std::bad_alloc();
    return net::Transport::create(server, worker_);
  };
  EXPECT_FALSE(pool.get(addr, create));
  EXPECT_THROW(pool.get(addr, create), std::bad_alloc);
  auto current = pool.get(addr, create);
  ASSERT_TRUE(current);
  EXPECT_EQ(pool.get(addr, create), current);
  // A different sender must find the pool entry without a thread-local hit.
  auto other = std::async(std::launch::async, [&] { return pool.get(addr, create); });
  EXPECT_EQ(other.get(), current);
  EXPECT_EQ(calls, 3u);
}

// Model the buffered socket contract only. No device, queue pair or verbs
// operation is created, and the transport's actual event/cleanup path runs.
class BufferedTestSocket final : public net::IBSocket {
 public:
  explicit BufferedTestSocket(const Config &config, bool fail) : IBSocket(config), fail_(fail) {}
  Result<Events> poll(uint32_t) override { return kEventWritableFlag; }
  Result<size_t> send(struct iovec *iov, uint32_t count) override {
    size_t accepted = 0;
    for (uint32_t i = 0; i < count; ++i) accepted += iov[i].iov_len;
    bytes += accepted;
    return accepted;
  }
  Result<Void> flush() override {
    ++flushes;
    if (fail_) return makeError(RPCCode::kSendFailed);
    return Void{};
  }

  size_t bytes = 0;
  size_t flushes = 0;

 private:
  const bool fail_;
};

class BufferedTestTransport final : public net::Transport {
 public:
  BufferedTestTransport(std::unique_ptr<BufferedTestSocket> socket, net::IOWorker &worker)
      : Transport(std::move(socket), worker, net::Address{0, 0, net::Address::RDMA}) {}
  void writable() { handleEvents(0); }
};

TEST_F(TestEcSendQueue, CleanupBufferedFlushFailureRetiresAcceptedFrames) {
  workerConfig_.set_read_write_rdma_in_event_thread(true);
  for (bool fail : {false, true}) {
    auto socket = std::make_unique<BufferedTestSocket>(workerConfig_.ibsocket(), fail);
    auto *observed = socket.get();
    auto transport = std::make_shared<BufferedTestTransport>(std::move(socket), worker_);
    BoundCleanupWaiter row(transport);
    const std::string payload(37, 'x');
    serde::MessagePacket packet(payload);
    packet.uuid = row.uuid;
    packet.flags = serde::EssentialFlags::IsReq;
    net::CoreRequestOptions options;
    options.sendRetryTimes = 0;
    auto request = net::WriteItem::createMessage(packet, options);
    request->uuid = row.uuid;
    const auto size = request->buf->length();
    ASSERT_FALSE(transport->send(net::WriteList(std::move(request))).has_value());
    transport->writable();
    ASSERT_EQ(observed->bytes, size);
    ASSERT_EQ(observed->flushes, 1u);
    EXPECT_EQ(transport->invalidated(), fail);
    EXPECT_EQ(net::Waiter::instance().contains(row.uuid), !fail);
    EXPECT_EQ(row.item.baton.ready(), fail);
    if (fail) EXPECT_EQ(row.item.status.code(), RPCCode::kTimeout);
  }
}

TEST_F(TestEcSendQueue, CleanupPublishesOutsideTheUuidShard) {
  using namespace std::chrono_literals;
  auto &waiter = net::Waiter::instance();
  BoundCleanupWaiter row(held_);
  std::promise<void> wake;
  auto probe = std::async(std::launch::async, [&, start = wake.get_future()] {
    if (start.wait_for(5s) != std::future_status::ready) return false;
    if (waiter.contains(row.uuid)) return false;
    waiter.timeout(row.uuid);  // A late completion has no owner.
    return true;
  });

  const auto caller = std::this_thread::get_id();
  bool inlineWake = false;
  bool unlocked = false;
  observeCleanup(row.item, [&] {
    inlineWake = std::this_thread::get_id() == caller;
    wake.set_value();
    // A direct contains() here would deadlock the old code. Give the other
    // thread a bounded window, then return from post() even on regression.
    unlocked = probe.wait_for(2s) == std::future_status::ready;
  });
  waiter.clearPendingRequestsOnTransportFailure(held_.get());
  if (!row.item.baton.ready()) {
    ADD_FAILURE() << "transport cleanup did not wake its waiter";
    waiter.sendFail(row.uuid);
    if (!row.item.baton.ready()) row.item.baton.post();
  }
  EXPECT_TRUE(inlineWake);
  EXPECT_TRUE(unlocked);
  EXPECT_TRUE(probe.get());
  EXPECT_EQ(row.item.status.code(), RPCCode::kTimeout);
}

TEST_F(TestEcSendQueue, CleanupDrainsEveryShardAndPreservesOtherTransports) {
  int fd[2];
  ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, fd), 0);
  FdWrapper peer(fd[1]);
  auto other = std::make_shared<HeldTransport>(fd[0], worker_);
  auto &waiter = net::Waiter::instance();
  // Match Waiter::kShardsSize and Shards::position(), not uuid % 256.
  constexpr size_t shards = 256;
  std::array<size_t, shards> targets{};
  std::array<BoundCleanupWaiter *, shards> keep{};
  std::deque<BoundCleanupWaiter> rows;
  size_t missing = shards;
  while (missing && rows.size() < shards * 256) {
    auto &row = rows.emplace_back(held_);
    const auto shard = robinhoodCombineHash(row.uuid) % shards;
    if (!keep[shard]) {
      ASSERT_TRUE(waiter.setTransport(row.uuid, other));
      keep[shard] = &row;
    } else if (++targets[shard] == 65) {
      --missing;
    }
  }
  ASSERT_EQ(missing, 0u) << "need more than one 64-entry batch in every shard";
  waiter.clearPendingRequestsOnTransportFailure(held_.get());
  for (auto &row : rows) {
    const bool retained = keep[robinhoodCombineHash(row.uuid) % shards] == &row;
    ASSERT_EQ(waiter.contains(row.uuid), retained) << row.uuid;
    ASSERT_EQ(row.item.baton.ready(), !retained) << row.uuid;
    if (!retained) {
      ASSERT_EQ(row.item.status.code(), RPCCode::kTimeout) << row.uuid;
    }
  }
  waiter.clearPendingRequestsOnTransportFailure(other.get());
  for (auto *row : keep) {
    ASSERT_FALSE(waiter.contains(row->uuid));
    ASSERT_TRUE(row->item.baton.ready());
    ASSERT_EQ(row->item.status.code(), RPCCode::kTimeout);
  }
}

TEST_F(TestEcSendQueue, CleanupAndTimerHaveOneWinner) {
  using namespace std::chrono_literals;
  auto &waiter = net::Waiter::instance();
  auto timerFirst = std::make_shared<BoundCleanupWaiter>(held_);
  BoundCleanupWaiter cleanupFirst(held_);
  struct Gate {
    std::promise<void> entered;
    std::promise<void> release;
    std::promise<bool> finished;
  };
  auto gate = std::make_shared<Gate>();
  auto entered = gate->entered.get_future();
  auto finished = gate->finished.get_future();
  observeCleanup(timerFirst->item, [gate, timerFirst] {
    auto release = gate->release.get_future();
    gate->entered.set_value();
    gate->finished.set_value(release.wait_for(3s) == std::future_status::ready &&
                             timerFirst->item.status.code() == RPCCode::kTimeout);
  });
  waiter.schedule(timerFirst->uuid, 0ms);
  const bool started = entered.wait_for(3s) == std::future_status::ready;
  if (started) {
    // The single real timer thread has detached the first UUID and is still
    // in its post(). A second timer is already due while cleanup runs.
    waiter.schedule(cleanupFirst.uuid, 0ms);
    waiter.clearPendingRequestsOnTransportFailure(held_.get());
    EXPECT_FALSE(waiter.contains(timerFirst->uuid));
    EXPECT_FALSE(waiter.contains(cleanupFirst.uuid));
    EXPECT_TRUE(cleanupFirst.item.baton.ready());
    EXPECT_EQ(finished.wait_for(0s), std::future_status::timeout);
    waiter.sendFail(cleanupFirst.uuid);  // No effect after cleanup wins.
  }
  gate->release.set_value();
  if (!started) waiter.sendFail(timerFirst->uuid);
  ASSERT_TRUE(started);
  ASSERT_EQ(finished.wait_for(3s), std::future_status::ready);
  EXPECT_TRUE(finished.get());
  waiter.sendFail(timerFirst->uuid);
  waiter.timeout(cleanupFirst.uuid);
  EXPECT_EQ(timerFirst->item.status.code(), RPCCode::kTimeout);
  EXPECT_EQ(cleanupFirst.item.status.code(), RPCCode::kTimeout);
}

}  // namespace
}  // namespace hf3fs::storage
