#include "storage/ec_scope/EcScopeLoadBudget.h"
#include "tests/GtestHelpers.h"

namespace hf3fs::storage {
namespace {
using namespace std::chrono_literals;
TEST(TestEcReceiverScopeLoadBudget, WaitingUsesTheSmallerLocalDurationAndNeverRenewsTheBudget) {
  const auto start = EcScopeLoadBudget::Clock::time_point{};
  const EcScopeLoadBudget budget{250, start, std::nullopt};
  ASSERT_RESULT_EQ(250u, budget.remainingReceiver(start, 1000000));
  ASSERT_RESULT_EQ(150u, budget.remainingReceiver(start + 100ms, 1000000));
  ASSERT_RESULT_EQ(4u, budget.remainingReceiver(start + 100ms, 4999));
  ASSERT_RESULT_EQ(0u, budget.remainingReceiver(start + 250ms, 1000000));
  ASSERT_RESULT_EQ(0u, budget.remainingReceiver(start, 0));
  ASSERT_RESULT_EQ(0u, budget.remainingReceiver(start, 999));
}
TEST(TestEcReceiverScopeLoadBudget, InvalidConfigurationAndRequestDeadlineRemainIndependent) {
  const auto start = EcScopeLoadBudget::Clock::time_point{};
  EcScopeLoadBudget budget{1001, start, start + 25ms};
  ASSERT_ERROR(budget.remainingReceiver(start, 1000000), StatusCode::kInvalidConfig);
  budget.milliseconds = 250;
  ASSERT_RESULT_EQ(25u, budget.remainingReceiver(start, 1000000));
  ASSERT_ERROR(budget.remainingReceiver(start + 25ms, 1000000), StorageClientCode::kTimeout);
  budget.milliseconds = 0;
  ASSERT_RESULT_EQ(0u, budget.remainingReceiver(start, 1000000));
  ASSERT_ERROR(budget.remainingReceiver(start + 25ms, 1000000), StorageClientCode::kTimeout);
}
}  // namespace
}  // namespace hf3fs::storage
