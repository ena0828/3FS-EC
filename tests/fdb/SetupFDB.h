#pragma once

#include <charconv>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <gtest/gtest.h>
#include <memory>
#include <mutex>
#include <string_view>
#include <thread>

#include "fdb/FDB.h"
#include "fdb/FDBConfig.h"
#include "fdb/FDBContext.h"
#include "tests/GtestHelpers.h"

namespace hf3fs::testing {
using namespace hf3fs::kv;

class SetupFDB : public ::testing::Test {
 public:
  static void SetUpTestSuite() {
    unsigned ms = 0;
    if (const auto *value = std::getenv("HF3FS_TEST_FDB_DRAIN_MS")) {
      const auto *last = value + std::string_view(value).size();
      const auto [end, error] = std::from_chars(value, last, ms);
      ASSERT_TRUE(error == std::errc{} && end == last && ms <= 60000)
          << "HF3FS_TEST_FDB_DRAIN_MS must be in [0, 60000]";
    }
    static std::once_flag flag;
    std::call_once(flag, [ms] {
      ::testing::UnitTest::GetInstance()->listeners().Append(new Network(std::chrono::milliseconds(ms)));
    });
  }

 private:
  // FDB can start its network only once. Keep it across suites and repeats,
  // but stop and join before exit handlers destroy the client's trace state.
  class Network final : public ::testing::EmptyTestEventListener {
   public:
    explicit Network(std::chrono::milliseconds drain)
        : drain_(drain) {}

    void OnTestProgramEnd(const ::testing::UnitTest &) override {
      if (drain_.count() > 0) {
        // Closing the last database can leave asynchronous work in libfdb_c.
        // For diagnostics allow a bounded grace period with the network live.
        // This is not a completion signal. The exit leak check still applies.
        std::fprintf(stderr, "FDB test network drain: %lld ms\n", static_cast<long long>(drain_.count()));
        std::this_thread::sleep_for(drain_);
      }
      context_.reset();
    }

   private:
    const std::chrono::milliseconds drain_;
    std::shared_ptr<fdb::FDBContext> context_ = fdb::FDBContext::create({});
  };
};

}  // namespace hf3fs::testing
