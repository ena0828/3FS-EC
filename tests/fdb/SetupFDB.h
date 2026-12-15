#pragma once

#include <charconv>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <gtest/gtest.h>
#include <memory>
#include <mutex>
#include <stdexcept>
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
    static std::once_flag flag;
    std::call_once(flag, [] {
      ::testing::UnitTest::GetInstance()->listeners().Append(new Network);
    });
  }

 private:
  // FDB can start its network only once. Keep it across suites and repeats,
  // but stop and join before exit handlers destroy the client's trace state.
  class Network final : public ::testing::EmptyTestEventListener {
   public:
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
    static std::chrono::milliseconds drainTime() {
      const auto *value = std::getenv("HF3FS_TEST_FDB_DRAIN_MS");
      if (!value) return {};
      const std::string_view text(value);
      unsigned ms = 0;
      const auto [end, error] = std::from_chars(value, value + text.size(), ms);
      if (error != std::errc{} || end != value + text.size() || ms > 60000) {
        throw std::invalid_argument("HF3FS_TEST_FDB_DRAIN_MS must be in [0, 60000]");
      }
      return std::chrono::milliseconds(ms);
    }

    const std::chrono::milliseconds drain_ = drainTime();
    std::shared_ptr<fdb::FDBContext> context_ = fdb::FDBContext::create({});
  };
};

}  // namespace hf3fs::testing
