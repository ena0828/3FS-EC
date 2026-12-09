#pragma once

#include <fstream>

#include "client/ec/EcTreeRepairJournal.h"
#include "tests/GtestHelpers.h"

namespace hf3fs::test {
// Recreate the files a v1 writer left after repeated observations. The new
// append() deliberately cannot produce this history. Use a private test run.
inline void fillLegacyRepairJournal(const std::filesystem::path &path, client::ec::EcTreeRepairState state) {
  for (uint64_t n = 0; n != 4096; ++n) {
    state.sequence = n;
    const auto name = path / fmt::format("state-{:020}.data", n);
    ASSERT_FALSE(std::filesystem::exists(name));
    const std::string bytes = std::string("ECTREEREPAIRSTATE1\n") + serde::serialize(state);
    std::ofstream output(name, std::ios::binary);
    output.write(bytes.data(), bytes.size());
    output.close();
    ASSERT_TRUE(output);
    std::filesystem::permissions(name, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);
  }
}
}  // namespace hf3fs::test
