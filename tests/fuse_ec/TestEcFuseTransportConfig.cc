#include <gtest/gtest.h>
#include <string>
#include <string_view>

#include "fuse/FuseConfig.h"
#include "tests/GtestHelpers.h"

namespace hf3fs::fuse {
TEST(TestEcFuseTransportConfig, ExplicitPolicyCannotChangeDuringAMount) {
  FuseConfig config;
  EXPECT_EQ(config.ec_storage_transport(), "tcp");
  EXPECT_FALSE(config.ec_read_quorum_first());
  ASSERT_OK(config.atomicallyUpdate(std::string_view{"ec_read_quorum_first = true"}, false));
  EXPECT_TRUE(config.ec_read_quorum_first());
  EXPECT_FALSE(config.atomicallyUpdate(std::string_view{"ec_read_quorum_first = false"}, true));
  EXPECT_TRUE(config.ec_read_quorum_first());
  ASSERT_OK(config.atomicallyUpdate(std::string_view{"ec_read_quorum_first = true"}, true));
  ASSERT_OK(config.atomicallyUpdate(std::string_view{"ec_storage_transport = 'rdma'"}, false));
  EXPECT_EQ(config.ec_storage_transport(), "rdma");
  for (const auto value : {"auto", "RDMA", "", "tcp,rdma"}) {
    const auto text = std::string("ec_storage_transport = '") + value + "'";
    EXPECT_FALSE(config.atomicallyUpdate(std::string_view{text}, false));
    EXPECT_EQ(config.ec_storage_transport(), "rdma");
  }
  EXPECT_FALSE(config.atomicallyUpdate(std::string_view{"ec_storage_transport = 'tcp'"}, true));
  EXPECT_EQ(config.ec_storage_transport(), "rdma");
  ASSERT_OK(config.atomicallyUpdate(std::string_view{"ec_storage_transport = 'rdma'"}, true));
  ASSERT_OK(config.atomicallyUpdate(std::string_view{"ec_storage_transport = 'tcp'"}, false));
  EXPECT_EQ(config.ec_storage_transport(), "tcp");
}

TEST(TestEcFuseTransportConfig, EcReadAndWaitPoliciesHaveSeparateFixedLimits) {
  FuseConfig config;
  EXPECT_FALSE(config.ec_recover_read_blocks());
  EXPECT_FALSE(config.ec_verified_padding());
  EXPECT_FALSE(config.ec_rmw_completion_wait());
  EXPECT_EQ(config.ec_file_read_window(), 1u);
  EXPECT_EQ(config.ec_usrbio_read_batch(), 1u);
  EXPECT_FALSE(config.ec_usrbio_merge_overlaps());
  EXPECT_FALSE(config.ec_usrbio_merge_block_gaps());
  EXPECT_FALSE(config.ec_usrbio_merge_covered());
  auto set = [&](std::string_view text, bool hot = false) { return config.atomicallyUpdate(text, hot); };
  EXPECT_FALSE(config.ec_read().range_read());
  ASSERT_OK(set("[ec_read]\nrange_read = true"));
  EXPECT_FALSE(set("[ec_read]\nrange_read = false", true));
  EXPECT_TRUE(config.ec_read().range_read());
  EXPECT_FALSE(config.ec_read().enable());
  EXPECT_FALSE(config.ec_recover_read_blocks());
  ASSERT_OK(set("ec_usrbio_merge_overlaps = true"));
  EXPECT_FALSE(set("ec_usrbio_merge_overlaps = false", true));
  EXPECT_TRUE(config.ec_usrbio_merge_overlaps());
  EXPECT_FALSE(config.ec_usrbio_merge_block_gaps());
  ASSERT_OK(set("ec_usrbio_merge_block_gaps = true"));
  EXPECT_FALSE(set("ec_usrbio_merge_block_gaps = false", true));
  EXPECT_TRUE(config.ec_usrbio_merge_block_gaps());
  EXPECT_FALSE(config.ec_usrbio_merge_covered());
  ASSERT_OK(set("ec_usrbio_merge_covered = true"));
  EXPECT_FALSE(set("ec_usrbio_merge_covered = false", true));
  EXPECT_TRUE(config.ec_usrbio_merge_covered());
  EXPECT_FALSE(config.ec_usrbio_merge_read_groups());
  ASSERT_OK(set("ec_usrbio_merge_read_groups = true"));
  EXPECT_FALSE(set("ec_usrbio_merge_read_groups = false", true));
  EXPECT_TRUE(config.ec_usrbio_merge_read_groups());
  EXPECT_FALSE(config.ec_usrbio_batch_prefix_reads());
  ASSERT_OK(set("ec_usrbio_batch_prefix_reads = true"));
  EXPECT_FALSE(set("ec_usrbio_batch_prefix_reads = false", true));
  EXPECT_TRUE(config.ec_usrbio_batch_prefix_reads());
  ASSERT_OK(set("ec_recover_read_blocks = true"));
  ASSERT_OK(set("ec_verified_padding = true"));
  EXPECT_TRUE(config.ec_verified_padding());
  EXPECT_TRUE(config.ec_recover_read_blocks());
  EXPECT_FALSE(config.ec_read_quorum_first());
  EXPECT_FALSE(config.ec_rmw_completion_wait());
  EXPECT_EQ(config.ec_file_read_window(), 1u);
  EXPECT_FALSE(set("ec_recover_read_blocks = false", true));
  EXPECT_FALSE(set("ec_verified_padding = false", true));
  EXPECT_TRUE(config.ec_verified_padding());
  EXPECT_TRUE(config.ec_recover_read_blocks());
  ASSERT_OK(set("ec_rmw_completion_wait = true"));
  EXPECT_FALSE(set("ec_rmw_completion_wait = false", true));
  EXPECT_TRUE(config.ec_rmw_completion_wait());
  for (std::string name : {"ec_file_read_window", "ec_usrbio_read_batch"}) {
    EXPECT_FALSE(set(name + " = 0"));
    EXPECT_FALSE(set(name + " = 17"));
    ASSERT_OK(set(name + " = 16"));
    EXPECT_FALSE(set(name + " = 4", true));
    ASSERT_OK(set(name + " = 16", true));
  }
  EXPECT_EQ(config.ec_file_read_window(), 16u);
  EXPECT_EQ(config.ec_usrbio_read_batch(), 16u);
}
}  // namespace hf3fs::fuse
