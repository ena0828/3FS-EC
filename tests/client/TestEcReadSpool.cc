#include <folly/experimental/TestUtil.h>

#include "client/ec/EcReadSpool.h"
#include "tests/GtestHelpers.h"

namespace hf3fs::client::ec {

TEST(TestEcReadSpool, ReopensNamespaceWithMaximumEscapedCluster) {
  folly::test::TemporaryDirectory temp;
  const auto dir = std::filesystem::path(temp.path().string()) / "spool";
  const std::string cluster(1024, '\1');
  auto created = EcReadSpool::create(dir, cluster, {});
  ASSERT_OK(created);
  const auto namespaceId = (*created)->clientNamespace();
  EXPECT_GT(std::filesystem::file_size(dir / "namespace.json"), 4096u);
  created->reset();

  auto reopened = EcReadSpool::open(dir, cluster, {});
  ASSERT_OK(reopened);
  EXPECT_EQ((*reopened)->clientNamespace(), namespaceId);
  EXPECT_EQ((*reopened)->cluster(), cluster);
}

TEST(TestEcReadSpool, ClusterLimitCountsUtf8Bytes) {
  folly::test::TemporaryDirectory temp;
  const auto dir = std::filesystem::path(temp.path().string()) / "spool";
  std::string cluster;
  for (unsigned i = 0; i != 256; ++i) cluster += "\xf0\x90\x80\x80";
  ASSERT_EQ(cluster.size(), 1024u);
  ASSERT_ERROR(EcReadSpool::create(dir, cluster + "x", {}), StatusCode::kInvalidArg);
  ASSERT_OK(EcReadSpool::create(dir, cluster, {}));
  ASSERT_OK(EcReadSpool::open(dir, cluster, {}));
}

}  // namespace hf3fs::client::ec
