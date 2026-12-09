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

}  // namespace hf3fs::client::ec
