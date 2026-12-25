#include <cstring>
#include <fmt/format.h>
#include <folly/executors/CPUThreadPoolExecutor.h>
#include <folly/experimental/coro/BlockingWait.h>
#include <gtest/gtest.h>
#include <memory>
#include <vector>

#include "client/kvcache/KvCacheBlobMeta.h"
#include "client/kvcache/KvCacheClient.h"
#include "client/kvcache/KvRepairScheduler.h"
#include "client/storage/StorageClient.h"
#include "common/net/ib/RDMABuf.h"
#include "tests/GtestHelpers.h"
#include "tests/lib/Cluster.h"

namespace hf3fs::testing {
namespace {

using namespace hf3fs::kvcache;

TEST(KvRepairSchedulerUnitTest, QuadraticRecompCostAndHazardOrdering) {
  PrefixHealthIndex idx(4096, 1024);
  const std::string tbl = "t";
  const uint64_t t0 = 100000;

  // Build a prefix tree of depth 0..10 with high fan-out at root (depth 0).
  KvCacheBlobMeta rootMeta;
  rootMeta.length = 1280 * 1024;
  rootMeta.root = "sys0";
  rootMeta.depth = 0;
  rootMeta.accessCount = 20;
  idx.recordAccess(tbl, KvBlobKey("sys0", "sys0", 0), rootMeta, flat::ChainId(1), t0, false);

  for (int child = 0; child < 16; child++) {
    KvCacheBlobMeta m1;
    m1.length = 1280 * 1024;
    m1.root = "sys0";
    m1.depth = 1;
    m1.parentKey = "sys0";
    m1.accessCount = 2;
    idx.recordAccess(tbl, KvBlobKey(fmt::format("c1_{}", child), "sys0", 1), m1, flat::ChainId(1), t0 + 10, false);
  }
  KvCacheBlobMeta deepMeta;
  deepMeta.length = 1280 * 1024;
  deepMeta.root = "sys0";
  deepMeta.depth = 10;
  deepMeta.parentKey = "c1_0";
  deepMeta.accessCount = 1;
  idx.recordAccess(tbl, KvBlobKey("deep10", "sys0", 10), deepMeta, flat::ChainId(1), t0 + 20, false);

  auto w = KvRepairWeights::balanced();
  // Root (depth=0, fanOut=16, maxRootDepth=10) MUST outscore deep leaf (depth=10, fanOut=0).
  auto dRoot = idx.evaluate(tbl, KvBlobKey("sys0", "sys0", 0), rootMeta, 1, 2, 131072, t0 + 50, 0.8, w);
  auto dDeepF1 = idx.evaluate(tbl, KvBlobKey("deep10", "sys0", 10), deepMeta, 1, 2, 131072, t0 + 50, 0.8, w);
  auto dDeepF2 = idx.evaluate(tbl, KvBlobKey("deep10", "sys0", 10), deepMeta, 2, 2, 262144, t0 + 50, 0.8, w);

  EXPECT_TRUE(dRoot.admit);
  EXPECT_EQ(dRoot.observedFanOut, 16u);
  EXPECT_EQ(dRoot.maxRootDepth, 10u);
  EXPECT_GT(dRoot.recompCost, dDeepF1.recompCost * 10.0);
  EXPECT_GT(dRoot.score, dDeepF1.score);

  // Single-use deep leaf with f=1 < m=2 under busy queue (util=0.8) MUST be cold-gated!
  EXPECT_FALSE(dDeepF1.admit);
  EXPECT_TRUE(dDeepF1.gatedColdSingleUse);

  // Same deep leaf at f=2 == m=2 (ZERO fault margin!) MUST bypass cold gate as emergency!
  EXPECT_TRUE(dDeepF2.admit);
  EXPECT_TRUE(dDeepF2.isEmergency);
  EXPECT_GT(dDeepF2.hazard, 10.0);

  // Shallow ancestor cascade from deep10 -> c1_0 -> sys0 must find root sys0!
  auto ancestors = idx.collectShallowAncestors(tbl, KvBlobKey("deep10", "sys0", 10), 2, 2);
  ASSERT_FALSE(ancestors.empty());
  bool foundRoot = false;
  for (const auto &a : ancestors) {
    if (a.key.key == "sys0") {
      foundRoot = true;
      EXPECT_EQ(a.observedFanOut, 16u);
    }
  }
  EXPECT_TRUE(foundRoot);
}

TEST(KvRepairSchedulerUnitTest, HighReuseRootProtectsDeepBlocksLikeQwenCoder) {
  PrefixHealthIndex idx(4096, 1024);
  const std::string tbl = "coder";
  const uint64_t t0 = 50000;

  // Simulate Qwen-Coder: repeated accesses under same root -> rootReuseRatio > 0.5
  for (int i = 0; i < 10; i++) {
    KvCacheBlobMeta m;
    m.length = 512 * 1024;
    m.root = "repo_ctx";
    m.depth = 5;
    m.accessCount = 3;
    idx.recordAccess(tbl, KvBlobKey("repo_d5", "repo_ctx", 5), m, flat::ChainId(1), t0 + i * 100, false);
  }
  KvCacheBlobMeta newDeep;
  newDeep.length = 512 * 1024;
  newDeep.root = "repo_ctx";
  newDeep.depth = 6;
  newDeep.accessCount = 1;
  idx.recordAccess(tbl, KvBlobKey("repo_d6_new", "repo_ctx", 6), newDeep, flat::ChainId(1), t0 + 1200, false);

  auto w = KvRepairWeights::balanced();
  auto dec = idx.evaluate(tbl, KvBlobKey("repo_d6_new", "repo_ctx", 6), newDeep, 1, 2, 131072, t0 + 1300, 0.9, w);
  EXPECT_TRUE(dec.admit) << "High-reuse root must protect newly created deep blocks from aggressive cold gating";
  EXPECT_GE(dec.rootReuseRatio, w.highReuseRootThreshold);
}

class KvRepairSchedulerClusterTest : public ::testing::Test {
 protected:
  static void SetUpTestSuite() {
    clusterCfg_.set_num_storage_servers(6);
    clusterCfg_.set_num_disks_per_server(1);
    clusterCfg_.set_disable_meta(true);
    cluster_ = std::make_unique<Cluster>(clusterCfg_);
    ASSERT_OK(cluster_->start());
    ASSERT_TRUE(cluster_->waitStorageNodeStatus(cluster_->nodeIds()));

    crTableId_ = flat::ChainTableId(1);
    ecTableId_ = flat::ChainTableId(2);
    ASSERT_OK(cluster_->createTargetsAndChainTable(crTableId_, 2, 2, {0, 2}));
    ASSERT_OK(cluster_->createTargetsAndChainTable(ecTableId_, 1, 1, {0, 6}));
    ASSERT_TRUE(cluster_->waitStorageTargetStatus(cluster_->targetIds()));
    ASSERT_OK(cluster_->createCrEcMapping(crTableId_, ecTableId_, 2, 4, 2));
    fsClient_ = cluster_->createFsClient();
    ASSERT_TRUE(fsClient_);
  }

  static void TearDownTestSuite() {
    if (fsClient_) fsClient_->stop();
    fsClient_.reset();
    if (cluster_) cluster_->stop();
    cluster_.reset();
  }

  static ClusterConfig clusterCfg_;
  static std::unique_ptr<Cluster> cluster_;
  static flat::ChainTableId crTableId_;
  static flat::ChainTableId ecTableId_;
  static std::shared_ptr<client::fs::Client> fsClient_;
};

ClusterConfig KvRepairSchedulerClusterTest::clusterCfg_;
std::unique_ptr<Cluster> KvRepairSchedulerClusterTest::cluster_;
flat::ChainTableId KvRepairSchedulerClusterTest::crTableId_;
flat::ChainTableId KvRepairSchedulerClusterTest::ecTableId_;
std::shared_ptr<client::fs::Client> KvRepairSchedulerClusterTest::fsClient_;

TEST_F(KvRepairSchedulerClusterTest, ColdSingleUseLeafGatedWhileRootAndEmergencyRepaired) {
  KvCacheClientConfig kvCfg;
  kvCfg.set_direct_write_ec_threshold(Size(64_KB));
  kvCfg.set_enable_reconstruct_on_read(1.0);
  kvCfg.set_enable_kv_repair_scheduler(true);
  kvCfg.set_kv_repair_cold_gate_enabled(true);
  kvCfg.set_kv_repair_cold_max_access_count(1u);
  kvCfg.set_kv_repair_cold_min_depth(2u);
  kvCfg.set_overwrite_existing_after(0_s);
  kvCfg.set_overwrite_in_progress_after(0_s);

  KvTableConfig tc;
  tc.set_name("comp_b_tbl");
  tc.set_chains_per_tree(2);
  tc.set_cr_chain_table_id(crTableId_);
  tc.set_cr_chain_table_version(flat::ChainTableVersion(1));
  tc.set_enable_checksum_on_read(true);
  tc.set_enable_reconstruct_on_read(std::optional<double>(1.0));
  ASSERT_TRUE(kvCfg.set_table_configs({tc}));

  storage::client::StorageClient::Config scCfg;
  scCfg.retry().set_init_wait_time(500_ms);
  scCfg.retry().set_max_wait_time(1_s);
  KvCacheClient cli(kvCfg, scCfg, *fsClient_->mgmtd_client());
  ASSERT_OK(cli.start(folly::getGlobalCPUExecutor()));
  auto rawSc = fsClient_->storage_client();
  ASSERT_TRUE(rawSc);
  flat::UserInfo rootUser{flat::Uid(0), flat::Gid(0), {}, kFDBToken};

  const uint64_t dataLen = 256 * 1024;
  const uint32_t fragLen = static_cast<uint32_t>(dataLen / 4);
  std::vector<uint8_t> wbuf(fragLen * 6, 0x3A), rbuf(fragLen * 6, 0);
  auto wRdma = net::RDMABuf::createFromUserBuffer(wbuf.data(), wbuf.size());
  auto rRdma = net::RDMABuf::createFromUserBuffer(rbuf.data(), rbuf.size());

  // 1. Write root (depth=0) and cold deep leaf (depth=2, parent at depth=1 to satisfy parentKey.depth == depth-1).
  KvBlobKey rootKey("tree-root", "tree-root", 0);
  KvBlobKey midKey("tree-mid-d1", "tree-root", 1);
  KvBlobKey leafKey("tree-leaf-d2", "tree-root", 2);
  KvBlobUpdate uRoot(rootKey, wRdma, dataLen);
  KvBlobUpdate uMid(midKey, wRdma, dataLen);
  uMid.parentKey = rootKey;
  KvBlobUpdate uLeaf(leafKey, wRdma, dataLen);
  uLeaf.parentKey = midKey;
  {
    auto w1 = folly::coro::blockingWait(cli.write("comp_b_tbl", {&uRoot, 1}));
    ASSERT_OK(w1[0]);
    auto wMid = folly::coro::blockingWait(cli.write("comp_b_tbl", {&uMid, 1}));
    ASSERT_OK(wMid[0]);
    auto w2 = folly::coro::blockingWait(cli.write("comp_b_tbl", {&uLeaf, 1}));
    ASSERT_OK(w2[0]);
  }

  auto inspRoot = folly::coro::blockingWait(cli.inspect("comp_b_tbl", rootKey, true));
  auto inspLeaf = folly::coro::blockingWait(cli.inspect("comp_b_tbl", leafKey, true));
  ASSERT_OK(inspRoot);
  ASSERT_OK(inspLeaf);

  // 2. Delete 1 shard of leafKey (f=1 < m=2): first read must decode OK AND gate (skip) repair!
  auto blobLeafId = blobKeyToChunkId(makePhysicalKey("comp_b_tbl", leafKey.key));
  auto fragLeafChunk = getKvChunkId(blobLeafId, KvECFragmentChunk);
  auto rmLeaf1 = rawSc->createRemoveOp(inspLeaf->ecFragments[0].chainId,
                                       fragLeafChunk,
                                       fragLeafChunk.rangeEndForCurrentChunk(),
                                       1);
  ASSERT_OK(folly::coro::blockingWait(rawSc->removeChunks({&rmLeaf1, 1}, rootUser)));

  KvBlobReadReq rLeaf1(leafKey, rRdma);
  auto rrLeaf1 = folly::coro::blockingWait(cli.read("comp_b_tbl", {&rLeaf1, 1}, false));
  ASSERT_OK(rrLeaf1[0]);
  ASSERT_EQ(std::memcmp(rbuf.data(), wbuf.data(), dataLen), 0);
  EXPECT_GE(cli.getKvSchedulerStats().gatedColdSingleUse, 1u);

  auto inspLeafAfterGate = folly::coro::blockingWait(cli.inspect("comp_b_tbl", leafKey, true));
  ASSERT_OK(inspLeafAfterGate);
  EXPECT_FALSE(inspLeafAfterGate->ecFragments[0].exists) << "Cold single-use leaf f=1 repair should be gated";

  // 3. Delete 1 shard of rootKey (depth=0, fanOut>=1): read MUST repair rootKey immediately!
  auto blobRootId = blobKeyToChunkId(makePhysicalKey("comp_b_tbl", rootKey.key));
  auto fragRootChunk = getKvChunkId(blobRootId, KvECFragmentChunk);
  auto rmRoot1 = rawSc->createRemoveOp(inspRoot->ecFragments[0].chainId,
                                       fragRootChunk,
                                       fragRootChunk.rangeEndForCurrentChunk(),
                                       1);
  ASSERT_OK(folly::coro::blockingWait(rawSc->removeChunks({&rmRoot1, 1}, rootUser)));

  KvBlobReadReq rRoot(rootKey, rRdma);
  {
    auto rr = folly::coro::blockingWait(cli.read("comp_b_tbl", {&rRoot, 1}, false));
    ASSERT_OK(rr[0]);
  }
  auto inspRootAfter = folly::coro::blockingWait(cli.inspect("comp_b_tbl", rootKey, true));
  ASSERT_OK(inspRootAfter);
  EXPECT_TRUE(inspRootAfter->ecFragments[0].exists) << "Depth-0 root MUST be repaired";

  // 4. Delete a SECOND shard of a brand-new cold leaf (f=2 == m=2): emergency MUST bypass cold gate and repair BOTH!
  KvBlobKey emKey("tree-leaf-em", "tree-root", 3);
  KvBlobUpdate uEm(emKey, wRdma, dataLen);
  uEm.parentKey = leafKey;
  {
    auto wEm = folly::coro::blockingWait(cli.write("comp_b_tbl", {&uEm, 1}));
    ASSERT_OK(wEm[0]);
  }
  auto inspEm = folly::coro::blockingWait(cli.inspect("comp_b_tbl", emKey, true));
  ASSERT_OK(inspEm);
  auto blobEmId = blobKeyToChunkId(makePhysicalKey("comp_b_tbl", emKey.key));
  auto fragEmChunk = getKvChunkId(blobEmId, KvECFragmentChunk);
  std::vector<storage::client::RemoveChunksOp> rmEmOps;
  rmEmOps.push_back(
      rawSc->createRemoveOp(inspEm->ecFragments[0].chainId, fragEmChunk, fragEmChunk.rangeEndForCurrentChunk(), 1));
  rmEmOps.push_back(
      rawSc->createRemoveOp(inspEm->ecFragments[1].chainId, fragEmChunk, fragEmChunk.rangeEndForCurrentChunk(), 1));
  ASSERT_OK(folly::coro::blockingWait(rawSc->removeChunks(rmEmOps, rootUser)));

  KvBlobReadReq rEm(emKey, rRdma);
  {
    auto rrEm = folly::coro::blockingWait(cli.read("comp_b_tbl", {&rEm, 1}, false));
    ASSERT_OK(rrEm[0]);
  }
  EXPECT_GE(cli.getKvSchedulerStats().emergencyAdmitted, 1u);
  auto inspEmAfter = folly::coro::blockingWait(cli.inspect("comp_b_tbl", emKey, true));
  ASSERT_OK(inspEmAfter);
  EXPECT_TRUE(inspEmAfter->ecFragments[0].exists) << "Emergency f=m shard 0 MUST be healed";
  EXPECT_TRUE(inspEmAfter->ecFragments[1].exists) << "Emergency f=m shard 1 MUST be healed";

  cli.stop();
}

}  // namespace
}  // namespace hf3fs::testing
