#include <cstring>
#include <folly/executors/CPUThreadPoolExecutor.h>
#include <folly/experimental/coro/BlockingWait.h>
#include <gtest/gtest.h>
#include <memory>
#include <vector>

#include "client/kvcache/KvCacheBlobMeta.h"
#include "client/kvcache/KvCacheClient.h"
#include "client/storage/StorageClient.h"
#include "common/net/ib/RDMABuf.h"
#include "tests/GtestHelpers.h"
#include "tests/lib/Cluster.h"

namespace hf3fs::testing {
namespace {

using namespace hf3fs::kvcache;
using namespace hf3fs::storage::client::blob;

class AegisKvFullIntegrationTest : public ::testing::Test {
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

ClusterConfig AegisKvFullIntegrationTest::clusterCfg_;
std::unique_ptr<Cluster> AegisKvFullIntegrationTest::cluster_;
flat::ChainTableId AegisKvFullIntegrationTest::crTableId_;
flat::ChainTableId AegisKvFullIntegrationTest::ecTableId_;
std::shared_ptr<client::fs::Client> AegisKvFullIntegrationTest::fsClient_;

TEST_F(AegisKvFullIntegrationTest, FullSynergyAsyncPriorityAgentAndPipelinedHeal) {
  KvCacheClientConfig kvCfg;
  kvCfg.set_direct_write_ec_threshold(Size(64_KB));
  kvCfg.set_enable_reconstruct_on_read(1.0);
  kvCfg.set_enable_selective_parity_skip(true);
  kvCfg.set_enable_async_reconstruct_on_read(true);
  kvCfg.set_enable_kv_repair_scheduler(true);
  kvCfg.set_kv_repair_cold_gate_enabled(true);
  kvCfg.set_kv_repair_cold_bypass_queue_util(0.0);  // strict cold gating even on empty queue
  kvCfg.set_enable_repair_agent(true);
  kvCfg.set_agent_target_slo_p99_us(50000.0);
  kvCfg.set_agent_epoch_interval_ms(10u);
  kvCfg.set_overwrite_existing_after(0_s);
  kvCfg.set_overwrite_in_progress_after(0_s);

  KvTableConfig tc;
  tc.set_name("aegis_full");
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
  flat::UserInfo rootUser{flat::Uid(0), flat::Gid(0), {}, kFDBToken};

  const uint64_t dataLen = 256 * 1024;
  const uint32_t fragLen = static_cast<uint32_t>(dataLen / 4);
  std::vector<uint8_t> wbuf(fragLen * 6), rbuf(fragLen * 6, 0);
  for (size_t i = 0; i < dataLen; i++) wbuf[i] = static_cast<uint8_t>((i * 37 + 19) & 0xFF);
  auto wRdma = net::RDMABuf::createFromUserBuffer(wbuf.data(), wbuf.size());
  auto rRdma = net::RDMABuf::createFromUserBuffer(rbuf.data(), rbuf.size());

  // 1. Write root (depth=0), mid (depth=1), and cold leaf (depth=2, parent=mid); delete 1 fragment on root & leaf.
  KvBlobKey rootKey("full-root", "full-root", 0);
  KvBlobKey midKey("full-mid", "full-root", 1);
  KvBlobKey leafKey("full-leaf", "full-root", 2);
  KvBlobUpdate uRoot(rootKey, wRdma, dataLen);
  KvBlobUpdate uMid(midKey, wRdma, dataLen);
  uMid.parentKey = rootKey;
  KvBlobUpdate uLeaf(leafKey, wRdma, dataLen);
  uLeaf.parentKey = midKey;
  {
    auto w1 = folly::coro::blockingWait(cli.write("aegis_full", {&uRoot, 1}));
    ASSERT_OK(w1[0]);
    auto wMid = folly::coro::blockingWait(cli.write("aegis_full", {&uMid, 1}));
    ASSERT_OK(wMid[0]);
    auto w2 = folly::coro::blockingWait(cli.write("aegis_full", {&uLeaf, 1}));
    ASSERT_OK(w2[0]);
  }

  auto inspRoot = folly::coro::blockingWait(cli.inspect("aegis_full", rootKey, true));
  auto inspLeaf = folly::coro::blockingWait(cli.inspect("aegis_full", leafKey, true));
  ASSERT_OK(inspRoot);
  ASSERT_OK(inspLeaf);

  auto rootChunk = getKvChunkId(blobKeyToChunkId(makePhysicalKey("aegis_full", rootKey.key)), KvECFragmentChunk);
  auto leafChunk = getKvChunkId(blobKeyToChunkId(makePhysicalKey("aegis_full", leafKey.key)), KvECFragmentChunk);
  std::vector<storage::client::RemoveChunksOp> rms;
  rms.push_back(
      rawSc->createRemoveOp(inspRoot->ecFragments[0].chainId, rootChunk, rootChunk.rangeEndForCurrentChunk(), 1));
  rms.push_back(
      rawSc->createRemoveOp(inspLeaf->ecFragments[0].chainId, leafChunk, leafChunk.rangeEndForCurrentChunk(), 1));
  ASSERT_OK(folly::coro::blockingWait(rawSc->removeChunks(rms, rootUser)));

  // 2. Read both: leaf is cold-gated (f=1), root is async-repaired with parity-skip!
  KvBlobReadReq rqLeaf(leafKey, rRdma);
  {
    auto rr = folly::coro::blockingWait(cli.read("aegis_full", {&rqLeaf, 1}, false));
    ASSERT_OK(rr[0]);
  }
  ASSERT_EQ(std::memcmp(rbuf.data(), wbuf.data(), dataLen), 0);

  std::memset(rbuf.data(), 0, dataLen);
  KvBlobReadReq rqRoot(rootKey, rRdma);
  {
    auto rr = folly::coro::blockingWait(cli.read("aegis_full", {&rqRoot, 1}, false));
    ASSERT_OK(rr[0]);
  }
  ASSERT_EQ(std::memcmp(rbuf.data(), wbuf.data(), dataLen), 0);
  ASSERT_TRUE(cli.flushAsyncRepairs(15_s));

  EXPECT_GE(cli.getKvSchedulerStats().gatedColdSingleUse, 1u);
  EXPECT_GE(cli.getAsyncRepairStats().completed, 1u);
  EXPECT_GE(cli.getAsyncRepairStats().parityEncodeSkipped, 1u);

  auto inspRootAfter = folly::coro::blockingWait(cli.inspect("aegis_full", rootKey, true));
  auto inspLeafAfter = folly::coro::blockingWait(cli.inspect("aegis_full", leafKey, true));
  ASSERT_OK(inspRootAfter);
  ASSERT_OK(inspLeafAfter);
  EXPECT_TRUE(inspRootAfter->ecFragments[0].exists);
  EXPECT_FALSE(inspLeafAfter->ecFragments[0].exists);

  // 3. Now repair the still-missing leaf using integrated storage-side ecRepairCombine Chameleon tree!
  auto pipeRes = folly::coro::blockingWait(
      cli.repairBlobPipelined("aegis_full", leafKey, EcRepairTopology::kAdaptiveLatencyTree, 32u << 10, 2));
  ASSERT_TRUE(pipeRes.hasValue()) << pipeRes.error().describe();
  EXPECT_EQ(pipeRes->coordinatorInboundBytes, fragLen);
  EXPECT_FALSE(pipeRes->usedFallback);

  auto inspLeafHealed = folly::coro::blockingWait(cli.inspect("aegis_full", leafKey, true));
  ASSERT_OK(inspLeafHealed);
  EXPECT_TRUE(inspLeafHealed->ecFragments[0].exists);
  EXPECT_TRUE(inspLeafHealed->ecFragments[0].etagMatches);

  // Verify Agent collected live passive telemetry & epoch audit trail.
  cli.repairAgent().maybeStepEpoch(PassiveResourceMonitor::nowSteadyMs() + 50, 0.5, 0.2, true);
  EXPECT_GE(cli.repairAgent().getAuditTrail().size(), 1u);

  cli.stop();
}

}  // namespace
}  // namespace hf3fs::testing
