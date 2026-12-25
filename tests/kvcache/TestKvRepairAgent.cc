#include <cstring>
#include <folly/executors/CPUThreadPoolExecutor.h>
#include <folly/experimental/coro/BlockingWait.h>
#include <gtest/gtest.h>
#include <memory>
#include <vector>

#include "client/kvcache/KvCacheClient.h"
#include "client/kvcache/KvRepairAgent.h"
#include "common/net/ib/RDMABuf.h"
#include "tests/GtestHelpers.h"
#include "tests/lib/Cluster.h"

namespace hf3fs::testing {
namespace {

using namespace hf3fs::kvcache;

TEST(KvRepairAgentUnitTest, StragglerAvoidanceAndTimeDecayRecovery) {
  PassiveResourceMonitor mon;
  std::vector<flat::ChainId> chains;
  std::vector<uint32_t> avail;
  for (uint32_t i = 0; i < 6; i++) {
    chains.push_back(flat::ChainId(100 + i));
    avail.push_back(i);
  }

  const uint64_t t0 = 10000;
  // All chains fast (500 us) EXCEPT data shard 0 which is a 20,000 us fail-slow straggler!
  for (int rep = 0; rep < 5; rep++) {
    for (uint32_t i = 0; i < 6; i++) {
      double lat = (i == 0) ? 20000.0 : 500.0;
      mon.recordChainOutcome(chains[i], lat, true, false, 131072, t0 + rep * 10);
    }
  }

  // With epsilon=0 (deterministic), selector MUST exclude straggler shard 0 and pick {1,2,3,4}!
  auto sel = AdaptiveFragmentSelector::select(avail, chains, 4, 2, 0, 1.0, mon, t0 + 100, 42, 150.0, 0.0, 5000.0);
  ASSERT_EQ(sel.size(), 4u);
  for (uint32_t idx : sel) {
    EXPECT_NE(idx, 0u) << "Straggler data shard 0 should be avoided in favor of healthy parity shard";
  }

  // After 60 seconds (> 10x decay tau), stale straggler latency decays back to median so shard 0 is re-admitted!
  auto selRecovered =
      AdaptiveFragmentSelector::select(avail, chains, 4, 2, 0, 1.0, mon, t0 + 60000, 42, 150.0, 0.0, 5000.0);
  ASSERT_EQ(selRecovered.size(), 4u);
  bool containsZero = std::find(selRecovered.begin(), selRecovered.end(), 0u) != selRecovered.end();
  EXPECT_TRUE(containsZero) << "Recovered data shard 0 should be re-admitted after staleness decay";
}

TEST(KvRepairAgentUnitTest, PrimalDualSloCircuitBreakerAndBanditAdaptation) {
  AgentPolicyConfig cfg;
  cfg.targetSloP99Us = 5000.0;
  cfg.maxRepairBwBytesPerSec = 400ull << 20;
  cfg.minRepairBwBytesPerSec = 8ull << 20;
  cfg.emergencyReserveBwBytesPerSec = 24ull << 20;
  cfg.maxRepairConcurrency = 8;
  cfg.epochIntervalMs = 100;

  KvRepairAgent agent(cfg);
  uint64_t t = 1000;

  // Phase 1: Healthy low latency (2000 us < 5000 us SLO) -> full bandwidth, circuit breaker OFF.
  for (int i = 0; i < 40; i++) {
    agent.monitor().recordForegroundRead(2000.0, false, true, t + i);
  }
  auto act1 = agent.maybeStepEpoch(t + 100, 0.80, 0.10, true);
  EXPECT_FALSE(act1.circuitBreakerActive);
  EXPECT_EQ(act1.effectiveBwBytesPerSec, cfg.maxRepairBwBytesPerSec);
  EXPECT_EQ(act1.context, AgentContextRegime::kShallowHotPrefix);
  EXPECT_EQ(act1.weightArm, AgentWeightArm::kPrefixHeavy);

  // Phase 2: Severe foreground latency spike (12000 us > 1.5 * 5000 us SLO) -> circuit breaker MUST trip!
  t += 1000;
  for (int i = 0; i < 1200; i++) {
    agent.monitor().recordForegroundRead(12000.0, true, true, t + i);
  }
  auto act2 = agent.maybeStepEpoch(t + 1500, 0.80, 0.10, true);
  EXPECT_TRUE(act2.circuitBreakerActive);
  EXPECT_EQ(act2.effectiveBwBytesPerSec, cfg.minRepairBwBytesPerSec);
  EXPECT_EQ(act2.effectiveConcurrency, 1u);
  EXPECT_EQ(act2.emergencyReserveBwBytesPerSec, cfg.emergencyReserveBwBytesPerSec);
  EXPECT_GT(act2.dualMu, 0.0);

  // Phase 3: Straggler appears under moderate latency -> dynamic hedging turns ON and ChameleonTree selected!
  t += 2000;
  for (int i = 0; i < 1200; i++) {
    agent.monitor().recordForegroundRead(2500.0, false, true, t + i);
  }
  for (int rep = 0; rep < 4; rep++) {
    agent.monitor().recordChainOutcome(flat::ChainId(1), 400.0, true, false, 65536, t + rep);
    agent.monitor().recordChainOutcome(flat::ChainId(2), 420.0, true, false, 65536, t + rep);
    agent.monitor().recordChainOutcome(flat::ChainId(3), 410.0, true, false, 65536, t + rep);
    agent.monitor().recordChainOutcome(flat::ChainId(4), 15000.0, true, false, 65536, t + rep);
  }
  auto act3 = agent.maybeStepEpoch(t + 1500, 0.30, 0.50, true);
  EXPECT_FALSE(act3.circuitBreakerActive);
  EXPECT_EQ(act3.context, AgentContextRegime::kStragglerDegraded);
  EXPECT_EQ(act3.dynamicExtraFragments, 1u);
  EXPECT_EQ(act3.topologyArm, AgentTopologyArm::kChameleonLatencyTree);

  // Audit log must serialize valid JSONL entries for all 3 epochs.
  auto jsonl = agent.dumpAuditLogJsonl();
  EXPECT_NE(jsonl.find("\"StragglerDegraded\""), std::string::npos);
  EXPECT_NE(jsonl.find("\"ChameleonLatencyTree\""), std::string::npos);
  EXPECT_EQ(agent.getAuditTrail().size(), 3u);
}

class KvRepairAgentClusterTest : public ::testing::Test {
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

ClusterConfig KvRepairAgentClusterTest::clusterCfg_;
std::unique_ptr<Cluster> KvRepairAgentClusterTest::cluster_;
flat::ChainTableId KvRepairAgentClusterTest::crTableId_;
flat::ChainTableId KvRepairAgentClusterTest::ecTableId_;
std::shared_ptr<client::fs::Client> KvRepairAgentClusterTest::fsClient_;

TEST_F(KvRepairAgentClusterTest, LivePassiveSensingPerNodeLatencyAndAuditTrail) {
  KvCacheClientConfig kvCfg;
  kvCfg.set_direct_write_ec_threshold(Size(64_KB));
  kvCfg.set_enable_reconstruct_on_read(1.0);
  kvCfg.set_enable_repair_agent(true);
  kvCfg.set_agent_target_slo_p99_us(50000.0);
  kvCfg.set_agent_epoch_interval_ms(10u);
  kvCfg.set_agent_enable_adaptive_selector(true);
  kvCfg.set_agent_enable_dynamic_hedging(true);
  kvCfg.set_overwrite_existing_after(0_s);
  kvCfg.set_overwrite_in_progress_after(0_s);

  KvTableConfig tc;
  tc.set_name("comp_c_tbl");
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

  const uint64_t dataLen = 256 * 1024;
  const uint32_t fragLen = static_cast<uint32_t>(dataLen / 4);
  std::vector<uint8_t> wbuf(fragLen * 6, 0x5C), rbuf(fragLen * 6, 0);
  auto wRdma = net::RDMABuf::createFromUserBuffer(wbuf.data(), wbuf.size());
  auto rRdma = net::RDMABuf::createFromUserBuffer(rbuf.data(), rbuf.size());

  KvBlobKey key("agent-live-1", "agent-live-1", 0);
  KvBlobUpdate upd(key, wRdma, dataLen);
  {
    auto wr = folly::coro::blockingWait(cli.write("comp_c_tbl", {&upd, 1}));
    ASSERT_OK(wr[0]);
  }

  for (int i = 0; i < 6; i++) {
    KvBlobReadReq rq(key, rRdma);
    auto rr = folly::coro::blockingWait(cli.read("comp_c_tbl", {&rq, 1}, false));
    ASSERT_OK(rr[0]);
    ASSERT_EQ(std::memcmp(rbuf.data(), wbuf.data(), dataLen), 0);
  }

  auto nowMs = PassiveResourceMonitor::nowSteadyMs();
  auto chainLats = cli.repairAgent().monitor().snapshotChainLatenciesUs(nowMs);
  EXPECT_GE(chainLats.size(), 4u) << "Passive monitor should have observed latencies for >= k EC chains";
  for (const auto &[cid, lat] : chainLats) {
    EXPECT_GT(lat, 0.0) << "Chain " << cid << " latency must be positive";
  }

  auto snap = cli.repairAgent().monitor().snapshotReadOnly(nowMs, 2.0, 10000.0);
  EXPECT_GE(snap.fgSamples, 6u);
  EXPECT_GT(snap.fgP50Us, 0.0);

  cli.repairAgent().maybeStepEpoch(nowMs + 50, 0.5, 0.2, true);
  EXPECT_GE(cli.repairAgent().getAuditTrail().size(), 1u);
  EXPECT_FALSE(cli.repairAgent().dumpAuditLogJsonl().empty());

  cli.stop();
}

}  // namespace
}  // namespace hf3fs::testing
