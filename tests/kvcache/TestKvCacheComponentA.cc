#include <cstring>
#include <fmt/format.h>
#include <folly/Random.h>
#include <folly/executors/CPUThreadPoolExecutor.h>
#include <folly/experimental/coro/BlockingWait.h>
#include <gtest/gtest.h>
#include <memory>
#include <vector>

#include "client/kvcache/KvCacheClient.h"
#include "client/storage/StorageClient.h"
#include "client/storage/blob/PipelinedReconstruct.h"
#include "common/net/ib/RDMABuf.h"
#include "tests/GtestHelpers.h"
#include "tests/lib/Cluster.h"

namespace hf3fs::testing {
namespace {

using namespace hf3fs::kvcache;
using namespace hf3fs::storage::client::blob;

static void fillPatternA(std::vector<uint8_t> &buf, size_t len, uint8_t seed) {
  buf.resize(len);
  for (size_t i = 0; i < len; i++) {
    buf[i] = static_cast<uint8_t>((i * 131u + seed * 29u + (i >> 7)) & 0xFFu);
  }
}

class KvCacheComponentATest : public ::testing::Test {
 protected:
  static void SetUpTestSuite() {
    // 6 storage servers: 2 CR chains (servers 0..1), 6 EC chains (RS 4+2 across servers 0..5, 1 chain per server!)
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

    crChains_ = cluster_->chainIds(crTableId_);
    ecChains_ = cluster_->chainIds(ecTableId_);
    ASSERT_EQ(crChains_.size(), 2u);
    ASSERT_EQ(ecChains_.size(), 6u);
    ASSERT_OK(cluster_->createCrEcMapping(crTableId_, ecTableId_, 2 /*crGroupSize*/, k_, m_));

    fsClient_ = cluster_->createFsClient();
    ASSERT_TRUE(fsClient_);
  }

  static void TearDownTestSuite() {
    if (fsClient_) fsClient_->stop();
    fsClient_.reset();
    if (cluster_) cluster_->stop();
    cluster_.reset();
  }

  struct ClientBox {
    KvCacheClientConfig kvCfg;
    storage::client::StorageClient::Config scCfg;
    std::unique_ptr<KvCacheClient> client;
    ~ClientBox() {
      if (client) client->stop();
    }
  };

  static std::unique_ptr<ClientBox> makeClient(bool paritySkip, bool asyncRepair, double reconProb = 1.0) {
    auto box = std::make_unique<ClientBox>();
    box->kvCfg.set_direct_write_ec_threshold(Size(64_KB));
    box->kvCfg.set_enable_reconstruct_on_read(reconProb);
    box->kvCfg.set_enable_selective_parity_skip(paritySkip);
    box->kvCfg.set_enable_async_reconstruct_on_read(asyncRepair);
    box->kvCfg.set_overwrite_existing_after(0_s);
    box->kvCfg.set_overwrite_in_progress_after(0_s);

    KvTableConfig tc;
    tc.set_name(kTable_);
    tc.set_chains_per_tree(2);
    tc.set_cr_chain_table_id(crTableId_);
    tc.set_cr_chain_table_version(flat::ChainTableVersion(1));
    tc.set_enable_checksum_on_read(true);
    tc.set_enable_reconstruct_on_read(std::optional<double>(reconProb));
    EXPECT_TRUE(box->kvCfg.set_table_configs({tc}));

    box->scCfg.retry().set_init_wait_time(500_ms);
    box->scCfg.retry().set_max_wait_time(1_s);
    box->client = std::make_unique<KvCacheClient>(box->kvCfg, box->scCfg, *fsClient_->mgmtd_client());
    auto st = box->client->start(folly::getGlobalCPUExecutor());
    EXPECT_TRUE(st.hasValue()) << st.error().describe();
    return box;
  }

  static constexpr uint32_t k_ = 4;
  static constexpr uint32_t m_ = 2;
  static inline const std::string kTable_ = "comp_a_test";
  static ClusterConfig clusterCfg_;
  static std::unique_ptr<Cluster> cluster_;
  static flat::ChainTableId crTableId_;
  static flat::ChainTableId ecTableId_;
  static std::vector<flat::ChainId> crChains_;
  static std::vector<flat::ChainId> ecChains_;
  static std::shared_ptr<client::fs::Client> fsClient_;
};

ClusterConfig KvCacheComponentATest::clusterCfg_;
std::unique_ptr<Cluster> KvCacheComponentATest::cluster_;
flat::ChainTableId KvCacheComponentATest::crTableId_;
flat::ChainTableId KvCacheComponentATest::ecTableId_;
std::vector<flat::ChainId> KvCacheComponentATest::crChains_;
std::vector<flat::ChainId> KvCacheComponentATest::ecChains_;
std::shared_ptr<client::fs::Client> KvCacheComponentATest::fsClient_;

// 1. Verify selective parity-skip repairs missing data shard WITHOUT parity encode, and also repairs parity shard.
TEST_F(KvCacheComponentATest, SelectiveParitySkipDataAndParityRepair) {
  auto box = makeClient(/*paritySkip=*/true, /*asyncRepair=*/false, 1.0);
  auto &cli = *box->client;
  auto *rawTxn = cli.rawTxnClient();
  ASSERT_NE(rawTxn, nullptr);

  // Non-aligned logical length to also verify zero-padding invariants!
  const uint64_t dataLen = 256 * 1024 + 13;
  const uint32_t fragLen = static_cast<uint32_t>((dataLen + k_ - 1) / k_);
  const size_t ecBufBytes = static_cast<size_t>(fragLen) * (k_ + m_);

  std::vector<uint8_t> expected;
  fillPatternA(expected, dataLen, 41);
  std::vector<uint8_t> wbuf(ecBufBytes, 0), rbuf(ecBufBytes, 0);
  std::memcpy(wbuf.data(), expected.data(), dataLen);
  auto wRdma = net::RDMABuf::createFromUserBuffer(wbuf.data(), wbuf.size());
  auto rRdma = net::RDMABuf::createFromUserBuffer(rbuf.data(), rbuf.size());

  KvBlobKey key("key-ps-1", "key-ps-1", 0);
  KvBlobUpdate upd(key, wRdma, dataLen);
  auto wr = folly::coro::blockingWait(cli.write(kTable_, {&upd, 1}));
  ASSERT_OK(wr[0]);
  ASSERT_EQ(wr[0]->meta.storageType, StorageType::EC);

  // Inspect to find exact physical chain for data fragment 0 (accounting for implicitEcOffset).
  auto insp0 = folly::coro::blockingWait(cli.inspect(kTable_, key, /*includeECFragments=*/true));
  ASSERT_OK(insp0);
  ASSERT_EQ(insp0->ecFragments.size(), k_ + m_);
  const auto data0Chain = insp0->ecFragments[0].chainId;
  const auto parity0Chain = insp0->ecFragments[k_].chainId;

  // Delete data fragment 0 on storage.
  flat::UserInfo rootUser{flat::Uid(0), flat::Gid(0), {}, kFDBToken};
  auto kvRange = hf3fs::kvcache::detail::kvEcFragmentChunkRange();
  auto rmOp = rawTxn->createRemoveOp(data0Chain, kvRange.first, kvRange.second, 1024);
  ASSERT_OK(folly::coro::blockingWait(rawTxn->removeChunks({&rmOp, 1}, rootUser)));

  // Read with selective parity-skip enabled -> must decode accurately AND skip parity re-encode AND heal data0Chain!
  KvBlobReadReq rq(key, rRdma);
  auto rr = folly::coro::blockingWait(cli.read(kTable_, {&rq, 1}, false));
  ASSERT_OK(rr[0]);
  ASSERT_TRUE(rr[0]->has_value());
  ASSERT_EQ(std::memcmp(rbuf.data(), expected.data(), dataLen), 0);
  EXPECT_GE(cli.getAsyncRepairStats().parityEncodeSkipped, 1u);

  auto insp1 = folly::coro::blockingWait(cli.inspect(kTable_, key, /*includeECFragments=*/true));
  ASSERT_OK(insp1);
  ASSERT_TRUE(insp1->ecFragments[0].exists);
  ASSERT_TRUE(insp1->ecFragments[0].etagMatches);

  // Now delete BOTH data fragment 0 AND parity fragment k -> triggers full scan + targeted parity recompute.
  std::vector<storage::client::RemoveChunksOp> rmOps;
  rmOps.push_back(rawTxn->createRemoveOp(data0Chain, kvRange.first, kvRange.second, 1024));
  rmOps.push_back(rawTxn->createRemoveOp(parity0Chain, kvRange.first, kvRange.second, 1024));
  ASSERT_OK(folly::coro::blockingWait(rawTxn->removeChunks(rmOps, rootUser)));

  std::memset(rbuf.data(), 0, dataLen);
  KvBlobReadReq rq2(key, rRdma);
  auto rr2 = folly::coro::blockingWait(cli.read(kTable_, {&rq2, 1}, false));
  ASSERT_OK(rr2[0]);
  ASSERT_TRUE(rr2[0]->has_value());
  ASSERT_EQ(std::memcmp(rbuf.data(), expected.data(), dataLen), 0);

  auto insp2 = folly::coro::blockingWait(cli.inspect(kTable_, key, /*includeECFragments=*/true));
  ASSERT_OK(insp2);
  for (uint32_t i = 0; i < k_ + m_; i++) {
    EXPECT_TRUE(insp2->ecFragments[i].exists) << "fragment " << i << " not healed";
    EXPECT_TRUE(insp2->ecFragments[i].etagMatches) << "fragment " << i << " etag mismatch";
  }
}

// 2. Verify zero-re-read asynchronous repair queue heals fragments + preserves CAS safety under concurrent overwrite.
TEST_F(KvCacheComponentATest, AsyncRepairHealsAndRespectsConcurrentOverwrite) {
  auto box = makeClient(/*paritySkip=*/true, /*asyncRepair=*/true, 1.0);
  auto &cli = *box->client;
  auto *rawTxn = cli.rawTxnClient();
  flat::UserInfo rootUser{flat::Uid(0), flat::Gid(0), {}, kFDBToken};

  const uint64_t dataLen = 256 * 1024;
  const uint32_t fragLen = static_cast<uint32_t>(dataLen / k_);
  const size_t ecBufBytes = static_cast<size_t>(fragLen) * (k_ + m_);

  std::vector<uint8_t> dataV1, dataV2;
  fillPatternA(dataV1, dataLen, 11);
  fillPatternA(dataV2, dataLen, 99);
  std::vector<uint8_t> wbuf(ecBufBytes, 0), rbuf(ecBufBytes, 0);
  auto wRdma = net::RDMABuf::createFromUserBuffer(wbuf.data(), wbuf.size());
  auto rRdma = net::RDMABuf::createFromUserBuffer(rbuf.data(), rbuf.size());

  KvBlobKey key("key-async-1", "key-async-1", 0);
  std::memcpy(wbuf.data(), dataV1.data(), dataLen);
  KvBlobUpdate upd1(key, wRdma, dataLen);
  {
    auto wr1 = folly::coro::blockingWait(cli.write(kTable_, {&upd1, 1}));
    ASSERT_OK(wr1[0]);
  }

  auto insp = folly::coro::blockingWait(cli.inspect(kTable_, key, true));
  ASSERT_OK(insp);
  auto lostChain = insp->ecFragments[0].chainId;
  auto kvRange = hf3fs::kvcache::detail::kvEcFragmentChunkRange();
  auto rmOp = rawTxn->createRemoveOp(lostChain, kvRange.first, kvRange.second, 1024);
  ASSERT_OK(folly::coro::blockingWait(rawTxn->removeChunks({&rmOp, 1}, rootUser)));

  // Degraded read enqueues async repair and returns immediately.
  KvBlobReadReq rq(key, rRdma);
  auto rr = folly::coro::blockingWait(cli.read(kTable_, {&rq, 1}, false));
  ASSERT_OK(rr[0]);
  ASSERT_EQ(std::memcmp(rbuf.data(), dataV1.data(), dataLen), 0);

  // Overwrite caller's buffer immediately to prove async worker copied its own payload (zero use-after-overwrite)!
  std::memset(rbuf.data(), 0xEE, rbuf.size());

  ASSERT_TRUE(cli.flushAsyncRepairs(15_s));
  auto st = cli.getAsyncRepairStats();
  EXPECT_GE(st.enqueued, 1u);
  EXPECT_GE(st.completed, 1u);
  EXPECT_EQ(st.failed, 0u);

  auto inspAfter = folly::coro::blockingWait(cli.inspect(kTable_, key, true));
  ASSERT_OK(inspAfter);
  EXPECT_TRUE(inspAfter->ecFragments[0].exists);
  EXPECT_TRUE(inspAfter->ecFragments[0].etagMatches);

  // Now verify concurrent overwrite safety: delete shard 0, trigger async repair, immediately overwrite key with V2,
  // flush, and verify V2 is 100% intact and uncorrupted!
  auto rmOp2 = rawTxn->createRemoveOp(lostChain, kvRange.first, kvRange.second, 1024);
  ASSERT_OK(folly::coro::blockingWait(rawTxn->removeChunks({&rmOp2, 1}, rootUser)));

  KvBlobReadReq rq2(key, rRdma);
  {
    auto rr2 = folly::coro::blockingWait(cli.read(kTable_, {&rq2, 1}, false));
    ASSERT_OK(rr2[0]);
  }

  std::memcpy(wbuf.data(), dataV2.data(), dataLen);
  KvBlobUpdate upd2(key, wRdma, dataLen);
  {
    auto wr2 = folly::coro::blockingWait(cli.write(kTable_, {&upd2, 1}));
    ASSERT_OK(wr2[0]);
  }

  ASSERT_TRUE(cli.flushAsyncRepairs(15_s));

  std::memset(rbuf.data(), 0, dataLen);
  KvBlobReadReq rq3(key, rRdma);
  auto rr3 = folly::coro::blockingWait(cli.read(kTable_, {&rq3, 1}, false));
  ASSERT_OK(rr3[0]);
  ASSERT_EQ(std::memcmp(rbuf.data(), dataV2.data(), dataLen), 0);
}

// 3. Verify native storage-side ecRepairCombine across ALL 5 topologies (f=1 & f=2) + mid-tree helper fault fallback!
TEST_F(KvCacheComponentATest, PipelinedCombineTopologiesAndFaultFallback) {
  auto box = makeClient(/*paritySkip=*/true, /*asyncRepair=*/false, 0.0);
  auto &cli = *box->client;
  auto *rawTxn = cli.rawTxnClient();
  flat::UserInfo rootUser{flat::Uid(0), flat::Gid(0), {}, kFDBToken};

  const uint64_t dataLen = 512 * 1024;  // 128 KiB per shard (k=4, m=2)
  const uint32_t fragLen = static_cast<uint32_t>(dataLen / k_);
  const size_t ecBufBytes = static_cast<size_t>(fragLen) * (k_ + m_);

  std::vector<uint8_t> expected;
  fillPatternA(expected, dataLen, 77);
  std::vector<uint8_t> wbuf(ecBufBytes, 0);
  std::memcpy(wbuf.data(), expected.data(), dataLen);
  auto wRdma = net::RDMABuf::createFromUserBuffer(wbuf.data(), wbuf.size());

  KvBlobKey key("key-pipe-1", "key-pipe-1", 0);
  KvBlobUpdate upd(key, wRdma, dataLen);
  auto wr = folly::coro::blockingWait(cli.write(kTable_, {&upd, 1}));
  ASSERT_OK(wr[0]);
  const auto meta = wr[0]->meta;

  // Inspect exact rotated EC chains and fragment chunk ID.
  auto insp = folly::coro::blockingWait(cli.inspect(kTable_, key, true));
  ASSERT_OK(insp);
  ASSERT_EQ(insp->ecFragments.size(), k_ + m_);
  std::vector<flat::ChainId> rotatedChains;
  for (const auto &ef : insp->ecFragments) {
    rotatedChains.push_back(ef.chainId);
  }
  auto blobId = blobKeyToChunkId(makePhysicalKey(kTable_, key.key));
  auto fragChunkId = getKvChunkId(blobId, KvECFragmentChunk);

  // Read true reference bytes of fragment 0 (data) and fragment 4 (parity) before removing them.
  std::vector<uint8_t> refFrag0(fragLen, 0), refFrag4(fragLen, 0);
  {
    auto reg0 = rawTxn->registerIOBuffer(refFrag0.data(), fragLen);
    auto reg4 = rawTxn->registerIOBuffer(refFrag4.data(), fragLen);
    ASSERT_OK(reg0);
    ASSERT_OK(reg4);
    std::vector<storage::client::ReadIO> rios;
    rios.push_back(rawTxn->createReadIO(rotatedChains[0], fragChunkId, 0, fragLen, refFrag0.data(), &*reg0));
    rios.push_back(rawTxn->createReadIO(rotatedChains[4], fragChunkId, 0, fragLen, refFrag4.data(), &*reg4));
    ASSERT_OK(folly::coro::blockingWait(rawTxn->batchRead(rios, rootUser)));
    ASSERT_TRUE(rios[0].status()) << rios[0].status().describe();
    ASSERT_TRUE(rios[1].status()) << rios[1].status().describe();
  }

  erasure_coding::EncodingArgs encArgs;
  encArgs.encodingType = meta.implicitEncoding;
  encArgs.dataFragments = k_;
  encArgs.parityFragments = m_;
  encArgs.wordSize = 8;

  // Test all 5 topologies for BOTH f=1 ({0}) AND f=2 ({0, 4}) joint reconstruction!
  const std::vector<EcRepairTopology> topos{
      EcRepairTopology::kCentralized,
      EcRepairTopology::kCreditBatchedPipeline,
      EcRepairTopology::kHelperChain,
      EcRepairTopology::kHelperTree,
      EcRepairTopology::kAdaptiveLatencyTree,
  };

  for (auto topo : topos) {
    EcRepairPlanConfig cfg;
    cfg.topology = topo;
    cfg.subChunkBytes = 32u << 10;  // 4 waves per 128 KiB shard
    cfg.maxCreditSlots = 32;
    cfg.treeFanout = 2;
    cfg.enableFallbackToCentralized = false;
    // Provide synthetic latency hints for kAdaptiveLatencyTree
    for (size_t i = 0; i < rotatedChains.size(); i++) {
      cfg.chainLatencyUs[rotatedChains[i].toUnderType()] = 100.0 + static_cast<double>(i) * 50.0;
    }

    // f = 1 (reconstruct fragment 0)
    auto r1 = folly::coro::blockingWait(reconstructFragmentsPipelined(*rawTxn,
                                                                      rotatedChains,
                                                                      fragChunkId,
                                                                      meta.etag,
                                                                      encArgs,
                                                                      fragLen,
                                                                      {0},
                                                                      rootUser,
                                                                      cfg));
    ASSERT_TRUE(r1.hasValue()) << "topo=" << (int)topo << " f=1 failed: " << r1.error().describe();
    ASSERT_EQ(r1->reconstructedFragments.size(), 1u);
    ASSERT_EQ(std::memcmp(r1->reconstructedFragments[0].data(), refFrag0.data(), fragLen), 0)
        << "f=1 bit mismatch for topo=" << (int)topo;
    EXPECT_FALSE(r1->metrics.usedFallback);
    if (topo == EcRepairTopology::kHelperChain || topo == EcRepairTopology::kHelperTree ||
        topo == EcRepairTopology::kAdaptiveLatencyTree) {
      // Coordinator inbound bytes MUST be exactly 1 * fragLen (k=4x reduction vs centralized 4 * fragLen)!
      EXPECT_EQ(r1->metrics.coordinatorInboundBytes, fragLen);
      EXPECT_GE(r1->metrics.maxHopDepth, 2u);
    } else {
      EXPECT_EQ(r1->metrics.coordinatorInboundBytes, static_cast<uint64_t>(k_) * fragLen);
    }

    // f = 2 (jointly reconstruct fragment 0 AND parity fragment 4 in ONE tree traversal!)
    auto r2 = folly::coro::blockingWait(reconstructFragmentsPipelined(*rawTxn,
                                                                      rotatedChains,
                                                                      fragChunkId,
                                                                      meta.etag,
                                                                      encArgs,
                                                                      fragLen,
                                                                      {0, 4},
                                                                      rootUser,
                                                                      cfg));
    ASSERT_TRUE(r2.hasValue()) << "topo=" << (int)topo << " f=2 failed: " << r2.error().describe();
    ASSERT_EQ(r2->reconstructedFragments.size(), 2u);
    ASSERT_EQ(std::memcmp(r2->reconstructedFragments[0].data(), refFrag0.data(), fragLen), 0);
    ASSERT_EQ(std::memcmp(r2->reconstructedFragments[1].data(), refFrag4.data(), fragLen), 0);
    if (topo == EcRepairTopology::kHelperChain || topo == EcRepairTopology::kHelperTree ||
        topo == EcRepairTopology::kAdaptiveLatencyTree) {
      EXPECT_EQ(r2->metrics.coordinatorInboundBytes, 2ull * fragLen);
    }
  }

  // Mid-tree helper failure fallback test: delete fragment 2 (an interior node in the tree when repairing 0),
  // keep enableFallbackToCentralized=true -> tree fails on missing fragment 2, fallback recovers via {1,3,4,5}!
  auto rmOp = rawTxn->createRemoveOp(rotatedChains[2], fragChunkId, fragChunkId.rangeEndForCurrentChunk(), 1);
  ASSERT_OK(folly::coro::blockingWait(rawTxn->removeChunks({&rmOp, 1}, rootUser)));

  EcRepairPlanConfig fbCfg;
  fbCfg.topology = EcRepairTopology::kHelperTree;
  fbCfg.subChunkBytes = 64u << 10;
  fbCfg.enableFallbackToCentralized = true;
  auto rFb = folly::coro::blockingWait(reconstructFragmentsPipelined(*rawTxn,
                                                                     rotatedChains,
                                                                     fragChunkId,
                                                                     meta.etag,
                                                                     encArgs,
                                                                     fragLen,
                                                                     {0},
                                                                     rootUser,
                                                                     fbCfg));
  ASSERT_TRUE(rFb.hasValue()) << "Fallback failed: " << rFb.error().describe();
  EXPECT_TRUE(rFb->metrics.usedFallback);
  ASSERT_EQ(std::memcmp(rFb->reconstructedFragments[0].data(), refFrag0.data(), fragLen), 0);
}

}  // namespace
}  // namespace hf3fs::testing
