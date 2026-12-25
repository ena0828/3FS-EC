#pragma once

#include <cstdint>
#include <unordered_map>
#include <vector>

#include "client/storage/StorageClientImpl.h"
#include "common/utils/Coroutine.h"
#include "common/utils/Result.h"
#include "erasure_coding/IErasureCode.h"
#include "fbs/mgmtd/MgmtdTypes.h"
#include "fbs/storage/Common.h"

namespace hf3fs::storage::client::blob {

enum class EcRepairTopology : uint8_t {
  // Pull k full fragments directly to coordinator, decode all f targets via reconstructBatch.
  kCentralized = 0,
  // Credit-aware wave-batched sub-chunk pipelining on coordinator (bounds in-flight ops <= maxCreditSlots).
  kCreditBatchedPipeline = 1,
  // Storage-side helper chain (g = 1, ECPipe-style): coordinator inbound = f * fragmentLen.
  kHelperChain = 2,
  // Storage-side partial-parallel helper tree (g = treeFanout, default 2, PPR-style).
  kHelperTree = 3,
  // Latency-ranked asymmetric helper tree (ChameleonEC-style): fastest helpers near root, stragglers at leaves.
  kAdaptiveLatencyTree = 4,
};

struct EcRepairPlanConfig {
  EcRepairTopology topology = EcRepairTopology::kHelperTree;
  // Sub-chunk slice size in bytes (0 = full fragment in one wave).
  uint32_t subChunkBytes = 128u << 10;
  // 3FS FAST §7 limits each client to 32 concurrent RDMA receive credit slots.
  uint32_t maxCreditSlots = 32;
  // Branching factor for kHelperTree / kAdaptiveLatencyTree (1 == chain, 2 == binary PPR tree).
  uint32_t treeFanout = 2;
  // Automatically fall back to centralized read+decode if a mid-tree helper fails.
  bool enableFallbackToCentralized = true;
  // Optional passive per-chain latency estimates (microseconds) for kAdaptiveLatencyTree ordering.
  std::unordered_map<uint32_t, double> chainLatencyUs;
};

struct EcRepairMetrics {
  double elapsedUs = 0.0;
  uint64_t coordinatorInboundBytes = 0;
  uint64_t subtreeWireBytes = 0;
  uint64_t totalDiskReadBytes = 0;
  uint32_t maxHopDepth = 0;
  uint32_t peakCreditSlotsUsed = 0;
  uint32_t wavesExecuted = 0;
  uint64_t serverComputeTimeUs = 0;
  bool usedFallback = false;
  EcRepairTopology effectiveTopology = EcRepairTopology::kCentralized;
};

struct EcRepairResult {
  // One reconstructed buffer (size == fragmentLength) per entry in targetIndices.
  std::vector<std::vector<uint8_t>> reconstructedFragments;
  std::vector<ChecksumInfo> checksums;
  EcRepairMetrics metrics;
};

/**
 * Reconstruct 1..m missing EC fragments simultaneously across a real 3FS cluster
 * using the selected repair topology (centralized, credit-batched pipeline, helper chain,
 * PPR helper tree, or latency-ranked asymmetric helper tree).
 *
 * @param client          Live RPC-backed StorageClientImpl (e.g., StorageClientTxn or raw client).
 * @param ecChains        All k+m EC chain IDs in fragment-index order (0..k+m-1).
 * @param fragmentChunkId Physical ChunkId of the EC fragment (e.g., getKvChunkId(blobId, KvECFragmentChunk)).
 * @param expectedEtag    Expected fragment ETag (verified on every helper read).
 * @param encodingArgs    ISA-L RS(k, m) encoding parameters.
 * @param fragmentLength  Length in bytes of each EC fragment.
 * @param targetIndices   Indices in [0, k+m) to reconstruct (1 <= size <= m).
 * @param userInfo        UserInfo for storage RPCs.
 * @param planCfg         Topology, sub-chunk size, credit budget, and latency hints.
 */
CoTryTask<EcRepairResult> reconstructFragmentsPipelined(StorageClientImpl &client,
                                                        const std::vector<flat::ChainId> &ecChains,
                                                        const ChunkId &fragmentChunkId,
                                                        const ETag &expectedEtag,
                                                        const erasure_coding::EncodingArgs &encodingArgs,
                                                        uint32_t fragmentLength,
                                                        const std::vector<uint32_t> &targetIndices,
                                                        const flat::UserInfo &userInfo,
                                                        const EcRepairPlanConfig &planCfg = {});

}  // namespace hf3fs::storage::client::blob
