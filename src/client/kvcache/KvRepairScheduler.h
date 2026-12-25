#pragma once

#include <array>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <list>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "client/kvcache/KvCacheBlobMeta.h"
#include "client/kvcache/KvCacheKey.h"
#include "fbs/mgmtd/MgmtdTypes.h"

namespace hf3fs::kvcache {

/// Tunable weight vector for KV-cache EC repair priority scoring.
/// Fixed defaults are used in static Component B mode; Component C's autonomous
/// contextual bandit dynamically selects among these weight arms online.
struct KvRepairWeights {
  double wHot = 0.35;
  double wRecomp = 0.45;
  double wFresh = 0.15;
  double wRisk = 1.0;
  // Quadratic self-attention weight relative to linear projection/FFN cost per token block.
  double quadAlpha = 0.15;
  // Failure-proximity hazard multiplier when missing fragments f == parity m (zero fault margin).
  double criticalHazardMult = 12.0;
  double degradedHazardSlope = 2.0;
  // Reference repair payload size R0 (128 KiB) for value-density normalization.
  double refRepairBytes = 131072.0;
  // Single-use cold block admission gate parameters.
  bool enableColdGate = true;
  uint32_t coldBlockMaxAccessCount = 1;
  uint32_t coldBlockMinDepth = 2;
  // Opportunistic bypass: admit cold blocks if queue utilization is below this threshold.
  double coldGateBypassQueueUtil = 0.15;
  // Root reuse ratio above which deep blocks are not cold-gated (protects Qwen-Coder / FreeInference).
  double highReuseRootThreshold = 0.45;

  static KvRepairWeights balanced() { return KvRepairWeights{}; }

  static KvRepairWeights prefixHeavy() {
    KvRepairWeights w;
    w.wHot = 0.20;
    w.wRecomp = 0.65;
    w.wFresh = 0.10;
    w.wRisk = 1.0;
    w.coldBlockMinDepth = 1;
    return w;
  }

  static KvRepairWeights hotnessDeep() {
    KvRepairWeights w;
    w.wHot = 0.60;
    w.wRecomp = 0.20;
    w.wFresh = 0.15;
    w.wRisk = 1.0;
    w.coldBlockMinDepth = 6;
    w.highReuseRootThreshold = 0.25;
    return w;
  }

  static KvRepairWeights durabilityFirst() {
    KvRepairWeights w;
    w.wHot = 0.20;
    w.wRecomp = 0.25;
    w.wFresh = 0.10;
    w.wRisk = 1.6;
    w.criticalHazardMult = 25.0;
    w.enableColdGate = false;
    return w;
  }

  static KvRepairWeights hotnessOnly() {
    KvRepairWeights w;
    w.wHot = 1.0;
    w.wRecomp = 0.0;
    w.wFresh = 0.0;
    w.wRisk = 0.0;
    w.enableColdGate = false;
    return w;
  }
};

struct KvRepairDecision {
  bool admit = true;
  bool isEmergency = false;
  double score = 0.0;
  double recompCost = 0.0;
  double hotness = 0.0;
  double freshness = 0.0;
  double hazard = 1.0;
  uint32_t observedFanOut = 0;
  uint32_t maxRootDepth = 0;
  double rootReuseRatio = 0.0;
  bool gatedColdSingleUse = false;
};

struct KvSchedulerStats {
  uint64_t accessesRecorded = 0;
  uint64_t decisionsEvaluated = 0;
  uint64_t admitted = 0;
  uint64_t gatedColdSingleUse = 0;
  uint64_t emergencyAdmitted = 0;
  uint64_t opportunisticColdAdmitted = 0;
  uint64_t evictedLowPriority = 0;
  uint64_t priorityUpgraded = 0;
  uint64_t cascadeCandidatesFound = 0;
  uint64_t trackedBlocks = 0;
  uint64_t trackedRoots = 0;
  double totalAdmittedRecompScore = 0.0;
  double totalGatedRecompScore = 0.0;
};

struct AncestorCandidate {
  KvBlobKey key;
  flat::ChainId crChainId{};
  uint32_t observedFanOut = 0;
  double estimatedRecompCost = 0.0;
};

/**
 * 16-shard bounded in-memory PrefixHealthIndex.
 * Passively ingests KvCacheBlobMeta fields (root, depth, parentKey, length, accessCount,
 * accessTimestamp, createTime) on normal read/write/check paths with zero extra RPCs.
 */
class PrefixHealthIndex {
 public:
  static constexpr size_t kNumShards = 16;

  explicit PrefixHealthIndex(size_t maxBlocks = 65536, size_t maxRoots = 16384);

  /// Passively record an observed blob access (read, write, or metadata check).
  void recordAccess(const std::string &table,
                    const KvBlobKey &key,
                    const KvCacheBlobMeta &meta,
                    flat::ChainId crChainId,
                    uint64_t nowMs,
                    bool isWrite);

  /// Evaluate priority score and single-use cold admission gate for a degraded blob.
  KvRepairDecision evaluate(const std::string &table,
                            const KvBlobKey &key,
                            const KvCacheBlobMeta &meta,
                            uint32_t missingCount,
                            uint32_t parityCount,
                            uint64_t repairBytes,
                            uint64_t nowMs,
                            double queueUtilization,
                            const KvRepairWeights &weights);

  /// Walk parentKey links up to `maxHops` toward depth 0 and return high-fan-out shallow ancestors
  /// eligible for proactive cascade health inspection/repair.
  std::vector<AncestorCandidate> collectShallowAncestors(const std::string &table,
                                                         const KvBlobKey &key,
                                                         uint32_t maxHops = 2,
                                                         uint32_t minFanOut = 2) const;

  /// Collect top-K highest-value tracked prefix blocks in `table` for proactive background
  /// pipelined repair (resolving the straggler-avoidance vs read-triggered-repair trade-off).
  std::vector<AncestorCandidate> collectTopPriorityBlocks(const std::string &table,
                                                          size_t maxCount,
                                                          uint64_t nowMs,
                                                          const KvRepairWeights &weights) const;

  /// Compute current workload reuse profile for online regime detection (used by Component C).
  struct WorkloadProfile {
    double singleUseRatio = 0.0;
    double deepReuseRatio = 0.0;
    double meanMaxDepth = 0.0;
    uint64_t trackedBlocks = 0;
  };
  WorkloadProfile snapshotWorkloadProfile() const;

  KvSchedulerStats getStats() const;

  /// Reset all tracked prefix-tree entries and statistics (used for clean online replay epochs).
  void clear();

  void recordEviction() { evictedLowPriority_.fetch_add(1, std::memory_order_relaxed); }
  void recordPriorityUpgrade() { priorityUpgraded_.fetch_add(1, std::memory_order_relaxed); }

  /// Utility: compute DeepSeek V4.1 quadratic Prefill recomputation weight for block at depth d
  /// in a prefix tree of effective depth maxDepth and observed fan-out fanOut.
  static double computeQuadraticRecompCost(uint32_t depth, uint32_t maxDepth, uint32_t fanOut, double quadAlpha);

  static uint64_t nowSteadyMs();

 private:
  struct BlockEntry {
    std::string fullKey;  // table + ":" + key
    std::string logicalKey;
    std::string root;
    std::string parentKey;
    uint32_t depth = 0;
    uint64_t blobLength = 0;
    flat::ChainId crChainId{};
    uint64_t createTimeMs = 0;
    uint64_t lastAccessMs = 0;
    uint32_t observedAccesses = 0;
    double ewmaFast = 0.0;  // tau = 15 s
    double ewmaSlow = 0.0;  // tau = 300 s
    uint32_t observedFanOut = 0;
    // Bounded sample of child hashes for deduplicated fan-out counting.
    std::unordered_set<uint64_t> seenChildHashes;
    std::list<std::string>::iterator lruIt;
  };

  struct RootEntry {
    std::string fullRoot;
    uint32_t maxObservedDepth = 0;
    uint64_t totalAccesses = 0;
    uint64_t reusedAccesses = 0;
    uint64_t deepTotalAccesses = 0;
    uint64_t deepReusedAccesses = 0;
    uint64_t lastAccessMs = 0;
    std::list<std::string>::iterator lruIt;
  };

  struct BlockShard {
    mutable std::mutex mu;
    std::unordered_map<std::string, BlockEntry> map;
    std::list<std::string> lru;
  };

  struct RootShard {
    mutable std::mutex mu;
    std::unordered_map<std::string, RootEntry> map;
    std::list<std::string> lru;
  };

  static size_t shardIndex(const std::string &k);
  static std::string makeScopedKey(const std::string &table, const std::string &k);

  const size_t maxBlocksPerShard_;
  const size_t maxRootsPerShard_;
  std::array<BlockShard, kNumShards> blockShards_;
  std::array<RootShard, kNumShards> rootShards_;

  std::atomic<uint64_t> accessesRecorded_{0};
  std::atomic<uint64_t> decisionsEvaluated_{0};
  std::atomic<uint64_t> admitted_{0};
  std::atomic<uint64_t> gatedColdSingleUse_{0};
  std::atomic<uint64_t> emergencyAdmitted_{0};
  std::atomic<uint64_t> opportunisticColdAdmitted_{0};
  std::atomic<uint64_t> evictedLowPriority_{0};
  std::atomic<uint64_t> priorityUpgraded_{0};
  mutable std::atomic<uint64_t> cascadeCandidatesFound_{0};
  mutable std::mutex scoreMu_;
  double totalAdmittedRecompScore_ = 0.0;
  double totalGatedRecompScore_ = 0.0;
};

}  // namespace hf3fs::kvcache
