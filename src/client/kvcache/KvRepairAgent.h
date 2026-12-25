#pragma once

#include <array>
#include <atomic>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "fbs/mgmtd/MgmtdTypes.h"

namespace hf3fs::kvcache {

enum class AgentContextRegime : uint8_t {
  kSteadyBalanced = 0,
  kBurstContended = 1,
  kStragglerDegraded = 2,
  kShallowHotPrefix = 3,
  kDeepReuse = 4,
  kCount = 5,
};

enum class AgentWeightArm : uint8_t {
  kBalanced = 0,
  kPrefixHeavy = 1,
  kHotnessDeep = 2,
  kDurabilityFirst = 3,
  kCount = 4,
};

enum class AgentTopologyArm : uint8_t {
  kCentralizedBatched = 0,
  kHelperChainG1 = 1,
  kHelperTreeG2 = 2,
  kChameleonLatencyTree = 3,
  kCount = 4,
};

struct AgentPolicyConfig {
  double targetSloP99Us = 8000.0;  // Target foreground P99 TTFT SLO (microseconds)
  uint64_t maxRepairBwBytesPerSec = 500ull << 20;
  uint64_t minRepairBwBytesPerSec = 4ull << 20;
  uint64_t emergencyReserveBwBytesPerSec = 16ull << 20;
  uint32_t maxRepairConcurrency = 8;
  uint32_t epochIntervalMs = 250;
  double dualStepEta = 0.35;
  double dualDecayKappa = 1.5;
  double dualMuMax = 4.0;
  double circuitBreakerMult = 1.5;
  double banditDiscountGamma = 0.90;
  double banditUcbBeta = 0.35;
  double stragglerRatioThreshold = 2.0;
  double decodeAvoidanceBiasUs = 150.0;  // Measured RS(10,2) 128KiB ISA-L decode overhead
  double explorationEpsilon = 0.05;
  double latencyDecayTauMs = 10000.0;
  bool enableDynamicHedging = true;
};

struct PassiveTelemetrySnapshot {
  double fgP50Us = 0.0;
  double fgP95Us = 0.0;
  double fgP99Us = 0.0;
  uint64_t fgSamples = 0;
  double shortQps = 0.0;
  double longQps = 0.0;
  double qpsBurstRatio = 1.0;
  double medianChainLatUs = 0.0;
  double maxChainLatUs = 0.0;
  double stragglerRatio = 1.0;
  uint32_t stragglerCount = 0;
  double loadImbalance = 1.0;
  double throttleRate = 0.0;
  double epochRepairValDensity = 0.0;
  uint64_t epochRepairBytes = 0;
};

struct AgentControlAction {
  uint64_t epoch = 0;
  uint64_t timestampMs = 0;
  AgentContextRegime context = AgentContextRegime::kSteadyBalanced;
  AgentWeightArm weightArm = AgentWeightArm::kBalanced;
  AgentTopologyArm topologyArm = AgentTopologyArm::kHelperTreeG2;
  uint64_t effectiveBwBytesPerSec = 500ull << 20;
  uint64_t emergencyReserveBwBytesPerSec = 16ull << 20;
  uint32_t effectiveConcurrency = 8;
  uint32_t dynamicExtraFragments = 0;
  bool circuitBreakerActive = false;
  double dualMu = 0.0;
  double lastReward = 0.0;
  PassiveTelemetrySnapshot telemetry{};
};

/**
 * Zero-probe passive cluster resource & latency monitor.
 * Updates strictly from existing RPC completion paths with O(1) cost and zero extra probes.
 */
class PassiveResourceMonitor {
 public:
  static constexpr size_t kFgWindowSize = 1024;

  PassiveResourceMonitor() = default;

  /// Record a single chain fragment read/write RPC outcome.
  void recordChainOutcome(flat::ChainId chainId,
                          double latencyUs,
                          bool success,
                          bool throttled,
                          uint64_t bytes,
                          uint64_t nowMs);

  /// Record an end-to-end foreground KV read latency.
  void recordForegroundRead(double latencyUs, bool degraded, bool success, uint64_t nowMs);

  /// Record a completed background repair's value density and bytes for epoch reward computation.
  void recordRepairOutcome(double valueDensityScore, uint64_t bytes, uint64_t nowMs);

  /// Compute time-decayed effective latency for a chain (recovers automatically after straggler heals).
  double effectiveChainLatencyUs(flat::ChainId chainId, uint64_t nowMs, double decayTauMs = 10000.0) const;

  /// Snapshot all chain effective latencies as a map (for Component A's Chameleon latency-ranked tree!).
  std::unordered_map<uint32_t, double> snapshotChainLatenciesUs(uint64_t nowMs, double decayTauMs = 10000.0) const;

  /// Snapshot aggregate telemetry and reset epoch-level repair accumulators.
  PassiveTelemetrySnapshot snapshotAndResetEpoch(uint64_t nowMs, double stragglerRatioThreshold, double decayTauMs);

  /// Read-only telemetry snapshot (does not reset epoch counters).
  PassiveTelemetrySnapshot snapshotReadOnly(uint64_t nowMs, double stragglerRatioThreshold, double decayTauMs) const;

  static uint64_t nowSteadyMs();

 private:
  struct ChainStats {
    double ewmaLatUs = 0.0;
    double ewmaErrRate = 0.0;
    double ewmaThrottleRate = 0.0;
    uint64_t samples = 0;
    uint64_t epochBytes = 0;
    uint64_t lastUpdateMs = 0;
  };

  mutable std::mutex mu_;
  std::unordered_map<uint32_t, ChainStats> chains_;
  std::array<double, kFgWindowSize> fgLatWindow_{};
  size_t fgCursor_ = 0;
  size_t fgCount_ = 0;
  std::deque<uint64_t> fgTimestampsMs_;
  double epochThrottleSum_ = 0.0;
  uint64_t epochChainOps_ = 0;
  double epochRepairValSum_ = 0.0;
  uint64_t epochRepairBytes_ = 0;
  uint64_t epochRepairCount_ = 0;
};

/**
 * Straggler-avoiding adaptive EC fragment selector with decode-bias tie-breaking
 * and epsilon-decay exploration for automatic straggler recovery detection.
 */
class AdaptiveFragmentSelector {
 public:
  static std::vector<uint32_t> select(const std::vector<uint32_t> &availableIndices,
                                      const std::vector<flat::ChainId> &ecChains,
                                      uint32_t k,
                                      uint32_t m,
                                      uint32_t extraFragments,
                                      double preferDataProb,
                                      const PassiveResourceMonitor &monitor,
                                      uint64_t nowMs,
                                      uint32_t randomSeed,
                                      double decodeBiasUs = 150.0,
                                      double explorationEpsilon = 0.05,
                                      double decayTauMs = 10000.0);
};

/**
 * Lightweight autonomous online control agent (< 50 us per epoch).
 * Combines:
 *   1. Primal-Dual foreground P99 SLO controller + hard circuit breaker + f=m emergency reserve;
 *   2. Discounted Contextual UCB bandit adapting priority-weight arms and repair pipeline topology arms.
 */
class KvRepairAgent {
 public:
  explicit KvRepairAgent(AgentPolicyConfig cfg = {});

  void updateConfig(const AgentPolicyConfig &cfg);
  AgentPolicyConfig getConfig() const;

  PassiveResourceMonitor &monitor() { return monitor_; }
  const PassiveResourceMonitor &monitor() const { return monitor_; }

  /// Trigger an epoch control step if epochIntervalMs has elapsed (or force=true for deterministic tests).
  /// Optional workload reuse features (singleUseRatio, deepReuseRatio) enrich context classification.
  AgentControlAction maybeStepEpoch(uint64_t nowMs,
                                    double singleUseRatio = 0.5,
                                    double deepReuseRatio = 0.2,
                                    bool force = false);

  /// Return the latest control action without advancing the epoch.
  AgentControlAction currentAction() const;

  /// Return recent epoch audit trail (up to 512 records).
  std::vector<AgentControlAction> getAuditTrail() const;

  /// Serialize audit trail to newline-delimited JSON for offline analysis and plotting.
  std::string dumpAuditLogJsonl() const;

 private:
  static constexpr size_t kNumContexts = static_cast<size_t>(AgentContextRegime::kCount);
  static constexpr size_t kNumWeightArms = static_cast<size_t>(AgentWeightArm::kCount);
  static constexpr size_t kNumTopoArms = static_cast<size_t>(AgentTopologyArm::kCount);
  static constexpr size_t kMaxAuditRecords = 512;

  struct ArmStats {
    double count = 1.0;
    double valueSum = 0.5;
  };

  void initWarmPriors();
  AgentContextRegime classifyContext(const PassiveTelemetrySnapshot &snap,
                                     double singleUseRatio,
                                     double deepReuseRatio) const;
  double computeEpochReward(const PassiveTelemetrySnapshot &snap) const;

  PassiveResourceMonitor monitor_;
  mutable std::mutex mu_;
  AgentPolicyConfig cfg_;
  AgentControlAction currentAction_;
  uint64_t lastEpochMs_ = 0;
  double dualMu_ = 0.0;
  std::array<std::array<ArmStats, kNumWeightArms>, kNumContexts> weightBandit_{};
  std::array<std::array<ArmStats, kNumTopoArms>, kNumContexts> topoBandit_{};
  std::deque<AgentControlAction> auditTrail_;
};

}  // namespace hf3fs::kvcache
