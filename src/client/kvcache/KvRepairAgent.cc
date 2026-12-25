#include "client/kvcache/KvRepairAgent.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <fmt/format.h>
#include <numeric>
#include <random>

namespace hf3fs::kvcache {

namespace {
constexpr double kChainLatAlpha = 0.25;
constexpr double kChainErrAlpha = 0.20;
constexpr uint64_t kShortQpsWindowMs = 2000;
constexpr uint64_t kLongQpsWindowMs = 30000;

double percentileSorted(const std::vector<double> &sorted, double p) {
  if (sorted.empty()) return 0.0;
  size_t idx = std::min(sorted.size() - 1, static_cast<size_t>(std::floor(p * static_cast<double>(sorted.size() - 1))));
  return sorted[idx];
}

const char *regimeName(AgentContextRegime r) {
  switch (r) {
    case AgentContextRegime::kSteadyBalanced:
      return "SteadyBalanced";
    case AgentContextRegime::kBurstContended:
      return "BurstContended";
    case AgentContextRegime::kStragglerDegraded:
      return "StragglerDegraded";
    case AgentContextRegime::kShallowHotPrefix:
      return "ShallowHotPrefix";
    case AgentContextRegime::kDeepReuse:
      return "DeepReuse";
    default:
      return "Unknown";
  }
}

const char *weightArmName(AgentWeightArm a) {
  switch (a) {
    case AgentWeightArm::kBalanced:
      return "Balanced";
    case AgentWeightArm::kPrefixHeavy:
      return "PrefixHeavy";
    case AgentWeightArm::kHotnessDeep:
      return "HotnessDeep";
    case AgentWeightArm::kDurabilityFirst:
      return "DurabilityFirst";
    default:
      return "Unknown";
  }
}

const char *topoArmName(AgentTopologyArm a) {
  switch (a) {
    case AgentTopologyArm::kCentralizedBatched:
      return "CentralizedBatched";
    case AgentTopologyArm::kHelperChainG1:
      return "HelperChainG1";
    case AgentTopologyArm::kHelperTreeG2:
      return "HelperTreeG2";
    case AgentTopologyArm::kChameleonLatencyTree:
      return "ChameleonLatencyTree";
    default:
      return "Unknown";
  }
}

}  // namespace

uint64_t PassiveResourceMonitor::nowSteadyMs() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

void PassiveResourceMonitor::recordChainOutcome(flat::ChainId chainId,
                                                double latencyUs,
                                                bool success,
                                                bool throttled,
                                                uint64_t bytes,
                                                uint64_t nowMs) {
  std::lock_guard<std::mutex> lk(mu_);
  auto &st = chains_[chainId.toUnderType()];
  if (st.samples == 0) {
    st.ewmaLatUs = latencyUs;
    st.ewmaErrRate = success ? 0.0 : 1.0;
    st.ewmaThrottleRate = throttled ? 1.0 : 0.0;
  } else {
    st.ewmaLatUs = (1.0 - kChainLatAlpha) * st.ewmaLatUs + kChainLatAlpha * latencyUs;
    st.ewmaErrRate = (1.0 - kChainErrAlpha) * st.ewmaErrRate + kChainErrAlpha * (success ? 0.0 : 1.0);
    st.ewmaThrottleRate = (1.0 - kChainErrAlpha) * st.ewmaThrottleRate + kChainErrAlpha * (throttled ? 1.0 : 0.0);
  }
  st.samples++;
  st.epochBytes += bytes;
  st.lastUpdateMs = nowMs;
  epochChainOps_++;
  if (throttled) epochThrottleSum_ += 1.0;
}

void PassiveResourceMonitor::recordForegroundRead(double latencyUs,
                                                  bool /*degraded*/,
                                                  bool /*success*/,
                                                  uint64_t nowMs) {
  std::lock_guard<std::mutex> lk(mu_);
  fgLatWindow_[fgCursor_] = latencyUs;
  fgCursor_ = (fgCursor_ + 1) % kFgWindowSize;
  if (fgCount_ < kFgWindowSize) fgCount_++;
  fgTimestampsMs_.push_back(nowMs);
  while (!fgTimestampsMs_.empty() && nowMs > fgTimestampsMs_.front() + kLongQpsWindowMs) {
    fgTimestampsMs_.pop_front();
  }
}

void PassiveResourceMonitor::recordRepairOutcome(double valueDensityScore, uint64_t bytes, uint64_t /*nowMs*/) {
  std::lock_guard<std::mutex> lk(mu_);
  epochRepairValSum_ += valueDensityScore;
  epochRepairBytes_ += bytes;
  epochRepairCount_++;
}

double PassiveResourceMonitor::effectiveChainLatencyUs(flat::ChainId chainId, uint64_t nowMs, double decayTauMs) const {
  std::lock_guard<std::mutex> lk(mu_);
  if (chains_.empty()) return 0.0;
  std::vector<double> lats;
  lats.reserve(chains_.size());
  for (const auto &[_, st] : chains_) {
    if (st.samples > 0) lats.push_back(st.ewmaLatUs);
  }
  if (lats.empty()) return 0.0;
  std::sort(lats.begin(), lats.end());
  const double median = percentileSorted(lats, 0.50);

  auto it = chains_.find(chainId.toUnderType());
  if (it == chains_.end() || it->second.samples == 0) {
    return median;
  }
  const auto &st = it->second;
  const double dt = (nowMs > st.lastUpdateMs) ? static_cast<double>(nowMs - st.lastUpdateMs) : 0.0;
  const double decay = std::exp(-dt / std::max(100.0, decayTauMs));
  // Error penalty boosts effective latency so flaky chains are avoided too.
  const double errPenalty = st.ewmaErrRate * median * 4.0;
  return median + (st.ewmaLatUs + errPenalty - median) * decay;
}

std::unordered_map<uint32_t, double> PassiveResourceMonitor::snapshotChainLatenciesUs(uint64_t nowMs,
                                                                                      double decayTauMs) const {
  std::lock_guard<std::mutex> lk(mu_);
  std::unordered_map<uint32_t, double> out;
  if (chains_.empty()) return out;
  std::vector<double> lats;
  lats.reserve(chains_.size());
  for (const auto &[_, st] : chains_) {
    if (st.samples > 0) lats.push_back(st.ewmaLatUs);
  }
  if (lats.empty()) return out;
  std::sort(lats.begin(), lats.end());
  const double median = percentileSorted(lats, 0.50);

  for (const auto &[cid, st] : chains_) {
    const double dt = (nowMs > st.lastUpdateMs) ? static_cast<double>(nowMs - st.lastUpdateMs) : 0.0;
    const double decay = std::exp(-dt / std::max(100.0, decayTauMs));
    const double errPenalty = st.ewmaErrRate * median * 4.0;
    out[cid] = median + (st.ewmaLatUs + errPenalty - median) * decay;
  }
  return out;
}

PassiveTelemetrySnapshot PassiveResourceMonitor::snapshotReadOnly(uint64_t nowMs,
                                                                  double stragglerRatioThreshold,
                                                                  double decayTauMs) const {
  std::lock_guard<std::mutex> lk(mu_);
  PassiveTelemetrySnapshot snap;
  snap.fgSamples = fgCount_;
  if (fgCount_ > 0) {
    std::vector<double> sorted(fgLatWindow_.begin(), fgLatWindow_.begin() + fgCount_);
    std::sort(sorted.begin(), sorted.end());
    snap.fgP50Us = percentileSorted(sorted, 0.50);
    snap.fgP95Us = percentileSorted(sorted, 0.95);
    snap.fgP99Us = percentileSorted(sorted, 0.99);
  }

  size_t shortCnt = 0;
  for (auto it = fgTimestampsMs_.rbegin(); it != fgTimestampsMs_.rend(); ++it) {
    if (nowMs <= *it + kShortQpsWindowMs) {
      shortCnt++;
    } else {
      break;
    }
  }
  const double observedSpanMs =
      fgTimestampsMs_.empty()
          ? 0.0
          : static_cast<double>((nowMs > fgTimestampsMs_.front()) ? (nowMs - fgTimestampsMs_.front()) : 0);
  const double longSpanSec = std::clamp(observedSpanMs / 1000.0,
                                        static_cast<double>(kShortQpsWindowMs) / 1000.0,
                                        static_cast<double>(kLongQpsWindowMs) / 1000.0);
  const double shortSpanSec = static_cast<double>(kShortQpsWindowMs) / 1000.0;
  snap.shortQps = static_cast<double>(shortCnt) / shortSpanSec;
  snap.longQps = static_cast<double>(fgTimestampsMs_.size()) / longSpanSec;
  snap.qpsBurstRatio = (observedSpanMs >= static_cast<double>(kShortQpsWindowMs) * 2.0 && snap.longQps > 0.1)
                           ? (snap.shortQps / snap.longQps)
                           : 1.0;

  if (!chains_.empty()) {
    std::vector<double> rawLats;
    std::vector<double> effLats;
    rawLats.reserve(chains_.size());
    effLats.reserve(chains_.size());
    uint64_t maxBytes = 0;
    uint64_t sumBytes = 0;
    for (const auto &[_, st] : chains_) {
      if (st.samples > 0) rawLats.push_back(st.ewmaLatUs);
      maxBytes = std::max(maxBytes, st.epochBytes);
      sumBytes += st.epochBytes;
    }
    if (!rawLats.empty()) {
      std::sort(rawLats.begin(), rawLats.end());
      snap.medianChainLatUs = percentileSorted(rawLats, 0.50);
      for (const auto &[_, st] : chains_) {
        if (st.samples == 0) continue;
        const double dt = (nowMs > st.lastUpdateMs) ? static_cast<double>(nowMs - st.lastUpdateMs) : 0.0;
        const double decay = std::exp(-dt / std::max(100.0, decayTauMs));
        const double eff = snap.medianChainLatUs + (st.ewmaLatUs - snap.medianChainLatUs) * decay;
        effLats.push_back(eff);
        if (st.samples >= 2 && snap.medianChainLatUs > 1.0 &&
            (eff > stragglerRatioThreshold * snap.medianChainLatUs || st.ewmaErrRate > 0.15)) {
          snap.stragglerCount++;
        }
      }
      if (!effLats.empty()) {
        snap.maxChainLatUs = *std::max_element(effLats.begin(), effLats.end());
        snap.stragglerRatio = (snap.medianChainLatUs > 1.0) ? (snap.maxChainLatUs / snap.medianChainLatUs) : 1.0;
      }
    }
    const double meanBytes = static_cast<double>(sumBytes) / static_cast<double>(chains_.size());
    snap.loadImbalance = (meanBytes > 1.0) ? (static_cast<double>(maxBytes) / meanBytes) : 1.0;
  }

  snap.throttleRate = (epochChainOps_ > 0) ? (epochThrottleSum_ / static_cast<double>(epochChainOps_)) : 0.0;
  snap.epochRepairBytes = epochRepairBytes_;
  snap.epochRepairValDensity = (epochRepairBytes_ > 0)
                                   ? (epochRepairValSum_ / (static_cast<double>(epochRepairBytes_) / (1024.0 * 1024.0)))
                                   : 0.0;
  return snap;
}

PassiveTelemetrySnapshot PassiveResourceMonitor::snapshotAndResetEpoch(uint64_t nowMs,
                                                                       double stragglerRatioThreshold,
                                                                       double decayTauMs) {
  auto snap = snapshotReadOnly(nowMs, stragglerRatioThreshold, decayTauMs);
  std::lock_guard<std::mutex> lk(mu_);
  for (auto &[_, st] : chains_) {
    st.epochBytes = 0;
  }
  epochThrottleSum_ = 0.0;
  epochChainOps_ = 0;
  epochRepairValSum_ = 0.0;
  epochRepairBytes_ = 0;
  epochRepairCount_ = 0;
  return snap;
}

// ============================================================================
// AdaptiveFragmentSelector
// ============================================================================

std::vector<uint32_t> AdaptiveFragmentSelector::select(const std::vector<uint32_t> &availableIndices,
                                                       const std::vector<flat::ChainId> &ecChains,
                                                       uint32_t k,
                                                       uint32_t m,
                                                       uint32_t extraFragments,
                                                       double preferDataProb,
                                                       const PassiveResourceMonitor &monitor,
                                                       uint64_t nowMs,
                                                       uint32_t randomSeed,
                                                       double decodeBiasUs,
                                                       double explorationEpsilon,
                                                       double decayTauMs) {
  const uint32_t extra = std::min(extraFragments, m);
  const uint32_t numToRead = std::min<uint32_t>(k + extra, static_cast<uint32_t>(availableIndices.size()));
  if (numToRead == 0) return {};

  struct ScoredFrag {
    uint32_t idx;
    double scoreUs;
  };
  std::vector<ScoredFrag> scored;
  scored.reserve(availableIndices.size());

  const bool preferData = preferDataProb >= 0.5;
  for (uint32_t idx : availableIndices) {
    const double lat = monitor.effectiveChainLatencyUs(ecChains[idx], nowMs, decayTauMs);
    const double bias = (preferData && idx >= k) ? decodeBiasUs : 0.0;
    scored.push_back({idx, lat + bias});
  }

  std::stable_sort(scored.begin(), scored.end(), [](const ScoredFrag &a, const ScoredFrag &b) {
    if (std::abs(a.scoreUs - b.scoreUs) > 1e-6) return a.scoreUs < b.scoreUs;
    return a.idx < b.idx;
  });

  // With small epsilon probability, swap the last selected fragment with a non-selected fragment
  // to passively probe whether a previously slow straggler chain has recovered.
  std::mt19937 rng(randomSeed);
  std::uniform_real_distribution<double> u01(0.0, 1.0);
  if (scored.size() > numToRead && explorationEpsilon > 0.0 && u01(rng) < explorationEpsilon) {
    const size_t probeIdx = numToRead + (rng() % (scored.size() - numToRead));
    std::swap(scored[numToRead - 1], scored[probeIdx]);
  }

  std::vector<uint32_t> out;
  out.reserve(numToRead);
  for (uint32_t i = 0; i < numToRead; i++) {
    out.push_back(scored[i].idx);
  }
  return out;
}

// ============================================================================
// KvRepairAgent
// ============================================================================

KvRepairAgent::KvRepairAgent(AgentPolicyConfig cfg)
    : cfg_(cfg) {
  initWarmPriors();
  const uint64_t capBw = cfg_.maxRepairBwBytesPerSec;
  currentAction_.effectiveBwBytesPerSec = capBw;
  currentAction_.emergencyReserveBwBytesPerSec =
      (capBw > 0) ? std::min(cfg_.emergencyReserveBwBytesPerSec, capBw) : cfg_.emergencyReserveBwBytesPerSec;
  currentAction_.effectiveConcurrency = cfg_.maxRepairConcurrency;
}

void KvRepairAgent::initWarmPriors() {
  // Weak domain-informed priors (count=1.5) so initial epochs pick sensible policies while
  // allowing 3-5 observed epochs to rapidly override under non-stationary regime shifts.
  for (size_t c = 0; c < kNumContexts; c++) {
    for (size_t a = 0; a < kNumWeightArms; a++) weightBandit_[c][a] = {1.5, 0.6};
    for (size_t a = 0; a < kNumTopoArms; a++) topoBandit_[c][a] = {1.5, 0.6};
  }
  weightBandit_[static_cast<size_t>(AgentContextRegime::kSteadyBalanced)]
               [static_cast<size_t>(AgentWeightArm::kBalanced)] = {2.0, 1.3};
  weightBandit_[static_cast<size_t>(AgentContextRegime::kShallowHotPrefix)]
               [static_cast<size_t>(AgentWeightArm::kPrefixHeavy)] = {2.0, 1.4};
  weightBandit_[static_cast<size_t>(AgentContextRegime::kDeepReuse)]
               [static_cast<size_t>(AgentWeightArm::kHotnessDeep)] = {2.0, 1.4};
  weightBandit_[static_cast<size_t>(AgentContextRegime::kBurstContended)]
               [static_cast<size_t>(AgentWeightArm::kDurabilityFirst)] = {2.0, 1.25};

  topoBandit_[static_cast<size_t>(AgentContextRegime::kSteadyBalanced)]
             [static_cast<size_t>(AgentTopologyArm::kHelperTreeG2)] = {2.0, 1.3};
  topoBandit_[static_cast<size_t>(AgentContextRegime::kBurstContended)]
             [static_cast<size_t>(AgentTopologyArm::kHelperChainG1)] = {2.0, 1.35};
  topoBandit_[static_cast<size_t>(AgentContextRegime::kStragglerDegraded)]
             [static_cast<size_t>(AgentTopologyArm::kChameleonLatencyTree)] = {2.0, 1.45};
}

void KvRepairAgent::updateConfig(const AgentPolicyConfig &cfg) {
  std::lock_guard<std::mutex> lk(mu_);
  cfg_ = cfg;
}

AgentPolicyConfig KvRepairAgent::getConfig() const {
  std::lock_guard<std::mutex> lk(mu_);
  return cfg_;
}

AgentContextRegime KvRepairAgent::classifyContext(const PassiveTelemetrySnapshot &snap,
                                                  double singleUseRatio,
                                                  double deepReuseRatio) const {
  if (snap.stragglerCount > 0 || snap.stragglerRatio >= cfg_.stragglerRatioThreshold) {
    return AgentContextRegime::kStragglerDegraded;
  }
  if (snap.fgP99Us > 0.85 * cfg_.targetSloP99Us || snap.qpsBurstRatio > 2.5 || snap.throttleRate > 0.03) {
    return AgentContextRegime::kBurstContended;
  }
  if (deepReuseRatio >= 0.30) {
    return AgentContextRegime::kDeepReuse;
  }
  if (singleUseRatio >= 0.65) {
    return AgentContextRegime::kShallowHotPrefix;
  }
  return AgentContextRegime::kSteadyBalanced;
}

double KvRepairAgent::computeEpochReward(const PassiveTelemetrySnapshot &snap) const {
  const double valTerm = std::min(2.0, std::log1p(std::max(0.0, snap.epochRepairValDensity)) / 5.0);
  const double sloExcess = (cfg_.targetSloP99Us > 1.0 && snap.fgP99Us > cfg_.targetSloP99Us)
                               ? ((snap.fgP99Us - cfg_.targetSloP99Us) / cfg_.targetSloP99Us)
                               : 0.0;
  const double sloPenalty = 1.5 * sloExcess * sloExcess;
  const double imbalPenalty = 0.25 * std::max(0.0, snap.loadImbalance - 1.25);
  return std::clamp(0.5 + valTerm - sloPenalty - imbalPenalty, -2.0, 2.5);
}

AgentControlAction KvRepairAgent::maybeStepEpoch(uint64_t nowMs,
                                                 double singleUseRatio,
                                                 double deepReuseRatio,
                                                 bool force) {
  std::lock_guard<std::mutex> lk(mu_);
  if (!force && lastEpochMs_ > 0 && nowMs < lastEpochMs_ + cfg_.epochIntervalMs) {
    return currentAction_;
  }
  lastEpochMs_ = nowMs;

  auto snap = monitor_.snapshotAndResetEpoch(nowMs, cfg_.stragglerRatioThreshold, cfg_.latencyDecayTauMs);

  // 1. Update discounted contextual bandit with reward from previous epoch's chosen arms.
  const double reward = computeEpochReward(snap);
  if (currentAction_.epoch > 0) {
    const size_t prevCtx = static_cast<size_t>(currentAction_.context);
    const size_t prevW = static_cast<size_t>(currentAction_.weightArm);
    const size_t prevT = static_cast<size_t>(currentAction_.topologyArm);
    for (size_t a = 0; a < kNumWeightArms; a++) {
      weightBandit_[prevCtx][a].count = std::max(0.5, weightBandit_[prevCtx][a].count * cfg_.banditDiscountGamma);
      weightBandit_[prevCtx][a].valueSum *= cfg_.banditDiscountGamma;
    }
    weightBandit_[prevCtx][prevW].count += 1.0;
    weightBandit_[prevCtx][prevW].valueSum += reward;

    for (size_t a = 0; a < kNumTopoArms; a++) {
      topoBandit_[prevCtx][a].count = std::max(0.5, topoBandit_[prevCtx][a].count * cfg_.banditDiscountGamma);
      topoBandit_[prevCtx][a].valueSum *= cfg_.banditDiscountGamma;
    }
    topoBandit_[prevCtx][prevT].count += 1.0;
    topoBandit_[prevCtx][prevT].valueSum += reward;
  }

  // 2. Primal-Dual SLO controller + hard circuit breaker with f=m emergency reserve.
  if (snap.fgSamples > 0 && cfg_.targetSloP99Us > 1.0) {
    const double sloErr = (snap.fgP99Us - cfg_.targetSloP99Us) / cfg_.targetSloP99Us;
    dualMu_ = std::clamp(dualMu_ + cfg_.dualStepEta * sloErr, 0.0, cfg_.dualMuMax);
  } else {
    dualMu_ = std::max(0.0, dualMu_ * 0.85);
  }

  const bool circuitBreaker = (snap.fgSamples > 0 && snap.fgP99Us > cfg_.circuitBreakerMult * cfg_.targetSloP99Us) ||
                              (snap.throttleRate > 0.05);

  const uint64_t capBw = cfg_.maxRepairBwBytesPerSec;
  const uint64_t effMinBw =
      (capBw > 0) ? std::min(cfg_.minRepairBwBytesPerSec, std::max<uint64_t>(64ull << 10, capBw / 4)) : 0;
  const uint64_t effEmgBw =
      (capBw > 0) ? std::min(cfg_.emergencyReserveBwBytesPerSec, capBw) : cfg_.emergencyReserveBwBytesPerSec;

  const double bwScale = std::exp(-cfg_.dualDecayKappa * dualMu_);
  uint64_t effBw = (capBw > 0) ? static_cast<uint64_t>(static_cast<double>(capBw) * bwScale) : 0;
  if (capBw > 0) {
    effBw = std::clamp(effBw, effMinBw, capBw);
    if (circuitBreaker) {
      effBw = effMinBw;
    }
  }

  const double concScale = std::exp(-0.5 * cfg_.dualDecayKappa * dualMu_);
  uint32_t effConc = std::clamp<uint32_t>(static_cast<uint32_t>(std::lround(cfg_.maxRepairConcurrency * concScale)),
                                          1u,
                                          cfg_.maxRepairConcurrency);
  if (circuitBreaker) {
    effConc = 1u;
  }

  // Dynamic hedging: hedge k+1 when stragglers appear and cluster is not saturated.
  uint32_t dynExtra = 0;
  if (cfg_.enableDynamicHedging && !circuitBreaker &&
      (snap.stragglerCount > 0 || snap.stragglerRatio >= cfg_.stragglerRatioThreshold) && snap.qpsBurstRatio < 3.0) {
    dynExtra = 1;
  }

  // 3. Classify current context and select weight & topology arms via Discounted UCB1.
  const AgentContextRegime ctx = classifyContext(snap, singleUseRatio, deepReuseRatio);
  const size_t cIdx = static_cast<size_t>(ctx);

  auto pickBestArm = [&](const auto &arms, size_t nArms) -> size_t {
    double totalN = 0.0;
    for (size_t i = 0; i < nArms; i++) totalN += arms[i].count;
    const double logN = std::log(1.0 + std::max(1.0, totalN));
    size_t best = 0;
    double bestScore = -1e18;
    for (size_t i = 0; i < nArms; i++) {
      const double mean = arms[i].valueSum / std::max(1e-6, arms[i].count);
      const double bonus = cfg_.banditUcbBeta * std::sqrt(logN / std::max(1e-6, arms[i].count));
      if (mean + bonus > bestScore) {
        bestScore = mean + bonus;
        best = i;
      }
    }
    return best;
  };

  AgentControlAction next;
  next.epoch = currentAction_.epoch + 1;
  next.timestampMs = nowMs;
  next.context = ctx;
  next.weightArm = static_cast<AgentWeightArm>(pickBestArm(weightBandit_[cIdx], kNumWeightArms));
  next.topologyArm = static_cast<AgentTopologyArm>(pickBestArm(topoBandit_[cIdx], kNumTopoArms));
  next.effectiveBwBytesPerSec = effBw;
  next.emergencyReserveBwBytesPerSec = effEmgBw;
  next.effectiveConcurrency = effConc;
  next.dynamicExtraFragments = dynExtra;
  next.circuitBreakerActive = circuitBreaker;
  next.dualMu = dualMu_;
  next.lastReward = reward;
  next.telemetry = snap;

  currentAction_ = next;
  auditTrail_.push_back(next);
  if (auditTrail_.size() > kMaxAuditRecords) {
    auditTrail_.pop_front();
  }
  return currentAction_;
}

AgentControlAction KvRepairAgent::currentAction() const {
  std::lock_guard<std::mutex> lk(mu_);
  return currentAction_;
}

std::vector<AgentControlAction> KvRepairAgent::getAuditTrail() const {
  std::lock_guard<std::mutex> lk(mu_);
  return {auditTrail_.begin(), auditTrail_.end()};
}

std::string KvRepairAgent::dumpAuditLogJsonl() const {
  auto records = getAuditTrail();
  std::string out;
  out.reserve(records.size() * 256);
  for (const auto &r : records) {
    out += fmt::format(
        "{{\"epoch\":{},\"ts_ms\":{},\"context\":\"{}\",\"weight_arm\":\"{}\",\"topo_arm\":\"{}\","
        "\"p50_us\":{:.1f},\"p95_us\":{:.1f},\"p99_us\":{:.1f},\"stragglers\":{},\"straggler_ratio\":{:.2f},"
        "\"load_imbal\":{:.2f},\"dual_mu\":{:.3f},\"bw_mbps\":{:.1f},\"conc\":{},\"extra_frags\":{},"
        "\"cb\":{},\"reward\":{:.3f}}}\n",
        r.epoch,
        r.timestampMs,
        regimeName(r.context),
        weightArmName(r.weightArm),
        topoArmName(r.topologyArm),
        r.telemetry.fgP50Us,
        r.telemetry.fgP95Us,
        r.telemetry.fgP99Us,
        r.telemetry.stragglerCount,
        r.telemetry.stragglerRatio,
        r.telemetry.loadImbalance,
        r.dualMu,
        static_cast<double>(r.effectiveBwBytesPerSec) / (1024.0 * 1024.0),
        r.effectiveConcurrency,
        r.dynamicExtraFragments,
        r.circuitBreakerActive ? "true" : "false",
        r.lastReward);
  }
  return out;
}

}  // namespace hf3fs::kvcache
