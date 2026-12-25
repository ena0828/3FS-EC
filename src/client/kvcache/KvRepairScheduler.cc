#include "client/kvcache/KvRepairScheduler.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <functional>

namespace hf3fs::kvcache {

namespace {
constexpr double kTauFastMs = 15000.0;
constexpr double kTauSlowMs = 300000.0;
constexpr double kFreshHalfLifeMs = 60000.0;
constexpr size_t kMaxTrackedChildHashes = 256;
}  // namespace

PrefixHealthIndex::PrefixHealthIndex(size_t maxBlocks, size_t maxRoots)
    : maxBlocksPerShard_(std::max<size_t>(64, maxBlocks / kNumShards)),
      maxRootsPerShard_(std::max<size_t>(32, maxRoots / kNumShards)) {}

uint64_t PrefixHealthIndex::nowSteadyMs() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

size_t PrefixHealthIndex::shardIndex(const std::string &k) { return std::hash<std::string>{}(k) & (kNumShards - 1); }

std::string PrefixHealthIndex::makeScopedKey(const std::string &table, const std::string &k) {
  std::string out;
  out.reserve(table.size() + 1 + k.size());
  out.append(table);
  out.push_back(':');
  out.append(k);
  return out;
}

double PrefixHealthIndex::computeQuadraticRecompCost(uint32_t depth,
                                                     uint32_t maxDepth,
                                                     uint32_t fanOut,
                                                     double quadAlpha) {
  const double d = static_cast<double>(depth);
  const double dEff = static_cast<double>(std::max(depth, maxDepth));
  const double suffixBlocks = (dEff - d) + 1.0;
  // Causal self-attention recomputation over suffix [d .. dEff] scales quadratically:
  // Sum_{j=d}^{dEff} (j + 1) = suffixBlocks * (dEff + d + 2) / 2.
  const double meanContextPos = 0.5 * (dEff + d + 2.0);
  const double perReqCost = suffixBlocks * (1.0 + quadAlpha * meanContextPos);
  const double fanoutAmp = 1.0 + std::log2(1.0 + static_cast<double>(fanOut));
  return perReqCost * fanoutAmp;
}

void PrefixHealthIndex::recordAccess(const std::string &table,
                                     const KvBlobKey &key,
                                     const KvCacheBlobMeta &meta,
                                     flat::ChainId crChainId,
                                     uint64_t nowMs,
                                     bool isWrite) {
  accessesRecorded_.fetch_add(1, std::memory_order_relaxed);
  const std::string scopedKey = makeScopedKey(table, key.key);
  const std::string scopedRoot = makeScopedKey(table, key.root);
  const uint32_t depth = std::max(key.depth, meta.depth);

  bool wasAlreadySeen = false;
  // 1. Update block shard entry.
  {
    auto &shard = blockShards_[shardIndex(scopedKey)];
    std::lock_guard<std::mutex> lk(shard.mu);
    auto it = shard.map.find(scopedKey);
    if (it == shard.map.end()) {
      if (shard.map.size() >= maxBlocksPerShard_ && !shard.lru.empty()) {
        const std::string victim = shard.lru.back();
        shard.lru.pop_back();
        shard.map.erase(victim);
      }
      shard.lru.push_front(scopedKey);
      BlockEntry e;
      e.fullKey = scopedKey;
      e.logicalKey = key.key;
      e.root = key.root;
      e.parentKey = meta.parentKey;
      e.depth = depth;
      e.blobLength = meta.length;
      e.crChainId = crChainId;
      e.createTimeMs = nowMs;
      e.lastAccessMs = nowMs;
      // Writes initialize read count to 0 so the first degraded read observes accessCount == 1 (single-use).
      e.observedAccesses = isWrite ? 0u : std::max<uint32_t>(1u, meta.accessCount);
      e.ewmaFast = isWrite ? 0.25 : 1.0;
      e.ewmaSlow = isWrite ? 0.25 : 1.0;
      e.lruIt = shard.lru.begin();
      shard.map.emplace(scopedKey, std::move(e));
    } else {
      auto &e = it->second;
      wasAlreadySeen = (!isWrite && e.observedAccesses >= 1);
      const double dt = (nowMs > e.lastAccessMs) ? static_cast<double>(nowMs - e.lastAccessMs) : 0.0;
      if (!isWrite) {
        e.ewmaFast = e.ewmaFast * std::exp(-dt / kTauFastMs) + 1.0;
        e.ewmaSlow = e.ewmaSlow * std::exp(-dt / kTauSlowMs) + 1.0;
        e.observedAccesses = std::max(e.observedAccesses + 1u, meta.accessCount);
      }
      e.lastAccessMs = nowMs;
      if (e.parentKey.empty() && !meta.parentKey.empty()) e.parentKey = meta.parentKey;
      if (meta.length > 0) e.blobLength = meta.length;
      if (crChainId.toUnderType() != 0) e.crChainId = crChainId;
      shard.lru.splice(shard.lru.begin(), shard.lru, e.lruIt);
    }
  }

  // 2. Update root shard stats (maxObservedDepth + deep-block reuse ratio for depth >= 2).
  {
    auto &rShard = rootShards_[shardIndex(scopedRoot)];
    std::lock_guard<std::mutex> lk(rShard.mu);
    auto it = rShard.map.find(scopedRoot);
    const bool isReusedRead = !isWrite && (wasAlreadySeen || meta.accessCount > 1);
    if (it == rShard.map.end()) {
      if (rShard.map.size() >= maxRootsPerShard_ && !rShard.lru.empty()) {
        const std::string victim = rShard.lru.back();
        rShard.lru.pop_back();
        rShard.map.erase(victim);
      }
      rShard.lru.push_front(scopedRoot);
      RootEntry re;
      re.fullRoot = scopedRoot;
      re.maxObservedDepth = depth;
      re.totalAccesses = isWrite ? 0 : 1;
      re.reusedAccesses = isReusedRead ? 1 : 0;
      re.deepTotalAccesses = (!isWrite && depth >= 2) ? 1 : 0;
      re.deepReusedAccesses = (isReusedRead && depth >= 2) ? 1 : 0;
      re.lastAccessMs = nowMs;
      re.lruIt = rShard.lru.begin();
      rShard.map.emplace(scopedRoot, std::move(re));
    } else {
      auto &re = it->second;
      re.maxObservedDepth = std::max(re.maxObservedDepth, depth);
      if (!isWrite) {
        re.totalAccesses++;
        if (depth >= 2) re.deepTotalAccesses++;
        if (isReusedRead) {
          re.reusedAccesses++;
          if (depth >= 2) re.deepReusedAccesses++;
        }
      }
      re.lastAccessMs = nowMs;
      rShard.lru.splice(rShard.lru.begin(), rShard.lru, re.lruIt);
    }
  }

  // 3. Increment parent's observed fan-out if parentKey is set.
  if (!meta.parentKey.empty()) {
    const std::string scopedParent = makeScopedKey(table, meta.parentKey);
    const uint64_t childHash = std::hash<std::string>{}(scopedKey);
    auto &pShard = blockShards_[shardIndex(scopedParent)];
    std::lock_guard<std::mutex> lk(pShard.mu);
    auto it = pShard.map.find(scopedParent);
    if (it != pShard.map.end()) {
      auto &pe = it->second;
      if (pe.seenChildHashes.size() < kMaxTrackedChildHashes) {
        if (pe.seenChildHashes.insert(childHash).second) {
          pe.observedFanOut++;
        }
      } else if (!pe.seenChildHashes.contains(childHash)) {
        pe.observedFanOut++;
      }
    }
  }
}

KvRepairDecision PrefixHealthIndex::evaluate(const std::string &table,
                                             const KvBlobKey &key,
                                             const KvCacheBlobMeta &meta,
                                             uint32_t missingCount,
                                             uint32_t parityCount,
                                             uint64_t repairBytes,
                                             uint64_t nowMs,
                                             double queueUtilization,
                                             const KvRepairWeights &w) {
  decisionsEvaluated_.fetch_add(1, std::memory_order_relaxed);
  const std::string scopedKey = makeScopedKey(table, key.key);
  const std::string scopedRoot = makeScopedKey(table, key.root);
  const uint32_t depth = std::max(key.depth, meta.depth);

  double ewmaFast = 1.0;
  double ewmaSlow = 1.0;
  uint32_t observedAccesses = std::max<uint32_t>(1u, meta.accessCount);
  uint32_t fanOut = 0;
  uint64_t lastAccessMs = nowMs;

  {
    auto &shard = blockShards_[shardIndex(scopedKey)];
    std::lock_guard<std::mutex> lk(shard.mu);
    auto it = shard.map.find(scopedKey);
    if (it != shard.map.end()) {
      const auto &e = it->second;
      const double dt = (nowMs > e.lastAccessMs) ? static_cast<double>(nowMs - e.lastAccessMs) : 0.0;
      ewmaFast = e.ewmaFast * std::exp(-dt / kTauFastMs);
      ewmaSlow = e.ewmaSlow * std::exp(-dt / kTauSlowMs);
      observedAccesses = std::max(observedAccesses, e.observedAccesses);
      fanOut = e.observedFanOut;
      lastAccessMs = e.lastAccessMs;
    }
  }

  uint32_t maxRootDepth = depth;
  double rootReuseRatio = 0.0;
  {
    auto &rShard = rootShards_[shardIndex(scopedRoot)];
    std::lock_guard<std::mutex> lk(rShard.mu);
    auto it = rShard.map.find(scopedRoot);
    if (it != rShard.map.end()) {
      maxRootDepth = std::max(depth, it->second.maxObservedDepth);
      if (it->second.deepTotalAccesses > 0) {
        rootReuseRatio =
            static_cast<double>(it->second.deepReusedAccesses) / static_cast<double>(it->second.deepTotalAccesses);
      }
    }
  }

  KvRepairDecision dec;
  dec.observedFanOut = fanOut;
  dec.maxRootDepth = maxRootDepth;
  dec.rootReuseRatio = rootReuseRatio;
  dec.isEmergency = (parityCount > 0 && missingCount >= parityCount);

  // Failure-proximity hazard h_risk(f, m).
  if (dec.isEmergency) {
    dec.hazard = w.criticalHazardMult;
  } else {
    const double denom = static_cast<double>(std::max<uint32_t>(1u, parityCount > 1 ? parityCount - 1 : 1));
    dec.hazard = 1.0 + w.degradedHazardSlope * static_cast<double>(missingCount > 1 ? missingCount - 1 : 0) / denom;
  }

  // Normalized dual-timescale hotness H(b).
  const double rawHot =
      0.65 * ewmaFast + 0.35 * ewmaSlow + 0.25 * std::log2(1.0 + static_cast<double>(observedAccesses));
  dec.hotness = std::log2(1.0 + std::max(0.0, rawHot));

  // Quadratic Prefill recomputation cost C_recomp(b), log-compressed for balanced multi-term fusion.
  dec.recompCost = computeQuadraticRecompCost(depth, maxRootDepth, fanOut, w.quadAlpha);
  const double normRecomp = std::log2(1.0 + dec.recompCost);

  // Freshness decay factor Phi_fresh(b).
  const double ageMs = (nowMs > lastAccessMs) ? static_cast<double>(nowMs - lastAccessMs) : 0.0;
  dec.freshness = std::exp(-ageMs / kFreshHalfLifeMs);

  // Value-density score per normalized repair byte.
  const double costNorm = std::max(1.0, static_cast<double>(repairBytes) / std::max(1.0, w.refRepairBytes));
  const double riskFactor = (w.wRisk > 0.0) ? std::pow(dec.hazard, w.wRisk) : 1.0;
  const double baseVal = w.wHot * dec.hotness + w.wRecomp * normRecomp + w.wFresh * dec.freshness;
  dec.score = (riskFactor * std::max(0.01, baseVal)) / costNorm;

  // Single-use cold block admission gate:
  // Defer/skip non-emergency ephemeral leaf blocks (accessCount <= threshold, fanOut == 0, depth >= minDepth)
  // unless the root shows high reuse (Qwen-Coder / FreeInference) or the queue is nearly idle.
  const bool looksColdSingleUse = (observedAccesses <= w.coldBlockMaxAccessCount) && (fanOut == 0) &&
                                  (depth >= w.coldBlockMinDepth) && (rootReuseRatio < w.highReuseRootThreshold);
  if (w.enableColdGate && looksColdSingleUse && !dec.isEmergency) {
    if (queueUtilization < w.coldGateBypassQueueUtil) {
      dec.admit = true;
      opportunisticColdAdmitted_.fetch_add(1, std::memory_order_relaxed);
    } else {
      dec.admit = false;
      dec.gatedColdSingleUse = true;
      gatedColdSingleUse_.fetch_add(1, std::memory_order_relaxed);
      std::lock_guard<std::mutex> lk(scoreMu_);
      totalGatedRecompScore_ += dec.recompCost;
      return dec;
    }
  }

  dec.admit = true;
  admitted_.fetch_add(1, std::memory_order_relaxed);
  if (dec.isEmergency) {
    emergencyAdmitted_.fetch_add(1, std::memory_order_relaxed);
  }
  {
    std::lock_guard<std::mutex> lk(scoreMu_);
    totalAdmittedRecompScore_ += dec.recompCost;
  }
  return dec;
}

std::vector<AncestorCandidate> PrefixHealthIndex::collectShallowAncestors(const std::string &table,
                                                                          const KvBlobKey &key,
                                                                          uint32_t maxHops,
                                                                          uint32_t minFanOut) const {
  std::vector<AncestorCandidate> out;
  if (maxHops == 0 || key.depth == 0) {
    return out;
  }

  std::string curScoped = makeScopedKey(table, key.key);
  const std::string scopedRoot = makeScopedKey(table, key.root);
  uint32_t maxRootDepth = key.depth;
  {
    auto &rShard = rootShards_[shardIndex(scopedRoot)];
    std::lock_guard<std::mutex> lk(rShard.mu);
    auto it = rShard.map.find(scopedRoot);
    if (it != rShard.map.end()) {
      maxRootDepth = std::max(maxRootDepth, it->second.maxObservedDepth);
    }
  }

  for (uint32_t hop = 0; hop < maxHops; hop++) {
    std::string nextParentLogical;
    {
      auto &shard = blockShards_[shardIndex(curScoped)];
      std::lock_guard<std::mutex> lk(shard.mu);
      auto it = shard.map.find(curScoped);
      if (it == shard.map.end() || it->second.parentKey.empty()) {
        break;
      }
      nextParentLogical = it->second.parentKey;
    }
    const std::string parentScoped = makeScopedKey(table, nextParentLogical);
    auto &pShard = blockShards_[shardIndex(parentScoped)];
    std::lock_guard<std::mutex> lk(pShard.mu);
    auto pit = pShard.map.find(parentScoped);
    if (pit == pShard.map.end()) {
      break;
    }
    const auto &pe = pit->second;
    if (pe.observedFanOut >= minFanOut || pe.depth == 0) {
      AncestorCandidate cand;
      cand.key = KvBlobKey(pe.logicalKey, pe.root, pe.depth);
      cand.crChainId = pe.crChainId;
      cand.observedFanOut = pe.observedFanOut;
      cand.estimatedRecompCost = computeQuadraticRecompCost(pe.depth, maxRootDepth, pe.observedFanOut, 0.15);
      out.push_back(std::move(cand));
      cascadeCandidatesFound_.fetch_add(1, std::memory_order_relaxed);
    }
    curScoped = parentScoped;
    if (pe.depth == 0) break;
  }
  return out;
}

std::vector<AncestorCandidate> PrefixHealthIndex::collectTopPriorityBlocks(const std::string &table,
                                                                           size_t maxCount,
                                                                           uint64_t nowMs,
                                                                           const KvRepairWeights &w) const {
  std::vector<std::pair<double, AncestorCandidate>> scored;
  if (maxCount == 0) return {};
  const std::string prefix = table + ":";

  // Snapshot root maxObservedDepth once to avoid nested shard locks.
  std::unordered_map<std::string, uint32_t> rootDepthMap;
  for (const auto &rShard : rootShards_) {
    std::lock_guard<std::mutex> lk(rShard.mu);
    for (const auto &[k, re] : rShard.map) {
      if (k.starts_with(prefix)) {
        rootDepthMap[k] = re.maxObservedDepth;
      }
    }
  }

  for (const auto &shard : blockShards_) {
    std::lock_guard<std::mutex> lk(shard.mu);
    for (const auto &[scopedKey, e] : shard.map) {
      if (!scopedKey.starts_with(prefix)) continue;
      if (e.observedAccesses == 0) continue;
      if (e.observedAccesses <= 1 && e.depth >= w.coldBlockMinDepth && e.observedFanOut < 2) continue;
      const std::string scopedRoot = makeScopedKey(table, e.root);
      auto rit = rootDepthMap.find(scopedRoot);
      const uint32_t maxRootDepth = (rit != rootDepthMap.end()) ? std::max(e.depth, rit->second) : e.depth;
      const double dt = (nowMs > e.lastAccessMs) ? static_cast<double>(nowMs - e.lastAccessMs) : 0.0;
      const double ef = e.ewmaFast * std::exp(-dt / kTauFastMs);
      const double es = e.ewmaSlow * std::exp(-dt / kTauSlowMs);
      const double rawHot = 0.65 * ef + 0.35 * es + 0.25 * std::log2(1.0 + static_cast<double>(e.observedAccesses));
      const double hot = std::log2(1.0 + std::max(0.0, rawHot));
      const double recomp = computeQuadraticRecompCost(e.depth, maxRootDepth, e.observedFanOut, w.quadAlpha);
      const double fresh = std::exp(-dt / kFreshHalfLifeMs);
      const double score = w.wHot * hot + w.wRecomp * std::log2(1.0 + recomp) + w.wFresh * fresh;
      AncestorCandidate c;
      c.key = KvBlobKey(e.logicalKey, e.root, e.depth);
      c.crChainId = e.crChainId;
      c.observedFanOut = e.observedFanOut;
      c.estimatedRecompCost = recomp;
      scored.emplace_back(score, std::move(c));
    }
  }

  if (scored.size() > maxCount) {
    std::nth_element(scored.begin(), scored.begin() + maxCount, scored.end(), [](const auto &a, const auto &b) {
      return a.first > b.first;
    });
    scored.resize(maxCount);
  }
  std::sort(scored.begin(), scored.end(), [](const auto &a, const auto &b) { return a.first > b.first; });

  std::vector<AncestorCandidate> out;
  out.reserve(scored.size());
  for (auto &[_, cand] : scored) {
    out.push_back(std::move(cand));
  }
  return out;
}

PrefixHealthIndex::WorkloadProfile PrefixHealthIndex::snapshotWorkloadProfile() const {
  WorkloadProfile wp;
  uint64_t totalBlocks = 0;
  uint64_t singleUseBlocks = 0;
  for (const auto &shard : blockShards_) {
    std::lock_guard<std::mutex> lk(shard.mu);
    for (const auto &[_, e] : shard.map) {
      totalBlocks++;
      if (e.observedAccesses <= 1 && e.observedFanOut == 0) {
        singleUseBlocks++;
      }
    }
  }
  uint64_t totalRoots = 0;
  uint64_t sumMaxDepth = 0;
  uint64_t totalReused = 0;
  uint64_t deepReused = 0;
  for (const auto &rShard : rootShards_) {
    std::lock_guard<std::mutex> lk(rShard.mu);
    for (const auto &[_, re] : rShard.map) {
      totalRoots++;
      sumMaxDepth += re.maxObservedDepth;
      totalReused += re.reusedAccesses;
      deepReused += re.deepReusedAccesses;
    }
  }
  wp.trackedBlocks = totalBlocks;
  wp.singleUseRatio =
      (totalBlocks > 0) ? (static_cast<double>(singleUseBlocks) / static_cast<double>(totalBlocks)) : 0.0;
  wp.deepReuseRatio = (totalReused > 0) ? (static_cast<double>(deepReused) / static_cast<double>(totalReused)) : 0.0;
  wp.meanMaxDepth = (totalRoots > 0) ? (static_cast<double>(sumMaxDepth) / static_cast<double>(totalRoots)) : 0.0;
  return wp;
}

void PrefixHealthIndex::clear() {
  for (auto &shard : blockShards_) {
    std::lock_guard<std::mutex> lk(shard.mu);
    shard.map.clear();
    shard.lru.clear();
  }
  for (auto &rShard : rootShards_) {
    std::lock_guard<std::mutex> lk(rShard.mu);
    rShard.map.clear();
    rShard.lru.clear();
  }
  accessesRecorded_.store(0, std::memory_order_relaxed);
  decisionsEvaluated_.store(0, std::memory_order_relaxed);
  admitted_.store(0, std::memory_order_relaxed);
  gatedColdSingleUse_.store(0, std::memory_order_relaxed);
  emergencyAdmitted_.store(0, std::memory_order_relaxed);
  opportunisticColdAdmitted_.store(0, std::memory_order_relaxed);
  evictedLowPriority_.store(0, std::memory_order_relaxed);
  priorityUpgraded_.store(0, std::memory_order_relaxed);
  cascadeCandidatesFound_.store(0, std::memory_order_relaxed);
  {
    std::lock_guard<std::mutex> lk(scoreMu_);
    totalAdmittedRecompScore_ = 0.0;
    totalGatedRecompScore_ = 0.0;
  }
}

KvSchedulerStats PrefixHealthIndex::getStats() const {
  KvSchedulerStats st;
  st.accessesRecorded = accessesRecorded_.load(std::memory_order_relaxed);
  st.decisionsEvaluated = decisionsEvaluated_.load(std::memory_order_relaxed);
  st.admitted = admitted_.load(std::memory_order_relaxed);
  st.gatedColdSingleUse = gatedColdSingleUse_.load(std::memory_order_relaxed);
  st.emergencyAdmitted = emergencyAdmitted_.load(std::memory_order_relaxed);
  st.opportunisticColdAdmitted = opportunisticColdAdmitted_.load(std::memory_order_relaxed);
  st.evictedLowPriority = evictedLowPriority_.load(std::memory_order_relaxed);
  st.priorityUpgraded = priorityUpgraded_.load(std::memory_order_relaxed);
  st.cascadeCandidatesFound = cascadeCandidatesFound_.load(std::memory_order_relaxed);
  for (const auto &shard : blockShards_) {
    std::lock_guard<std::mutex> lk(shard.mu);
    st.trackedBlocks += shard.map.size();
  }
  for (const auto &rShard : rootShards_) {
    std::lock_guard<std::mutex> lk(rShard.mu);
    st.trackedRoots += rShard.map.size();
  }
  {
    std::lock_guard<std::mutex> lk(scoreMu_);
    st.totalAdmittedRecompScore = totalAdmittedRecompScore_;
    st.totalGatedRecompScore = totalGatedRecompScore_;
  }
  return st;
}

}  // namespace hf3fs::kvcache
