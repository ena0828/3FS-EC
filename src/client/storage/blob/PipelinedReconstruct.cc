#include "client/storage/blob/PipelinedReconstruct.h"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <folly/experimental/coro/Collect.h>
#include <folly/logging/xlog.h>
#include <set>
#include <utility>

#include "common/net/ib/RDMABuf.h"
#include "common/utils/StatusCode.h"
#include "erasure_coding/IsalErasureCodeHelper.h"

namespace hf3fs::storage::client::blob {

namespace {

using Clock = std::chrono::steady_clock;

struct ResolvedHelper {
  uint32_t fragmentIdx = 0;
  VersionedChainId vChainId{};
  NodeId nodeId{};
  double estLatencyUs = 0.0;
};

Result<std::vector<ResolvedHelper>> selectHealthyHelpers(
    const std::shared_ptr<const hf3fs::client::RoutingInfo> &routing,
    const std::vector<flat::ChainId> &ecChains,
    const std::vector<uint32_t> &targetIndices,
    uint32_t k,
    const EcRepairPlanConfig &planCfg) {
  if (!routing || !routing->raw()) {
    return makeError(StorageClientCode::kRoutingError, "reconstructFragmentsPipelined: routing info unavailable");
  }
  std::set<uint32_t> targetSet(targetIndices.begin(), targetIndices.end());
  std::vector<ResolvedHelper> candidates;
  candidates.reserve(ecChains.size());

  for (uint32_t i = 0; i < ecChains.size(); i++) {
    if (targetSet.contains(i)) continue;
    const auto *ci = routing->raw()->getChain(ecChains[i]);
    if (!ci) continue;
    for (const auto &t : ci->targets) {
      if (t.publicState != flat::PublicTargetState::SERVING) continue;
      const auto *ti = routing->raw()->getTarget(t.targetId);
      if (!ti || !ti->nodeId) continue;
      ResolvedHelper h;
      h.fragmentIdx = i;
      h.vChainId = VersionedChainId{ci->chainId, ci->chainVersion};
      h.nodeId = *ti->nodeId;
      auto latIt = planCfg.chainLatencyUs.find(ci->chainId.toUnderType());
      h.estLatencyUs = (latIt != planCfg.chainLatencyUs.end()) ? latIt->second : 0.0;
      candidates.push_back(h);
      break;
    }
  }

  if (candidates.size() < k) {
    return MAKE_ERROR_F(StorageClientCode::kChainUnavailable,
                        "reconstructFragmentsPipelined: only {} healthy helpers, need {}",
                        candidates.size(),
                        k);
  }

  if (planCfg.topology == EcRepairTopology::kAdaptiveLatencyTree && !planCfg.chainLatencyUs.empty()) {
    // Sort ascending by passive EWMA latency so fastest helpers are selected (avoiding stragglers
    // when > k helpers are healthy) and placed closest to the combine tree root!
    std::stable_sort(candidates.begin(), candidates.end(), [](const ResolvedHelper &a, const ResolvedHelper &b) {
      return a.estLatencyUs < b.estLatencyUs;
    });
  }
  candidates.resize(k);
  return candidates;
}

std::vector<EcRepairTreeNode> buildCombineTreeNodes(const std::vector<ResolvedHelper> &helpers,
                                                    const ChunkId &chunkId,
                                                    const ETag &expectedEtag,
                                                    const std::vector<uint8_t> &coeffsRowMajor,
                                                    uint32_t numTargets,
                                                    uint32_t fanout) {
  const uint32_t k = static_cast<uint32_t>(helpers.size());
  const uint32_t g = std::max(1u, fanout);
  std::vector<EcRepairTreeNode> nodes(k);
  for (uint32_t i = 0; i < k; i++) {
    nodes[i].vChainId = helpers[i].vChainId;
    nodes[i].chunkId = chunkId;
    nodes[i].expectedEtag = expectedEtag;
    nodes[i].coeffs.resize(numTargets);
    for (uint32_t t = 0; t < numTargets; t++) {
      nodes[i].coeffs[t] = coeffsRowMajor[static_cast<size_t>(t) * k + i];
    }
  }
  // BFS g-ary tree: node i is parent of [i*g + 1 .. min(k-1, (i+1)*g)].
  // When helpers are sorted ascending by latency (kAdaptiveLatencyTree), fastest nodes sit near
  // root (index 0) and slowest nodes sit at the leaves!
  for (uint32_t i = 0; i < k; i++) {
    for (uint32_t c = 1; c <= g; c++) {
      const uint32_t childIdx = i * g + c;
      if (childIdx < k) {
        nodes[i].childIndices.push_back(childIdx);
      }
    }
  }
  return nodes;
}

CoTryTask<EcRepairResult> runCentralizedOrBatched(StorageClientImpl &client,
                                                  const std::vector<ResolvedHelper> &helpers,
                                                  const ChunkId &fragmentChunkId,
                                                  const ETag &expectedEtag,
                                                  erasure_coding::IsalErasureCodeHelper &ecHelper,
                                                  uint32_t fragmentLength,
                                                  const std::vector<uint32_t> &targetIndices,
                                                  const flat::UserInfo &userInfo,
                                                  const EcRepairPlanConfig &planCfg,
                                                  Clock::time_point startTs,
                                                  bool usedFallback) {
  const uint32_t k = static_cast<uint32_t>(helpers.size());
  const uint32_t f = static_cast<uint32_t>(targetIndices.size());

  uint32_t sliceLen = fragmentLength;
  if (planCfg.topology == EcRepairTopology::kCreditBatchedPipeline && planCfg.subChunkBytes > 0 &&
      planCfg.subChunkBytes < fragmentLength) {
    sliceLen = planCfg.subChunkBytes;
  }

  const uint32_t numSlices = (fragmentLength + sliceLen - 1) / sliceLen;
  const uint32_t maxCredits = std::max(k, planCfg.maxCreditSlots);
  // Strictly bound concurrent in-flight sub-chunk reads so waveSlices * k <= maxCredits (3FS FAST §7).
  const uint32_t maxWavesInFlight =
      (planCfg.topology == EcRepairTopology::kCreditBatchedPipeline) ? std::max(1u, maxCredits / k) : 1u;

  EcRepairResult out;
  out.reconstructedFragments.resize(f);
  for (uint32_t t = 0; t < f; t++) {
    out.reconstructedFragments[t].resize(fragmentLength);
  }
  out.checksums.resize(f);

  std::vector<uint32_t> srcIndices(k);
  for (uint32_t i = 0; i < k; i++) {
    srcIndices[i] = helpers[i].fragmentIdx;
  }

  ReadOptions readOpts;
  readOpts.set_enableChecksum(true);

  uint32_t wavesExecuted = 0;
  uint32_t peakCredits = 0;
  uint64_t totalInbound = 0;

  for (uint32_t sliceStart = 0; sliceStart < numSlices; sliceStart += maxWavesInFlight) {
    const uint32_t batchSlices = std::min(maxWavesInFlight, numSlices - sliceStart);
    const uint32_t totalOps = batchSlices * k;
    peakCredits = std::max(peakCredits, totalOps);
    wavesExecuted++;

    // Single contiguous staging buffer for this wave (1 MR registration).
    size_t waveBytes = 0;
    std::vector<uint32_t> sliceOffsets(batchSlices);
    std::vector<uint32_t> sliceLens(batchSlices);
    for (uint32_t s = 0; s < batchSlices; s++) {
      const uint32_t off = (sliceStart + s) * sliceLen;
      const uint32_t len = std::min(sliceLen, fragmentLength - off);
      sliceOffsets[s] = off;
      sliceLens[s] = len;
      waveBytes += static_cast<size_t>(len) * k;
    }

    std::vector<uint8_t> waveBuf(waveBytes);
    auto regBuf = client.registerIOBuffer(waveBuf.data(), waveBuf.size());
    CO_RETURN_ON_ERROR(regBuf);

    std::vector<ReadIO> reads;
    reads.reserve(totalOps);
    std::vector<size_t> opBufOffsets;
    opBufOffsets.reserve(totalOps);

    size_t cursor = 0;
    for (uint32_t s = 0; s < batchSlices; s++) {
      for (uint32_t i = 0; i < k; i++) {
        opBufOffsets.push_back(cursor);
        reads.push_back(client.createReadIO(helpers[i].vChainId.chainId,
                                            fragmentChunkId,
                                            sliceOffsets[s],
                                            sliceLens[s],
                                            waveBuf.data() + cursor,
                                            &*regBuf));
        cursor += sliceLens[s];
      }
    }

    CO_RETURN_ON_ERROR(co_await client.batchRead(reads, userInfo, readOpts));

    for (size_t opIdx = 0; opIdx < reads.size(); opIdx++) {
      if (!reads[opIdx].status()) {
        co_return makeError(reads[opIdx].status());
      }
      if (!expectedEtag.empty() && reads[opIdx].result.etag != expectedEtag) {
        co_return makeError(StorageClientCode::kChunkETagMismatch, "centralized reconstruct etag mismatch");
      }
      if (!reads[opIdx].result.allocatedBuf.data.empty()) {
        std::memcpy(waveBuf.data() + opBufOffsets[opIdx],
                    reads[opIdx].result.allocatedBuf.data.data(),
                    reads[opIdx].length);
      }
      totalInbound += reads[opIdx].length;
    }

    // Batch-decode all f targets for each slice in this wave.
    for (uint32_t s = 0; s < batchSlices; s++) {
      const uint8_t *srcPtrs[256];
      uint8_t *dstPtrs[256];
      for (uint32_t i = 0; i < k; i++) {
        srcPtrs[i] = waveBuf.data() + opBufOffsets[s * k + i];
      }
      for (uint32_t t = 0; t < f; t++) {
        dstPtrs[t] = out.reconstructedFragments[t].data() + sliceOffsets[s];
      }
      CO_RETURN_ON_ERROR(
          ecHelper.reconstructBatch(targetIndices.data(), f, srcPtrs, srcIndices.data(), k, sliceLens[s], dstPtrs));
    }
  }

  for (uint32_t t = 0; t < f; t++) {
    out.checksums[t] = ChecksumInfo::create(ChecksumType::CRC32C, out.reconstructedFragments[t].data(), fragmentLength);
  }

  out.metrics.elapsedUs = std::chrono::duration<double, std::micro>(Clock::now() - startTs).count();
  out.metrics.coordinatorInboundBytes = totalInbound;
  out.metrics.subtreeWireBytes = totalInbound;
  out.metrics.totalDiskReadBytes = totalInbound;
  out.metrics.maxHopDepth = 1;
  out.metrics.peakCreditSlotsUsed = peakCredits;
  out.metrics.wavesExecuted = wavesExecuted;
  out.metrics.usedFallback = usedFallback;
  out.metrics.effectiveTopology = usedFallback ? EcRepairTopology::kCentralized : planCfg.topology;
  co_return out;
}

}  // namespace

CoTryTask<EcRepairResult> reconstructFragmentsPipelined(StorageClientImpl &client,
                                                        const std::vector<flat::ChainId> &ecChains,
                                                        const ChunkId &fragmentChunkId,
                                                        const ETag &expectedEtag,
                                                        const erasure_coding::EncodingArgs &encodingArgs,
                                                        uint32_t fragmentLength,
                                                        const std::vector<uint32_t> &targetIndices,
                                                        const flat::UserInfo &userInfo,
                                                        const EcRepairPlanConfig &planCfg) {
  const auto startTs = Clock::now();
  const uint32_t k = encodingArgs.dataFragments;
  const uint32_t m = encodingArgs.parityFragments;
  const uint32_t total = k + m;
  const uint32_t f = static_cast<uint32_t>(targetIndices.size());

  if (f == 0 || f > m || ecChains.size() != total || fragmentLength == 0) {
    co_return makeError(StorageClientCode::kInvalidArg, "reconstructFragmentsPipelined: invalid arguments");
  }

  auto helperRes = erasure_coding::IsalErasureCodeHelper::getOrCreate(encodingArgs);
  CO_RETURN_ON_ERROR(helperRes);
  auto &ecHelper = **helperRes;

  auto routing = client.getCurrentRoutingInfo();
  auto helpersRes = selectHealthyHelpers(routing, ecChains, targetIndices, k, planCfg);
  CO_RETURN_ON_ERROR(helpersRes);
  auto helpers = std::move(*helpersRes);

  if (planCfg.topology == EcRepairTopology::kCentralized ||
      planCfg.topology == EcRepairTopology::kCreditBatchedPipeline) {
    co_return co_await runCentralizedOrBatched(client,
                                               helpers,
                                               fragmentChunkId,
                                               expectedEtag,
                                               ecHelper,
                                               fragmentLength,
                                               targetIndices,
                                               userInfo,
                                               planCfg,
                                               startTs,
                                               /*usedFallback=*/false);
  }

  // Storage-side helper combine tree (kHelperChain g=1, kHelperTree g=treeFanout, kAdaptiveLatencyTree).
  std::vector<uint32_t> srcIndices(k);
  for (uint32_t i = 0; i < k; i++) {
    srcIndices[i] = helpers[i].fragmentIdx;
  }
  std::vector<uint8_t> coeffs(static_cast<size_t>(f) * k);
  CO_RETURN_ON_ERROR(
      ecHelper.computeRecoveryCoefficients(targetIndices.data(), f, srcIndices.data(), k, coeffs.data()));

  const uint32_t fanout = (planCfg.topology == EcRepairTopology::kHelperChain) ? 1u : std::max(1u, planCfg.treeFanout);
  auto treeNodes = buildCombineTreeNodes(helpers, fragmentChunkId, expectedEtag, coeffs, f, fanout);

  const uint32_t sliceLen =
      (planCfg.subChunkBytes > 0 && planCfg.subChunkBytes < fragmentLength) ? planCfg.subChunkBytes : fragmentLength;
  const uint32_t numSlices = (fragmentLength + sliceLen - 1) / sliceLen;
  // Each pipelined tree wave uses ONLY 1 coordinator credit slot (root -> coordinator)!
  const uint32_t maxConcurrentWaves = std::max(1u, std::min(numSlices, planCfg.maxCreditSlots));

  EcRepairResult out;
  out.reconstructedFragments.resize(f);
  for (uint32_t t = 0; t < f; t++) {
    out.reconstructedFragments[t].resize(fragmentLength);
  }
  out.checksums.resize(f);

  ReadOptions rpcOpts;
  rpcOpts.set_enableChecksum(true);

  bool treeFailed = false;
  Status treeError = Status::OK;

  uint64_t coordInbound = 0;
  uint64_t totalSubtreeWire = 0;
  uint64_t totalDiskBytes = 0;
  uint64_t totalComputeUs = 0;
  uint32_t maxDepth = 0;
  uint32_t peakCredits = 0;
  uint32_t wavesExecuted = 0;

  for (uint32_t sBase = 0; sBase < numSlices && !treeFailed; sBase += maxConcurrentWaves) {
    const uint32_t batchCount = std::min(maxConcurrentWaves, numSlices - sBase);
    peakCredits = std::max(peakCredits, batchCount);
    wavesExecuted++;

    std::vector<CoTryTask<EcRepairCombineRsp>> waveTasks;
    waveTasks.reserve(batchCount);
    std::vector<EcRepairCombineReq> waveReqs(batchCount);
    std::vector<uint32_t> sliceOffsets(batchCount);
    std::vector<uint32_t> sliceLens(batchCount);

    for (uint32_t s = 0; s < batchCount; s++) {
      const uint32_t off = (sBase + s) * sliceLen;
      const uint32_t len = std::min(sliceLen, fragmentLength - off);
      sliceOffsets[s] = off;
      sliceLens[s] = len;

      auto &req = waveReqs[s];
      req.nodes = treeNodes;
      req.rootIndex = 0;
      req.offset = off;
      req.length = len;
      req.numTargets = f;
      req.userInfo = userInfo;
      waveTasks.push_back(client.ecRepairCombine(helpers[0].nodeId, waveReqs[s], rpcOpts));
    }

    auto waveResults = co_await folly::coro::collectAllRange(std::move(waveTasks));
    for (uint32_t s = 0; s < batchCount; s++) {
      if (!waveResults[s]) {
        treeFailed = true;
        treeError = waveResults[s].error();
        break;
      }
      const auto &rsp = *waveResults[s];
      if (rsp.combinedSlices.size() != f) {
        treeFailed = true;
        treeError = Status(StatusCode::kDataCorruption, "ecRepairCombine: root returned wrong target count");
        break;
      }
      for (uint32_t t = 0; t < f; t++) {
        if (rsp.combinedSlices[t].data.size() != sliceLens[s]) {
          treeFailed = true;
          treeError = Status(StatusCode::kDataCorruption, "ecRepairCombine: root returned wrong slice length");
          break;
        }
        std::memcpy(out.reconstructedFragments[t].data() + sliceOffsets[s],
                    rsp.combinedSlices[t].data.data(),
                    sliceLens[s]);
        coordInbound += sliceLens[s];
      }
      if (treeFailed) break;
      totalSubtreeWire += rsp.subtreeWireBytes + static_cast<uint64_t>(f) * sliceLens[s];
      totalDiskBytes += rsp.subtreeDiskBytes;
      totalComputeUs += rsp.computeTimeUs;
      maxDepth = std::max(maxDepth, rsp.maxHopDepth);
    }
  }

  if (treeFailed) {
    XLOGF(WARN,
          "reconstructFragmentsPipelined: helper tree failed ({}), fallback={}",
          treeError,
          planCfg.enableFallbackToCentralized);
    if (!planCfg.enableFallbackToCentralized) {
      co_return makeError(treeError);
    }
    // Re-select healthy helpers using refreshed routing info and fall back cleanly to centralized decode!
    auto freshRouting = client.getCurrentRoutingInfo();
    auto fallbackHelpers = selectHealthyHelpers(freshRouting, ecChains, targetIndices, k, planCfg);
    if (!fallbackHelpers) {
      // If routing hasn't marked a missing-chunk node offline, scan all non-target chains and keep k valid reads.
      fallbackHelpers = helpers;
    }
    // Try centralized over all available non-target chains (not just the failed k subset!)
    std::set<uint32_t> targetSet(targetIndices.begin(), targetIndices.end());
    std::vector<ResolvedHelper> allAvail;
    for (uint32_t i = 0; i < ecChains.size(); i++) {
      if (targetSet.contains(i)) continue;
      const auto *ci = freshRouting->raw()->getChain(ecChains[i]);
      if (!ci) continue;
      for (const auto &t : ci->targets) {
        if (t.publicState != flat::PublicTargetState::SERVING) continue;
        const auto *ti = freshRouting->raw()->getTarget(t.targetId);
        if (!ti || !ti->nodeId) continue;
        allAvail.push_back(ResolvedHelper{i, VersionedChainId{ci->chainId, ci->chainVersion}, *ti->nodeId, 0.0});
        break;
      }
    }
    if (allAvail.size() < k) {
      co_return makeError(treeError);
    }
    // Read all available non-target fragments in one fallback pass and decode from the first k good ones.
    std::vector<uint8_t> fbBuf(allAvail.size() * fragmentLength);
    auto regBuf = client.registerIOBuffer(fbBuf.data(), fbBuf.size());
    CO_RETURN_ON_ERROR(regBuf);
    std::vector<ReadIO> reads;
    reads.reserve(allAvail.size());
    for (size_t i = 0; i < allAvail.size(); i++) {
      reads.push_back(client.createReadIO(allAvail[i].vChainId.chainId,
                                          fragmentChunkId,
                                          0,
                                          fragmentLength,
                                          fbBuf.data() + i * fragmentLength,
                                          &*regBuf));
    }
    CO_RETURN_ON_ERROR(co_await client.batchRead(reads, userInfo, rpcOpts));
    const uint8_t *goodPtrs[256];
    uint32_t goodIdx[256];
    uint32_t numGood = 0;
    uint64_t fbInbound = 0;
    for (size_t i = 0; i < reads.size(); i++) {
      if (reads[i].status() && (expectedEtag.empty() || reads[i].result.etag == expectedEtag)) {
        if (!reads[i].result.allocatedBuf.data.empty()) {
          std::memcpy(fbBuf.data() + i * fragmentLength, reads[i].result.allocatedBuf.data.data(), fragmentLength);
        }
        goodPtrs[numGood] = fbBuf.data() + i * fragmentLength;
        goodIdx[numGood] = allAvail[i].fragmentIdx;
        numGood++;
        fbInbound += fragmentLength;
      }
    }
    if (numGood < k) {
      co_return makeError(treeError);
    }
    std::vector<uint8_t *> dstPtrs(f);
    for (uint32_t t = 0; t < f; t++) {
      dstPtrs[t] = out.reconstructedFragments[t].data();
    }
    CO_RETURN_ON_ERROR(
        ecHelper.reconstructBatch(targetIndices.data(), f, goodPtrs, goodIdx, numGood, fragmentLength, dstPtrs.data()));
    for (uint32_t t = 0; t < f; t++) {
      out.checksums[t] =
          ChecksumInfo::create(ChecksumType::CRC32C, out.reconstructedFragments[t].data(), fragmentLength);
    }
    out.metrics.elapsedUs = std::chrono::duration<double, std::micro>(Clock::now() - startTs).count();
    out.metrics.coordinatorInboundBytes = fbInbound;
    out.metrics.subtreeWireBytes = fbInbound;
    out.metrics.totalDiskReadBytes = fbInbound;
    out.metrics.maxHopDepth = 1;
    out.metrics.peakCreditSlotsUsed = static_cast<uint32_t>(allAvail.size());
    out.metrics.wavesExecuted = 1;
    out.metrics.usedFallback = true;
    out.metrics.effectiveTopology = EcRepairTopology::kCentralized;
    co_return out;
  }

  for (uint32_t t = 0; t < f; t++) {
    out.checksums[t] = ChecksumInfo::create(ChecksumType::CRC32C, out.reconstructedFragments[t].data(), fragmentLength);
  }
  out.metrics.elapsedUs = std::chrono::duration<double, std::micro>(Clock::now() - startTs).count();
  out.metrics.coordinatorInboundBytes = coordInbound;
  out.metrics.subtreeWireBytes = totalSubtreeWire;
  out.metrics.totalDiskReadBytes = totalDiskBytes;
  out.metrics.maxHopDepth = maxDepth;
  out.metrics.peakCreditSlotsUsed = peakCredits;
  out.metrics.wavesExecuted = wavesExecuted;
  out.metrics.serverComputeTimeUs = totalComputeUs;
  out.metrics.usedFallback = false;
  out.metrics.effectiveTopology = planCfg.topology;
  co_return out;
}

}  // namespace hf3fs::storage::client::blob
