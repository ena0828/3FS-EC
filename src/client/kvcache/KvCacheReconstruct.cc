#include <cstring>
#include <folly/container/Enumerate.h>
#include <folly/experimental/coro/Sleep.h>
#include <folly/experimental/coro/Task.h>
#include <folly/lang/Bits.h>
#include <folly/logging/xlog.h>
#include <vector>

#include "client/kvcache/KvCacheBlobMeta.h"
#include "client/kvcache/KvCacheClient.h"
#include "common/net/ib/RDMABuf.h"
#include "common/utils/Result.h"
#include "common/utils/StatusCode.h"
#include "erasure_coding/IsalErasureCodeHelper.h"
#include "fbs/storage/Common.h"

namespace hf3fs::kvcache {

namespace {

/// Prepare only the missing fragments (data and/or parity) and their CRC32C checksums.
/// When only data fragments (< k) are missing, skips parity encoding completely because
/// selectAndDecodeFragments() has already decoded all k data fragments contiguously in buffer.
Result<std::vector<std::pair<uint32_t, std::pair<net::RDMABuf, ChecksumInfo>>>> prepareSelectiveMissingFragments(
    const KvCacheBlobMeta &meta,
    const detail::ResolvedEcGroup &ecGroup,
    net::RDMABuf buffer,
    const std::vector<uint32_t> &writeChainIndices,
    std::atomic<uint64_t> &parityEncodeSkippedCounter) {
  const uint32_t k = ecGroup.group.ecDataFragments;
  const uint32_t fragmentLen = meta.fragmentLength(k);
  const uint64_t dataRegionBytes = static_cast<uint64_t>(fragmentLen) * k;

  std::vector<uint32_t> missingParityIndices;
  for (uint32_t idx : writeChainIndices) {
    if (idx >= k) {
      missingParityIndices.push_back(idx);
    }
  }

  if (missingParityIndices.empty()) {
    parityEncodeSkippedCounter.fetch_add(1, std::memory_order_relaxed);
  } else {
    if (dataRegionBytes > meta.length) {
      std::memset(buffer.ptr() + meta.length, 0, dataRegionBytes - meta.length);
    }
    auto helperRes = erasure_coding::IsalErasureCodeHelper::getOrCreate(ecGroup.encodingArgs());
    RETURN_ON_ERROR(helperRes);

    const uint8_t *dataPtrs[256];
    uint32_t dataIndices[256];
    for (uint32_t i = 0; i < k; i++) {
      dataPtrs[i] = buffer.ptr() + static_cast<size_t>(i) * fragmentLen;
      dataIndices[i] = i;
    }
    std::vector<uint8_t *> parityOuts(missingParityIndices.size());
    for (size_t j = 0; j < missingParityIndices.size(); j++) {
      parityOuts[j] = buffer.ptr() + static_cast<size_t>(missingParityIndices[j]) * fragmentLen;
    }
    RETURN_ON_ERROR((*helperRes)
                        ->reconstructBatch(missingParityIndices.data(),
                                           static_cast<uint32_t>(missingParityIndices.size()),
                                           dataPtrs,
                                           dataIndices,
                                           k,
                                           fragmentLen,
                                           parityOuts.data()));
  }

  std::vector<std::pair<uint32_t, std::pair<net::RDMABuf, ChecksumInfo>>> out;
  out.reserve(writeChainIndices.size());
  for (uint32_t idx : writeChainIndices) {
    auto sub = buffer.subrange(static_cast<size_t>(idx) * fragmentLen, fragmentLen);
    auto crc = ChecksumInfo::create(ChecksumType::CRC32C, sub.ptr(), fragmentLen);
    out.emplace_back(idx, std::make_pair(std::move(sub), crc));
  }
  return out;
}

}  // namespace

// ============================================================================
// reconstructOnRead — best-effort repair of EC fragments after successful read
// ============================================================================

CoTryTask<void> KvCacheClient::reconstructOnRead(KvExecutionContextWrapper &context,
                                                 flat::ChainId crChainId,
                                                 const ChunkId &blobId,
                                                 const KvBlobKey &blobKey,
                                                 const KvCacheBlobMeta &meta,
                                                 net::RDMABuf buffer,
                                                 const ResolvedEcGroup &ecGroup,
                                                 const std::vector<ECFragmentState> &fragmentStates) {
  auto &ecChains = ecGroup;

  auto k = ecGroup.group.ecDataFragments;
  auto m = ecGroup.group.ecParityFragments;
  auto total = (uint32_t)(k + m);
  auto fragmentLen = meta.fragmentLength(k);

  XLOGF_IF(FATAL,
           fragmentStates.size() != total,
           "BUG: fragmentStates.size={} != total={}",
           fragmentStates.size(),
           total);

  std::vector<uint32_t> writeChainIndices;
  for (uint32_t i = 0; i < total; i++) {
    if (fragmentStates[i].status == detail::ECFragmentReadStatus::kDefinitiveFailure) {
      writeChainIndices.push_back(i);
    }
  }
  if (writeChainIndices.empty()) {
    co_return Void{};
  }

  // Re-read MetaChunk to verify no concurrent write is in progress.
  {
    auto crResult = co_await readCR(context,
                                    crChainId,
                                    blobId,
                                    blobKey,
                                    kReadMeta,
                                    {},
                                    ReadFlags{},
                                    &context.ioTagCache.reconstruct_readMeta);
    if (!crResult || !crResult->meta) {
      XLOGF(INFO,
            "reconstructOnRead: skip, MetaChunk read failed/missing for blob key={} chain={}",
            blobKey,
            crChainId);
      co_return Void{};
    }
    if (crResult->meta->etag != meta.etag) {
      XLOGF(INFO,
            "reconstructOnRead: skip, MetaChunk etag changed for blob key={} chain={}: {} -> {}",
            blobKey,
            crChainId,
            meta.etag,
            crResult->meta->etag);
      co_return Void{};
    }
  }

  const ETag &fragEtag = ecGroup.group.etag;
  std::vector<IOBuffer> iobuffers;
  std::vector<UpdateOp> writes;
  iobuffers.reserve(writeChainIndices.size());
  writes.reserve(writeChainIndices.size());
  auto ecChunkId = getKvChunkId(blobId, KvECFragmentChunk);

  if (kvConfig_.enable_selective_parity_skip()) {
    auto prepared =
        prepareSelectiveMissingFragments(meta, ecGroup, buffer, writeChainIndices, parityEncodeSkippedCount_);
    if (!prepared) {
      XLOGF(WARN,
            "reconstructOnRead: selective prepare failed for blob key={} chain={}: {}",
            blobKey,
            crChainId,
            prepared.error());
      co_return Void{};
    }
    for (auto &[idx, frag] : *prepared) {
      iobuffers.emplace_back(frag.first);
    }
    for (size_t j = 0; j < prepared->size(); j++) {
      auto idx = (*prepared)[j].first;
      auto &[rdmabuf, checksum] = (*prepared)[j].second;
      auto expectedTag = fragmentStates[idx].currentEtag;
      auto flags = expectedTag.empty() ? UpdateFlags::FailIfExists : UpdateFlags{};
      writes.push_back(context.createPut(ecChains[idx],
                                         ecChunkId,
                                         fragmentLen,
                                         std::max(512u << 10, folly::nextPowTwo(fragmentLen)),
                                         rdmabuf.ptr(),
                                         &iobuffers[j],
                                         flags,
                                         expectedTag,
                                         fragEtag,
                                         checksum));
    }
  } else {
    auto encodingArgs = ecGroup.encodingArgs();
    auto fragments = ecEncode(meta.length, encodingArgs, buffer);
    if (!fragments) {
      XLOGF(WARN,
            "reconstructOnRead: ecEncode failed for blob key={} chain={}: {}",
            blobKey,
            crChainId,
            fragments.error());
      co_return Void{};
    }
    for (auto i : writeChainIndices) {
      auto &[rdmabuf, checksum] = (*fragments)[i];
      iobuffers.emplace_back(rdmabuf);
    }
    for (size_t j = 0; j < writeChainIndices.size(); j++) {
      auto i = writeChainIndices[j];
      auto &[rdmabuf, checksum] = (*fragments)[i];
      auto expectedTag = fragmentStates[i].currentEtag;
      auto flags = expectedTag.empty() ? UpdateFlags::FailIfExists : UpdateFlags{};
      writes.push_back(context.createPut(ecChains[i],
                                         ecChunkId,
                                         fragmentLen,
                                         std::max(512u << 10, folly::nextPowTwo(fragmentLen)),
                                         rdmabuf.ptr(),
                                         &iobuffers[j],
                                         flags,
                                         expectedTag,
                                         fragEtag,
                                         checksum));
    }
  }

  if (writes.empty()) {
    co_return Void{};
  }

  co_await context.batchUpdate({writes.begin(), writes.end()}, true, context.ioTagCache.reconstruct_writeFrags);

  for (auto [idx, write] : folly::enumerate(writes)) {
    if (!write.status()) {
      auto code = write.statusCode();
      auto serverEtag = write.result.etag;
      if ((code == StorageClientCode::kChunkAlreadyExists || code == StorageClientCode::kChunkETagMismatch) &&
          serverEtag == fragEtag) {
        XLOGF(INFO,
              "reconstructOnRead: fragment already has correct etag for blob key={} chain={}: code={}, etag={}",
              blobKey,
              crChainId,
              code,
              serverEtag);
      } else {
        XLOGF(INFO,
              "reconstructOnRead: best-effort write for blob key={} chain={} fragment failed: {}",
              blobKey,
              crChainId,
              write.status());
      }
    }
  }

  co_return Void{};
}

// ============================================================================
// Bounded zero-re-read asynchronous reconstruct-on-read queue
// ============================================================================

KvCacheClient::AsyncRepairStats KvCacheClient::getAsyncRepairStats() const {
  AsyncRepairStats st;
  st.enqueued = asyncRepairEnqueued_.load(std::memory_order_relaxed);
  st.completed = asyncRepairCompleted_.load(std::memory_order_relaxed);
  st.deduplicated = asyncRepairDeduplicated_.load(std::memory_order_relaxed);
  st.droppedQueueFull = asyncRepairDroppedFull_.load(std::memory_order_relaxed);
  st.skippedStaleMeta = asyncRepairSkippedStaleMeta_.load(std::memory_order_relaxed);
  st.skippedBandwidth = asyncRepairSkippedBandwidth_.load(std::memory_order_relaxed);
  st.failed = asyncRepairFailed_.load(std::memory_order_relaxed);
  st.parityEncodeSkipped = parityEncodeSkippedCount_.load(std::memory_order_relaxed);
  std::lock_guard<std::mutex> lk(asyncRepairMu_);
  st.queuedItems = asyncRepairQueue_.size();
  st.queuedBytes = asyncRepairQueuedBytes_;
  st.inFlight = asyncRepairInFlight_;
  return st;
}

bool KvCacheClient::flushAsyncRepairs(Duration timeout) {
  std::unique_lock<std::mutex> lk(asyncRepairMu_);
  return asyncRepairCv_.wait_for(lk, timeout.asMs(), [&] {
    return asyncRepairQueue_.empty() && asyncRepairInFlight_ == 0;
  });
}

void KvCacheClient::cancelQueuedAsyncRepairs() {
  std::lock_guard<std::mutex> lk(asyncRepairMu_);
  for (const auto &q : asyncRepairQueue_) {
    asyncRepairPendingKeys_.erase(q.dedupKey);
  }
  asyncRepairQueue_.clear();
  asyncRepairQueuedBytes_ = 0;
  if (asyncRepairInFlight_ == 0) {
    asyncRepairCv_.notify_all();
  }
}

KvRepairWeights KvCacheClient::weightsForAgentArm(AgentWeightArm arm) {
  switch (arm) {
    case AgentWeightArm::kPrefixHeavy:
      return KvRepairWeights::prefixHeavy();
    case AgentWeightArm::kHotnessDeep:
      return KvRepairWeights::hotnessDeep();
    case AgentWeightArm::kDurabilityFirst:
      return KvRepairWeights::durabilityFirst();
    case AgentWeightArm::kBalanced:
    default:
      return KvRepairWeights::balanced();
  }
}

storage::client::blob::EcRepairTopology KvCacheClient::topologyForAgentArm(AgentTopologyArm arm) {
  using T = storage::client::blob::EcRepairTopology;
  switch (arm) {
    case AgentTopologyArm::kCentralizedBatched:
      return T::kCreditBatchedPipeline;
    case AgentTopologyArm::kHelperChainG1:
      return T::kHelperChain;
    case AgentTopologyArm::kHelperTreeG2:
      return T::kHelperTree;
    case AgentTopologyArm::kChameleonLatencyTree:
    default:
      return T::kAdaptiveLatencyTree;
  }
}

void KvCacheClient::enqueueAsyncRepair(const std::string &table,
                                       flat::ChainId crChainId,
                                       const ChunkId &blobId,
                                       const KvBlobKey &blobKey,
                                       const KvCacheBlobMeta &meta,
                                       net::RDMABuf buffer,
                                       const ResolvedEcGroup &ecGroup,
                                       const std::vector<ECFragmentState> &fragmentStates,
                                       double priorityScore,
                                       bool isEmergency) {
  if (!executor_) {
    return;
  }

  const uint32_t k = ecGroup.group.ecDataFragments;
  const uint32_t m = ecGroup.group.ecParityFragments;
  const uint32_t total = k + m;
  const uint32_t fragmentLen = meta.fragmentLength(k);

  std::vector<uint32_t> writeChainIndices;
  for (uint32_t i = 0; i < total; i++) {
    if (fragmentStates[i].status == detail::ECFragmentReadStatus::kDefinitiveFailure) {
      writeChainIndices.push_back(i);
    }
  }
  if (writeChainIndices.empty()) {
    return;
  }

  std::string dedupKey = fmt::format("{}:{}:{}", table, blobKey.key, meta.etag.inner);
  const uint64_t payloadBytes = static_cast<uint64_t>(writeChainIndices.size()) * fragmentLen;
  const uint64_t maxQueueBytes = kvConfig_.async_reconstruct_max_queue_bytes();
  const uint32_t maxQueueItems = kvConfig_.async_reconstruct_max_queue_items();

  const bool prioOrdered = kvConfig_.enable_kv_repair_scheduler();
  auto higherPriority = [](bool emA, double scA, bool emB, double scB) {
    if (emA != emB) return emA;
    return scA > scB;
  };

  {
    std::lock_guard<std::mutex> lk(asyncRepairMu_);
    if (asyncRepairStopping_) {
      return;
    }
    if (asyncRepairPendingKeys_.contains(dedupKey)) {
      if (prioOrdered) {
        // In-place priority upgrade if the same blob is re-accessed while still queued!
        for (auto &q : asyncRepairQueue_) {
          if (q.dedupKey == dedupKey) {
            if (higherPriority(isEmergency, priorityScore, q.isEmergency, q.priorityScore)) {
              q.isEmergency = q.isEmergency || isEmergency;
              q.priorityScore = std::max(q.priorityScore, priorityScore);
              prefixHealthIndex_.recordPriorityUpgrade();
            }
            break;
          }
        }
      }
      asyncRepairDeduplicated_.fetch_add(1, std::memory_order_relaxed);
      return;
    }
    if (!prioOrdered &&
        (asyncRepairQueue_.size() >= maxQueueItems ||
         (maxQueueBytes > 0 && asyncRepairQueuedBytes_ + payloadBytes > maxQueueBytes && !asyncRepairQueue_.empty()))) {
      asyncRepairDroppedFull_.fetch_add(1, std::memory_order_relaxed);
      return;
    }
  }

  auto prepared = prepareSelectiveMissingFragments(meta, ecGroup, buffer, writeChainIndices, parityEncodeSkippedCount_);
  if (!prepared) {
    asyncRepairFailed_.fetch_add(1, std::memory_order_relaxed);
    XLOGF(WARN,
          "enqueueAsyncRepair: prepare failed for blob key={} chain={}: {}",
          blobKey,
          crChainId,
          prepared.error());
    return;
  }

  AsyncRepairTask task;
  task.dedupKey = std::move(dedupKey);
  task.table = table;
  task.crChainId = crChainId;
  task.blobId = blobId;
  task.blobKey = blobKey;
  task.meta = meta;
  task.fragEtag = ecGroup.group.etag;
  task.fragmentLen = fragmentLen;
  task.payloadBytes = payloadBytes;
  task.priorityScore = priorityScore;
  task.isEmergency = isEmergency;
  task.fragments.reserve(prepared->size());
  task.combinedPayload.resize(static_cast<size_t>(payloadBytes));
  size_t offset = 0;
  for (auto &[idx, frag] : *prepared) {
    AsyncRepairFragmentMeta fm;
    fm.fragmentIdx = idx;
    fm.chainId = ecGroup[idx];
    fm.expectedTag = fragmentStates[idx].currentEtag;
    fm.checksum = frag.second;
    fm.bufferOffset = offset;
    std::memcpy(task.combinedPayload.data() + offset, frag.first.ptr(), fragmentLen);
    offset += fragmentLen;
    task.fragments.push_back(std::move(fm));
  }

  bool spawnWorker = false;
  {
    std::lock_guard<std::mutex> lk(asyncRepairMu_);
    if (asyncRepairStopping_) {
      return;
    }
    if (!asyncRepairPendingKeys_.insert(task.dedupKey).second) {
      asyncRepairDeduplicated_.fetch_add(1, std::memory_order_relaxed);
      return;
    }
    if (prioOrdered) {
      // Evict lowest-priority queued item(s) if the incoming task has strictly higher priority!
      while (!asyncRepairQueue_.empty() &&
             (asyncRepairQueue_.size() >= maxQueueItems ||
              (maxQueueBytes > 0 && asyncRepairQueuedBytes_ + task.payloadBytes > maxQueueBytes))) {
        auto worstIt = asyncRepairQueue_.begin();
        for (auto it = asyncRepairQueue_.begin(); it != asyncRepairQueue_.end(); ++it) {
          if (higherPriority(worstIt->isEmergency, worstIt->priorityScore, it->isEmergency, it->priorityScore)) {
            worstIt = it;
          }
        }
        if (!higherPriority(task.isEmergency, task.priorityScore, worstIt->isEmergency, worstIt->priorityScore)) {
          asyncRepairPendingKeys_.erase(task.dedupKey);
          asyncRepairDroppedFull_.fetch_add(1, std::memory_order_relaxed);
          return;
        }
        asyncRepairPendingKeys_.erase(worstIt->dedupKey);
        asyncRepairQueuedBytes_ =
            (asyncRepairQueuedBytes_ >= worstIt->payloadBytes) ? (asyncRepairQueuedBytes_ - worstIt->payloadBytes) : 0;
        asyncRepairQueue_.erase(worstIt);
        prefixHealthIndex_.recordEviction();
      }
    } else if (asyncRepairQueue_.size() >= maxQueueItems ||
               (maxQueueBytes > 0 && asyncRepairQueuedBytes_ + task.payloadBytes > maxQueueBytes &&
                !asyncRepairQueue_.empty())) {
      asyncRepairPendingKeys_.erase(task.dedupKey);
      asyncRepairDroppedFull_.fetch_add(1, std::memory_order_relaxed);
      return;
    }
    asyncRepairQueuedBytes_ += task.payloadBytes;
    asyncRepairQueue_.push_back(std::move(task));
    asyncRepairEnqueued_.fetch_add(1, std::memory_order_relaxed);
    uint32_t maxConc = kvConfig_.async_reconstruct_concurrency();
    if (kvConfig_.enable_repair_agent()) {
      maxConc = std::max(1u, std::min(maxConc, repairAgent_.currentAction().effectiveConcurrency));
    }
    if (asyncRepairInFlight_ < maxConc) {
      asyncRepairInFlight_++;
      spawnWorker = true;
    }
  }

  if (spawnWorker) {
    runAsyncRepairWorker().scheduleOn(executor_).start();
  }
}

CoTask<void> KvCacheClient::runAsyncRepairWorker() {
  auto selectCandidateIt = [&]() {
    if (!kvConfig_.enable_kv_repair_scheduler()) {
      return asyncRepairQueue_.begin();
    }
    auto bestIt = asyncRepairQueue_.begin();
    for (auto it = asyncRepairQueue_.begin(); it != asyncRepairQueue_.end(); ++it) {
      if ((it->isEmergency != bestIt->isEmergency) ? it->isEmergency : (it->priorityScore > bestIt->priorityScore)) {
        bestIt = it;
      }
    }
    return bestIt;
  };

  while (true) {
    // Symmetric peek-and-pace backpressure for BOTH FIFO and priority-ordered queues:
    // the ONLY difference between scheduler=off and scheduler=on is queue ordering/admission.
    uint64_t peekBytes = 0;
    bool peekEmergency = false;
    {
      std::lock_guard<std::mutex> lk(asyncRepairMu_);
      if (asyncRepairStopping_ || asyncRepairQueue_.empty()) {
        asyncRepairBwSaturated_.store(false, std::memory_order_relaxed);
        asyncRepairInFlight_--;
        if (asyncRepairInFlight_ == 0 && asyncRepairQueue_.empty()) {
          asyncRepairCv_.notify_all();
        }
        co_return;
      }
      auto candIt = selectCandidateIt();
      peekBytes = candIt->payloadBytes;
      peekEmergency = candIt->isEmergency;
    }

    auto bwLimit = kvConfig_.reconstruct_write_bandwidth_limit();
    bool blockedByCb = false;
    if (kvConfig_.enable_repair_agent()) {
      auto act = repairAgent_.currentAction();
      if (act.circuitBreakerActive && !peekEmergency) {
        blockedByCb = true;
      }
      bwLimit = peekEmergency ? std::max(act.effectiveBwBytesPerSec, act.emergencyReserveBwBytesPerSec)
                              : act.effectiveBwBytesPerSec;
    }
    if (blockedByCb ||
        (bwLimit > 0 && reconstructWriteLimiter_.tryConsume(peekBytes,
                                                            bwLimit,
                                                            kvConfig_.reconstruct_write_bandwidth_burst_seconds()) ==
                            TokenBucketRateLimiter::Outcome::kExhausted)) {
      if (!asyncRepairBwSaturated_.exchange(true, std::memory_order_relaxed)) {
        asyncRepairSkippedBandwidth_.fetch_add(1, std::memory_order_relaxed);
      }
      co_await folly::coro::sleep(std::chrono::milliseconds(5));
      continue;
    }
    asyncRepairBwSaturated_.store(false, std::memory_order_relaxed);

    AsyncRepairTask task;
    {
      std::lock_guard<std::mutex> lk(asyncRepairMu_);
      if (asyncRepairStopping_ || asyncRepairQueue_.empty()) {
        asyncRepairInFlight_--;
        if (asyncRepairInFlight_ == 0 && asyncRepairQueue_.empty()) {
          asyncRepairCv_.notify_all();
        }
        co_return;
      }
      auto candIt = selectCandidateIt();
      task = std::move(*candIt);
      asyncRepairQueue_.erase(candIt);
      asyncRepairQueuedBytes_ =
          (asyncRepairQueuedBytes_ >= task.payloadBytes) ? (asyncRepairQueuedBytes_ - task.payloadBytes) : 0;
    }

    auto res = co_await executeAsyncRepairTask(task, /*tokenAlreadyConsumed=*/true);
    if (!res) {
      asyncRepairFailed_.fetch_add(1, std::memory_order_relaxed);
      XLOGF(WARN, "asyncRepairWorker: failed for blob key={} chain={}: {}", task.blobKey, task.crChainId, res.error());
    }

    {
      std::lock_guard<std::mutex> lk(asyncRepairMu_);
      asyncRepairPendingKeys_.erase(task.dedupKey);
    }
  }
}

CoTryTask<void> KvCacheClient::executeAsyncRepairTask(AsyncRepairTask &task, bool tokenAlreadyConsumed) {
  auto configResult = validateAndGetConfig(task.table);
  if (!configResult) {
    co_return makeError(configResult.error());
  }
  auto &config = **configResult;

  // Enforce bandwidth limit once at background dispatch time (with Agent SLO control & f=m emergency reserve).
  if (!tokenAlreadyConsumed) {
    auto bwLimit = kvConfig_.reconstruct_write_bandwidth_limit();
    if (kvConfig_.enable_repair_agent()) {
      auto act = repairAgent_.currentAction();
      if (act.circuitBreakerActive && !task.isEmergency) {
        asyncRepairSkippedBandwidth_.fetch_add(1, std::memory_order_relaxed);
        num_reconstruct_skipped_bandwidth.addSample(1,
                                                    config.ioTagCaches[static_cast<size_t>(KvApiType::kRead)].opTagSet);
        co_return Void{};
      }
      bwLimit = task.isEmergency ? std::max(act.effectiveBwBytesPerSec, act.emergencyReserveBwBytesPerSec)
                                 : act.effectiveBwBytesPerSec;
    }
    if (bwLimit > 0 && reconstructWriteLimiter_.tryConsume(task.payloadBytes,
                                                           bwLimit,
                                                           kvConfig_.reconstruct_write_bandwidth_burst_seconds()) ==
                           TokenBucketRateLimiter::Outcome::kExhausted) {
      asyncRepairSkippedBandwidth_.fetch_add(1, std::memory_order_relaxed);
      num_reconstruct_skipped_bandwidth.addSample(1,
                                                  config.ioTagCaches[static_cast<size_t>(KvApiType::kRead)].opTagSet);
      co_return Void{};
    }
  }

  struct DummyOp {};
  DummyOp op{};
  bool staleSkipped = false;
  bool writeFailed = false;
  auto results = co_await startTransactions<DummyOp, Void>(
      std::span<DummyOp>{&op, 1},
      [this, &task, &staleSkipped, &writeFailed](KvExecutionContextWrapper &context,
                                                 DummyOp &) -> CoTask<Result<Void>> {
        // Step 1: Re-read MetaChunk to guarantee concurrent-overwrite CAS safety.
        auto crResult = co_await readCR(context,
                                        task.crChainId,
                                        task.blobId,
                                        task.blobKey,
                                        kReadMeta,
                                        {},
                                        ReadFlags{},
                                        &context.ioTagCache.reconstruct_readMeta);
        if (!crResult || !crResult->meta || crResult->meta->etag != task.meta.etag) {
          staleSkipped = true;
          co_return Void{};
        }

        // Step 2: Wrap the single contiguous owned payload buffer and issue CAS batchUpdate.
        auto sharedRdma = net::RDMABuf::createFromUserBuffer(task.combinedPayload.data(), task.combinedPayload.size());
        IOBuffer sharedIoBuf(sharedRdma);

        std::vector<UpdateOp> writes;
        writes.reserve(task.fragments.size());
        auto ecChunkId = getKvChunkId(task.blobId, KvECFragmentChunk);
        for (const auto &frag : task.fragments) {
          auto flags = frag.expectedTag.empty() ? UpdateFlags::FailIfExists : UpdateFlags{};
          writes.push_back(context.createPut(frag.chainId,
                                             ecChunkId,
                                             task.fragmentLen,
                                             std::max(512u << 10, folly::nextPowTwo(task.fragmentLen)),
                                             task.combinedPayload.data() + frag.bufferOffset,
                                             &sharedIoBuf,
                                             flags,
                                             frag.expectedTag,
                                             task.fragEtag,
                                             frag.checksum));
        }
        if (writes.empty()) {
          co_return Void{};
        }

        co_await context.batchUpdate({writes.begin(), writes.end()}, true, context.ioTagCache.reconstruct_writeFrags);

        for (auto &write : writes) {
          if (!write.status()) {
            auto code = write.statusCode();
            auto serverEtag = write.result.etag;
            if ((code == StorageClientCode::kChunkAlreadyExists || code == StorageClientCode::kChunkETagMismatch) &&
                serverEtag == task.fragEtag) {
              continue;
            }
            writeFailed = true;
          }
        }
        co_return Void{};
      },
      [&task](const DummyOp &) { return fmt::format("asyncReconstruct {}", task.blobKey); },
      config,
      KvApiType::kRead,
      /*timeout_us=*/std::nullopt,
      /*resolveCrChains=*/false);

  CO_RETURN_ON_ERROR(results[0]);
  if (staleSkipped) {
    asyncRepairSkippedStaleMeta_.fetch_add(1, std::memory_order_relaxed);
  } else if (writeFailed) {
    asyncRepairFailed_.fetch_add(1, std::memory_order_relaxed);
  } else {
    asyncRepairCompleted_.fetch_add(1, std::memory_order_relaxed);
    if (kvConfig_.enable_repair_agent()) {
      repairAgent_.monitor().recordRepairOutcome(task.priorityScore,
                                                 task.payloadBytes,
                                                 PassiveResourceMonitor::nowSteadyMs());
    }
  }
  co_return Void{};
}

CoTryTask<storage::client::blob::EcRepairMetrics> KvCacheClient::repairBlobPipelined(
    const std::string &table,
    const KvBlobKey &key,
    storage::client::blob::EcRepairTopology topology,
    uint32_t subChunkBytes,
    uint32_t treeFanout,
    bool respectRateLimiter) {
  auto configResult = validateAndGetConfig(table);
  CO_RETURN_ON_ERROR(configResult);
  auto &config = **configResult;

  auto inspRes = co_await inspect(table, key, /*includeECFragments=*/true);
  CO_RETURN_ON_ERROR(inspRes);
  if (!inspRes->meta || inspRes->meta->storageType != StorageType::EC) {
    co_return makeError(StorageClientCode::kInvalidArg, "repairBlobPipelined: blob is missing or not EC");
  }
  const auto &meta = *inspRes->meta;
  auto resolved = resolveReadEcGroup(inspRes->crChainId, meta);
  CO_RETURN_ON_ERROR(resolved);
  const uint32_t effK = resolved->group.ecDataFragments;
  const uint32_t effM = resolved->group.ecParityFragments;
  const erasure_coding::EncodingArgs encArgs = resolved->encodingArgs();
  const uint32_t total = effK + effM;
  if (inspRes->ecFragments.size() != total) {
    co_return makeError(StorageClientCode::kInvalidArg, "repairBlobPipelined: EC fragment count mismatch");
  }

  std::vector<flat::ChainId> ecChains;
  ecChains.reserve(total);
  std::vector<uint32_t> targetIndices;
  for (uint32_t i = 0; i < total; i++) {
    ecChains.push_back(inspRes->ecFragments[i].chainId);
    if (!inspRes->ecFragments[i].exists || !inspRes->ecFragments[i].etagMatches) {
      targetIndices.push_back(i);
    }
  }
  if (targetIndices.empty()) {
    co_return storage::client::blob::EcRepairMetrics{};
  }
  if (targetIndices.size() > effM) {
    co_return makeError(StorageClientCode::kChainUnavailable, "repairBlobPipelined: too many missing fragments");
  }

  const auto blobId = blobKeyToChunkId(makePhysicalKey(table, key.key));
  const auto fragChunkId = getKvChunkId(blobId, KvECFragmentChunk);
  const uint32_t fragLen = meta.fragmentLength(effK);

  if (respectRateLimiter) {
    const uint64_t needBytes = static_cast<uint64_t>(targetIndices.size()) * fragLen;
    const bool isEmergency = (targetIndices.size() >= effM);
    auto bwLimit = kvConfig_.reconstruct_write_bandwidth_limit();
    if (kvConfig_.enable_repair_agent()) {
      auto act = repairAgent_.currentAction();
      if (act.circuitBreakerActive && !isEmergency) {
        co_return makeError(StorageClientCode::kResourceBusy, "repairBlobPipelined: circuit breaker active");
      }
      bwLimit = isEmergency ? std::max(act.effectiveBwBytesPerSec, act.emergencyReserveBwBytesPerSec)
                            : act.effectiveBwBytesPerSec;
    }
    if (bwLimit > 0 && reconstructWriteLimiter_.tryConsume(needBytes,
                                                           bwLimit,
                                                           kvConfig_.reconstruct_write_bandwidth_burst_seconds()) ==
                           TokenBucketRateLimiter::Outcome::kExhausted) {
      co_return makeError(StorageClientCode::kResourceBusy, "repairBlobPipelined: bandwidth limiter exhausted");
    }
  }

  storage::client::blob::EcRepairPlanConfig planCfg;
  planCfg.topology = topology;
  planCfg.subChunkBytes = subChunkBytes;
  planCfg.treeFanout = treeFanout;
  planCfg.maxCreditSlots = 32;
  planCfg.enableFallbackToCentralized = true;
  if (topology == storage::client::blob::EcRepairTopology::kAdaptiveLatencyTree) {
    planCfg.chainLatencyUs = repairAgent_.monitor().snapshotChainLatenciesUs(PassiveResourceMonitor::nowSteadyMs());
  }

  const ETag fragEtag = resolved->group.etag;
  const auto effUser = effectiveUserInfo(config);
  auto repRes = co_await storage::client::blob::reconstructFragmentsPipelined(*txnClient_,
                                                                              ecChains,
                                                                              fragChunkId,
                                                                              fragEtag,
                                                                              encArgs,
                                                                              fragLen,
                                                                              targetIndices,
                                                                              effUser,
                                                                              planCfg);
  CO_RETURN_ON_ERROR(repRes);

  // Write reconstructed target fragments back with CAS ETag safety!
  const size_t totalWriteBytes = targetIndices.size() * fragLen;
  std::vector<uint8_t> writeBuf(totalWriteBytes);
  for (size_t t = 0; t < targetIndices.size(); t++) {
    std::memcpy(writeBuf.data() + t * fragLen, repRes->reconstructedFragments[t].data(), fragLen);
  }

  struct DummyOp {};
  DummyOp op{};
  auto writeResults = co_await startTransactions<DummyOp, Void>(
      std::span<DummyOp>{&op, 1},
      [&](KvExecutionContextWrapper &context, DummyOp &) -> CoTask<Result<Void>> {
        auto rdma = net::RDMABuf::createFromUserBuffer(writeBuf.data(), writeBuf.size());
        IOBuffer iob(rdma);
        std::vector<UpdateOp> writes;
        writes.reserve(targetIndices.size());
        for (size_t t = 0; t < targetIndices.size(); t++) {
          const uint32_t idx = targetIndices[t];
          const auto &ef = inspRes->ecFragments[idx];
          ETag expected = ef.exists ? ef.etag : ETag{};
          auto flags = expected.empty() ? UpdateFlags::FailIfExists : UpdateFlags{};
          writes.push_back(context.createPut(ecChains[idx],
                                             fragChunkId,
                                             fragLen,
                                             std::max(512u << 10, folly::nextPowTwo(fragLen)),
                                             writeBuf.data() + t * fragLen,
                                             &iob,
                                             flags,
                                             expected,
                                             fragEtag,
                                             repRes->checksums[t]));
        }
        co_await context.batchUpdate({writes.begin(), writes.end()}, true, context.ioTagCache.reconstruct_writeFrags);
        for (auto &w : writes) {
          if (!w.status()) {
            auto code = w.statusCode();
            if ((code == StorageClientCode::kChunkAlreadyExists || code == StorageClientCode::kChunkETagMismatch) &&
                w.result.etag == fragEtag) {
              continue;
            }
            co_return makeError(w.status());
          }
        }
        co_return Void{};
      },
      [&key](const DummyOp &) { return fmt::format("repairBlobPipelined {}", key); },
      config,
      KvApiType::kRead,
      std::nullopt,
      false);
  CO_RETURN_ON_ERROR(writeResults[0]);

  if (kvConfig_.enable_repair_agent()) {
    repairAgent_.monitor().recordRepairOutcome(1.0, totalWriteBytes, PassiveResourceMonitor::nowSteadyMs());
  }
  co_return repRes->metrics;
}

}  // namespace hf3fs::kvcache
