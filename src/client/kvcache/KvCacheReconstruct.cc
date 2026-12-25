#include <cstring>
#include <folly/container/Enumerate.h>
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

void KvCacheClient::enqueueAsyncRepair(const std::string &table,
                                       flat::ChainId crChainId,
                                       const ChunkId &blobId,
                                       const KvBlobKey &blobKey,
                                       const KvCacheBlobMeta &meta,
                                       net::RDMABuf buffer,
                                       const ResolvedEcGroup &ecGroup,
                                       const std::vector<ECFragmentState> &fragmentStates) {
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

  {
    std::lock_guard<std::mutex> lk(asyncRepairMu_);
    if (asyncRepairStopping_) {
      return;
    }
    if (asyncRepairPendingKeys_.contains(dedupKey)) {
      asyncRepairDeduplicated_.fetch_add(1, std::memory_order_relaxed);
      return;
    }
    if (asyncRepairQueue_.size() >= maxQueueItems ||
        (maxQueueBytes > 0 && asyncRepairQueuedBytes_ + payloadBytes > maxQueueBytes && !asyncRepairQueue_.empty())) {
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
    if (asyncRepairQueue_.size() >= maxQueueItems ||
        (maxQueueBytes > 0 && asyncRepairQueuedBytes_ + task.payloadBytes > maxQueueBytes &&
         !asyncRepairQueue_.empty())) {
      asyncRepairPendingKeys_.erase(task.dedupKey);
      asyncRepairDroppedFull_.fetch_add(1, std::memory_order_relaxed);
      return;
    }
    asyncRepairQueuedBytes_ += task.payloadBytes;
    asyncRepairQueue_.push_back(std::move(task));
    asyncRepairEnqueued_.fetch_add(1, std::memory_order_relaxed);
    const uint32_t maxConc = kvConfig_.async_reconstruct_concurrency();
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
  while (true) {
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
      task = std::move(asyncRepairQueue_.front());
      asyncRepairQueue_.pop_front();
      asyncRepairQueuedBytes_ =
          (asyncRepairQueuedBytes_ >= task.payloadBytes) ? (asyncRepairQueuedBytes_ - task.payloadBytes) : 0;
    }

    auto res = co_await executeAsyncRepairTask(task);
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

CoTryTask<void> KvCacheClient::executeAsyncRepairTask(AsyncRepairTask &task) {
  auto configResult = validateAndGetConfig(task.table);
  if (!configResult) {
    co_return makeError(configResult.error());
  }
  auto &config = **configResult;

  // Enforce bandwidth limit once at background dispatch time.
  auto bwLimit = kvConfig_.reconstruct_write_bandwidth_limit();
  if (bwLimit > 0 && reconstructWriteLimiter_.tryConsume(task.payloadBytes,
                                                         bwLimit,
                                                         kvConfig_.reconstruct_write_bandwidth_burst_seconds()) ==
                         TokenBucketRateLimiter::Outcome::kExhausted) {
    asyncRepairSkippedBandwidth_.fetch_add(1, std::memory_order_relaxed);
    num_reconstruct_skipped_bandwidth.addSample(1, config.ioTagCaches[static_cast<size_t>(KvApiType::kRead)].opTagSet);
    co_return Void{};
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
  }
  co_return Void{};
}

}  // namespace hf3fs::kvcache
