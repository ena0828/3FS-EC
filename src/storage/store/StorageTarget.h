#pragma once

#include <atomic>
#include <folly/Synchronized.h>
#include <unordered_map>

#include "chunk_engine/src/cxx.rs.h"
#include "common/monitor/Recorder.h"
#include "common/utils/CoLockManager.h"
#include "common/utils/ConfigBase.h"
#include "common/utils/LockManager.h"
#include "common/utils/Path.h"
#include "storage/aio/BatchReadJob.h"
#include "storage/ec_scope/EcScope.h"
#include "storage/ec_stage/EcStagingEngine.h"
#include "storage/store/ChunkEngine.h"
#include "storage/store/ChunkStore.h"
#include "storage/store/PhysicalConfig.h"
#include "storage/update/UpdateJob.h"

namespace hf3fs::storage {

class EcGcExecutor;
class EcGcAbsentExecutor;

class StorageTarget : public enable_shared_from_this<StorageTarget> {
 protected:
  StorageTarget(const ChunkStore::Config &config,
                GlobalFileStore &globalFileStore,
                uint32_t diskIndex,
                chunk_engine::Engine *engine,
                std::shared_ptr<EcStagingEngine> staging = nullptr);

 public:
  using Config = ChunkStore::Config;

  ~StorageTarget();

  // create storage target.
  Result<Void> create(const PhysicalConfig &config);

  // load storage target.
  Result<Void> load(const Path &path);

  // Read and validate the physical mode without opening a data store.
  static Result<PhysicalConfig> readPhysicalConfig(const Path &path);

  // add new chunk size.
  Result<Void> addChunkSize(const std::vector<Size> &sizeList);

  // get target id. [guaranteed loaded]
  TargetId targetId() const { return TargetId{targetConfig_.target_id}; }

  // get chain id. [guaranteed loaded]
  ChainId chainId() const { return ChainId{physicalChain_.load(std::memory_order_acquire)}; }

  // set chain id.
  Result<Void> setChainId(ChainId chainId);

  // A replay must still name the active physical replica on this disk.
  Result<Void> checkReplicaBinding(ChainId expected) const;

  // get disk index.
  uint32_t diskIndex() const { return diskIndex_; }

  // get target path. [guaranteed loaded]
  Path path() const { return targetConfig_.path; }

  // get all chunk metadata
  Result<Void> getAllMetadata(ChunkMetaVector &metadataVec);
  Result<Void> getAllMetadataMap(std::unordered_map<ChunkId, ChunkMetadata> &metas);

  // lock chunk.
  auto lockChunk(folly::coro::Baton &baton, const ChunkId &chunk, const std::string &tag) {
    return chunkLocks_.lock(baton, chunk.data(), tag);
  }

  // try lock channel.
  auto tryLockChannel(folly::coro::Baton &baton, const std::string &key) { return channelLocks_.tryLock(baton, key); }

  // prepare aio read.
  Result<Void> aioPrepareRead(AioReadJob &job);

  // finish aio read.
  Result<Void> aioFinishRead(AioReadJob &job);

  // update chunk (write/remove/truncate).
  void updateChunk(UpdateJob &job, folly::CPUThreadPoolExecutor &executor);

  enum class EcScopeOpenMode { RegisterNew, LoadExisting };
  // Process-local startup hook only; not reachable from an RPC wire flag.
  Result<Void> initializeEcScope(EcScopeOpenMode mode);
  Result<Void> checkEcScopeTarget(const EcScopeTargetIdentity &identity) const;
  Result<std::pair<std::shared_ptr<EcScope>, EcScopeTargetIdentity>> ecScopeState() const;

  Result<EcStageResult> executeEcStage(const EcStageRequest &request);
  bool usesEcStagingEngine() const {
    return staging_ != nullptr && targetConfig_.ec_staging_v2 && initialized_ && ecOnly();
  }

  Result<EcFragmentReceipt> createEcFragment(const EcCreateReq &request);
  Result<EcReadResult> readEcFragment(const EcReadReq &request);
  Result<EcFragmentReceipt> reconcileEcFragment(const EcReconcileReq &request);

  // query chunks: the chunk ids in result are in reverse lexicographical order
  Result<std::vector<std::pair<ChunkId, ChunkMetadata>>> queryChunks(const ChunkIdRange &chunkIdRange);

  // query chunk.
  Result<ChunkMetadata> queryChunk(const ChunkId &chunkId);

  // recycle a batch of chunks. return true if all holes are punched.
  Result<bool> punchHole() {
    if (useChunkEngine()) {
      return true;
    } else {
      return chunkStore_.punchHole();
    }
  }

  // sync meta kv.
  Result<Void> sync() {
    if (useChunkEngine()) {
      return Void{};
    } else {
      return chunkStore_.sync();
    }
  }

  // report unrecycled size.
  Result<Void> reportUnrecycledSize();

  // get used size.
  uint64_t usedSize() const {
    if (staging_) {
      auto size = staging_->committedSize(chainId());
      if (!size) {
        XLOGF(ERR, "stage accounting failed: {}", size.error());
        return 0;
      }
      return *size;
    }
    if (useChunkEngine()) {
      return ChunkEngine::chainUsedSize(*engine_, chainId());
    } else {
      return chunkStore_.usedSize();
    }
  }

  // get unused size.
  uint64_t unusedSize() const { return unusedSize_; }

  // get all uncommitted chunk ids.
  Result<std::vector<ChunkId>> uncommitted() {
    if (ecOnly()) {
      return makeError(StatusCode::kInvalidArg, "legacy uncommitted query is forbidden on an EC target");
    }
    if (useChunkEngine()) {
      return ChunkEngine::queryUncommittedChunks(*engine_, chainId());
    } else {
      return chunkStore_.uncommitted();
    }
  }

  // Record the snapshot sent to a predecessor before accepting SyncDone.
  bool recordSyncStart(ChainVer version);

  // reset uncommitted chunk to committed state.
  Result<Void> resetUncommitted(ChainVer chainVer) {
    if (ecOnly()) {
      return makeError(StatusCode::kInvalidArg, "CRAQ recovery is forbidden on an EC target");
    }
    if (useChunkEngine()) {
      return ChunkEngine::resetUncommittedChunks(*engine_, chainId(), chainVer);
    } else {
      return chunkStore_.resetUncommitted(chainVer);
    }
  }

  // enable or disable emergency recycling.
  void setEmergencyRecycling(bool enable) {
    if (useChunkEngine()) {
      return;
    } else {
      return chunkStore_.setEmergencyRecycling(enable);
    }
  }

  // record real read.
  void recordRealRead(uint32_t bytes, Duration latency) const;

  // disk monitor tag.
  auto &tag() const { return diskTag_; }

  // check alive or not.
  std::weak_ptr<bool> aliveWeakPtr() const { return alive_; }

  // global serial number.
  auto generationId() const { return generationId_; }

  // release self.
  Result<Void> release() {
    released_ = true;
    return sync();
  }

  // check if chunk engine is used.
  inline bool useChunkEngine() const { return targetConfig_.only_chunk_engine; }
  bool ecOnly() const { return targetConfig_.ec_only; }

 private:
  friend class EcGcExecutor;
  friend class EcGcAbsentExecutor;
  friend class TargetMap;
  friend class StorageTargets;

  // Only for the ordinary replica engine. An UpdateJob can outlive
  // the routing snapshot that queued it. Commits of admitted writes
  // retain their Rust owner and must still be able to finish.
  struct PrepareState {
    ChainVer minimumVersion{};
    size_t inFlight = 0;
    bool paused = false;
    bool syncOnly = false;
    bool syncStarted = false;
  };
  folly::Synchronized<PrepareState, std::mutex> prepares_;
  Result<uint32_t> prepareEngineUpdate(UpdateJob &job);
  bool pausePrepares();
  void resumePrepares(ChainVer version, bool syncOnly = false);
  Result<Void> finishRecoverySync(ChainVer version);

  Result<EcGcLocalTarget> gcLocalTarget(NodeId actualLocalNode) const;
  Result<EcGcLedgerReceipt> executeGc(const VerifiedEcGcRequest &, NodeId actualLocalNode) const;
  Result<EcGcAbsentLedgerReceipt> executeGcAbsent(const VerifiedEcGcAbsentRequest &, NodeId actualLocalNode) const;
  const Config &config_;
  std::shared_ptr<bool> alive_ = std::make_shared<bool>();
  uint32_t diskIndex_;
  uint32_t generationId_;
  chunk_engine::Engine *engine_{};
  std::shared_ptr<EcStagingEngine> staging_;
  mutable std::mutex ecScopeMutex_;
  std::shared_ptr<EcScope> ecScope_;
  EcScopeTargetIdentity ecScopeIdentity_{};
  std::atomic<uint64_t> unusedSize_{};
  monitor::TagSet diskTag_;
  monitor::TagSet targetTag_;
  monitor::Recorder::TagRef<monitor::CountRecorder> readCountPerDisk_;
  monitor::Recorder::TagRef<monitor::CountRecorder> readBytesPerDisk_;
  monitor::Recorder::TagRef<monitor::CountRecorder> readSuccBytesPerDisk_;
  monitor::Recorder::TagRef<monitor::LatencyRecorder> readSuccLatencyPerDisk_;
  monitor::Recorder::TagRef<monitor::ValueRecorder> targetUsedSize_;
  monitor::Recorder::TagRef<monitor::ValueRecorder> targetReservedSize_;
  monitor::Recorder::TagRef<monitor::ValueRecorder> targetUnrecycledSize_;
  PhysicalConfig targetConfig_;
  // First binding can race a read through an earlier map snapshot.
  std::atomic<uint32_t> physicalChain_{0};
  std::atomic<bool> bindingNeedsSync_{false};
  ChunkStore chunkStore_;
  CoLockManager<> chunkLocks_;
  CoLockManager<> channelLocks_;
  folly::Synchronized<std::set<Size>, std::mutex> chunkSizeList_;
  bool released_ = false;
  bool retiringReplica_ = false;
  bool initialized_ = false;
};

}  // namespace hf3fs::storage
