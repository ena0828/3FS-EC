#pragma once

#include <atomic>
#include <chrono>
#include <folly/concurrency/ConcurrentHashMap.h>
#include <folly/executors/CPUThreadPoolExecutor.h>
#include <functional>

#include "analytics/StructuredTraceLog.h"
#include "client/mgmtd/IMgmtdClientForServer.h"
#include "client/mgmtd/RoutingInfo.h"
#include "client/storage/EcRmwTransport.h"
#include "client/storage/StorageMessenger.h"
#include "common/net/Server.h"
#include "common/net/Transport.h"
#include "common/net/ib/IBSocket.h"
#include "common/net/ib/RDMABuf.h"
#include "common/utils/Address.h"
#include "common/utils/ConfigBase.h"
#include "common/utils/Coroutine.h"
#include "common/utils/LockManager.h"
#include "common/utils/Semaphore.h"
#include "fbs/storage/Ec.h"
#include "fbs/storage/EcAuthorized.h"
#include "fbs/storage/EcGcDiscovery.h"
#include "fbs/storage/EcHelperDeadline.h"
#include "fbs/storage/EcGcRpc.h"
#include "fbs/storage/EcStageResultV2.h"
#include "fbs/storage/EcStageClock.h"
#include "fbs/storage/EcReceiverReadRpc.h"
#include "storage/aio/AioReadWorker.h"
#include "storage/ec_gc/EcGcExecutor.h"
#include "storage/ec_gc/EcGcAbsentExecutor.h"
#include "storage/ec_helper/EcHelperRuntime.h"
#include "storage/ec_rmw/EcRmwRuntime.h"
#include "storage/ec_scope/EcScopeControlExecutor.h"
#include "storage/ec_scope/EcReadAuthorizationRuntime.h"
#include "storage/ec_scope/EcTargetDiscoveryExecutor.h"
#include "storage/ec_scope/EcTargetRetirementExecutor.h"
#include "storage/service/BufferPool.h"
#include "storage/service/ReliableForwarding.h"
#include "storage/service/ReliableUpdate.h"
#include "storage/store/StorageTargets.h"
#include "storage/update/UpdateWorker.h"

namespace hf3fs::storage {

struct Components;
class EcHelperSource;

class StorageOperator {
 public:
  class Config : public ConfigBase<Config> {
    CONFIG_OBJ(write_worker, UpdateWorker::Config);
    CONFIG_OBJ(event_trace_log, analytics::StructuredTraceLog<StorageEventTrace>::Config);
    CONFIG_HOT_UPDATED_ITEM(max_num_results_per_query, uint32_t{100});
    CONFIG_HOT_UPDATED_ITEM(batch_read_job_split_size, uint32_t{1024});
    CONFIG_HOT_UPDATED_ITEM(post_buffer_per_bytes, 64_KB);
    CONFIG_HOT_UPDATED_ITEM(batch_read_ignore_chain_version, false);
    CONFIG_HOT_UPDATED_ITEM(max_concurrent_rdma_writes, 256U);
    CONFIG_HOT_UPDATED_ITEM(max_concurrent_rdma_reads, 256U);
    CONFIG_HOT_UPDATED_ITEM(read_only, false);
    CONFIG_HOT_UPDATED_ITEM(rdma_transmission_req_timeout, 0_ms);
    CONFIG_HOT_UPDATED_ITEM(apply_transmission_before_getting_semaphore, true);
    CONFIG_ITEM(enable_ec_fragments, false);
    CONFIG_ITEM(allow_unsafe_ec_fragment_rpc_for_testing, false);
    CONFIG_ITEM(ec_capability_key_file, Path{});
    CONFIG_ITEM(ec_receiver_read_max_ttl_seconds, uint64_t{kEcGrantDefaultTtlSeconds},
                [](auto value) { return value > 0 && value <= kEcGrantMaxTtlSeconds; });
    CONFIG_ITEM(ec_receiver_stage_max_ttl_seconds, uint64_t{kEcGrantDefaultTtlSeconds},
                [](auto value) { return value > 0 && value <= kEcGrantMaxTtlSeconds; });
    CONFIG_ITEM(enable_ec_rmw, false);
    CONFIG_ITEM(ec_rmw_key_file, Path{});
    CONFIG_ITEM(ec_rmw_authority, std::string{});
    CONFIG_OBJ(ec_rmw_client, client::StorageClient::Config);
    CONFIG_OBJ(ec_rmw_transport, net::Client::Config);
    CONFIG_ITEM(enable_ec_helpers, false);
    CONFIG_ITEM(require_ec_helper_clock_handshake, true);
    // Enable only when the next helpers accept a shorter confirmed interval.
    // This affects preparation between helpers, never a client or a legacy hop.
    CONFIG_ITEM(ec_helper_shorten_forward_budget, false);
    // Legacy helpers only. Bound how far this Storage's wall clock at admission can lag the sender's
    // wall time at dispatch plus elapsed transit time, including clock steps in flight.
    CONFIG_ITEM(ec_helper_clock_uncertainty_ms, 0u, [](auto value) { return value < EcHelperDeadline::kMaximumMillis; });
    CONFIG_ITEM(ec_helper_key_file, Path{});
    CONFIG_ITEM(enable_ec_gc, false);
    CONFIG_ITEM(ec_gc_key_file, Path{});
    CONFIG_ITEM(ec_gc_key_id, std::string{});
    CONFIG_ITEM(ec_gc_authority, std::string{});
    CONFIG_ITEM(enable_ec_scope_control, false);
    CONFIG_ITEM(enable_ec_target_retirement, false);
    CONFIG_ITEM(ec_scope_control_key_file, Path{});
    CONFIG_ITEM(ec_scope_control_authority, std::string{});
    CONFIG_ITEM(max_concurrent_ec_requests, 8u, [](auto value) { return value > 0 && value <= 64; });
    CONFIG_ITEM(ec_scope_load_wait_ms, 250u, [](auto value) { return value <= 1000; });
  };

  StorageOperator(const Config &config, Components &components)
      : config_(config),
        components_(components),
        updateWorker_(config_.write_worker()),
        storageEventTrace_(config.event_trace_log()) {
    for (const auto &ibdev : net::IBDevice::all()) {
      concurrentRdmaWriteSemaphore_.emplace(ibdev->id(), config.max_concurrent_rdma_writes());
      concurrentRdmaReadSemaphore_.emplace(ibdev->id(), config.max_concurrent_rdma_reads());
    }

    onConfigUpdated_ = config_.addCallbackGuard([this]() {
      for (auto &[_, semaphore] : concurrentRdmaWriteSemaphore_) {
        semaphore.changeUsableTokens(config_.max_concurrent_rdma_writes());
      }
      for (auto &[_, semaphore] : concurrentRdmaReadSemaphore_) {
        semaphore.changeUsableTokens(config_.max_concurrent_rdma_reads());
      }
    });
  }

  Result<Void> init(uint32_t numberOfDisks);

  Result<Void> stopAndJoin();
  DynamicCoroutinesPool *ecHelperDispatchPool() const {
    return ecHelpers_ ? ecHelpers_->dispatchPool() : nullptr;
  }

  CoTryTask<BatchReadRsp> batchRead(ServiceRequestContext &requestCtx,
                                    const BatchReadReq &req,
                                    serde::CallContext &ctx);

  CoTryTask<WriteRsp> write(ServiceRequestContext &requestCtx, const WriteReq &req, net::IBSocket *ibSocket);

  CoTryTask<UpdateRsp> update(ServiceRequestContext &requestCtx, const UpdateReq &req, net::IBSocket *ibSocket);

  CoTryTask<QueryLastChunkRsp> queryLastChunk(ServiceRequestContext &requestCtx, const QueryLastChunkReq &req);

  CoTryTask<TruncateChunksRsp> truncateChunks(ServiceRequestContext &requestCtx, const TruncateChunksReq &req);

  CoTryTask<RemoveChunksRsp> removeChunks(ServiceRequestContext &requestCtx, const RemoveChunksReq &req);

  CoTryTask<TargetSyncInfo> syncStart(const SyncStartReq &req);

  CoTryTask<SyncDoneRsp> syncDone(const SyncDoneReq &req);

  CoTryTask<SpaceInfoRsp> spaceInfo(const SpaceInfoReq &req);

  CoTryTask<CreateTargetRsp> createTarget(const CreateTargetReq &req);

  CoTryTask<EcCreateTargetRsp> createEcTarget(const EcCreateTargetReq &req);
  CoTryTask<EcCreateRsp> createEcFragment(const EcCreateReq &req);
  CoTryTask<EcReadRsp> readEcFragment(const EcReadReq &req);
  CoTryTask<EcReconcileRsp> reconcileEcFragment(const EcReconcileReq &req);
  CoTryTask<EcCreateRsp> authorizedCreateEcFragment(const EcAuthorizedCreateReq &req);
  CoTryTask<EcReadRsp> authorizedReadEcFragment(const EcAuthorizedReadReq &req);
  CoTryTask<EcReconcileRsp> authorizedReconcileEcFragment(const EcAuthorizedReconcileReq &req);

  CoTryTask<EcHelperHopRsp> executeEcHelper(const EcHelperHopReq &request,
                                           net::Address::Type transportType = net::Address::TCP);
  CoTryTask<EcHelperDirectHopRsp> executeEcHelperDirect(const EcHelperDirectHopReq &request,
                                                       net::Address::Type transportType = net::Address::TCP);
  CoTryTask<EcHelperClockPrepareRsp> prepareEcHelperClock(const EcHelperClockPrepareReq &, net::Address::Type);
  CoTryTask<EcHelperHopRsp> executeClockedEcHelper(const EcClockedHelperReq &, net::Address::Type);
  CoTryTask<EcHelperDirectHopRsp> executeClockedEcHelperDirect(const EcClockedHelperDirectReq &, net::Address::Type);
  CoTryTask<EcRmwStatusRsp> installEcRmw(const EcRmwInstallReq &,
                                         net::Address::Type transportType = net::Address::TCP);
  CoTryTask<EcRmwStatusRsp> putEcRmw(const EcRmwPutReq &,
                                         net::Address::Type transportType = net::Address::TCP);
  CoTryTask<EcRmwStatusRsp> actionEcRmw(const EcRmwActionReq &,
                                         net::Address::Type transportType = net::Address::TCP);
  CoTryTask<EcTargetRetirementRsp> prepareEcTargetRetirement(const EcTargetRetirementRequest &req);
  CoTryTask<EcTargetRetirementRsp> queryEcTargetRetirement(const EcTargetRetirementRequest &req);
  CoTryTask<EcScopeControlRsp> revokeEcScope(const EcScopeControlRequest &req);
  CoTryTask<EcScopeControlRsp> queryEcScopeDrain(const EcScopeControlRequest &req);
  CoTryTask<EcGcAbsentRsp> exchangeEcGcAbsent(const EcGcAbsentRequest &);
  CoTryTask<EcGcAbsentDiscoveryRsp> getEcGcAbsentCapability(const EcGcAbsentDiscoveryRequest &);
  CoTryTask<EcGcRsp> exchangeEcGc(const EcGcRequest &request);
  CoTryTask<EcTargetDiscoveryRsp> getEcTargetIdentity(const EcTargetDiscoveryRequest &req);
  CoTryTask<EcGcDiscoveryRsp> getEcGcCapability(const EcGcDiscoveryRequest &request);
  CoTryTask<EcGcProbeChallengeRsp> challengeEcGcProbe(const EcGcProbeRequest &request);
  CoTryTask<EcGcProbeObservationRsp> observeEcGcProbe(const EcGcProbeConfirmation &confirmation);

  CoTryTask<EcReadBlockV2Rsp> readEcBlockV2(const EcReadBlockV2Req &request);
  CoTryTask<EcReadPinChallengeRsp> challengeEcReadPin(const EcReadPinChallengeReq &request);
  CoTryTask<EcReadBlockV2Rsp> readEcBlockBoundV2(const EcReadBlockBoundV2Req &request);
  CoTryTask<EcReadbackV2Rsp> readbackEcReplacementV2(const EcReadbackV2Req &request);
  CoTryTask<EcStageV2Rsp> beginEcStageV2(const EcBeginStageV2Req &request);
  CoTryTask<EcStageClockRsp> sampleEcStageClock(const EcStageClockReq &request);
  CoTryTask<EcStageV2Rsp> appendEcStageV2(const EcAppendStageV2Req &request);
  CoTryTask<EcStageV2Rsp> queryEcStageV2(const EcQueryStageV2Req &request);
  CoTryTask<EcStageV2Rsp> reconcileEcStageV2(const EcReconcileStageV2Req &request);
  CoTryTask<EcSealStageV2Rsp> sealEcStageV2(const EcSealStageV2Req &request);

  CoTryTask<OfflineTargetRsp> offlineTarget(const OfflineTargetReq &req);

  CoTryTask<RemoveTargetRsp> removeTarget(const RemoveTargetReq &req);

  CoTryTask<QueryChunkRsp> queryChunk(const QueryChunkReq &req);

  CoTryTask<GetAllChunkMetadataRsp> getAllChunkMetadata(const GetAllChunkMetadataReq &req);

 protected:
  using ChunkMetadataProcessor = std::function<CoTryTask<void>(const ChunkId &, const ChunkMetadata &)>;

  CoTask<IOResult> handleUpdate(ServiceRequestContext &requestCtx,
                                UpdateReq &req,
                                net::IBSocket *ibSocket,
                                TargetPtr &target);

  CoTask<IOResult> doUpdate(ServiceRequestContext &requestCtx,
                            const UpdateIO &updateIO,
                            const UpdateOptions &updateOptions,
                            uint32_t featureFlags,
                            const std::shared_ptr<StorageTarget> &target,
                            net::IBSocket *ibSocket,
                            BufferPool::Buffer &buffer,
                            net::RDMARemoteBuf &remoteBuf,
                            ChunkEngineUpdateJob &chunkEngineJob,
                            bool allowToAllocate);

  CoTask<IOResult> doCommit(ServiceRequestContext &requestCtx,
                            const CommitIO &commitIO,
                            const UpdateOptions &updateOptions,
                            ChunkEngineUpdateJob &chunkEngineJob,
                            uint32_t featureFlags,
                            const std::shared_ptr<StorageTarget> &target);

  Result<std::vector<std::pair<ChunkId, ChunkMetadata>>> doQuery(ServiceRequestContext &requestCtx,
                                                                 const VersionedChainId &vChainId,
                                                                 const ChunkIdRange &chunkIdRange);

  CoTryTask<uint32_t> processQueryResults(ServiceRequestContext &requestCtx,
                                          const VersionedChainId &vChainId,
                                          const ChunkIdRange &chunkIdRanges,
                                          ChunkMetadataProcessor processor,
                                          bool &moreChunksInRange);

  CoTask<IOResult> doTruncate(ServiceRequestContext &requestCtx,
                              const TruncateChunkOp &op,
                              flat::UserInfo userInfo,
                              uint32_t featureFlags);

  CoTask<IOResult> doRemove(ServiceRequestContext &requestCtx,
                            const RemoveChunksOp &op,
                            flat::UserInfo userInfo,
                            uint32_t featureFlags);

 private:
  friend class ReliableUpdate;
  friend class StorageEcAuthorizationTestAccess;
  friend class StorageEcStageAuthorizationTestAccess;

  Result<Void> initEcHelpers();
  Result<net::Address> ecHelperAddress(const EcScopeEndpoint &, ChainVer, net::Address::Type) const;
  static EcScopeBinding helperBinding(const EcHelperSource &, const EcScopeTargetIdentity &);
  CoTryTask<EcReadBlockResultV2> readEcHelperSource(const EcHelperSource &,
                                                   const TargetPtr &,
                                                   const EcHelperDeadline &,
                                                   std::function<Result<Void>()> checkHop);
  CoTryTask<EcHelperHopRsp> dispatchEcHelper(const EcHelperHopReq &, std::optional<EcHelperDeadline>, net::Address::Type);
  CoTryTask<EcHelperDirectHopRsp> dispatchEcHelperDirect(const EcHelperDirectHopReq &, std::optional<EcHelperDeadline>,
                                                        net::Address::Type);
  CoTryTask<EcHelperHopResult> executeEcHelperOwned(EcHelperHopReq,
                                                   EcHelperDeadline deadline,
                                                   net::Address::Type transportType);
  CoTryTask<EcHelperDirectHopResult> executeEcHelperDirectOwned(EcHelperDirectHopReq,
                                                              EcHelperDeadline deadline,
                                                              net::Address::Type transportType);
  std::unique_ptr<EcHelperRuntime> ecHelpers_;

  Result<Void> initEcGc();
  Result<Void> initEcRmw();
  CoTryTask<EcRmwStatus> installEcRmwOwned(EcRmwInstallReq, client::EcRequestControl,
                                          std::chrono::steady_clock::time_point received);
  std::shared_ptr<const EcRmwKey> ecRmwKey_;
  Uuid ecRmwAuthority_ = Uuid::zero();
  std::unique_ptr<EcRmwRuntime> ecRmw_;
  std::shared_ptr<EcRmwResources> ecRmwResources_;
  std::shared_ptr<hf3fs::client::IMgmtdClientForServer> ecRmwMgmtd_;
  std::shared_ptr<client::StorageClient> ecRmwStorage_;
  std::shared_ptr<client::EcRmwTransport> ecRmwTransport_;
  std::optional<EcKeyFileIdentity> ecGcKeyFileIdentity_;
  std::unique_ptr<EcGcExecutor> ecGc_;
  std::unique_ptr<EcGcAbsentExecutor> ecGcAbsent_;
  std::optional<EcKeyFileIdentity> ecControlKeyFileIdentity_;
  std::optional<EcKeyFileIdentity> ecHelperKeyFileIdentity_;

  Result<Void> initEcScopeControl();
  CoTryTask<EcScopeControlRsp> controlEcScope(const EcScopeControlRequest &, EcScopeControlAction);
  CoTryTask<EcTargetRetirementRsp> controlEcTargetRetirement(const EcTargetRetirementRequest &, EcTargetRetirementAction);
  std::unique_ptr<EcTargetRetirementExecutor> ecTargetRetirement_;
  std::unique_ptr<EcScopeControlExecutor> ecScopeControl_;
  std::unique_ptr<EcTargetDiscoveryExecutor> ecDiscovery_;

  struct EcStageExecution {
    EcStageResult result;
    EcFragmentReceiptV2 receipt;
    uint32_t blockIndex;
    // Readback measures the returned block after the worker's postcheck. Keep
    // the verified immutable receiver grant for its final delivery check.
    std::optional<VerifiedEcGrantV2> receiverGrant = std::nullopt;
  };
  template <typename Request>
  CoTryTask<EcStageExecution> executeEcStageV2(const Request &, EcStageOperation);
  CoTryTask<EcReadBlockResultV2> executeEcReceiverRead(const EcReadBlockBoundV2Req &);
  std::shared_ptr<EcReadAuthorizationRuntime> ecReadAuthorization_;
  template <typename Request>
  CoTryTask<EcStageV2Rsp> stageStateV2(const Request &, EcStageOperation);

  Result<TargetPtr> ecTarget(VersionedChainId chain, TargetId targetId, bool writing) const;
  Result<Void> validateEcTarget(const TargetPtr &expected, bool writing) const;
  enum class EcValidationPhase { BeforeAdmission, Recheck };
  using EcValidation = std::function<Result<Void>(EcValidationPhase)>;
  Result<Void> validateUnsafeEcAccess() const;
  EcValidation ecAuthorization(const EcCapability &grant, EcGrantBinding expected, EcGrantRight right) const;
  CoTryTask<EcCreateRsp> createEcFragmentImpl(const EcCreateReq &req, EcValidation authorization);
  CoTryTask<EcReadRsp> readEcFragmentImpl(const EcReadReq &req, EcValidation authorization);
  CoTryTask<EcReconcileRsp> reconcileEcFragmentImpl(const EcReconcileReq &req, EcValidation authorization);
  std::shared_ptr<const std::atomic<uint64_t>> ecHelperQueueClock_;
  std::function<uint64_t()> ecAuthorizationNow_ = [] {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count());
  };

  ConstructLog<"storage::StorageOperator"> constructLog_;
  const Config &config_;
  Components &components_;
  UpdateWorker updateWorker_;
  analytics::StructuredTraceLog<StorageEventTrace> storageEventTrace_;
  std::unique_ptr<ConfigCallbackGuard> onConfigUpdated_;
  std::map<uint8_t, hf3fs::Semaphore> concurrentRdmaWriteSemaphore_;
  std::map<uint8_t, hf3fs::Semaphore> concurrentRdmaReadSemaphore_;
  std::atomic<uint64_t> totalReadBytes_{};
  std::atomic<uint64_t> totalReadIOs_{};
  Semaphore ecFragmentSemaphore_{config_.max_concurrent_ec_requests(), 64};
};

}  // namespace hf3fs::storage
