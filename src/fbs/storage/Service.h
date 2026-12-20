#pragma once

#include "common/serde/Service.h"
#include "fbs/storage/Common.h"
#include "fbs/storage/Ec.h"
#include "fbs/storage/EcAuthorized.h"
#include "fbs/storage/EcGcDiscovery.h"
#include "fbs/storage/EcGcProbe.h"
#include "fbs/storage/EcGcRpc.h"
#include "fbs/storage/EcGcAbsentDiscovery.h"
#include "fbs/storage/EcHelper.h"
#include "fbs/storage/EcHelperClock.h"
#include "fbs/storage/EcHelperDirect.h"
#include "fbs/storage/EcRmwRpc.h"
#include "fbs/storage/EcReceiverReadRpc.h"
#include "fbs/storage/EcScopeControl.h"
#include "fbs/storage/EcStageResultV2.h"
#include "fbs/storage/EcStageClock.h"
#include "fbs/storage/EcTargetDiscovery.h"
#include "fbs/storage/EcTargetRetirementControl.h"

namespace hf3fs::storage {

SERDE_SERVICE(StorageSerde, 3) {
  SERDE_SERVICE_METHOD(batchRead, 1, BatchReadReq, BatchReadRsp);
  SERDE_SERVICE_METHOD(write, 2, WriteReq, WriteRsp);
  SERDE_SERVICE_METHOD(update, 3, UpdateReq, UpdateRsp);
  SERDE_SERVICE_METHOD(queryLastChunk, 5, QueryLastChunkReq, QueryLastChunkRsp);
  SERDE_SERVICE_METHOD(truncateChunks, 6, TruncateChunksReq, TruncateChunksRsp);
  SERDE_SERVICE_METHOD(removeChunks, 7, RemoveChunksReq, RemoveChunksRsp);
  SERDE_SERVICE_METHOD(syncStart, 8, SyncStartReq, TargetSyncInfo);
  SERDE_SERVICE_METHOD(syncDone, 9, SyncDoneReq, SyncDoneRsp);
  SERDE_SERVICE_METHOD(spaceInfo, 10, SpaceInfoReq, SpaceInfoRsp);
  SERDE_SERVICE_METHOD(createTarget, 11, CreateTargetReq, CreateTargetRsp);
  SERDE_SERVICE_METHOD(queryChunk, 12, QueryChunkReq, QueryChunkRsp);
  SERDE_SERVICE_METHOD(getAllChunkMetadata, 13, GetAllChunkMetadataReq, GetAllChunkMetadataRsp);
  SERDE_SERVICE_METHOD(offlineTarget, 16, OfflineTargetReq, OfflineTargetRsp);
  SERDE_SERVICE_METHOD(removeTarget, 17, RemoveTargetReq, RemoveTargetRsp);
  SERDE_SERVICE_METHOD(createEcTarget, 18, EcCreateTargetReq, EcCreateTargetRsp);
  SERDE_SERVICE_METHOD(createEcFragment, 19, EcCreateReq, EcCreateRsp);
  SERDE_SERVICE_METHOD(readEcFragment, 20, EcReadReq, EcReadRsp);
  SERDE_SERVICE_METHOD(reconcileEcFragment, 21, EcReconcileReq, EcReconcileRsp);
  SERDE_SERVICE_METHOD(authorizedCreateEcFragment, 22, EcAuthorizedCreateReq, EcCreateRsp);
  SERDE_SERVICE_METHOD(authorizedReadEcFragment, 23, EcAuthorizedReadReq, EcReadRsp);
  SERDE_SERVICE_METHOD(authorizedReconcileEcFragment, 24, EcAuthorizedReconcileReq, EcReconcileRsp);
  SERDE_SERVICE_METHOD(revokeEcScope, 25, EcScopeControlRequest, EcScopeControlRsp);
  SERDE_SERVICE_METHOD(queryEcScopeDrain, 26, EcScopeControlRequest, EcScopeControlRsp);
  SERDE_SERVICE_METHOD(getEcTargetIdentity, 27, EcTargetDiscoveryRequest, EcTargetDiscoveryRsp);
  SERDE_SERVICE_METHOD(exchangeEcGc, 28, EcGcRequest, EcGcRsp);
  SERDE_SERVICE_METHOD(getEcGcCapability, 29, EcGcDiscoveryRequest, EcGcDiscoveryRsp);
  SERDE_SERVICE_METHOD(prepareEcTargetRetirement, 30, EcTargetRetirementRequest, EcTargetRetirementRsp);
  SERDE_SERVICE_METHOD(queryEcTargetRetirement, 31, EcTargetRetirementRequest, EcTargetRetirementRsp);
  SERDE_SERVICE_METHOD(readEcBlockV2, 40, EcReadBlockV2Req, EcReadBlockV2Rsp);
  SERDE_SERVICE_METHOD(beginEcStageV2, 41, EcBeginStageV2Req, EcStageV2Rsp);
  SERDE_SERVICE_METHOD(appendEcStageV2, 42, EcAppendStageV2Req, EcStageV2Rsp);
  SERDE_SERVICE_METHOD(queryEcStageV2, 43, EcQueryStageV2Req, EcStageV2Rsp);
  SERDE_SERVICE_METHOD(reconcileEcStageV2, 44, EcReconcileStageV2Req, EcStageV2Rsp);
  SERDE_SERVICE_METHOD(sealEcStageV2, 45, EcSealStageV2Req, EcSealStageV2Rsp);
  SERDE_SERVICE_METHOD(executeEcHelper, 46, EcHelperHopReq, EcHelperHopRsp);
  SERDE_SERVICE_METHOD(installEcRmw, 47, EcRmwInstallReq, EcRmwStatusRsp);
  SERDE_SERVICE_METHOD(putEcRmw, 48, EcRmwPutReq, EcRmwStatusRsp);
  SERDE_SERVICE_METHOD(actionEcRmw, 49, EcRmwActionReq, EcRmwStatusRsp);
  SERDE_SERVICE_METHOD(executeEcHelperDirect, 50, EcHelperDirectHopReq, EcHelperDirectHopRsp);
  SERDE_SERVICE_METHOD(exchangeEcGcAbsent, 51, EcGcAbsentRequest, EcGcAbsentRsp);
  SERDE_SERVICE_METHOD(getEcGcAbsentCapability, 52, EcGcAbsentDiscoveryRequest, EcGcAbsentDiscoveryRsp);
  SERDE_SERVICE_METHOD(prepareEcHelperClock, 53, EcHelperClockPrepareReq, EcHelperClockPrepareRsp);
  SERDE_SERVICE_METHOD(executeClockedEcHelper, 54, EcClockedHelperReq, EcHelperHopRsp);
  SERDE_SERVICE_METHOD(executeClockedEcHelperDirect, 55, EcClockedHelperDirectReq, EcHelperDirectHopRsp);
  SERDE_SERVICE_METHOD(readbackEcReplacementV2, 56, EcReadbackV2Req, EcReadbackV2Rsp);
  SERDE_SERVICE_METHOD(challengeEcReadPin, 57, EcReadPinChallengeReq, EcReadPinChallengeRsp);
  SERDE_SERVICE_METHOD(readEcBlockBoundV2, 58, EcReadBlockBoundV2Req, EcReadBlockBoundV2Rsp);
  SERDE_SERVICE_METHOD(challengeEcGcProbe, 59, EcGcProbeRequest, EcGcProbeChallengeRsp);
  SERDE_SERVICE_METHOD(observeEcGcProbe, 60, EcGcProbeConfirmation, EcGcProbeObservationRsp);
  SERDE_SERVICE_METHOD(sampleEcStageClock, 61, EcStageClockReq, EcStageClockRsp);
};

}  // namespace hf3fs::storage
