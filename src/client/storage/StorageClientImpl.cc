#include "StorageClientImpl.h"

#include <boost/core/ignore_unused.hpp>
#include <type_traits>
#include <folly/Random.h>
#include <folly/experimental/coro/Collect.h>
#include <folly/experimental/coro/Sleep.h>
#include <folly/experimental/coro/Timeout.h>
#include <folly/experimental/symbolizer/Symbolizer.h>
#include <memory>
#include <random>

#include "EcGrantActivation.h"
#include "EcHelperClockExchange.h"
#include "EcQueuedSend.h"
#include "EcRpcObservation.h"
#include "TargetSelection.h"
#include "common/logging/LogHelper.h"
#include "common/monitor/Recorder.h"
#include "common/monitor/ScopedMetricsWriter.h"
#include "common/utils/ExponentialBackoffRetry.h"
#include "common/utils/RequestInfo.h"
#include "common/utils/Result.h"
#include "common/utils/SemaphoreGuard.h"
#include "common/utils/StatusCodeConversion.h"
#include "common/utils/StringUtils.h"
#include "fbs/storage/EcHelperDeadline.h"
#include "fbs/storage/EcStageValidationV2.h"
#include "storage/ec_repair/EcHelperAuthorization.h"
#include "storage/ec_repair/EcHelperDirectAuthorization.h"

namespace hf3fs::storage::client {

namespace {
using EcTransportPolicy = EcRequestControl::TransportPolicy;

// The origin's BOOTTIME limit also runs during suspend. Recompute the
// intersection at admission boundaries, never extend it from a saved duration.
std::chrono::steady_clock::duration ecTimeLeft(const EcRequestControl &control) {
  using namespace std::chrono;
  const auto now = steady_clock::now();
  if (control.deadline <= now) return steady_clock::duration::zero();
  const auto left = control.deadline - now;
  if (!control.helperBootDeadlineMicros)
    return control.workerReceiver ? steady_clock::duration::zero() : left;
  uint64_t boot = 0;
  if (control.workerReceiver) {
    if (control.workerWindow) return steady_clock::duration::zero();
    const auto sampled = control.workerReceiver->observe(ecHelperBootMicros);
    if (sampled && *sampled < *control.helperBootDeadlineMicros)
      boot = *control.helperBootDeadlineMicros - *sampled - 1;
  } else {
    boot = ecHelperClockRemainingMicros(*control.helperBootDeadlineMicros);
  }
  // Bound the unsigned value before converting to the clock's signed ticks.
  if (boot > static_cast<uint64_t>(duration_cast<microseconds>(left).count())) return left;
  return duration_cast<steady_clock::duration>(microseconds(boot));
}

// The local worker fence is not a general client credential. Only the six
// D3 data operations used by RMW may carry it, never a clock sample, helper
// request or a different read protocol. The target still authenticates its D3.
template <typename Req>
Result<Void> checkEcWorkerReceiver(const Req &request, const EcRequestControl &control) {
  constexpr bool data = std::is_same_v<Req, EcReadBlockV2Req> || std::is_same_v<Req, EcBeginStageV2Req> ||
                        std::is_same_v<Req, EcAppendStageV2Req> || std::is_same_v<Req, EcQueryStageV2Req> ||
                        std::is_same_v<Req, EcReconcileStageV2Req> || std::is_same_v<Req, EcSealStageV2Req>;
  if constexpr (data) {
    if (request.grant.claims.version != kEcGrantVersionV2 && control.workerWindow)
      return makeError(StatusCode::kInvalidArg, "receiver data grants cannot use a legacy worker window");
  }
  if (!control.workerReceiver) return Void{};
  if (control.workerWindow || !control.helperBootDeadlineMicros)
    return makeError(StatusCode::kInvalidArg, "receiver worker requires an exclusive local boot deadline");
  if constexpr (data) {
    if (request.grant.claims.version == kEcReceiverGrantVersion) return Void{};
  }
  return makeError(StatusCode::kInvalidArg, "receiver worker fence requires a D3 data operation");
}

Result<Duration> ecHelperTimeLeft(const EcRequestControl &control) {
  if (control.cancellation.isCancellationRequested()) return makeError(StorageClientCode::kRequestCanceled);
  const auto remaining = ecTimeLeft(control);
  if (remaining <= remaining.zero()) return makeError(StorageClientCode::kTimeout);
  return Duration(remaining);
}

// One sleeping Append retains at most one 64 KiB integrity block. Share the
// 2 MiB payload bound across methods and clients without taking I/O permits.
Semaphore &grantActivationWaiters() {
  static Semaphore waiters{32, 32};
  return waiters;
}

// A Storage observation can cross the next wall-clock second before the
// caller does. Check the complete binding before occupying a timer and
// again against real time before handing the result to the caller.
template <typename Verify>
CoTryTask<Void> verifyDiscoveryAtReceipt(const EcRequestControl &control,
                                         uint64_t issued,
                                         uint64_t observed,
                                         Verify verify) {
  using namespace std::chrono;
  const auto received = system_clock::now();
  const auto second = floor<seconds>(received);
  const uint64_t sampled = second.time_since_epoch().count();
  auto valid = verify(sampled);
  if (valid || sampled < issued || !nextGrantTick(observed, sampled)) co_return valid;
  CO_RETURN_ON_ERROR(verify(observed));
  const auto delay = ceil<milliseconds>(seconds(1) - (received - second));
  CO_RETURN_ON_ERROR(co_await waitOneGrantTick(control, delay));
  co_return verify(floor<seconds>(system_clock::now()).time_since_epoch().count());
}

void logGcTransportFailure(const char *protocol, const char *phase, const EcGcCertificate &certificate,
                           unsigned action, status_code_t code) noexcept {
  try {
    XLOGF(WARN, "EC_GC_DIAG layer=client protocol={} action={} phase={} code={} claim={} alloc={} child={}",
          protocol, action, phase, code, certificate.claimId.toHexString(), certificate.fragment.allocation.toHexString(),
          certificate.fragmentOperation.toHexString());
  } catch (...) {
    // Diagnostics must never replace the original transport outcome.
  }
}

EcRpcMethod observedEcMethod(StorageClient::MethodType method) noexcept {
  using Method = StorageClient::MethodType;
  switch (method) {
    case Method::readEcBlockV2:
    case Method::readEcBlockBoundV2:
    case Method::readbackEcReplacementV2:
      return EcRpcMethod::Read;
    case Method::beginEcStageV2:
      return EcRpcMethod::Begin;
    case Method::appendEcStageV2:
      return EcRpcMethod::Append;
    case Method::queryEcStageV2:
      return EcRpcMethod::Query;
    case Method::reconcileEcStageV2:
      return EcRpcMethod::Reconcile;
    case Method::sealEcStageV2:
      return EcRpcMethod::Seal;
    case Method::executeEcHelper:
    case Method::executeClockedEcHelper:
      return EcRpcMethod::Helper;
    case Method::executeEcHelperDirect:
    case Method::executeClockedEcHelperDirect:
      return EcRpcMethod::HelperDirect;
    case Method::prepareEcHelperClock:
      return EcRpcMethod::HelperClockPrepare;
    default:
      return EcRpcMethod::Count;
  }
}
}  // namespace

namespace detail {
const net::Address *selectStorageRpcEndpoint(const flat::NodeInfo &nodeInfo,
                                             bool allowTcp,
                                             bool tcpOnly,
                                             bool rdmaOnly) {
  if (tcpOnly && rdmaOnly) return nullptr;
  const net::Address *tcpAddress = nullptr;
  for (const auto &group : nodeInfo.app.serviceGroups) {
    // Explicit EC RDMA also filters by service, even when TCP is disallowed.
    // The legacy chunk path (all flags false) keeps its original RDMA routing.
    if ((allowTcp || rdmaOnly) && !group.services.contains("StorageSerde")) continue;
    for (const auto &address : group.endpoints) {
      if (!tcpOnly && address.type == net::Address::Type::RDMA) return &address;
      if (!rdmaOnly && allowTcp && !tcpAddress && address.type == net::Address::Type::TCP)
        tcpAddress = &address;
    }
  }
  return tcpAddress;
}
}  // namespace detail

/* Performance metrics */

static std::unordered_map<StorageClient::MethodType, std::atomic_int64_t> atomic_concurrent_user_calls;
static std::unordered_map<StorageClient::MethodType, std::atomic_int64_t> atomic_num_pending_ops;
static std::unordered_map<StorageClient::MethodType, std::atomic_int64_t> atomic_inflight_requests;

static monitor::DistributionRecorder concurrent_user_calls{"storage_client.concurrent_user_calls"};
static monitor::DistributionRecorder num_pending_ops{"storage_client.num_pending_ops"};
static monitor::DistributionRecorder inflight_requests{"storage_client.inflight_requests"};
static monitor::DistributionRecorder accessed_servers_per_user_call{"storage_client.accessed_servers_per_user_call"};
static monitor::DistributionRecorder requests_per_user_call{"storage_client.requests_per_user_call"};
static monitor::DistributionRecorder requests_per_server{"storage_client.requests_per_server"};
static monitor::DistributionRecorder bytes_per_operation{"storage_client.bytes_per_operation"};
static monitor::DistributionRecorder bytes_per_request{"storage_client.bytes_per_request"};
static monitor::DistributionRecorder bytes_per_user_call{"storage_client.bytes_per_user_call"};
static monitor::DistributionRecorder ops_per_request{"storage_client.ops_per_request"};
static monitor::DistributionRecorder ops_per_user_call{"storage_client.ops_per_user_call"};
static monitor::DistributionRecorder user_call_bw{"storage_client.user_call_bw"};
static monitor::DistributionRecorder request_bw{"storage_client.request_bw"};

static monitor::LatencyRecorder overall_latency{"storage_client.overall_latency"};
static monitor::LatencyRecorder waiting_time{"storage_client.waiting_time"};
static monitor::LatencyRecorder request_latency{"storage_client.request_latency"};
static monitor::LatencyRecorder inflight_time{"storage_client.inflight_time"};
static monitor::LatencyRecorder server_latency{"storage_client.server_latency"};
static monitor::LatencyRecorder network_latency{"storage_client.network_latency"};

static monitor::CountRecorder num_processed_chunks{"storage_client.num_processed_chunks", true /*reset*/};
static monitor::CountRecorder num_completed_ops{"storage_client.num_completed_ops", true /*reset*/};
static monitor::CountRecorder num_failed_ops{"storage_client.num_failed_ops", true /*reset*/};
static monitor::CountRecorder num_retried_ops{"storage_client.num_retried_ops", true /*reset*/};
static monitor::CountRecorder num_error_codes{"storage_client.num_error_codes", true /*reset*/};
static monitor::CountRecorder data_payload_bytes{"storage_client.data_payload_bytes", true /*reset*/};

static monitor::CountRecorder num_processed_chunks_per_user{"storage_client.num_processed_chunks_per_user",
                                                            true /*reset*/};
static monitor::CountRecorder num_completed_ops_per_user{"storage_client.num_completed_ops_per_user", true /*reset*/};
static monitor::CountRecorder num_failed_ops_per_user{"storage_client.num_failed_ops_per_user", true /*reset*/};
static monitor::CountRecorder num_retried_ops_per_user{"storage_client.num_retried_ops_per_user", true /*reset*/};
static monitor::CountRecorder data_payload_bytes_per_user{"storage_client.data_payload_bytes_per_user", true /*reset*/};

/* Request context data */

using TargetOnChain = std::tuple<TargetId, ChainId, ChainVer>;

class ClientRequestContext {
  static constexpr std::string_view kMetricUserTag = "uid";

 public:
  ClientRequestContext(const StorageClient::MethodType &methodType,
                       const flat::UserInfo &userInfo,
                       const DebugOptions &debugOptions,
                       const StorageClient::Config &clientConfig,
                       size_t numOps = 1,
                       uint32_t retryCount = 0,
                       Duration requestTimeout = Duration::zero())
      : methodType(methodType),
        requestTagSet(monitor::instanceTagSet(std::string{magic_enum::enum_name(methodType)})),
        userInfo(userInfo),
        userTagSet(requestTagSet.newTagSet(std::string(kMetricUserTag), fmt::to_string(userInfo.uid))),
        debugOptions(debugOptions),
        clientConfig(clientConfig),
        userCallId(nextUserCallId.fetch_add(1)),
        retryCount(retryCount),
        debugFlags(debugOptions.toDebugFlags()),
        requestTimeout(requestTimeout),
        userCalls(concurrent_user_calls, atomic_concurrent_user_calls.at(methodType), 1, requestTagSet),
        pendingOps(num_pending_ops, atomic_num_pending_ops.at(methodType), numOps, requestTagSet),
        overallLatency(overall_latency, requestTagSet) {}

  ~ClientRequestContext() {
    double bytesPerSec = computeBandwidth(userCallBytes, getElapsedTime());
    if (bytesPerSec > 0.0) user_call_bw.addSample(bytesPerSec, requestTagSet);
  }

  Duration getElapsedTime() { return Duration(overallLatency.getElapsedTime()); }

  void logWaitingTime() { waiting_time.addSample(getElapsedTime(), this->requestTagSet); }

  bool isTimeout() { return getElapsedTime() > requestTimeout; }

  void initDebugFlags() { debugFlags = debugOptions.toDebugFlags(); }

  double computeBandwidth(size_t nbytes, const Duration &duration) {
    size_t microseconds = duration.asUs().count();
    if (nbytes == 0 || microseconds == 0) return 0.0;
    return (double)nbytes * 1000000 / (double)(microseconds);
  }

 public:
  const StorageClient::MethodType methodType;
  const monitor::TagSet requestTagSet;
  const flat::UserInfo userInfo;
  const monitor::TagSet userTagSet;
  const DebugOptions &debugOptions;
  const StorageClient::Config &clientConfig;
  static std::atomic_uint64_t nextUserCallId;
  uint64_t userCallId;
  uint32_t retryCount;
  DebugFlags debugFlags;
  Duration requestTimeout;
  // Owned by the enclosing EC call until the messenger has joined.
  const EcRequestControl *ecControl = nullptr;
  const EcHelperDeadline *legacyEcDeadline = nullptr;
  std::unordered_map<TargetOnChain, uint32_t> numFailures;
  size_t userCallBytes = 0;

  monitor::ScopedCounterWriter userCalls;
  monitor::ScopedCounterWriter pendingOps;
  monitor::ScopedLatencyWriter overallLatency;
};

std::atomic_uint64_t ClientRequestContext::nextUserCallId = 1;

/* Helper functions for status code */

static bool isPermanentError(status_code_t statusCode) {
  switch (statusCode) {
    case StorageClientCode::kMemoryError:
    case StorageClientCode::kInvalidArg:
    case StorageClientCode::kChunkNotFound:
    case StorageClientCode::kBadConfig:
    case StorageClientCode::kProtocolMismatch:
    case StorageClientCode::kRequestCanceled:
    case StorageClientCode::kReadOnlyServer:
    case StorageClientCode::kNoSpace:
    case StorageClientCode::kFoundBug:
    case StorageClientCode::kChecksumMismatch:
      return true;
  }

  return false;
}

static bool isTemporarilyUnavailable(status_code_t statusCode) {
  switch (statusCode) {
    case StorageClientCode::kCommError:
    case StorageClientCode::kTimeout:
    case StorageClientCode::kRemoteIOError:
      return true;
  }

  return false;
}

static bool isFastRetryError(status_code_t statusCode) {
  switch (statusCode) {
    case StorageClientCode::kRoutingVersionMismatch:
    case StorageClientCode::kChunkNotCommit:
      return true;
  }

  return false;
}

/* Helper functions for operations */

#define setResultOfOp(op, res)                                                             \
  do {                                                                                     \
    op->result = (res);                                                                    \
    XLOGF_IF(WARN,                                                                         \
             (op->statusCode() != StatusCode::kOK && !isFastRetryError(op->statusCode())), \
             "Operation {} with id {}, routing target: {}, chunk range: {}, status: {}",   \
             fmt::ptr(op),                                                                 \
             op->requestId,                                                                \
             op->routingTarget,                                                            \
             op->chunkRange(),                                                             \
             op->status());                                                                \
  } while (false)

#define setErrorCodeOfOp(op, errorCode)                                                    \
  do {                                                                                     \
    op->result = (errorCode);                                                              \
    XLOGF_IF(WARN,                                                                         \
             (op->statusCode() != StatusCode::kOK && !isFastRetryError(op->statusCode())), \
             "Operation {} with id {}, routing target: {}, chunk range: {}, status: {}",   \
             fmt::ptr(op),                                                                 \
             op->requestId,                                                                \
             op->routingTarget,                                                            \
             op->chunkRange(),                                                             \
             op->status());                                                                \
  } while (false)

#define setErrorCodeOfOps(ops, errorCode) \
  do {                                    \
    for (auto op : ops) {                 \
      setErrorCodeOfOp(op, (errorCode));  \
    }                                     \
  } while (false)

#define collectFailedOps(ops, failedOps, requestCtx)                                                \
  do {                                                                                              \
    for (size_t opIndex = 0; opIndex < ops.size(); opIndex++) {                                     \
      const auto &op = ops[opIndex];                                                                \
      const auto code = op->statusCode();                                                           \
      ERRLOGF_IF(DBG5,                                                                              \
                 code != StatusCode::kOK && code != StorageClientCode::kChunkNotFound,              \
                 "#{}/{} {} {} operation {} with id {}, "                                           \
                 "routing target: {}, chunk range: {}, user: {}/{}, usercall: #{}, status: {}",     \
                 opIndex + 1,                                                                       \
                 ops.size(),                                                                        \
                 op->statusCode() != StatusCode::kOK ? "Failed" : "Done",                           \
                 magic_enum::enum_name((requestCtx).methodType),                                    \
                 fmt::ptr(op),                                                                      \
                 op->requestId,                                                                     \
                 op->routingTarget,                                                                 \
                 op->chunkRange(),                                                                  \
                 (requestCtx).userInfo.uid,                                                         \
                 (requestCtx).userInfo.gid,                                                         \
                 (requestCtx).userCallId,                                                           \
                 op->status());                                                                     \
      if (op->statusCode() != StatusCode::kOK) {                                                    \
        (failedOps).push_back(op);                                                                  \
      }                                                                                             \
    }                                                                                               \
    XLOGF_IF(ERR,                                                                                   \
             !(failedOps).empty(),                                                                  \
             "Finally collected {}/{} failed {} operations {} issued by user {}/{}, usercall: #{}", \
             (failedOps).size(),                                                                    \
             ops.size(),                                                                            \
             magic_enum::enum_name((requestCtx).methodType),                                        \
             fmt::ptr(&ops),                                                                        \
             (requestCtx).userInfo.uid,                                                             \
             (requestCtx).userInfo.gid,                                                             \
             (requestCtx).userCallId);                                                              \
    num_completed_ops.addSample(ops.size(), (requestCtx).requestTagSet);                            \
    num_completed_ops_per_user.addSample(ops.size(), (requestCtx).userTagSet);                      \
  } while (false)

#define reportNumFailedOps(failedOps, requestCtx)                                                                    \
  do {                                                                                                               \
    std::unordered_map<status_code_t, uint32_t> errorCodeCount;                                                      \
                                                                                                                     \
    for (auto op : (failedOps)) {                                                                                    \
      errorCodeCount[op->statusCode()]++;                                                                            \
      XLOGF_IF(DFATAL,                                                                                               \
               op->routingTarget.channel.id != ChannelId{0},                                                         \
               "Found {} assigned to failed operation {} not released, user: {}/{}, usercall: #{}",                  \
               op->routingTarget.channel,                                                                            \
               fmt::ptr(op),                                                                                         \
               (requestCtx).userInfo.uid,                                                                            \
               (requestCtx).userInfo.gid,                                                                            \
               (requestCtx).userCallId);                                                                             \
    }                                                                                                                \
                                                                                                                     \
    for (const auto &[error, count] : errorCodeCount) {                                                              \
      constexpr std::string_view kMetricStatusCodeTag = "statusCode";                                                \
      auto errorCodeTagSet =                                                                                         \
          (requestCtx)                                                                                               \
              .requestTagSet.newTagSet(std::string(kMetricStatusCodeTag), std::string(StatusCode::toString(error))); \
      num_error_codes.addSample(count, errorCodeTagSet);                                                             \
    }                                                                                                                \
                                                                                                                     \
    num_failed_ops.addSample((failedOps).size(), (requestCtx).requestTagSet);                                        \
    num_failed_ops_per_user.addSample((failedOps).size(), (requestCtx).userTagSet);                                  \
  } while (false)

#define releaseChannelsForOp(chanAllocator, op)                                                                 \
  do {                                                                                                          \
    if (op->routingTarget.channel.id == ChannelId{0}) break;                                                    \
    XLOGF(DBG7, "Released {} of operation {} with {}", op->routingTarget.channel, fmt::ptr(op), op->requestId); \
    chanAllocator.release(op->routingTarget.channel);                                                           \
    op->routingTarget.channel.id = ChannelId{0};                                                                \
  } while (false)

#define releaseChannelsForOps(chanAllocator, ops) \
  do {                                            \
    for (auto &op : ops) {                        \
      releaseChannelsForOp(chanAllocator, op);    \
    }                                             \
  } while (false)

#define allocateChannelsForOps(chanAllocator, ops, reallocate)                                                 \
  [&]() -> bool {                                                                                              \
    std::remove_const<std::remove_reference<decltype(ops)>::type>::type opsWithChan;                           \
                                                                                                               \
    for (auto &op : ops) {                                                                                     \
      if ((reallocate) || op->routingTarget.channel.id == ChannelId{0}) {                                      \
        bool ok = chanAllocator.allocate(op->routingTarget.channel, op->chunkRange().maxNumChunkIdsToProcess); \
                                                                                                               \
        if (ok) {                                                                                              \
          XLOGF(DBG7,                                                                                          \
                "Allocated {}#{} to operation {} with {}",                                                     \
                op->routingTarget.channel,                                                                     \
                op->chunkRange().maxNumChunkIdsToProcess,                                                      \
                fmt::ptr(op),                                                                                  \
                op->requestId);                                                                                \
          opsWithChan.push_back(op);                                                                           \
        } else {                                                                                               \
          goto fail;                                                                                           \
        }                                                                                                      \
      }                                                                                                        \
    }                                                                                                          \
                                                                                                               \
    XLOGF(DBG7,                                                                                                \
          "Allocated {} new channel ids to {} ops, first op {} assigned to {}",                                \
          opsWithChan.size(),                                                                                  \
          ops.size(),                                                                                          \
          fmt::ptr(ops.front()),                                                                               \
          ops.front()->routingTarget.channel);                                                                 \
                                                                                                               \
    return true;                                                                                               \
                                                                                                               \
  fail:                                                                                                        \
    releaseChannelsForOps(chanAllocator, opsWithChan);                                                         \
    return false;                                                                                              \
  }()

/* Helper functions to get and check routing info */

static Result<hf3fs::flat::ChainInfo> getChainInfo(const std::shared_ptr<hf3fs::client::RoutingInfo const> &routingInfo,
                                                   hf3fs::flat::ChainId chainId) {
  auto chainInfo = routingInfo->getChain(chainId);

  if (!chainInfo) {
    XLOGF(ERR,
          "Cannot find chain info with id {}, routing version {}",
          chainId,
          routingInfo->raw()->routingInfoVersion);
    return makeError(StorageClientCode::kRoutingError);
  }

  if (chainInfo->chainId != chainId) {
    XLOGF(ERR,
          "Unexpected chain id {}, expected value {}, routing version {}",
          chainInfo->chainId,
          chainId,
          routingInfo->raw()->routingInfoVersion);
    return makeError(StorageClientCode::kRoutingError);
  }

  return *chainInfo;
}

static Result<hf3fs::flat::NodeInfo> getNodeInfo(const std::shared_ptr<hf3fs::client::RoutingInfo const> &routingInfo,
                                                 hf3fs::flat::NodeId nodeId) {
  auto nodeInfo = routingInfo->getNode(nodeId);

  if (!nodeInfo) {
    XLOGF(ERR, "Cannot find node info with id {}, routing version {}", nodeId, routingInfo->raw()->routingInfoVersion);
    return makeError(StorageClientCode::kRoutingError);
  }

  if (nodeInfo->app.nodeId != nodeId) {
    XLOGF(ERR,
          "Unexpected node id {}, expected value {}, routing version {}",
          nodeInfo->app.nodeId,
          nodeId,
          routingInfo->raw()->routingInfoVersion);
    return makeError(StorageClientCode::kRoutingError);
  }

  if (nodeInfo->type != hf3fs::flat::NodeType::STORAGE) {
    XLOGF(ERR,
          "Unexpected node type {} for node with id {}, routing version {}",
          toStringView(nodeInfo->type),
          nodeId,
          routingInfo->raw()->routingInfoVersion);
    return makeError(StorageClientCode::kRoutingError);
  }

  return *nodeInfo;
}

static Result<hf3fs::flat::TargetInfo> getTargetInfo(
    const std::shared_ptr<hf3fs::client::RoutingInfo const> &routingInfo,
    hf3fs::flat::TargetId targetId) {
  auto targetInfo = routingInfo->getTarget(targetId);

  if (!targetInfo) {
    XLOGF(ERR,
          "Cannot find target info with id {}, routing version {}",
          targetId,
          routingInfo->raw()->routingInfoVersion);
    return makeError(StorageClientCode::kRoutingError);
  }

  if (targetInfo->targetId != targetId) {
    XLOGF(ERR,
          "Unexpected target id {}, expected value {}, routing version {}",
          targetInfo->targetId,
          targetId,
          routingInfo->raw()->routingInfoVersion);
    return makeError(StorageClientCode::kRoutingError);
  }

  if (targetInfo->publicState != hf3fs::flat::PublicTargetState::SERVING) {
    XLOGF(ERR,
          "Unexpected target state {}, routing version {}",
          toStringView(targetInfo->publicState),
          routingInfo->raw()->routingInfoVersion);
    return makeError(StorageClientCode::kNotAvailable);
  }

  return *targetInfo;
}

// The routing table identifies the single member and its current owner. The
// storage service additionally checks that this is a dedicated EC target.
static Result<flat::NodeInfo> getEcNodeInfo(const std::shared_ptr<hf3fs::client::RoutingInfo const> &routingInfo,
                                            const VersionedChainId &vChainId,
                                            TargetId targetId) {
  if (!routingInfo || !routingInfo->raw()) {
    return makeError(StorageClientCode::kRoutingError, "EC routing info is unavailable");
  }
  if (targetId == TargetId{}) {
    return makeError(StorageClientCode::kInvalidArg, "EC target id must be nonzero");
  }
  auto chainInfo = getChainInfo(routingInfo, vChainId.chainId);
  RETURN_ON_ERROR(chainInfo);
  if (vChainId.chainVer == ChainVer{} || chainInfo->chainVersion != vChainId.chainVer) {
    return makeError(StorageClientCode::kRoutingVersionMismatch, "EC chain version is absent or stale");
  }
  if (chainInfo->targets.size() != 1 || chainInfo->targets.front().targetId != targetId) {
    return makeError(StorageClientCode::kRoutingError, "EC target must be the sole member of its chain");
  }
  if (chainInfo->targets.front().publicState != flat::PublicTargetState::SERVING) {
    return makeError(StorageClientCode::kNotAvailable, "EC chain target is not serving");
  }
  auto targetInfo = getTargetInfo(routingInfo, targetId);
  RETURN_ON_ERROR(targetInfo);
  if (targetInfo->chainId != vChainId.chainId || !targetInfo->nodeId) {
    return makeError(StorageClientCode::kRoutingError, "EC target ownership is missing or inconsistent");
  }
  auto nodeInfo = getNodeInfo(routingInfo, *targetInfo->nodeId);
  RETURN_ON_ERROR(nodeInfo);
  if (nodeInfo->status != flat::NodeStatus::HEARTBEAT_CONNECTED) {
    return makeError(StorageClientCode::kNotAvailable, "EC target owner is not heartbeat-connected");
  }
  return *nodeInfo;
}

static bool matchesEcMessageTag(const MessageTag &actual, const MessageTag &expected) {
  return actual.clientId == expected.clientId && actual.requestId == expected.requestId &&
         actual.channel.id == expected.channel.id && actual.channel.seqnum == expected.channel.seqnum;
}

static Result<Void> validateEcReceipt(const EcFragmentReceipt &receipt,
                                      const EcFragmentIdentity &identity,
                                      const VersionedChainId &vChainId,
                                      TargetId targetId,
                                      const Uuid &operationId,
                                      uint32_t length,
                                      const ChecksumInfo &checksum) {
  const auto &actual = receipt.identity;
  if (receipt.version != kEcFragmentProtocolVersion || actual.version != identity.version ||
      actual.object != identity.object || actual.stripe != identity.stripe ||
      actual.generation != identity.generation || actual.shard != identity.shard ||
      actual.allocation != identity.allocation || receipt.vChainId != vChainId || receipt.targetId != targetId ||
      receipt.operationId != operationId || receipt.length != length || receipt.checksum != checksum) {
    return makeError(StorageClientCode::kProtocolMismatch, "EC receipt does not match the requested fragment");
  }
  return Void{};
}

static Status ecSealOutcomeUnknown(const Status &cause) noexcept {
  try {
    return Status(
        StorageCode::kEcSealOutcomeUnknown,
        fmt::format("EC durability outcome is unknown; retain allocation and reconcile durable state. Cause: {}", cause),
        cause);
  } catch (...) {
    // A diagnostic allocation failure cannot make it safe to abandon the writer.
    return Status(StorageCode::kEcSealOutcomeUnknown);
  }
}

template <UnaryPredicate<flat::NodeInfo> NodeSelector>
static Result<std::vector<SlimTargetInfo>> selectServingTargets(
    const std::shared_ptr<hf3fs::client::RoutingInfo const> &routingInfo,
    const hf3fs::flat::ChainInfo &chainInfo,
    const NodeSelector &nodeSelector) {
  std::vector<SlimTargetInfo> servingTargets;
  servingTargets.reserve(chainInfo.targets.size());

  for (const auto &target : chainInfo.targets) {
    XLOGF(DBG7,
          "Storage target {} on {}@{}, state: {}, routing version {}",
          target.targetId,
          chainInfo.chainId,
          chainInfo.chainVersion,
          toStringView(target.publicState),
          routingInfo->raw()->routingInfoVersion);

    if (target.publicState != hf3fs::flat::PublicTargetState::SERVING) {
      XLOGF(DBG5,
            "Found the first non-serving target {} on {}@{}, routing version {}: {}",
            target.targetId,
            chainInfo.chainId,
            chainInfo.chainVersion,
            routingInfo->raw()->routingInfoVersion,
            chainInfo);
      break;
    }

    auto targetInfo = getTargetInfo(routingInfo, target.targetId);
    if (!targetInfo) return makeError(targetInfo.error().code());

    if (!targetInfo->nodeId) {
      XLOGF(WARN,
            "Host node id of target {} on {}@{} is unknown, routing version {}: {}",
            target.targetId,
            chainInfo.chainId,
            chainInfo.chainVersion,
            routingInfo->raw()->routingInfoVersion,
            targetInfo);
      break;
    }

    auto nodeInfo = getNodeInfo(routingInfo, *targetInfo->nodeId);
    if (!nodeInfo) return makeError(nodeInfo.error().code());

    if (!nodeSelector(*nodeInfo)) {
      XLOGF(DBG5,
            "Target {} on {}@{} is skipped since its host {} is filtered out: {}",
            targetInfo->targetId,
            chainInfo.chainId,
            chainInfo.chainVersion,
            *targetInfo->nodeId,
            *nodeInfo);
      continue;
    }

    servingTargets.push_back({TargetId(targetInfo->targetId), NodeId(*targetInfo->nodeId)});
  }

  XLOGF_IF(DBG3,
           servingTargets.size() < chainInfo.targets.size(),
           "Number of reachable targets {} is less than {} targets on {}@{}, routing version {}: {}",
           servingTargets.size(),
           chainInfo.targets.size(),
           chainInfo.chainId,
           chainInfo.chainVersion,
           routingInfo->raw()->routingInfoVersion,
           chainInfo);
  return servingTargets;
}

template <typename Op>
std::vector<Op *> selectRoutingTargetForOps(ClientRequestContext &requestCtx,
                                            const std::shared_ptr<hf3fs::client::RoutingInfo const> &routingInfo,
                                            const TargetSelectionOptions &options,
                                            const std::vector<Op *> &ops) {
  if (routingInfo == nullptr) {
    XLOGF(ERR, "Unexpected: routing info is nullptr");
    setErrorCodeOfOps(ops, StorageClientCode::kRoutingError);
    return {};
  }

  XLOGF_IF(INFO,
           requestCtx.retryCount > 0,
           "Start to select routing targets for {} {} ops {} based on {}: "
           "bootstrapping? {}, {} nodes, {} chain tables, {} chains, {} targets",
           ops.size(),
           magic_enum::enum_name(requestCtx.methodType),
           fmt::ptr(&ops),
           routingInfo->raw()->routingInfoVersion,
           routingInfo->raw()->bootstrapping,
           routingInfo->raw()->nodes.size(),
           routingInfo->raw()->chainTables.size(),
           routingInfo->raw()->chains.size(),
           routingInfo->raw()->targets.size());

  std::unordered_map<ChainId, SlimChainInfo> slimChains(ops.size());
  std::unordered_map<ChainId, hf3fs::flat::ChainInfo> chainInfos(ops.size());
  auto targetSelectionStrategy = TargetSelectionStrategy::create(options);
  auto selectNodeInTrafficZone = flat::selectNodeByTrafficZone(options.trafficZone());

  std::vector<Op *> targetedOps;
  targetedOps.reserve(ops.size());

  for (auto op : ops) {
    auto chainId = op->routingTarget.chainId;

    if (slimChains.count(chainId) == 0) {
      auto chainInfo = getChainInfo(routingInfo, hf3fs::flat::ChainId(chainId));

      if (!chainInfo) {
        setErrorCodeOfOp(op, chainInfo.error().code());
        continue;
      }

      chainInfos.emplace(chainId, *chainInfo);

      auto servingTargets = selectServingTargets(routingInfo, *chainInfo, selectNodeInTrafficZone);

      if (!servingTargets) {
        setErrorCodeOfOp(op, servingTargets.error().code());
        continue;
      }

      if (servingTargets->empty()) {
        XLOGF(DBG3,
              "All targets on the chain not serving or not in traffic zone ({}): {}",
              options.trafficZone(),
              *chainInfo);
      } else if (targetSelectionStrategy->selectAnyTarget()) {
        std::vector<SlimTargetInfo> reachableTargets;
        reachableTargets.reserve(servingTargets->size());

        for (const auto &[targetId, nodeId] : *servingTargets) {
          auto targetOnChain = std::make_tuple(targetId, chainInfo->chainId, chainInfo->chainVersion);
          auto iter = requestCtx.numFailures.find(targetOnChain);
          if (iter != requestCtx.numFailures.end() &&
              iter->second >= requestCtx.clientConfig.retry().max_failures_before_failover()) {
            XLOGF(DBG5,
                  "Target {} on {}@{} should be skipped if possible since its host {} cannot be reached",
                  targetId,
                  chainInfo->chainId,
                  chainInfo->chainVersion,
                  nodeId);
          } else {
            reachableTargets.push_back({targetId, nodeId});
          }
        }

        if (reachableTargets.empty()) {
          XLOGF(DBG3, "All serving targets on the chain not reachable: {}", *chainInfo);
        } else {
          XLOGF_IF(DBG5,
                   reachableTargets.size() < servingTargets->size(),
                   "Found {}/{} reachable targets on the chain: {}",
                   reachableTargets.size(),
                   servingTargets->size(),
                   *chainInfo);
          servingTargets->swap(reachableTargets);
        }
      }

      SlimChainInfo &slimChain = slimChains[chainId];
      slimChain.chainId = chainId;
      slimChain.version = chainInfo->chainVersion;
      slimChain.routingInfoVer = routingInfo->raw()->routingInfoVersion;
      slimChain.totalNumTargets = chainInfo->targets.size();
      slimChain.servingTargets.swap(*servingTargets);

      if (slimChain.servingTargets.size() < chainInfo->targets.size()) {
        targetSelectionStrategy->reset();
      }
    }

    const SlimChainInfo &slimChain = slimChains[chainId];

    op->routingTarget.chainVer = slimChain.version;
    op->routingTarget.routingInfoVer = slimChain.routingInfoVer;

    if (slimChain.servingTargets.empty()) {
      XLOGF(WARN,
            "All targets on chain {}@{} not serving/reachable or not in traffic zone ({}): {}",
            slimChain.chainId,
            slimChain.version,
            options.trafficZone(),
            chainInfos[chainId]);
      setErrorCodeOfOp(op, StorageClientCode::kNotAvailable);
      continue;
    }

    auto selectedTarget = targetSelectionStrategy->selectTarget(slimChain);

    if (!selectedTarget) {
      XLOGF(WARN,
            "Unable to select a routing target from {}/{} serving targets on {}@{}, selection mode {}: {}",
            slimChain.servingTargets.size(),
            slimChain.totalNumTargets,
            slimChain.chainId,
            slimChain.version,
            toStringView(options.mode()),
            chainInfos[chainId]);
      setErrorCodeOfOp(op, selectedTarget.error().code());
      continue;
    }

    op->routingTarget.targetInfo = *selectedTarget;

    XLOGF(DBG7, "Selected routing target for operation {}: {}", fmt::ptr(op), op->routingTarget);

    targetedOps.push_back(op);
  }

  return targetedOps;
}

#define isLatestRoutingInfo(routingInfo, ops)                                                                       \
  [&]() -> bool {                                                                                                   \
    auto currentRoutingInfo = getCurrentRoutingInfo();                                                              \
    bool isLatestVersion = routingInfo->raw()->routingInfoVersion == currentRoutingInfo->raw()->routingInfoVersion; \
    if (isLatestVersion) return true;                                                                               \
    for (const auto op : ops) {                                                                                     \
      auto chainId = op->routingTarget.chainId;                                                                     \
      auto chainVer = op->routingTarget.chainVer;                                                                   \
      auto currentChainInfo = getChainInfo(currentRoutingInfo, hf3fs::flat::ChainId(chainId));                      \
      if (!currentChainInfo || currentChainInfo->chainVersion != chainVer) return false;                            \
    }                                                                                                               \
    return true;                                                                                                    \
  }()

/* Helper functions for building requests */

uint32_t buildFeatureFlagsFromOptions(const DebugOptions &debugOptions) {
  uint32_t featureFlags = 0;
  if (debugOptions.bypass_disk_io()) BITFLAGS_SET(featureFlags, hf3fs::storage::FeatureFlags::BYPASS_DISKIO);
  if (debugOptions.bypass_rdma_xmit()) BITFLAGS_SET(featureFlags, hf3fs::storage::FeatureFlags::BYPASS_RDMAXMIT);
  return featureFlags;
}

template <typename Op, typename BatchReq, typename Options>
BatchReq buildBatchRequest(const ClientRequestContext &requestCtx,
                           const ClientId &clientId,
                           std::atomic_uint64_t &nextRequestId,
                           const StorageClient::Config &config,
                           const Options &options,
                           const flat::UserInfo &userInfo,
                           const std::vector<Op *> &ops) {
  boost::ignore_unused(clientId, nextRequestId, requestCtx, config, options, userInfo, ops);
  return BatchReq();
}

// ReadIO

template <>
typename hf3fs::storage::BatchReadReq buildBatchRequest(const ClientRequestContext &requestCtx,
                                                        const ClientId &clientId,
                                                        std::atomic_uint64_t &nextRequestId,
                                                        const StorageClient::Config &config,
                                                        const ReadOptions &options,
                                                        const flat::UserInfo &userInfo,
                                                        const std::vector<ReadIO *> &ops) {
  std::vector<hf3fs::storage::ReadIO> payloads;
  payloads.reserve(ops.size());
  size_t requestedBytes = 0;
  auto requestTagSet = monitor::instanceTagSet("batchRead");
  auto tagged_bytes_per_operation = bytes_per_operation.getRecorderWithTag(requestTagSet);

  hf3fs::storage::RequestId requestId(nextRequestId.fetch_add(1));
  hf3fs::storage::MessageTag tag{clientId, requestId};

  for (auto &op : ops) {
    hf3fs::storage::GlobalKey key{op->routingTarget.getVersionedChainId(), op->chunkId};

    size_t offset = op->data - op->buffer->data();
    auto iobuf = op->buffer->subrange(offset, op->length);

    requestedBytes += op->length;
    tagged_bytes_per_operation->addSample(op->length);

    op->requestId = requestId;
    payloads.push_back({op->offset, op->length, std::move(key), iobuf.toRemoteBuf()});
  }

  bytes_per_request.addSample(requestedBytes, requestTagSet);
  ops_per_request.addSample(ops.size(), requestTagSet);

  auto checksumType = options.verifyChecksum() ? config.chunk_checksum_type() : ChecksumType::NONE;
  uint32_t featureFlags = buildFeatureFlagsFromOptions(options.debug());

  if (requestedBytes < requestCtx.clientConfig.max_inline_read_bytes()) {
    BITFLAGS_SET(featureFlags, hf3fs::storage::FeatureFlags::SEND_DATA_INLINE);
  }

  if (options.allowReadUncommitted()) {
    BITFLAGS_SET(featureFlags, hf3fs::storage::FeatureFlags::ALLOW_READ_UNCOMMITTED);
  }

  return hf3fs::storage::BatchReadReq{std::move(payloads),
                                      tag,
                                      requestCtx.retryCount,
                                      userInfo,
                                      featureFlags,
                                      checksumType,
                                      requestCtx.debugFlags};
}

// QueryLastChunkOp

template <>
typename hf3fs::storage::QueryLastChunkReq buildBatchRequest(const ClientRequestContext &requestCtx,
                                                             const ClientId &clientId,
                                                             std::atomic_uint64_t &nextRequestId,
                                                             const StorageClient::Config &config,
                                                             const ReadOptions &options,
                                                             const flat::UserInfo &userInfo,
                                                             const std::vector<QueryLastChunkOp *> &ops) {
  boost::ignore_unused(config);

  std::vector<hf3fs::storage::QueryLastChunkOp> payloads;
  payloads.reserve(ops.size());

  hf3fs::storage::RequestId requestId(nextRequestId.fetch_add(1));
  hf3fs::storage::MessageTag tag{clientId, requestId};

  for (auto &op : ops) {
    op->requestId = requestId;
    payloads.push_back({op->routingTarget.getVersionedChainId(), op->range});
  }

  ops_per_request.addSample(ops.size(), requestCtx.requestTagSet);

  uint32_t featureFlags = buildFeatureFlagsFromOptions(options.debug());
  return hf3fs::storage::QueryLastChunkReq{payloads,
                                           tag,
                                           requestCtx.retryCount,
                                           userInfo,
                                           featureFlags,
                                           requestCtx.debugFlags};
}

// RemoveChunksOp

template <>
typename hf3fs::storage::RemoveChunksReq buildBatchRequest(const ClientRequestContext &requestCtx,
                                                           const ClientId &clientId,
                                                           std::atomic_uint64_t &nextRequestId,
                                                           const StorageClient::Config &config,
                                                           const WriteOptions &options,
                                                           const flat::UserInfo &userInfo,
                                                           const std::vector<RemoveChunksOp *> &ops) {
  boost::ignore_unused(nextRequestId, config);

  std::vector<hf3fs::storage::RemoveChunksOp> payloads;
  payloads.reserve(ops.size());

  for (auto &op : ops) {
    hf3fs::storage::MessageTag tag{clientId, op->requestId, op->routingTarget.channel};
    payloads.push_back({op->routingTarget.getVersionedChainId(), op->range, tag, requestCtx.retryCount});
  }

  ops_per_request.addSample(ops.size(), requestCtx.requestTagSet);

  uint32_t featureFlags = buildFeatureFlagsFromOptions(options.debug());
  return hf3fs::storage::RemoveChunksReq{payloads, userInfo, featureFlags, requestCtx.debugFlags};
}

// TruncateChunkOp

template <>
typename hf3fs::storage::TruncateChunksReq buildBatchRequest(const ClientRequestContext &requestCtx,
                                                             const ClientId &clientId,
                                                             std::atomic_uint64_t &nextRequestId,
                                                             const StorageClient::Config &config,
                                                             const WriteOptions &options,
                                                             const flat::UserInfo &userInfo,
                                                             const std::vector<TruncateChunkOp *> &ops) {
  boost::ignore_unused(nextRequestId, config);

  std::vector<hf3fs::storage::TruncateChunkOp> payloads;
  payloads.reserve(ops.size());

  for (auto &op : ops) {
    hf3fs::storage::MessageTag tag{clientId, op->requestId, op->routingTarget.channel};
    payloads.push_back({op->routingTarget.getVersionedChainId(),
                        op->chunkId,
                        op->chunkLen,
                        op->chunkSize,
                        op->onlyExtendChunk,
                        tag,
                        requestCtx.retryCount});
  }

  ops_per_request.addSample(ops.size(), requestCtx.requestTagSet);

  uint32_t featureFlags = buildFeatureFlagsFromOptions(options.debug());
  return hf3fs::storage::TruncateChunksReq{payloads, userInfo, featureFlags, requestCtx.debugFlags};
}

/* Helper functions for rpc communication */

template <typename Req, typename Rsp>
using MessengerMethod = CoTryTask<Rsp> (StorageMessenger::*)(const hf3fs::net::Address &,
                                                             const Req &,
                                                             const net::UserRequestOptions *,
                                                             serde::Timestamp *);

template <typename Req, typename Rsp, auto Method>
CoTryTask<Rsp> StorageClientImpl::callMessengerMethod(StorageMessenger &messenger,
                                                      ClientRequestContext &requestCtx,
                                                      const hf3fs::flat::NodeInfo &nodeInfo,
                                                      const Req &request,
                                                      uint32_t sendRetryTimes,
                                                      bool *dispatched,
                                                      bool allowTcp,
                                                      bool tcpOnly,
                                                      EcRpcObservation *observation,
                                                      bool rdmaOnly) {
  EcRpcObservation::Scope rpcMetric(
      observation, observation ? observedEcMethod(requestCtx.methodType) : EcRpcMethod::Count);
  if (dispatched) *dispatched = false;
  monitor::ScopedLatencyWriter latencyWriter(request_latency, requestCtx.requestTagSet);
  monitor::ScopedCounterWriter inflightRequests(inflight_requests,
                                                atomic_inflight_requests.at(requestCtx.methodType),
                                                1,
                                                requestCtx.requestTagSet);

  net::UserRequestOptions options;
  options.timeout = requestCtx.requestTimeout;
  options.sendRetryTimes = sendRetryTimes;
  options.requireRdma = rdmaOnly;
  if constexpr (std::is_same_v<Req, EcClockedHelperDirectReq>) {
    // Only the client sends the all-zero initial accumulator. Keep the
    // configured network policy when compression is already enabled.
    if (tcpOnly && request.request.packet.nextHelper == 0 && config_.ec_helper_compress_seed() &&
        !config_.net_client().default_compression_level()) {
      options.compression = net::CompressionOptions{1u, 64_KB};
    }
  }

  if (auto reqInfo = RequestInfo::get(); reqInfo && reqInfo->canceled()) {
    XLOGF(WARN, "Request {} {} canceled", reqInfo->describe(), fmt::ptr(&request));
    co_return makeError(StorageClientCode::kRequestCanceled);
  }

  // EC owns inline payloads; an explicit transport never falls back to another.
  // The legacy automatic/chunk route retains its original preference/order.
  const auto *selectedAddress = detail::selectStorageRpcEndpoint(nodeInfo, allowTcp, tcpOnly, rdmaOnly);
  if (!selectedAddress) {
    XLOGF(DBG1, "No supported storage endpoint (allowTcp={}, tcpOnly={}, rdmaOnly={}): {:?}",
          allowTcp, tcpOnly, rdmaOnly, nodeInfo);
    co_return makeError(allowTcp ? StorageClientCode::kRoutingError : StorageClientCode::kNoRDMAInterface);
  }

  const auto &address = *selectedAddress;
  serde::Timestamp timestamp;
  if (const auto *control = requestCtx.ecControl) {
    CO_RETURN_ON_ERROR(checkEcWorkerReceiver(request, *control));
    const auto left = ecTimeLeft(*control);
    if (left <= left.zero()) co_return makeError(StorageClientCode::kTimeout);
    if (control->cancellation.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
    // The low-level timeout may already include a shorter per-call limit.
    requestCtx.requestTimeout = std::min(requestCtx.requestTimeout, Duration(left));
    if (requestCtx.requestTimeout <= Duration::zero()) co_return makeError(StorageClientCode::kTimeout);
    options.timeout = requestCtx.requestTimeout;
    options.firstWrite = std::make_shared<EcQueuedSend>(*control, requestCtx.legacyEcDeadline);
    if (control->workerReceiver) {
      auto remaining = options.firstWrite->remaining();
      if (!remaining) {
        auto error = std::move(remaining.error());
        co_return makeError(error.code() == RPCCode::kTimeout ? error.convert(StorageClientCode::kTimeout) : error);
      }
      options.timeout = std::min(*options.timeout, *remaining);
    }
    // A matching activation refusal cleared the previous dispatch. Refuse
    // locally before marking a second attempt as potentially durable.
    if (control->workerWindow && !control->workerWindow->active()) co_return makeError(StatusCode::kAuthenticationFail);
  }
  // Once invoked, a communication failure cannot prove that the server did
  // not commit. Return this attempt directly; do not try another address.
  if (dispatched) *dispatched = true;
  // Ordinary forwarding only: the awaited task remains owned by this frame.
  // The seven observed EC signatures add a local output; all other methods keep
  // their original arguments. FAULT injection still bypasses the actual invoke.
  const auto invoke = [&] {
    if constexpr (std::is_invocable_v<decltype(Method), StorageMessenger &, const net::Address &, const Req &,
                                      const net::UserRequestOptions *, serde::Timestamp *, serde::RpcCallSizes *>) {
      return std::invoke(Method, messenger, address, request, &options, &timestamp, rpcMetric.callSizes());
    } else {
      return std::invoke(Method, messenger, address, request, &options, &timestamp);
    }
  };
  auto response =
      FAULT_INJECTION_POINT(requestCtx.debugFlags.injectClientError(),
                            makeError(StorageClientCode::kCommError),
                            (rpcMetric.messengerInvocation(),
                             (co_await invoke())));
  // Inspect both successful and error Results. Missing/invalid timestamps are
  // counted independently; outer success is not the EC business result.
  rpcMetric.returned(bool(response), timestamp);

  XLOGF_IF(WARN,
           latencyWriter.getElapsedTime() > requestCtx.requestTimeout * 2,
           "Latency higher than expected, request: {}, timeout: {}, latency: {}, host: {}, address: {}",
           fmt::ptr(&request),
           requestCtx.requestTimeout,
           Duration(latencyWriter.getElapsedTime()).asMs(),
           nodeInfo.app.hostname,
           address);

  if (response) {
    inflight_time.addSample(timestamp.inflightLatency(), requestCtx.requestTagSet);
    server_latency.addSample(timestamp.serverLatency(), requestCtx.requestTagSet);
    network_latency.addSample(timestamp.networkLatency(), requestCtx.requestTagSet);
  } else {
    XLOGF(ERR,
          "Call messenger error: {}, {} request: {}, usercall: #{}, timeout: {}, latency: {}, host: {}, address: {}",
          response.error(),
          magic_enum::enum_name(requestCtx.methodType),
          fmt::ptr(&request),
          requestCtx.userCallId,
          requestCtx.requestTimeout,
          Duration(latencyWriter.getElapsedTime()).asMs(),
          nodeInfo.app.hostname,
          address);
  }

  co_return response;
}

template <typename IO>
std::vector<IO *> validateDataRange(const std::vector<IO *> &ios, bool checkOverlappingBuffers) {
  std::vector<IO *> sortedIOs(begin(ios), end(ios));

  if (checkOverlappingBuffers) {
    std::sort(begin(sortedIOs), end(sortedIOs), [](const IO *a, const IO *b) { return a->data < b->data; });
  }

  std::vector<IO *> validIOs;
  validIOs.reserve(ios.size());

  IO *lastIO = nullptr;

  for (size_t ioIndex = 0; ioIndex < sortedIOs.size(); ioIndex++) {
    auto io = sortedIOs[ioIndex];

    if (io->buffer == nullptr || io->data == nullptr) {
      XLOGF(ERR,
            "#{}/{} IO buffer {} or user data {} is null",
            ioIndex + 1,
            ios.size(),
            fmt::ptr(io->buffer),
            fmt::ptr(io->data));
      setErrorCodeOfOps(sortedIOs, StorageClientCode::kInvalidArg);
      return {};
    }

    if (!io->buffer->contains(io->data, io->length)) {
      XLOGF(ERR,
            "#{}/{} User data does not fall in the range of IO buffer {} (address {}, size {}): data address {}, "
            "length {}",
            ioIndex + 1,
            ios.size(),
            fmt::ptr(io->buffer),
            fmt::ptr(io->buffer->data()),
            io->buffer->size(),
            fmt::ptr(io->data),
            io->length);
      setErrorCodeOfOps(sortedIOs, StorageClientCode::kInvalidArg);
      return {};
    }

    if (checkOverlappingBuffers && lastIO != nullptr && io->data < lastIO->dataEnd()) {
      XLOGF(ERR,
            "#{}/{} User data overlaps: current data starts at {}, length {}; "
            "last data starts at {}, ends at {}, length {}",
            ioIndex + 1,
            ios.size(),
            fmt::ptr(io->data),
            io->length,
            fmt::ptr(lastIO->data),
            fmt::ptr(lastIO->dataEnd()),
            lastIO->length);
      setErrorCodeOfOps(sortedIOs, StorageClientCode::kInvalidArg);
      return {};
    }

    validIOs.push_back(io);
    lastIO = io;
  }

  return validIOs;
}

std::vector<ReadIO *> splitReadIOs(StorageClientImpl &client,
                                   const std::vector<ReadIO *> &readIOs,
                                   const size_t maxIOLen) {
  std::vector<ReadIO *> splittedIOs;

  for (auto parentIO : readIOs) {
    parentIO->resetResult();
    parentIO->splittedIOs.clear();
    parentIO->splittedIOs.reserve((parentIO->chunkSize + maxIOLen - 1) / maxIOLen);

    for (uint32_t offset = parentIO->offset, length = parentIO->length; length > 0;) {
      uint32_t ioEnd = ALIGN_LOWER(offset, maxIOLen) + maxIOLen;
      uint32_t ioLen = std::min(ioEnd - offset, length);
      assert(ioLen > 0);

      parentIO->splittedIOs.push_back(client.createReadIO(parentIO->routingTarget.chainId,
                                                          parentIO->chunkId,
                                                          offset,
                                                          ioLen,
                                                          parentIO->data + (offset - parentIO->offset),
                                                          parentIO->buffer));

      XLOGF(DBG5,
            "New splitted read IO #{} of parent IO {}, chainId: {}, chunkId: {}, offset: {}, length: {}",
            parentIO->splittedIOs.size(),
            fmt::ptr(parentIO),
            parentIO->routingTarget.chainId,
            parentIO->chunkId,
            offset,
            ioLen);

      offset += ioLen;
      length -= ioLen;
    }

    for (auto &splittedIO : parentIO->splittedIOs) splittedIOs.push_back(&splittedIO);
  }

  return splittedIOs;
}

std::vector<WriteIO *> validateWriteDataRange(const std::vector<WriteIO *> &ios, bool checkOverlappingBuffers) {
  std::vector<WriteIO *> validIOs;
  validIOs.reserve(ios.size());

  for (size_t ioIndex = 0; ioIndex < ios.size(); ioIndex++) {
    auto io = ios[ioIndex];
    if (io->chunkSize == 0 || io->offset + io->length > io->chunkSize) {
      XLOGF(ERR,
            "#{}/{} Write range is out of the chunk boundary: offset {}, length {}, chunk size {}",
            ioIndex + 1,
            ios.size(),
            io->offset,
            io->length,
            io->chunkSize);
      setErrorCodeOfOp(io, StorageClientCode::kInvalidArg);
    } else {
      validIOs.push_back(io);
    }
  }

  return validateDataRange(validIOs, checkOverlappingBuffers);
}

template <typename Op>
std::vector<Op *> createVectorOfPtrsFromOps(std::span<Op> ops) {
  std::vector<Op *> ptrs;
  ptrs.reserve(ops.size());

  for (auto &op : ops) {
    ptrs.push_back(&op);
  }

  return ptrs;
}

template <typename Op>
std::vector<std::pair<NodeId, std::vector<Op *>>> groupOpsByNodeId(ClientRequestContext &requestCtx,
                                                                   const std::vector<Op *> &ops,
                                                                   const size_t maxBatchSize,
                                                                   const size_t maxBatchBytes,
                                                                   const bool randomShuffle) {
  std::unordered_map<NodeId, std::vector<Op *>> opsWithChannelId;
  std::unordered_map<NodeId, std::vector<Op *>> opsGroupedByNode;
  std::unordered_map<NodeId, size_t> opsGroupBytes;

  for (auto op : ops) {
    // put ops with channel ids to a separate map
    if (op->routingTarget.channel.id != ChannelId{0}) {
      XLOGF(DBG7, "Operation {} already assigned to {}", fmt::ptr(op), op->routingTarget.channel);
      opsWithChannelId[op->routingTarget.targetInfo.nodeId].push_back(op);
    } else {
      opsGroupedByNode[op->routingTarget.targetInfo.nodeId].push_back(op);
      opsGroupBytes[op->routingTarget.targetInfo.nodeId] += op->dataLen();
    }
  }

  static auto calcAvgSize = [](size_t total, size_t max) {
    if (total == 0) return max;
    size_t n = (total + max - 1) / max;
    size_t avg = (total + n - 1) / n;
    return std::min(avg, max);
  };

  std::vector<std::pair<NodeId, std::vector<Op *>>> batches;

  for (const auto &[nodeId, opsGroup] : opsGroupedByNode) {
    size_t batchBytes = 0;
    size_t numBatches = 0;
    std::vector<Op *> batchOps;

    size_t remainingOps = opsGroup.size();
    size_t remainingBytes = opsGroupBytes[nodeId];
    size_t avgBatchSize = calcAvgSize(remainingOps, maxBatchSize);
    size_t avgBatchBytes = calcAvgSize(remainingBytes, maxBatchBytes);

    for (size_t opIndex = 0; opIndex < opsGroup.size(); opIndex++) {
      auto op = opsGroup[opIndex];

      if ((batchOps.size() >= avgBatchSize && batchOps.size() + remainingOps > maxBatchSize) ||
          (batchBytes + op->dataLen() > avgBatchBytes && batchBytes + remainingBytes > maxBatchBytes)) {
        // add a batch of ops
        batches.emplace_back(nodeId, std::move(batchOps));
        batchOps.clear();
        batchBytes = 0;
        numBatches++;
      }

      batchOps.push_back(op);
      batchBytes += op->dataLen();
      remainingOps--;
      remainingBytes -= op->dataLen();
    }

    if (!batchOps.empty()) {
      // add the last batch of ops
      batches.emplace_back(nodeId, batchOps);
      numBatches++;
    }

    requests_per_server.addSample(numBatches, requestCtx.requestTagSet);
    requestCtx.userCallBytes += batchBytes;
  }

  accessed_servers_per_user_call.addSample(opsGroupedByNode.size(), requestCtx.requestTagSet);
  bytes_per_user_call.addSample(requestCtx.userCallBytes, requestCtx.requestTagSet);
  requests_per_user_call.addSample(batches.size(), requestCtx.requestTagSet);
  ops_per_user_call.addSample(ops.size(), requestCtx.requestTagSet);

  if (randomShuffle) {
    static thread_local std::mt19937 generator;
    std::shuffle(batches.begin(), batches.end(), generator);
  }

  // move ops with channel ids to the front of batches

  if (UNLIKELY(!opsWithChannelId.empty())) {
    for (auto &[nodeId, opsGroup] : opsWithChannelId) {
      XLOGF(DBG3,
            "Move {} ops with channel ids to the front of batches, routed to {}, first op {} assigned to {}",
            opsGroup.size(),
            nodeId,
            fmt::ptr(opsGroup.front()),
            opsGroup.front()->routingTarget.channel);
      batches.emplace(batches.begin(), nodeId, std::move(opsGroup));
    }
  }

  return batches;
}

template <typename Op, typename Ops = std::vector<Op *>>
CoTask<void> processBatches(const std::vector<std::pair<NodeId, Ops>> &batches, auto &&func, bool parallel) {
  std::vector<CoTask<bool>> tasks;
  if (parallel) tasks.reserve(batches.size());

  for (size_t index = 0; index < batches.size(); index++) {
    const auto &[nodeId, ops] = batches[index];
    if (!ops.empty()) {
      if (parallel) {
        tasks.push_back(func(index, nodeId, ops));
      } else {
        co_await func(index, nodeId, ops);
      }
    }
  }

  if (parallel) co_await folly::coro::collectAllRange(std::move(tasks));
}

template <typename Op>
CoTryTask<void> sendOpsWithRetry(ClientRequestContext &requestCtx,
                                 UpdateChannelAllocator &chanAllocator,
                                 const std::vector<Op *> &ops,
                                 auto &&sendOps,
                                 const RetryOptions &options) {
  ExponentialBackoffRetry backoffRetry(options.init_wait_time().asMs(),
                                       options.max_wait_time().asMs(),
                                       options.max_retry_time().asMs());
  std::chrono::milliseconds requestTimeout;
  uint32_t retryCount = 0;

  std::vector<Op *> pendingOps(begin(ops), end(ops));
  for (auto &op : pendingOps) op->resetResult();

  while (true) {
    requestTimeout = backoffRetry.getWaitTime();

    if (requestTimeout.count() == 0) {
      XLOGF(ERR,
            "Give up retrying {}/{} ops {} after #{} retries, "
            "elapsed time: {}, max retry time: {}, user: {}/{}, usercall: #{}",
            pendingOps.size(),
            ops.size(),
            fmt::ptr(&ops),
            retryCount,
            backoffRetry.getElapsedTime(),
            options.max_retry_time().asMs(),
            requestCtx.userInfo.uid,
            requestCtx.userInfo.gid,
            requestCtx.userCallId);

      for (const auto &op : pendingOps) {
        releaseChannelsForOp(chanAllocator, op);
        if (op->statusCode() == StorageClientCode::kNotInitialized) {
          op->result = StorageClientCode::kTimeout;
        }
      }

      goto exit;
    }

    XLOGF_IF(INFO,
             retryCount > 0,
             "Sending request with {}/{} ops {}, #{} retry, "
             "timeout {}, elapsed time: {}, max retry time: {}, user: {}/{}, usercall: #{}",
             pendingOps.size(),
             ops.size(),
             fmt::ptr(&ops),
             retryCount,
             requestTimeout,
             backoffRetry.getElapsedTime(),
             options.max_retry_time().asMs(),
             requestCtx.userInfo.uid,
             requestCtx.userInfo.gid,
             requestCtx.userCallId);

    requestCtx.retryCount = retryCount;
    requestCtx.requestTimeout = Duration(requestTimeout);
    requestCtx.initDebugFlags();

    auto requestStartTime = SteadyClock::now();
    co_await sendOps(pendingOps);
    auto requestLatency = std::chrono::duration_cast<std::chrono::milliseconds>(SteadyClock::now() - requestStartTime);
    auto waitTime = std::max(std::chrono::milliseconds(0), requestTimeout - requestLatency);

    XLOGF_IF(INFO,
             (retryCount > 0 || requestLatency > requestTimeout * 2),
             "Completed request with {}/{} ops {}, #{} retry, timeout {}, latency {}, user: {}/{}, usercall: #{}",
             pendingOps.size(),
             ops.size(),
             fmt::ptr(&ops),
             retryCount,
             requestTimeout,
             requestLatency,
             requestCtx.userInfo.uid,
             requestCtx.userInfo.gid,
             requestCtx.userCallId);

    std::vector<Op *> remainingOps;
    std::unordered_set<TargetOnChain> failedTargets;

    for (const auto op : pendingOps) {
      if constexpr (requires { op->result.statusCode; }) {
        op->result.statusCode = StatusCodeConversion::convertToStorageClientCode(op->result.statusCode);
      } else {
        op->result.lengthInfo = StatusCodeConversion::convertToStorageClientCode(op->result.lengthInfo);
      }

      if (!options.retry_permanent_error() && isPermanentError(op->statusCode())) {
        releaseChannelsForOp(chanAllocator, op);
      } else if (op->statusCode() != StatusCode::kOK) {
        remainingOps.push_back(op);

        if (isTemporarilyUnavailable(op->statusCode()))
          failedTargets.emplace(op->routingTarget.targetInfo.targetId,
                                op->routingTarget.chainId,
                                op->routingTarget.chainVer);

        if (isFastRetryError(op->statusCode())) waitTime = std::min(waitTime, options.init_wait_time().asMs() / 2);
      }
    }

    for (const auto &failedTarget : failedTargets) {
      const auto &[targetId, chainId, chainVer] = failedTarget;
      requestCtx.numFailures[failedTarget]++;
      XLOGF(INFO,
            "Cannot access storage target {} on {}@{} for {} times during processing of {}/{} ops {}, "
            "user: {}/{}, usercall: #{}",
            targetId,
            chainId,
            chainVer,
            requestCtx.numFailures[failedTarget],
            pendingOps.size(),
            ops.size(),
            fmt::ptr(&ops),
            requestCtx.userInfo.uid,
            requestCtx.userInfo.gid,
            requestCtx.userCallId);
    }

    if (remainingOps.empty()) {
      XLOGF_IF(INFO,
               retryCount > 0,
               "All {}/{} pending ops {} processed after #{} retries, elapsed time: {}, user: {}/{}, usercall: #{}",
               pendingOps.size(),
               ops.size(),
               fmt::ptr(&ops),
               retryCount,
               backoffRetry.getElapsedTime(),
               requestCtx.userInfo.uid,
               requestCtx.userInfo.gid,
               requestCtx.userCallId);
      goto exit;
    }

    num_retried_ops.addSample(remainingOps.size(), requestCtx.requestTagSet);
    num_retried_ops_per_user.addSample(remainingOps.size(), requestCtx.userTagSet);
    pendingOps.swap(remainingOps);

    XLOGF(INFO,
          "Waiting {} before #{} retrying {}/{} remaining ops {}, user: {}/{}, usercall: #{}",
          waitTime,
          ++retryCount,
          pendingOps.size(),
          ops.size(),
          fmt::ptr(&ops),
          requestCtx.userInfo.uid,
          requestCtx.userInfo.gid,
          requestCtx.userCallId);

    if (waitTime.count() > 0) co_await folly::coro::sleep(waitTime);
  }

exit:

  co_return Void{};
}

template <typename Op, typename BatchReq, typename BatchRsp, auto Method>
CoTryTask<BatchRsp> StorageClientImpl::sendBatchRequest(StorageMessenger &messenger,
                                                        ClientRequestContext &requestCtx,
                                                        std::shared_ptr<hf3fs::client::RoutingInfo const> routingInfo,
                                                        const NodeId &nodeId,
                                                        const BatchReq &batchReq,
                                                        const std::vector<Op *> &ops) {
  auto nodeInfo = getNodeInfo(routingInfo, hf3fs::flat::NodeId(nodeId));

  if (!nodeInfo) {
    XLOGF(ERR, "Cannot get node info to communicate with {}", nodeId);
    setErrorCodeOfOps(ops, nodeInfo.error().code());
    co_return makeError(nodeInfo.error().code());
  }

  auto startTime = hf3fs::SteadyClock::now();
  auto response = co_await callMessengerMethod<BatchReq, BatchRsp, Method>(messenger, requestCtx, *nodeInfo, batchReq);

  if (!response) {
    XLOGF(ERR,
          "Cannot communicate with node {}, error: {}, request: {} {} ops, usercall: #{}",
          nodeInfo->app.nodeId,
          response.error(),
          ops.size(),
          magic_enum::enum_name(requestCtx.methodType),
          requestCtx.userCallId);
    setErrorCodeOfOps(ops, StatusCodeConversion::convertToStorageClientCode(response.error()).code());
    co_return response;
  }

  auto &results = (*response).results;

  if (results.size() != ops.size()) {
    XLOGF(DFATAL, "[BUG] Unexpected length of results: {}, expected value: {}", results.size(), ops.size());
    setErrorCodeOfOps(ops, StorageClientCode::kFoundBug);
    co_return makeError(StorageClientCode::kFoundBug);
  }

  size_t totalDataLen = 0;
  size_t totalNumChunks = 0;

  for (uint32_t opIdx = 0; opIdx < results.size(); opIdx++) {
    if constexpr (requires { results[opIdx].statusCode; }) {
      results[opIdx].statusCode = FAULT_INJECTION_POINT(requestCtx.debugFlags.injectClientError(),
                                                        makeError(StorageClientCode::kRemoteIOError),
                                                        results[opIdx].statusCode);
    } else {
      results[opIdx].lengthInfo = FAULT_INJECTION_POINT(requestCtx.debugFlags.injectClientError(),
                                                        makeError(StorageClientCode::kRemoteIOError),
                                                        results[opIdx].lengthInfo);
    }

    setResultOfOp(ops[opIdx], results[opIdx]);

    XLOGF_IF(DFATAL,
             ops[opIdx]->statusCode() == StorageClientCode::kDuplicateUpdate,
             "[BUG] Operation {} {} has an unexpected status code: {}, routing target: {}",
             fmt::ptr(ops[opIdx]),
             ops[opIdx]->requestId,
             ops[opIdx]->statusCode(),
             ops[opIdx]->routingTarget);

    if (ops[opIdx]->statusCode() == StatusCode::kOK) {
      XLOGF_IF(INFO,
               requestCtx.retryCount > 0,
               "Operation {} {} with id {} done, #{} retry, routing target: {}, chunk range: {}",
               magic_enum::enum_name(requestCtx.methodType),
               fmt::ptr(ops[opIdx]),
               ops[opIdx]->requestId,
               requestCtx.retryCount,
               ops[opIdx]->routingTarget,
               ops[opIdx]->chunkRange());

      totalDataLen += ops[opIdx]->resultLen();
      totalNumChunks += ops[opIdx]->numProcessedChunks();
      releaseChannelsForOp(chanAllocator_, ops[opIdx]);
    }
  }

  Duration elapsedTime(hf3fs::SteadyClock::now() - startTime);
  double bytesPerSec = requestCtx.computeBandwidth(totalDataLen, elapsedTime);
  if (bytesPerSec > 0.0) request_bw.addSample(bytesPerSec, requestCtx.requestTagSet);

  data_payload_bytes.addSample(totalDataLen, requestCtx.requestTagSet);
  data_payload_bytes_per_user.addSample(totalDataLen, requestCtx.userTagSet);
  num_processed_chunks.addSample(totalNumChunks, requestCtx.requestTagSet);
  num_processed_chunks_per_user.addSample(totalNumChunks, requestCtx.userTagSet);

  co_return response;
}

/* StorageClientImpl */

StorageClientImpl::StorageClientImpl(const ClientId &clientId,
                                     const Config &config,
                                     hf3fs::client::ICommonMgmtdClient &mgmtdClient)
    : StorageClient(clientId, config),
      clientStarted_(false),
      mgmtdClient_(mgmtdClient),
      messenger_(config_.net_client()),
      messengerForUpdates_(config_.net_client_for_updates()),
      chanAllocator_(config_.traffic_control().max_concurrent_updates()),
      readConcurrencyLimit_(config_.traffic_control().read()),
      writeConcurrencyLimit_(config_.traffic_control().write()),
      queryConcurrencyLimit_(config_.traffic_control().query()),
      removeConcurrencyLimit_(config_.traffic_control().remove()),
      truncateConcurrencyLimit_(config_.traffic_control().truncate()) {}

StorageClientImpl::~StorageClientImpl() { stop(); }

Result<Void> StorageClientImpl::start() {
  XLOGF(INFO, "Starting storage client {}", clientId_);

  if (clientStarted_) {
    XLOGF(INFO, "Storage client {} already started", clientId_);
    return Void{};
  }

  for (const auto methodType : magic_enum::enum_values<MethodType>()) {
    atomic_concurrent_user_calls.emplace(methodType, 0);
    atomic_num_pending_ops.emplace(methodType, 0);
    atomic_inflight_requests.emplace(methodType, 0);
  }

  auto msgrInit = messenger_.start("StorageMsgr");

  if (!msgrInit) {
    XLOGF(CRITICAL, "Failed to start storage messenger of {}", clientId_);
    return msgrInit;
  }

  if (config_.create_net_client_for_updates()) {
    auto msgrInit = messengerForUpdates_.start("StorageMsgrUpdates");

    if (!msgrInit) {
      XLOGF(CRITICAL, "Failed to start storage messenger (for updates) of {}", clientId_);
      return msgrInit;
    }
  }

  XLOGF(INFO, "Storage client {} is getting the first routing info", clientId_);
  auto routingInfo = mgmtdClient_.getRoutingInfo();

  if (routingInfo == nullptr || routingInfo->raw() == nullptr) {
    XLOGF(CRITICAL, "Failed to get the first routing info");
    return makeError(StorageClientCode::kRoutingError);
  }

  setCurrentRoutingInfo(routingInfo);

  bool addListenerOK = mgmtdClient_.addRoutingInfoListener(fmt::to_string(clientId_), [this](auto &&routingInfo) {
    setCurrentRoutingInfo(std::forward<decltype(routingInfo)>(routingInfo));
  });

  if (!addListenerOK) {
    XLOGF(CRITICAL, "Failed to add routing info listener with name {}", fmt::to_string(clientId_));
    return makeError(StorageClientCode::kRoutingError);
  }

  XLOGF(INFO, "Storage client {} started", clientId_);
  clientStarted_ = true;

  return Void{};
}

void StorageClientImpl::stop() {
  XLOGF(INFO, "Stopping storage client {}", clientId_);

  if (!clientStarted_) {
    XLOGF(INFO, "Storage client {} already stopped or not started", clientId_);
    return;
  }

  bool removeListenerOK = mgmtdClient_.removeRoutingInfoListener(fmt::to_string(clientId_));

  if (!removeListenerOK) {
    XLOGF(DFATAL, "Failed to remove routing info listener with name {}", fmt::to_string(clientId_));
  }

  XLOGF(INFO, "Stopping storage messenger of {}", clientId_);
  messenger_.stopAndJoin();

  if (config_.create_net_client_for_updates()) {
    XLOGF(INFO, "Stopping storage messenger (for updates) of {}", clientId_);
    messengerForUpdates_.stopAndJoin();
  }

  clientStarted_ = false;

  XLOGF(INFO, "Storage client {} stopped", clientId_);
}

void StorageClientImpl::setCurrentRoutingInfo(std::shared_ptr<hf3fs::client::RoutingInfo const> latestRoutingInfo) {
  if (latestRoutingInfo == nullptr || latestRoutingInfo->raw() == nullptr) {
    XLOGF(DFATAL, "Latest (raw) routing info is null");
    return;
  }

  auto currentRoutingInfo = currentRoutingInfo_.load();

  if (currentRoutingInfo == nullptr) {
    XLOGF(INFO, "First routing info obtained: {}", latestRoutingInfo->raw()->routingInfoVersion);
    currentRoutingInfo_.store(latestRoutingInfo);
    return;
  }

  if (currentRoutingInfo->raw()->routingInfoVersion == latestRoutingInfo->raw()->routingInfoVersion) {
    XLOGF(INFO, "Routing info version not updated: {}", latestRoutingInfo->raw()->routingInfoVersion);
  } else {
    XLOGF(INFO,
          "Routing info version updated: {} ==> {}",
          currentRoutingInfo->raw()->routingInfoVersion,
          latestRoutingInfo->raw()->routingInfoVersion);
  }

  for (const auto &[chainId, oldChainInfo] : currentRoutingInfo->raw()->chains) {
    if (oldChainInfo.targets.size() <= 1) continue;  // skip single replica chain

    auto newChainInfo = getChainInfo(latestRoutingInfo, chainId);

    if (!newChainInfo) {
      XLOGF(ERR, "Cannot find {} in latest routing info {}", chainId, latestRoutingInfo->raw()->routingInfoVersion);
      continue;
    }

    if (oldChainInfo.chainVersion != newChainInfo->chainVersion) {
      XLOGF(INFO,
            "Replication chain updated {}@{} ==> {}@{}: {}",
            oldChainInfo.chainId,
            oldChainInfo.chainVersion,
            newChainInfo->chainId,
            newChainInfo->chainVersion,
            *newChainInfo);
    }

    if (newChainInfo->targets.empty()) {
      XLOGF(DFATAL,
            "Target list of {}@{} is empty: {}",
            newChainInfo->chainId,
            newChainInfo->chainVersion,
            *newChainInfo);
    }

    for (size_t targetIndex = 0; targetIndex < newChainInfo->targets.size(); targetIndex++) {
      const auto &targetInfo = newChainInfo->targets[targetIndex];
      XLOGF_IF(WARN,
               targetInfo.publicState != flat::PublicTargetState::SERVING,
               "#{} storage target {} on chain {}@{} not serving: {}",
               targetIndex,
               targetInfo.targetId,
               newChainInfo->chainId,
               newChainInfo->chainVersion,
               magic_enum::enum_name(targetInfo.publicState));
    }
  }

  currentRoutingInfo_.store(latestRoutingInfo);
};

// read operation

CoTryTask<void> StorageClientImpl::batchRead(std::span<ReadIO> readIOs,
                                             const flat::UserInfo &userInfo,
                                             const ReadOptions &options,
                                             std::vector<ReadIO *> *failedIOs) {
  ClientRequestContext requestCtx(MethodType::batchRead, userInfo, options.debug(), config_, readIOs.size());

  std::vector<ReadIO *> readIOPtrs = createVectorOfPtrsFromOps(readIOs);

  std::vector<ReadIO *> failedIOVec;
  if (failedIOs == nullptr) failedIOs = &failedIOVec;

  co_return co_await batchReadWithRetry(requestCtx, readIOPtrs, userInfo, options, *failedIOs);
}

CoTryTask<void> StorageClientImpl::batchReadWithRetry(ClientRequestContext &requestCtx,
                                                      const std::vector<ReadIO *> &readIOs,
                                                      const flat::UserInfo &userInfo,
                                                      const ReadOptions &options,
                                                      std::vector<ReadIO *> &failedIOs) {
  const auto maxIOBytes = config_.max_read_io_bytes();
  const bool splitLargeIOs = maxIOBytes > 0;
  std::vector<ReadIO *> splittedIOs;

  auto sendOps = [ this, &requestCtx, &userInfo, &options ](const std::vector<ReadIO *> &ops) -> auto{
    return batchReadWithoutRetry(requestCtx, ops, userInfo, options);
  };

  auto validIOs = validateDataRange(readIOs, config_.check_overlapping_read_buffers());

  if (validIOs.empty()) {
    XLOGF(ERR, "Empty list of IOs: all the {} read IOs are invalid", readIOs.size());
    goto exit;
  }

  if (splitLargeIOs) {
    splittedIOs = splitReadIOs(*this, validIOs, maxIOBytes);
  }

  co_await sendOpsWithRetry<ReadIO>(requestCtx,
                                    chanAllocator_,
                                    splitLargeIOs ? splittedIOs : validIOs,
                                    sendOps,
                                    config_.retry().mergeWith(options.retry()));

  if (splitLargeIOs) {
    for (auto parentIO : validIOs) {
      for (size_t ioIndex = 0; ioIndex < parentIO->splittedIOs.size(); ioIndex++) {
        const auto &splittedIO = parentIO->splittedIOs[ioIndex];

        ERRLOGF_IF(DBG5,
                   !bool(splittedIO.result.lengthInfo),
                   "{} splitted read IO #{}/{} of parent IO {}, status: {}",
                   splittedIO.statusCode() != StatusCode::kOK ? "Failed" : "Done",
                   ioIndex + 1,
                   parentIO->splittedIOs.size(),
                   fmt::ptr(parentIO),
                   splittedIO.status());

        if (!bool(splittedIO.result.lengthInfo)) {
          parentIO->result = splittedIO.result;
          break;
        } else if (ioIndex == 0) {
          parentIO->result = splittedIO.result;
          parentIO->requestId = splittedIO.requestId;
          parentIO->routingTarget = splittedIO.routingTarget;
        } else {
          parentIO->result.lengthInfo = *parentIO->result.lengthInfo + *splittedIO.result.lengthInfo;
          parentIO->result.checksum.combine(splittedIO.result.checksum, *splittedIO.result.lengthInfo);
        }
      }
    }
  }

exit:
  collectFailedOps(readIOs, failedIOs, requestCtx);
  reportNumFailedOps(failedIOs, requestCtx);
  co_return Void{};
}

CoTryTask<void> StorageClientImpl::batchReadWithoutRetry(ClientRequestContext &requestCtx,
                                                         const std::vector<ReadIO *> &readIOs,
                                                         const flat::UserInfo &userInfo,
                                                         const ReadOptions &options) {
  // collect target/chain infos
  TargetSelectionOptions targetSelectionOptions = options.targetSelection();
  targetSelectionOptions.set_mode(options.targetSelection().mode() == TargetSelectionMode::Default
                                      ? TargetSelectionMode::LoadBalance
                                      : options.targetSelection().mode());

  std::shared_ptr<hf3fs::client::RoutingInfo const> routingInfo = getCurrentRoutingInfo();
  auto targetedOps = selectRoutingTargetForOps(requestCtx, routingInfo, targetSelectionOptions, readIOs);

  // select storage target for each IO and group by node id

  auto batches = groupOpsByNodeId(requestCtx,
                                  targetedOps,
                                  config_.traffic_control().read().max_batch_size(),
                                  config_.traffic_control().read().max_batch_bytes(),
                                  config_.traffic_control().read().random_shuffle_requests());

  // create batch read request and communicate with storage service

  auto sendReq =
      [&, this](size_t batchIndex, const NodeId &nodeId, const std::vector<ReadIO *> &batchIOs) -> CoTask<bool> {
    SemaphoreGuard perServerReq(*readConcurrencyLimit_.getPerServerSemaphore(nodeId));
    co_await perServerReq.coWait();

    SemaphoreGuard concurrentReq(readConcurrencyLimit_.getConcurrencySemaphore());
    co_await concurrentReq.coWait();

    if (!isLatestRoutingInfo(routingInfo, batchIOs)) {
      setErrorCodeOfOps(batchIOs, StorageClientCode::kRoutingVersionMismatch);
      co_return false;
    }

    // log the waiting time before communication starts
    requestCtx.logWaitingTime();

    auto batchReq = buildBatchRequest<ReadIO, BatchReadReq>(requestCtx,
                                                            clientId_,
                                                            nextRequestId_,
                                                            config_,
                                                            options,
                                                            userInfo,
                                                            batchIOs);

    auto response =
        co_await sendBatchRequest<ReadIO, BatchReadReq, BatchReadRsp, &StorageMessenger::batchRead>(messenger_,
                                                                                                    requestCtx,
                                                                                                    routingInfo,
                                                                                                    nodeId,
                                                                                                    batchReq,
                                                                                                    batchIOs);

    if (BITFLAGS_CONTAIN(batchReq.featureFlags, FeatureFlags::SEND_DATA_INLINE) && bool(response)) {
      size_t totalDataLen = 0;
      for (auto readIO : batchIOs) {
        totalDataLen += readIO->resultLen();
      }

      if (response->inlinebuf.data.size() != totalDataLen) {
        XLOGF(DFATAL,
              "[BUG] Inline buffer size {} not equal to total data size {} of {} read IOs",
              response->inlinebuf.data.size(),
              totalDataLen,
              batchIOs.size());
        setErrorCodeOfOps(batchIOs, StorageClientCode::kFoundBug);
        co_return false;
      }

      auto inlinebuf = &response->inlinebuf.data[0];
      for (auto readIO : batchIOs) {
        std::memcpy(readIO->data, inlinebuf, readIO->resultLen());
        inlinebuf += readIO->resultLen();
      }
    }

    if (options.verifyChecksum()) {
      for (auto readIO : batchIOs) {
        if (readIO->result.lengthInfo && *readIO->result.lengthInfo > 0) {
          auto checksum = ChecksumInfo::create(readIO->result.checksum.type, readIO->data, *readIO->result.lengthInfo);
          if (FAULT_INJECTION_POINT(requestCtx.debugFlags.injectClientError(),
                                    true,
                                    checksum != readIO->result.checksum)) {
            XLOGF_IF(DFATAL,
                     !requestCtx.debugFlags.faultInjectionEnabled(),
                     "Local checksum {} not equal to checksum {} generated by server, routing target: {}",
                     checksum,
                     readIO->result.checksum,
                     readIO->routingTarget);
            setErrorCodeOfOp(readIO, StorageClientCode::kChecksumMismatch);
          }
        }
      }
    }

    co_return bool(response);
  };

  bool parallelProcessing = config_.traffic_control().read().process_batches_in_parallel();
  co_await processBatches<ReadIO>(batches, sendReq, parallelProcessing);

  co_return Void{};
}

CoTryTask<void> StorageClientImpl::read(ReadIO &readIO, const flat::UserInfo &userInfo, const ReadOptions &options) {
  ClientRequestContext requestCtx(MethodType::read, userInfo, options.debug(), config_);
  std::vector<ReadIO *> readIOs{&readIO};
  std::vector<ReadIO *> failedIOs;
  co_return co_await batchReadWithRetry(requestCtx, readIOs, userInfo, options, failedIOs);
}

// write operation

CoTryTask<void> StorageClientImpl::batchWrite(std::span<WriteIO> writeIOs,
                                              const flat::UserInfo &userInfo,
                                              const WriteOptions &options,
                                              std::vector<WriteIO *> *failedIOs) {
  ClientRequestContext requestCtx(MethodType::batchWrite, userInfo, options.debug(), config_, writeIOs.size());

  std::vector<WriteIO *> writeIOPtrs = createVectorOfPtrsFromOps(writeIOs);

  std::vector<WriteIO *> failedIOVec;
  if (failedIOs == nullptr) failedIOs = &failedIOVec;

  co_return co_await batchWriteWithRetry(requestCtx, writeIOPtrs, userInfo, options, *failedIOs);
}

CoTryTask<void> StorageClientImpl::batchWriteWithRetry(ClientRequestContext &requestCtx,
                                                       const std::vector<WriteIO *> &writeIOs,
                                                       const flat::UserInfo &userInfo,
                                                       const WriteOptions &options,
                                                       std::vector<WriteIO *> &failedIOs) {
  auto sendOps = [ this, &requestCtx, userInfo, options ](const std::vector<WriteIO *> &ops) -> auto{
    return batchWriteWithoutRetry(requestCtx, ops, userInfo, options);
  };

  auto validIOs = validateWriteDataRange(writeIOs, config_.check_overlapping_write_buffers());

  if (validIOs.empty()) {
    XLOGF(ERR, "Empty list of IOs: all the {} write IOs are invalid", writeIOs.size());
    goto exit;
  }

  co_await sendOpsWithRetry<WriteIO>(requestCtx,
                                     chanAllocator_,
                                     validIOs,
                                     sendOps,
                                     config_.retry().mergeWith(options.retry()));

exit:
  collectFailedOps(writeIOs, failedIOs, requestCtx);
  reportNumFailedOps(failedIOs, requestCtx);
  co_return Void{};
}

CoTryTask<void> StorageClientImpl::batchWriteWithoutRetry(ClientRequestContext &requestCtx,
                                                          const std::vector<WriteIO *> &writeIOs,
                                                          const flat::UserInfo &userInfo,
                                                          const WriteOptions &options) {
  // collect target/chain infos

  TargetSelectionOptions targetSelectionOptions = options.targetSelection();
  targetSelectionOptions.set_mode(options.targetSelection().mode() == TargetSelectionMode::Default
                                      ? TargetSelectionMode::HeadTarget
                                      : options.targetSelection().mode());

  std::shared_ptr<hf3fs::client::RoutingInfo const> routingInfo = getCurrentRoutingInfo();
  auto targetedIOs = selectRoutingTargetForOps(requestCtx, routingInfo, targetSelectionOptions, writeIOs);

  // select storage target for each IO and group by node id

  auto batches = groupOpsByNodeId(requestCtx,
                                  targetedIOs,
                                  config_.traffic_control().write().max_batch_size(),
                                  config_.traffic_control().write().max_batch_bytes(),
                                  config_.traffic_control().write().random_shuffle_requests());

  // create batch write request and communicate with storage service

  auto sendReq =
      [&, this](size_t batchIndex, const NodeId &nodeId, const std::vector<WriteIO *> &batchIOs) -> CoTask<bool> {
    SemaphoreGuard perServerReq(*writeConcurrencyLimit_.getPerServerSemaphore(nodeId));
    co_await perServerReq.coWait();

    SemaphoreGuard concurrentReq(writeConcurrencyLimit_.getConcurrencySemaphore());
    co_await concurrentReq.coWait();

    if (!isLatestRoutingInfo(routingInfo, batchIOs)) {
      setErrorCodeOfOps(batchIOs, StorageClientCode::kRoutingVersionMismatch);
      co_return false;
    }

    if (!allocateChannelsForOps(chanAllocator_, batchIOs, false /*reallocate*/)) {
      XLOGF(WARN,
            "Cannot allocate channel ids for {} write IOs, first IO {}",
            batchIOs.size(),
            fmt::ptr(batchIOs.front()));
      setErrorCodeOfOps(batchIOs, StorageClientCode::kResourceBusy);
      co_return false;
    }

    // log the waiting time before communication starts
    requestCtx.logWaitingTime();

    auto statusCode =
        co_await sendWriteRequestsSequentially(requestCtx, batchIOs, routingInfo, nodeId, userInfo, options);

    co_return bool(statusCode);
  };

  bool parallelProcessing = config_.traffic_control().write().process_batches_in_parallel();
  co_await processBatches<WriteIO>(batches, sendReq, parallelProcessing);

  co_return Void{};
}

CoTryTask<void> StorageClientImpl::sendWriteRequest(ClientRequestContext &requestCtx,
                                                    WriteIO *writeIO,
                                                    const hf3fs::flat::NodeInfo &nodeInfo,
                                                    const flat::UserInfo &userInfo,
                                                    const WriteOptions &options) {
  // create write request and communicate with storage service

  hf3fs::storage::VersionedChainId vChainId{writeIO->routingTarget.chainId,
                                            hf3fs::storage::ChainVer(writeIO->routingTarget.chainVer)};
  hf3fs::storage::GlobalKey key{vChainId, hf3fs::storage::ChunkId(writeIO->chunkId)};

  size_t offset = writeIO->data - writeIO->buffer->data();
  auto iobuf = writeIO->buffer->subrange(offset, writeIO->length);

  bytes_per_operation.addSample(writeIO->length, requestCtx.requestTagSet);
  bytes_per_request.addSample(writeIO->length, requestCtx.requestTagSet);
  ops_per_request.addSample(1, requestCtx.requestTagSet);

  if (options.verifyChecksum()) {
    writeIO->checksum = FAULT_INJECTION_POINT(
        requestCtx.debugFlags.injectClientError(),
        ChecksumInfo::create(config_.chunk_checksum_type(), writeIO->data, std::max(writeIO->length / 2, 1U)),
        ChecksumInfo::create(config_.chunk_checksum_type(), writeIO->data, writeIO->length));
  }

  hf3fs::storage::RequestId requestId(writeIO->requestId);
  hf3fs::storage::MessageTag tag{clientId_, requestId, writeIO->routingTarget.channel};
  uint32_t featureFlags = buildFeatureFlagsFromOptions(options.debug());

  hf3fs::storage::UpdateIO payload{writeIO->offset,
                                   writeIO->length,
                                   writeIO->chunkSize,
                                   key,
                                   iobuf.toRemoteBuf(),
                                   hf3fs::storage::ChunkVer(0) /*updateVer*/,
                                   UpdateType::WRITE,
                                   writeIO->checksum};

  if (writeIO->length <= requestCtx.clientConfig.max_inline_write_bytes()) {
    payload.inlinebuf.data.assign(writeIO->data, writeIO->data + writeIO->length);
    BITFLAGS_SET(featureFlags, hf3fs::storage::FeatureFlags::SEND_DATA_INLINE);
  }

  hf3fs::storage::WriteReq request{payload, tag, requestCtx.retryCount, userInfo, featureFlags, requestCtx.debugFlags};

  auto response =
      co_await callMessengerMethod<WriteReq, WriteRsp, &StorageMessenger::write>(getStorageMessengerForUpdates(),
                                                                                 requestCtx,
                                                                                 nodeInfo,
                                                                                 request);

  if (!response) {
    XLOGF(ERR,
          "Cannot communicate with node {}, error: {}, usercall: #{}, write key: {}",
          nodeInfo.app.nodeId,
          response.error(),
          requestCtx.userCallId,
          key);
    setErrorCodeOfOp(writeIO, makeError(StatusCodeConversion::convertToStorageClientCode(response.error()).code()));
    co_return Void{};
  }

  setResultOfOp(writeIO, response->result);

  co_return Void{};
}

CoTryTask<void> StorageClientImpl::sendWriteRequestsSequentially(
    ClientRequestContext &requestCtx,
    const std::vector<WriteIO *> &writeIOs,
    std::shared_ptr<hf3fs::client::RoutingInfo const> routingInfo,
    NodeId nodeId,
    const flat::UserInfo &userInfo,
    const WriteOptions &options) {
  auto nodeInfo = getNodeInfo(routingInfo, hf3fs::flat::NodeId(nodeId));

  if (!nodeInfo) {
    XLOGF(ERR, "Cannot get node info to communicate with {}", nodeId);
    setErrorCodeOfOps(writeIOs, nodeInfo.error().code());
    co_return makeError(nodeInfo.error().code());
  }

  status_code_t firstError = StatusCode::kOK;
  size_t totalDataLen = 0;
  size_t totalNumChunksUpdated = 0;
  auto startTime = hf3fs::SteadyClock::now();

  for (auto &writeIO : writeIOs) {
    co_await sendWriteRequest(requestCtx, writeIO, *nodeInfo, userInfo, options);

    XLOGF_IF(DFATAL,
             writeIO->statusCode() == StorageClientCode::kDuplicateUpdate,
             "[BUG] Operation {} {} has an unexpected status code: {}, routing target: {}",
             fmt::ptr(writeIO),
             writeIO->requestId,
             writeIO->statusCode(),
             writeIO->routingTarget);

    if (writeIO->statusCode() == StatusCode::kOK) {
      XLOGF_IF(INFO,
               requestCtx.retryCount > 0,
               "Write IO {} with id {} done, #{} retry, routing target: {}, chunk id: {}",
               fmt::ptr(writeIO),
               writeIO->requestId,
               requestCtx.retryCount,
               writeIO->routingTarget,
               writeIO->chunkId);
      totalDataLen += writeIO->resultLen();
      totalNumChunksUpdated += writeIO->numProcessedChunks();
      releaseChannelsForOp(chanAllocator_, writeIO);
    } else {
      firstError = writeIO->statusCode();
      break;
    }
  }

  Duration elapsedTime(hf3fs::SteadyClock::now() - startTime);
  double bytesPerSec = requestCtx.computeBandwidth(totalDataLen, elapsedTime);
  if (bytesPerSec > 0.0) request_bw.addSample(bytesPerSec, requestCtx.requestTagSet);

  data_payload_bytes.addSample(totalDataLen, requestCtx.requestTagSet);
  data_payload_bytes_per_user.addSample(totalDataLen, requestCtx.userTagSet);
  num_processed_chunks.addSample(totalNumChunksUpdated, requestCtx.requestTagSet);
  num_processed_chunks_per_user.addSample(totalNumChunksUpdated, requestCtx.userTagSet);

  if (firstError == StatusCode::kOK) {
    co_return Void{};
  } else {
    co_return makeError(firstError);
  }
}

CoTryTask<void> StorageClientImpl::write(WriteIO &writeIO,
                                         const flat::UserInfo &userInfo,
                                         const WriteOptions &options) {
  ClientRequestContext requestCtx(MethodType::write, userInfo, options.debug(), config_);
  std::vector<WriteIO *> writeIOs{&writeIO};
  std::vector<WriteIO *> failedIOs;
  co_return co_await batchWriteWithRetry(requestCtx, writeIOs, userInfo, options, failedIOs);
}

// query last chunk

template <typename Op>
std::vector<Op *> validateChunkIdRange(const std::vector<Op *> &ops) {
  std::vector<Op *> validOps;
  validOps.reserve(ops.size());

  for (size_t opIndex = 0; opIndex < ops.size(); opIndex++) {
    auto op = ops[opIndex];
    if (op->range.begin > op->range.end || op->range.maxNumChunkIdsToProcess == 0) {
      XLOGF(ERR,
            "#{}/{} Invalid chunk id range: begin {} > end {} or maxNumChunkIdsToProcess == 0",
            opIndex + 1,
            ops.size(),
            op->range.begin,
            op->range.end,
            op->range.maxNumChunkIdsToProcess);
      setErrorCodeOfOp(op, StorageClientCode::kInvalidArg);
    } else {
      validOps.push_back(op);
    }
  }

  return validOps;
}

CoTryTask<void> StorageClientImpl::queryLastChunk(std::span<QueryLastChunkOp> ops,
                                                  const flat::UserInfo &userInfo,
                                                  const ReadOptions &options,
                                                  std::vector<QueryLastChunkOp *> *failedOps) {
  ClientRequestContext requestCtx(MethodType::queryLastChunk, userInfo, options.debug(), config_, ops.size());

  auto opsPtrs = createVectorOfPtrsFromOps(ops);

  std::vector<QueryLastChunkOp *> failedIOVec;
  if (failedOps == nullptr) failedOps = &failedIOVec;

  auto sendOps = [ this, &requestCtx, userInfo, options ](const std::vector<QueryLastChunkOp *> &ops) -> auto{
    return queryLastChunkWithoutRetry(requestCtx, ops, userInfo, options);
  };

  auto validOps = validateChunkIdRange(opsPtrs);

  if (validOps.empty()) {
    XLOGF(ERR, "Empty list of ops: all the {} query ops are invalid", opsPtrs.size());
    goto exit;
  }

  co_await sendOpsWithRetry<QueryLastChunkOp>(requestCtx,
                                              chanAllocator_,
                                              opsPtrs,
                                              sendOps,
                                              config_.retry().mergeWith(options.retry()));

exit:
  collectFailedOps(opsPtrs, *failedOps, requestCtx);
  reportNumFailedOps(*failedOps, requestCtx);
  co_return Void{};
}

CoTryTask<void> StorageClientImpl::queryLastChunkWithoutRetry(ClientRequestContext &requestCtx,
                                                              const std::vector<QueryLastChunkOp *> &ops,
                                                              const flat::UserInfo &userInfo,
                                                              const ReadOptions &options) {
  // collect target/chain infos

  TargetSelectionOptions targetSelectionOptions = options.targetSelection();
  targetSelectionOptions.set_mode(options.targetSelection().mode() == TargetSelectionMode::Default
                                      ? TargetSelectionMode::HeadTarget
                                      : options.targetSelection().mode());

  std::shared_ptr<hf3fs::client::RoutingInfo const> routingInfo = getCurrentRoutingInfo();
  auto targetedOps = selectRoutingTargetForOps(requestCtx, routingInfo, targetSelectionOptions, ops);

  // select head target for each operation and group by node id

  auto batches = groupOpsByNodeId(requestCtx,
                                  targetedOps,
                                  config_.traffic_control().query().max_batch_size(),
                                  SIZE_MAX,
                                  config_.traffic_control().query().random_shuffle_requests());

  // create batch request and communicate with storage service

  auto sendReq = [&, this](size_t batchIndex,
                           const NodeId &nodeId,
                           const std::vector<QueryLastChunkOp *> &batchOps) -> CoTask<bool> {
    SemaphoreGuard perServerReq(*queryConcurrencyLimit_.getPerServerSemaphore(nodeId));
    co_await perServerReq.coWait();

    SemaphoreGuard concurrentReq(queryConcurrencyLimit_.getConcurrencySemaphore());
    co_await concurrentReq.coWait();

    if (!isLatestRoutingInfo(routingInfo, batchOps)) {
      setErrorCodeOfOps(batchOps, StorageClientCode::kRoutingVersionMismatch);
      co_return false;
    }

    // log the waiting time before communication starts
    requestCtx.logWaitingTime();

    auto batchReq = buildBatchRequest<QueryLastChunkOp, QueryLastChunkReq>(requestCtx,
                                                                           clientId_,
                                                                           nextRequestId_,
                                                                           config_,
                                                                           options,
                                                                           userInfo,
                                                                           batchOps);

    auto response = co_await sendBatchRequest<QueryLastChunkOp,
                                              QueryLastChunkReq,
                                              QueryLastChunkRsp,
                                              &StorageMessenger::queryLastChunk>(messenger_,
                                                                                 requestCtx,
                                                                                 routingInfo,
                                                                                 nodeId,
                                                                                 batchReq,
                                                                                 batchOps);

    co_return bool(response);
  };

  bool parallelProcessing = config_.traffic_control().query().process_batches_in_parallel();
  co_await processBatches<QueryLastChunkOp>(batches, sendReq, parallelProcessing);

  co_return Void{};
}

// remove chunks

CoTryTask<void> StorageClientImpl::removeChunks(std::span<RemoveChunksOp> ops,
                                                const flat::UserInfo &userInfo,
                                                const WriteOptions &options,
                                                std::vector<RemoveChunksOp *> *failedOps) {
  ClientRequestContext requestCtx(MethodType::removeChunks, userInfo, options.debug(), config_, ops.size());

  auto opsPtrs = createVectorOfPtrsFromOps(ops);
  std::vector<RemoveChunksOp *> failedIOVec;
  if (failedOps == nullptr) failedOps = &failedIOVec;

  auto sendOps = [ this, &requestCtx, userInfo, options ](const std::vector<RemoveChunksOp *> &ops) -> auto{
    return removeChunksWithoutRetry(requestCtx, ops, userInfo, options);
  };

  auto validOps = validateChunkIdRange(opsPtrs);

  if (validOps.empty()) {
    XLOGF(ERR, "Empty list of ops: all the {} remove ops are invalid", opsPtrs.size());
    goto exit;
  }

  co_await sendOpsWithRetry<RemoveChunksOp>(requestCtx,
                                            chanAllocator_,
                                            validOps,
                                            sendOps,
                                            config_.retry().mergeWith(options.retry()));

exit:
  collectFailedOps(opsPtrs, *failedOps, requestCtx);
  reportNumFailedOps(*failedOps, requestCtx);
  co_return Void{};
}

CoTryTask<void> StorageClientImpl::removeChunksWithoutRetry(ClientRequestContext &requestCtx,
                                                            const std::vector<RemoveChunksOp *> &ops,
                                                            const flat::UserInfo &userInfo,
                                                            const WriteOptions &options) {
  // collect target/chain infos

  TargetSelectionOptions targetSelectionOptions = options.targetSelection();
  targetSelectionOptions.set_mode(options.targetSelection().mode() == TargetSelectionMode::Default
                                      ? TargetSelectionMode::HeadTarget
                                      : options.targetSelection().mode());

  std::shared_ptr<hf3fs::client::RoutingInfo const> routingInfo = getCurrentRoutingInfo();
  auto targetedOps = selectRoutingTargetForOps(requestCtx, routingInfo, targetSelectionOptions, ops);

  // select head target for each operation and group by node id

  auto batches = groupOpsByNodeId(requestCtx,
                                  targetedOps,
                                  config_.traffic_control().remove().max_batch_size(),
                                  SIZE_MAX,
                                  config_.traffic_control().remove().random_shuffle_requests());

  // create batch request and communicate with storage service

  auto sendReq = [&, this](size_t batchIndex,
                           const NodeId &nodeId,
                           const std::vector<RemoveChunksOp *> &batchOps) -> CoTask<bool> {
    SemaphoreGuard perServerReq(*removeConcurrencyLimit_.getPerServerSemaphore(nodeId));
    co_await perServerReq.coWait();

    SemaphoreGuard concurrentReq(removeConcurrencyLimit_.getConcurrencySemaphore());
    co_await concurrentReq.coWait();

    if (!isLatestRoutingInfo(routingInfo, batchOps)) {
      setErrorCodeOfOps(batchOps, StorageClientCode::kRoutingVersionMismatch);
      co_return false;
    }

    if (!allocateChannelsForOps(chanAllocator_, batchOps, true /*reallocate*/)) {
      XLOGF(WARN, "Cannot allocate channel ids for {} ops, first op {}", batchOps.size(), fmt::ptr(batchOps.front()));
      setErrorCodeOfOps(batchOps, StorageClientCode::kResourceBusy);
      co_return false;
    }

    // log the waiting time before communication starts
    requestCtx.logWaitingTime();

    auto batchReq = buildBatchRequest<RemoveChunksOp, RemoveChunksReq>(requestCtx,
                                                                       clientId_,
                                                                       nextRequestId_,
                                                                       config_,
                                                                       options,
                                                                       userInfo,
                                                                       batchOps);

    auto response =
        co_await sendBatchRequest<RemoveChunksOp, RemoveChunksReq, RemoveChunksRsp, &StorageMessenger::removeChunks>(
            getStorageMessengerForUpdates(),
            requestCtx,
            routingInfo,
            nodeId,
            batchReq,
            batchOps);

    co_return bool(response);
  };

  bool parallelProcessing = config_.traffic_control().remove().process_batches_in_parallel();
  co_await processBatches<RemoveChunksOp>(batches, sendReq, parallelProcessing);

  co_return Void{};
}

// truncate chunks

template <typename TruncateChunkOp>
std::vector<TruncateChunkOp *> validateChunkSize(const std::vector<TruncateChunkOp *> &ops) {
  std::vector<TruncateChunkOp *> validOps;
  validOps.reserve(ops.size());

  for (size_t opIndex = 0; opIndex < ops.size(); opIndex++) {
    auto op = ops[opIndex];
    if (op->chunkLen > op->chunkSize) {
      XLOGF(ERR,
            "#{}/{} Invalid chunk length/size: length {} > size {}",
            opIndex + 1,
            ops.size(),
            op->chunkLen,
            op->chunkSize);
      setErrorCodeOfOp(op, StorageClientCode::kInvalidArg);
    } else {
      validOps.push_back(op);
    }
  }

  return validOps;
}

CoTryTask<void> StorageClientImpl::truncateChunks(std::span<TruncateChunkOp> ops,
                                                  const flat::UserInfo &userInfo,
                                                  const WriteOptions &options,
                                                  std::vector<TruncateChunkOp *> *failedOps) {
  ClientRequestContext requestCtx(MethodType::truncateChunks, userInfo, options.debug(), config_, ops.size());

  auto opsPtrs = createVectorOfPtrsFromOps(ops);
  std::vector<TruncateChunkOp *> failedIOVec;
  if (failedOps == nullptr) failedOps = &failedIOVec;

  auto sendOps = [ this, &requestCtx, userInfo, options ](const std::vector<TruncateChunkOp *> &ops) -> auto{
    return truncateChunksWithoutRetry(requestCtx, ops, userInfo, options);
  };

  auto validOps = validateChunkSize(opsPtrs);

  if (validOps.empty()) {
    XLOGF(ERR, "Empty list of ops: all the {} truncate ops are invalid", opsPtrs.size());
    goto exit;
  }

  co_await sendOpsWithRetry<TruncateChunkOp>(requestCtx,
                                             chanAllocator_,
                                             validOps,
                                             sendOps,
                                             config_.retry().mergeWith(options.retry()));

exit:
  collectFailedOps(opsPtrs, *failedOps, requestCtx);
  reportNumFailedOps(*failedOps, requestCtx);
  co_return Void{};
}

CoTryTask<void> StorageClientImpl::truncateChunksWithoutRetry(ClientRequestContext &requestCtx,
                                                              const std::vector<TruncateChunkOp *> &ops,
                                                              const flat::UserInfo &userInfo,
                                                              const WriteOptions &options) {
  // collect target/chain infos

  TargetSelectionOptions targetSelectionOptions = options.targetSelection();
  targetSelectionOptions.set_mode(options.targetSelection().mode() == TargetSelectionMode::Default
                                      ? TargetSelectionMode::HeadTarget
                                      : options.targetSelection().mode());

  std::shared_ptr<hf3fs::client::RoutingInfo const> routingInfo = getCurrentRoutingInfo();
  auto targetedOps = selectRoutingTargetForOps(requestCtx, routingInfo, targetSelectionOptions, ops);

  // select head target for each operation and group by node id

  auto batches = groupOpsByNodeId(requestCtx,
                                  targetedOps,
                                  config_.traffic_control().truncate().max_batch_size(),
                                  SIZE_MAX,
                                  config_.traffic_control().truncate().random_shuffle_requests());

  // create batch request and communicate with storage service

  auto sendReq = [&, this](size_t batchIndex,
                           const NodeId &nodeId,
                           const std::vector<TruncateChunkOp *> &batchOps) -> CoTask<bool> {
    SemaphoreGuard perServerReq(*truncateConcurrencyLimit_.getPerServerSemaphore(nodeId));
    co_await perServerReq.coWait();

    SemaphoreGuard concurrentReq(truncateConcurrencyLimit_.getConcurrencySemaphore());
    co_await concurrentReq.coWait();

    if (!isLatestRoutingInfo(routingInfo, batchOps)) {
      setErrorCodeOfOps(batchOps, StorageClientCode::kRoutingVersionMismatch);
      co_return false;
    }

    if (!allocateChannelsForOps(chanAllocator_, batchOps, false /*reallocate*/)) {
      XLOGF(WARN, "Cannot allocate channel ids for {} ops, first op {}", batchOps.size(), fmt::ptr(batchOps.front()));
      setErrorCodeOfOps(batchOps, StorageClientCode::kResourceBusy);
      co_return false;
    }

    // log the waiting time before communication starts
    requestCtx.logWaitingTime();

    auto batchReq = buildBatchRequest<TruncateChunkOp, TruncateChunksReq>(requestCtx,
                                                                          clientId_,
                                                                          nextRequestId_,
                                                                          config_,
                                                                          options,
                                                                          userInfo,
                                                                          batchOps);

    auto response = co_await sendBatchRequest<TruncateChunkOp,
                                              TruncateChunksReq,
                                              TruncateChunksRsp,
                                              &StorageMessenger::truncateChunks>(getStorageMessengerForUpdates(),
                                                                                 requestCtx,
                                                                                 routingInfo,
                                                                                 nodeId,
                                                                                 batchReq,
                                                                                 batchOps);

    co_return bool(response);
  };

  bool parallelProcessing = config_.traffic_control().truncate().process_batches_in_parallel();
  co_await processBatches<TruncateChunkOp>(batches, sendReq, parallelProcessing);

  co_return Void{};
}

CoTryTask<SpaceInfoRsp> StorageClientImpl::querySpaceInfo(NodeId nodeId) {
  ClientRequestContext requestCtx(MethodType::querySpaceInfo,
                                  flat::UserInfo(),
                                  DebugOptions(),
                                  config_,
                                  1 /*numOps*/,
                                  0 /*retryCount*/,
                                  config_.retry().max_wait_time() /*requestTimeout*/);

  std::shared_ptr<hf3fs::client::RoutingInfo const> routingInfo = getCurrentRoutingInfo();

  auto nodeInfo = getNodeInfo(routingInfo, hf3fs::flat::NodeId(nodeId));

  if (!nodeInfo) {
    XLOGF(ERR, "Cannot get node info to communicate with {}", nodeId);
    co_return makeError(StorageClientCode::kRoutingError);
  }

  SpaceInfoReq req;
  co_return co_await callMessengerMethod<SpaceInfoReq, SpaceInfoRsp, &StorageMessenger::querySpaceInfo>(messenger_,
                                                                                                        requestCtx,
                                                                                                        *nodeInfo,
                                                                                                        req);
}

CoTryTask<CreateTargetRsp> StorageClientImpl::createTarget(NodeId nodeId, const CreateTargetReq &req) {
  ClientRequestContext requestCtx(MethodType::createTarget,
                                  flat::UserInfo(),
                                  DebugOptions(),
                                  config_,
                                  1 /*numOps*/,
                                  0 /*retryCount*/,
                                  config_.retry().max_wait_time() /*requestTimeout*/);

  std::shared_ptr<hf3fs::client::RoutingInfo const> routingInfo = getCurrentRoutingInfo();

  auto nodeInfo = getNodeInfo(routingInfo, hf3fs::flat::NodeId(nodeId));

  if (!nodeInfo) {
    XLOGF(ERR, "Cannot get node info to communicate with {}", nodeId);
    co_return makeError(StorageClientCode::kRoutingError);
  }

  co_return co_await callMessengerMethod<CreateTargetReq, CreateTargetRsp, &StorageMessenger::createTarget>(messenger_,
                                                                                                            requestCtx,
                                                                                                            *nodeInfo,
                                                                                                            req);
}

CoTryTask<EcCreateTargetRsp> StorageClientImpl::createEcTarget(NodeId nodeId, const EcCreateTargetReq &req) {
  if (!clientStarted_) co_return makeError(StorageClientCode::kNotInitialized);
  if (req.version != kEcFragmentProtocolVersion || req.settings.targetId == TargetId{}) {
    co_return makeError(StorageClientCode::kInvalidArg, "invalid EC target creation request");
  }
  const DebugOptions debugOptions;
  ClientRequestContext requestCtx(MethodType::createEcTarget,
                                  flat::UserInfo(),
                                  debugOptions,
                                  config_,
                                  1,
                                  0,
                                  config_.retry().max_wait_time());
  auto routingInfo = getCurrentRoutingInfo();
  if (!routingInfo || !routingInfo->raw()) co_return makeError(StorageClientCode::kRoutingError);
  auto nodeInfo = getNodeInfo(routingInfo, flat::NodeId(nodeId));
  CO_RETURN_ON_ERROR(nodeInfo);
  if (nodeInfo->status != flat::NodeStatus::HEARTBEAT_CONNECTED) {
    co_return makeError(StorageClientCode::kNotAvailable, "EC storage node is not heartbeat-connected");
  }

  auto perServerSemaphore = writeConcurrencyLimit_.getPerServerSemaphore(nodeId);
  SemaphoreGuard perServerReq(*perServerSemaphore);
  co_await perServerReq.coWait();
  SemaphoreGuard concurrentReq(writeConcurrencyLimit_.getConcurrencySemaphore());
  co_await concurrentReq.coWait();
  if (requestCtx.isTimeout()) co_return makeError(StorageClientCode::kTimeout, "EC request expired while waiting");

  routingInfo = getCurrentRoutingInfo();
  if (!routingInfo || !routingInfo->raw()) co_return makeError(StorageClientCode::kRoutingError);
  nodeInfo = getNodeInfo(routingInfo, flat::NodeId(nodeId));
  CO_RETURN_ON_ERROR(nodeInfo);
  if (nodeInfo->status != flat::NodeStatus::HEARTBEAT_CONNECTED) {
    co_return makeError(StorageClientCode::kNotAvailable, "EC storage node is not heartbeat-connected");
  }
  requestCtx.logWaitingTime();

  bool dispatched = false;
  auto response = co_await callMessengerMethod<EcCreateTargetReq, EcCreateTargetRsp, &StorageMessenger::createEcTarget>(
      getStorageMessengerForUpdates(),
      requestCtx,
      *nodeInfo,
      req,
      0,
      &dispatched,
      true);
  if (!response) {
    if (!dispatched || response.error().code() == StorageCode::kChunkAlreadyExists) {
      co_return makeError(response.error());
    }
    co_return makeError(ecSealOutcomeUnknown(response.error()));
  }
  if (response->version != kEcFragmentProtocolVersion || response->targetId != req.settings.targetId) {
    co_return makeError(ecSealOutcomeUnknown(
        Status(StorageClientCode::kProtocolMismatch, "EC target creation returned an inconsistent receipt")));
  }
  co_return std::move(*response);
}

namespace {
template <typename WireReq>
decltype(auto) ecRequest(WireReq &wire) {
  if constexpr (requires { wire.request; }) {
    return (wire.request);
  } else {
    return (wire);
  }
}
}  // namespace

// V1 has no deadline on the wire. Charge queueing and the single activation
// wait to the original local timer. Only a correlated application refusal
// sets delay, never an outer transport status or an uncertain durable outcome.
struct EcFragmentAttempt {
  // The joined authorizedFragment coroutine owns this value across both attempts.
  const EcRequestControl &control;
  std::optional<std::chrono::milliseconds> delay{};
  bool mutationDispatched = false;

  // Limit each queue wait separately. Never cancel a dispatched legacy
  // mutation on the assumption that it did not reach the storage engine.
  static CoTryTask<Void> acquire(SemaphoreGuard &permit, const EcFragmentAttempt *attempt) {
    if (!attempt) {
      co_await permit.coWait();
      co_return Void{};
    }
    const auto left = ecTimeLeft(attempt->control);
    if (left <= std::chrono::steady_clock::duration::zero()) co_return makeError(StorageClientCode::kTimeout);
    if (permit.tryWait()) co_return Void{};
    try {
      co_await folly::coro::timeout(permit.coWait(), std::chrono::ceil<std::chrono::microseconds>(left));
      co_return Void{};
    } catch (const folly::FutureTimeout &) {
      co_return makeError(StorageClientCode::kTimeout);
    } catch (const OperationCancelled &) {
      co_return makeError(ecTimeLeft(attempt->control) <= std::chrono::steady_clock::duration::zero()
                              ? StorageClientCode::kTimeout
                              : StorageClientCode::kRequestCanceled);
    }
  }

  // The reply won the network waiter, but this coroutine can resume much
  // later. Preserve correlated application failures as returned. Only an
  // otherwise successful authorized mutation needs this final budget check.
  Result<Void> checkMutationReceipt() const {
    if (ecTimeLeft(control) <= std::chrono::steady_clock::duration::zero())
      return makeError(ecSealOutcomeUnknown(Status(StorageClientCode::kTimeout, "V1 receipt exceeded its local deadline")));
    if (control.cancellation.isCancellationRequested())
      return makeError(ecSealOutcomeUnknown(Status(StorageClientCode::kRequestCanceled)));
    return Void{};
  }

  Result<Void> beforeDispatch(ClientRequestContext &ctx) const {
    const auto left = ecTimeLeft(control);
    if (left <= std::chrono::steady_clock::duration::zero()) return makeError(StorageClientCode::kTimeout);
    ctx.requestTimeout = Duration(left);
    ctx.ecControl = &control;
    return Void{};
  }

  template <class T>
  Result<Void> checkReply(const Result<T> &reply) {
    if (reply) return Void{};
    // Only reached after correlation with this request. In particular a
    // not-yet-active refusal resolves that dispatch before a possible retry.
    mutationDispatched = false;
    delay = ecGrantDelay(reply.error());
    if (delay) return makeError(StatusCode::kAuthenticationFail, "EC fragment grant is not yet active");
    return makeError(reply.error());
  }
};

namespace {
Semaphore &fragmentActivationWaiters() {
  // A pending legacy create borrows a full fragment, at most 1 MiB.
  static Semaphore waiters{2, 2};
  return waiters;
}

template <class Output, class Submit>
CoTryTask<Output> authorizedFragment(EcRequestControl control, uint16_t version, Submit submit) {
  EcFragmentAttempt attempt{control};
  try {
    auto first = co_await submit(attempt);
    if (!attempt.delay || version != kEcGrantVersion) co_return first;
    {
      SemaphoreGuard waiting(fragmentActivationWaiters());
      if (!waiting.tryWait()) co_return first;
      CO_RETURN_ON_ERROR(co_await waitOneGrantTick(control, *attempt.delay));
    }
    attempt.delay.reset();
    co_return co_await submit(attempt);
  } catch (const OperationCancelled &) {
    if (attempt.mutationDispatched) co_return makeError(StorageCode::kEcSealOutcomeUnknown);
    co_return makeError(ecTimeLeft(control) <= std::chrono::steady_clock::duration::zero()
                            ? StorageClientCode::kTimeout
                            : StorageClientCode::kRequestCanceled);
  } catch (const std::bad_alloc &) {
    co_return makeError(attempt.mutationDispatched ? StorageCode::kEcSealOutcomeUnknown : StatusCode::kNotEnoughMemory);
  } catch (...) {
    co_return makeError(attempt.mutationDispatched ? StorageCode::kEcSealOutcomeUnknown : StatusCode::kIOError);
  }
}
}  // namespace

template <typename WireReq>
CoTryTask<EcFragmentReceipt> StorageClientImpl::createEcFragmentImpl(const WireReq &wire, EcFragmentAttempt *attempt) {
  const auto &req = ecRequest(wire);
  constexpr bool authorized = std::is_same_v<WireReq, EcAuthorizedCreateReq>;
  if (!clientStarted_) co_return makeError(StorageClientCode::kNotInitialized);
  CO_RETURN_ON_ERROR(req.validate());
  const auto checksum = ChecksumInfo::create(ChecksumType::CRC32C,
                                             reinterpret_cast<const uint8_t *>(req.payload.data.data()),
                                             req.payload.data.size());
  if (checksum != req.checksum) {
    co_return makeError(StorageClientCode::kChecksumMismatch, "EC creation payload differs from its checksum");
  }
  const DebugOptions debugOptions;
  ClientRequestContext requestCtx(authorized ? MethodType::authorizedCreateEcFragment : MethodType::createEcFragment,
                                  req.userInfo,
                                  debugOptions,
                                  config_,
                                  1,
                                  0,
                                  config_.retry().max_wait_time());
  auto nodeInfo = getEcNodeInfo(getCurrentRoutingInfo(), req.vChainId, req.targetId);
  CO_RETURN_ON_ERROR(nodeInfo);
  const auto nodeId = nodeInfo->app.nodeId;
  auto perServerSemaphore = writeConcurrencyLimit_.getPerServerSemaphore(nodeId);
  SemaphoreGuard perServerReq(*perServerSemaphore);
  CO_RETURN_ON_ERROR(co_await EcFragmentAttempt::acquire(perServerReq, attempt));
  SemaphoreGuard concurrentReq(writeConcurrencyLimit_.getConcurrencySemaphore());
  CO_RETURN_ON_ERROR(co_await EcFragmentAttempt::acquire(concurrentReq, attempt));
  if (requestCtx.isTimeout()) co_return makeError(StorageClientCode::kTimeout, "EC request expired while waiting");

  nodeInfo = getEcNodeInfo(getCurrentRoutingInfo(), req.vChainId, req.targetId);
  CO_RETURN_ON_ERROR(nodeInfo);
  if (nodeInfo->app.nodeId != nodeId) {
    co_return makeError(StorageClientCode::kRoutingVersionMismatch, "EC target owner changed while waiting");
  }
  // Copy the bounded payload only after admission. operationId remains the
  // caller's persisted value; the transport correlation tag belongs to this call.
  WireReq wireRequest = wire;
  auto &request = ecRequest(wireRequest);
  request.tag = MessageTag(clientId_, RequestId(nextRequestId_.fetch_add(1)));
  requestCtx.logWaitingTime();
  bool legacyDispatched = false;
  auto &dispatched = attempt ? attempt->mutationDispatched : legacyDispatched;
  constexpr auto method = [] {
    if constexpr (authorized)
      return &StorageMessenger::authorizedCreateEcFragment;
    else
      return &StorageMessenger::createEcFragment;
  }();
  if (attempt) CO_RETURN_ON_ERROR(attempt->beforeDispatch(requestCtx));
  auto response = co_await callMessengerMethod<WireReq, EcCreateRsp, method>(getStorageMessengerForUpdates(),
                                                                             requestCtx,
                                                                             *nodeInfo,
                                                                             wireRequest,
                                                                             0,
                                                                             &dispatched,
                                                                             true);
  if (!response) {
    if (!dispatched || response.error().code() == StorageCode::kChunkAlreadyExists) {
      co_return makeError(response.error());
    }
    co_return makeError(ecSealOutcomeUnknown(response.error()));
  }
  if (!matchesEcMessageTag(response->tag, request.tag)) {
    co_return makeError(ecSealOutcomeUnknown(
        Status(StorageClientCode::kProtocolMismatch, "EC creation response tag differs from the request")));
  }
  // A correlated application error is authoritative. In particular, existence
  // is not proof that this operation sealed the requested bytes.
  if (attempt) {
    CO_RETURN_ON_ERROR(attempt->checkReply(response->result));
  } else {
    CO_RETURN_ON_ERROR(response->result);
  }
  auto validReceipt = validateEcReceipt(*response->result,
                                        request.identity,
                                        request.vChainId,
                                        request.targetId,
                                        request.operationId,
                                        static_cast<uint32_t>(request.payload.data.size()),
                                        request.checksum);
  if (!validReceipt) co_return makeError(ecSealOutcomeUnknown(validReceipt.error()));
  if (attempt) CO_RETURN_ON_ERROR(attempt->checkMutationReceipt());
  co_return std::move(*response->result);
}

template <typename WireReq>
CoTryTask<EcReadResult> StorageClientImpl::readEcFragmentImpl(const WireReq &wire,
                                                              const EcRequestControl *control,
                                                              EcFragmentAttempt *attempt) {
  const auto &req = ecRequest(wire);
  constexpr bool authorized = std::is_same_v<WireReq, EcAuthorizedReadReq>;
  if (!clientStarted_) co_return makeError(StorageClientCode::kNotInitialized);
  CO_RETURN_ON_ERROR(req.validate());
  // A legacy authorized attempt also has a local deadline. Its transport
  // selection stays automatic unless the caller supplies an explicit policy.
  const auto checkControl = [budget = attempt ? &attempt->control : control]() -> Result<Void> {
    if (!budget) return Void{};
    if (ecTimeLeft(*budget) <= std::chrono::steady_clock::duration::zero()) return makeError(StorageClientCode::kTimeout);
    if (budget->cancellation.isCancellationRequested()) return makeError(StorageClientCode::kRequestCanceled);
    return Void{};
  };
  CO_RETURN_ON_ERROR(checkControl());
  const DebugOptions debugOptions;
  ClientRequestContext requestCtx(
      authorized ? MethodType::authorizedReadEcFragment : MethodType::readEcFragment,
      req.userInfo,
      debugOptions,
      config_,
      1,
      0,
      control ? Duration(control->deadline - std::chrono::steady_clock::now()) : config_.retry().max_wait_time());
  auto nodeInfo = getEcNodeInfo(getCurrentRoutingInfo(), req.vChainId, req.targetId);
  CO_RETURN_ON_ERROR(nodeInfo);
  const auto nodeId = nodeInfo->app.nodeId;
  auto perServerSemaphore = readConcurrencyLimit_.getPerServerSemaphore(nodeId);
  SemaphoreGuard perServerReq(*perServerSemaphore);
  CO_RETURN_ON_ERROR(co_await EcFragmentAttempt::acquire(perServerReq, attempt));
  CO_RETURN_ON_ERROR(checkControl());
  SemaphoreGuard concurrentReq(readConcurrencyLimit_.getConcurrencySemaphore());
  CO_RETURN_ON_ERROR(co_await EcFragmentAttempt::acquire(concurrentReq, attempt));
  CO_RETURN_ON_ERROR(checkControl());
  if (requestCtx.isTimeout()) co_return makeError(StorageClientCode::kTimeout, "EC request expired while waiting");

  nodeInfo = getEcNodeInfo(getCurrentRoutingInfo(), req.vChainId, req.targetId);
  CO_RETURN_ON_ERROR(nodeInfo);
  if (nodeInfo->app.nodeId != nodeId) {
    co_return makeError(StorageClientCode::kRoutingVersionMismatch, "EC target owner changed while waiting");
  }
  WireReq wireRequest = wire;
  auto &request = ecRequest(wireRequest);
  request.tag = MessageTag(clientId_, RequestId(nextRequestId_.fetch_add(1)));
  requestCtx.logWaitingTime();
  constexpr auto method = [] {
    if constexpr (authorized)
      return &StorageMessenger::authorizedReadEcFragment;
    else
      return &StorageMessenger::readEcFragment;
  }();
  if (attempt) {
    CO_RETURN_ON_ERROR(attempt->beforeDispatch(requestCtx));
  } else if (control) {
    CO_RETURN_ON_ERROR(checkControl());
    requestCtx.requestTimeout = Duration(ecTimeLeft(*control));
    requestCtx.ecControl = control;
  }
  auto response = co_await callMessengerMethod<WireReq, EcReadRsp, method>(
      messenger_, requestCtx, *nodeInfo, wireRequest, 1, nullptr, true,
      control && control->transport == EcTransportPolicy::TcpOnly,
      nullptr,
      control && control->transport == EcTransportPolicy::RdmaOnly);
  // A native RPC timer can finish before the outer coroutine deadline.
  // Controlled reads expose one timeout code while preserving the cause.
  if (control && !response && response.error().code() == RPCCode::kTimeout)
    co_return makeError(response.error().convert(StorageClientCode::kTimeout));
  CO_RETURN_ON_ERROR(response);
  if (!matchesEcMessageTag(response->tag, request.tag)) {
    co_return makeError(StorageClientCode::kProtocolMismatch, "EC read response tag differs from the request");
  }
  if (attempt) {
    CO_RETURN_ON_ERROR(attempt->checkReply(response->result));
  } else {
    CO_RETURN_ON_ERROR(response->result);
  }
  auto &result = *response->result;
  CO_RETURN_ON_ERROR(validateEcReceipt(result.receipt,
                                       request.identity,
                                       request.vChainId,
                                       request.targetId,
                                       request.operationId,
                                       request.expectedLength,
                                       request.checksum));
  if (result.payload.data.size() != request.expectedLength) {
    co_return makeError(StorageClientCode::kProtocolMismatch, "EC read payload length differs from the request");
  }
  const auto checksum = ChecksumInfo::create(ChecksumType::CRC32C,
                                             reinterpret_cast<const uint8_t *>(result.payload.data.data()),
                                             result.payload.data.size());
  if (checksum != request.checksum) {
    co_return makeError(StorageClientCode::kChecksumMismatch, "EC read payload checksum verification failed");
  }
  CO_RETURN_ON_ERROR(checkControl());
  co_return std::move(result);
}

template <typename WireReq>
CoTryTask<EcFragmentReceipt> StorageClientImpl::reconcileEcFragmentImpl(const WireReq &wire, EcFragmentAttempt *attempt) {
  const auto &req = ecRequest(wire);
  constexpr bool authorized = std::is_same_v<WireReq, EcAuthorizedReconcileReq>;
  if (!clientStarted_) co_return makeError(StorageClientCode::kNotInitialized);
  CO_RETURN_ON_ERROR(req.validate());
  const DebugOptions debugOptions;
  ClientRequestContext requestCtx(
      authorized ? MethodType::authorizedReconcileEcFragment : MethodType::reconcileEcFragment,
      req.userInfo,
      debugOptions,
      config_,
      1,
      0,
      config_.retry().max_wait_time());
  auto nodeInfo = getEcNodeInfo(getCurrentRoutingInfo(), req.vChainId, req.targetId);
  CO_RETURN_ON_ERROR(nodeInfo);
  const auto nodeId = nodeInfo->app.nodeId;
  // Reconciliation performs disk durability barriers and shares the write
  // admission limits, even when the target's contents are read-only.
  auto perServerSemaphore = writeConcurrencyLimit_.getPerServerSemaphore(nodeId);
  SemaphoreGuard perServerReq(*perServerSemaphore);
  CO_RETURN_ON_ERROR(co_await EcFragmentAttempt::acquire(perServerReq, attempt));
  SemaphoreGuard concurrentReq(writeConcurrencyLimit_.getConcurrencySemaphore());
  CO_RETURN_ON_ERROR(co_await EcFragmentAttempt::acquire(concurrentReq, attempt));
  if (requestCtx.isTimeout()) co_return makeError(StorageClientCode::kTimeout, "EC request expired while waiting");

  nodeInfo = getEcNodeInfo(getCurrentRoutingInfo(), req.vChainId, req.targetId);
  CO_RETURN_ON_ERROR(nodeInfo);
  if (nodeInfo->app.nodeId != nodeId) {
    co_return makeError(StorageClientCode::kRoutingVersionMismatch, "EC target owner changed while waiting");
  }
  WireReq wireRequest = wire;
  auto &request = ecRequest(wireRequest);
  request.tag = MessageTag(clientId_, RequestId(nextRequestId_.fetch_add(1)));
  requestCtx.logWaitingTime();
  bool legacyDispatched = false;
  auto &dispatched = attempt ? attempt->mutationDispatched : legacyDispatched;
  constexpr auto method = [] {
    if constexpr (authorized)
      return &StorageMessenger::authorizedReconcileEcFragment;
    else
      return &StorageMessenger::reconcileEcFragment;
  }();
  if (attempt) CO_RETURN_ON_ERROR(attempt->beforeDispatch(requestCtx));
  auto response = co_await callMessengerMethod<WireReq, EcReconcileRsp, method>(getStorageMessengerForUpdates(),
                                                                                requestCtx,
                                                                                *nodeInfo,
                                                                                wireRequest,
                                                                                0,
                                                                                &dispatched,
                                                                                true);
  if (!response) {
    if (!dispatched || response.error().code() == StorageCode::kChunkAlreadyExists) {
      co_return makeError(response.error());
    }
    co_return makeError(ecSealOutcomeUnknown(response.error()));
  }
  if (!matchesEcMessageTag(response->tag, request.tag)) {
    co_return makeError(ecSealOutcomeUnknown(
        Status(StorageClientCode::kProtocolMismatch, "EC reconciliation response tag differs from the request")));
  }
  if (attempt) {
    CO_RETURN_ON_ERROR(attempt->checkReply(response->result));
  } else {
    CO_RETURN_ON_ERROR(response->result);
  }
  auto validReceipt = validateEcReceipt(*response->result,
                                        request.identity,
                                        request.vChainId,
                                        request.targetId,
                                        request.operationId,
                                        request.expectedLength,
                                        request.checksum);
  if (!validReceipt) co_return makeError(ecSealOutcomeUnknown(validReceipt.error()));
  if (attempt) CO_RETURN_ON_ERROR(attempt->checkMutationReceipt());
  co_return std::move(*response->result);
}

CoTryTask<EcFragmentReceipt> StorageClientImpl::createEcFragment(const EcCreateReq &req) {
  return createEcFragmentImpl(req);
}
CoTryTask<EcReadResult> StorageClientImpl::readEcFragment(const EcReadReq &req) { return readEcFragmentImpl(req); }
CoTryTask<EcFragmentReceipt> StorageClientImpl::reconcileEcFragment(const EcReconcileReq &req) {
  return reconcileEcFragmentImpl(req);
}
CoTryTask<EcFragmentReceipt> StorageClientImpl::authorizedCreateEcFragment(const EcAuthorizedCreateReq &req) {
  const EcRequestControl control{scopeControlDeadline(std::chrono::steady_clock::time_point::max()), {}};
  return authorizedFragment<EcFragmentReceipt>(control, req.grant.claims.version, [this, &req](EcFragmentAttempt &attempt) {
    return createEcFragmentImpl(req, &attempt);
  });
}
CoTryTask<EcReadResult> StorageClientImpl::authorizedReadEcFragment(const EcAuthorizedReadReq &req) {
  const EcRequestControl control{scopeControlDeadline(std::chrono::steady_clock::time_point::max()), {}};
  return authorizedFragment<EcReadResult>(control, req.grant.claims.version, [this, &req](EcFragmentAttempt &attempt) {
    return readEcFragmentImpl(req, nullptr, &attempt);
  });
}
CoTryTask<EcReadResult> StorageClientImpl::authorizedReadEcFragmentControlled(EcAuthorizedReadReq req,
                                                                              EcRequestControl control) {
  const auto now = std::chrono::steady_clock::now();
  if (control.deadline <= now) co_return makeError(StorageClientCode::kTimeout);
  if (control.cancellation.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
  if (control.deadline - now > std::chrono::hours(1)) {
    co_return makeError(StatusCode::kInvalidArg, "controlled EC read deadline exceeds one hour");
  }
  if (!isExplicitEcTransportPolicy(control.transport)) {
    co_return makeError(StatusCode::kNotImplemented, "controlled EC reads require an explicit TCP-only or RDMA-only policy");
  }
  try {
    auto submit = [this, &req, &control](EcFragmentAttempt &attempt) {
      return readEcFragmentImpl(req, &control, &attempt);
    };
    // Folly timeout waits for its child to finish after requesting cancellation.
    // Queue semaphore waits observe that token; an already sent ClientContext
    // keeps its borrowed Waiter::Item alive until the native timeout/response.
    co_return co_await folly::coro::co_withCancellation(
        control.cancellation,
        folly::coro::timeout(authorizedFragment<EcReadResult>(control, req.grant.claims.version, submit),
                             std::chrono::ceil<std::chrono::microseconds>(control.deadline - now)));
  } catch (const folly::FutureTimeout &) {
    co_return makeError(StorageClientCode::kTimeout);
  } catch (const OperationCancelled &) {
    co_return makeError(std::chrono::steady_clock::now() >= control.deadline ? StorageClientCode::kTimeout
                                                                             : StorageClientCode::kRequestCanceled);
  }
}
CoTryTask<EcFragmentReceipt> StorageClientImpl::authorizedReconcileEcFragment(const EcAuthorizedReconcileReq &req) {
  const EcRequestControl control{scopeControlDeadline(std::chrono::steady_clock::time_point::max()), {}};
  return authorizedFragment<EcFragmentReceipt>(control, req.grant.claims.version, [this, &req](EcFragmentAttempt &attempt) {
    return reconcileEcFragmentImpl(req, &attempt);
  });
}

template <typename WireReq, typename Response, auto Method>
CoTryTask<Response> StorageClientImpl::stageRequestV2(const WireReq &wire,
                                                      MethodType methodType,
                                                      bool durable,
                                                      const EcRequestControl &control,
                                                      EcStageAttempt &attempt) {
  attempt = {};
  if (!clientStarted_) co_return makeError(StorageClientCode::kNotInitialized);
  const auto &req = wire.request;
  const auto &claims = [&]() -> const auto & {
    if constexpr (std::is_same_v<WireReq, EcReadBlockBoundV2Req>) return wire.grant.challenge.claims;
    else return wire.grant.claims;
  }();
  CO_RETURN_ON_ERROR(req.identity.validate());
  CO_RETURN_ON_ERROR(validateEcIntegrity(req.identity, req.integrity));
  if (req.version != kEcGrantVersionV2 || req.operationId.is_nil() || req.vChainId.chainId == ChainId{} ||
      req.targetId == TargetId{} || claims.engineUuid.is_nil() || claims.targetIncarnation.is_nil()) {
    co_return makeError(StatusCode::kInvalidArg, "invalid V2 request or capability shape");
  }
  if constexpr (std::is_same_v<WireReq, EcReadBlockBoundV2Req>) {
    CO_RETURN_ON_ERROR(validateEcReadReceiverChallengeBinding(wire.grant.challenge, claims));
    CO_RETURN_ON_ERROR(validateEcReadPinRequest(claims, req, wire.blockIndex));
  } else {
    // Preserve legacy SDK shape checks. A new grant has a receiver-owned
    // window; its absolute boot values are never compared to this client's clock.
    if (claims.version != kEcGrantVersionV2 && !ecValidDataGrantTime(claims))
      co_return makeError(StatusCode::kInvalidArg);
    if (claims.version != kEcGrantVersionV2 && control.workerWindow)
      co_return makeError(StatusCode::kInvalidArg, "receiver data grants cannot use a legacy worker window");
  }
  if constexpr (std::is_same_v<WireReq, EcAppendStageV2Req>) {
    CO_RETURN_ON_ERROR(verifyEcIntegrityBlock(req.identity, req.integrity, wire.blockIndex, wire.payload.data));
  }
  if constexpr (std::is_same_v<WireReq, EcReadBlockV2Req>) {
    if (wire.blockIndex >= req.integrity.blockCount) co_return makeError(StatusCode::kInvalidArg);
  }
  if constexpr (std::is_same_v<WireReq, EcReadbackV2Req>) {
    CO_RETURN_ON_ERROR(validateEcReadbackRequestV2(wire));
  }
  const auto checkControl = [&control]() -> Result<Void> {
    if (ecTimeLeft(control) <= std::chrono::steady_clock::duration::zero()) return makeError(StorageClientCode::kTimeout);
    if (control.cancellation.isCancellationRequested()) return makeError(StorageClientCode::kRequestCanceled);
    return Void{};
  };
  CO_RETURN_ON_ERROR(checkControl());
  const DebugOptions debug;
  ClientRequestContext context(methodType, req.userInfo, debug, config_, 1, 0, Duration(ecTimeLeft(control)));
  context.ecControl = &control;
  auto node = getEcNodeInfo(getCurrentRoutingInfo(), req.vChainId, req.targetId);
  CO_RETURN_ON_ERROR(node);
  const auto nodeId = node->app.nodeId;
  if (nodeId != claims.nodeId) {
    co_return makeError(StorageClientCode::kRoutingVersionMismatch, "V2 capability belongs to another storage node");
  }
  auto &limiter = durable ? writeConcurrencyLimit_ : readConcurrencyLimit_;
  auto serverSemaphore = limiter.getPerServerSemaphore(nodeId);
  auto *observation = control.observation;
  const auto observedMethod = observation ? observedEcMethod(methodType) : EcRpcMethod::Count;
  EcRpcObservation::LimiterScope perServerMetric(observation, observedMethod, EcRpcLimiter::PerServer);
  SemaphoreGuard perServer(*serverSemaphore);
  co_await perServer.coWait();
  perServerMetric.acquired();
  CO_RETURN_ON_ERROR(checkControl());
  EcRpcObservation::LimiterScope globalMetric(observation, observedMethod, EcRpcLimiter::Global);
  SemaphoreGuard global(limiter.getConcurrencySemaphore());
  co_await global.coWait();
  globalMetric.acquired();
  CO_RETURN_ON_ERROR(checkControl());
  if (context.isTimeout()) co_return makeError(StorageClientCode::kTimeout);
  node = getEcNodeInfo(getCurrentRoutingInfo(), req.vChainId, req.targetId);
  CO_RETURN_ON_ERROR(node);
  if (node->app.nodeId != nodeId) co_return makeError(StorageClientCode::kRoutingVersionMismatch);
  WireReq request = wire;
  request.request.tag = MessageTag(clientId_, RequestId(nextRequestId_.fetch_add(1)));
  context.logWaitingTime();
  CO_RETURN_ON_ERROR(checkControl());
  auto *dispatched = &attempt.dispatched;
  auto response = co_await callMessengerMethod<WireReq, Response, Method>(
      durable ? getStorageMessengerForUpdates() : messenger_, context, *node, request, 0, dispatched, true,
      control.transport == EcTransportPolicy::TcpOnly,
      observation,
      control.transport == EcTransportPolicy::RdmaOnly);
  if (!response) {
    if (durable && *dispatched) co_return makeError(ecSealOutcomeUnknown(response.error()));
    // Native Waiter timeout and the outer coroutine timer have the same
    // controlled-read contract. A dispatched durable mutation above remains
    // OutcomeUnknown: timeout cannot prove that the server did not commit.
    if (response.error().code() == RPCCode::kTimeout)
      co_return makeError(response.error().convert(StorageClientCode::kTimeout));
    co_return makeError(response.error());
  }
  if (!matchesEcMessageTag(response->tag, request.request.tag)) {
    Status error(StorageClientCode::kProtocolMismatch, "V2 response tag differs from this call");
    co_return makeError(durable ? ecSealOutcomeUnknown(error) : error);
  }
  if constexpr (!std::is_same_v<WireReq, EcReadBlockBoundV2Req>) {
    if (claims.version == kEcGrantVersionV2 && !response->result &&
        response->result.error().code() == StorageCode::kEcGrantAwaitingActivation) {
      // Only a matching application reply proves that this attempt never entered
      // admission. A lost reply or transport timeout retains its original status.
      *dispatched = false;
      attempt.activationDelay = ecGrantDelay(response->result.error());
      co_return makeError(StatusCode::kAuthenticationFail, "V2 grant is not yet active");
    }
  }
  CO_RETURN_ON_ERROR(response->result);
  auto valid = [&]() -> Result<Void> {
    if constexpr (std::is_same_v<WireReq, EcReadBlockBoundV2Req>) {
      return validateEcReceiverReadBlock(*response->result, request.request, request.blockIndex, claims);
    } else if constexpr (std::is_same_v<Response, EcReadBlockV2Rsp>) {
      return validateEcReadBlockV2(*response->result, request);
    } else if constexpr (std::is_same_v<Response, EcReadbackV2Rsp>) {
      return validateEcReadbackV2(*response->result, request);
    } else if constexpr (std::is_same_v<Response, EcStageV2Rsp>) {
      return validateEcStageStateV2(*response->result, request.request, request.grant.claims);
    } else {
      return validateEcReceiptV2(*response->result, request.request, request.grant.claims);
    }
  }();
  if (!valid) co_return makeError(durable ? ecSealOutcomeUnknown(valid.error()) : valid.error());
  auto postcheck = checkControl();
  if (!postcheck)
    co_return makeError(durable && *dispatched ? ecSealOutcomeUnknown(postcheck.error()) : postcheck.error());
  co_return std::move(*response);
}

template <typename WireReq, typename Response, auto Method>
CoTryTask<Response> StorageClientImpl::boundedStageRequestV2(const WireReq &request,
                                                              MethodType method,
                                                              bool durable,
                                                              std::optional<EcRequestControl> supplied) {
  // Both APIs join the request. Only the legacy API uses automatic transport
  // selection. Its configured budget covers queueing and both attempts.
  const auto control = supplied ? *supplied
                                : EcRequestControl{scopeControlDeadline(std::chrono::steady_clock::time_point::max()),
                                                   {},
                                                   EcTransportPolicy::Automatic};
  CO_RETURN_ON_ERROR(checkEcWorkerReceiver(request, control));
  const auto now = std::chrono::steady_clock::now();
  if (control.deadline <= now) co_return makeError(StorageClientCode::kTimeout);
  if (control.cancellation.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
  if (control.deadline - now > std::chrono::hours(1)) co_return makeError(StatusCode::kInvalidArg);
  if (supplied && !isExplicitEcTransportPolicy(control.transport)) {
    co_return makeError(StatusCode::kNotImplemented, "controlled V2 data calls require an explicit TCP-only or RDMA-only policy");
  }
  const auto budget = ecTimeLeft(control);
  if (budget <= budget.zero()) co_return makeError(StorageClientCode::kTimeout);
  EcStageAttempt attempt;
  const auto interrupted = [&](status_code_t code) -> Status {
    Status status(code);
    return durable && attempt.dispatched ? ecSealOutcomeUnknown(status) : status;
  };
  const auto execute = [&]() -> CoTryTask<Response> {
    auto first = co_await stageRequestV2<WireReq, Response, Method>(request, method, durable, control, attempt);
    if (!attempt.activationDelay) co_return first;
    if (control.cancellation.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
    const auto tick = *attempt.activationDelay;
    if (ecTimeLeft(control) <= tick) co_return makeError(StorageClientCode::kTimeout);
    // Per-server and global request permits were released when the first call
    // finished. The second attempt uses the same signed operation and deadline.
    {
      SemaphoreGuard waiting(grantActivationWaiters());
      if (!waiting.tryWait()) co_return first;
      co_await folly::coro::sleep(tick);
    }
    co_return co_await stageRequestV2<WireReq, Response, Method>(request, method, durable, control, attempt);
  };
  try {
    // Folly timeout requests cancellation and then awaits its child. Once the
    // native ClientContext has dispatched, its non-cancellable Waiter keeps the
    // owned request alive until an actual reply or finite network timer.
    co_return co_await folly::coro::co_withCancellation(
        control.cancellation,
        folly::coro::timeout(execute(), std::chrono::ceil<std::chrono::microseconds>(budget)));
  } catch (const folly::FutureTimeout &) {
    co_return makeError(interrupted(StorageClientCode::kTimeout));
  } catch (const OperationCancelled &) {
    co_return makeError(interrupted(ecTimeLeft(control) <= budget.zero()
                                        ? StorageClientCode::kTimeout
                                        : StorageClientCode::kRequestCanceled));
  } catch (const std::bad_alloc &) {
    co_return makeError(durable && attempt.dispatched ? StorageCode::kEcSealOutcomeUnknown : StatusCode::kNotEnoughMemory);
  } catch (...) {
    co_return makeError(durable && attempt.dispatched ? StorageCode::kEcSealOutcomeUnknown : StatusCode::kIOError);
  }
}

CoTryTask<EcReadbackResultV2> StorageClientImpl::readbackEcReplacementV2Controlled(EcReadbackV2Req request,
                                                                                  EcRequestControl control) {
  auto response = co_await boundedStageRequestV2<EcReadbackV2Req,
                                                    EcReadbackV2Rsp,
                                                    &StorageMessenger::readbackEcReplacementV2>(
      request, MethodType::readbackEcReplacementV2, false, control);
  CO_RETURN_ON_ERROR(response);
  co_return std::move(*response->result);
}

CoTryTask<EcReadBlockResultV2> StorageClientImpl::readEcBlockV2Controlled(EcReadBlockV2Req request,
                                                                          EcRequestControl control) {
  auto response =
      co_await boundedStageRequestV2<EcReadBlockV2Req, EcReadBlockV2Rsp, &StorageMessenger::readEcBlockV2>(
          request,
          MethodType::readEcBlockV2,
          false,
          control);
  CO_RETURN_ON_ERROR(response);
  co_return std::move(*response->result);
}
CoTryTask<EcReadBlockResultV2> StorageClientImpl::readEcBlockBoundV2Controlled(EcReadBlockBoundV2Req request,
                                                                             EcRequestControl control) {
  auto response = co_await boundedStageRequestV2<EcReadBlockBoundV2Req, EcReadBlockV2Rsp,
      &StorageMessenger::readEcBlockBoundV2>(request, MethodType::readEcBlockBoundV2, false, control);
  CO_RETURN_ON_ERROR(response);
  co_return std::move(*response->result);
}
CoTryTask<EcReadReceiverChallenge> StorageClientImpl::challengeEcReadPinControlled(EcReadPinChallengeReq request,
                                                                                  EcRequestControl control) {
  if (std::chrono::steady_clock::now() >= control.deadline) co_return makeError(StorageClientCode::kTimeout);
  if (control.cancellation.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
  if (!isExplicitEcTransportPolicy(control.transport))
    co_return makeError(StatusCode::kNotImplemented, "receiver reads require an explicit TCP-only or RDMA-only policy");
  if (!clientStarted_) co_return makeError(StorageClientCode::kNotInitialized);
  CO_RETURN_ON_ERROR(validateEcReadPinBinding(request.binding));
  if (request.vChainId.chainId != request.binding.chainId ||
      !request.requestedLifetimeMicros || request.requestedLifetimeMicros > kEcReceiverReadMaxLifetimeMicros)
    co_return makeError(StatusCode::kInvalidArg, "invalid receiver read challenge request");
  const auto check = [&]() -> Result<Void> {
    if (std::chrono::steady_clock::now() >= control.deadline) return makeError(StorageClientCode::kTimeout);
    if (control.cancellation.isCancellationRequested()) return makeError(StorageClientCode::kRequestCanceled);
    return Void{};
  };
  CO_RETURN_ON_ERROR(check());
  const auto remaining = ecTimeLeft(control);
  if (remaining > std::chrono::hours(1)) co_return makeError(StatusCode::kInvalidArg);
  const auto execute = [&]() -> CoTryTask<EcReadReceiverChallenge> {
    const auto &binding = request.binding;
    auto node = getEcNodeInfo(getCurrentRoutingInfo(), request.vChainId, binding.targetId);
    CO_RETURN_ON_ERROR(node);
    if (node->app.nodeId != binding.nodeId) co_return makeError(StorageClientCode::kRoutingVersionMismatch);
    auto semaphore = readConcurrencyLimit_.getPerServerSemaphore(binding.nodeId);
    SemaphoreGuard perServer(*semaphore);
    co_await perServer.coWait();
    CO_RETURN_ON_ERROR(check());
    SemaphoreGuard global(readConcurrencyLimit_.getConcurrencySemaphore());
    co_await global.coWait();
    CO_RETURN_ON_ERROR(check());
    node = getEcNodeInfo(getCurrentRoutingInfo(), request.vChainId, binding.targetId);
    CO_RETURN_ON_ERROR(node);
    if (node->app.nodeId != binding.nodeId) co_return makeError(StorageClientCode::kRoutingVersionMismatch);
    const DebugOptions debug;
    ClientRequestContext context(MethodType::challengeEcReadPin, flat::UserInfo(), debug,
                                 config_, 1, 0, Duration(ecTimeLeft(control)));
    context.ecControl = &control;
    request.tag = MessageTag(clientId_, RequestId(nextRequestId_.fetch_add(1)));
    CO_RETURN_ON_ERROR(check());
    auto response = co_await callMessengerMethod<EcReadPinChallengeReq, EcReadPinChallengeRsp,
        &StorageMessenger::challengeEcReadPin>(messenger_, context, *node, request, 0, nullptr, true,
            control.transport == EcTransportPolicy::TcpOnly, nullptr,
            control.transport == EcTransportPolicy::RdmaOnly);
    if (!response) {
      if (response.error().code() == RPCCode::kTimeout)
        co_return makeError(response.error().convert(StorageClientCode::kTimeout));
      co_return makeError(response.error());
    }
    if (!matchesEcMessageTag(response->tag, request.tag))
      co_return makeError(StorageClientCode::kProtocolMismatch, "receiver challenge response tag mismatch");
    CO_RETURN_ON_ERROR(response->result);
    CO_RETURN_ON_ERROR(validateEcReadReceiverChallengeBinding(*response->result, binding,
                                                              request.requestedLifetimeMicros));
    CO_RETURN_ON_ERROR(check());
    co_return std::move(*response->result);
  };
  try {
    // A sent native Waiter is still joined; cancellation never destroys its
    // owned request, semaphore guards or response buffer before completion.
    co_return co_await folly::coro::co_withCancellation(control.cancellation,
        folly::coro::timeout(execute(), std::chrono::ceil<std::chrono::microseconds>(remaining)));
  } catch (const folly::FutureTimeout &) {
    co_return makeError(StorageClientCode::kTimeout);
  } catch (const OperationCancelled &) {
    co_return makeError(std::chrono::steady_clock::now() >= control.deadline ? StorageClientCode::kTimeout
                                                                          : StorageClientCode::kRequestCanceled);
  }
}

CoTryTask<EcStageClockSample> StorageClientImpl::sampleEcStageClockControlled(const EcStageClockReq &request,
                                                                            EcRequestControl control) {
  // Copy before returning a lazy task. The caller may release its request
  // while this task waits for admission or a native RPC completion.
  return sampleEcStageClockOwned(request, std::move(control));
}

CoTryTask<EcStageClockSample> StorageClientImpl::sampleEcStageClockOwned(EcStageClockReq request,
                                                                       EcRequestControl control) {
  const auto check = [&]() -> Result<Void> {
    const auto left = ecTimeLeft(control);
    if (left <= left.zero()) return makeError(StorageClientCode::kTimeout);
    if (control.cancellation.isCancellationRequested()) return makeError(StorageClientCode::kRequestCanceled);
    return Void{};
  };
  CO_RETURN_ON_ERROR(check());
  if (!isExplicitEcTransportPolicy(control.transport))
    co_return makeError(StatusCode::kNotImplemented, "stage clock sampling requires an explicit transport");
  if (control.workerWindow || control.workerReceiver ||
      control.deadline - std::chrono::steady_clock::now() > std::chrono::hours(1))
    co_return makeError(StatusCode::kInvalidArg, "stage clock sampling requires its own finite control");
  if (!clientStarted_) co_return makeError(StorageClientCode::kNotInitialized);
  CO_RETURN_ON_ERROR(validateEcStageClockRequest(request));
  const auto locate = [&]() -> Result<flat::NodeInfo> {
    const auto routing = getCurrentRoutingInfo();
    if (!routing || !routing->raw()) return makeError(StorageClientCode::kRoutingError);
    auto node = getNodeInfo(routing, request.nodeId);
    RETURN_ON_ERROR(node);
    if (node->app.nodeId != request.nodeId || node->type != flat::NodeType::STORAGE)
      return makeError(StorageClientCode::kRoutingVersionMismatch);
    return std::move(*node);
  };
  const auto execute = [&]() -> CoTryTask<EcStageClockSample> {
    auto node = locate();
    CO_RETURN_ON_ERROR(node);
    auto semaphore = readConcurrencyLimit_.getPerServerSemaphore(request.nodeId);
    SemaphoreGuard perServer(*semaphore);
    co_await perServer.coWait();
    CO_RETURN_ON_ERROR(check());
    SemaphoreGuard global(readConcurrencyLimit_.getConcurrencySemaphore());
    co_await global.coWait();
    CO_RETURN_ON_ERROR(check());
    node = locate();
    CO_RETURN_ON_ERROR(node);
    const DebugOptions debug;
    ClientRequestContext context(MethodType::sampleEcStageClock, flat::UserInfo(), debug,
                                 config_, 1, 0, Duration(ecTimeLeft(control)));
    context.ecControl = &control;
    CO_RETURN_ON_ERROR(check());
    // The same request and permits outlive the real Waiter. Cancellation
    // still prevents a queued first write through the immutable control snapshot.
    auto response = co_await folly::coro::co_withCancellation({},
        callMessengerMethod<EcStageClockReq, EcStageClockRsp, &StorageMessenger::sampleEcStageClock>(
            messenger_, context, *node, request, 0, nullptr, true,
            control.transport == EcTransportPolicy::TcpOnly, nullptr,
            control.transport == EcTransportPolicy::RdmaOnly));
    if (!response) {
      if (response.error().code() == RPCCode::kTimeout)
        co_return makeError(response.error().convert(StorageClientCode::kTimeout));
      co_return makeError(response.error());
    }
    CO_RETURN_ON_ERROR(response->result);
    CO_RETURN_ON_ERROR(validateEcStageClockSample(*response->result, request));
    CO_RETURN_ON_ERROR(check());
    // This is consistency checking only. Meta must authenticate the sample
    // independently before its issuance transaction can use the fixed window.
    co_return std::move(*response->result);
  };
  const auto remaining = ecTimeLeft(control);
  if (remaining <= remaining.zero()) co_return makeError(StorageClientCode::kTimeout);
  try {
    co_return co_await folly::coro::co_withCancellation(control.cancellation,
        folly::coro::timeout(execute(), std::chrono::ceil<std::chrono::microseconds>(remaining)));
  } catch (const folly::FutureTimeout &) {
    co_return makeError(StorageClientCode::kTimeout);
  } catch (const OperationCancelled &) {
    co_return makeError(ecTimeLeft(control) <= remaining.zero() ? StorageClientCode::kTimeout
                                                             : StorageClientCode::kRequestCanceled);
  } catch (const std::bad_alloc &) {
    co_return makeError(StatusCode::kNotEnoughMemory);
  } catch (...) {
    co_return makeError(StatusCode::kIOError);
  }
}

CoTryTask<EcStageStateV2> StorageClientImpl::beginEcStageV2Controlled(EcBeginStageV2Req request,
                                                                      EcRequestControl control) {
  auto response = co_await boundedStageRequestV2<EcBeginStageV2Req, EcStageV2Rsp, &StorageMessenger::beginEcStageV2>(
      request,
      MethodType::beginEcStageV2,
      true,
      control);
  CO_RETURN_ON_ERROR(response);
  co_return std::move(*response->result);
}

CoTryTask<EcStageStateV2> StorageClientImpl::appendEcStageV2Controlled(EcAppendStageV2Req request,
                                                                       EcRequestControl control) {
  auto response =
      co_await boundedStageRequestV2<EcAppendStageV2Req, EcStageV2Rsp, &StorageMessenger::appendEcStageV2>(
          request,
          MethodType::appendEcStageV2,
          true,
          control);
  CO_RETURN_ON_ERROR(response);
  co_return std::move(*response->result);
}

CoTryTask<EcStageStateV2> StorageClientImpl::queryEcStageV2Controlled(EcQueryStageV2Req request,
                                                                      EcRequestControl control) {
  auto response = co_await boundedStageRequestV2<EcQueryStageV2Req, EcStageV2Rsp, &StorageMessenger::queryEcStageV2>(
      request,
      MethodType::queryEcStageV2,
      false,
      control);
  CO_RETURN_ON_ERROR(response);
  co_return std::move(*response->result);
}

CoTryTask<EcStageStateV2> StorageClientImpl::reconcileEcStageV2Controlled(EcReconcileStageV2Req request,
                                                                          EcRequestControl control) {
  auto response =
      co_await boundedStageRequestV2<EcReconcileStageV2Req, EcStageV2Rsp, &StorageMessenger::reconcileEcStageV2>(
          request,
          MethodType::reconcileEcStageV2,
          true,
          control);
  CO_RETURN_ON_ERROR(response);
  co_return std::move(*response->result);
}

CoTryTask<EcFragmentReceiptV2> StorageClientImpl::sealEcStageV2Controlled(EcSealStageV2Req request,
                                                                          EcRequestControl control) {
  auto response =
      co_await boundedStageRequestV2<EcSealStageV2Req, EcSealStageV2Rsp, &StorageMessenger::sealEcStageV2>(
          request,
          MethodType::sealEcStageV2,
          true,
          control);
  CO_RETURN_ON_ERROR(response);
  co_return std::move(*response->result);
}

CoTryTask<EcReadBlockResultV2> StorageClientImpl::readEcBlockV2(const EcReadBlockV2Req &request) {
  auto response = co_await boundedStageRequestV2<EcReadBlockV2Req, EcReadBlockV2Rsp, &StorageMessenger::readEcBlockV2>(
      request,
      MethodType::readEcBlockV2,
      false);
  CO_RETURN_ON_ERROR(response);
  co_return std::move(*response->result);
}

CoTryTask<EcStageStateV2> StorageClientImpl::beginEcStageV2(const EcBeginStageV2Req &request) {
  auto response = co_await boundedStageRequestV2<EcBeginStageV2Req, EcStageV2Rsp, &StorageMessenger::beginEcStageV2>(
      request,
      MethodType::beginEcStageV2,
      true);
  CO_RETURN_ON_ERROR(response);
  co_return std::move(*response->result);
}

CoTryTask<EcStageStateV2> StorageClientImpl::appendEcStageV2(const EcAppendStageV2Req &request) {
  auto response = co_await boundedStageRequestV2<EcAppendStageV2Req, EcStageV2Rsp, &StorageMessenger::appendEcStageV2>(
      request,
      MethodType::appendEcStageV2,
      true);
  CO_RETURN_ON_ERROR(response);
  co_return std::move(*response->result);
}

CoTryTask<EcStageStateV2> StorageClientImpl::queryEcStageV2(const EcQueryStageV2Req &request) {
  auto response = co_await boundedStageRequestV2<EcQueryStageV2Req, EcStageV2Rsp, &StorageMessenger::queryEcStageV2>(
      request,
      MethodType::queryEcStageV2,
      false);
  CO_RETURN_ON_ERROR(response);
  co_return std::move(*response->result);
}

CoTryTask<EcStageStateV2> StorageClientImpl::reconcileEcStageV2(const EcReconcileStageV2Req &request) {
  auto response = co_await boundedStageRequestV2<EcReconcileStageV2Req, EcStageV2Rsp, &StorageMessenger::reconcileEcStageV2>(
      request,
      MethodType::reconcileEcStageV2,
      true);
  CO_RETURN_ON_ERROR(response);
  co_return std::move(*response->result);
}

CoTryTask<EcFragmentReceiptV2> StorageClientImpl::sealEcStageV2(const EcSealStageV2Req &request) {
  auto response = co_await boundedStageRequestV2<EcSealStageV2Req, EcSealStageV2Rsp, &StorageMessenger::sealEcStageV2>(
      request,
      MethodType::sealEcStageV2,
      true);
  CO_RETURN_ON_ERROR(response);
  co_return std::move(*response->result);
}

CoTryTask<OfflineTargetRsp> StorageClientImpl::offlineTarget(NodeId nodeId, const OfflineTargetReq &req) {
  ClientRequestContext requestCtx(MethodType::offlineTarget,
                                  flat::UserInfo(),
                                  DebugOptions(),
                                  config_,
                                  1 /*numOps*/,
                                  0 /*retryCount*/,
                                  config_.retry().max_wait_time() /*requestTimeout*/);

  std::shared_ptr<hf3fs::client::RoutingInfo const> routingInfo = getCurrentRoutingInfo();

  auto nodeInfo = getNodeInfo(routingInfo, hf3fs::flat::NodeId(nodeId));

  if (!nodeInfo) {
    XLOGF(ERR, "Cannot get node info to communicate with {}", nodeId);
    co_return makeError(StorageClientCode::kRoutingError);
  }

  co_return co_await callMessengerMethod<OfflineTargetReq, OfflineTargetRsp, &StorageMessenger::offlineTarget>(
      messenger_,
      requestCtx,
      *nodeInfo,
      req);
}

CoTryTask<RemoveTargetRsp> StorageClientImpl::removeTarget(NodeId nodeId, const RemoveTargetReq &req) {
  ClientRequestContext requestCtx(MethodType::removeTarget,
                                  flat::UserInfo(),
                                  DebugOptions(),
                                  config_,
                                  1 /*numOps*/,
                                  0 /*retryCount*/,
                                  config_.retry().max_wait_time() /*requestTimeout*/);

  std::shared_ptr<hf3fs::client::RoutingInfo const> routingInfo = getCurrentRoutingInfo();

  auto nodeInfo = getNodeInfo(routingInfo, hf3fs::flat::NodeId(nodeId));

  if (!nodeInfo) {
    XLOGF(ERR, "Cannot get node info to communicate with {}", nodeId);
    co_return makeError(StorageClientCode::kRoutingError);
  }

  co_return co_await callMessengerMethod<RemoveTargetReq, RemoveTargetRsp, &StorageMessenger::removeTarget>(messenger_,
                                                                                                            requestCtx,
                                                                                                            *nodeInfo,
                                                                                                            req);
}

CoTryTask<std::vector<Result<QueryChunkRsp>>> StorageClientImpl::queryChunk(const QueryChunkReq &req) {
  ClientRequestContext requestCtx(MethodType::queryChunk,
                                  flat::UserInfo(),
                                  DebugOptions(),
                                  config_,
                                  1 /*numOps*/,
                                  0 /*retryCount*/,
                                  config_.retry().max_wait_time() /*requestTimeout*/);

  auto routingInfo = getCurrentRoutingInfo();
  auto chainInfoResult = getChainInfo(routingInfo, req.chainId);
  CO_RETURN_ON_ERROR(chainInfoResult);
  auto &chainInfo = *chainInfoResult;

  std::vector<Result<QueryChunkRsp>> rsp;
  for (auto &target : chainInfo.targets) {
    auto targetInfo = getTargetInfo(routingInfo, target.targetId);
    if (UNLIKELY(!targetInfo)) {
      rsp.push_back(makeError(targetInfo.error()));
      continue;
    }
    if (!targetInfo->nodeId.has_value()) {
      auto msg = fmt::format("target {} without node id", *targetInfo);
      XLOG(ERR, msg);
      rsp.push_back(makeError(StorageClientCode::kRoutingError, std::move(msg)));
      continue;
    }

    auto nodeInfo = getNodeInfo(routingInfo, *targetInfo->nodeId);
    if (!nodeInfo) {
      auto msg = fmt::format("target {} get node info failed", *targetInfo);
      XLOG(ERR, msg);
      rsp.push_back(makeError(StorageClientCode::kRoutingError, std::move(msg)));
      continue;
    }

    rsp.push_back(co_await callMessengerMethod<QueryChunkReq, QueryChunkRsp, &StorageMessenger::queryChunk>(messenger_,
                                                                                                            requestCtx,
                                                                                                            *nodeInfo,
                                                                                                            req));
  }
  co_return rsp;
}

CoTryTask<ChunkMetaVector> StorageClientImpl::getAllChunkMetadata(const ChainId &chainId, const TargetId &targetId) {
  ClientRequestContext requestCtx(MethodType::getAllChunkMetadata,
                                  flat::UserInfo(),
                                  DebugOptions(),
                                  config_,
                                  1 /*numOps*/,
                                  0 /*retryCount*/,
                                  config_.retry().max_wait_time() /*requestTimeout*/);

  auto routingInfo = getCurrentRoutingInfo();
  auto chainInfo = getChainInfo(routingInfo, chainId);
  CO_RETURN_ON_ERROR(chainInfo);

  auto foundTarget = std::any_of(chainInfo->targets.begin(), chainInfo->targets.end(), [targetId](const auto &info) {
    return info.targetId == targetId;
  });

  if (!foundTarget) {
    co_return makeError(StorageClientCode::kInvalidArg,
                        fmt::format("Cannot find target {} on chain {}", targetId, chainId));
  }

  auto targetInfo = getTargetInfo(routingInfo, targetId);
  CO_RETURN_ON_ERROR(targetInfo);

  if (!targetInfo->nodeId) {
    XLOGF(ERR,
          "Host node id of target {} on {}@{} is unknown, routing version {}: {}",
          targetId,
          chainInfo->chainId,
          chainInfo->chainVersion,
          routingInfo->raw()->routingInfoVersion,
          targetInfo);
    co_return makeError(StorageClientCode::kRoutingError);
  }

  auto nodeInfo = getNodeInfo(routingInfo, *targetInfo->nodeId);
  CO_RETURN_ON_ERROR(nodeInfo);

  GetAllChunkMetadataReq req{.targetId = targetId};
  auto response =
      co_await callMessengerMethod<GetAllChunkMetadataReq,
                                   GetAllChunkMetadataRsp,
                                   &StorageMessenger::getAllChunkMetadata>(messenger_, requestCtx, *nodeInfo, req);
  CO_RETURN_ON_ERROR(response);

  co_return response->chunkMetaVec;
}

CoTryTask<EcGcAbsentAck> StorageClientImpl::exchangeEcGcAbsentControlled(EcGcAbsentRequest request,
                                                             std::shared_ptr<const EcGcKey> key,
                                                             EcRequestControl control) {
  if (!clientStarted_) co_return makeError(StorageClientCode::kNotInitialized);
  if (!key) co_return makeError(StatusCode::kAuthenticationFail, "GC transport requires the configured G key");
  const bool collect = request.claims.action == EcGcAbsentAction::ConfirmAbsent;
  bool dispatched = false;
  const auto unknown = [](Status error) noexcept {
    try {
      return error.convert(StorageCode::kEcSealOutcomeUnknown);
    } catch (...) {
      return Status(StorageCode::kEcSealOutcomeUnknown);
    }
  };
  const auto check = [&]() -> Result<Void> {
    if (control.cancellation.isCancellationRequested()) return makeError(StorageClientCode::kRequestCanceled);
    if (std::chrono::steady_clock::now() >= control.deadline) return makeError(StorageClientCode::kTimeout);
    return Void{};
  };
  try {
    CO_RETURN_ON_ERROR(check());
    if (!isExplicitEcTransportPolicy(control.transport) ||
        control.deadline - std::chrono::steady_clock::now() > std::chrono::seconds(kEcGcMaxTtlSeconds))
      co_return makeError(StatusCode::kInvalidArg, "GC requires an explicit transport and a finite deadline within 300 seconds");
    const auto &claims = request.claims;
    const bool validTiming = claims.version == kEcGcAbsentProtocol
        ? claims.expiresAtSeconds > claims.issuedAtSeconds &&
          claims.expiresAtSeconds - claims.issuedAtSeconds <= kEcGcMaxTtlSeconds
        : claims.version == kEcGcAbsentCertificateVersion && !claims.issuedAtSeconds && !claims.expiresAtSeconds;
    if (!validTiming || (!collect && claims.action != EcGcAbsentAction::QueryAbsent) ||
        claims.keyId != key->keyId() || claims.authority.is_nil() || claims.nonce.is_nil())
      co_return makeError(StatusCode::kInvalidArg, "invalid fixed GC request shape");
    CO_RETURN_ON_ERROR(ec_gc_control_detail::Codec::claimDigest(claims.certificate));
    // Structural checking here is not a fabricated actual-target observation.
    // Storage verifies the request MAC against its own loaded target/format.
    if (!ecGcConcurrency_.try_wait()) co_return makeError(StorageClientCode::kResourceBusy);
    auto budget = folly::makeGuard([this] { ecGcConcurrency_.signal(); });
    auto routing = getCurrentRoutingInfo();
    if (!routing || !routing->raw()) co_return makeError(StorageClientCode::kRoutingError);
    const auto nodeId = claims.certificate.endpoint.nodeId;
    auto node = getNodeInfo(routing, nodeId);
    CO_RETURN_ON_ERROR(node);
    if (node->app.nodeId != nodeId || node->type != flat::NodeType::STORAGE)
      co_return makeError(StorageClientCode::kRoutingVersionMismatch);
    CO_RETURN_ON_ERROR(check());
    const auto remaining = control.deadline - std::chrono::steady_clock::now();
    if (remaining <= std::chrono::steady_clock::duration::zero()) co_return makeError(StorageClientCode::kTimeout);
    const DebugOptions debug;
    ClientRequestContext context(MethodType::exchangeEcGcAbsent, flat::UserInfo(), debug, config_, 1, 0, Duration(remaining));
    context.ecControl = &control;
    // Resolve only the signed historical node's selected transport; no current
    // chain/target failover and no retry after dispatch. Waiter owns its timer.
    auto response = co_await folly::coro::co_withCancellation(
        {}, callMessengerMethod<EcGcAbsentRequest, EcGcAbsentRsp, &StorageMessenger::exchangeEcGcAbsent>(
                messenger_, context, *node, request, 0, &dispatched, true,
                control.transport == EcTransportPolicy::TcpOnly, nullptr,
                control.transport == EcTransportPolicy::RdmaOnly));
    if (!response) {
      logGcTransportFailure("absent", "rpc", request.claims.certificate,
                            static_cast<unsigned>(request.claims.action), response.error().code());
      if (collect && dispatched) co_return makeError(unknown(std::move(response.error())));
      if (response.error().code() == RPCCode::kTimeout)
        co_return makeError(response.error().convert(StorageClientCode::kTimeout));
      co_return makeError(std::move(response.error()));
    }
    if (!response->result) {
      logGcTransportFailure("absent", "response", request.claims.certificate,
                            static_cast<unsigned>(request.claims.action), response->result.error().code());
      if (collect && dispatched) co_return makeError(unknown(std::move(response->result.error())));
      co_return makeError(std::move(response->result.error()));
    }
    auto verified = ec_gc_absent_detail::Codec::verifyAck(*key, *response->result, request);
    if (!verified) {
      logGcTransportFailure("absent", "ack", request.claims.certificate,
                            static_cast<unsigned>(request.claims.action), verified.error().code());
      if (collect && dispatched) co_return makeError(unknown(std::move(verified.error())));
      co_return makeError(std::move(verified.error()));
    }
    // A valid historical ACK observed within the exact request lifetime remains
    // evidence even if local cancellation arrives now. Meta still re-verifies
    // the full permanent claim and must commit G2 before reporting completion.
    co_return std::move(*response->result);
  } catch (const std::bad_alloc &) {
    co_return makeError(dispatched ? StorageCode::kEcSealOutcomeUnknown : StatusCode::kNotEnoughMemory);
  } catch (...) {
    co_return makeError(dispatched ? StorageCode::kEcSealOutcomeUnknown : StatusCode::kIOError);
  }
}

CoTryTask<EcGcAbsentDiscoveryObservation> StorageClientImpl::getEcGcAbsentCapabilityControlled(EcGcAbsentDiscoveryRequest request,
                                                                                   std::shared_ptr<const EcGcKey> key,
                                                                                   EcRequestControl control) {
  if (!clientStarted_) co_return makeError(StorageClientCode::kNotInitialized);
  if (!key) co_return makeError(StatusCode::kAuthenticationFail, "discovery requires a configured G key");
  const auto wall = [] {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count());
  };
  const auto check = [&]() -> Result<Void> {
    if (std::chrono::steady_clock::now() >= control.deadline) return makeError(StorageClientCode::kTimeout);
    if (control.cancellation.isCancellationRequested()) return makeError(StorageClientCode::kRequestCanceled);
    return Void{};
  };
  CO_RETURN_ON_ERROR(check());
  if (control.deadline - std::chrono::steady_clock::now() > std::chrono::seconds(kEcGcAbsentDiscoveryMaxTtlSeconds) ||
      !isExplicitEcTransportPolicy(control.transport))
    co_return makeError(StatusCode::kInvalidArg, "discovery requires an explicit transport and a deadline within 60 seconds");
  CO_RETURN_ON_ERROR(verifyEcGcAbsentDiscovery(*key, request, request.claims.authority, request.claims.nodeId, wall()));
  if (!ecControlConcurrency_.try_wait()) co_return makeError(StorageClientCode::kResourceBusy);
  auto release = folly::makeGuard([this] { ecControlConcurrency_.signal(); });
  auto routing = getCurrentRoutingInfo();
  if (!routing || !routing->raw()) co_return makeError(StorageClientCode::kRoutingError);
  auto node = getNodeInfo(routing, request.claims.nodeId);
  CO_RETURN_ON_ERROR(node);
  if (node->app.nodeId != request.claims.nodeId || node->type != flat::NodeType::STORAGE)
    co_return makeError(StorageClientCode::kRoutingVersionMismatch);
  CO_RETURN_ON_ERROR(check());
  const auto remaining = control.deadline - std::chrono::steady_clock::now();
  if (remaining <= std::chrono::steady_clock::duration::zero()) co_return makeError(StorageClientCode::kTimeout);
  const DebugOptions debug;
  ClientRequestContext
      context(MethodType::getEcGcAbsentCapability, flat::UserInfo(), debug, config_, 1, 0, Duration(remaining));
  context.ecControl = &control;
  // No asynchronous task is detached. Once dispatched, the native Waiter owns
  // its finite timer and the coroutine retains request/key until it returns.
  auto response = co_await callMessengerMethod<EcGcAbsentDiscoveryRequest, EcGcAbsentDiscoveryRsp,
      &StorageMessenger::getEcGcAbsentCapability>(
          messenger_, context, *node, request, 0, nullptr, true,
          control.transport == EcTransportPolicy::TcpOnly, nullptr,
          control.transport == EcTransportPolicy::RdmaOnly);
  if (!response) {
    if (response.error().code() == RPCCode::kTimeout)
      co_return makeError(response.error().convert(StorageClientCode::kTimeout));
    co_return makeError(response.error());
  }
  CO_RETURN_ON_ERROR(response->result);
  CO_RETURN_ON_ERROR(check());
  auto verify = [&](uint64_t now) { return verifyEcGcAbsentDiscoveryObservation(*key, *response->result, request, now); };
  CO_RETURN_ON_ERROR(co_await verifyDiscoveryAtReceipt(
      control, request.claims.issuedAtSeconds, response->result->claims.observedAtSeconds, verify));
  CO_RETURN_ON_ERROR(check());
  co_return std::move(*response->result);
}

CoTryTask<EcGcAck> StorageClientImpl::exchangeEcGcControlled(EcGcRequest request,
                                                             std::shared_ptr<const EcGcKey> key,
                                                             EcRequestControl control) {
  if (!clientStarted_) co_return makeError(StorageClientCode::kNotInitialized);
  if (!key) co_return makeError(StatusCode::kAuthenticationFail, "GC transport requires the configured G key");
  const bool collect = request.claims.action == EcGcAction::Collect;
  bool dispatched = false;
  const auto unknown = [](Status error) noexcept {
    try {
      return error.convert(StorageCode::kEcSealOutcomeUnknown);
    } catch (...) {
      return Status(StorageCode::kEcSealOutcomeUnknown);
    }
  };
  const auto check = [&]() -> Result<Void> {
    if (control.cancellation.isCancellationRequested()) return makeError(StorageClientCode::kRequestCanceled);
    if (std::chrono::steady_clock::now() >= control.deadline) return makeError(StorageClientCode::kTimeout);
    return Void{};
  };
  try {
    CO_RETURN_ON_ERROR(check());
    if (!isExplicitEcTransportPolicy(control.transport) ||
        control.deadline - std::chrono::steady_clock::now() > std::chrono::seconds(kEcGcMaxTtlSeconds))
      co_return makeError(StatusCode::kInvalidArg, "GC requires an explicit transport and a finite deadline within 300 seconds");
    const auto &claims = request.claims;
    const bool validTiming = claims.version == kEcGcControlVersion
        ? claims.expiresAtSeconds > claims.issuedAtSeconds &&
          claims.expiresAtSeconds - claims.issuedAtSeconds <= kEcGcMaxTtlSeconds
        : claims.version == kEcGcControlCertificateVersion && !claims.issuedAtSeconds && !claims.expiresAtSeconds;
    if (!validTiming || (!collect && claims.action != EcGcAction::Query) ||
        claims.keyId != key->keyId() || claims.authority.is_nil() || claims.nonce.is_nil())
      co_return makeError(StatusCode::kInvalidArg, "invalid fixed GC request shape");
    CO_RETURN_ON_ERROR(ec_gc_control_detail::Codec::claimDigest(claims.certificate));
    // Structural checking here is not a fabricated actual-target observation.
    // Storage verifies the request MAC against its own loaded target/format.
    if (!ecGcConcurrency_.try_wait()) co_return makeError(StorageClientCode::kResourceBusy);
    auto budget = folly::makeGuard([this] { ecGcConcurrency_.signal(); });
    auto routing = getCurrentRoutingInfo();
    if (!routing || !routing->raw()) co_return makeError(StorageClientCode::kRoutingError);
    const auto nodeId = claims.certificate.endpoint.nodeId;
    auto node = getNodeInfo(routing, nodeId);
    CO_RETURN_ON_ERROR(node);
    if (node->app.nodeId != nodeId || node->type != flat::NodeType::STORAGE)
      co_return makeError(StorageClientCode::kRoutingVersionMismatch);
    CO_RETURN_ON_ERROR(check());
    const auto remaining = control.deadline - std::chrono::steady_clock::now();
    if (remaining <= std::chrono::steady_clock::duration::zero()) co_return makeError(StorageClientCode::kTimeout);
    const DebugOptions debug;
    ClientRequestContext context(MethodType::exchangeEcGc, flat::UserInfo(), debug, config_, 1, 0, Duration(remaining));
    context.ecControl = &control;
    // Resolve only the signed historical node's selected transport; no current
    // chain/target failover and no retry after dispatch. Waiter owns its timer.
    auto response = co_await folly::coro::co_withCancellation(
        {}, callMessengerMethod<EcGcRequest, EcGcRsp, &StorageMessenger::exchangeEcGc>(
                messenger_, context, *node, request, 0, &dispatched, true,
                control.transport == EcTransportPolicy::TcpOnly, nullptr,
                control.transport == EcTransportPolicy::RdmaOnly));
    if (!response) {
      logGcTransportFailure("gc", "rpc", request.claims.certificate,
                            static_cast<unsigned>(request.claims.action), response.error().code());
      if (collect && dispatched) co_return makeError(unknown(std::move(response.error())));
      if (response.error().code() == RPCCode::kTimeout)
        co_return makeError(response.error().convert(StorageClientCode::kTimeout));
      co_return makeError(std::move(response.error()));
    }
    if (!response->result) {
      logGcTransportFailure("gc", "response", request.claims.certificate,
                            static_cast<unsigned>(request.claims.action), response->result.error().code());
      if (collect && dispatched) co_return makeError(unknown(std::move(response->result.error())));
      co_return makeError(std::move(response->result.error()));
    }
    auto verified = ec_gc_control_detail::Codec::verifyAck(*key, *response->result, request);
    if (!verified) {
      logGcTransportFailure("gc", "ack", request.claims.certificate,
                            static_cast<unsigned>(request.claims.action), verified.error().code());
      if (collect && dispatched) co_return makeError(unknown(std::move(verified.error())));
      co_return makeError(std::move(verified.error()));
    }
    // A valid historical ACK observed within the exact request lifetime remains
    // evidence even if local cancellation arrives now. Meta still re-verifies
    // the full permanent claim and must commit G2 before reporting completion.
    co_return std::move(*response->result);
  } catch (const std::bad_alloc &) {
    co_return makeError(dispatched ? StorageCode::kEcSealOutcomeUnknown : StatusCode::kNotEnoughMemory);
  } catch (...) {
    co_return makeError(dispatched ? StorageCode::kEcSealOutcomeUnknown : StatusCode::kIOError);
  }
}

CoTryTask<EcTargetRetirementObservation> StorageClientImpl::controlEcTargetRetirement(
    EcTargetRetirementRequest request, std::shared_ptr<const EcScopeControlKey> key,
    EcRequestControl control, EcTargetRetirementAction action) {
  if (!clientStarted_) co_return makeError(StorageClientCode::kNotInitialized);
  if (!key) co_return makeError(StatusCode::kAuthenticationFail, "retirement requires a control-role key");
  const auto wall = [] {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count());
  };
  const auto check = [&]() -> Result<Void> {
    if (std::chrono::steady_clock::now() >= control.deadline) return makeError(StorageClientCode::kTimeout);
    if (control.cancellation.isCancellationRequested()) return makeError(StorageClientCode::kRequestCanceled);
    return Void{};
  };
  CO_RETURN_ON_ERROR(check());
  if (!isExplicitEcTransportPolicy(control.transport) ||
      control.deadline - std::chrono::steady_clock::now() > std::chrono::seconds(kEcTargetRetirementMaxTtlSeconds))
    co_return makeError(StatusCode::kInvalidArg, "target retirement requires finite control with an explicit transport");
  CO_RETURN_ON_ERROR(verifyEcTargetRetirement(*key, request, request.claims.clusterAuthority,
                                            request.claims.nodeId, action,
                                            request.claims.version == kEcTargetRetirementCertificateVersion
                                                ? uint64_t{0} : wall()));
  if (!ecControlConcurrency_.try_wait()) co_return makeError(StorageClientCode::kResourceBusy);
  auto release = folly::makeGuard([this] { ecControlConcurrency_.signal(); });
  auto routing = getCurrentRoutingInfo();
  if (!routing || !routing->raw()) co_return makeError(StorageClientCode::kRoutingError);
  // Route the signed instance's node, including a retained offline instance;
  // never substitute the chain's current owner or another address after error.
  auto node = getNodeInfo(routing, request.claims.nodeId);
  CO_RETURN_ON_ERROR(node);
  if (node->app.nodeId != request.claims.nodeId || node->type != flat::NodeType::STORAGE)
    co_return makeError(StorageClientCode::kRoutingVersionMismatch);
  CO_RETURN_ON_ERROR(check());
  const auto remaining = control.deadline - std::chrono::steady_clock::now();
  if (remaining <= std::chrono::steady_clock::duration::zero()) co_return makeError(StorageClientCode::kTimeout);
  const DebugOptions debug;
  ClientRequestContext context(action == EcTargetRetirementAction::Prepare ? MethodType::prepareEcTargetRetirement
                                                                         : MethodType::queryEcTargetRetirement,
                               flat::UserInfo(), debug, config_, 1, 0, Duration(remaining));
  context.ecControl = &control;
  bool dispatched = false;
  Result<EcTargetRetirementRsp> response = makeError(StorageClientCode::kNotInitialized);
  try {
    // The request/key stay in this frame until the finite native Waiter returns.
    // Cancellation after dispatch is observed afterward, never by detaching work.
    if (action == EcTargetRetirementAction::Prepare) {
      response = co_await callMessengerMethod<EcTargetRetirementRequest, EcTargetRetirementRsp,
          &StorageMessenger::prepareEcTargetRetirement>(
              messenger_, context, *node, request, 0, &dispatched, true,
              control.transport == EcTransportPolicy::TcpOnly, nullptr,
              control.transport == EcTransportPolicy::RdmaOnly);
    } else {
      response = co_await callMessengerMethod<EcTargetRetirementRequest, EcTargetRetirementRsp,
          &StorageMessenger::queryEcTargetRetirement>(
              messenger_, context, *node, request, 0, &dispatched, true,
              control.transport == EcTransportPolicy::TcpOnly, nullptr,
              control.transport == EcTransportPolicy::RdmaOnly);
    }
    if (!response) {
      if (dispatched) co_return makeError(StorageCode::kEcSealOutcomeUnknown);
      co_return makeError(response.error());
    }
    // A late cancellation/expiry or invalid observation does not undo a durable
    // deny. Preserve this retirement ID for a newly authenticated Query. Server
    // errors also never establish that Prepare had no persistent effect.
    if (!check()) co_return makeError(StorageCode::kEcSealOutcomeUnknown);
    CO_RETURN_ON_ERROR(response->result);
    if (!verifyEcTargetRetirementObservation(*key, *response->result, request))
      co_return makeError(StorageCode::kEcSealOutcomeUnknown);
    co_return std::move(*response->result);
  } catch (...) {
    if (dispatched) co_return makeError(StorageCode::kEcSealOutcomeUnknown);
    co_return makeError(StatusCode::kFoundBug);
  }
}

CoTryTask<EcTargetRetirementObservation> StorageClientImpl::prepareEcTargetRetirement(
    EcTargetRetirementRequest request, std::shared_ptr<const EcScopeControlKey> key, EcRequestControl control) {
  return controlEcTargetRetirement(std::move(request), std::move(key), std::move(control), EcTargetRetirementAction::Prepare);
}
CoTryTask<EcTargetRetirementObservation> StorageClientImpl::queryEcTargetRetirement(
    EcTargetRetirementRequest request, std::shared_ptr<const EcScopeControlKey> key, EcRequestControl control) {
  return controlEcTargetRetirement(std::move(request), std::move(key), std::move(control), EcTargetRetirementAction::Query);
}

CoTryTask<EcTargetDiscoveryObservation> StorageClientImpl::getEcTargetIdentityControlled(
    EcTargetDiscoveryRequest request,
    std::shared_ptr<const EcScopeControlKey> key,
    EcRequestControl control) {
  if (!clientStarted_) co_return makeError(StorageClientCode::kNotInitialized);
  if (!key) co_return makeError(StatusCode::kAuthenticationFail, "discovery requires an administrator control key");
  const auto wall = [] {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count());
  };
  const auto check = [&]() -> Result<Void> {
    if (std::chrono::steady_clock::now() >= control.deadline) return makeError(StorageClientCode::kTimeout);
    if (control.cancellation.isCancellationRequested()) return makeError(StorageClientCode::kRequestCanceled);
    return Void{};
  };
  CO_RETURN_ON_ERROR(check());
  if (control.deadline - std::chrono::steady_clock::now() > std::chrono::seconds(kEcTargetDiscoveryMaxTtlSeconds) ||
      !isExplicitEcTransportPolicy(control.transport))
    co_return makeError(StatusCode::kInvalidArg, "discovery requires an explicit transport and a deadline within 60 seconds");
  CO_RETURN_ON_ERROR(
      verifyEcTargetDiscovery(*key, request, request.claims.clusterAuthority, request.claims.nodeId, wall()));
  if (!ecControlConcurrency_.try_wait()) co_return makeError(StorageClientCode::kResourceBusy);
  auto release = folly::makeGuard([this] { ecControlConcurrency_.signal(); });
  auto routing = getCurrentRoutingInfo();
  if (!routing || !routing->raw()) co_return makeError(StorageClientCode::kRoutingError);
  auto node = getNodeInfo(routing, request.claims.nodeId);
  CO_RETURN_ON_ERROR(node);
  if (node->app.nodeId != request.claims.nodeId || node->type != flat::NodeType::STORAGE)
    co_return makeError(StorageClientCode::kRoutingVersionMismatch);
  CO_RETURN_ON_ERROR(check());
  const auto remaining = control.deadline - std::chrono::steady_clock::now();
  if (remaining <= std::chrono::steady_clock::duration::zero()) co_return makeError(StorageClientCode::kTimeout);
  const DebugOptions debug;
  ClientRequestContext
      context(MethodType::getEcTargetIdentity, flat::UserInfo(), debug, config_, 1, 0, Duration(remaining));
  context.ecControl = &control;
  // No asynchronous task is detached. Once dispatched, the native Waiter owns
  // its finite timer and the coroutine retains request/key until it returns.
  auto response = co_await callMessengerMethod<EcTargetDiscoveryRequest, EcTargetDiscoveryRsp,
      &StorageMessenger::getEcTargetIdentity>(
          messenger_, context, *node, request, 0, nullptr, true,
          control.transport == EcTransportPolicy::TcpOnly, nullptr,
          control.transport == EcTransportPolicy::RdmaOnly);
  if (!response) {
    if (response.error().code() == RPCCode::kTimeout)
      co_return makeError(response.error().convert(StorageClientCode::kTimeout));
    co_return makeError(response.error());
  }
  CO_RETURN_ON_ERROR(response->result);
  CO_RETURN_ON_ERROR(check());
  auto verify = [&](uint64_t now) { return verifyEcTargetDiscoveryObservation(*key, *response->result, request, now); };
  CO_RETURN_ON_ERROR(co_await verifyDiscoveryAtReceipt(
      control, request.claims.issuedAtSeconds, response->result->claims.observedAtSeconds, verify));
  CO_RETURN_ON_ERROR(check());
  co_return std::move(*response->result);
}

CoTryTask<EcGcProbeObservation> StorageClientImpl::getEcGcProbeControlled(
    std::shared_ptr<EcGcProbeSession> session, EcRequestControl control) {
  if (!clientStarted_) co_return makeError(StorageClientCode::kNotInitialized);
  if (!session) co_return makeError(StatusCode::kAuthenticationFail, "discovery requires its originating session");
  const auto check = [&]() -> Result<Void> {
    if (std::chrono::steady_clock::now() >= control.deadline) return makeError(StorageClientCode::kTimeout);
    if (control.cancellation.isCancellationRequested()) return makeError(StorageClientCode::kRequestCanceled);
    return session->check();
  };
  CO_RETURN_ON_ERROR(check());
  if (!isExplicitEcTransportPolicy(control.transport) || control.workerWindow || control.workerReceiver ||
      control.helperBootDeadlineMicros ||
      control.deadline - std::chrono::steady_clock::now() > std::chrono::microseconds(kEcGcProbeMaxMicros))
    co_return makeError(StatusCode::kInvalidArg, "discovery requires an explicit transport and its own finite control");
  // Both native Waiters retain this one permit, originating session and fixed
  // caller budget. An unavailable peer never causes a legacy discovery retry.
  if (!ecControlConcurrency_.try_wait()) co_return makeError(StorageClientCode::kResourceBusy);
  auto release = folly::makeGuard([this] { ecControlConcurrency_.signal(); });
  const auto &request = session->request();
  const auto locate = [&]() -> Result<flat::NodeInfo> {
    auto routing = getCurrentRoutingInfo();
    if (!routing || !routing->raw()) return makeError(StorageClientCode::kRoutingError);
    auto node = getNodeInfo(routing, request.nodeId);
    RETURN_ON_ERROR(node);
    if (node->app.nodeId != request.nodeId || node->type != flat::NodeType::STORAGE)
      return makeError(StorageClientCode::kRoutingVersionMismatch);
    return std::move(*node);
  };
  auto node = locate();
  CO_RETURN_ON_ERROR(node);
  CO_RETURN_ON_ERROR(check());
  const DebugOptions debug;
  const auto remaining = control.deadline - std::chrono::steady_clock::now();
  if (remaining <= remaining.zero()) co_return makeError(StorageClientCode::kTimeout);
  ClientRequestContext challengeContext(MethodType::challengeEcGcProbe, flat::UserInfo(), debug, config_,
                                        1, 0, Duration(remaining));
  challengeContext.ecControl = &control;
  auto challenge = co_await folly::coro::co_withCancellation(
      {}, callMessengerMethod<EcGcProbeRequest, EcGcProbeChallengeRsp, &StorageMessenger::challengeEcGcProbe>(
              messenger_, challengeContext, *node, request, 0, nullptr, true,
              control.transport == EcTransportPolicy::TcpOnly, nullptr,
              control.transport == EcTransportPolicy::RdmaOnly));
  if (!challenge) {
    if (challenge.error().code() == RPCCode::kTimeout)
      co_return makeError(challenge.error().convert(StorageClientCode::kTimeout));
    co_return makeError(std::move(challenge.error()));
  }
  CO_RETURN_ON_ERROR(challenge->result);
  CO_RETURN_ON_ERROR(check());
  auto confirmation = session->confirm(*challenge->result);
  CO_RETURN_ON_ERROR(confirmation);
  // Re-read routing; neither an old address nor a new route may change the
  // node/target/instance binding authenticated by this same confirmation.
  node = locate();
  CO_RETURN_ON_ERROR(node);
  CO_RETURN_ON_ERROR(check());
  const auto left = control.deadline - std::chrono::steady_clock::now();
  if (left <= left.zero()) co_return makeError(StorageClientCode::kTimeout);
  ClientRequestContext observeContext(MethodType::observeEcGcProbe, flat::UserInfo(), debug, config_, 1, 0, Duration(left));
  observeContext.ecControl = &control;
  auto observed = co_await folly::coro::co_withCancellation(
      {}, callMessengerMethod<EcGcProbeConfirmation, EcGcProbeObservationRsp, &StorageMessenger::observeEcGcProbe>(
              messenger_, observeContext, *node, *confirmation, 0, nullptr, true,
              control.transport == EcTransportPolicy::TcpOnly, nullptr,
              control.transport == EcTransportPolicy::RdmaOnly));
  if (!observed) {
    if (observed.error().code() == RPCCode::kTimeout)
      co_return makeError(observed.error().convert(StorageClientCode::kTimeout));
    co_return makeError(std::move(observed.error()));
  }
  CO_RETURN_ON_ERROR(observed->result);
  CO_RETURN_ON_ERROR(check());
  CO_RETURN_ON_ERROR(session->verify(*observed->result));
  CO_RETURN_ON_ERROR(check());
  co_return std::move(*observed->result);
}

CoTryTask<EcGcDiscoveryObservation> StorageClientImpl::getEcGcCapabilityControlled(EcGcDiscoveryRequest request,
                                                                                   std::shared_ptr<const EcGcKey> key,
                                                                                   EcRequestControl control) {
  if (!clientStarted_) co_return makeError(StorageClientCode::kNotInitialized);
  if (!key) co_return makeError(StatusCode::kAuthenticationFail, "discovery requires a configured G key");
  const auto wall = [] {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count());
  };
  const auto check = [&]() -> Result<Void> {
    if (std::chrono::steady_clock::now() >= control.deadline) return makeError(StorageClientCode::kTimeout);
    if (control.cancellation.isCancellationRequested()) return makeError(StorageClientCode::kRequestCanceled);
    return Void{};
  };
  CO_RETURN_ON_ERROR(check());
  if (control.deadline - std::chrono::steady_clock::now() > std::chrono::seconds(kEcGcDiscoveryMaxTtlSeconds) ||
      !isExplicitEcTransportPolicy(control.transport))
    co_return makeError(StatusCode::kInvalidArg, "discovery requires an explicit transport and a deadline within 60 seconds");
  CO_RETURN_ON_ERROR(verifyEcGcDiscovery(*key, request, request.claims.authority, request.claims.nodeId, wall()));
  if (!ecControlConcurrency_.try_wait()) co_return makeError(StorageClientCode::kResourceBusy);
  auto release = folly::makeGuard([this] { ecControlConcurrency_.signal(); });
  auto routing = getCurrentRoutingInfo();
  if (!routing || !routing->raw()) co_return makeError(StorageClientCode::kRoutingError);
  auto node = getNodeInfo(routing, request.claims.nodeId);
  CO_RETURN_ON_ERROR(node);
  if (node->app.nodeId != request.claims.nodeId || node->type != flat::NodeType::STORAGE)
    co_return makeError(StorageClientCode::kRoutingVersionMismatch);
  CO_RETURN_ON_ERROR(check());
  const auto remaining = control.deadline - std::chrono::steady_clock::now();
  if (remaining <= std::chrono::steady_clock::duration::zero()) co_return makeError(StorageClientCode::kTimeout);
  const DebugOptions debug;
  ClientRequestContext
      context(MethodType::getEcGcCapability, flat::UserInfo(), debug, config_, 1, 0, Duration(remaining));
  context.ecControl = &control;
  // No asynchronous task is detached. Once dispatched, the native Waiter owns
  // its finite timer and the coroutine retains request/key until it returns.
  auto response = co_await callMessengerMethod<EcGcDiscoveryRequest, EcGcDiscoveryRsp,
      &StorageMessenger::getEcGcCapability>(
          messenger_, context, *node, request, 0, nullptr, true,
          control.transport == EcTransportPolicy::TcpOnly, nullptr,
          control.transport == EcTransportPolicy::RdmaOnly);
  if (!response) {
    if (response.error().code() == RPCCode::kTimeout)
      co_return makeError(response.error().convert(StorageClientCode::kTimeout));
    co_return makeError(response.error());
  }
  CO_RETURN_ON_ERROR(response->result);
  CO_RETURN_ON_ERROR(check());
  auto verify = [&](uint64_t now) { return verifyEcGcDiscoveryObservation(*key, *response->result, request, now); };
  CO_RETURN_ON_ERROR(co_await verifyDiscoveryAtReceipt(
      control, request.claims.issuedAtSeconds, response->result->claims.observedAtSeconds, verify));
  CO_RETURN_ON_ERROR(check());
  co_return std::move(*response->result);
}

CoTryTask<EcScopeControlAck> StorageClientImpl::controlEcScope(const EcScopeControlRequest &request,
                                                               EcScopeControlAction action,
                                                               const EcRequestControl *control) {
  if (!clientStarted_) co_return makeError(StorageClientCode::kNotInitialized);
  if ((action != EcScopeControlAction::Revoke && action != EcScopeControlAction::Query) ||
      request.claims.action != action)
    co_return makeError(StatusCode::kInvalidArg, "EC control action mismatch");
  if (control && control->cancellation.isCancellationRequested())
    co_return makeError(StorageClientCode::kRequestCanceled);
  if (!ecControlConcurrency_.try_wait())
    co_return makeError(StorageClientCode::kResourceBusy, "EC control client limit reached");
  auto budget = folly::makeGuard([this] { ecControlConcurrency_.signal(); });
  const DebugOptions debugOptions;
  ClientRequestContext context(
      action == EcScopeControlAction::Revoke ? MethodType::revokeEcScope : MethodType::queryEcScopeDrain,
      flat::UserInfo(),
      debugOptions,
      config_,
      1,
      0,
      config_.retry().max_wait_time());
  auto routing = getCurrentRoutingInfo();
  if (!routing || !routing->raw()) co_return makeError(StorageClientCode::kRoutingError);
  auto node = getNodeInfo(routing, flat::NodeId(request.claims.nodeId));
  CO_RETURN_ON_ERROR(node);
  if (control) {
    if (control->cancellation.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
    const auto now = std::chrono::steady_clock::now();
    if (control->deadline <= now) co_return makeError(StorageClientCode::kTimeout);
    context.requestTimeout = std::min(context.requestTimeout, Duration(control->deadline - now));
    context.ecControl = control;
  }
  // Resolve only the exact signed node's address. Do not replace the persisted
  // instance using a chain's current owner or require SERVING/heartbeat state.
  Result<EcScopeControlRsp> response = makeError(StorageClientCode::kNotInitialized);
  if (action == EcScopeControlAction::Revoke) {
    response = co_await callMessengerMethod<EcScopeControlRequest, EcScopeControlRsp, &StorageMessenger::revokeEcScope>(
        messenger_,
        context,
        *node,
        request,
        0,
        nullptr,
        true,
        true);
  } else {
    response =
        co_await callMessengerMethod<EcScopeControlRequest, EcScopeControlRsp, &StorageMessenger::queryEcScopeDrain>(
            messenger_,
            context,
            *node,
            request,
            0,
            nullptr,
            true,
            true);
  }
  CO_RETURN_ON_ERROR(response);
  CO_RETURN_ON_ERROR(response->result);
  co_return std::move(*response->result);
}
CoTryTask<EcScopeControlAck> StorageClientImpl::revokeEcScope(const EcScopeControlRequest &request) {
  return controlEcScope(request, EcScopeControlAction::Revoke);
}
CoTryTask<EcScopeControlAck> StorageClient::controlEcScopeBefore(const EcScopeControlRequest &request,
                                                                const EcRequestControl &control) {
  // Only the native RPC implementation can impose the remaining TCP budget.
  // Keep the public StorageClient virtual table compatible with old callers.
  if (auto *rpc = dynamic_cast<StorageClientImpl *>(this))
    co_return co_await rpc->sendEcScopeControlBefore(request, control);
  co_return makeError(StatusCode::kNotImplemented, "bounded EC scope control requires the RPC storage client");
}
CoTryTask<EcScopeControlAck> StorageClientImpl::sendEcScopeControlBefore(const EcScopeControlRequest &request,
                                                                        const EcRequestControl &control) {
  return controlEcScope(request, request.claims.action, &control);
}
CoTryTask<EcScopeControlAck> StorageClientImpl::queryEcScopeDrain(const EcScopeControlRequest &request) {
  return controlEcScope(request, EcScopeControlAction::Query);
}

CoTryTask<EcHelperHopResult> StorageClientImpl::executeEcHelper(EcHelperHopReq request, EcRequestControl control) {
  if (!clientStarted_) co_return makeError(StorageClientCode::kNotInitialized);
  if (std::any_of(request.helpers.begin(), request.helpers.end(), [](const auto &h) {
        return h.claims.version != kEcHelperVersion;
      }) || std::any_of(request.reads.begin(), request.reads.end(), [](const auto &d) {
        return d.claims.version != kEcGrantVersionV2;
      }))
    co_return makeError(StatusCode::kInvalidArg, "receiver helpers require the clocked entry point");
  const auto check = [&]() -> Result<Void> {
    if (ecTimeLeft(control) <= std::chrono::steady_clock::duration::zero()) return makeError(StorageClientCode::kTimeout);
    if (control.cancellation.isCancellationRequested()) return makeError(StorageClientCode::kRequestCanceled);
    return Void{};
  };
  CO_RETURN_ON_ERROR(check());
  if (control.deadline - std::chrono::steady_clock::now() > std::chrono::hours(1) ||
      !isExplicitEcTransportPolicy(control.transport))
    co_return makeError(StatusCode::kInvalidArg);
  auto plan = EcRepairPlan::create(request.plan);
  CO_RETURN_ON_ERROR(plan);
  const auto position = request.packet.nextHelper;
  if (position >= 10) co_return makeError(StatusCode::kInvalidArg);
  CO_RETURN_ON_ERROR(EcRepairBlockCore::validate(**plan, request.packet, position));
  if (!ecHelperConcurrency_.try_wait()) co_return makeError(StorageClientCode::kResourceBusy);
  auto release = folly::makeGuard([this] { ecHelperConcurrency_.signal(); });
  const auto &source = (*plan)->input().sources[position];
  auto node = getEcNodeInfo(getCurrentRoutingInfo(),
                            {source.endpoint.chainId, request.routeVersions[position]},
                            source.endpoint.targetId);
  CO_RETURN_ON_ERROR(node);
  if (node->app.nodeId != source.endpoint.nodeId) co_return makeError(StorageClientCode::kRoutingVersionMismatch);
  CO_RETURN_ON_ERROR(check());
  const DebugOptions debug;
  const auto budget = EcHelperDeadline::receive(request.deadlineUnixMillis, 0);
  if (!budget) co_return makeError(StorageClientCode::kTimeout);
  // Keep the legacy wire limit and any tighter local limit through the
  // messenger queues. ecControl is borrowed only for the joined invocation.
  control.deadline = std::min(control.deadline, budget->localDeadline);
  const auto remaining = ecTimeLeft(control);
  if (remaining <= std::chrono::steady_clock::duration::zero()) co_return makeError(StorageClientCode::kTimeout);
  ClientRequestContext
      context(MethodType::executeEcHelper, flat::UserInfo(), debug, config_, 1, 0, Duration(remaining));
  context.ecControl = &control;
  context.legacyEcDeadline = &*budget;
  auto response = co_await callMessengerMethod<EcHelperHopReq, EcHelperHopRsp,
      &StorageMessenger::executeEcHelper>(
          messenger_, context, *node, request, 0, nullptr, true,
          control.transport == EcTransportPolicy::TcpOnly, control.observation,
          control.transport == EcTransportPolicy::RdmaOnly);
  CO_RETURN_ON_ERROR(response);
  CO_RETURN_ON_ERROR(response->result);
  CO_RETURN_ON_ERROR(check());
  if (budget->expired()) co_return makeError(StorageClientCode::kTimeout);
  if (response->result->packet.blockIndex != request.packet.blockIndex)
    co_return makeError(StatusCode::kDataCorruption);
  CO_RETURN_ON_ERROR(EcRepairBlockCore::validateComplete(**plan, response->result->packet));
  CO_RETURN_ON_ERROR(check());
  if (budget->expired()) co_return makeError(StorageClientCode::kTimeout);
  // Caller has no helper key. The next Storage hop verifies predecessor MAC;
  // clients verify the final target block hashes and require Meta publication.
  co_return std::move(*response->result);
}

CoTryTask<EcHelperDirectHopResult> StorageClientImpl::executeEcHelperDirect(EcHelperDirectHopReq request,
                                                                          EcRequestControl control) {
  bool dispatched = false;
  const auto unknown = [] { return makeError(StorageCode::kEcSealOutcomeUnknown); };
  try {
    if (!clientStarted_) co_return makeError(StorageClientCode::kNotInitialized);
    if (request.delegation.directGrant.claims.version != kEcHelperDirectVersion)
      co_return makeError(StatusCode::kInvalidArg, "receiver direct requires the clocked entry point");
    const auto check = [&]() -> Result<Void> {
      if (ecTimeLeft(control) <= std::chrono::steady_clock::duration::zero()) return makeError(StorageClientCode::kTimeout);
      if (control.cancellation.isCancellationRequested()) return makeError(StorageClientCode::kRequestCanceled);
      return Void{};
    };
    CO_RETURN_ON_ERROR(check());
    if (!isExplicitEcTransportPolicy(control.transport) ||
        control.deadline - std::chrono::steady_clock::now() > std::chrono::hours(1))
      co_return makeError(StatusCode::kInvalidArg);
    auto plan = EcRepairPlan::create(request.plan);
    CO_RETURN_ON_ERROR(plan);
    CO_RETURN_ON_ERROR(validateEcHelperDirectRequest(**plan, request));
    const auto budget = EcHelperDeadline::receive(request.deadlineUnixMillis, 0);
    if (!budget) co_return makeError(StorageClientCode::kTimeout);
    control.deadline = std::min(control.deadline, budget->localDeadline);
    if (!ecHelperConcurrency_.try_wait()) co_return makeError(StorageClientCode::kResourceBusy);
    auto release = folly::makeGuard([this] { ecHelperConcurrency_.signal(); });
    const auto position = request.packet.nextHelper;
    const auto &source = (*plan)->input().sources[position];
    auto node = getEcNodeInfo(getCurrentRoutingInfo(),
                             {source.endpoint.chainId, request.sourceRouteVersions[position]},
                             source.endpoint.targetId);
    CO_RETURN_ON_ERROR(node);
    if (node->app.nodeId != source.endpoint.nodeId) co_return makeError(StorageClientCode::kRoutingVersionMismatch);
    CO_RETURN_ON_ERROR(check());
    const auto remaining = ecTimeLeft(control);
    if (remaining <= std::chrono::steady_clock::duration::zero()) co_return makeError(StorageClientCode::kTimeout);
    const DebugOptions debug;
    ClientRequestContext context(MethodType::executeEcHelperDirect, flat::UserInfo(), debug, config_, 1, 0,
                                  Duration(remaining));
    context.ecControl = &control;
    context.legacyEcDeadline = &*budget;
    // callMessengerMethod marks the boundary after endpoint/local-cancel checks.
    // After that point no error proves the last helper did not append a target.
    auto response = co_await folly::coro::co_withCancellation(
        control.cancellation,
        callMessengerMethod<EcHelperDirectHopReq, EcHelperDirectHopRsp, &StorageMessenger::executeEcHelperDirect>(
            messenger_, context, *node, request, 0, &dispatched, true,
            control.transport == EcTransportPolicy::TcpOnly, control.observation,
            control.transport == EcTransportPolicy::RdmaOnly));
    if (!response) {
      if (dispatched) co_return unknown();
      co_return makeError(response.error());
    }
    if (!response->result) co_return unknown();
    if (!check() || budget->expired()) co_return unknown();
    node = getEcNodeInfo(getCurrentRoutingInfo(),
                         {source.endpoint.chainId, request.sourceRouteVersions[position]},
                         source.endpoint.targetId);
    if (!node || node->app.nodeId != source.endpoint.nodeId) co_return unknown();
    if (!validateEcHelperDirectResult(**plan, request, *response->result)) co_return unknown();
    if (!check() || budget->expired()) co_return unknown();
    // Public structure/identity checks only: the SDK has no helper MAC key.
    // This is not Seal, Meta publication, or proof that downstream work drained.
    co_return std::move(*response->result);
  } catch (const std::bad_alloc &) {
    if (dispatched) co_return unknown();
    co_return makeError(StatusCode::kNotEnoughMemory);
  } catch (const OperationCancelled &) {
    if (dispatched) co_return unknown();
    co_return makeError(StorageClientCode::kRequestCanceled);
  } catch (...) {
    if (dispatched) co_return unknown();
    co_return makeError(StatusCode::kIOError);
  }
}

template <typename Wire, typename Rsp, auto Method>
CoTryTask<Rsp> StorageClientImpl::callClockedEcHelper(Wire &wire, const EcSha256 &digest, ChainVer version,
                                                     EcRequestControl &control, bool &dispatched) {
  dispatched = false;
  if (!clientStarted_) co_return makeError(StorageClientCode::kNotInitialized);
  const auto boot = ecHelperBootMicros();
  const auto now = std::chrono::steady_clock::now();
  if (control.deadline <= now || !boot) co_return makeError(StorageClientCode::kTimeout);
  if (control.deadline > now + std::chrono::hours(1) || !isExplicitEcTransportPolicy(control.transport))
    co_return makeError(StatusCode::kInvalidArg);
  // Read BOOTTIME first. A pause between the two samples shortens this
  // interval; a suspend during either leg of the handshake consumes it.
  const auto duration = std::chrono::duration_cast<std::chrono::microseconds>(control.deadline - now).count();
  const auto limit = std::min<uint64_t>(duration, kEcHelperClockMaxMicros);
  if (!limit || *boot > std::numeric_limits<uint64_t>::max() - limit) co_return makeError(StorageClientCode::kTimeout);
  const auto bootDeadline = std::min(*boot + limit, control.helperBootDeadlineMicros.value_or(*boot + limit));
  control.helperBootDeadlineMicros = bootDeadline;
  const auto timeLeft = [&] { return ecHelperTimeLeft(control); };
  CO_RETURN_ON_ERROR(timeLeft());
  auto &request = wire.request;
  const auto position = request.packet.nextHelper;
  if (position != 0 || request.deadlineUnixMillis) co_return makeError(StatusCode::kInvalidArg);
  if (request.helpers[position].claims.version == kEcReceiverHelperVersion && control.workerWindow)
    co_return makeError(StatusCode::kInvalidArg, "receiver helpers cannot use a wall-clock worker window");
  if (!ecHelperConcurrency_.try_wait()) co_return makeError(StorageClientCode::kResourceBusy);
  auto release = folly::makeGuard([this] { ecHelperConcurrency_.signal(); });
  const auto &source = request.plan.sources[position].endpoint;
  const auto route = [&]() -> Result<flat::NodeInfo> {
    auto node = getEcNodeInfo(getCurrentRoutingInfo(), {source.chainId, version}, source.targetId);
    RETURN_ON_ERROR(node);
    if (node->app.nodeId != source.nodeId) return makeError(StorageClientCode::kRoutingVersionMismatch);
    return node;
  };
  auto node = route();
  CO_RETURN_ON_ERROR(node);
  const bool tcp = control.transport == EcTransportPolicy::TcpOnly;
  const bool rdma = control.transport == EcTransportPolicy::RdmaOnly;
  const DebugOptions debug;
  auto prepare = [&](const EcHelperClockPrepareReq &proposal) -> CoTryTask<EcHelperClockPrepareRsp> {
    auto remaining = timeLeft();
    CO_RETURN_ON_ERROR(remaining);
    ClientRequestContext context(MethodType::prepareEcHelperClock, flat::UserInfo(), debug, config_, 1, 0, *remaining);
    context.ecControl = &control;
    co_return co_await folly::coro::co_withCancellation(control.cancellation,
        callMessengerMethod<EcHelperClockPrepareReq, EcHelperClockPrepareRsp, &StorageMessenger::prepareEcHelperClock>(
            messenger_, context, *node, proposal, 0, nullptr, true, tcp, control.observation, rdma));
  };
  constexpr bool direct = std::is_same_v<Wire, EcClockedHelperDirectReq>;
  constexpr auto mode = direct ? kEcHelperClockDirect : kEcHelperClockReturn;
  auto confirmation = co_await prepareEcHelperClockExchange(bootDeadline, digest, request.packet.blockIndex,
                                                            position, mode, request.helpers[position], prepare,
                                                            control.cancellation);
  CO_RETURN_ON_ERROR(confirmation);
  wire.confirmation = std::move(*confirmation);
  // Recheck the fixed route but use the same address snapshot as Prepare.
  CO_RETURN_ON_ERROR(route());
  auto remaining = timeLeft();
  CO_RETURN_ON_ERROR(remaining);
  constexpr auto method = direct ? MethodType::executeClockedEcHelperDirect : MethodType::executeClockedEcHelper;
  ClientRequestContext context(method, flat::UserInfo(), debug, config_, 1, 0, *remaining);
  context.ecControl = &control;
  auto result = co_await folly::coro::co_withCancellation(control.cancellation,
      callMessengerMethod<Wire, Rsp, Method>(messenger_, context, *node, wire, 0, &dispatched, true, tcp,
                                             control.observation, rdma));
  CO_RETURN_ON_ERROR(result);
  CO_RETURN_ON_ERROR(result->result);
  CO_RETURN_ON_ERROR(timeLeft());
  CO_RETURN_ON_ERROR(route());
  co_return result;
}

CoTryTask<EcHelperHopResult> StorageClientImpl::executeClockedEcHelper(EcHelperHopReq request,
                                                                      EcRequestControl control) {
  EcClockedHelperReq wire{{}, std::move(request)};
  const auto &inner = wire.request;
  auto plan = EcRepairPlan::create(inner.plan);
  CO_RETURN_ON_ERROR(plan);
  CO_RETURN_ON_ERROR(EcRepairBlockCore::validate(**plan, inner.packet, 0));
  const bool receiver = inner.helpers[0].claims.version == kEcReceiverHelperVersion;
  if (receiver) {
    CO_RETURN_ON_ERROR(digestEcHelperReturnContext(**plan, inner));
  } else {
    for (size_t i = 0; i != inner.helpers.size(); ++i) {
      if (inner.helpers[i].claims.version != kEcHelperVersion || inner.reads[i].claims.version != kEcGrantVersionV2)
        co_return makeError(StatusCode::kInvalidArg, "legacy clocked helper batch mixes time domains");
    }
  }
  bool dispatched = false;
  auto response = co_await callClockedEcHelper<EcClockedHelperReq, EcHelperHopRsp,
      &StorageMessenger::executeClockedEcHelper>(wire, (*plan)->digest(), inner.routeVersions[0], control, dispatched);
  CO_RETURN_ON_ERROR(response);
  if (response->result->packet.blockIndex != inner.packet.blockIndex) co_return makeError(StatusCode::kDataCorruption);
  CO_RETURN_ON_ERROR(EcRepairBlockCore::validateComplete(**plan, response->result->packet));
  if (receiver) {
    const auto &stamp = response->result->finalStamp;
    if (stamp.version != kEcReceiverHelperVersion || stamp.issuedAtSeconds || stamp.expiresAtSeconds ||
        stamp.senderPosition != 9 || stamp.recipientPosition != 255)
      co_return makeError(StorageClientCode::kProtocolMismatch, "receiver helper returned a legacy or malformed proof");
  }
  // Completion can hash two full blocks after the messenger's last sample.
  CO_RETURN_ON_ERROR(ecHelperTimeLeft(control));
  co_return std::move(*response->result);
}

CoTryTask<EcHelperDirectHopResult> StorageClientImpl::executeClockedEcHelperDirect(
    EcHelperDirectHopReq request, EcRequestControl control, bool &dispatched) {
  dispatched = false;
  const auto error = [&](Status status) {
    return makeError(dispatched ? status.convert(StorageCode::kEcSealOutcomeUnknown) : std::move(status));
  };
  try {
    EcClockedHelperDirectReq wire{{}, std::move(request)};
    const auto &inner = wire.request;
    if (inner.version != kEcHelperClockedDirectVersion) co_return makeError(StatusCode::kInvalidArg);
    auto plan = EcRepairPlan::create(inner.plan);
    CO_RETURN_ON_ERROR(plan);
    CO_RETURN_ON_ERROR(validateEcHelperDirectRequest(**plan, inner));
    auto response = co_await callClockedEcHelper<EcClockedHelperDirectReq, EcHelperDirectHopRsp,
        &StorageMessenger::executeClockedEcHelperDirect>(
            wire, (*plan)->digest(), inner.sourceRouteVersions[0], control, dispatched);
    if (!response) co_return error(response.error());
    auto valid = validateEcHelperDirectResult(**plan, inner, *response->result);
    if (!valid) co_return error(valid.error());
    // A late, valid reply cannot prove that an already dispatched write failed.
    auto current = ecHelperTimeLeft(control);
    if (!current) co_return error(current.error());
    co_return std::move(*response->result);
  } catch (const std::bad_alloc &) {
    co_return error(Status(StatusCode::kNotEnoughMemory));
  } catch (const OperationCancelled &) {
    co_return error(Status(StorageClientCode::kRequestCanceled));
  } catch (...) {
    co_return error(Status(StatusCode::kIOError));
  }
}

}  // namespace hf3fs::storage::client
