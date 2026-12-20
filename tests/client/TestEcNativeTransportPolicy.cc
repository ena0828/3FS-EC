#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <optional>
#include <string>
#include <vector>
#include <folly/experimental/TestUtil.h>
#include <folly/experimental/coro/BlockingWait.h>
#include <sys/stat.h>

#include "client/ec/EcBlockRead.h"
#include "client/ec/EcFileRepairClient.h"
#include "client/ec/NativeEcBlockTransport.h"
#include "client/ec/NativeEcReadTransport.h"
#include "client/ec/NativeEcRepairTransport.h"
#include "client/ec/detail/EcStripeClientCore.h"
#include "client/storage/EcHelperClockExchange.h"
#include "client/storage/StorageClientInMem.h"
#include "fbs/storage/EcHelperDeadline.h"
#include "fbs/storage/EcSharedRepairRights.h"
#include "storage/ec_repair/EcHelperDirectAuthorization.h"
#include "tests/EcRepairTestData.h"
#include "tests/FakeMgmtdClient.h"

namespace hf3fs::client::ec {
namespace {
using namespace storage;
using folly::coro::blockingWait;
using Policy = EcStorageTransportPolicy;
using Control = storage::client::EcRequestControl;

// Exercise the real Native adapters at their virtual SDK boundary. No socket,
// hardware RDMA, target persistence, MAC verification or successful RPC is claimed.
class CapturingStorage final : public storage::client::StorageClientInMem {
 public:
  using StorageClientInMem::StorageClientInMem;
  struct Call {
    std::string method;
    Policy transport;
    std::chrono::steady_clock::time_point deadline;
    std::optional<uint64_t> helperBootDeadlineMicros;
    uint64_t wireMillis = 0;
  };
  std::vector<Call> calls;
  bool dispatchClockedDirect = false;
  std::optional<status_code_t> beginError;
  std::optional<status_code_t> queryError;
  std::optional<EcStageStateV2> beginReply;
  std::optional<EcStageStateV2> queryReply;
  std::optional<EcStageStateV2> reconcileReply;
  std::optional<EcStageStateV2> appendReply;
  uint32_t lastAppend = UINT32_MAX;
  uint8_t lastDirectMask = 0;
  void note(std::string method, const Control &control) {
    calls.push_back({std::move(method), control.transport, control.deadline, control.helperBootDeadlineMicros});
  }
  CoTryTask<EcReadResult> authorizedReadEcFragmentControlled(EcAuthorizedReadReq, Control c) override {
    note("read", c);
    co_return makeError(StatusCode::kNotImplemented);
  }
  CoTryTask<EcReadBlockResultV2> readEcBlockV2Controlled(EcReadBlockV2Req, Control c) override {
    note("block", c);
    co_return makeError(StatusCode::kNotImplemented);
  }
  CoTryTask<EcStageStateV2> beginEcStageV2Controlled(EcBeginStageV2Req, Control c) override {
    note("begin", c);
    if (beginError) {
      const auto code = *beginError;
      beginError.reset();
      co_return makeError(code);
    }
    if (beginReply) co_return *beginReply;
    co_return makeError(StorageCode::kEcSealOutcomeUnknown);
  }
  CoTryTask<EcStageStateV2> queryEcStageV2Controlled(EcQueryStageV2Req, Control c) override {
    note("query", c);
    if (queryError) co_return makeError(*queryError);
    if (queryReply) co_return *queryReply;
    co_return makeError(StorageCode::kEcSealOutcomeUnknown);
  }
  CoTryTask<EcStageStateV2> reconcileEcStageV2Controlled(EcReconcileStageV2Req, Control c) override {
    note("reconcile", c);
    if (reconcileReply) co_return *reconcileReply;
    co_return makeError(StorageCode::kEcSealOutcomeUnknown);
  }
  CoTryTask<EcStageStateV2> appendEcStageV2Controlled(EcAppendStageV2Req request, Control c) override {
    note("append", c);
    lastAppend = request.blockIndex;
    if (appendReply) co_return *appendReply;
    co_return makeError(StorageCode::kEcSealOutcomeUnknown);
  }
  CoTryTask<EcFragmentReceiptV2> sealEcStageV2Controlled(EcSealStageV2Req, Control c) override {
    note("seal", c);
    co_return makeError(StorageCode::kEcSealOutcomeUnknown);
  }
  CoTryTask<EcHelperHopResult> executeEcHelper(EcHelperHopReq request, Control c) override {
    note("helper", c);
    calls.back().wireMillis = request.deadlineUnixMillis;
    EXPECT_GT(request.deadlineUnixMillis, 0u);
    co_return makeError(StatusCode::kNotImplemented);
  }
  CoTryTask<EcHelperDirectHopResult> executeEcHelperDirect(EcHelperDirectHopReq request, Control c) override {
    note("direct", c);
    calls.back().wireMillis = request.deadlineUnixMillis;
    EXPECT_EQ(request.version, kEcHelperDirectVersion);
    EXPECT_GT(request.deadlineUnixMillis, 0u);
    co_return makeError(StorageCode::kEcSealOutcomeUnknown);
  }
  CoTryTask<EcHelperHopResult> executeClockedEcHelper(EcHelperHopReq request, Control c) override {
    note("clocked-helper", c);
    EXPECT_EQ(request.deadlineUnixMillis, 0u);
    co_return makeError(StatusCode::kNotImplemented);
  }
  CoTryTask<EcHelperDirectHopResult> executeClockedEcHelperDirect(EcHelperDirectHopReq request,
                                                                  Control c,
                                                                  bool &dispatched) override {
    note("clocked-direct", c);
    lastDirectMask = request.activeTargetMask;
    EXPECT_EQ(request.version, kEcHelperClockedDirectVersion);
    EXPECT_EQ(request.deadlineUnixMillis, 0u);
    EXPECT_FALSE(dispatched);
    dispatched = dispatchClockedDirect;
    co_return makeError(StatusCode::kIOError);
  }
};

Result<EcCapabilityV2> grant(const EcRepairPlanInput &plan, const EcRepairFragment &fragment,
                            uint16_t rights, const EcCapabilityKey &key) {
  EcGrantClaimsV2 c;
  c.identity = fragment.identity;
  c.fragmentOperationId = fragment.operationId;
  c.engineUuid = fragment.endpoint.engineUuid;
  c.targetIncarnation = fragment.endpoint.targetIncarnation;
  c.nodeId = fragment.endpoint.nodeId;
  c.chainId = fragment.endpoint.chainId;
  c.targetId = fragment.endpoint.targetId;
  c.expectedLength = fragment.integrity.wholeLength;
  c.expectedCrc32c = fragment.integrity.wholeCrc32c;
  CHECK_RESULT(digest, digestEcIntegrityV2(fragment.identity, fragment.integrity));
  c.integrityDigest = digest;
  c.ownerUid = plan.ownerUid;
  c.clientNamespace = plan.clientNamespace;
  c.scopeObject = fragment.identity.object;
  c.scopeKind = EcGrantScope::WriteOperation;
  c.scopeId = plan.operationId;
  c.rights = rights;
  c.grantId = Uuid::random();
  c.issuedAtSeconds = 1000;
  c.expiresAtSeconds = 1030;
  return signEcGrantV2(key, c, 1000);
}
EcFragmentAccessV2 access(const EcRepairFragment &fragment) {
  EcFragmentAccessV2 r;
  r.identity = fragment.identity;
  r.operationId = fragment.operationId;
  r.vChainId = {fragment.endpoint.chainId, ChainVer(1)};
  r.targetId = fragment.endpoint.targetId;
  r.integrity = fragment.integrity;
  return r;
}

struct ReceiverRepairAuthority {
  EcRepairNativeBindings bindings;
  std::array<EcHelperCapability, 10> helpers;
  std::optional<EcHelperDirectDelegation> direct;
};
Result<VerifiedEcStageClock> receiverSample(const EcCapabilityKey &key, NodeId node) {
  EcStageClockReq request;
  request.nodeId = node;
  request.nonce = Uuid::random();
  request.lifetimeMicros = 30'000'000;
  const auto start = (uint64_t(node.toUnderType()) + 1) * 100'000'000;
  EcDataWindow window{Uuid::from(156, node.toUnderType()), start, start + request.lifetimeMicros};
  CHECK_RESULT(signedSample, signEcStageClockSample(key, request, window));
  return verifyEcStageClockSample(key, signedSample, request);
}
Result<ReceiverRepairAuthority> receiverAuthority(const EcRepairPlan &plan, const EcHelperKey &helper,
                                                  bool direct, uint16_t targetRights = kEcGrantAllRightsV2,
                                                  std::optional<Uuid> sourcePin = std::nullopt) {
  if (sourcePin && direct) return makeError(StatusCode::kInvalidArg);
  std::array<uint8_t, 32> secret;
  secret.fill(71);
  EcCapabilityKey dataKey(secret);
  const auto sample = [&](NodeId node) { return receiverSample(dataKey, node); };
  const auto data = [&](const EcRepairFragment &f, uint16_t rights,
                        std::optional<Uuid> pin = std::nullopt) -> Result<EcCapabilityV2> {
    CHECK_RESULT(old, grant(plan.input(), f, rights, dataKey));
    CHECK_RESULT(clock, sample(f.endpoint.nodeId));
    if (pin) {
      EcGrantBindingV2 binding = old.claims;
      binding.scopeKind = EcGrantScope::ReadPin;
      binding.scopeId = *pin;
      return signEcFileSourceReadGrant(dataKey, clock, binding, *pin, 30);
    }
    return signEcStageGrant(dataKey, clock, old.claims, rights, 30);
  };
  ReceiverRepairAuthority result;
  std::array<EcCapabilityV2, 10> reads;
  for (size_t i = 0; i != reads.size(); ++i) {
    CHECK_RESULT(read, data(plan.input().sources[i], uint16_t(EcGrantRightV2::ReadBlock), sourcePin));
    reads[i] = read;
    result.bindings.sources[i] = {access(plan.input().sources[i]), 0, std::move(read)};
  }
  std::array<EcCapabilityV2, 2> append{}, query{};
  for (size_t i = 0; i != plan.input().targetCount; ++i) {
    const auto &target = plan.input().targets[i];
    CHECK_RESULT(writer, data(target, targetRights));
    result.bindings.targets[i] = {access(target), std::move(writer)};
    if (direct) {
      CHECK_RESULT(a, data(target, uint16_t(EcGrantRightV2::Append)));
      CHECK_RESULT(q, data(target, uint16_t(EcGrantRightV2::Query)));
      append[i] = std::move(a);
      query[i] = std::move(q);
    }
  }
  if (sourcePin) return result;  // Client execution has no helper authority.
  const auto mask = uint16_t((uint32_t{1} << plan.blockCount()) - 1);
  if (direct) {
    CHECK_RESULT(last, sample(plan.input().sources[9].endpoint.nodeId));
    CHECK_RESULT(delegation, issueEcReceiverDirectDelegation(helper, plan, append, query, mask, last, 30));
    result.direct = std::move(delegation);
  }
  CHECK_RESULT(batch, digestEcHelperBatch(plan, reads, result.direct ? &*result.direct : nullptr));
  for (uint8_t i = 0; i != result.helpers.size(); ++i) {
    CHECK_RESULT(clock, sample(plan.input().sources[i].endpoint.nodeId));
    CHECK_RESULT(h, signEcReceiverHelperGrant(helper, plan, i, mask, clock, 30, batch));
    result.helpers[i] = std::move(h);
  }
  return result;
}

Result<std::unique_ptr<EcHelperKey>> receiverHelperKey(const Path &directory) {
  const auto path = std::filesystem::path(directory.string()) / "receiver-helper.key";
  std::array<uint8_t, 32> secret;
  secret.fill(72);
  std::ofstream out(path, std::ios::binary);
  out.write(reinterpret_cast<const char *>(secret.data()), secret.size());
  out.close();
  if (!out.good() || ::chmod(path.c_str(), 0600)) return makeError(StatusCode::kIOError);
  return EcHelperKey::loadFile(path);
}

struct FullRepairAuthority {
  meta::EcFileRepairAccess access;
  EcTreeRepairRun run;
  meta::EcFileRepairRecord record;
  std::optional<EcHelperDirectDelegation> direct;
};
// A full replacement envelope retains all twelve old and new allocations.
// Real public signers create its temporary credentials; no Meta commit or
// successful Storage I/O is simulated by this shape/adapter fixture.
Result<FullRepairAuthority> fullRepairAuthority(bool receiver, meta::EcFileRepairMode mode,
                                               bool pair, const EcHelperKey &helper) {
  const auto data = repair_test::makeData(17, pair ? std::vector<uint16_t>{0, 11} : std::vector<uint16_t>{0});
  FullRepairAuthority out;
  auto &a = out.access;
  auto &p = a.plan;
  p = data.input;
  auto &i = out.run.intent;
  i.object = {meta::InodeId(15801), p.sources[0].identity.object};
  i.owner = {p.ownerUid, p.clientNamespace};
  i.child = p.operationId;
  i.sourcePin = Uuid::random();
  i.expectedEpoch = p.baseEpoch;
  i.stripe = p.sources[0].identity.stripe;
  i.replacementMask = pair ? 0x801 : 1;
  i.mode = mode;
  i.selection.planId = p.planId;
  i.selection.maxBlocksInFlight = p.maxBlocksInFlight;
  for (size_t n = 0; n != p.sources.size(); ++n) i.selection.sourceOrder[n] = p.sources[n].identity.shard;
  out.record.intent = i;
  auto &old = out.record.child.source;
  old.kind = meta::EcTreeSlotKind::Data;
  old.stripe = i.stripe;
  old.revision = p.baseRevision;
  old.generation = p.sources[0].identity.generation;
  old.logicalLength = p.logicalLength;
  old.contentSha256 = p.logicalSha256;
  std::array<EcRepairFragment, 12> sources{}, targets{};
  p.operationEndpoints = {};
  p.operationEndpointCount = 0;
  const auto bind = [&](const EcRepairFragment &f, meta::EcV2AllocationBinding &b) {
    b.object = i.object;
    b.fragment.identity = f.identity;
    b.fragment.operation = f.operationId;
    b.fragment.integrity = f.integrity;
    b.fragment.placement = {f.endpoint.chainId, f.endpoint.targetId, f.endpoint.nodeId};
    b.engineUuid = f.endpoint.engineUuid;
    b.targetIncarnation = f.endpoint.targetIncarnation;
    b.writer = {i.owner.uid, f.writerNamespace};
  };
  const auto baseIdentity = data.input.sources[0].identity;
  for (size_t n = 0; n != sources.size(); ++n) {
    auto &s = sources[n];
    s.identity = baseIdentity;
    s.identity.shard = static_cast<uint16_t>(n);
    s.identity.allocation = Uuid::random();
    s.operationId = Uuid::random();
    s.writerNamespace = Uuid::random();
    s.endpoint = {NodeId(100 + n), ChainId(200 + n), TargetId(300 + n), Uuid::random(), Uuid::random()};
    CHECK_RESULT(integrity, computeEcIntegrity(s.identity, data.shards[n]));
    s.integrity = integrity;
    bind(s, a.sources[n]);
    p.operationEndpoints[p.operationEndpointCount++] = s.endpoint;
    auto &t = targets[n];
    t = s;
    t.identity.allocation = Uuid::random();
    t.operationId = i.child;
    t.writerNamespace = i.owner.client;
    t.endpoint = {NodeId(500 + n), ChainId(600 + n), TargetId(700 + n), Uuid::random(), Uuid::random()};
    bind(t, a.targets[n]);
    p.operationEndpoints[p.operationEndpointCount++] = t.endpoint;
  }
  for (size_t n = 0; n != p.sources.size(); ++n) p.sources[n] = sources[i.selection.sourceOrder[n]];
  size_t target = 0;
  for (size_t n = 0; n != targets.size(); ++n)
    if (i.replacementMask & (uint16_t{1} << n)) p.targets[target++] = targets[n];
  CHECK_RESULT(plan, EcRepairPlan::create(p));
  std::array<uint8_t, 32> secret;
  secret.fill(71);
  EcCapabilityKey key(secret);
  for (size_t n = 0; n != sources.size(); ++n) {
    if (!receiver || !(i.replacementMask & (uint16_t{1} << n))) {
      CHECK_RESULT(read, grant(p, sources[n], uint16_t(EcGrantRightV2::ReadBlock), key));
      read.claims.scopeKind = EcGrantScope::ReadPin;
      read.claims.scopeId = i.sourcePin;
      if (receiver) {
        CHECK_RESULT(sample, receiverSample(key, sources[n].endpoint.nodeId));
        CHECK_RESULT(signedRead, signEcFileSourceReadGrant(key, sample, read.claims, i.sourcePin, 30));
        a.reads[n] = std::move(signedRead);
      } else {
        CHECK_RESULT(signedRead, signEcGrantV2(key, read.claims, 1000));
        a.reads[n] = std::move(signedRead);
      }
    }
    CHECK_RESULT(write, grant(p, targets[n], kEcGrantAllRightsV2, key));
    if (receiver) {
      CHECK_RESULT(sample, receiverSample(key, targets[n].endpoint.nodeId));
      CHECK_RESULT(signedWrite, signEcStageGrant(key, sample, write.claims, kEcGrantAllRightsV2, 30));
      a.writes[n] = std::move(signedWrite);
    } else {
      a.writes[n] = std::move(write);
    }
  }
  const bool helpers = mode == meta::EcFileRepairMode::HelperChain || mode == meta::EcFileRepairMode::HelperChainDirect;
  const bool direct = mode == meta::EcFileRepairMode::HelperChainDirect;
  if (receiver) {
    CHECK_RESULT(selected, receiverAuthority(*plan, helper, direct));
    for (size_t n = 0; n != a.pipelineReads.size(); ++n) a.pipelineReads[n] = selected.bindings.sources[n].grant;
    if (helpers) a.helpers = std::move(selected.helpers);
    out.direct = std::move(selected.direct);
  } else {
    if (helpers) a.helpers.emplace();
    for (size_t n = 0; n != a.pipelineReads.size(); ++n) {
      CHECK_RESULT(read, grant(p, p.sources[n], uint16_t(EcGrantRightV2::ReadBlock), key));
      a.pipelineReads[n] = std::move(read);
      if (helpers) {
        CHECK_RESULT(claims, makeEcHelperClaims(*plan, static_cast<uint8_t>(n), 1, 1000, 30));
        CHECK_RESULT(h, signEcHelperGrant(helper, claims, 1000));
        (*a.helpers)[n] = std::move(h);
      }
    }
    if (direct) {
      std::array<EcCapabilityV2, 2> append{}, query{};
      for (size_t n = 0; n != p.targetCount; ++n) {
        CHECK_RESULT(appended, grant(p, p.targets[n], uint16_t(EcGrantRightV2::Append), key));
        CHECK_RESULT(q, grant(p, p.targets[n], uint16_t(EcGrantRightV2::Query), key));
        append[n] = std::move(appended);
        query[n] = std::move(q);
      }
      CHECK_RESULT(delegation, issueEcHelperDirectDelegation(helper, *plan, append, query, 1, 1000, 30));
      out.direct = std::move(delegation);
    }
  }
  return out;
}
Result<std::shared_ptr<NativeEcRepairTransport>> fullNative(
    const FullRepairAuthority &a, const std::shared_ptr<const EcRepairPlan> &plan,
    std::shared_ptr<CapturingStorage> client) {
  EcRepairNativeBindings bindings;
  for (size_t n = 0; n != bindings.sources.size(); ++n)
    bindings.sources[n] = {access(plan->input().sources[n]), 0, a.access.pipelineReads[n]};
  for (size_t n = 0; n != plan->input().targetCount; ++n) {
    const auto &t = plan->input().targets[n];
    bindings.targets[n] = {access(t), a.access.writes[t.identity.shard]};
  }
  return NativeEcRepairTransport::create(plan, std::move(client), std::move(bindings), a.access.helpers,
                                          nullptr, a.direct, Policy::TcpOnly);
}

TEST(TestEcNativeTransportPolicy, ParserAndPublicControlRejectImplicitSelection) {
  ASSERT_OK(parseEcStorageTransport("tcp"));
  ASSERT_OK(parseEcStorageTransport("rdma"));
  EXPECT_EQ(*parseEcStorageTransport("tcp"), Policy::TcpOnly);
  EXPECT_EQ(*parseEcStorageTransport("rdma"), Policy::RdmaOnly);
  for (auto value : {"", "automatic", "TCP", "rdma ", "other"}) {
    ASSERT_ERROR(parseEcStorageTransport(value), StatusCode::kInvalidConfig);
  }
  folly::CPUThreadPoolExecutor pool(1);
  EcStripeClient::Limits limits;
  auto core = std::make_shared<detail::EcStripeClientCore>(
      nullptr, nullptr, nullptr, flat::UserInfo{}, Uuid::random(), pool, limits);
  EcStripeControl c{std::chrono::steady_clock::now() + std::chrono::seconds(10), {}};
  EXPECT_EQ(c.transport, Policy::TcpOnly);
  for (auto policy : {Policy::TcpOnly, Policy::RdmaOnly}) {
    c.transport = policy;
    ASSERT_OK(core->validControl(c));
  }
  for (auto policy : {Policy::Automatic, static_cast<Policy>(255)}) {
    c.transport = policy;
    meta::CreateEcFileV2Req request;
    request.uuid = Uuid::random();
    // A metadata call would dereference nullptr. Rejection must precede it.
    ASSERT_ERROR(blockingWait(core->createOwned(request, c)), StatusCode::kInvalidArg);
  }
  blockingWait(detail::EcStripeClientCore::close(core));
}

TEST(TestEcNativeTransportPolicy, ReadAdaptersPreservePolicyAndRejectInvalidBeforeDispatch) {
  auto mgmtd = hf3fs::tests::FakeMgmtdClient::create({}, 1, 0);
  storage::client::StorageClient::Config config;
  auto client = std::make_shared<CapturingStorage>(ClientId::random(), config, *mgmtd);
  EcReadControl control{std::chrono::steady_clock::now() + std::chrono::seconds(10), {}};
  NativeEcReadTransport defaultRead(client);
  NativeEcBlockTransport defaultBlock(client);
  EXPECT_FALSE(blockingWait(defaultRead.read({}, control)));
  EXPECT_FALSE(blockingWait(defaultBlock.read({}, control)));
  ASSERT_EQ(client->calls.size(), 2u);
  for (const auto &call : client->calls) EXPECT_EQ(call.transport, Policy::TcpOnly);
  for (auto policy : {Policy::TcpOnly, Policy::RdmaOnly}) {
    client->calls.clear();
    NativeEcReadTransport read(client, policy);
    NativeEcBlockTransport block(client, nullptr, policy);
    EXPECT_FALSE(blockingWait(read.read({}, control)));
    EXPECT_FALSE(blockingWait(block.read({}, control)));
    ASSERT_EQ(client->calls.size(), 2u);
    for (const auto &call : client->calls) {
      EXPECT_EQ(call.transport, policy);
      EXPECT_EQ(call.deadline, control.deadline);
    }
  }
  for (auto policy : {Policy::Automatic, static_cast<Policy>(255)}) {
    client->calls.clear();
    NativeEcReadTransport read(client, policy);
    NativeEcBlockTransport block(client, nullptr, policy);
    ASSERT_ERROR(blockingWait(read.read({}, control)), StatusCode::kInvalidArg);
    ASSERT_ERROR(blockingWait(block.read({}, control)), StatusCode::kInvalidArg);
    EXPECT_TRUE(client->calls.empty());
  }
}

TEST(TestEcNativeTransportPolicy, RepairPolicyReachesRecoveryStagesAndBothHelperModes) {
  auto mgmtd = hf3fs::tests::FakeMgmtdClient::create({}, 1, 0);
  storage::client::StorageClient::Config config;
  auto client = std::make_shared<CapturingStorage>(ClientId::random(), config, *mgmtd);
  const auto data = repair_test::makeData(17);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  std::array<uint8_t, 32> secret;
  secret.fill(71);
  EcCapabilityKey key(secret);
  folly::test::TemporaryDirectory directory;
  const auto keyPath = std::filesystem::path(directory.path().string()) / "helper.key";
  {
    std::ofstream out(keyPath, std::ios::binary);
    out.write(reinterpret_cast<const char *>(secret.data()), secret.size());
    out.close();
    ASSERT_TRUE(out.good());
  }
  ASSERT_EQ(::chmod(keyPath.c_str(), 0600), 0);
  auto helperKey = EcHelperKey::loadFile(keyPath);
  ASSERT_OK(helperKey);
  EcRepairNativeBindings bindings;
  std::array<EcHelperCapability, 10> helpers;
  for (size_t i = 0; i != 10; ++i) {
    auto read = grant(data.input, data.input.sources[i], uint16_t(EcGrantRightV2::ReadBlock), key);
    ASSERT_OK(read);
    bindings.sources[i].request = access(data.input.sources[i]);
    bindings.sources[i].grant = *read;
    auto claims = makeEcHelperClaims(**plan, i, 1, 1000, 30);
    ASSERT_OK(claims);
    auto helper = signEcHelperGrant(**helperKey, *claims, 1000);
    ASSERT_OK(helper);
    helpers[i] = *helper;
  }
  std::array<EcCapabilityV2, 2> append, query;
  for (size_t i = 0; i != data.input.targetCount; ++i) {
    auto stage = grant(data.input, data.input.targets[i], kEcGrantAllRightsV2, key);
    auto a = grant(data.input, data.input.targets[i], uint16_t(EcGrantRightV2::Append), key);
    auto q = grant(data.input, data.input.targets[i], uint16_t(EcGrantRightV2::Query), key);
    ASSERT_OK(stage);
    ASSERT_OK(a);
    ASSERT_OK(q);
    bindings.targets[i].request = access(data.input.targets[i]);
    bindings.targets[i].grant = *stage;
    append[i] = *a;
    query[i] = *q;
  }
  auto direct = issueEcHelperDirectDelegation(**helperKey, **plan, append, query, 1, 1000, 30);
  ASSERT_OK(direct);
  EcRepairControl control{std::chrono::steady_clock::now() + std::chrono::seconds(30), {}};
  storage::client::StorageClient::Config legacyConfig;
  legacyConfig.set_ec_helper_clock_handshake(false);
  auto legacy = std::make_shared<CapturingStorage>(ClientId::random(), legacyConfig, *mgmtd);
  for (bool clocked : {true, false}) {
    SCOPED_TRACE(clocked ? "default handshake" : "legacy deadline");
    const auto &sdk = clocked ? client : legacy;
    ASSERT_EQ(sdk->useEcHelperClockHandshake(), clocked);
    auto request = control;
    if (clocked) {
      request.helperBootDeadlineMicros = storage::client::ecHelperOriginBootDeadline(control.deadline);
      ASSERT_GT(*request.helperBootDeadlineMicros, 0u);
    }
    for (auto policy : {Policy::TcpOnly, Policy::RdmaOnly}) {
      SCOPED_TRACE(policy == Policy::TcpOnly ? "tcp" : "rdma");
      auto transport = NativeEcRepairTransport::create(*plan, sdk, bindings, helpers, nullptr, *direct, policy);
      ASSERT_OK(transport);
      ASSERT_EQ((*transport)->usesHelperClockHandshake(), clocked);
      sdk->calls.clear();
      const auto &shard = data.shards[data.input.targets[0].identity.shard];
      // An explicit zero is an exhausted budget, even with a live steady
      // deadline. No first attempt can leave this fresh adapter uncertain.
      auto expired = request;
      expired.helperBootDeadlineMicros = 0;
      ASSERT_ERROR(blockingWait((*transport)->begin(*plan, 0, expired)), StorageClientCode::kTimeout);
      ASSERT_ERROR(blockingWait((*transport)->read(*plan, 0, 0, expired)), StorageClientCode::kTimeout);
      ASSERT_ERROR(blockingWait((*transport)->append(*plan, 0, 0, shard, expired)), StorageClientCode::kTimeout);
      ASSERT_ERROR(blockingWait((*transport)->seal(*plan, 0, expired)), StorageClientCode::kTimeout);
      ASSERT_ERROR(blockingWait((*transport)->helperBlock(*plan, 0, expired)), StorageClientCode::kTimeout);
      ASSERT_ERROR(blockingWait((*transport)->helperDirectBlock(*plan, 0, expired)), StorageClientCode::kTimeout);
      ASSERT_TRUE(sdk->calls.empty());
      ASSERT_ERROR(blockingWait((*transport)->begin(*plan, 0, request)), StorageCode::kEcSealOutcomeUnknown);
      EXPECT_FALSE(blockingWait((*transport)->read(*plan, 0, 0, request)));
      EXPECT_FALSE(blockingWait((*transport)->append(*plan, 0, 0, shard, request)));
      EXPECT_FALSE(blockingWait((*transport)->seal(*plan, 0, request)));
      ASSERT_ERROR(blockingWait((*transport)->helperBlock(*plan, 0, request)), StatusCode::kNotImplemented);
      ASSERT_ERROR(blockingWait((*transport)->helperDirectBlock(*plan, 0, request)), StorageCode::kEcSealOutcomeUnknown);
      const std::vector<std::string> expected{"begin", "query", "reconcile", "block", "append", "seal",
                                              clocked ? "clocked-helper" : "helper",
                                              clocked ? "clocked-direct" : "direct"};
      ASSERT_EQ(sdk->calls.size(), expected.size());
      for (size_t i = 0; i != expected.size(); ++i) {
        EXPECT_EQ(sdk->calls[i].method, expected[i]);
        EXPECT_EQ(sdk->calls[i].transport, policy);
        EXPECT_EQ(sdk->calls[i].deadline, request.deadline);
        EXPECT_EQ(sdk->calls[i].helperBootDeadlineMicros, request.helperBootDeadlineMicros);
      }
      if (!clocked) {
        // An earlier local boot deadline must cap the transmitted budget,
        // including the deadline bound into a direct request's context.
        auto limited = request;
        const auto boot = ecHelperBootMicros();
        ASSERT_TRUE(boot);
        limited.helperBootDeadlineMicros = *boot + 2'000'000;
        sdk->calls.clear();
        ASSERT_ERROR(blockingWait((*transport)->helperBlock(*plan, 0, limited)), StatusCode::kNotImplemented);
        ASSERT_ERROR(blockingWait((*transport)->helperDirectBlock(*plan, 0, limited)),
                     StorageCode::kEcSealOutcomeUnknown);
        ASSERT_EQ(sdk->calls.size(), 2u);
        for (const auto &call : sdk->calls) {
          EXPECT_EQ(call.helperBootDeadlineMicros, limited.helperBootDeadlineMicros);
          EXPECT_GT(call.wireMillis, 0u);
          EXPECT_LE(call.wireMillis, EcHelperDeadline::wallMillis() + 2000);
        }
        continue;
      }

      // Begin above already left an unconfirmed mutation. Start clean to
      // distinguish a failed preparation from a lost reply after dispatch.
      auto fresh = NativeEcRepairTransport::create(*plan, sdk, bindings, helpers, nullptr, *direct, policy);
      ASSERT_OK(fresh);
      sdk->calls.clear();
      sdk->dispatchClockedDirect = false;
      ASSERT_ERROR(blockingWait((*fresh)->helperDirectBlock(*plan, 0, request)), StatusCode::kIOError);
      sdk->dispatchClockedDirect = true;
      ASSERT_ERROR(blockingWait((*fresh)->helperDirectBlock(*plan, 0, request)), StorageCode::kEcSealOutcomeUnknown);
      sdk->dispatchClockedDirect = false;
      ASSERT_ERROR(blockingWait((*fresh)->helperDirectBlock(*plan, 0, request)), StorageCode::kEcSealOutcomeUnknown);
      // Expiry cannot resolve the earlier dispatched write or send a new one.
      ASSERT_ERROR(blockingWait((*fresh)->helperDirectBlock(*plan, 0, expired)), StorageCode::kEcSealOutcomeUnknown);
      ASSERT_ERROR(blockingWait((*fresh)->seal(*plan, 0, expired)), StorageCode::kEcSealOutcomeUnknown);
      ASSERT_EQ(sdk->calls.size(), 3u);
      for (const auto &call : sdk->calls) {
        EXPECT_EQ(call.method, "clocked-direct");
        EXPECT_EQ(call.transport, policy);
        EXPECT_EQ(call.deadline, request.deadline);
        EXPECT_EQ(call.helperBootDeadlineMicros, request.helperBootDeadlineMicros);
      }
    }
  }
  auto transport = NativeEcRepairTransport::create(*plan, client, bindings, helpers, nullptr, *direct, Policy::TcpOnly);
  ASSERT_OK(transport);
  const auto &target = data.input.targets[0];
  EcStageStateV2 state;
  state.receipt = {kEcGrantVersionV2, target.identity, target.operationId, target.endpoint.engineUuid,
                   target.endpoint.targetIncarnation, bindings.targets[0].request.vChainId, target.endpoint.targetId,
                   target.integrity.wholeLength, target.integrity.wholeCrc32c, target.integrity.root};
  state.state = 1;
  state.revision = 1;
  state.needsReconcile = false;
  client->beginReply = state;
  // Even the initial reservation must surface an unconfirmed barrier.
  client->calls.clear();
  ASSERT_ERROR(blockingWait((*transport)->begin(*plan, 0, control)), StorageCode::kEcSealOutcomeUnknown);
  ASSERT_EQ(client->calls.size(), 2);
  EXPECT_EQ(client->calls.back().method, "reconcile");
  client->reconcileReply = state;
  client->calls.clear();
  ASSERT_OK(blockingWait((*transport)->begin(*plan, 0, control)));
  ASSERT_EQ(client->calls.size(), 2);
  EXPECT_EQ(client->calls[0].method, "begin");
  EXPECT_EQ(client->calls[1].method, "reconcile");

  // A reply from a different incarnation cannot confirm this reservation,
  // even when its logical identity and empty prefix otherwise match.
  client->reconcileReply->receipt.targetIncarnation.data[0] ^= 1;
  client->calls.clear();
  ASSERT_ERROR(blockingWait((*transport)->begin(*plan, 0, control)), StorageCode::kEcSealOutcomeUnknown);
  ASSERT_EQ(client->calls.size(), 2);
  EXPECT_EQ(client->calls.back().method, "reconcile");
  // A confirmed terminal abort is final. The repair adapter cannot reopen it.
  client->reconcileReply = state;
  client->reconcileReply->state = 3;
  client->reconcileReply->revision = 2;
  client->calls.clear();
  ASSERT_ERROR(blockingWait((*transport)->begin(*plan, 0, control)), StatusCode::kInvalidArg);
  ASSERT_EQ(client->calls.size(), 2);
  EXPECT_EQ(client->calls.back().method, "reconcile");

  // An existing pending write still takes the full recovery path.
  state.revision = 2;
  state.pendingBlock = true;
  client->beginReply = state;
  client->reconcileReply = state;
  client->calls.clear();
  ASSERT_OK(blockingWait((*transport)->begin(*plan, 0, control)));
  ASSERT_EQ(client->calls.size(), 3);
  EXPECT_EQ(client->calls[1].method, "query");
  EXPECT_EQ(client->calls[2].method, "reconcile");
  ASSERT_ERROR(NativeEcRepairTransport::create(*plan, client, bindings, helpers, nullptr, std::nullopt,
                                                Policy::TcpOnly, true), StatusCode::kInvalidArg);
  auto suffix = NativeEcRepairTransport::create(*plan, client, bindings, helpers, nullptr, *direct,
                                                Policy::TcpOnly, true);
  ASSERT_OK(suffix);
  // The entire 17-byte tail is complete, but still unsealed. Even a
  // no-transfer block must validate the plan, index and original budgets.
  state.pendingBlock = false;
  state.revision = 3;
  state.prefixBytes = target.integrity.wholeLength;
  for (uint8_t i = 0; i != data.input.targetCount; ++i) {
    state.receipt = repair_test::receipt(data.input.targets[i]);
    client->beginReply = state;
    client->reconcileReply = state;
    ASSERT_OK(blockingWait((*suffix)->begin(*plan, i, control)));
  }
  client->calls.clear();
  ASSERT_OK(blockingWait((*suffix)->helperDirectBlock(*plan, 0, control)));
  ASSERT_ERROR(blockingWait((*suffix)->helperDirectBlock(*plan, 1, control)), StatusCode::kInvalidArg);
  auto other = data.input;
  other.planId = Uuid::random();
  auto unrelated = EcRepairPlan::create(other);
  ASSERT_OK(unrelated);
  ASSERT_ERROR(blockingWait((*suffix)->helperDirectBlock(*unrelated, 0, control)), StatusCode::kInvalidArg);
  auto late = control;
  late.helperBootDeadlineMicros = 0;
  ASSERT_ERROR(blockingWait((*suffix)->helperDirectBlock(*plan, 0, late)), StorageClientCode::kTimeout);
  late.deadline = std::chrono::steady_clock::now();
  ASSERT_ERROR(blockingWait((*suffix)->helperDirectBlock(*plan, 0, late)), StorageClientCode::kTimeout);
  CancellationSource canceled;
  canceled.requestCancellation();
  ASSERT_ERROR(blockingWait((*suffix)->helperDirectBlock(*plan, 0, {control.deadline, canceled.getToken()})),
               StorageClientCode::kRequestCanceled);
  EXPECT_TRUE(client->calls.empty());

  // A new attempt must discard the previous snapshot. A failed barrier
  // cannot leave a skip decision available for a later call.
  state.receipt = repair_test::receipt(target);
  client->beginReply = state;
  client->reconcileReply = state;
  for (auto code : {StatusCode::kTokenMismatch, StorageClientCode::kProtocolMismatch}) {
    client->calls.clear();
    client->beginError = code;
    ASSERT_ERROR(blockingWait((*suffix)->begin(*plan, 0, control)), StorageCode::kEcSealOutcomeUnknown);
    ASSERT_EQ(client->calls.size(), 1u);
    EXPECT_EQ(client->calls.front().method, "begin");
    client->calls.clear();
    client->queryError = code;
    ASSERT_ERROR(blockingWait((*suffix)->begin(*plan, 0, control)), StorageCode::kEcSealOutcomeUnknown);
    ASSERT_EQ(client->calls.size(), 2u);
    EXPECT_EQ(client->calls.back().method, "query");
    client->queryError.reset();
  }
  for (auto code : {StorageCode::kEcSealOutcomeUnknown, StorageCode::kChecksumMismatch}) {
    client->calls.clear();
    client->beginError = code;
    ASSERT_OK(blockingWait((*suffix)->begin(*plan, 0, control)));
    ASSERT_EQ(client->calls.size(), 4u);
    EXPECT_EQ(client->calls[0].method, "begin");
    EXPECT_EQ(client->calls[1].method, "query");
    EXPECT_EQ(client->calls[2].method, "reconcile");
    EXPECT_EQ(client->calls[3].method, "begin");
    for (const auto &call : client->calls) EXPECT_EQ(call.deadline, control.deadline);
  }
  // A later observation cannot silently upgrade the confirmed revision.
  client->beginError = StorageCode::kEcSealOutcomeUnknown;
  ++client->beginReply->revision;
  client->calls.clear();
  ASSERT_ERROR(blockingWait((*suffix)->begin(*plan, 0, control)), StorageCode::kEcSealOutcomeUnknown);
  ASSERT_EQ(client->calls.size(), 4u);
  client->beginReply = state;
  client->queryReply = state;
  client->queryReply->state = 2;
  ASSERT_ERROR(blockingWait((*suffix)->begin(*plan, 0, control)), StorageCode::kEcSealOutcomeUnknown);
  client->queryReply.reset();
  client->beginReply->prefixBytes = 0;
  client->beginReply->pendingBlock = true;
  ASSERT_ERROR(blockingWait((*suffix)->begin(*plan, 0, control)), StorageCode::kEcSealOutcomeUnknown);
  client->beginReply = state;
  client->beginReply->state = 2;
  ++client->reconcileReply->revision;
  ASSERT_ERROR(blockingWait((*suffix)->begin(*plan, 0, control)), StorageCode::kEcSealOutcomeUnknown);
  client->beginReply = state;
  for (auto fault : {0, 1, 2, 3, 4}) {
    SCOPED_TRACE(fault);
    client->reconcileReply = state;
    switch (fault) {
      case 0: client->reconcileReply->needsReconcile = true; break;
      case 1: client->reconcileReply->receipt.integrityRoot[0] ^= 1; break;
      case 2: client->reconcileReply->receipt.identity.allocation = Uuid::random(); break;
      case 3: --client->reconcileReply->revision; break;
      case 4: client->reconcileReply->prefixBytes = 0; break;
    }
    ASSERT_ERROR(blockingWait((*suffix)->begin(*plan, 0, control)), StorageCode::kEcSealOutcomeUnknown);
    client->calls.clear();
    ASSERT_ERROR(blockingWait((*suffix)->helperDirectBlock(*plan, 0, control)), StorageCode::kEcSealOutcomeUnknown);
    ASSERT_EQ(client->calls.size(), 1u);
    EXPECT_EQ(client->calls[0].method, "clocked-direct");
  }
  for (auto policy : {Policy::Automatic, static_cast<Policy>(255)}) {
    client->calls.clear();
    ASSERT_ERROR(NativeEcRepairTransport::create(*plan, client, bindings, helpers, nullptr, *direct, policy),
                 StatusCode::kInvalidArg);
    EXPECT_TRUE(client->calls.empty());
  }
}

TEST(TestEcNativeTransportPolicy, PendingIntentResumesAtTheFirstUnconfirmedBlock) {
  auto mgmtd = hf3fs::tests::FakeMgmtdClient::create({}, 1, 0);
  storage::client::StorageClient::Config config;
  auto client = std::make_shared<CapturingStorage>(ClientId::random(), config, *mgmtd);
  auto data = repair_test::makeData(kEcIntegrityBlockBytes + 37, {0});
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  std::array<uint8_t, 32> secret;
  secret.fill(71);
  EcCapabilityKey key(secret);
  EcRepairNativeBindings bindings;
  for (size_t i = 0; i != data.input.sources.size(); ++i) {
    const auto &source = data.input.sources[i];
    auto read = grant(data.input, source, uint16_t(EcGrantRightV2::ReadBlock), key);
    ASSERT_OK(read);
    bindings.sources[i].request = access(source);
    bindings.sources[i].grant = *read;
  }
  const auto &target = data.input.targets[0];
  auto write = grant(data.input, target, kEcSharedRepairTargetRights, key);
  ASSERT_OK(write);
  bindings.targets[0] = {access(target), *write};
  auto repair = NativeEcRepairTransport::create(*plan, client, bindings);
  ASSERT_OK(repair);
  EcRepairControl control{std::chrono::steady_clock::now() + std::chrono::seconds(30), {}};
  EcStageStateV2 pending;
  pending.receipt = repair_test::receipt(target);
  pending.state = 1;
  pending.revision = 4;
  pending.prefixBytes = kEcIntegrityBlockBytes;
  pending.pendingBlock = true;
  pending.needsReconcile = true;
  client->beginReply = client->queryReply = pending;
  pending.needsReconcile = false;
  client->reconcileReply = pending;
  ASSERT_OK(blockingWait((*repair)->begin(*plan, 0, control)));
  EXPECT_EQ((*repair)->clientResumeBlock(), 0u);
  ASSERT_EQ(client->calls.size(), 3u);
  EXPECT_EQ(client->calls[1].method, "query");
  EXPECT_EQ(client->calls[2].method, "reconcile");
  client->calls.clear();

  // A duplicate would return the unchanged pending status. The client must
  // still validate the reconstructed bytes before omitting this append.
  client->appendReply = pending;
  auto first = repair_test::blockBytes(data, target, 0);
  ASSERT_OK(blockingWait((*repair)->append(*plan, 0, 0, first, control)));
  first[0] ^= 1;
  EXPECT_FALSE(blockingWait((*repair)->append(*plan, 0, 0, first, control)));
  ASSERT_TRUE(client->calls.empty());
  client->appendReply->pendingBlock = false;
  client->appendReply->revision = 5;
  client->appendReply->prefixBytes = target.integrity.wholeLength;
  const auto tail = repair_test::blockBytes(data, target, 1);
  ASSERT_OK(blockingWait((*repair)->append(*plan, 0, 1, tail, control)));
  ASSERT_EQ(client->calls.size(), 1u);
  EXPECT_EQ(client->lastAppend, 1u);

  // Starting over invalidates this attempt's snapshot before any RPC.
  client->reconcileReply->receipt.identity.allocation = Uuid::random();
  ASSERT_ERROR(blockingWait((*repair)->begin(*plan, 0, control)), StorageCode::kEcSealOutcomeUnknown);
  client->calls.clear();
  client->appendReply = pending;
  ASSERT_ERROR(blockingWait((*repair)->append(*plan, 0, 0, repair_test::blockBytes(data, target, 0), control)),
               StorageCode::kEcSealOutcomeUnknown);
  EXPECT_EQ(client->lastAppend, 0u);
  ASSERT_EQ(client->calls.size(), 1u);
}

TEST(TestEcNativeTransportPolicy, ClientResumeUsesTheShortestReconciledPrefixOfThisAttempt) {
  auto mgmtd = hf3fs::tests::FakeMgmtdClient::create({}, 1, 0);
  storage::client::StorageClient::Config config;
  auto client = std::make_shared<CapturingStorage>(ClientId::random(), config, *mgmtd);
  const auto data = repair_test::makeData(3 * kEcIntegrityBlockBytes + 37);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  std::array<uint8_t, 32> secret;
  secret.fill(1);
  EcCapabilityKey key(secret);
  const auto pin = Uuid::random();
  EcRepairControl control{std::chrono::steady_clock::now() + std::chrono::seconds(30), {}};
  for (bool pinned : {false, true}) {
    SCOPED_TRACE(pinned);
    EcRepairNativeBindings bindings;
    for (size_t i = 0; i < data.input.sources.size(); ++i) {
      const auto &source = data.input.sources[i];
      auto read = grant(data.input, source, uint16_t(EcGrantRightV2::ReadBlock), key);
      ASSERT_OK(read);
      if (pinned) {
        auto claims = read->claims;
        claims.scopeKind = EcGrantScope::ReadPin;
        claims.scopeId = pin;
        read = signEcGrantV2(key, claims, 1000);
        ASSERT_OK(read);
      }
      bindings.sources[i].request = access(source);
      bindings.sources[i].grant = *read;
    }
    for (size_t i = 0; i < data.input.targetCount; ++i) {
      const auto &target = data.input.targets[i];
      auto write = grant(data.input, target, kEcSharedRepairTargetRights, key);
      ASSERT_OK(write);
      bindings.targets[i] = {access(target), *write};
    }
    auto adapter = pinned
        ? NativeEcRepairTransport::createPinned(*plan, client, bindings, pin, nullptr, Policy::TcpOnly, false, true)
        : NativeEcRepairTransport::create(*plan, client, bindings, std::nullopt, nullptr, std::nullopt,
                                          Policy::TcpOnly, true);
    ASSERT_OK(adapter);
    EXPECT_EQ((*adapter)->clientResumeBlock(), 0u);
    const auto &first = data.input.targets[0];
    const auto &second = data.input.targets[1];
    EcStageStateV2 partial;
    partial.receipt = repair_test::receipt(first);
    partial.state = 1;
    partial.revision = 7;
    partial.needsReconcile = false;
    partial.prefixBytes = 3 * kEcIntegrityBlockBytes;
    client->beginReply = client->reconcileReply = partial;
    client->calls.clear();
    ASSERT_OK(blockingWait((*adapter)->begin(*plan, 0, control)));
    ASSERT_EQ(client->calls.size(), 2u);
    EXPECT_EQ(client->calls.back().method, "reconcile");
    EXPECT_EQ((*adapter)->clientResumeBlock(), 0u);
    partial.receipt = repair_test::receipt(second);
    partial.prefixBytes = 2 * kEcIntegrityBlockBytes;
    partial.pendingBlock = true;
    partial.revision = 6;
    client->beginReply = client->queryReply = client->reconcileReply = partial;
    ASSERT_OK(blockingWait((*adapter)->begin(*plan, 1, control)));
    EXPECT_EQ((*adapter)->clientResumeBlock(), 2u);
    client->calls.clear();
    ASSERT_OK(blockingWait((*adapter)->append(*plan, 0, 2, repair_test::blockBytes(data, first, 2), control)));
    EXPECT_TRUE(client->calls.empty());

    // A sealed Begin alone cannot skip a short final block. An unconfirmed
    // or contradictory barrier must erase the older candidate immediately.
    auto sealed = partial;
    sealed.prefixBytes = second.integrity.wholeLength;
    sealed.state = 2;
    sealed.pendingBlock = false;
    sealed.revision = 10;
    client->beginReply = client->queryReply = sealed;
    client->reconcileReply.reset();
    ASSERT_ERROR(blockingWait((*adapter)->begin(*plan, 1, control)), StorageCode::kEcSealOutcomeUnknown);
    EXPECT_EQ((*adapter)->clientResumeBlock(), 0u);
    client->reconcileReply = partial;
    ASSERT_ERROR(blockingWait((*adapter)->begin(*plan, 1, control)), StorageCode::kEcSealOutcomeUnknown);
    EXPECT_EQ((*adapter)->clientResumeBlock(), 0u);
    client->reconcileReply = sealed;
    ASSERT_OK(blockingWait((*adapter)->begin(*plan, 1, control)));
    EXPECT_EQ((*adapter)->clientResumeBlock(), 3u);
    sealed.receipt = repair_test::receipt(first);
    client->beginReply = client->queryReply = client->reconcileReply = sealed;
    ASSERT_OK(blockingWait((*adapter)->begin(*plan, 0, control)));
    EXPECT_EQ((*adapter)->clientResumeBlock(), 4u);
  }
}

TEST(TestEcNativeTransportPolicy, SharedHelperBindsInheritedSourcesAndOnlyReplacementOutputs) {
  auto mgmtd = hf3fs::tests::FakeMgmtdClient::create({}, 1, 0);
  storage::client::StorageClient::Config config;
  auto client = std::make_shared<CapturingStorage>(ClientId::random(), config, *mgmtd);
  std::array<uint8_t, 32> secret;
  secret.fill(36);
  EcCapabilityKey key(secret);
  folly::test::TemporaryDirectory directory;
  const auto keyPath = std::filesystem::path(directory.path().string()) / "helper.key";
  {
    std::ofstream out(keyPath, std::ios::binary);
    out.write(reinterpret_cast<const char *>(secret.data()), secret.size());
    out.close();
    ASSERT_TRUE(out.good());
  }
  ASSERT_EQ(::chmod(keyPath.c_str(), 0600), 0);
  auto helperKey = EcHelperKey::loadFile(keyPath);
  ASSERT_OK(helperKey);
  for (const auto &erasures : {std::vector<uint16_t>{0}, std::vector<uint16_t>{0, 11}}) {
    auto p = repair_test::makeData(kEcIntegrityBlockBytes + 1, erasures).input;
    p.operationEndpoints = {};
    p.operationEndpointCount = 0;
    EcRepairNativeBindings bindings;
    for (size_t i = 0; i < p.sources.size(); ++i) {
      const auto &source = p.sources[i];
      ASSERT_NE(source.operationId, p.operationId);
      ASSERT_NE(source.writerNamespace, p.clientNamespace);
      p.operationEndpoints[p.operationEndpointCount++] = source.endpoint;
      auto read = grant(p, source, uint16_t(EcGrantRightV2::ReadBlock), key);
      ASSERT_OK(read);
      bindings.sources[i].request = access(source);
      bindings.sources[i].grant = *read;
    }
    std::array<EcCapabilityV2, 2> append{}, query{};
    for (size_t i = 0; i < p.targetCount; ++i) {
      const auto &target = p.targets[i];
      p.operationEndpoints[p.operationEndpointCount++] = target.endpoint;
      auto stage = grant(p, target, kEcSharedRepairTargetRights, key);
      auto a = grant(p, target, uint16_t(EcGrantRightV2::Append), key);
      auto q = grant(p, target, uint16_t(EcGrantRightV2::Query), key);
      ASSERT_OK(stage);
      ASSERT_OK(a);
      ASSERT_OK(q);
      bindings.targets[i] = {access(target), *stage};
      append[i] = *a;
      query[i] = *q;
    }
    auto plan = EcRepairPlan::create(p);
    ASSERT_OK(plan);
    ASSERT_EQ((*plan)->blockCount(), 2u);
    std::array<EcHelperCapability, 10> helpers;
    auto issue = [&](const EcRepairPlan &fixed) {
      for (size_t i = 0; i < helpers.size(); ++i) {
        auto claims = makeEcHelperClaims(fixed, i, 3, 1000, 30);
        ASSERT_OK(claims);
        auto signedGrant = signEcHelperGrant(**helperKey, *claims, 1000);
        ASSERT_OK(signedGrant);
        helpers[i] = *signedGrant;
      }
    };
    ASSERT_NO_FATAL_FAILURE(issue(**plan));
    auto bind = [&](std::optional<EcHelperDirectDelegation> direct = std::nullopt, bool reusePrefix = false) {
      return NativeEcRepairTransport::createSharedHelper(*plan, client, bindings, helpers, nullptr,
                                                        std::move(direct), Policy::TcpOnly, reusePrefix);
    };
    auto ordinary = bind();
    ASSERT_OK(ordinary);
    EXPECT_TRUE((*ordinary)->supportsHelperChain());
    EXPECT_FALSE((*ordinary)->supportsHelperDirect());
    auto direct = issueEcHelperDirectDelegation(**helperKey, **plan, append, query, 3, 1000, 30);
    ASSERT_OK(direct);
    auto actual = bind(*direct);
    ASSERT_OK(actual);
    EXPECT_TRUE((*actual)->supportsHelperDirect());
    auto suffix = bind(*direct, true);
    ASSERT_OK(suffix);
    ASSERT_TRUE(client->calls.empty());

    // A clean partial Begin supplies the first observation. Only Reconcile
    // can authorize skipping that block, independently for each allocation.
    EcRepairControl control{std::chrono::steady_clock::now() + std::chrono::seconds(30), {}};
    EcStageStateV2 partial;
    partial.state = 1;
    partial.prefixBytes = kEcIntegrityBlockBytes;
    partial.revision = 3;
    partial.needsReconcile = false;
    for (uint8_t i = 0; i < p.targetCount; ++i) {
      partial.receipt = repair_test::receipt(p.targets[i]);
      client->beginReply = client->reconcileReply = partial;
      ASSERT_OK(blockingWait((*suffix)->begin(*plan, i, control)));
      ASSERT_EQ(client->calls.size(), 2u);
      EXPECT_EQ(client->calls[0].method, "begin");
      EXPECT_EQ(client->calls[1].method, "reconcile");
      for (const auto &call : client->calls) {
        EXPECT_EQ(call.transport, Policy::TcpOnly);
        EXPECT_EQ(call.deadline, control.deadline);
        EXPECT_EQ(call.helperBootDeadlineMicros, control.helperBootDeadlineMicros);
      }
      client->calls.clear();
    }
    ASSERT_OK(blockingWait((*suffix)->helperDirectBlock(*plan, 0, control)));
    EXPECT_TRUE(client->calls.empty());

    // Without optional prefix reuse, omit duplicates only for the allocation
    // with an outstanding intent. Its intent itself must always be replayed.
    auto retry = bind(*direct);
    ASSERT_OK(retry);
    for (uint8_t i = 0; i < p.targetCount; ++i) {
      auto next = partial;
      next.receipt = repair_test::receipt(p.targets[i]);
      next.pendingBlock = i == 0;
      if (next.pendingBlock) ++next.revision;
      next.needsReconcile = true;
      client->beginReply = client->queryReply = next;
      next.needsReconcile = false;
      client->reconcileReply = next;
      ASSERT_OK(blockingWait((*retry)->begin(*plan, i, control)));
      ASSERT_EQ(client->calls.size(), 3u);
      client->calls.clear();
    }
    if (p.targetCount == 1) {
      ASSERT_OK(blockingWait((*retry)->helperDirectBlock(*plan, 0, control)));
      EXPECT_TRUE(client->calls.empty());
    } else {
      ASSERT_ERROR(blockingWait((*retry)->helperDirectBlock(*plan, 0, control)), StatusCode::kIOError);
      ASSERT_EQ(client->calls.size(), 1u);
      EXPECT_EQ(client->lastDirectMask, 2u);
      client->calls.clear();
    }
    ASSERT_ERROR(blockingWait((*retry)->helperDirectBlock(*plan, 1, control)), StatusCode::kIOError);
    ASSERT_EQ(client->calls.size(), 1u);
    EXPECT_EQ(client->lastDirectMask, (1u << p.targetCount) - 1);
    client->calls.clear();
    client->queryReply.reset();

    partial.receipt = repair_test::receipt(p.targets[0]);
    for (int fault : {0, 1, 2, 3, 4}) {
      SCOPED_TRACE(fault);
      auto attempt = bind(*direct, true);
      ASSERT_OK(attempt);
      client->beginReply = client->reconcileReply = partial;
      switch (fault) {
        case 0: --client->reconcileReply->revision; break;
        case 1: client->reconcileReply->prefixBytes = 0; break;
        case 2: client->reconcileReply->pendingBlock = true; break;
        case 3: client->reconcileReply->needsReconcile = true; break;
        case 4: client->reconcileReply->receipt.identity.allocation = Uuid::random(); break;
      }
      ASSERT_ERROR(blockingWait((*attempt)->begin(*plan, 0, control)), StorageCode::kEcSealOutcomeUnknown);
      ASSERT_EQ(client->calls.size(), 2u);
      EXPECT_EQ(client->calls[1].method, "reconcile");
      client->calls.clear();
      ASSERT_ERROR(blockingWait((*attempt)->helperDirectBlock(*plan, 0, control)), StorageCode::kEcSealOutcomeUnknown);
      ASSERT_EQ(client->calls.size(), 1u);
      EXPECT_EQ(client->calls.front().method, "clocked-direct");
      client->calls.clear();
    }
    // A full prefix includes the one-byte tail. Reconcile is still mandatory.
    // Only a single Seal may advance the revision of that complete stage.
    for (bool sealed : {false, true}) {
      SCOPED_TRACE(sealed);
      auto attempt = bind(*direct, true);
      ASSERT_OK(attempt);
      auto complete = partial;
      complete.prefixBytes = p.targets[0].integrity.wholeLength;
      complete.state = sealed ? 2 : 1;
      complete.revision = sealed ? 6 : 5;
      client->beginReply = client->reconcileReply = complete;
      client->queryError = StatusCode::kTokenMismatch;
      ASSERT_OK(blockingWait((*attempt)->begin(*plan, 0, control)));
      ASSERT_EQ(client->calls.size(), 2u);
      EXPECT_EQ(client->calls[0].method, "begin");
      EXPECT_EQ(client->calls[1].method, "reconcile");
      client->calls.clear();

      ++client->reconcileReply->revision;
      ASSERT_ERROR(blockingWait((*attempt)->begin(*plan, 0, control)), StorageCode::kEcSealOutcomeUnknown);
      ASSERT_EQ(client->calls.size(), 2u);
      EXPECT_EQ(client->calls[1].method, "reconcile");
      client->calls.clear();

      // A clean-looking retry cannot erase an earlier unknown outcome.
      client->reconcileReply = complete;
      ASSERT_ERROR(blockingWait((*attempt)->begin(*plan, 0, control)), StorageCode::kEcSealOutcomeUnknown);
      ASSERT_EQ(client->calls.size(), 2u);
      EXPECT_EQ(client->calls[1].method, "query");
      client->calls.clear();
      client->queryError.reset();
      client->queryReply = complete;
      ASSERT_OK(blockingWait((*attempt)->begin(*plan, 0, control)));
      ASSERT_EQ(client->calls.size(), 3u);
      EXPECT_EQ(client->calls[1].method, "query");
      EXPECT_EQ(client->calls[2].method, "reconcile");
      client->calls.clear();
      client->queryReply.reset();

      if (!sealed) {
        client->reconcileReply->state = 2;
        ++client->reconcileReply->revision;
        ASSERT_OK(blockingWait((*attempt)->begin(*plan, 0, control)));
        ASSERT_EQ(client->calls.size(), 2u);
        EXPECT_EQ(client->calls[1].method, "reconcile");
        client->calls.clear();

        // Abort also consumes one revision. Only the exact terminal
        // transition is a definitive failure rather than an unknown result.
        for (uint64_t revision : {6u, 7u}) {
          auto stopped = bind(*direct, true);
          ASSERT_OK(stopped);
          client->reconcileReply->state = 3;
          client->reconcileReply->revision = revision;
          const auto expected = revision == 6 ? StatusCode::kInvalidArg : StorageCode::kEcSealOutcomeUnknown;
          ASSERT_ERROR(blockingWait((*stopped)->begin(*plan, 0, control)), expected);
          ASSERT_EQ(client->calls.size(), 2u);
          EXPECT_EQ(client->calls[1].method, "reconcile");
          client->calls.clear();
        }
      }
    }
    // A reopened stage, a pending intent and an unexpected revision must
    // still take the full observation path even on a fresh adapter.
    client->queryError = StatusCode::kTokenMismatch;
    for (int fault : {0, 1, 2, 3, 4}) {
      SCOPED_TRACE(fault);
      auto attempt = bind(*direct);
      ASSERT_OK(attempt);
      client->beginReply = partial;
      client->beginReply->needsReconcile = fault == 0;
      client->beginReply->pendingBlock = fault == 1;
      if (fault != 0) ++client->beginReply->revision;
      if (fault >= 3) {
        client->beginReply->prefixBytes = p.targets[0].integrity.wholeLength;
        client->beginReply->state = fault == 3 ? 1 : 2;
      }
      ASSERT_ERROR(blockingWait((*attempt)->begin(*plan, 0, control)), StorageCode::kEcSealOutcomeUnknown);
      ASSERT_EQ(client->calls.size(), 2u);
      EXPECT_EQ(client->calls[1].method, "query");
      client->calls.clear();
    }
    client->queryError.reset();

    // A simulated dispatch without an ACK forces Query despite a clean Begin.
    // A newly observed intent cannot disappear before the next barrier.
    client->dispatchClockedDirect = true;
    ASSERT_ERROR(blockingWait((*suffix)->helperDirectBlock(*plan, 1, control)), StorageCode::kEcSealOutcomeUnknown);
    ASSERT_EQ(client->calls.size(), 1u);
    EXPECT_EQ(client->calls.front().method, "clocked-direct");
    client->dispatchClockedDirect = false;
    client->calls.clear();
    for (uint8_t i = 0; i < p.targetCount; ++i) {
      partial.receipt = repair_test::receipt(p.targets[i]);
      client->beginReply = client->queryReply = client->reconcileReply = partial;
      client->queryReply->pendingBlock = true;
      ++client->queryReply->revision;
      ASSERT_ERROR(blockingWait((*suffix)->begin(*plan, i, control)), StorageCode::kEcSealOutcomeUnknown);
      ASSERT_EQ(client->calls.size(), 3u);
      EXPECT_EQ(client->calls[1].method, "query");
      client->calls.clear();
      client->reconcileReply = client->queryReply;
      ASSERT_OK(blockingWait((*suffix)->begin(*plan, i, control)));
      ASSERT_EQ(client->calls.size(), 3u);
      client->calls.clear();
    }
    ASSERT_OK(blockingWait((*suffix)->helperDirectBlock(*plan, 0, control)));
    EXPECT_TRUE(client->calls.empty());
    ASSERT_ERROR(blockingWait((*suffix)->helperDirectBlock(*plan, 1, control)), StatusCode::kIOError);
    ASSERT_EQ(client->calls.size(), 1u);
    EXPECT_EQ(client->calls.front().method, "clocked-direct");
    client->calls.clear();
    client->queryReply.reset();
    client->beginReply.reset();
    client->reconcileReply.reset();
    ASSERT_ERROR(bind(std::nullopt, true), StatusCode::kInvalidArg);
    auto oneBlock = issueEcHelperDirectDelegation(**helperKey, **plan, append, query, 1, 1000, 30);
    ASSERT_OK(oneBlock);
    ASSERT_ERROR(bind(*oneBlock), StatusCode::kTokenMismatch);
    ASSERT_ERROR(bind(*oneBlock, true), StatusCode::kTokenMismatch);
    ASSERT_ERROR(NativeEcRepairTransport::create(*plan, client, bindings, helpers, nullptr, *oneBlock,
                                                  Policy::TcpOnly, true), StatusCode::kInvalidArg);

    const auto read = bindings.sources[0].grant;
    auto pin = read.claims;
    pin.scopeKind = EcGrantScope::ReadPin;
    pin.scopeId = Uuid::random();
    auto pinned = signEcGrantV2(key, pin, 1000);
    ASSERT_OK(pinned);
    bindings.sources[0].grant = *pinned;
    ASSERT_ERROR(bind(), StatusCode::kInvalidArg);
    bindings.sources[0].grant = read;
    const auto stage = bindings.targets[0].grant;
    auto full = grant(p, p.targets[0], kEcGrantAllRightsV2, key);
    ASSERT_OK(full);
    bindings.targets[0].grant = *full;
    ASSERT_ERROR(bind(), StatusCode::kTokenMismatch);
    bindings.targets[0].grant = stage;
    std::swap(helpers[0], helpers[1]);
    ASSERT_ERROR(bind(), StatusCode::kTokenMismatch);
    std::swap(helpers[0], helpers[1]);

    // A valid plan may include other endpoints for a full-layout repair.
    // Re-issue its exact helper grants to test the shared scope independently.
    auto extra = p.sources.front().endpoint;
    extra.targetIncarnation = Uuid::random();
    p.operationEndpoints[p.operationEndpointCount++] = extra;
    plan = EcRepairPlan::create(p);
    ASSERT_OK(plan);
    ASSERT_NO_FATAL_FAILURE(issue(**plan));
    ASSERT_ERROR(bind(), StatusCode::kTokenMismatch);
    EXPECT_TRUE(client->calls.empty());
  }
}
TEST(TestEcNativeTransportPolicy, ReceiverHelpersForceClockedDeliveryAndRejectMixedBatchesBeforeDispatch) {
  folly::test::TemporaryDirectory directory;
  auto helper = receiverHelperKey(directory.path());
  ASSERT_OK(helper);
  const auto data = repair_test::makeData(17);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  auto mgmtd = hf3fs::tests::FakeMgmtdClient::create({}, 1, 0);
  for (bool configured : {false, true}) {
    storage::client::StorageClient::Config config;
    config.set_ec_helper_clock_handshake(configured);
    for (bool direct : {false, true}) {
      SCOPED_TRACE(configured);
      SCOPED_TRACE(direct);
      auto issued = receiverAuthority(**plan, **helper, direct);
      auto renewed = receiverAuthority(**plan, **helper, direct);
      ASSERT_OK(issued);
      ASSERT_OK(renewed);
      for (auto policy : {Policy::TcpOnly, Policy::RdmaOnly}) {
        auto sdk = std::make_shared<CapturingStorage>(ClientId::random(), config, *mgmtd);
        auto native = NativeEcRepairTransport::create(*plan, sdk, issued->bindings, issued->helpers,
                                                       nullptr, issued->direct, policy);
        ASSERT_OK(native);
        EXPECT_TRUE((*native)->usesHelperClockHandshake());
        EcRepairControl control{std::chrono::steady_clock::now() + std::chrono::seconds(10), {}};
        control.helperBootDeadlineMicros = storage::client::ecHelperOriginBootDeadline(control.deadline);
        if (direct) {
          ASSERT_ERROR(blockingWait((*native)->helperDirectBlock(*plan, 0, control)), StatusCode::kIOError);
        } else {
          ASSERT_ERROR(blockingWait((*native)->helperBlock(*plan, 0, control)), StatusCode::kNotImplemented);
        }
        ASSERT_EQ(sdk->calls.size(), 1u);
        EXPECT_EQ(sdk->calls[0].method, direct ? "clocked-direct" : "clocked-helper");
        EXPECT_EQ(sdk->calls[0].wireMillis, 0u);
        EXPECT_EQ(sdk->calls[0].transport, policy);
        EXPECT_EQ(sdk->calls[0].deadline, control.deadline);
        EXPECT_EQ(sdk->calls[0].helperBootDeadlineMicros, control.helperBootDeadlineMicros);
        sdk->calls.clear();
        auto mixed = issued->bindings;
        mixed.sources[4].grant = renewed->bindings.sources[4].grant;
        EXPECT_FALSE(NativeEcRepairTransport::create(*plan, sdk, mixed, issued->helpers,
                                                       nullptr, issued->direct, policy));
        auto changedHelpers = issued->helpers;
        changedHelpers[7] = renewed->helpers[7];
        EXPECT_FALSE(NativeEcRepairTransport::create(*plan, sdk, issued->bindings, changedHelpers,
                                                       nullptr, issued->direct, policy));
        if (direct) {
          EXPECT_FALSE(NativeEcRepairTransport::create(*plan, sdk, issued->bindings, issued->helpers,
                                                         nullptr, renewed->direct, policy));
        }
        EXPECT_TRUE(sdk->calls.empty());
      }
    }
  }
}

TEST(TestEcNativeTransportPolicy, ReceiverDataOnlyRepairKeepsClientExecutionAndRejectsBroaderSharedAuthority) {
  folly::test::TemporaryDirectory directory;
  auto helper = receiverHelperKey(directory.path());
  ASSERT_OK(helper);
  const auto data = repair_test::makeData(17);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  auto issued = receiverAuthority(**plan, **helper, false);
  ASSERT_OK(issued);
  auto mgmtd = hf3fs::tests::FakeMgmtdClient::create({}, 1, 0);
  storage::client::StorageClient::Config config;
  config.set_ec_helper_clock_handshake(false);
  auto sdk = std::make_shared<CapturingStorage>(ClientId::random(), config, *mgmtd);
  auto native = NativeEcRepairTransport::create(*plan, sdk, issued->bindings);
  ASSERT_OK(native);
  EXPECT_FALSE((*native)->supportsHelperChain());
  EXPECT_FALSE((*native)->supportsHelperDirect());
  EcRepairControl control{std::chrono::steady_clock::now() + std::chrono::seconds(10), {}};
  ASSERT_ERROR(blockingWait((*native)->read(*plan, 0, 0, control)), StatusCode::kNotImplemented);
  ASSERT_EQ(sdk->calls.size(), 1u);
  EXPECT_EQ(sdk->calls[0].method, "block");
  sdk->calls.clear();
  // This flat envelope has all target rights and child-scoped sources. It is
  // still invalid for Shared even though Shared now supports receiver time.
  EXPECT_FALSE(NativeEcRepairTransport::createSharedHelper(*plan, sdk, issued->bindings, issued->helpers,
                                                            nullptr, std::nullopt, Policy::TcpOnly));
  EXPECT_FALSE(NativeEcRepairTransport::createPinned(*plan, sdk, issued->bindings, Uuid::random(),
                                                      nullptr, Policy::TcpOnly));
  EXPECT_TRUE(sdk->calls.empty());
}

TEST(TestEcNativeTransportPolicy, SharedReceiverClientKeepsExactSourcePinAndReplacementRights) {
  folly::test::TemporaryDirectory directory;
  auto helper = receiverHelperKey(directory.path());
  ASSERT_OK(helper);
  std::array<uint8_t, 32> secret;
  secret.fill(71);
  EcCapabilityKey key(secret);
  auto mgmtd = hf3fs::tests::FakeMgmtdClient::create({}, 1, 0);
  storage::client::StorageClient::Config config;
  config.set_ec_helper_clock_handshake(false);
  for (const auto &missing : {std::vector<uint16_t>{0}, std::vector<uint16_t>{0, 11}}) {
    const auto data = repair_test::makeData(17, missing);
    auto plan = EcRepairPlan::create(data.input);
    ASSERT_OK(plan);
    const auto pin = Uuid::random();
    auto issued = receiverAuthority(**plan, **helper, false, kEcSharedRepairTargetRights, pin);
    auto child = receiverAuthority(**plan, **helper, false, kEcSharedRepairTargetRights);
    auto broad = receiverAuthority(**plan, **helper, false, kEcGrantAllRightsV2, pin);
    ASSERT_OK(issued);
    ASSERT_OK(child);
    ASSERT_OK(broad);
    for (auto policy : {Policy::TcpOnly, Policy::RdmaOnly}) {
      auto sdk = std::make_shared<CapturingStorage>(ClientId::random(), config, *mgmtd);
      const auto bind = [&](const EcRepairNativeBindings &bindings, Uuid expectedPin, bool reuse = false) {
        return NativeEcRepairTransport::createPinned(*plan, sdk, bindings, expectedPin, nullptr, policy, false, reuse);
      };
      for (bool reuse : {false, true}) {
        auto native = bind(issued->bindings, pin, reuse);
        ASSERT_OK(native);
        EXPECT_FALSE((*native)->supportsHelperChain());
        EXPECT_FALSE((*native)->supportsHelperDirect());
        EcRepairControl control{std::chrono::steady_clock::now() + std::chrono::seconds(10), {}};
        // The client preserves the wire window; only Storage compares its
        // numeric origin. No remote BOOTTIME becomes a local deadline.
        ASSERT_ERROR(blockingWait((*native)->read(*plan, 9, 0, control)), StatusCode::kNotImplemented);
        ASSERT_EQ(sdk->calls.size(), 1u);
        EXPECT_EQ(sdk->calls.front().method, "block");
        EXPECT_EQ(sdk->calls.front().deadline, control.deadline);
        EXPECT_EQ(sdk->calls.front().transport, policy);
        EXPECT_FALSE(sdk->calls.front().helperBootDeadlineMicros);
        sdk->calls.clear();
      }
      EXPECT_FALSE(bind(issued->bindings, Uuid::random()));
      EXPECT_FALSE(bind(issued->bindings, data.input.operationId));
      EXPECT_FALSE(bind(child->bindings, pin));
      EXPECT_FALSE(bind(broad->bindings, pin));
      for (int fault : {0, 1, 2, 3, 4, 5, 6, 7}) {
        SCOPED_TRACE(fault);
        auto bad = issued->bindings;
        auto &source = bad.sources[3].grant.claims;
        switch (fault) {
          case 0: source.scopeId = Uuid::random(); break;
          case 1: source.fragmentOperationId = pin; break;
          case 2: source.clientNamespace = Uuid::random(); break;
          case 3: source.rights |= uint16_t(EcGrantRightV2::Query); break;
          case 4: source.receiver.runtime = Uuid::zero(); break;
          case 5: source.issuedAtSeconds = 1; break;
          case 6: bad.targets[0].grant.claims.scopeId = pin; break;
          case 7: bad.targets[0].grant.claims.targetIncarnation = Uuid::random(); break;
        }
        EXPECT_FALSE(bind(bad, pin));
      }
      // Authentic legacy grants must not be mixed into a receiver batch.
      auto oldRead = grant(data.input, data.input.sources[3], uint16_t(EcGrantRightV2::ReadBlock), key);
      ASSERT_OK(oldRead);
      oldRead->claims.scopeKind = EcGrantScope::ReadPin;
      oldRead->claims.scopeId = pin;
      auto signedPin = signEcGrantV2(key, oldRead->claims, 1000);
      ASSERT_OK(signedPin);
      auto mixed = issued->bindings;
      mixed.sources[3].grant = *signedPin;
      EXPECT_FALSE(bind(mixed, pin));
      auto oldWrite = grant(data.input, data.input.targets[0], kEcSharedRepairTargetRights, key);
      ASSERT_OK(oldWrite);
      mixed = issued->bindings;
      mixed.targets[0].grant = *oldWrite;
      EXPECT_FALSE(bind(mixed, pin));
      EXPECT_TRUE(sdk->calls.empty());
      const auto &fragment = data.input.sources[3];
      const EcBlockBinding block{fragment.identity, fragment.operationId, fragment.endpoint, fragment.integrity};
      const auto &fixed = issued->bindings.sources[3];
      auto request = makeEcReadBlockRequest(block, fixed.grant, fixed.request.vChainId, 0);
      ASSERT_OK(request);
      EXPECT_EQ(request->request.operationId, fragment.operationId);
      EXPECT_EQ(request->grant.claims.scopeId, pin);
      EXPECT_EQ(request->grant.claims.version, kEcReceiverGrantVersion);
      auto overbroad = fixed.grant;
      overbroad.claims.rights |= uint16_t(EcGrantRightV2::Query);
      EXPECT_FALSE(makeEcReadBlockRequest(block, overbroad, fixed.request.vChainId, 0));
    }
  }
}

TEST(TestEcNativeTransportPolicy, SharedReceiverHelpersForceClockedDeliveryAndRejectCrossScopeBatches) {
  folly::test::TemporaryDirectory directory;
  auto helper = receiverHelperKey(directory.path());
  ASSERT_OK(helper);
  auto mgmtd = hf3fs::tests::FakeMgmtdClient::create({}, 1, 0);
  for (const auto &missing : {std::vector<uint16_t>{0}, std::vector<uint16_t>{0, 11}}) {
    auto p = repair_test::makeData(17, missing).input;
    p.operationEndpoints = {};
    p.operationEndpointCount = 0;
    for (const auto &source : p.sources) p.operationEndpoints[p.operationEndpointCount++] = source.endpoint;
    for (size_t i = 0; i != p.targetCount; ++i) p.operationEndpoints[p.operationEndpointCount++] = p.targets[i].endpoint;
    auto plan = EcRepairPlan::create(p);
    ASSERT_OK(plan);
    for (bool direct : {false, true}) {
      auto issued = receiverAuthority(**plan, **helper, direct, kEcSharedRepairTargetRights);
      auto renewed = receiverAuthority(**plan, **helper, direct, kEcSharedRepairTargetRights);
      auto pin = receiverAuthority(**plan, **helper, false, kEcSharedRepairTargetRights, Uuid::random());
      ASSERT_OK(issued);
      ASSERT_OK(renewed);
      ASSERT_OK(pin);
      for (bool configured : {false, true}) {
        storage::client::StorageClient::Config config;
        config.set_ec_helper_clock_handshake(configured);
        for (auto policy : {Policy::TcpOnly, Policy::RdmaOnly}) {
          auto sdk = std::make_shared<CapturingStorage>(ClientId::random(), config, *mgmtd);
          const auto bind = [&](const ReceiverRepairAuthority &a) {
            return NativeEcRepairTransport::createSharedHelper(*plan, sdk, a.bindings, a.helpers, nullptr,
                                                                a.direct, policy);
          };
          auto native = bind(*issued);
          ASSERT_OK(native);
          EXPECT_TRUE((*native)->usesHelperClockHandshake());
          EXPECT_EQ((*native)->supportsHelperDirect(), direct);
          EcRepairControl control{std::chrono::steady_clock::now() + std::chrono::seconds(10), {}};
          control.helperBootDeadlineMicros = storage::client::ecHelperOriginBootDeadline(control.deadline);
          if (direct) {
            ASSERT_ERROR(blockingWait((*native)->helperDirectBlock(*plan, 0, control)), StatusCode::kIOError);
          } else {
            ASSERT_ERROR(blockingWait((*native)->helperBlock(*plan, 0, control)), StatusCode::kNotImplemented);
          }
          ASSERT_EQ(sdk->calls.size(), 1u);
          EXPECT_EQ(sdk->calls[0].method, direct ? "clocked-direct" : "clocked-helper");
          EXPECT_EQ(sdk->calls[0].wireMillis, 0u);
          EXPECT_EQ(sdk->calls[0].deadline, control.deadline);
          EXPECT_EQ(sdk->calls[0].transport, policy);
          EXPECT_EQ(sdk->calls[0].helperBootDeadlineMicros, control.helperBootDeadlineMicros);
          sdk->calls.clear();
          auto bad = *issued;
          bad.bindings.sources[3] = pin->bindings.sources[3];
          EXPECT_FALSE(bind(bad));
          bad = *issued;
          bad.bindings.sources[3] = renewed->bindings.sources[3];
          EXPECT_FALSE(bind(bad));
          bad = *issued;
          bad.helpers[7] = renewed->helpers[7];
          EXPECT_FALSE(bind(bad));
          bad = *issued;
          bad.bindings.targets[0].grant.claims.rights = kEcGrantAllRightsV2;
          EXPECT_FALSE(bind(bad));
          bad = *issued;
          bad.helpers[0].claims.blockMask = 0;
          EXPECT_FALSE(bind(bad));
          auto legacyClaims = makeEcHelperClaims(**plan, 3, 1, 1000, 30);
          ASSERT_OK(legacyClaims);
          auto legacyHelper = signEcHelperGrant(**helper, *legacyClaims, 1000);
          ASSERT_OK(legacyHelper);
          bad = *issued;
          bad.helpers[3] = *legacyHelper;
          EXPECT_FALSE(bind(bad));
          if (direct) {
            bad = *issued;
            bad.direct = renewed->direct;
            EXPECT_FALSE(bind(bad));
            bad = *issued;
            ++bad.direct->directGrant.claims.receiver.expiresBootMicros;
            EXPECT_FALSE(bind(bad));
          }
          EXPECT_TRUE(sdk->calls.empty());
        }
      }
    }
  }
}

TEST(TestEcNativeTransportPolicy, FullRepairKeepsEveryAllocationAndUsesOnlyTheRequiredSourceGrants) {
  folly::test::TemporaryDirectory directory;
  auto helper = receiverHelperKey(directory.path());
  ASSERT_OK(helper);
  auto mgmtd = hf3fs::tests::FakeMgmtdClient::create({}, 1, 0);
  storage::client::StorageClient::Config config;
  config.set_ec_helper_clock_handshake(false);
  for (bool receiver : {false, true}) {
    for (bool pair : {false, true}) {
      for (auto mode : {meta::EcFileRepairMode::CentralSerial, meta::EcFileRepairMode::ClientPipeline,
                        meta::EcFileRepairMode::HelperChain, meta::EcFileRepairMode::HelperChainDirect}) {
        SCOPED_TRACE(receiver);
        SCOPED_TRACE(pair);
        SCOPED_TRACE(static_cast<unsigned>(mode));
        auto issued = fullRepairAuthority(receiver, mode, pair, **helper);
        ASSERT_OK(issued);
        auto plan = detail::checkedFileRepairPlan(issued->access, issued->run, issued->record);
        ASSERT_OK(plan);
        auto present = issued->access.reads.presentMask();
        ASSERT_OK(present);
        EXPECT_EQ(*present, receiver ? uint16_t(meta::kEcAllShards & ~issued->run.intent.replacementMask)
                                    : meta::kEcAllShards);
        EXPECT_EQ(std::popcount(*present), receiver ? (pair ? 10 : 11) : 12);
        for (size_t n = 0; n != 12; ++n) {
          EXPECT_EQ(issued->access.sources[n].fragment.identity.shard, n);
          EXPECT_EQ(issued->access.targets[n].fragment.identity.shard, n);
          EXPECT_NE(issued->access.sources[n].fragment.identity.allocation,
                    issued->access.targets[n].fragment.identity.allocation);
          EXPECT_EQ(issued->access.writes[n].claims.rights, kEcGrantAllRightsV2);
          EXPECT_EQ(issued->access.writes[n].claims.version, receiver ? kEcReceiverGrantVersion : kEcGrantVersionV2);
        }
        // A decoded response goes through exactly the same fixed-layout
        // validator. The persisted repair intent does not change grant modes.
        meta::EcFileRepairAccess decoded;
        ASSERT_OK(serde::deserialize(decoded, serde::serialize(issued->access)));
        auto reopened = detail::checkedFileRepairPlan(decoded, issued->run, issued->record);
        ASSERT_OK(reopened);
        EXPECT_EQ((*reopened)->digest(), (*plan)->digest());
        auto sdk = std::make_shared<CapturingStorage>(ClientId::random(), config, *mgmtd);
        auto native = fullNative(*issued, *plan, sdk);
        ASSERT_OK(native);
        const bool helpers = issued->access.helpers.has_value();
        EXPECT_EQ((*native)->supportsHelperChain(), helpers);
        EXPECT_EQ((*native)->supportsHelperDirect(), issued->direct.has_value());
        EXPECT_EQ((*native)->usesHelperClockHandshake(), receiver && helpers);
        if (receiver && helpers) {
          EcRepairControl control{std::chrono::steady_clock::now() + std::chrono::seconds(10), {}};
          control.helperBootDeadlineMicros = storage::client::ecHelperOriginBootDeadline(control.deadline);
          if (issued->direct) {
            ASSERT_ERROR(blockingWait((*native)->helperDirectBlock(*plan, 0, control)), StatusCode::kIOError);
          } else {
            ASSERT_ERROR(blockingWait((*native)->helperBlock(*plan, 0, control)), StatusCode::kNotImplemented);
          }
          ASSERT_EQ(sdk->calls.size(), 1u);
          EXPECT_EQ(sdk->calls.front().method, issued->direct ? "clocked-direct" : "clocked-helper");
          EXPECT_EQ(sdk->calls.front().wireMillis, 0u);
          EXPECT_EQ(sdk->calls.front().deadline, control.deadline);
          EXPECT_EQ(sdk->calls.front().helperBootDeadlineMicros, control.helperBootDeadlineMicros);
        } else {
          EXPECT_TRUE(sdk->calls.empty());
        }
      }
    }
  }
}

TEST(TestEcNativeTransportPolicy, FullReceiverRepairRejectsWrongOmissionsMixedDomainsAndBroaderRights) {
  folly::test::TemporaryDirectory directory;
  auto helper = receiverHelperKey(directory.path());
  ASSERT_OK(helper);
  std::array<uint8_t, 32> secret;
  secret.fill(71);
  EcCapabilityKey key(secret);
  for (bool pair : {false, true}) {
    auto issued = fullRepairAuthority(true, meta::EcFileRepairMode::ClientPipeline, pair, **helper);
    ASSERT_OK(issued);
    const auto check = [&](const meta::EcFileRepairAccess &a) {
      return detail::checkedFileRepairPlan(a, issued->run, issued->record);
    };
    ASSERT_OK(check(issued->access));
    for (int fault : {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}) {
      SCOPED_TRACE(fault);
      auto a = issued->access;
      switch (fault) {
        case 0: a.reads[2] = EcCapabilityV2{}; break;
        case 1: std::swap(a.reads[0], a.reads[2]); break;  // Same count, wrong omission.
        case 2: a.reads[0] = a.reads[2]; break;
        case 3: a.reads[2].claims.rights |= uint16_t(EcGrantRightV2::Query); break;
        case 4: a.pipelineReads[2].claims.rights |= uint16_t(EcGrantRightV2::Query); break;
        case 5: a.pipelineReads[2].claims.scopeKind = EcGrantScope::ReadPin; break;
        case 6: a.writes[11].claims.rights &= ~uint16_t(EcGrantRightV2::Seal); break;
        case 7: a.writes[11].claims.scopeId = issued->run.intent.sourcePin; break;
        case 8: a.sources[0].fragment.identity.allocation = a.sources[2].fragment.identity.allocation; break;
        case 9: ++a.sources[0].fragment.identity.generation; break;
        case 10: a.targets[1].writer.client = Uuid::random(); break;
        case 11: a.pipelineReads[3].claims.issuedAtSeconds = 1; break;
        case 12: a.sources[0].engineUuid = Uuid::zero(); break;
        case 13: a.sources[0].fragment.operation = Uuid::zero(); break;
        case 14: a.sources[0].writer.client = Uuid::zero(); break;
        case 15: a.sources[0].fragment.placement.node = NodeId{}; break;
      }
      EXPECT_FALSE(check(a));
    }
    // Re-sign the very same binding in the legacy domain. A valid individual
    // credential still cannot switch one part of this receiver envelope.
    for (int slot : {0, 1, 2}) {
      auto a = issued->access;
      auto &value = slot == 0 ? a.reads[2] : slot == 1 ? a.pipelineReads[2] : a.writes[11];
      auto claims = value.claims;
      claims.version = kEcGrantVersionV2;
      claims.receiver = {};
      claims.issuedAtSeconds = 1000;
      claims.expiresAtSeconds = 1030;
      auto legacy = signEcGrantV2(key, claims, 1000);
      ASSERT_OK(legacy);
      value = *legacy;
      EXPECT_FALSE(check(a));
    }
    // Missing source credentials do not omit the source metadata check.
    auto omitted = issued->access;
    auto &source = omitted.sources[0].fragment;
    auto &target = omitted.targets[0].fragment;
    auto shortDescriptor = computeEcIntegrity(source.identity, std::string(16, 'x'));
    ASSERT_OK(shortDescriptor);
    source.integrity = target.integrity = *shortDescriptor;
    EXPECT_FALSE(check(omitted));
    if (!pair) {
      // Shard 1 is the eleventh healthy copy, outside the chosen ten.
      auto extra = issued->access;
      extra.reads[1] = EcCapabilityV2{};
      EXPECT_FALSE(check(extra));
    }
  }
  auto issued = fullRepairAuthority(true, meta::EcFileRepairMode::HelperChain, false, **helper);
  ASSERT_OK(issued);
  auto changed = issued->access;
  (*changed.helpers)[0].claims.version = kEcHelperVersion;
  EXPECT_FALSE(detail::checkedFileRepairPlan(changed, issued->run, issued->record));
}

TEST(TestEcNativeTransportPolicy, ReceiverPrepareRefusalNeverWaitsForALegacyTickOnAnyHopOrMode) {
  folly::test::TemporaryDirectory directory;
  auto helper = receiverHelperKey(directory.path());
  ASSERT_OK(helper);
  const auto data = repair_test::makeData(17);
  auto plan = EcRepairPlan::create(data.input);
  ASSERT_OK(plan);
  for (auto mode : {kEcHelperClockReturn, kEcHelperClockDirect,
                    kEcHelperClockReturnCeiling, kEcHelperClockDirectCeiling}) {
    const bool direct = mode == kEcHelperClockDirect || mode == kEcHelperClockDirectCeiling;
    auto issued = receiverAuthority(**plan, **helper, direct);
    ASSERT_OK(issued);
    for (uint8_t position : {uint8_t{0}, uint8_t{1}}) {
      if (position == 0 && ecHelperClockAllowsShortening(mode)) continue;
      size_t calls = 0;
      const auto prepare = [&](const EcHelperClockPrepareReq &request) -> CoTryTask<EcHelperClockPrepareRsp> {
        ++calls;
        EXPECT_EQ(request.binding.position, position);
        EXPECT_EQ(request.binding.mode, mode);
        EXPECT_EQ(request.grant.claims.version, kEcReceiverHelperVersion);
        co_return EcHelperClockPrepareRsp{.result = makeError(StorageCode::kEcGrantAwaitingActivation)};
      };
      const auto boot = ecHelperBootMicros();
      ASSERT_TRUE(boot);
      auto response = blockingWait(storage::client::prepareEcHelperClockExchange(
          *boot + 20'000'000, (*plan)->digest(), 0, position, mode, issued->helpers[position], prepare));
      ASSERT_ERROR(response, StorageCode::kEcGrantAwaitingActivation);
      EXPECT_EQ(calls, 1u);
    }
  }
}
}  // namespace
}  // namespace hf3fs::client::ec
