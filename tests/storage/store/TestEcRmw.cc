#include <atomic>
#include <folly/ScopeGuard.h>
#include <folly/experimental/coro/Baton.h>
#include <folly/experimental/coro/BlockingWait.h>
#include <future>
#include <thread>

#include "storage/ec_codec/EcCodec.h"
#include "tests/EcRepairTestData.h"
#include "tests/GtestHelpers.h"
#include "tests/storage/EcRmwTestAccess.h"

namespace hf3fs::storage {
namespace {
using namespace ec_rmw_detail;
using folly::coro::blockingWait;
class MemoryIo : public EcRmwIo {
 public:
  explicit MemoryIo(std::shared_ptr<const EcRmwPlan> p)
      : plan(std::move(p)) {}
  Result<Void> check() const override { return Void{}; }
  CoTryTask<std::string> readSource(uint8_t i) override {
    ++reads;
    if (throwRead) throw std::bad_alloc();
    if (i < missing) co_return makeError(StorageClientCode::kTimeout);
    co_return sources[i];
  }
  CoTryTask<Void> bindOutput(const EcRmwOutputCommitment &c) override {
    ++binds;
    commitment = c;
    if (delay) {
      entered.set_value();
      co_await resume;
    }
    co_return Void{};
  }
  CoTryTask<EcFragmentReceiptV2> writeTarget(uint8_t i, const EcIntegrityDescriptor &d, std::string bytes) override {
    ++writes;
    if (throwWrite && i == 1) throw std::bad_alloc();
    output[i] = std::move(bytes);
    const auto &p = plan->input();
    const auto &t = p.targets[i];
    EcFragmentReceiptV2 r;
    r.identity = t.identity;
    r.operationId = p.operationId;
    r.engineUuid = t.endpoint.engineUuid;
    r.targetIncarnation = t.endpoint.targetIncarnation;
    r.vChainId = {t.endpoint.chainId, ChainVer(1)};
    r.targetId = t.endpoint.targetId;
    r.length = p.shardBytes;
    r.crc32c = d.wholeCrc32c;
    r.integrityRoot = d.root;
    co_return r;
  }
  std::shared_ptr<const EcRmwPlan> plan;
  EcCodec::Shards sources, output;
  EcRmwOutputCommitment commitment;
  size_t reads = 0, binds = 0, writes = 0;
  uint8_t missing = 0;
  bool throwRead = false, throwWrite = false, delay = false;
  std::promise<void> entered;
  folly::coro::Baton resume;
};
Result<VerifiedEcRmwPlan> execution(const EcRmwKey &key, std::shared_ptr<const EcRmwPlan> plan) {
  CHECK_RESULT(grant, AuthorizationTestAccess::grant(key, *plan));
  return EcRmwAuthorization::verify(key, grant, plan, plan->worker(), Uuid::from(91, 92), EcRmwRight::Execute, 1000);
}
Result<EcRmwPlanInput> rmwDataInput(const repair_test::Data &old, std::string_view patch, uint32_t offset) {
  auto p = zeroPlan(patch, old.shards[0].size());
  p.patchOffset = offset;
  p.sourceKind = EcRmwSourceKind::Data;
  p.sourceRoot = Uuid::from(20, 1);
  p.sourcePin = Uuid::from(21, 1);
  p.sourceRevision = p.sourceGeneration = 1;
  p.sourceLogicalLength = old.logical.size();
  p.sourceLogicalSha256 = old.input.logicalSha256;
  p.lengthAtPlan = p.sourceLogicalLength;
  p.targetLogicalLength = std::max(p.sourceLogicalLength, offset + p.patchLength);
  p.targetRevision = p.targetGeneration = 2;
  for (size_t i = 0; i < p.sources.size(); ++i) {
    auto &f = p.sources[i];
    f.identity = p.targets[i].identity;
    f.endpoint = p.targets[i].endpoint;
    f.operationId = Uuid::from(22, 1);
    f.writerNamespace = p.clientNamespace;
    CHECK_RESULT(descriptor, computeEcIntegrity(f.identity, old.shards[i]));
    f.integrity = *descriptor;
    p.targets[i].identity.generation = 2;
    p.targets[i].identity.allocation = Uuid::from(500 + i, 1);
  }
  return p;
}

TEST(TestEcRmw, ReconstructedDataMustMatchThePinnedRowEvenOutsideTheRetainedExtent) {
  constexpr uint32_t width = 73;
  const auto old = repair_test::makeData(width, {0, 11}, 2, 2 * width + 5);
  const auto key = AuthorizationTestAccess::key();
  for (size_t index : {0u, 2u, 9u}) {
    SCOPED_TRACE(index);
    // A full overwrite, a discarded truncate suffix, and a pure padding row.
    const std::string patch(index == 0 ? 10 * width : (index == 2 ? 0 : 1), 'x');
    auto input = rmwDataInput(old, patch, 0);
    ASSERT_OK(input);
    if (index == 2) {
      input->action = EcRmwAction::TruncateTail;
      input->targetLogicalLength = width - 1;
    }
    // Structurally valid, but inconsistent with both surviving parity rows
    // and the source bytes. The stripe SHA still matches the recovered data.
    auto different = old.shards[index];
    different[0] ^= 1;
    auto &source = input->sources[index];
    auto descriptor = computeEcIntegrity(source.identity, different);
    ASSERT_OK(descriptor);
    source.integrity = *descriptor;
    auto plan = EcRmwPlan::create(*input);
    ASSERT_OK(plan);
    auto auth = execution(*key, *plan);
    ASSERT_OK(auth);
    auto io = std::make_shared<MemoryIo>(*plan);
    io->sources = old.shards;
    if (index == 0) io->missing = 1;  // Otherwise the read fails its source check.
    ASSERT_ERROR(blockingWait(EcRmwExecution::run(*auth, patch, io)), StatusCode::kDataCorruption);
    EXPECT_EQ(io->reads, 11u);
    EXPECT_EQ(io->binds, 0u);
    EXPECT_EQ(io->writes, 0u);
  }
}

TEST(TestEcRmw, CrossRowPatchReconstructsEveryPairIncludingPaddingAndParity) {
  constexpr uint32_t width = 73, offset = width - 3;
  const auto old = repair_test::makeData(width, {0, 11}, 2, 3 * width + 5);
  const std::string patch("A\0BCDEFGH", 9);
  auto bytes = old.logical;
  bytes.replace(offset, patch.size(), patch);
  const auto expected = repair_test::makeData(width, {0, 11}, 2, bytes.size(), bytes);
  auto input = rmwDataInput(old, patch, offset);
  ASSERT_OK(input);
  auto plan = EcRmwPlan::create(*input);
  ASSERT_OK(plan);
  auto key = AuthorizationTestAccess::key();
  auto auth = execution(*key, *plan);
  ASSERT_OK(auth);
  for (size_t a = 0; a < 11; ++a) {
    for (size_t b = a + 1; b < 12; ++b) {
      SCOPED_TRACE(::testing::Message() << a << "," << b);
      auto io = std::make_shared<MemoryIo>(*plan);
      io->sources = old.shards;
      io->sources[a].back() ^= 1;
      io->sources[b].back() ^= 1;
      auto sealed = blockingWait(EcRmwExecution::run(*auth, patch, io));
      ASSERT_OK(sealed);
      EXPECT_EQ(io->reads, a == 10 ? 10u : (b == 11 ? 11u : 12u));
      EXPECT_EQ(io->binds, 1u);
      EXPECT_EQ(io->writes, 12u);
      EXPECT_EQ(io->output, expected.shards);
      EXPECT_EQ(sealed->commitment.logicalSha256, expected.input.logicalSha256);
    }
  }
}

TEST(TestEcRmw, SparseVisibleSuffixFullOverwriteAndTruncateRetainExactBytes) {
  constexpr uint32_t width = kEcIntegrityBlockBytes + 37, visible = 6 * width + 17;
  const auto old = repair_test::makeData(width, {0, 11}, 2, 2 * width + 3);
  auto key = AuthorizationTestAccess::key();
  for (const auto &[offset, length] :
       {std::pair{5 * width, 19u}, std::pair{0u, 10 * width}, std::pair{0u, 0u}}) {
    SCOPED_TRACE(::testing::Message() << offset << "," << length);
    const std::string patch(length, 'X');
    auto input = rmwDataInput(old, patch, offset);
    ASSERT_OK(input);
    input->lengthAtPlan = visible;
    input->targetLogicalLength = std::max(visible, offset + length);
    if (!length) {
      input->action = EcRmwAction::TruncateTail;
      input->targetLogicalLength = width + 2;
    }
    auto bytes = old.logical;
    bytes.resize(input->targetLogicalLength, '\0');
    bytes.replace(offset, length, patch);
    const auto expected = repair_test::makeData(width, {0, 11}, 2, bytes.size(), bytes);
    auto plan = EcRmwPlan::create(*input);
    ASSERT_OK(plan);
    auto auth = execution(*key, *plan);
    ASSERT_OK(auth);
    auto io = std::make_shared<MemoryIo>(*plan);
    io->sources = old.shards;
    io->missing = 2;
    auto sealed = blockingWait(EcRmwExecution::run(*auth, patch, io));
    ASSERT_OK(sealed);
    EXPECT_EQ(io->reads, 12u);
    EXPECT_EQ(io->output, expected.shards);
    EXPECT_EQ(sealed->commitment.logicalSha256, expected.input.logicalSha256);
    // A stale logical commitment must fail even for a complete overwrite.
    input->sourceLogicalSha256.back() ^= 1;
    auto stale = EcRmwPlan::create(*input);
    ASSERT_OK(stale);
    auto staleAuth = execution(*key, *stale);
    ASSERT_OK(staleAuth);
    auto failed = std::make_shared<MemoryIo>(*stale);
    failed->sources = old.shards;
    ASSERT_ERROR(blockingWait(EcRmwExecution::run(*staleAuth, patch, failed)), StatusCode::kDataCorruption);
    EXPECT_EQ(failed->binds, 0u);
    EXPECT_EQ(failed->writes, 0u);
  }
}

TEST(TestEcRmw, FullOverwriteStillRejectsNonzeroPhysicalPadding) {
  constexpr uint32_t width = 73;
  auto old = repair_test::makeData(width, {0, 11}, 2, width + 3);
  // Every descriptor and both parity equations are valid for the physical
  // bytes, and the prefix SHA matches. The first padding byte must be zero.
  const auto longer = old.logical + '!';
  old.shards = repair_test::makeData(width, {0, 11}, 2, longer.size(), longer).shards;
  const std::string patch(10 * width, 'x');
  auto input = rmwDataInput(old, patch, 0);
  ASSERT_OK(input);
  auto plan = EcRmwPlan::create(*input);
  ASSERT_OK(plan);
  auto key = AuthorizationTestAccess::key();
  auto auth = execution(*key, *plan);
  ASSERT_OK(auth);
  auto io = std::make_shared<MemoryIo>(*plan);
  io->sources = old.shards;
  ASSERT_ERROR(blockingWait(EcRmwExecution::run(*auth, patch, io)), StatusCode::kDataCorruption);
  EXPECT_EQ(io->binds, 0u);
  EXPECT_EQ(io->writes, 0u);
}

TEST(TestEcRmw, ExactPlanRightsPatchAndSparseTail) {
  const std::string patch = "replacement";
  auto p = zeroPlan(patch);
  p.lengthAtPlan = 1000;
  p.targetLogicalLength = 1000;
  auto plan = EcRmwPlan::create(p);
  ASSERT_OK(plan);
  auto truncated = p;
  truncated.targetLogicalLength = p.patchOffset + p.patchLength;
  EXPECT_FALSE(EcRmwPlan::create(truncated));
  auto reused = p;
  reused.targets[1].identity.allocation = reused.targets[0].identity.allocation;
  EXPECT_FALSE(EcRmwPlan::create(reused));
  auto key = AuthorizationTestAccess::key();
  auto upload = AuthorizationTestAccess::grant(*key, **plan, uint16_t(EcRmwRight::Upload));
  ASSERT_OK(upload);
  EXPECT_FALSE(EcRmwAuthorization::verify(*key,
                                          *upload,
                                          *plan,
                                          (*plan)->worker(),
                                          Uuid::from(91, 92),
                                          EcRmwRight::Execute,
                                          1000));
  auto other = (*plan)->worker();
  other.targetIncarnation = Uuid::from(999, 1);
  EXPECT_FALSE(EcRmwAuthorization::verify(*key, *upload, *plan, other, Uuid::from(91, 92), EcRmwRight::Upload, 1000));
  EXPECT_FALSE(EcRmwAuthorization::verify(*key,
                                          *upload,
                                          *plan,
                                          (*plan)->worker(),
                                          Uuid::from(91, 92),
                                          EcRmwRight::Upload,
                                          1100));
  const auto wire = EcRmwWireCodec::encode(EcRmwPlanWire{p});
  ASSERT_EQ(wire.size(), kEcRmwPlanWireBytes);
  auto decoded = EcRmwWireCodec::plan(wire);
  ASSERT_OK(decoded);
  auto roundtrip = EcRmwPlan::create(decoded->input);
  ASSERT_OK(roundtrip);
  EXPECT_EQ((*roundtrip)->digest(), (*plan)->digest());
  EXPECT_FALSE(EcRmwWireCodec::plan(wire + "x"));
  EXPECT_FALSE(EcRmwWireCodec::plan(std::string_view(wire).substr(1)));
  auto grantWire = EcRmwWireCodec::encode(*upload);
  ASSERT_EQ(grantWire.size(), kEcRmwGrantWireBytes);
  grantWire.back() ^= 1;
  auto corrupt = EcRmwWireCodec::grant(grantWire);
  ASSERT_OK(corrupt);
  EXPECT_FALSE(EcRmwAuthorization::verify(*key,
                                          *corrupt,
                                          *plan,
                                          (*plan)->worker(),
                                          Uuid::from(91, 92),
                                          EcRmwRight::Upload,
                                          1000));
  EcRmwInstallReq install;
  install.plan.input = p;
  install.grant = *upload;
  auto binary = serde::serialize(install);
  EcRmwInstallReq parsed;
  ASSERT_OK(serde::deserialize(parsed, binary));  // Zero omits source grants, not invalid nil credentials.
  auto buffer = EcRmwPatchBuffer::create(*plan);
  ASSERT_OK(buffer);
  ASSERT_OK((*buffer)->put(0, patch));
  ASSERT_OK((*buffer)->put(0, patch));
  EXPECT_FALSE((*buffer)->put(0, std::string(patch.size(), 'x')));
  auto bytes = (*buffer)->finish();
  ASSERT_OK(bytes);
  {
    // Record the maximum upload's storage, independently of process RSS.
    constexpr uint32_t maxPatch = kEcRmwMaxPatchBlocks * kEcRmwPatchBlockBytes;
    auto largest = zeroPlan(std::string(maxPatch, 'p'), kEcFragmentRpcMaxBytes);
    largest.patchOffset = 0;
    largest.targetLogicalLength = maxPatch;
    auto full = EcRmwPlan::create(largest);
    ASSERT_OK(full);
    ASSERT_EQ((*full)->patchBlocks(), kEcRmwMaxPatchBlocks);
    auto buffer = EcRmwPatchBuffer::create(*full);
    ASSERT_OK(buffer);
    const auto capacity = (*buffer)->capacity();
    EXPECT_GE(capacity, maxPatch);
    EXPECT_LT(capacity, EcRmwJobLease::kBytes);
    RecordProperty("maximum_patch_capacity_bytes", std::to_string(capacity));
  }
  auto auth = execution(*key, *plan);
  ASSERT_OK(auth);
  auto io = std::make_shared<MemoryIo>(*plan);
  auto result = blockingWait(EcRmwExecution::run(*auth, std::move(*bytes), io));
  ASSERT_OK(result);
  std::string expected(1000, '\0');
  expected.replace(3, patch.size(), patch);
  auto encoded = EcCodec::encode(expected, p.shardBytes);
  ASSERT_OK(encoded);
  EXPECT_EQ(io->output, *encoded);
  EXPECT_EQ(io->reads, 0);
  EXPECT_EQ(io->writes, 12);
}
TEST(TestEcRmw, DataRecoveryUsesParityAndKeepsReadOomDistinctFromMutationUnknown) {
  const std::string patch = "patch";
  auto p = zeroPlan(patch, 31);
  std::string source(301, 'o');
  auto encoded = EcCodec::encode(source, 31);
  ASSERT_OK(encoded);
  p.sourceKind = EcRmwSourceKind::Data;
  p.sourceRoot = Uuid::from(20, 1);
  p.sourcePin = Uuid::from(21, 1);
  p.sourceRevision = 1;
  p.sourceGeneration = 1;
  p.sourceLogicalLength = source.size();
  p.sourceLogicalSha256 = *sha256(source);
  p.lengthAtPlan = source.size();
  p.targetLogicalLength = source.size();
  p.targetRevision = 2;
  p.targetGeneration = 2;
  for (size_t i = 0; i < 12; ++i) {
    auto &f = p.sources[i];
    f.identity = p.targets[i].identity;
    f.endpoint = p.targets[i].endpoint;
    f.operationId = Uuid::from(22, 1);
    f.writerNamespace = p.clientNamespace;
    f.integrity = *computeEcIntegrity(f.identity, (*encoded)[i]);
    p.targets[i].identity.generation = 2;
    p.targets[i].identity.allocation = Uuid::from(500 + i, 1);
  }
  auto plan = EcRmwPlan::create(p);
  ASSERT_OK(plan);
  auto key = AuthorizationTestAccess::key();
  auto dataWire = EcRmwWireCodec::encode(EcRmwPlanWire{p});
  ASSERT_EQ(dataWire.size(), kEcRmwPlanWireBytes);
  auto dataDecoded = EcRmwWireCodec::plan(dataWire);
  ASSERT_OK(dataDecoded);
  auto dataPlan = EcRmwPlan::create(dataDecoded->input);
  ASSERT_OK(dataPlan);
  EXPECT_EQ((*dataPlan)->digest(), (*plan)->digest());

  auto auth = execution(*key, *plan);
  ASSERT_OK(auth);
  auto io = std::make_shared<MemoryIo>(*plan);
  io->sources = *encoded;
  io->missing = 2;
  auto result = blockingWait(EcRmwExecution::run(*auth, patch, io));
  ASSERT_OK(result);
  source.replace(3, patch.size(), patch);
  auto expected = EcCodec::encode(source, 31);
  ASSERT_OK(expected);
  EXPECT_EQ(io->output, *expected);
  EXPECT_EQ(io->reads, 12);
  auto tail = p;
  tail.action = EcRmwAction::TruncateTail;
  tail.patchOffset = 0;
  tail.patchLength = 0;
  tail.patchSha256 = *sha256({});
  tail.targetLogicalLength = 117;
  auto tailPlan = EcRmwPlan::create(tail);
  ASSERT_OK(tailPlan);
  auto tailAuth = execution(*key, *tailPlan);
  ASSERT_OK(tailAuth);
  auto tailIo = std::make_shared<MemoryIo>(*tailPlan);
  tailIo->sources = *encoded;
  tailIo->missing = 2;
  auto tailResult = blockingWait(EcRmwExecution::run(*tailAuth, {}, tailIo));
  ASSERT_OK(tailResult);
  auto tailBytes = EcCodec::encode(std::string(117, 'o'), 31);
  ASSERT_OK(tailBytes);
  EXPECT_EQ(tailIo->output, *tailBytes);
  auto stamp = AuthorizationTestAccess::computed(*key, **tailPlan, tailResult->commitment);
  ASSERT_OK(stamp);
  const auto stampWire = EcRmwWireCodec::encode(*stamp);
  ASSERT_EQ(stampWire.size(), kEcRmwComputedWireBytes);
  auto stampRead = EcRmwWireCodec::computed(stampWire);
  ASSERT_OK(stampRead);
  ASSERT_OK(EcRmwComputationAuthorization::verify(*key, *tailPlan, *stampRead));

  io->throwRead = true;
  auto readFailed = blockingWait(EcRmwExecution::run(*auth, patch, io));
  ASSERT_FALSE(readFailed);
  EXPECT_EQ(readFailed.error().code(), StatusCode::kNotEnoughMemory);
  io->throwRead = false;
  io->throwWrite = true;
  auto writeFailed = blockingWait(EcRmwExecution::run(*auth, patch, io));
  ASSERT_FALSE(writeFailed);
  EXPECT_EQ(writeFailed.error().code(), StorageCode::kEcSealOutcomeUnknown);
}
TEST(TestEcRmw, ShortSubmitAndStopJoinTheActualOwnedTask) {
  const std::string patch = "owned";
  auto plan = EcRmwPlan::create(zeroPlan(patch));
  ASSERT_OK(plan);
  auto key = AuthorizationTestAccess::key();
  auto grant = AuthorizationTestAccess::grant(*key, **plan);
  ASSERT_OK(grant);
  auto runtime = EcRmwRuntime::create(key, Uuid::from(91, 92), (*plan)->worker().nodeId, [] { return uint64_t(1000); });
  ASSERT_OK(runtime);
  auto io = std::make_shared<MemoryIo>(*plan);
  io->delay = true;
  auto entered = io->entered.get_future();
  auto cleanup = folly::makeGuard([&] {
    io->resume.post();
    auto joined = (*runtime)->stopAndJoin();
    EXPECT_TRUE(bool(joined)) << (joined ? "" : joined.error().describe());
  });
  ASSERT_OK(RuntimeTestAccess::install(**runtime, *plan, *grant, io));
  ASSERT_OK((*runtime)->put((*plan)->input().planId, *grant, 0, patch));
  ASSERT_OK((*runtime)->submit((*plan)->input().planId, *grant));
  ASSERT_EQ(entered.wait_for(std::chrono::seconds(2)), std::future_status::ready);
  auto running = (*runtime)->query((*plan)->input().planId, *grant);
  ASSERT_OK(running);
  EXPECT_EQ(running->state, EcRmwLocalState::Running);
  auto stopped = std::async(std::launch::async, [&] { return (*runtime)->stopAndJoin(); });
  EXPECT_EQ(stopped.wait_for(std::chrono::milliseconds(20)), std::future_status::timeout);
  io->resume.post();
  ASSERT_OK(stopped.get());
  auto done = (*runtime)->query((*plan)->input().planId, *grant);
  ASSERT_OK(done);
  EXPECT_EQ(done->state, EcRmwLocalState::Complete);
  EXPECT_EQ(done->error, StatusCode::kOK);
  ASSERT_TRUE(done->sealed);
  EXPECT_EQ(io->binds, 1);
  EXPECT_EQ(io->writes, 12);
  std::atomic<uint64_t> clock{1000};
  auto idle = EcRmwRuntime::create(key, Uuid::from(91, 92), (*plan)->worker().nodeId, [&] { return clock.load(); });
  ASSERT_OK(idle);
  auto closeIdle = folly::makeGuard([&] {
    auto joined = (*idle)->stopAndJoin();
    EXPECT_TRUE(bool(joined)) << (joined ? "" : joined.error().describe());
  });
  auto held = std::make_shared<MemoryIo>(*plan);
  std::weak_ptr<EcRmwIo> lifetime = held;
  ASSERT_OK(RuntimeTestAccess::install(**idle, *plan, *grant, held));
  held.reset();
  clock.store(1101);
  auto renewed = AuthorizationTestAccess::grant(*key, **plan, kEcRmwAllRights, 1101);
  ASSERT_OK(renewed);
  const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(2);
  for (;;) {
    auto observed = (*idle)->query((*plan)->input().planId, *renewed);
    ASSERT_OK(observed);
    if (observed->state == EcRmwLocalState::Complete) {
      EXPECT_NE(observed->error, StatusCode::kOK);
      break;
    }
    ASSERT_LT(std::chrono::steady_clock::now(), until);
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  EXPECT_TRUE(lifetime.expired());  // Receiving never submitted: old scope/lease no longer retained.
}

TEST(TestEcRmw, CompletionNotificationNeverSubstitutesForAValidatedObservation) {
  using namespace std::chrono_literals;
  const std::string patch = "observe";
  const auto plan = EcRmwPlan::create(zeroPlan(patch));
  ASSERT_OK(plan);
  const auto id = (*plan)->input().planId;
  auto key = AuthorizationTestAccess::key();
  auto grant = AuthorizationTestAccess::grant(*key, **plan);
  auto observe = AuthorizationTestAccess::grant(*key, **plan, uint16_t(EcRmwRight::Observe));
  auto execute = AuthorizationTestAccess::grant(*key, **plan, uint16_t(EcRmwRight::Execute));
  ASSERT_OK(grant);
  ASSERT_OK(observe);
  ASSERT_OK(execute);
  for (bool fail : {false, true}) {
    SCOPED_TRACE(fail);
    std::atomic<uint64_t> clock{1000};
    auto runtime = EcRmwRuntime::create(key, Uuid::from(91, 92), (*plan)->worker().nodeId, [&] { return clock.load(); });
    ASSERT_OK(runtime);
    auto io = std::make_shared<MemoryIo>(*plan);
    io->delay = true;
    io->throwWrite = fail;
    auto entered = io->entered.get_future();
    auto cleanup = folly::makeGuard([&] {
      io->resume.post();
      auto joined = (*runtime)->stopAndJoin();
      EXPECT_TRUE(bool(joined));
    });
    auto wait = [&] { return blockingWait((*runtime)->waitForCompletion(id, *observe)); };
    auto registration = [&]() -> std::optional<folly::CancellationToken> {
      const auto deadline = std::chrono::steady_clock::now() + 2s;
      do {
        if (auto token = RuntimeTestAccess::observer(**runtime)) return token;
        std::this_thread::sleep_for(100us);
      } while (std::chrono::steady_clock::now() < deadline);
      return {};
    };
    ASSERT_ERROR(wait(), StatusCode::kKVStoreNotFound);
    ASSERT_OK(RuntimeTestAccess::install(**runtime, *plan, *grant, io));
    auto receiving = wait();
    ASSERT_OK(receiving);
    EXPECT_EQ(receiving->state, EcRmwLocalState::Receiving);
    ASSERT_FALSE(RuntimeTestAccess::observer(**runtime));
    ASSERT_OK((*runtime)->put(id, *grant, 0, patch));
    ASSERT_OK((*runtime)->submit(id, *grant));
    ASSERT_EQ(entered.wait_for(2s), std::future_status::ready);
    ASSERT_ERROR(blockingWait((*runtime)->waitForCompletion(id, *execute)), StatusCode::kAuthenticationFail);
    ASSERT_FALSE(RuntimeTestAccess::observer(**runtime));

    // A timeout is a fresh Running observation. It cannot complete the job.
    auto timed = std::async(std::launch::async, wait);
    auto timer = registration();
    ASSERT_TRUE(timer);
    ASSERT_ERROR(wait(), StorageClientCode::kResourceBusy);
    auto concurrent = (*runtime)->query(id, *observe);
    ASSERT_OK(concurrent);
    EXPECT_EQ(concurrent->state, EcRmwLocalState::Running);
    auto observed = timed.get();
    ASSERT_OK(observed);
    EXPECT_EQ(observed->state, EcRmwLocalState::Running);
    EXPECT_FALSE(timer->isCancellationRequested());
    ASSERT_FALSE(RuntimeTestAccess::observer(**runtime));

    auto expires = std::async(std::launch::async, wait);
    ASSERT_TRUE(registration());
    clock.store(1100);
    ASSERT_ERROR(expires.get(), StatusCode::kAuthenticationFail);
    clock.store(1000);
    auto pending = std::async(std::launch::async, wait);
    auto token = registration();
    ASSERT_TRUE(token);
    io->resume.post();
    auto done = pending.get();
    ASSERT_OK(done);
    EXPECT_TRUE(token->isCancellationRequested());
    EXPECT_EQ(done->state, EcRmwLocalState::Complete);
    EXPECT_EQ(done->error, fail ? StorageCode::kEcSealOutcomeUnknown : StatusCode::kOK);
    EXPECT_EQ(done->sealed.has_value(), !fail);
    ASSERT_OK((*runtime)->stopAndJoin());
    auto replay = wait();
    ASSERT_OK(replay);
    EXPECT_EQ(replay->error, done->error);
    EXPECT_EQ(replay->state, EcRmwLocalState::Complete);
    EXPECT_EQ(io->binds, 1);
    EXPECT_EQ(io->writes, fail ? 2 : 12);
  }
}

TEST(TestEcRmw, TransportAffinityRejectsMutationsButKeepsQueryAndJoin) {
  using Policy = EcRmwRuntime::TransportPolicy;
  const std::string patch = "transport-owned";
  auto plan = EcRmwPlan::create(zeroPlan(patch));
  ASSERT_OK(plan);
  auto key = AuthorizationTestAccess::key();
  auto grant = AuthorizationTestAccess::grant(*key, **plan);
  ASSERT_OK(grant);
  auto runtime = EcRmwRuntime::create(key, Uuid::from(91, 92), (*plan)->worker().nodeId, [] { return uint64_t(1000); });
  ASSERT_OK(runtime);
  auto io = std::make_shared<MemoryIo>(*plan);
  io->delay = true;
  auto entered = io->entered.get_future();
  auto cleanup = folly::makeGuard([&] {
    io->resume.post();
    EXPECT_TRUE(bool((*runtime)->stopAndJoin()));
  });
  // Real Runtime worker/session state with memory IO, not an RDMA network test.
  ASSERT_OK(RuntimeTestAccess::install(**runtime, *plan, *grant, io, Policy::RdmaOnly));
  ASSERT_ERROR((*runtime)->prepareInstall(*plan, *grant, Policy::TcpOnly), StatusCode::kTokenMismatch);
  ASSERT_ERROR((*runtime)->put((*plan)->input().planId, *grant, 0, patch), StatusCode::kTokenMismatch);
  auto receiving = (*runtime)->query((*plan)->input().planId, *grant);
  ASSERT_OK(receiving);
  EXPECT_EQ(receiving->state, EcRmwLocalState::Receiving);
  EXPECT_EQ(receiving->received.count(), 0);
  ASSERT_OK((*runtime)->put((*plan)->input().planId, *grant, 0, patch, Policy::RdmaOnly));
  ASSERT_ERROR((*runtime)->submit((*plan)->input().planId, *grant), StatusCode::kTokenMismatch);
  ASSERT_OK((*runtime)->submit((*plan)->input().planId, *grant, Policy::RdmaOnly));
  ASSERT_EQ(entered.wait_for(std::chrono::seconds(2)), std::future_status::ready);
  ASSERT_ERROR((*runtime)->prepareInstall(*plan, *grant), StatusCode::kTokenMismatch);
  auto replay = (*runtime)->prepareInstall(*plan, *grant, Policy::RdmaOnly);
  ASSERT_OK(replay);
  EXPECT_FALSE(replay->needed);  // Matching replay observes; it cannot start another job.
  auto running = (*runtime)->query((*plan)->input().planId, *grant);
  ASSERT_OK(running);
  EXPECT_EQ(running->state, EcRmwLocalState::Running);
  auto stopped = std::async(std::launch::async, [&] { return (*runtime)->stopAndJoin(); });
  EXPECT_EQ(stopped.wait_for(std::chrono::milliseconds(20)), std::future_status::timeout);
  io->resume.post();
  ASSERT_OK(stopped.get());
  auto done = (*runtime)->query((*plan)->input().planId, *grant);
  ASSERT_OK(done);
  EXPECT_EQ(done->state, EcRmwLocalState::Complete);
  EXPECT_EQ(done->error, StatusCode::kOK);
  EXPECT_EQ(io->binds, 1);
  EXPECT_EQ(io->writes, 12);
}

TEST(TestEcRmw, TransportInstallReservationSurvivesAdmissionGap) {
  using Policy = EcRmwRuntime::TransportPolicy;
  const std::string patch = "reserved";
  auto first = EcRmwPlan::create(zeroPlan(patch));
  ASSERT_OK(first);
  auto input = zeroPlan(patch);
  input.planId = Uuid::from(205, 206);
  input.operationId = Uuid::from(211, 212);
  auto second = EcRmwPlan::create(input);
  ASSERT_OK(second);
  auto key = AuthorizationTestAccess::key();
  auto firstGrant = AuthorizationTestAccess::grant(*key, **first);
  auto secondGrant = AuthorizationTestAccess::grant(*key, **second);
  ASSERT_OK(firstGrant);
  ASSERT_OK(secondGrant);
  auto runtime = EcRmwRuntime::create(key, Uuid::from(91, 92), (*first)->worker().nodeId, [] { return uint64_t(1000); });
  ASSERT_OK(runtime);
  auto firstIo = std::make_shared<MemoryIo>(*first);
  auto secondIo = std::make_shared<MemoryIo>(*second);
  ASSERT_OK(RuntimeTestAccess::install(**runtime, *first, *firstGrant, firstIo));
  std::promise<Result<EcRmwRuntime::Preparation>> prepared;
  auto atGap = prepared.get_future();
  std::promise<void> resume;
  auto resumeFuture = resume.get_future();
  std::future<Result<Void>> late;
  bool unblocked = false;
  auto cleanup = folly::makeGuard([&] {
    if (!unblocked) resume.set_value();
    if (late.valid()) late.wait();
    EXPECT_TRUE(bool((*runtime)->stopAndJoin()));
  });
  // An actual concurrent installer pauses after Runtime has released its idle
  // Entry, at the production admission-await boundary (no synthetic result).
  late = std::async(std::launch::async, [&]() -> Result<Void> {
    auto wanted = (*runtime)->prepareInstall(*first, *firstGrant, Policy::TcpOnly);
    const bool continueInstall = wanted && wanted->needed;
    prepared.set_value(std::move(wanted));
    resumeFuture.wait();
    if (!continueInstall) return makeError(StatusCode::kInvalidArg);
    return RuntimeTestAccess::install(**runtime, *first, *firstGrant, firstIo);
  });
  ASSERT_EQ(atGap.wait_for(std::chrono::seconds(2)), std::future_status::ready);
  auto preparedFirst = atGap.get();
  ASSERT_OK(preparedFirst);
  ASSERT_TRUE(preparedFirst->needed);
  ASSERT_ERROR((*runtime)->query((*first)->input().planId, *firstGrant), StatusCode::kKVStoreNotFound);
  ASSERT_ERROR((*runtime)->prepareInstall(*first, *firstGrant, Policy::RdmaOnly), StatusCode::kTokenMismatch);
  auto preparedSecond = (*runtime)->prepareInstall(*second, *secondGrant, Policy::RdmaOnly);
  ASSERT_OK(preparedSecond);
  ASSERT_TRUE(preparedSecond->needed);
  ASSERT_OK(RuntimeTestAccess::install(**runtime, *second, *secondGrant, secondIo, Policy::RdmaOnly));
  resume.set_value();
  unblocked = true;
  ASSERT_ERROR(late.get(), StatusCode::kTokenMismatch);
  auto retained = (*runtime)->query((*second)->input().planId, *secondGrant);
  ASSERT_OK(retained);
  EXPECT_EQ(retained->state, EcRmwLocalState::Receiving);
  EXPECT_EQ(retained->received.count(), 0);
  ASSERT_ERROR((*runtime)->put((*second)->input().planId, *secondGrant, 0, patch), StatusCode::kTokenMismatch);
  ASSERT_OK((*runtime)->put((*second)->input().planId, *secondGrant, 0, patch, Policy::RdmaOnly));
  EXPECT_EQ(firstIo->binds, 0);
  EXPECT_EQ(secondIo->binds, 0);
}
}  // namespace
}  // namespace hf3fs::storage
