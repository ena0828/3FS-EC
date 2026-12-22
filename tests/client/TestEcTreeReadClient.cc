#include <algorithm>
#include <atomic>
#include <bit>
#include <chrono>
#include <climits>
#include <filesystem>
#include <fstream>
#include <future>
#include <map>
#include <new>
#include <mutex>
#include <set>
#include <stdexcept>
#include <thread>
#include <type_traits>
#include <utility>
#include <folly/ScopeGuard.h>
#include <folly/experimental/TestUtil.h>
#include <folly/experimental/coro/Baton.h>
#include <folly/experimental/coro/BlockingWait.h>
#include <folly/experimental/coro/Sleep.h>
#include <folly/json.h>
#include <gtest/gtest.h>

#include "EcReadSyncProbe.h"
#include "client/ec/EcFileClient.h"
#include "client/ec/EcAllocationExport.h"
#include "client/ec/EcFileRunFactory.h"
#include "client/ec/detail/EcFileValidation.h"
#include "client/ec/detail/EcHelperSourceOrder.h"
#include "client/storage/StorageClientInMem.h"
#include "fbs/meta/EcRequestDigest.h"
#include "fbs/meta/MockService.h"
#include "storage/ec_codec/EcCodec.h"
#include "tests/FakeMgmtdClient.h"
#include "tests/GtestHelpers.h"

namespace hf3fs::client::ec {
namespace {
using folly::coro::blockingWait;
bool sameBytes(const auto &a, const auto &b) {
  const auto x = serde::serialize(a), y = serde::serialize(b);
  return std::string_view(x) == std::string_view(y);
}
meta::EcFileSessionRecord readSession() {
  meta::EcFileSessionRecord r;
  r.intent.object = {meta::InodeId(101), Uuid::random()};
  r.intent.birth = Uuid::random();
  r.intent.owner = {flat::Uid(123), Uuid::random()};
  r.intent.session = Uuid::random();
  r.intent.openRequest = Uuid::random();
  r.intent.rights = meta::kEcSessionRead;
  r.acceptedSequence = 1;
  return r;
}
meta::EcTreeReadRecord zeroRecord(const EcTreeReadRun &run, uint64_t eof) {
  meta::EcTreeReadRecord r;
  r.intent = run.intent;
  r.root.object = run.session.object;
  r.root.birth = run.session.birth;
  r.root.sequence = 3;
  r.root.epoch = 2;
  r.root.visibleLength = eof;
  r.shardBytes = run.shardBytes;
  auto requested = planEcFileRead(run.shardBytes, run.intent.selection.offset, run.intent.selection.length);
  EXPECT_TRUE(requested);
  auto clipped = clipEcFileRead(*requested, eof);
  EXPECT_TRUE(clipped);
  r.stripeCount = clipped->count;
  r.readableLength = clipped->length;
  for (size_t i = 0; i < r.stripeCount; ++i) r.stripes[i].slot.stripe = clipped->slices[i].stripe;
  return r;
}

TEST(TestEcTreeReadJournal, ExclusiveTypedJournalPreservesIdentityAndRejectsDrift) {
  auto session = readSession();
  auto run = prepareEcTreeRead(session, "tree-test", 8, 85, 90);
  ASSERT_OK(run);
  auto writeOnly = session;
  writeOnly.intent.rights = meta::kEcSessionWrite;
  ASSERT_ERROR(prepareEcTreeRead(writeOnly, "tree-test", 8, 0, 8), MetaCode::kNoPermission);
  auto bytes = encodeEcTreeReadRun(*run);
  ASSERT_OK(bytes);
  auto decoded = decodeEcTreeReadRun(*bytes);
  ASSERT_OK(decoded);
  EXPECT_TRUE(sameBytes(*run, *decoded));
  EXPECT_FALSE(decodeEcTreeReadRun(*bytes + "trailing"));
  EXPECT_FALSE(decodeEcTreeReadRun(std::string_view(*bytes).substr(0, bytes->size() - 1)));
  auto snapshot = zeroRecord(*run, 160);
  ASSERT_OK(validateEcTreeReadSnapshot(*run, snapshot));
  EXPECT_EQ(snapshot.stripes[0].slot.stripe, 1);
  auto bad = snapshot;
  bad.stripes[0].slot.stripe = 0;
  EXPECT_FALSE(validateEcTreeReadSnapshot(*run, bad));
  bad = snapshot;
  ++bad.root.sequence;
  EXPECT_FALSE(sameEcTreeReadSnapshot(snapshot, bad));
  folly::test::TemporaryDirectory temporary;
  const auto path = std::filesystem::path(temporary.path().string()) / "range";
  auto opened = EcTreeReadJournal::create(path, *run);
  ASSERT_OK(opened);
  auto journal = std::move(*opened);
  EXPECT_FALSE(EcTreeReadJournal::resume(path));
  EcTreeReadProgress p;
  p.acquisitionIssued = true;
  p.snapshot = snapshot;
  ASSERT_OK(journal->append(p));
  p.snapshot->state = meta::EcTreeReadState::Released;
  p.snapshot->closeAuthority = Uuid::random();
  p.releaseIssued = true;
  ASSERT_OK(journal->append(p));
  p.snapshot = snapshot;
  EXPECT_FALSE(journal->append(p));
  journal.reset();
  auto resumed = EcTreeReadJournal::resume(path);
  ASSERT_OK(resumed);
  EXPECT_TRUE(sameBytes((*resumed)->record(), *run));
  ASSERT_TRUE((*resumed)->latest()->snapshot);
  EXPECT_EQ((*resumed)->latest()->snapshot->state, meta::EcTreeReadState::Released);
}

// Real immutable journal bytes, including the existing lock. Export must not
// create, replace or append any entry, even after the read has been released.
std::string fileBytes(const std::filesystem::path &path) {
  std::ifstream input(path, std::ios::binary);
  return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}
std::map<std::string, std::string> journalBytes(const std::filesystem::path &path) {
  std::map<std::string, std::string> result;
  for (const auto &entry : std::filesystem::directory_iterator(path))
    result.emplace(entry.path().filename().string(), fileBytes(entry.path()));
  return result;
}
std::string bytesDigest(std::string_view bytes) {
  std::array<std::string_view, 10> parts{};
  parts[0] = bytes;
  auto digest = meta::computeEcLogicalSha256(parts, bytes.size());
  EXPECT_TRUE(digest);
  return digest ? serde::SerdeMethod<storage::EcSha256>::serdeToReadable(*digest) : "";
}

TEST(TestEcTreeReadJournal, ReadOnlyExportRejectsMissingLockIncompleteAndConflictingOutput) {
  folly::test::TemporaryDirectory temporary;
  const auto parent = std::filesystem::canonical(temporary.path().string());
  const auto path = parent / "range", output = parent / "export.json";
  auto run = prepareEcTreeRead(readSession(), "export-test", 8, 0, 80);
  ASSERT_OK(run);
  auto opened = EcTreeReadJournal::create(path, *run);
  ASSERT_OK(opened);
  auto journal = std::move(*opened);
  auto before = journalBytes(path);
  EXPECT_FALSE(exportEcTreeReadAllocations(path, output));  // live lock, no output
  EXPECT_FALSE(std::filesystem::exists(output));
  EXPECT_EQ(journalBytes(path), before);
  journal.reset();
  EXPECT_FALSE(exportEcTreeReadAllocations(path, output));  // no successful snapshot
  EXPECT_FALSE(std::filesystem::exists(output));
  auto inspected = EcTreeReadJournal::inspectExisting(path);
  ASSERT_OK(inspected);
  EcTreeReadProgress progress;
  progress.acquisitionIssued = true;
  progress.snapshot = zeroRecord(*run, 80);
  progress.dataReady = progress.localComplete = true;
  EXPECT_FALSE((*inspected)->append(progress));
  inspected->reset();
  EXPECT_EQ(journalBytes(path), before);
  ASSERT_TRUE(std::filesystem::remove(path / ".lock"));
  before = journalBytes(path);
  EXPECT_FALSE(EcTreeReadJournal::inspectExisting(path));
  EXPECT_FALSE(exportEcTreeReadAllocations(path, output));
  EXPECT_EQ(journalBytes(path), before);
  EXPECT_FALSE(std::filesystem::exists(path / ".lock"));
  // Ordinary resume retains its old API. Inspection never performs this repair.
  auto resumed = EcTreeReadJournal::resume(path);
  ASSERT_OK(resumed);
  progress.errorCode = StatusCode::kIOError;
  ASSERT_OK((*resumed)->append(progress));
  resumed->reset();
  EXPECT_FALSE(exportEcTreeReadAllocations(path, output));
  resumed = EcTreeReadJournal::resume(path);
  ASSERT_OK(resumed);
  progress.errorCode = 0;
  ASSERT_OK((*resumed)->append(progress));
  resumed->reset();
  before = journalBytes(path);
  EXPECT_FALSE(exportEcTreeReadAllocations(path, path / "inside.json"));
  ASSERT_OK(exportEcTreeReadAllocations(path, output));
  const auto saved = fileBytes(output);
  EXPECT_FALSE(exportEcTreeReadAllocations(path, output));
  EXPECT_EQ(fileBytes(output), saved);
  EXPECT_EQ(journalBytes(path), before);
  // Existing-state corruption must not become a plausible partial export.
  {
    std::ofstream altered(path / "record.data", std::ios::binary | std::ios::app);
    altered << "trailing";
  }
  EXPECT_FALSE(exportEcTreeReadAllocations(path, parent / "bad.json"));
  EXPECT_FALSE(std::filesystem::exists(parent / "bad.json"));
}

TEST(TestEcTreeReadJournal, SnapshotExportBoundsZeroEofAndEightDistinctRevisions) {
  folly::test::TemporaryDirectory temporary;
  const auto parent = std::filesystem::canonical(temporary.path().string());
  auto run = prepareEcTreeRead(readSession(), "export-bound-test", 8, 0, 640);
  ASSERT_OK(run);
  EXPECT_FALSE(prepareEcTreeRead(readSession(), "too-many", 8, 0, 641));
  for (auto eof : {uint64_t{0}, uint64_t{1}, uint64_t{640}}) {
    const auto path = parent / ("zero-" + std::to_string(eof));
    auto opened = EcTreeReadJournal::create(path, *run);
    ASSERT_OK(opened);
    EcTreeReadProgress progress;
    progress.acquisitionIssued = true;
    progress.snapshot = zeroRecord(*run, eof);
    progress.snapshot->state = meta::EcTreeReadState::Released;
    progress.snapshot->closeAuthority = Uuid::random();
    progress.releaseIssued = progress.dataReady = progress.localComplete = true;
    ASSERT_OK((*opened)->append(progress));
    opened->reset();
    const auto before = journalBytes(path);
    const auto output = parent / ("zero-" + std::to_string(eof) + ".json");
    ASSERT_OK(exportEcTreeReadAllocations(path, output));
    const auto value = folly::parseJson(fileBytes(output));
    EXPECT_EQ(value["selection"]["readable_length_decimal"].asString(), std::to_string(eof));
    EXPECT_EQ(value["slots"].size(), eof == 0 ? 0u : eof == 1 ? 1u : 8u);
    EXPECT_TRUE(value["revisions"].empty());
    EXPECT_EQ(journalBytes(path), before);
  }
  // A bounded, valid on-disk metadata fixture, not a network/data-read proof.
  auto snapshot = zeroRecord(*run, 640);
  snapshot.root.root = Uuid::random();
  std::array<std::string_view, 10> logical{};
  logical[0] = "x";
  auto hash = meta::computeEcLogicalSha256(logical, 1);
  ASSERT_OK(hash);
  for (size_t stripe = 0; stripe < 8; ++stripe) {
    auto &entry = snapshot.stripes[stripe];
    entry.slot.kind = meta::EcTreeSlotKind::Data;
    entry.slot.revision = 3;  // equal numeric revisions on distinct stripes stay distinct
    entry.slot.generation = 4;
    entry.slot.logicalLength = 1;
    entry.slot.contentSha256 = *hash;
    entry.snapshot.emplace();
    auto &pin = *entry.snapshot;
    pin.object = run->session.object;
    pin.owner = run->session.owner;
    pin.pin = run->intent.selection.pins[stripe].pin;
    pin.stripe = stripe;
    pin.revision = 3;
    pin.generation = 4;
    std::array<storage::EcScopeEndpoint, 12> endpoints;
    for (size_t shard = 0; shard < 12; ++shard) {
      auto &endpoint = pin.endpoints[shard];
      endpoint.identity.object = run->session.object.incarnation;
      endpoint.identity.stripe = stripe;
      endpoint.identity.generation = 4;
      endpoint.identity.shard = shard;
      endpoint.identity.allocation = Uuid::random();
      endpoint.operation = Uuid::random();
      endpoint.endpoint = {{flat::ChainId(200 + shard), flat::TargetId(300 + shard), flat::NodeId(100 + shard)},
                           Uuid::random(), Uuid::random()};
      endpoints[shard] = endpoint.endpoint.controlEndpoint();
    }
    auto digest = storage::computeEcScopeEndpointDigest(endpoints);
    ASSERT_OK(digest);
    pin.endpointSetDigest = *digest;
  }
  EcTreeReadProgress progress;
  progress.acquisitionIssued = progress.dataReady = progress.localComplete = true;
  progress.snapshot = snapshot;
  const auto path = parent / "eight", output = parent / "eight.json";
  auto opened = EcTreeReadJournal::create(path, *run);
  ASSERT_OK(opened);
  ASSERT_OK((*opened)->append(progress));
  opened->reset();
  ASSERT_OK(exportEcTreeReadAllocations(path, output));
  const auto bytes = fileBytes(output);
  EXPECT_LT(bytes.size(), 256u << 10);
  const auto value = folly::parseJson(bytes);
  ASSERT_EQ(value["revisions"].size(), 8u);
  for (size_t stripe = 0; stripe < 8; ++stripe) {
    const auto &revision = value["revisions"][stripe];
    EXPECT_EQ(revision["stripe_decimal"].asString(), std::to_string(stripe));
    EXPECT_EQ(revision["revision_decimal"].asString(), "3");
    EXPECT_EQ(revision["allocations"].size(), 12u);
  }
  // Per-stripe validation alone does not catch one UUID reused on two stripes.
  progress.snapshot->stripes[1].snapshot->endpoints[0].identity.allocation =
      progress.snapshot->stripes[0].snapshot->endpoints[0].identity.allocation;
  opened = EcTreeReadJournal::create(parent / "duplicate", *run);
  ASSERT_OK(opened);
  ASSERT_OK((*opened)->append(progress));
  opened->reset();
  EXPECT_FALSE(exportEcTreeReadAllocations(parent / "duplicate", parent / "duplicate.json"));
  EXPECT_FALSE(std::filesystem::exists(parent / "duplicate.json"));
}

struct FlatRange {
  meta::EcRangeSnapshot fixed;
  std::vector<meta::AcquireEcReadV2Rsp> reads;
  std::vector<Uuid> grantRequests, releaseRequests;
};
struct TreeCalls {
  meta::EcTreeReadRecord record;
  std::optional<meta::AcquireEcReadV2Rsp> data;
  std::optional<meta::AcquireEcReadV2Rsp> firstData;
  std::atomic<size_t> acquire{0}, refresh{0}, query{0}, release{0}, oldAcquire{0}, oldRelease{0};
  bool unknownFirst = false, missingQuery = false, attachUnexpectedRead = false;
  std::vector<meta::AcquireEcTreeReadReq> acquisitions;
  std::vector<meta::QueryEcTreeReadReq> queries;
  std::vector<meta::ReleaseEcTreeReadReq> releases;
  std::unique_ptr<FlatRange> flat;
  std::shared_ptr<storage::EcCapabilityKey> receiverKey = [] {
    std::array<uint8_t, 32> bytes{};
    bytes.fill(41);
    return std::make_shared<storage::EcCapabilityKey>(bytes);
  }();
  std::atomic<size_t> receiverDescriptions{0}, receiverApprovals{0};
  std::array<std::atomic<unsigned>, 12> approvalsByShard{};
  std::shared_ptr<folly::coro::Baton> approvalHold;
  std::atomic<size_t> approvalEntered{0};
  status_code_t approvalFailure = 0;
  uint16_t approvalHoldMask = 0xfff, approvalFailureMask = 0xfff;
  bool changedDescriptor = false;
};
class TreeService final : public meta::MockMetaService {
 public:
  explicit TreeService(std::shared_ptr<TreeCalls> calls)
      : calls_(std::move(calls)) {}
  CoTryTask<meta::AuthRsp> authenticate(serde::CallContext &, const meta::AuthReq &req) override {
    auto user = req.user;
    user.token.clear();
    co_return meta::AuthRsp{user};
  }
  CoTryTask<meta::EcTreeReadRsp> acquireEcTreeRead(serde::CallContext &,
                                                   const meta::AcquireEcTreeReadReq &req) override {
    calls_->acquisitions.push_back(req);
    if (!sameBytes(req.intent, calls_->record.intent) || req.client.uuid != calls_->record.intent.owner.client)
      co_return makeError(StatusCode::kTokenMismatch);
    meta::EcTreeReadRsp rsp;
    rsp.record = calls_->record;
    if (req.stripeIndex) {
      ++calls_->refresh;
      const auto &read = *req.stripeIndex == 0 && calls_->firstData ? calls_->firstData : calls_->data;
      if (*req.stripeIndex >= calls_->record.stripeCount || !read ||
          read->manifest.stripe != calls_->record.stripes[*req.stripeIndex].slot.stripe)
        co_return makeError(StatusCode::kInvalidArg);
      rsp.read = read;
    } else {
      ++calls_->acquire;
      if (calls_->unknownFirst && calls_->acquire == 1) co_return makeError(TransactionCode::kMaybeCommitted);
    }
    co_return rsp;
  }
  CoTryTask<meta::EcTreeReadRsp> queryEcTreeRead(serde::CallContext &, const meta::QueryEcTreeReadReq &req) override {
    ++calls_->query;
    calls_->queries.push_back(req);
    if (!sameBytes(req.intent, calls_->record.intent) || req.client.uuid != calls_->record.intent.owner.client)
      co_return makeError(StatusCode::kTokenMismatch);
    if (calls_->missingQuery) co_return makeError(MetaCode::kNotFound);
    meta::EcTreeReadRsp rsp;
    rsp.record = calls_->record;
    if (calls_->attachUnexpectedRead) rsp.read = calls_->data;
    co_return rsp;
  }
  CoTryTask<meta::EcTreeReadRsp> releaseEcTreeRead(serde::CallContext &,
                                                   const meta::ReleaseEcTreeReadReq &req) override {
    ++calls_->release;
    calls_->releases.push_back(req);
    if (!sameBytes(req.intent, calls_->record.intent) || req.client.uuid != calls_->record.intent.owner.client)
      co_return makeError(StatusCode::kTokenMismatch);
    calls_->record.state = meta::EcTreeReadState::Released;
    calls_->record.closeAuthority = Uuid::random();
    calls_->record.revocations = req.revocations;
    meta::EcTreeReadRsp rsp;
    rsp.record = calls_->record;
    co_return rsp;
  }
  CoTryTask<meta::EcRangeRsp> acquireEcRangeV2(serde::CallContext &, const meta::AcquireEcRangeV2Req &req) override {
    ++calls_->acquire;
    co_return flatRange(req);
  }
  CoTryTask<meta::EcRangeRsp> queryEcRangeV2(serde::CallContext &, const meta::QueryEcRangeV2Req &req) override {
    ++calls_->query;
    co_return flatRange(req);
  }
  CoTryTask<meta::AcquireEcReadV2Rsp> acquireEcReadV2(serde::CallContext &,
                                                      const meta::AcquireEcReadV2Req &req) override {
    ++calls_->oldAcquire;
    if (!calls_->flat) co_return makeError(StatusCode::kFoundBug, "tree read must never use flat35");
    auto &flat = *calls_->flat;
    flat.grantRequests.push_back(req.uuid);
    for (size_t i = 0; i < flat.fixed.stripeCount; ++i) {
      const auto &s = flat.fixed.stripes[i].snapshot;
      if (req.object == s.object && req.stripe == s.stripe && req.pin == s.pin && req.client.uuid == s.owner.client)
        co_return flat.reads.at(i);
    }
    co_return makeError(StatusCode::kTokenMismatch);
  }
  CoTryTask<meta::AcquireEcReadBoundV2Rsp> acquireEcReadBoundV2(serde::CallContext &,
      const meta::AcquireEcReadBoundV2Req &req) override {
    if (!calls_->flat) co_return makeError(StatusCode::kFoundBug);
    for (const auto &read : calls_->flat->reads) {
      if (req.object != read.snapshot.object || req.stripe != read.snapshot.stripe || req.pin != read.snapshot.pin)
        continue;
      meta::EcReceiverReadDescriptor descriptor;
      descriptor.manifest = read.manifest;
      descriptor.snapshot = read.snapshot;
      descriptor.contentSha256 = read.contentSha256;
      if (req.phase == meta::EcReceiverReadPhase::Authorize && holdApproval(req.challenges))
        { ++calls_->approvalEntered; co_await *calls_->approvalHold; }
      co_return approve(descriptor, req.phase, req.descriptorDigest, req.challenges);
    }
    co_return makeError(StatusCode::kTokenMismatch);
  }
  CoTryTask<meta::EcTreeReadBoundRsp> acquireEcTreeReadBound(serde::CallContext &,
      const meta::AcquireEcTreeReadBoundReq &req) override {
    if (!sameBytes(req.intent, calls_->record.intent) || req.client.uuid != calls_->record.intent.owner.client)
      co_return makeError(StatusCode::kTokenMismatch);
    meta::EcTreeReadBoundRsp result;
    result.record = calls_->record;
    if (!req.stripeIndex) {
      ++calls_->receiverDescriptions;
      if (req.phase != meta::EcReceiverReadPhase::Describe) co_return makeError(StatusCode::kInvalidArg);
      co_return result;
    }
    const auto index = *req.stripeIndex;
    const auto &read = index == 0 && calls_->firstData ? calls_->firstData : calls_->data;
    if (index >= result.record.stripeCount || !read) co_return makeError(StatusCode::kInvalidArg);
    meta::EcReceiverReadDescriptor descriptor;
    descriptor.origin = storage::EcReadOrigin::TreeRange;
    descriptor.manifest = read->manifest;
    descriptor.snapshot = read->snapshot;
    descriptor.contentSha256 = read->contentSha256;
    auto context = meta::ecTreeReadContextDigest(result.record, index);
    CO_RETURN_ON_ERROR(context);
    descriptor.contextDigest = *context;
    if (req.phase == meta::EcReceiverReadPhase::Authorize && holdApproval(req.challenges))
      { ++calls_->approvalEntered; co_await *calls_->approvalHold; }
    auto approved = approve(descriptor, req.phase, req.descriptorDigest, req.challenges);
    CO_RETURN_ON_ERROR(approved);
    result.read = std::move(*approved);
    co_return result;
  }
  CoTryTask<meta::ReleaseEcReadV2Rsp> releaseEcReadV2(serde::CallContext &,
                                                      const meta::ReleaseEcReadV2Req &req) override {
    ++calls_->oldRelease;
    if (!calls_->flat) co_return makeError(StatusCode::kFoundBug, "tree release must never use flat36");
    auto &flat = *calls_->flat;
    flat.releaseRequests.push_back(req.uuid);
    for (auto &entry : flat.fixed.stripes) {
      const auto &s = entry.snapshot;
      if (req.object != s.object || req.stripe != s.stripe || req.pin != s.pin || req.client.uuid != s.owner.client)
        continue;
      entry.state = meta::EcRangePinState::Released;
      meta::ReleaseEcReadV2Rsp rsp;
      rsp.pin = req.pin;
      rsp.drain.revocation = Uuid::random();
      rsp.drain.expectedEndpoints = rsp.drain.acknowledgedEndpoints = 12;
      rsp.drain.state = meta::EcV2DrainState::ReadReleased;
      co_return rsp;
    }
    co_return makeError(StatusCode::kTokenMismatch);
  }

 private:
  bool holdApproval(const meta::EcReadReceiverChallenges &challenges) const {
    if (!calls_->approvalHold) return false;
    for (size_t i = 0; i < challenges.size(); ++i)
      if (challenges[i] && (calls_->approvalHoldMask & (1u << i))) return true;
    return false;
  }
  Result<meta::AcquireEcReadBoundV2Rsp> approve(const meta::EcReceiverReadDescriptor &descriptor,
      meta::EcReceiverReadPhase phase, const storage::EcSha256 &digest,
      const meta::EcReadReceiverChallenges &challenges) {
    meta::AcquireEcReadBoundV2Rsp result;
    result.descriptor = descriptor;
    result.maxLifetimeMicros = storage::kEcReceiverReadDefaultLifetimeMicros;
    if (phase == meta::EcReceiverReadPhase::Describe) {
      ++calls_->receiverDescriptions;
      return result;
    }
    ++calls_->receiverApprovals;
    for (size_t i = 0; i < challenges.size(); ++i)
      if (challenges[i] && calls_->approvalFailure && (calls_->approvalFailureMask & (1u << i)))
        return makeError(calls_->approvalFailure, "scripted Meta approval rejection");
    CHECK_RESULT(actual, meta::digestEcReceiverReadDescriptor(descriptor));
    if (actual != digest) return makeError(StatusCode::kTokenMismatch);
    CHECK_RESULT(bindings, meta::ecReadPinBindings(descriptor));
    for (size_t i = 0; i < challenges.size(); ++i) {
      if (!challenges[i]) continue;
      ++calls_->approvalsByShard[i];
      CHECK_RESULT(verified, storage::verifyEcReadReceiverChallenge(*calls_->receiverKey, *challenges[i], bindings[i]));
      CHECK_RESULT(grant, storage::signEcReceiverReadCapability(*calls_->receiverKey, verified));
      result.grants[i] = std::move(grant);
    }
    if (calls_->changedDescriptor) result.descriptor.contentSha256[0] ^= 1;
    return result;
  }
  Result<meta::EcRangeRsp> flatRange(const meta::EcRangeReq &req) const {
    if (!calls_->flat) return makeError(StatusCode::kFoundBug, "tree read must never use flat ranges");
    const auto &fixed = calls_->flat->fixed;
    if (req.uuid != fixed.requestId || req.rangeId != fixed.rangeId || req.client.uuid != fixed.owner.client ||
        !sameBytes(req.selection, fixed.selection))
      return makeError(StatusCode::kTokenMismatch);
    meta::EcRangeRsp rsp;
    rsp.snapshot = fixed;
    return rsp;
  }
  std::shared_ptr<TreeCalls> calls_;
};
// Only this native StorageClient transport boundary is scripted. MetaClient,
// Serde, range journal, NativeEcBlockTransport, quorum, codec and SHA are real;
// unsigned fixture claims are not a server-authentication or TCP proof.
class TreeStorage final : public storage::client::StorageClientInMem {
 public:
  using StorageClientInMem::StorageClientInMem;
  storage::EcCodec::Shards shards;
  std::map<uint64_t, storage::EcCodec::Shards> flatShards;
  std::shared_ptr<folly::coro::Baton> hold;
  std::promise<void> entered;
  unsigned holdAt = 1;
  enum class LastFault { None, Allocation, Unexpected };
  LastFault lastFault = LastFault::None;
  std::atomic<unsigned> throws{0};
  std::atomic<unsigned> active{0}, calls{0}, mask{0};
  std::atomic<unsigned> transportMask{0}, payloadBytes{0}, columns{0};
  std::mutex tagMutex;
  std::optional<std::set<Uuid>> provisionalTags;
  std::optional<std::chrono::steady_clock::time_point> faultDeadline;
  std::array<std::atomic<unsigned>, 2> faultArrivals{};
  uint16_t missingMask = 3, corruptMask = 0, staleMask = 0;
  status_code_t missingCode = StorageClientCode::kChunkNotFound;
  std::optional<std::chrono::steady_clock::time_point> requireFullDeadline;
  std::shared_ptr<TreeCalls> receiver;
  std::array<std::atomic<unsigned>, 12> challengeCounts{}, receiverReads{};
  std::atomic<unsigned> challengeCalls{0}, boundCalls{0};
  std::atomic<unsigned> activeChallenges{0}, finishedStalledChallenges{0};
  std::array<std::atomic<int64_t>, 12> challengeBudgetMicros{}, requestedLifetimes{};
  uint16_t stalledChallengeMask = 0;
  std::atomic<unsigned> enteredStalledChallenges{0};
  bool waitForStalledChallengesBeforeData = false;
  const Uuid receiverRuntime = Uuid::random();
  unsigned expireReads = 0;
  status_code_t receiverFailure = StorageCode::kEcReadReceiverExpired;
  uint16_t receiverFailureMask = 0;
  std::shared_ptr<folly::coro::Baton> boundHold;
  struct DelayedReply {
    std::chrono::steady_clock::time_point callerDeadline;
    folly::coro::Baton release;
    std::atomic<unsigned> preparedInTime{0}, deliveredLate{0};
  };
  std::unique_ptr<DelayedReply> delayedReply;
  bool waitForHeldApprovalBeforeData = false;
  CoTryTask<storage::EcReadReceiverChallenge> challengeEcReadPinControlled(storage::EcReadPinChallengeReq req,
      storage::client::EcRequestControl control) override {
    ++activeChallenges;
    SCOPE_EXIT { --activeChallenges; };
    ++challengeCalls;
    const auto index = req.binding.identity.shard;
    if (index >= challengeCounts.size()) co_return makeError(StatusCode::kInvalidArg);
    ++challengeCounts[index];
    challengeBudgetMicros[index] = std::chrono::duration_cast<std::chrono::microseconds>(
        control.deadline - std::chrono::steady_clock::now()).count();
    requestedLifetimes[index] = req.requestedLifetimeMicros;
    if (missingMask & (1u << index)) co_return makeError(RPCCode::kConnectFailed);
    if (stalledChallengeMask & (1u << index)) {
      // This stand-in never supplies a reply and retains its frame until the
      // challenge sub-budget expires. It exercises client ownership, not TCP.
      enteredStalledChallenges.fetch_or(1u << index);
      while (std::chrono::steady_clock::now() < control.deadline)
        co_await folly::coro::sleep(std::chrono::milliseconds(1));
      ++finishedStalledChallenges;
      co_return makeError(StorageClientCode::kTimeout);
    }
    if (control.cancellation.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
    if (control.deadline <= std::chrono::steady_clock::now()) co_return makeError(StorageClientCode::kTimeout);
    storage::EcReadReceiverClaims claims;
    static_cast<storage::EcReadPinBinding &>(claims) = req.binding;
    claims.runtime = receiverRuntime;
    claims.nonce = Uuid::random();
    claims.issuedBootMicros = 1000;
    claims.expiresBootMicros = 1000 + req.requestedLifetimeMicros;
    co_return storage::signEcReadReceiverChallenge(*receiver->receiverKey, claims);
  }
  CoTryTask<storage::EcReadBlockResultV2> readEcBlockBoundV2Controlled(storage::EcReadBlockBoundV2Req wire,
      storage::client::EcRequestControl control) override {
    ++active;
    SCOPE_EXIT { --active; };
    ++boundCalls;
    const auto &request = wire.request;
    const auto index = request.identity.shard;
    const auto count = ++receiverReads[index];
    while (waitForHeldApprovalBeforeData && !receiver->approvalEntered.load() &&
           !control.cancellation.isCancellationRequested() && std::chrono::steady_clock::now() < control.deadline)
      co_await folly::coro::sleep(std::chrono::milliseconds(1));
    while (waitForStalledChallengesBeforeData && enteredStalledChallenges.load() != stalledChallengeMask &&
           !control.cancellation.isCancellationRequested() && std::chrono::steady_clock::now() < control.deadline)
      co_await folly::coro::sleep(std::chrono::milliseconds(1));
    if (boundHold) co_await *boundHold;
    if (control.cancellation.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
    if (control.deadline <= std::chrono::steady_clock::now()) co_return makeError(StorageClientCode::kTimeout);
    if ((receiverFailureMask & (1u << index)) || count <= expireReads) co_return makeError(receiverFailure);
    auto verified = storage::verifyEcReceiverReadCapability(*receiver->receiverKey, wire.grant,
        wire.grant.challenge.claims, receiverRuntime, 1001);
    CO_RETURN_ON_ERROR(verified);
    CO_RETURN_ON_ERROR(storage::validateEcReadPinRequest(verified->binding(), request, wire.blockIndex));
    storage::EcReadBlockResultV2 result;
    auto &receipt = result.receipt;
    receipt.identity = request.identity;
    receipt.operationId = request.operationId;
    receipt.engineUuid = verified->binding().engineUuid;
    receipt.targetIncarnation = verified->binding().targetIncarnation;
    receipt.vChainId = request.vChainId;
    receipt.targetId = request.targetId;
    receipt.length = request.integrity.wholeLength;
    receipt.crc32c = request.integrity.wholeCrc32c;
    receipt.integrityRoot = request.integrity.root;
    result.blockIndex = wire.blockIndex;
    const auto &rows = flatShards.empty() ? shards : std::as_const(flatShards).at(request.identity.stripe);
    result.payload.data = rows[index].substr(size_t(wire.blockIndex) * storage::kEcIntegrityBlockBytes,
                                            request.integrity.blocks[wire.blockIndex].validLength);
    if (delayedReply) {
      // Model a valid response already in flight, past the server's last check.
      if (std::chrono::steady_clock::now() < control.deadline) ++delayedReply->preparedInTime;
      co_await delayedReply->release;
      if (std::chrono::steady_clock::now() >= delayedReply->callerDeadline) ++delayedReply->deliveredLate;
    }
    co_return result;
  }
  CoTryTask<storage::EcReadBlockResultV2> readEcBlockV2Controlled(storage::EcReadBlockV2Req wire,
                                                                  storage::client::EcRequestControl control) override {
    transportMask.fetch_or(control.transport == EcStorageTransportPolicy::TcpOnly ? 1u :
                           control.transport == EcStorageTransportPolicy::RdmaOnly ? 2u : 4u);
    ++active;
    SCOPE_EXIT { --active; };
    if (++calls == holdAt && hold) {
      entered.set_value();
      co_await *hold;
    }
    const auto &req = wire.request;
    if (req.identity.stripe == 2 && lastFault != LastFault::None) {
      ++throws;
      if (lastFault == LastFault::Allocation) throw std::bad_alloc{};
      throw std::runtime_error("controlled final Data block failure");
    }
    if (provisionalTags) {
      std::lock_guard lock(tagMutex);
      provisionalTags->insert(req.tag.clientId.uuid);
    }
    if (faultDeadline && control.deadline == *faultDeadline) {
      // The two counting tests need both failing candidates to have run.
      // A hedge could otherwise finish before an earlier task is scheduled.
      if (wire.blockIndex >= faultArrivals.size()) co_return makeError(StatusCode::kInvalidArg);
      auto &arrived = faultArrivals[wire.blockIndex];
      if (req.identity.shard < 2) arrived.fetch_or(1u << req.identity.shard);
      if (req.identity.shard == 11) {
        while (arrived.load() != 3) {
          if (control.cancellation.isCancellationRequested() || std::chrono::steady_clock::now() >= *faultDeadline)
            co_return makeError(StorageClientCode::kTimeout);
          co_await folly::coro::sleep(std::chrono::milliseconds(1));
        }
      }
    }
    mask.fetch_or(1u << req.identity.shard);
    columns.fetch_or(1u << wire.blockIndex);
    // Two actual candidate errors require parity, rather than returning ten
    // unconstrained data buffers directly to the range client.
    if (requireFullDeadline && control.deadline < *requireFullDeadline)
      co_return makeError(StorageClientCode::kTimeout);
    const auto bit = 1u << req.identity.shard;
    if (staleMask & bit) co_return makeError(StatusCode::kTokenStale);
    if (missingMask & bit) co_return makeError(missingCode);
    storage::EcReadBlockResultV2 rsp;
    rsp.receipt.identity = req.identity;
    rsp.receipt.operationId = req.operationId;
    rsp.receipt.engineUuid = wire.grant.claims.engineUuid;
    rsp.receipt.targetIncarnation = wire.grant.claims.targetIncarnation;
    rsp.receipt.vChainId = req.vChainId;
    rsp.receipt.targetId = req.targetId;
    rsp.receipt.length = req.integrity.wholeLength;
    rsp.receipt.crc32c = req.integrity.wholeCrc32c;
    rsp.receipt.integrityRoot = req.integrity.root;
    rsp.blockIndex = wire.blockIndex;
    const auto &rows = flatShards.empty() ? shards : std::as_const(flatShards).at(req.identity.stripe);
    rsp.payload.data = rows[req.identity.shard].substr(size_t(wire.blockIndex) * storage::kEcIntegrityBlockBytes,
                                                      req.integrity.blocks[wire.blockIndex].validLength);
    if (corruptMask & bit) rsp.payload.data[0] ^= 1;
    payloadBytes.fetch_add(rsp.payload.data.size());
    co_return rsp;
  }
};
class TestEcTreeReadClient : public ::testing::Test {
 protected:
  void SetUp() override {
    metaConfig_.set_network_type(net::Address::TCP);
    metaConfig_.retry_default().set_retry_init_wait(0_ms);
    mgmtd_ = hf3fs::tests::FakeMgmtdClient::create({}, 1, 0);
    storage_ = std::make_shared<TreeStorage>(ClientId::random(), storageConfig_, *mgmtd_);
    storage_->receiver = calls_;
    session_ = readSession();
    open();
  }
  void TearDown() override {
    if (client_) blockingWait(client_->close());
    if (meta_) meta_->stop();
  }
  void open() {
    if (client_) blockingWait(client_->close());
    client_.reset();
    if (meta_) meta_->stop();
    meta_.reset();
    serde::ClientMockContext mock;
    mock.setService(std::make_unique<TreeService>(calls_));
    meta_ = std::make_shared<meta::client::MetaClient>(ClientId(session_.intent.owner.client),
                                                       metaConfig_,
                                                       std::make_unique<meta::client::MetaClient::StubFactory>(mock),
                                                       mgmtd_,
                                                       storage_,
                                                       false);
    auto connected =
        blockingWait(EcFileClient::connect(meta_,
                                           storage_,
                                           mgmtd_,
                                           flat::UserInfo{session_.intent.owner.uid, flat::Gid(123), "test-token"},
                                           session_.intent.owner.client,
                                           pool_));
    ASSERT_OK(connected);
    client_ = std::move(*connected);
  }
  EcStripeControl control() {
    EcStripeControl value{std::chrono::steady_clock::now() + std::chrono::seconds(30), {}};
    value.receiverRead = false;  // This fixture's original methods exercise timed-grant compatibility.
    return value;
  }
  void create(uint64_t offset, uint64_t length, uint64_t eof, uint32_t width = 8) {
    auto run = prepareEcTreeRead(session_, "tree-client-test", width, offset, length);
    ASSERT_OK(run);
    path_ = std::filesystem::path(temporary_.path().string()) / "range";
    auto opened = EcTreeReadJournal::create(path_, *run);
    ASSERT_OK(opened);
    journal_ = std::shared_ptr<EcTreeReadJournal>(std::move(*opened));
    calls_->record = zeroRecord(*run, eof);
  }
  void installData(std::string logical = "0123456789abcdefXYZ", size_t index = 0) {
    ASSERT_LT(index, calls_->record.stripeCount);
    auto &r = calls_->record;
    r.root.root = Uuid::random();
    calls_->data.emplace();
    auto &read = *calls_->data;
    auto &slot = r.stripes[index].slot;
    ASSERT_NO_FATAL_FAILURE(
        makeRead(read, slot.stripe, journal_->record().intent.selection.pins[index].pin, logical, r.shardBytes));
    slot.kind = meta::EcTreeSlotKind::Data;
    slot.revision = read.manifest.revision;
    slot.generation = read.manifest.generation;
    slot.logicalLength = read.manifest.logicalLength;
    slot.contentSha256 = read.contentSha256;
    r.stripes[index].snapshot = read.snapshot;
    ASSERT_OK(validateEcTreeReadSnapshot(journal_->record(), r));
  }
  // Prefix in Data, a seven-byte logical hole, one sparse stripe and a
  // second Data leaf. A nonzero lastBytes stops within that leaf.
  void privateDelivery(std::string &expected, uint32_t lastBytes = 0, uint32_t width = 8192) {
    const uint32_t stripe = 10 * width, offset = stripe - 113;
    std::string first(stripe - 7, 'A'), last(width + 19, 'B');
    for (size_t i = 0; i < first.size(); ++i) first[i] = char((13 * i + 7) % 251);
    for (size_t i = 0; i < last.size(); ++i) last[i] = char((31 * i + 23) % 251);
    expected = first.substr(offset);
    expected.resize(113 + stripe, '\0');
    expected += last;
    expected.append(23, '\0');
    const auto eof = offset + expected.size();
    if (lastBytes) {
      ASSERT_LT(lastBytes, last.size());
      expected.resize(113 + stripe + lastBytes);
    }
    ASSERT_NO_FATAL_FAILURE(create(offset, expected.size() + (lastBytes ? 0 : 41), eof, width));
    ASSERT_NO_FATAL_FAILURE(installData(first, 0));
    calls_->firstData = std::move(calls_->data);
    storage_->flatShards.emplace(0, std::move(storage_->shards));
    ASSERT_NO_FATAL_FAILURE(installData(last, 2));
    storage_->flatShards.emplace(2, std::move(storage_->shards));
    storage_->missingMask = 0;
    ASSERT_EQ(calls_->record.readableLength, expected.size());
  }
  void makeRead(meta::AcquireEcReadV2Rsp &read, uint64_t stripe, Uuid pin, std::string_view logical, uint32_t width) {
    auto encoded = storage::EcCodec::encode(logical, width);
    ASSERT_OK(encoded);
    storage_->shards = std::move(*encoded);
    auto &m = read.manifest;
    m.object = session_.intent.object;
    m.stripe = stripe;
    m.revision = 3;
    m.generation = 4;
    m.logicalLength = logical.size();
    std::array<std::string_view, 10> input{};
    input[0] = logical;
    auto hash = meta::computeEcLogicalSha256(input, logical.size());
    ASSERT_OK(hash);
    read.contentSha256 = *hash;
    auto &s = read.snapshot;
    s.object = m.object;
    s.owner = session_.intent.owner;
    s.pin = pin;
    s.stripe = m.stripe;
    s.revision = m.revision;
    s.generation = m.generation;
    auto routing = mgmtd_->cloneRoutingInfo();
    std::array<storage::EcScopeEndpoint, 12> endpoints;
    for (size_t n = 0; n < 12; ++n) {
      flat::NodeInfo node;
      node.app.nodeId = flat::NodeId(100 + n);
      node.type = flat::NodeType::STORAGE;
      node.status = flat::NodeStatus::HEARTBEAT_CONNECTED;
      routing->raw()->nodes[node.app.nodeId] = node;
      flat::TargetInfo target;
      target.nodeId = node.app.nodeId;
      target.targetId = flat::TargetId(200 + n);
      target.chainId = flat::ChainId(300 + n);
      target.publicState = flat::PublicTargetState::SERVING;
      routing->raw()->targets[target.targetId] = target;
      flat::ChainInfo chain;
      chain.chainId = target.chainId;
      chain.chainVersion = flat::ChainVersion(1);
      flat::ChainTargetInfo member;
      member.targetId = target.targetId;
      member.publicState = flat::PublicTargetState::SERVING;
      chain.targets = {member};
      routing->raw()->chains[chain.chainId] = chain;
      auto &f = m.fragments[n];
      f.identity.object = m.object.incarnation;
      f.identity.stripe = m.stripe;
      f.identity.generation = m.generation;
      f.identity.shard = n;
      f.identity.allocation = Uuid::random();
      f.operation = Uuid::random();
      f.placement = {target.chainId, target.targetId, node.app.nodeId};
      auto integrity = storage::computeEcIntegrity(f.identity, storage_->shards[n]);
      ASSERT_OK(integrity);
      f.integrity = *integrity;
      auto &e = s.endpoints[n];
      e.identity = f.identity;
      e.operation = f.operation;
      e.endpoint = {f.placement, Uuid::random(), Uuid::random()};
      endpoints[n] = e.endpoint.controlEndpoint();
      read.readGrants[n].emplace();
      auto &c = read.readGrants[n]->claims;
      c.identity = f.identity;
      c.fragmentOperationId = f.operation;
      c.engineUuid = e.endpoint.engineUuid;
      c.targetIncarnation = e.endpoint.targetIncarnation;
      c.nodeId = node.app.nodeId;
      c.chainId = target.chainId;
      c.targetId = target.targetId;
      c.expectedLength = width;
      c.expectedCrc32c = f.integrity.wholeCrc32c;
      auto digest = storage::digestEcIntegrityV2(f.identity, f.integrity);
      ASSERT_OK(digest);
      c.integrityDigest = *digest;
      c.ownerUid = s.owner.uid;
      c.clientNamespace = s.owner.client;
      c.scopeObject = m.object.incarnation;
      c.scopeKind = storage::EcGrantScope::ReadPin;
      c.scopeId = s.pin;
      c.grantId = Uuid::random();
      c.rights = uint16_t(storage::EcGrantRightV2::ReadBlock);
      c.issuedAtSeconds = 1000;
      c.expiresAtSeconds = 1100;
    }
    auto digest = storage::computeEcScopeEndpointDigest(endpoints);
    ASSERT_OK(digest);
    s.endpointSetDigest = *digest;
    mgmtd_->setRoutingInfo(routing);
  }
  void setHeartbeat(flat::RoutingInfo &routing, size_t shard, bool connected) {
    const auto &p = calls_->data->manifest.fragments[shard].placement;
    auto &chain = routing.chains.at(p.chain);
    auto &target = routing.targets.at(p.target);
    ++chain.chainVersion;
    chain.targets[0].publicState = target.publicState =
        connected ? flat::PublicTargetState::SERVING : flat::PublicTargetState::LASTSRV;
    target.localState = connected ? flat::LocalTargetState::UPTODATE : flat::LocalTargetState::OFFLINE;
    routing.nodes.at(p.node).status =
        connected ? flat::NodeStatus::HEARTBEAT_CONNECTED : flat::NodeStatus::HEARTBEAT_FAILED;
  }
  folly::test::TemporaryDirectory temporary_;
  folly::CPUThreadPoolExecutor pool_{2};
  meta::client::MetaClient::Config metaConfig_;
  storage::client::StorageClient::Config storageConfig_;
  std::shared_ptr<hf3fs::tests::FakeMgmtdClient> mgmtd_;
  std::shared_ptr<TreeStorage> storage_;
  std::shared_ptr<TreeCalls> calls_ = std::make_shared<TreeCalls>();
  std::shared_ptr<meta::client::MetaClient> meta_;
  std::shared_ptr<EcFileClient> client_;
  meta::EcFileSessionRecord session_;
  std::filesystem::path path_;
  std::shared_ptr<EcTreeReadJournal> journal_;
};

// Exercise the flat file client with the same codec, route table and scripted
// native block transport. It must use its own durable range and pin protocol.
class TestEcFlatReadClient : public TestEcTreeReadClient {
 protected:
  void prepare(std::string_view contents, uint32_t width, uint64_t offset, uint64_t length) {
    calls_->flat = std::make_unique<FlatRange>();
    auto &flat = *calls_->flat;
    auto &s = flat.fixed;
    s.file.object = session_.intent.object;
    s.file.layout.incarnation = s.file.object.incarnation;
    s.file.layout.shardBytes = width;
    s.file.epoch = 1;
    s.file.length = contents.size();
    s.owner = session_.intent.owner;
    auto r = prepareEcFileRead(s.file, s.owner, "flat-client-test", offset, length, Uuid::random());
    ASSERT_OK(r);
    path_ = std::filesystem::path(temporary_.path().string()) / r->rangeId.toHexString();
    auto opened = EcFileRunJournal::create(path_, *r);
    ASSERT_OK(opened);
    run_ = std::shared_ptr<EcFileRunJournal>(std::move(*opened));
    s.requestId = r->rangeRequest;
    s.rangeId = r->rangeId;
    s.selection = detail::fileSelection(*r);
    auto plan = planEcFileRead(width, offset, length);
    ASSERT_OK(plan);
    auto clipped = clipEcFileRead(*plan, contents.size());
    ASSERT_OK(clipped);
    s.readableLength = clipped->length;
    s.stripeCount = clipped->count;
    storage_->missingMask = 0;
    storage_->flatShards.clear();
    for (size_t i = 0; i < clipped->count; ++i) {
      const auto &slot = r->slots[i];
      auto &read = flat.reads.emplace_back();
      const auto logical = contents.substr(slot.stripe * 10 * width, 10 * width);
      ASSERT_NO_FATAL_FAILURE(makeRead(read, slot.stripe, slot.pin, logical, width));
      storage_->flatShards.emplace(slot.stripe, std::move(storage_->shards));
      auto &entry = s.stripes[i];
      entry.state = meta::EcRangePinState::Active;
      entry.logicalLength = read.manifest.logicalLength;
      entry.snapshot = read.snapshot;
      entry.contentSha256 = read.contentSha256;
    }
    ASSERT_OK(detail::validateFileSnapshot(*r, s));
  }
  EcStripeControl direct() {
    auto c = control();
    c.flatRangeRead = true;
    return c;
  }
  void checkReceiverDeadline(folly::coro::Baton &release) {
    auto selected = direct();
    selected.receiverRead = true;
    SCOPE_EXIT { release.post(); };
    selected.deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(250);
    if (storage_->delayedReply) storage_->delayedReply->callerDeadline = selected.deadline;
    // read() starts the operation on the client's executor. Neither starting
    // another thread nor waiting for a probe is part of the fault schedule.
    auto pending = client_->read(run_, selected);
    std::this_thread::sleep_until(selected.deadline);
    release.post();
    auto result = blockingWait(std::move(pending));
    RecordProperty("receiver_challenges", storage_->challengeCalls.load());
    RecordProperty("receiver_approvals", calls_->approvalsByShard[0].load());
    RecordProperty("receiver_bound_reads", storage_->boundCalls.load());
    if (storage_->delayedReply) {
      RecordProperty("prepared_before_block_deadline", storage_->delayedReply->preparedInTime.load());
      RecordProperty("delivered_after_caller_deadline", storage_->delayedReply->deliveredLate.load());
    }
    EXPECT_EQ(storage_->boundCalls.load(), 1u);
    EXPECT_EQ(storage_->active.load(), 0u);
    EXPECT_EQ(client_->payloadBytes(), 0u);
    ASSERT_ERROR(result, StorageClientCode::kTimeout);
    ASSERT_TRUE(run_->latest());
    EXPECT_FALSE(run_->latest()->dataReady);
    EXPECT_TRUE(run_->latest()->localComplete);
    EXPECT_EQ(run_->latest()->errorCode, StorageClientCode::kTimeout);
  }
  static std::string_view bytes(const EcFileReadOutput &result) {
    return {reinterpret_cast<const char *>(result.data.bytes().data()), result.data.size()};
  }
  std::shared_ptr<EcFileRunJournal> run_;
};

TEST_F(TestEcFlatReadClient, OnlyIntersectingBlocksAndNoChangeToWholeReadDefaults) {
  constexpr uint32_t block = storage::kEcIntegrityBlockBytes, width = block + 13;
  std::string contents(10 * width, '\0');
  for (size_t i = 0; i < contents.size(); ++i) contents[i] = char((i * 17 + i / 97) % 251);
  ASSERT_NO_FATAL_FAILURE(prepare(contents, width, width - 4, 10));
  auto selected = blockingWait(client_->read(run_, direct()));
  ASSERT_OK(selected);
  EXPECT_EQ(selected->wholeStripesVerified, 0u);
  EXPECT_EQ(selected->partialStripesVerified, 1u);
  EXPECT_EQ(selected->wholeReadFallbacks, 0u);
  EXPECT_EQ(bytes(*selected), contents.substr(width - 4, 10));
  EXPECT_EQ(storage_->mask.load(), 3u);
  EXPECT_EQ(storage_->columns.load(), 3u);
  EXPECT_EQ(storage_->calls.load(), 2u);
  EXPECT_EQ(storage_->payloadBytes.load(), block + 13);
  auto forced = direct();
  forced.verifyWholeStripe = true;
  for (const auto &options : {control(), forced}) {
    auto before = storage_->payloadBytes.load();
    auto full = blockingWait(client_->read(run_, options));
    ASSERT_OK(full);
    EXPECT_EQ(full->wholeStripesVerified, 1u);
    EXPECT_EQ(full->partialStripesVerified, 0u);
    EXPECT_EQ(bytes(*full), bytes(*selected));
    EXPECT_GE(storage_->payloadBytes.load() - before, 10 * width);
  }
  EXPECT_EQ(calls_->acquire, 1u);
  EXPECT_EQ(calls_->query, 2u);
  EXPECT_EQ(calls_->oldAcquire, 3u);
  EXPECT_EQ(calls_->oldRelease, 0u);
  EXPECT_TRUE(blockingWait(client_->releaseRead(run_, control())).allReleased);
}

TEST_F(TestEcFlatReadClient, ClipsEofAndResumesCrossStripeReadsOnOriginalPins) {
  std::string contents(91, '\0');
  contents[77] = 'a';
  contents[81] = 'b';
  contents.back() = 'c';
  ASSERT_NO_FATAL_FAILURE(prepare(contents, 8, 77, 40));
  for (size_t attempt = 0; attempt < 2; ++attempt) {
    if (attempt) {
      run_.reset();
      auto resumed = EcFileRunJournal::resume(path_);
      ASSERT_OK(resumed);
      run_ = std::shared_ptr<EcFileRunJournal>(std::move(*resumed));
    }
    auto read = blockingWait(client_->read(run_, direct()));
    ASSERT_OK(read);
    EXPECT_EQ(bytes(*read), contents.substr(77));
    EXPECT_EQ(read->snapshot.stripeCount, 2);
    EXPECT_EQ(read->wholeStripesVerified, 1u);
    EXPECT_EQ(read->partialStripesVerified, 1u);
    EXPECT_TRUE(run_->latest()->dataReady);
    EXPECT_EQ(storage_->active.load(), 0u);
  }
  const auto &slots = run_->record().slots;
  const auto &flat = *calls_->flat;
  EXPECT_EQ(calls_->acquire, 1u);
  EXPECT_EQ(calls_->query, 1u);
  EXPECT_EQ(flat.grantRequests, (std::vector<Uuid>{slots[0].acquireRequest, slots[1].acquireRequest,
                                                 slots[0].acquireRequest, slots[1].acquireRequest}));
  EXPECT_TRUE(flat.releaseRequests.empty());
  EXPECT_TRUE(blockingWait(client_->releaseRead(run_, control())).allReleased);
  EXPECT_EQ(flat.releaseRequests, (std::vector<Uuid>{slots[0].releaseRequest, slots[1].releaseRequest}));
  ASSERT_ERROR(blockingWait(client_->read(run_, direct())), StatusCode::kTokenStale);
  EXPECT_EQ(calls_->oldAcquire, 4u);

  ASSERT_NO_FATAL_FAILURE(prepare(contents, 8, contents.size(), 3));
  auto eof = blockingWait(client_->read(run_, direct()));
  ASSERT_OK(eof);
  EXPECT_EQ(eof->data.size(), 0u);
  EXPECT_EQ(eof->wholeStripesVerified, 0u);
  EXPECT_EQ(eof->partialStripesVerified, 0u);
  EXPECT_EQ(calls_->oldAcquire, 4u);
  EXPECT_TRUE(blockingWait(client_->releaseRead(run_, control())).allReleased);
  EXPECT_EQ(calls_->oldRelease, 2u);
}

TEST_F(TestEcFlatReadClient, RejectsSnapshotWidthAndGrantDriftBeforeStorage) {
  ASSERT_NO_FATAL_FAILURE(prepare("0123456789abcdefXYZ", 8, 7, 4));
  auto &flat = *calls_->flat;
  auto &fixed = flat.fixed.stripes[0];
  // Flat stripes have no sparse Data tail. A short manifest cannot create a hole.
  --fixed.logicalLength;
  ASSERT_ERROR(blockingWait(client_->read(run_, direct())), StatusCode::kDataCorruption);
  ++fixed.logicalLength;
  EXPECT_EQ(calls_->oldAcquire, 0u);
  auto &read = flat.reads[0];
  const auto original = read;
  read.contentSha256[0] ^= 1;
  ASSERT_ERROR(blockingWait(client_->read(run_, direct())), StatusCode::kDataCorruption);
  read = original;
  ++read.snapshot.revision;
  ++read.manifest.revision;
  ASSERT_ERROR(blockingWait(client_->read(run_, direct())), StatusCode::kDataCorruption);
  read = original;
  // All twelve fragments and claims are internally consistent at width
  // nine. Only the layout already pinned at width eight disagrees.
  auto recoded = storage::EcCodec::encode("0123456789abcdefXYZ", 9);
  ASSERT_OK(recoded);
  for (size_t i = 0; i != 12; ++i) {
    auto &fragment = read.manifest.fragments[i];
    auto integrity = storage::computeEcIntegrity(fragment.identity, (*recoded)[i]);
    ASSERT_OK(integrity);
    fragment.integrity = *integrity;
    auto digest = storage::digestEcIntegrityV2(fragment.identity, fragment.integrity);
    ASSERT_OK(digest);
    auto &claims = read.readGrants[i]->claims;
    claims.expectedLength = 9;
    claims.expectedCrc32c = integrity->wholeCrc32c;
    claims.integrityDigest = *digest;
  }
  ASSERT_ERROR(blockingWait(client_->read(run_, direct())), StatusCode::kDataCorruption);
  read = original;
  read.readGrants[11].reset();
  ASSERT_ERROR(blockingWait(client_->read(run_, direct())), StatusCode::kDataCorruption);
  EXPECT_EQ(calls_->oldAcquire, 4u);
  EXPECT_EQ(storage_->calls.load(), 0u);
  EXPECT_FALSE(run_->latest()->dataReady);
  EXPECT_TRUE(blockingWait(client_->releaseRead(run_, control())).allReleased);
}

TEST_F(TestEcFlatReadClient, RequiresWholeStripeAfterCorruptionOrTimeout) {
  constexpr uint32_t width = storage::kEcIntegrityBlockBytes + 13;
  std::string contents(10 * width, 'x');
  contents[5] = 'y';
  ASSERT_NO_FATAL_FAILURE(prepare(contents, width, 4, 3));
  auto c = direct();
  c.recoverReadBlocks = true;  // This applies only to tree reads.
  storage_->corruptMask = 1;
  auto recovered = blockingWait(client_->read(run_, c));
  ASSERT_OK(recovered);
  EXPECT_EQ(recovered->wholeStripesVerified, 1u);
  EXPECT_EQ(recovered->partialStripesVerified, 0u);
  EXPECT_EQ(recovered->wholeReadFallbacks, 1u);
  EXPECT_EQ(bytes(*recovered), "xyx");
  EXPECT_GE(storage_->calls.load(), 21u);
  EXPECT_EQ(storage_->columns.load(), 3u);
  EXPECT_EQ(calls_->oldAcquire, 1u);
  EXPECT_TRUE(blockingWait(client_->releaseRead(run_, control())).allReleased);

  // A simulated slow direct read must leave the original deadline for recovery.
  // Even mutually consistent Meta replies cannot hide a bad whole-stripe SHA.
  ASSERT_NO_FATAL_FAILURE(prepare(contents, width, 4, 3));
  auto &flat = *calls_->flat;
  flat.fixed.stripes[0].contentSha256[0] ^= 1;
  flat.reads[0].contentSha256 = flat.fixed.stripes[0].contentSha256;
  storage_->corruptMask = 0;
  storage_->columns = 0;
  storage_->calls = 0;
  storage_->requireFullDeadline = c.deadline;
  ASSERT_ERROR(blockingWait(client_->read(run_, c)), StatusCode::kDataCorruption);
  EXPECT_EQ(storage_->columns.load(), 3u);
  EXPECT_GE(storage_->calls.load(), 21u);
  EXPECT_FALSE(run_->latest()->dataReady);
  EXPECT_EQ(storage_->active.load(), 0u);
  EXPECT_TRUE(blockingWait(client_->releaseRead(run_, control())).allReleased);
}

TEST_F(TestEcFlatReadClient, WholeRecoveryCrossChecksBothMissingDescriptorsOnTheSamePin) {
  constexpr uint32_t block = storage::kEcIntegrityBlockBytes, width = block + 13;
  const std::string contents(2 * width, 'x');
  ASSERT_NO_FATAL_FAILURE(prepare(contents, width, 0, 4));
  storage_->missingMask = 3;
  auto &read = calls_->flat->reads[0];
  auto &missing = read.manifest.fragments[1];
  auto changed = storage_->flatShards.at(0)[1];
  changed.back() ^= 1;
  auto integrity = storage::computeEcIntegrity(missing.identity, changed);
  ASSERT_OK(integrity);
  missing.integrity = *integrity;
  auto digest = storage::digestEcIntegrityV2(missing.identity, *integrity);
  ASSERT_OK(digest);
  auto &claims = read.readGrants[1]->claims;
  claims.expectedCrc32c = integrity->wholeCrc32c;
  claims.integrityDigest = *digest;
  // Ten surviving rows still reconstruct the correct logical SHA. The
  // unrequested short block of the second missing fragment contradicts it.
  for (auto options : {control(), direct()}) {
    storage_->columns = 0;
    ASSERT_ERROR(blockingWait(client_->read(run_, options)), StatusCode::kDataCorruption);
    EXPECT_EQ(storage_->columns.load(), 3u);
    EXPECT_FALSE(run_->latest()->dataReady);
    EXPECT_EQ(storage_->active.load(), 0u);
  }
  EXPECT_TRUE(blockingWait(client_->releaseRead(run_, control())).allReleased);
}

TEST_F(TestEcFlatReadClient, NeverPublishesPartialDataOrRecoversAuthorizationErrors) {
  ASSERT_NO_FATAL_FAILURE(prepare("0123456789abcdefXYZ", 8, 7, 4));
  storage_->staleMask = 2;
  ASSERT_ERROR(blockingWait(client_->read(run_, direct())), StatusCode::kTokenStale);
  EXPECT_EQ(storage_->calls.load(), 2u);
  EXPECT_FALSE(run_->latest()->dataReady);
  EXPECT_EQ(client_->payloadBytes(), 0u);
  storage_->staleMask = 0;
  storage_->missingMask = 7;
  ASSERT_FALSE(blockingWait(client_->read(run_, direct())));
  EXPECT_FALSE(run_->latest()->dataReady);
  EXPECT_EQ(client_->payloadBytes(), 0u);
  EXPECT_EQ(storage_->active.load(), 0u);
  EXPECT_EQ(calls_->acquire, 1u);
  EXPECT_TRUE(blockingWait(client_->releaseRead(run_, control())).allReleased);
}

TEST_F(TestEcFlatReadClient, JoinsCancelledReadBeforeRetryAndRelease) {
  ASSERT_NO_FATAL_FAILURE(prepare("0123456789abcdefXYZ", 8, 9, 3));
  auto expired = direct();
  expired.deadline = std::chrono::steady_clock::now();
  ASSERT_ERROR(blockingWait(client_->read(run_, expired)), StorageClientCode::kTimeout);
  EXPECT_EQ(calls_->acquire, 0u);
  storage_->hold = std::make_shared<folly::coro::Baton>();
  auto entered = storage_->entered.get_future();
  CancellationSource stop;
  auto c = direct();
  c.cancellation = stop.getToken();
  auto first = client_->read(run_, c);
  EXPECT_EQ(entered.wait_for(std::chrono::seconds(5)), std::future_status::ready);
  auto overlap = client_->read(run_, direct());
  stop.requestCancellation();
  storage_->hold->post();
  ASSERT_ERROR(blockingWait(std::move(overlap)), StorageClientCode::kResourceBusy);
  ASSERT_ERROR(blockingWait(std::move(first)), StorageClientCode::kRequestCanceled);
  EXPECT_EQ(storage_->active.load(), 0u);
  EXPECT_EQ(client_->payloadBytes(), 0u);
  EXPECT_FALSE(run_->latest()->dataReady);
  EXPECT_TRUE(run_->latest()->localComplete);
  EXPECT_EQ(calls_->oldRelease, 0u);
  auto retry = blockingWait(client_->read(run_, direct()));
  ASSERT_OK(retry);
  EXPECT_EQ(bytes(*retry), "9ab");
  EXPECT_EQ(calls_->acquire, 1u);
  EXPECT_EQ(calls_->oldAcquire, 2u);
  EXPECT_TRUE(blockingWait(client_->releaseRead(run_, control())).allReleased);
}

TEST_F(TestEcTreeReadClient, FixedSnapshotComparisonMatchesCanonicalWire) {
  ASSERT_NO_FATAL_FAILURE(create(0, 8, 19));
  ASSERT_NO_FATAL_FAILURE(installData());
  const auto &original = calls_->record;
  // Use the original normalized wire comparison as an independent oracle.
  auto check = [](const auto &before, const auto &after, bool expected) {
    auto left = before, right = after;
    left.state = right.state = meta::EcTreeReadState::Active;
    left.closeAuthority = right.closeAuthority = Uuid::zero();
    left.revocations = right.revocations = {};
    const bool accepted = sameBytes(left, right) && before.state <= after.state &&
                          (before.closeAuthority.is_nil() || before.closeAuthority == after.closeAuthority);
    EXPECT_EQ(accepted, expected);
    EXPECT_EQ(bool(sameEcTreeReadSnapshot(before, after)), accepted);
  };
  auto reject = [&](auto change) {
    auto candidate = original;
    change(candidate);
    check(original, candidate, false);
  };
  check(original, original, true);
  reject([](auto &r) { ++r.version; });
  reject([](auto &r) { r.intent.owner.client = Uuid::zero(); });
  reject([](auto &r) { ++r.intent.selection.pins.back().stripe; });
  reject([](auto &r) { ++r.root.epoch; });
  reject([](auto &r) { ++r.shardBytes; });
  reject([](auto &r) { ++r.readableLength; });
  reject([](auto &r) { ++r.stripeCount; });
  reject([](auto &r) { r.stripes[0].snapshot.reset(); });
  reject([](auto &r) { r.stripes[0].snapshot->owner.uid = flat::Uid(0); });
  reject([](auto &r) { r.stripes[0].snapshot->endpointSetDigest.back() ^= 1; });
  for (size_t i = 0; i < original.stripes.size(); ++i) {
    SCOPED_TRACE(i);
    reject([i](auto &r) { r.stripes[i].slot.contentSha256.back() ^= 1; });
  }
  reject([](auto &r) { r.stripes.back().snapshot.emplace(); });
  for (size_t i = 0; i < original.stripes[0].snapshot->endpoints.size(); ++i) {
    SCOPED_TRACE(i);
    reject([i](auto &r) { ++r.stripes[0].snapshot->endpoints[i].identity.generation; });
    reject([i](auto &r) { r.stripes[0].snapshot->endpoints[i].operation = Uuid::zero(); });
    reject([i](auto &r) { r.stripes[0].snapshot->endpoints[i].endpoint.targetIncarnation = Uuid::zero(); });
  }

  auto closing = original;
  closing.state = meta::EcTreeReadState::Closing;
  closing.closeAuthority = journal_->record().releaseRequest;
  closing.revocations[0] = journal_->record().revocations[0];
  auto released = closing;
  released.state = meta::EcTreeReadState::Released;
  check(original, closing, true);
  check(closing, closing, true);
  check(closing, released, true);
  check(original, released, true);
  check(released, closing, false);
  check(closing, original, false);
  auto changed = released;
  changed.closeAuthority = journal_->record().queryRequest;
  check(closing, changed, false);
  changed = released;
  changed.revocations.back() = journal_->record().queryRequest;
  check(closing, changed, true);  // Identity comparison excludes revocations; snapshot validation checks them.
  ASSERT_OK(validateEcTreeReadSnapshot(journal_->record(), released));
  EXPECT_FALSE(validateEcTreeReadSnapshot(journal_->record(), changed));
}

TEST_F(TestEcTreeReadClient, ReadAndReleasePersistSixBoundariesAndRetireEveryPrefix) {
  using State = meta::EcTreeReadState;
  create(0, 80, 80);
  installData();
  const auto active = calls_->record;
  const auto run = journal_->record();
  {
    auto data = blockingWait(client_->readTree(journal_, control()));
    ASSERT_OK(data);
    ASSERT_EQ(data->data.size(), 80u);
    EXPECT_EQ(data->contiguousDataBytes, 19u);
    EXPECT_EQ(storage_->active.load(), 0);
  }
  ASSERT_TRUE(journal_->latest());
  ASSERT_EQ(journal_->latest()->sequence, 2u);
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
  const auto released = calls_->record;
  ASSERT_EQ(released.state, State::Released);
  EXPECT_EQ(calls_->query.load(), 1u);
  EXPECT_EQ(calls_->release.load(), 1u);
  ASSERT_EQ(journal_->latest()->sequence, 5u);
  journal_.reset();

  std::array<EcTreeReadProgress, 6> stages;
  for (size_t i = 0; i < stages.size(); ++i) {
    auto value = decodeEcTreeReadProgress(fileBytes(path_ / fmt::format("state-{:020}.data", i)));
    ASSERT_OK(value);
    ASSERT_OK(value->validate(run, i ? &stages[i - 1] : nullptr));
    ASSERT_EQ(value->sequence, i);
    EXPECT_EQ(value->attempt, i >= 3 ? 1u : 0u);
    EXPECT_TRUE(value->acquisitionIssued);
    EXPECT_EQ(value->dataReady, i >= 2);
    EXPECT_EQ(value->releaseIssued, i >= 4);
    EXPECT_EQ(value->localComplete, i == 2 || i == 5);
    EXPECT_EQ(value->errorCode, 0u);
    ASSERT_EQ(value->snapshot.has_value(), i != 0);
    if (i) EXPECT_TRUE(sameBytes(*value->snapshot, i == 5 ? released : active));
    stages[i] = std::move(*value);
  }

  // Replay every durable prefix. No restart may create a new range or
  // read any data while retiring the original operation.
  const auto reads = storage_->calls.load();
  for (size_t cut = 1; cut <= stages.size(); ++cut) {
    SCOPED_TRACE(cut);
    calls_->record = cut == stages.size() ? released : active;
    const auto path = path_.parent_path() / fmt::format("prefix-{}", cut);
    auto made = EcTreeReadJournal::create(path, run);
    ASSERT_OK(made);
    for (size_t i = 0; i < cut; ++i) ASSERT_OK((*made)->append(stages[i]));
    made->reset();
    auto reopened = EcTreeReadJournal::resumeRetirement(path);
    ASSERT_OK(reopened);
    journal_ = std::shared_ptr<EcTreeReadJournal>(std::move(*reopened));
    const auto queries = calls_->query.load(), releases = calls_->release.load();
    auto result = blockingWait(client_->releaseTree(journal_, control()));
    ASSERT_OK(result);
    ASSERT_EQ(result->state, State::Released);
    ASSERT_EQ(result->revocations[0], run.revocations[0]);
    ASSERT_EQ(calls_->query.load(), queries + 1);
    ASSERT_EQ(calls_->release.load(), releases + (cut != stages.size()));
    ASSERT_TRUE(journal_->latest()->snapshot);
    EXPECT_TRUE(journal_->latest()->localComplete);
    EXPECT_EQ(journal_->latest()->dataReady, cut >= 3);
    EXPECT_TRUE(sameBytes(*journal_->latest()->snapshot, *result));
    EXPECT_EQ(calls_->queries.back().uuid, run.queryRequest);
    EXPECT_TRUE(sameBytes(calls_->queries.back().intent, run.intent));
    EXPECT_EQ(calls_->releases.back().uuid, run.releaseRequest);
    EXPECT_TRUE(sameBytes(calls_->releases.back().intent, run.intent));
    journal_.reset();
  }
  EXPECT_EQ(calls_->acquire.load(), 1u);
  EXPECT_EQ(calls_->refresh.load(), 1u);
  EXPECT_EQ(storage_->calls.load(), reads);
}

TEST_F(TestEcTreeReadClient, UnchangedPhaseStillChecksIdentityAndFailedTerminalSaveRequiresReopen) {
  create(0, 80, 80);
  installData();
  const auto active = calls_->record;
  const auto run = journal_->record();
  // Fail the first intent publication. Even after the obstruction is gone
  // the original object must refuse retries until a fresh directory scan.
  const auto first = path_ / fmt::format("state-{:020}.data", 0);
  ASSERT_TRUE(std::filesystem::create_directory(first));
  ASSERT_ERROR(blockingWait(client_->readTree(journal_, control())), StatusCode::kIOError);
  ASSERT_TRUE(journal_->poisoned());
  ASSERT_FALSE(journal_->latest());
  ASSERT_TRUE(std::filesystem::remove(first));
  ASSERT_ERROR(blockingWait(client_->readTree(journal_, control())), StatusCode::kIOError);
  ASSERT_ERROR(blockingWait(client_->releaseTree(journal_, control())), StatusCode::kIOError);
  ASSERT_EQ(calls_->acquire.load() + calls_->refresh.load() + calls_->query.load() + calls_->release.load(), 0u);
  journal_.reset();
  auto initial = EcTreeReadJournal::resume(path_);
  ASSERT_OK(initial);
  journal_ = std::shared_ptr<EcTreeReadJournal>(std::move(*initial));
  ASSERT_FALSE(journal_->latest());

  // Resume a pre-compaction v1 journal with separate begin and intent,
  // observed range, data-ready and local completion states.
  EcTreeReadProgress p;
  ASSERT_OK(journal_->append(p));
  p.acquisitionIssued = true;
  ASSERT_OK(journal_->append(p));
  p.snapshot = active;
  ASSERT_OK(journal_->append(p));
  p.dataReady = true;
  ASSERT_OK(journal_->append(p));
  p.localComplete = true;
  ASSERT_OK(journal_->append(p));
  journal_.reset();
  auto resumed = EcTreeReadJournal::resume(path_);
  ASSERT_OK(resumed);
  journal_ = std::shared_ptr<EcTreeReadJournal>(std::move(*resumed));

  ++calls_->record.root.sequence;
  ASSERT_FALSE(blockingWait(client_->releaseTree(journal_, control())));
  EXPECT_EQ(calls_->release.load(), 0u);
  ASSERT_TRUE(journal_->latest()->snapshot);
  EXPECT_TRUE(sameBytes(*journal_->latest()->snapshot, active));
  ASSERT_NE(journal_->latest()->errorCode, 0u);
  calls_->record = active;

  // The next two records are begin and release intent. Block publication
  // of the following terminal record after Meta has accepted the release.
  const auto failed = path_ / fmt::format("state-{:020}.data", journal_->latest()->sequence + 3);
  ASSERT_TRUE(std::filesystem::create_directory(failed));
  ASSERT_ERROR(blockingWait(client_->releaseTree(journal_, control())), StatusCode::kIOError);
  ASSERT_TRUE(journal_->poisoned());
  ASSERT_TRUE(journal_->latest()->releaseIssued);
  ASSERT_FALSE(journal_->latest()->localComplete);
  ASSERT_TRUE(sameBytes(*journal_->latest()->snapshot, active));
  ASSERT_EQ(calls_->record.state, meta::EcTreeReadState::Released);
  ASSERT_EQ(calls_->release.load(), 1u);
  ASSERT_EQ(calls_->releases.front().revocations[0], run.revocations[0]);
  ASSERT_ERROR(blockingWait(client_->releaseTree(journal_, control())), StatusCode::kIOError);
  EXPECT_EQ(calls_->query.load(), 2u);
  journal_.reset();
  ASSERT_TRUE(std::filesystem::remove(failed));

  auto recovered = EcTreeReadJournal::resumeRetirement(path_);
  ASSERT_OK(recovered);
  journal_ = std::shared_ptr<EcTreeReadJournal>(std::move(*recovered));
  auto result = blockingWait(client_->releaseTree(journal_, control()));
  ASSERT_OK(result);
  ASSERT_TRUE(sameBytes(*result, calls_->record));
  ASSERT_TRUE(journal_->latest()->snapshot);
  EXPECT_TRUE(sameBytes(*journal_->latest()->snapshot, *result));
  EXPECT_TRUE(journal_->latest()->dataReady && journal_->latest()->localComplete);
  EXPECT_EQ(journal_->latest()->errorCode, 0u);
  EXPECT_EQ(calls_->query.load(), 3u);
  EXPECT_EQ(calls_->queries.back().uuid, run.queryRequest);

  // The terminal phase is unchanged in all three replies. None may
  // bypass validation or overwrite the prior proof on a retirement retry.
  const auto stable = *journal_->latest();
  calls_->record.closeAuthority = Uuid::random();
  ASSERT_ERROR(blockingWait(client_->releaseTree(journal_, control())), StatusCode::kInvalidFormat);
  calls_->record = *result;
  calls_->record.revocations[0] = Uuid::random();
  ASSERT_ERROR(blockingWait(client_->releaseTree(journal_, control())), StatusCode::kInvalidFormat);
  calls_->record = *result;
  ASSERT_TRUE(calls_->data);
  calls_->attachUnexpectedRead = true;
  ASSERT_ERROR(blockingWait(client_->releaseTree(journal_, control())), StatusCode::kDataCorruption);
  calls_->attachUnexpectedRead = false;
  EXPECT_TRUE(sameBytes(*journal_->latest(), stable));
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
  EXPECT_TRUE(sameBytes(*journal_->latest(), stable));
  EXPECT_EQ(calls_->query.load(), 7u);
  EXPECT_EQ(calls_->release.load(), 1u);
  EXPECT_EQ(calls_->acquire.load(), 0u);
  EXPECT_EQ(calls_->refresh.load(), 0u);
  EXPECT_EQ(storage_->calls.load(), 0u);
}

TEST_F(TestEcTreeReadClient, ZeroRangeClipsEofAndReleasesThrough55Only) {
  create(85, 90, 160);
  auto output = blockingWait(client_->readTree(journal_, control()));
  ASSERT_OK(output);
  ASSERT_EQ(output->data.size(), 75);
  EXPECT_EQ(output->contiguousDataBytes, 0u);
  EXPECT_TRUE(std::all_of(output->data.bytes().begin(), output->data.bytes().end(), [](auto b) { return b == 0; }));
  EXPECT_EQ(storage_->calls, 0);
  auto released = blockingWait(client_->releaseTree(journal_, control()));
  ASSERT_OK(released);
  EXPECT_EQ(released->state, meta::EcTreeReadState::Released);
  ASSERT_EQ(calls_->releases.size(), 1);
  for (const auto &id : calls_->releases[0].revocations) EXPECT_TRUE(id.is_nil());
  EXPECT_EQ(calls_->oldAcquire, 0);
  EXPECT_EQ(calls_->oldRelease, 0);
  EXPECT_FALSE(blockingWait(client_->readTree(journal_, control())));
  EXPECT_EQ(calls_->acquire, 1);
}

TEST_F(TestEcTreeReadClient, RetirementSpansMissingQueriesAndResumesTheOriginalRead) {
  create(85, 20, 160);
  calls_->unknownFirst = true;
  ASSERT_ERROR(blockingWait(client_->readTree(journal_, control())), TransactionCode::kMaybeCommitted);
  ASSERT_TRUE(journal_->latest());
  const auto start = journal_->latest()->sequence;
  const auto original = journal_->record();
  calls_->missingQuery = true;
  for (int i = 0; i < 8; ++i) {
    journal_.reset();
    auto resumed = EcTreeReadJournal::resumeRetirement(path_);
    ASSERT_OK(resumed);
    journal_ = std::shared_ptr<EcTreeReadJournal>(std::move(*resumed));
    ASSERT_ERROR(blockingWait(client_->readTree(journal_, control())), StatusCode::kInvalidArg);
    ASSERT_ERROR(blockingWait(client_->releaseTree(journal_, control())), MetaCode::kNotFound);
    ASSERT_TRUE(journal_->latest());
    EXPECT_FALSE(journal_->latest()->localComplete);
    EXPECT_EQ(journal_->latest()->sequence, start + 1);
    EXPECT_FALSE(journal_->latest()->snapshot);
  }
  EXPECT_EQ(calls_->query, 8u);
  EXPECT_EQ(calls_->release, 0u);
  calls_->missingQuery = false;
  auto released = blockingWait(client_->releaseTree(journal_, control()));
  ASSERT_OK(released);
  ASSERT_EQ(released->state, meta::EcTreeReadState::Released);
  ASSERT_TRUE(journal_->latest()->localComplete);
  const auto finished = journal_->latest()->sequence;
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
  EXPECT_EQ(journal_->latest()->sequence, finished);
  EXPECT_EQ(calls_->acquire, 1u);
  EXPECT_EQ(calls_->release, 1u);
  EXPECT_EQ(calls_->query, 10u);
  for (const auto &q : calls_->queries) {
    EXPECT_EQ(q.uuid, original.queryRequest);
    EXPECT_TRUE(sameBytes(q.intent, original.intent));
  }
}

TEST_F(TestEcTreeReadClient, UnknownAndMissingResumeNeverCreateAnotherSnapshot) {
  create(85, 20, 160);
  calls_->unknownFirst = true;
  ASSERT_ERROR(blockingWait(client_->readTree(journal_, control())), TransactionCode::kMaybeCommitted);
  const auto original = journal_->record();
  journal_.reset();
  open();
  auto resumed = EcTreeReadJournal::resume(path_);
  ASSERT_OK(resumed);
  journal_ = std::shared_ptr<EcTreeReadJournal>(std::move(*resumed));
  calls_->missingQuery = true;
  ASSERT_ERROR(blockingWait(client_->readTree(journal_, control())), MetaCode::kNotFound);
  EXPECT_EQ(calls_->acquire, 1);
  calls_->missingQuery = false;
  auto output = blockingWait(client_->readTree(journal_, control()));
  ASSERT_OK(output);
  EXPECT_EQ(calls_->acquire, 1);
  EXPECT_TRUE(sameBytes(journal_->record(), original));
  for (const auto &q : calls_->queries) {
    EXPECT_EQ(q.uuid, original.queryRequest);
    EXPECT_TRUE(sameBytes(q.intent, original.intent));
  }
  ++calls_->record.root.sequence;
  EXPECT_FALSE(blockingWait(client_->readTree(journal_, control())));
  EXPECT_EQ(calls_->acquire, 1);
}

TEST_F(TestEcTreeReadClient, HelperRotationBalancesEverySourcePositionForEachRepairMask) {
  auto object = Uuid::from(1234, 5678);
  meta::EcTreeRoot root;
  root.object.incarnation = object;
  for (uint16_t mask = 1; mask < 4096; ++mask) {
    if (std::popcount(mask) > 2) continue;
    std::array<uint16_t, 10> seen{};
    for (int stripe = 0; stripe < 12 - std::popcount(mask); ++stripe) {
      auto choice = detail::selectHelperSources(root, stripe, mask, nullptr, nullptr);
      ASSERT_OK(choice);
      uint16_t used = mask;
      for (size_t i = 0; i < choice->size(); ++i) {
        ASSERT_LT((*choice)[i], 12);
        const uint16_t bit = 1u << (*choice)[i];
        ASSERT_FALSE(used & bit);
        used |= bit;
        seen[i] |= bit;
      }
    }
    for (auto column : seen) ASSERT_EQ(column, 0xfff ^ mask);
  }
  for (uint16_t mask : {0, 7, 4096, 65535})
    ASSERT_ERROR(detail::selectHelperSources(root, 0, mask, nullptr, nullptr), StatusCode::kInvalidArg);
  ASSERT_OK(detail::selectHelperSources(root, UINT64_MAX, 3, nullptr, nullptr));
}

TEST_F(TestEcTreeReadClient, HelperGroupingMinimizesCrossingsWithFixedEnds) {
  const detail::HelperOrder initial{11, 4, 8, 2, 6, 5, 10, 3, 1, 7};
  detail::HelperZones zones{};
  const std::array<std::string_view, 3> names{"A", "B", "C"};
  for (size_t pattern = 0; pattern < 59049; ++pattern) {
    auto code = pattern;
    unsigned used = 0;
    for (uint8_t shard : initial) {
      used |= 1u << (code % 3);
      zones[shard] = names[code % 3];
      code /= 3;
    }
    auto cost = [&](const detail::HelperOrder &order) {
      int changes = 0;
      for (size_t i = 1; i < order.size(); ++i) changes += zones[order[i]] != zones[order[i - 1]];
      return changes;
    };
    auto plan = detail::groupHelperZones(initial, zones);
    ASSERT_TRUE(std::is_permutation(initial.begin(), initial.end(), plan.begin()));
    ASSERT_EQ(plan.front(), initial.front());
    ASSERT_EQ(plan.back(), initial.back());
    const auto z = std::popcount(used);
    const auto minimum = z - 1 + int(z > 1 && zones[initial.front()] == zones[initial.back()]);
    ASSERT_EQ(cost(plan), minimum) << pattern;
    if (cost(initial) == minimum) {
      ASSERT_EQ(plan, initial);
    }
  }
}

TEST_F(TestEcTreeReadClient, HelperOrderUsesOnlyMatchingActiveReadAndCurrentRoutes) {
  create(0, 80, 80);
  installData();
  ASSERT_OK(blockingWait(client_->readTree(journal_, control())));
  const auto root = calls_->record.root;
  auto routing = mgmtd_->cloneRoutingInfo();
  auto &table = *routing->raw();
  const auto before = storage_->calls.load();
  auto plan = [&](const meta::EcTreeRoot &at, uint16_t mask = 2049) {
    return detail::planHelperSources(at, 0, mask, "tree-client-test", *journal_, &table);
  };
  auto baseline = detail::selectHelperSources(root, 0, 2049, nullptr, nullptr);
  ASSERT_OK(baseline);
  auto untagged = plan(root);
  ASSERT_OK(untagged);
  ASSERT_EQ(*untagged, *baseline);
  auto &rows = calls_->data->manifest.fragments;
  auto tags = [&](uint8_t shard) -> auto & { return table.nodes.at(rows[shard].placement.node).tags; };
  for (size_t i = 0; i < 10; ++i)
    tags((*baseline)[i]).emplace_back(flat::kTrafficZoneTagKey, i % 2 ? "east" : "west");
  auto grouped = plan(root);
  ASSERT_OK(grouped);
  for (size_t i = 0; i < 10; ++i) ASSERT_EQ((*grouped)[i], (*baseline)[i % 5 * 2 + i / 5]);
  auto &ambiguous = tags((*baseline)[3]);
  ambiguous.emplace_back(flat::kTrafficZoneTagKey, "west");
  auto duplicate = plan(root);
  ASSERT_OK(duplicate);
  EXPECT_EQ(*duplicate, *baseline);
  ambiguous.clear();
  auto incomplete = plan(root);
  ASSERT_OK(incomplete);
  EXPECT_EQ(*incomplete, *baseline);
  auto other = root;
  ++other.sequence;
  ASSERT_ERROR(plan(other), StatusCode::kTokenStale);
  other = root;
  ++other.epoch;
  ASSERT_ERROR(plan(other), StatusCode::kTokenStale);
  other = root;
  other.birth = Uuid::random();
  ASSERT_ERROR(plan(other), StatusCode::kTokenStale);
  ASSERT_ERROR(detail::planHelperSources(root, 1, 2049, "tree-client-test", *journal_, &table), StatusCode::kInvalidArg);
  ASSERT_ERROR(detail::planHelperSources(root, 0, 2049, "other", *journal_, &table), StatusCode::kInvalidArg);
  table.bootstrapping = true;
  ASSERT_ERROR(plan(root), MgmtdClientCode::kRoutingInfoNotReady);
  table.bootstrapping = false;
  setHeartbeat(table, 5, false);
  ASSERT_ERROR(plan(root), StorageClientCode::kNotAvailable);
  auto ten = plan(root, 1);
  ASSERT_OK(ten);
  for (auto n : *ten) ASSERT_TRUE(n != 0 && n != 5);
  setHeartbeat(table, 5, true);
  auto &target = table.targets.at(rows[5].placement.target);
  target.nodeId = rows[6].placement.node;
  ASSERT_ERROR(plan(root, 1), StorageClientCode::kNotInitialized);
  target.nodeId = rows[5].placement.node;
  ASSERT_EQ(storage_->calls.load(), before);
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
  ASSERT_ERROR(plan(root), StatusCode::kInvalidArg);
}

TEST_F(TestEcTreeReadClient, DataUsesNativeQuorumParityAndZeroFillsLogicalTail) {
  create(0, 80, 80);
  installData();
  auto output = blockingWait(client_->readTree(journal_, control()));
  ASSERT_OK(output);
  EXPECT_EQ(output->contiguousDataBytes, 19u);
  std::string expected = "0123456789abcdefXYZ";
  expected.resize(80, '\0');
  EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(output->data.bytes().data()), output->data.size()),
            expected);
  EXPECT_EQ(storage_->active, 0);
  EXPECT_EQ(storage_->transportMask.load(), 1u);
  EXPECT_EQ(storage_->mask.load() & ((1u << 10) | (1u << 11)), (1u << 10) | (1u << 11));
  EXPECT_EQ(calls_->acquire, 1);
  EXPECT_EQ(calls_->refresh, 1);
  EXPECT_EQ(calls_->oldAcquire, 0);
  EXPECT_EQ(calls_->oldRelease, 0);
  auto released = blockingWait(client_->releaseTree(journal_, control()));
  ASSERT_OK(released);
  ASSERT_EQ(calls_->releases.size(), 1);
  EXPECT_EQ(calls_->releases[0].revocations[0], journal_->record().revocations[0]);
  for (size_t n = 1; n < 8; ++n) EXPECT_TRUE(calls_->releases[0].revocations[n].is_nil());
  const auto count = storage_->calls.load();
  ASSERT_ERROR(blockingWait(client_->readTree(journal_, control())), StatusCode::kTokenStale);
  EXPECT_EQ(storage_->calls, count);
  EXPECT_EQ(calls_->oldRelease, 0);
}

TEST_F(TestEcTreeReadClient, PrivateDeliveryClipsEofAndKeepsIndependentChargesAfterRelease) {
  std::string expected;
  ASSERT_NO_FATAL_FAILURE(privateDelivery(expected));
  auto direct = blockingWait(client_->readTree(journal_, control()));
  ASSERT_OK(direct);
  EXPECT_FALSE(direct->contiguousDataBytes.has_value());
  EXPECT_EQ(direct->wholeStripesVerified, 1u);
  EXPECT_EQ(direct->fallbackStripes, 0u);
  EXPECT_EQ(client_->payloadBytes(), expected.size());
  auto forced = control();
  forced.verifyWholeStripe = true;
  auto full = blockingWait(client_->readTree(journal_, forced));
  ASSERT_OK(full);
  EXPECT_EQ(full->wholeStripesVerified, 2u);
  EXPECT_FALSE(full->contiguousDataBytes.has_value());
  EXPECT_NE(direct->data.bytes().data(), full->data.bytes().data());
  EXPECT_EQ(client_->payloadBytes(), 2 * expected.size());
  EXPECT_EQ(calls_->acquire, 1u);
  EXPECT_EQ(calls_->refresh, 4u);
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
  EXPECT_EQ(calls_->release, 1u);
  for (auto *part : {&direct->data, &full->data}) {
    EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(part->bytes().data()), part->size()), expected);
  }
  direct->data = std::move(full->data);
  EXPECT_EQ(client_->payloadBytes(), expected.size());
  EXPECT_EQ(full->data.size(), 0u);
  direct->data = EcFilePayload{};
  EXPECT_EQ(client_->payloadBytes(), 0u);
}

TEST_F(TestEcTreeReadClient, PrivateDeliveryFailsLastLogicalDigestWithoutReturningEarlierBytes) {
  std::string expected;
  ASSERT_NO_FATAL_FAILURE(privateDelivery(expected));
  auto &digest = calls_->record.stripes[2].slot.contentSha256;
  digest[0] ^= 1;
  calls_->data->contentSha256 = digest;
  ASSERT_ERROR(blockingWait(client_->readTree(journal_, control())), StatusCode::kDataCorruption);
  EXPECT_EQ(calls_->refresh, 2u);
  EXPECT_GT(storage_->calls.load(), 1u);
  EXPECT_EQ(storage_->active.load(), 0u);
  EXPECT_EQ(client_->payloadBytes(), 0u);
  ASSERT_TRUE(journal_->latest());
  EXPECT_FALSE(journal_->latest()->dataReady);
  EXPECT_TRUE(journal_->latest()->localComplete);
  EXPECT_EQ(calls_->release, 0u);
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
}

TEST_F(TestEcTreeReadClient, PrivateDeliveryJoinsCancellationBeforeRetryOnSameRange) {
  std::string expected;
  ASSERT_NO_FATAL_FAILURE(privateDelivery(expected, 8192 - 17));
  storage_->holdAt = 2;
  storage_->hold = std::make_shared<folly::coro::Baton>();
  auto entered = storage_->entered.get_future();
  CancellationSource stop;
  auto options = control();
  options.cancellation = stop.getToken();
  auto read = client_->readTree(journal_, options);
  EXPECT_EQ(entered.wait_for(std::chrono::seconds(5)), std::future_status::ready);
  EXPECT_EQ(calls_->refresh, 2u);
  EXPECT_EQ(client_->payloadBytes(), expected.size());
  {
    // The suspended read must keep its whole charge, including the hole.
    auto extra = client_->allocatePayload(EcFilePayloadBudget::limitBytes() - expected.size() + 1);
    EXPECT_FALSE(extra);
    if (!extra) EXPECT_EQ(extra.error().code(), StorageClientCode::kResourceBusy);
  }
  auto early = client_->releaseTree(journal_, control());
  stop.requestCancellation();
  storage_->hold->post();
  ASSERT_ERROR(blockingWait(std::move(early)), StorageClientCode::kResourceBusy);
  ASSERT_ERROR(blockingWait(std::move(read)), StorageClientCode::kRequestCanceled);
  EXPECT_EQ(client_->payloadBytes(), 0u);
  EXPECT_EQ(storage_->active.load(), 0u);
  EXPECT_FALSE(client_->localJoinUnconfirmed());
  ASSERT_TRUE(journal_->latest());
  EXPECT_FALSE(journal_->latest()->dataReady);
  EXPECT_TRUE(journal_->latest()->localComplete);
  EXPECT_EQ(calls_->release, 0u);
  auto retry = blockingWait(client_->readTree(journal_, control()));
  ASSERT_OK(retry);
  EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(retry->data.bytes().data()), retry->data.size()), expected);
  EXPECT_EQ(calls_->acquire, 1u);
  EXPECT_EQ(retry->storageBlockCalls, 2u);
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
}

TEST_F(TestEcTreeReadClient, PrivateDeliveryRejectsLateStaleAndBothThrowingBlockExits) {
  std::string expected;
  ASSERT_NO_FATAL_FAILURE(privateDelivery(expected, 8192 - 17));
  // Only the last Data leaf uses shard zero. Its predecessor reads shard nine.
  storage_->staleMask = 1;
  ASSERT_ERROR(blockingWait(client_->readTree(journal_, control())), StatusCode::kTokenStale);
  EXPECT_EQ(storage_->calls.load(), 2u);
  EXPECT_EQ(client_->payloadBytes(), 0u);
  ASSERT_TRUE(journal_->latest());
  EXPECT_FALSE(journal_->latest()->dataReady);
  storage_->staleMask = 0;
  for (auto fault : {TreeStorage::LastFault::Allocation, TreeStorage::LastFault::Unexpected}) {
    storage_->lastFault = fault;
    auto result = blockingWait(client_->readTree(journal_, control()));
    const auto code = fault == TreeStorage::LastFault::Allocation ? StatusCode::kNotEnoughMemory : StatusCode::kIOError;
    ASSERT_ERROR(result, code);
    EXPECT_EQ(client_->payloadBytes(), 0u);
    EXPECT_EQ(storage_->active.load(), 0u);
    EXPECT_FALSE(client_->localJoinUnconfirmed());
    EXPECT_TRUE(journal_->latest()->localComplete);
    EXPECT_FALSE(journal_->latest()->dataReady);
  }
  EXPECT_EQ(storage_->throws.load(), 2u);
  EXPECT_EQ(calls_->release, 0u);
  storage_->lastFault = TreeStorage::LastFault::None;
  auto retry = blockingWait(client_->readTree(journal_, control()));
  ASSERT_OK(retry);
  EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(retry->data.bytes().data()), retry->data.size()), expected);
  EXPECT_EQ(calls_->acquire, 1u);
  EXPECT_EQ(calls_->refresh, 8u);
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
}

TEST_F(TestEcTreeReadClient, SmallUnalignedRangeReadsOnlyTwoIntersectingAuthenticatedBlocks) {
  constexpr uint32_t block = storage::kEcIntegrityBlockBytes;
  constexpr uint32_t width = block + 13;
  const uint32_t offset = width - 4;
  const uint32_t length = 10;
  std::string input(10 * width, '\0');
  for (size_t i = 0; i < input.size(); ++i) input[i] = static_cast<char>((i * 17 + i / 97) % 251);
  create(offset, length, input.size(), width);
  installData(input);
  storage_->missingMask = 0;
  auto read = blockingWait(client_->readTree(journal_, control()));
  ASSERT_OK(read);
  EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(read->data.bytes().data()), read->data.size()),
            std::string_view(input).substr(offset, length));
  EXPECT_EQ(storage_->mask.load(), 3u);
  EXPECT_EQ(storage_->calls.load(), 2u);
  EXPECT_EQ(storage_->payloadBytes.load(), 13u + block);
  EXPECT_EQ(read->storageBlockCalls, 2u);
  EXPECT_EQ(read->verifiedPayloadBytes, 13u + block);
  EXPECT_EQ(read->wholeStripesVerified, 0u);
  EXPECT_EQ(read->fallbackStripes, 0u);

  // Read the identical durable range with the established whole-stripe path.
  auto selected = control();
  selected.verifyWholeStripe = true;
  auto full = blockingWait(client_->readTree(journal_, selected));
  ASSERT_OK(full);
  EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(full->data.bytes().data()), full->data.size()),
            std::string_view(input).substr(offset, length));
  EXPECT_EQ(full->wholeStripesVerified, 1u);
  EXPECT_EQ(full->fallbackStripes, 0u);
  EXPECT_GE(full->storageBlockCalls, 20u);
  EXPECT_GE(full->verifiedPayloadBytes, 10u * width);
  EXPECT_EQ(storage_->calls.load(), 2 + full->storageBlockCalls);
  EXPECT_EQ(storage_->payloadBytes.load(), 13 + block + full->verifiedPayloadBytes);
  EXPECT_EQ(calls_->acquire, 1u);
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, selected)));
}

TEST_F(TestEcTreeReadClient, PrivateDeliveryRecoversOneColumnOrVerifiesWholeAfterSparsePrefix) {
  constexpr uint32_t width = 2 * storage::kEcIntegrityBlockBytes + 23;
  std::string expected;
  // The final interval includes all of shard 0 and 13 of the 19 data bytes
  // in shard 1. Its file offset includes two different kinds of holes.
  ASSERT_NO_FATAL_FAILURE(privateDelivery(expected, width + 13, width));
  auto options = control();
  options.recoverReadBlocks = true;
  for (const bool corrupt : {false, true}) {
    SCOPED_TRACE(corrupt);
    // An unavailable second shard needs only column 0. A bad block must
    // instead force a full decode and logical SHA before clipping the data.
    storage_->missingMask = corrupt ? 0 : 2;
    storage_->corruptMask = corrupt ? 2 : 0;
    auto read = blockingWait(client_->readTree(journal_, options));
    ASSERT_OK(read);
    ASSERT_EQ(read->data.size(), expected.size());
    EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(read->data.bytes().data()), read->data.size()), expected);
    EXPECT_FALSE(read->contiguousDataBytes.has_value());
    EXPECT_EQ(read->fallbackStripes, 1u);
    EXPECT_EQ(read->rangeQuorumColumns, corrupt ? 0u : 1u);
    EXPECT_EQ(read->wholeStripesVerified, corrupt ? 1u : 0u);
    EXPECT_EQ(client_->payloadBytes(), expected.size());
    EXPECT_EQ(storage_->active.load(), 0u);
  }
  EXPECT_EQ(client_->payloadBytes(), 0u);
  EXPECT_EQ(calls_->acquire, 1u);
  EXPECT_EQ(calls_->refresh, 4u);
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
  EXPECT_EQ(calls_->release, 1u);
}

TEST_F(TestEcTreeReadClient, ReadCrossesIntegrityBoundaryAndZeroFillsPastLogicalTail) {
  constexpr uint32_t block = storage::kEcIntegrityBlockBytes;
  constexpr uint32_t width = 2 * block;
  std::string input(block + 1, 'a');
  input.back() = 'b';
  create(block - 1, 6, width, width);
  installData(input);
  storage_->missingMask = 0;
  auto read = blockingWait(client_->readTree(journal_, control()));
  ASSERT_OK(read);
  EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(read->data.bytes().data()), read->data.size()),
            std::string_view("ab\0\0\0\0", 6));
  EXPECT_EQ(storage_->mask.load(), 1u);
  EXPECT_EQ(read->storageBlockCalls, 2u);
  EXPECT_EQ(read->verifiedPayloadBytes, 2u * block);
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
}

TEST_F(TestEcTreeReadClient, FewerThanTenVerifiedFragmentsReturnNoPartialOutput) {
  create(7, 4, 19);
  installData();
  storage_->missingMask = 3;
  storage_->corruptMask = 4;
  ASSERT_FALSE(blockingWait(client_->readTree(journal_, control())));
  EXPECT_FALSE(journal_->latest()->dataReady);
  EXPECT_EQ(storage_->active.load(), 0u);
  EXPECT_EQ(calls_->acquire, 1u);
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
}

TEST_F(TestEcTreeReadClient, CorruptIntersectingPayloadFallsBackOnSamePinBeforePublishingBytes) {
  create(9, 3, 19);
  installData();
  storage_->missingMask = 1;
  storage_->corruptMask = 2;
  auto options = control();
  storage_->faultDeadline = options.deadline;
  auto read = blockingWait(client_->readTree(journal_, options));
  ASSERT_OK(read);
  EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(read->data.bytes().data()), read->data.size()), "9ab");
  EXPECT_EQ(read->wholeStripesVerified, 1u);
  EXPECT_EQ(read->fallbackStripes, 1u);
  // The direct and quorum attempts at shard 1 both return corrupt payloads.
  // Neither may count as a verified block, even after a successful fallback.
  EXPECT_EQ(read->storageBlockCalls, 13u);
  EXPECT_EQ(storage_->payloadBytes.load(), 12u * 8);
  EXPECT_EQ(read->verifiedPayloadBytes, 10u * 8);
  EXPECT_EQ(calls_->acquire, 1u);
  EXPECT_EQ(calls_->refresh, 1u);
  EXPECT_EQ(calls_->oldAcquire, 0u);
  EXPECT_EQ(storage_->mask.load() & (3u << 10), 3u << 10);
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
}

TEST_F(TestEcTreeReadClient, DirectAttemptUsesAnEarlierDeadlineAndQuorumKeepsCallerDeadline) {
  create(9, 3, 19);
  installData();
  storage_->missingMask = 0;
  const auto selected = control();
  storage_->requireFullDeadline = selected.deadline;
  auto read = blockingWait(client_->readTree(journal_, selected));
  ASSERT_OK(read);
  EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(read->data.bytes().data()), read->data.size()), "9ab");
  EXPECT_EQ(read->wholeStripesVerified, 1u);
  EXPECT_EQ(read->fallbackStripes, 1u);
  EXPECT_GE(read->storageBlockCalls, 11u);
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
}

std::string rangeInput(size_t bytes) {
  std::string data(bytes, '\0');
  for (size_t i = 0; i < data.size(); ++i) data[i] = static_cast<char>((i * 17 + i / 97 + i / 65537) % 251);
  return data;
}

TEST_F(TestEcTreeReadClient, VerifiedPaddingSelectsOnlyIndependentRowsForEveryLossUpToThree) {
  constexpr uint32_t width = 65;
  const auto input = rangeInput(width + 1);
  create(0, input.size(), input.size(), width);
  installData(input);
  constexpr unsigned relevant = 3u | (3u << 10);
  storage_->missingMask = 7;
  ASSERT_FALSE(blockingWait(client_->readTree(journal_, control())));
  EXPECT_FALSE(journal_->latest()->dataReady);
  storage_->mask = 0;
  unsigned sufficient = 0, insufficient = 0;
  for (unsigned mask = 0; mask < (1u << 12); ++mask) {
    if (std::popcount(mask) > 3) continue;
    SCOPED_TRACE(mask);
    storage_->missingMask = mask;
    auto options = control();
    options.verifiedPadding = true;
    options.readQuorumFirst = (mask & 1u) != 0;
    auto read = blockingWait(client_->readTree(journal_, options));
    EXPECT_EQ(storage_->active.load(), 0u);
    if (std::popcount(mask & relevant) > 2) {
      ++insufficient;
      ASSERT_ERROR(read, StorageClientCode::kChecksumMismatch);
      continue;
    }
    ++sufficient;
    ASSERT_OK(read);
    EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(read->data.bytes().data()), read->data.size()), input);
    EXPECT_EQ(read->wholeStripesVerified, 1u);
    EXPECT_GE(read->verifiedPayloadBytes, 2u * width);
    EXPECT_LE(read->verifiedPayloadBytes, 4u * width);
  }
  EXPECT_EQ(sufficient, 1u + 78u + 216u);
  EXPECT_EQ(insufficient, 4u);
  EXPECT_EQ(storage_->mask.load(), relevant);
  EXPECT_EQ(calls_->acquire, 1u);
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
}

TEST_F(TestEcTreeReadClient, VerifiedPaddingUsesDifferentRanksAtTheSameFileOffset) {
  constexpr uint32_t block = storage::kEcIntegrityBlockBytes, width = 2 * block;
  const auto input = rangeInput(width + block / 2);
  create(block + 3, 4096, input.size(), width);
  installData(input);
  storage_->missingMask = 3u | (1u << 10);
  auto options = control();
  options.verifiedPadding = true;
  options.recoverReadBlocks = true;
  options.verifyWholeStripe = true;
  ASSERT_ERROR(blockingWait(client_->readTree(journal_, options)), StorageClientCode::kChecksumMismatch);
  EXPECT_FALSE(journal_->latest()->dataReady);
  options.verifyWholeStripe = false;
  storage_->mask = 0;
  storage_->columns = 0;
  auto read = blockingWait(client_->readTree(journal_, options));
  ASSERT_OK(read);
  EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(read->data.bytes().data()), read->data.size()),
            std::string_view(input).substr(block + 3, 4096));
  EXPECT_EQ(read->rangeQuorumColumns, 1u);
  EXPECT_EQ(read->wholeStripesVerified, 0u);
  EXPECT_EQ(read->verifiedPayloadBytes, block);
  EXPECT_EQ(storage_->mask.load(), 1u | (3u << 10));
  EXPECT_EQ(storage_->columns.load(), 2u);
  EXPECT_EQ(storage_->active.load(), 0u);
  EXPECT_EQ(calls_->acquire, 1u);
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
}

TEST_F(TestEcTreeReadClient, VerifiedPaddingCannotSubstituteAnExplicitZeroOrAnyParity) {
  constexpr uint32_t width = 31;
  const std::string input(9 * width + 1, '\0');
  create(0, input.size(), input.size(), width);
  installData(input);
  auto options = control();
  options.verifiedPadding = true;
  storage_->missingMask = 7u << 9;
  ASSERT_ERROR(blockingWait(client_->readTree(journal_, options)), StorageClientCode::kChecksumMismatch);
  EXPECT_FALSE(journal_->latest()->dataReady);
  storage_->missingMask = 3u << 10;
  auto read = blockingWait(client_->readTree(journal_, options));
  ASSERT_OK(read);
  EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(read->data.bytes().data()), read->data.size()), input);
  EXPECT_EQ(read->verifiedPayloadBytes, 10u * width);
  EXPECT_EQ(read->contiguousDataBytes, input.size());
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
}

TEST_F(TestEcTreeReadClient, VerifiedPaddingChecksTheEntireBindingAndEveryZeroCommitment) {
  constexpr uint32_t width = 121;
  const auto input = rangeInput(width);
  create(0, width, width, width);
  installData(input);
  auto &data = *calls_->data;
  auto &claims = data.readGrants[9]->claims;
  const auto original = claims;
  auto options = control();
  options.verifiedPadding = true;
  claims.scopeId = Uuid::random();
  ASSERT_FALSE(blockingWait(client_->readTree(journal_, options)));
  claims = original;
  auto &fragment = data.manifest.fragments[9];
  auto bad = storage_->shards[9];
  bad.back() = 1;
  auto integrity = storage::computeEcIntegrity(fragment.identity, bad);
  ASSERT_OK(integrity);
  fragment.integrity = *integrity;
  auto digest = storage::digestEcIntegrityV2(fragment.identity, fragment.integrity);
  ASSERT_OK(digest);
  claims.expectedCrc32c = integrity->wholeCrc32c;
  claims.integrityDigest = *digest;
  ASSERT_ERROR(blockingWait(client_->readTree(journal_, options)), StatusCode::kDataCorruption);
  EXPECT_EQ(storage_->calls.load(), 0u);
  EXPECT_FALSE(journal_->latest()->dataReady);
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
}

TEST_F(TestEcTreeReadClient, VerifiedPaddingSkipsColumnsBeyondLogicalEofButChecksRealResponses) {
  constexpr uint32_t block = storage::kEcIntegrityBlockBytes, width = block * 3 + 7;
  const auto input = rangeInput(block);
  create(0, input.size(), input.size(), width);
  installData(input);
  auto options = control();
  options.verifiedPadding = true;
  storage_->missingMask = 3u << 10;
  storage_->corruptMask = 1;
  ASSERT_ERROR(blockingWait(client_->readTree(journal_, options)), StorageClientCode::kChecksumMismatch);
  EXPECT_FALSE(journal_->latest()->dataReady);
  storage_->missingMask = 1u << 10;
  auto read = blockingWait(client_->readTree(journal_, options));
  ASSERT_OK(read);
  EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(read->data.bytes().data()), read->data.size()), input);
  EXPECT_EQ(read->verifiedPayloadBytes, block);
  EXPECT_EQ(read->wholeStripesVerified, 1u);
  EXPECT_EQ(storage_->columns.load(), 1u);
  EXPECT_EQ(storage_->mask.load(), 1u | (3u << 10));
  EXPECT_EQ(storage_->active.load(), 0u);
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
}

TEST_F(TestEcTreeReadClient, RangeQuorumRecoversBothEndsOfPartialWidthAcrossTwoMissingShards) {
  constexpr uint32_t block = storage::kEcIntegrityBlockBytes, width = 3 * block + 13;
  const auto input = rangeInput(10 * width);
  create(width - 6, 17, input.size(), width);
  installData(input);
  auto options = control();
  options.recoverReadBlocks = true;
  storage_->missingMask = 3;
  auto read = blockingWait(client_->readTree(journal_, options));
  ASSERT_OK(read);
  EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(read->data.bytes().data()), read->data.size()),
            std::string_view(input).substr(width - 6, 17));
  EXPECT_EQ(read->rangeQuorumColumns, 2u);
  EXPECT_EQ(read->wholeStripesVerified, 0u);
  EXPECT_EQ(read->fallbackStripes, 1u);
  EXPECT_EQ(read->verifiedPayloadBytes, 10u * (block + 13));
  EXPECT_EQ(storage_->columns.load(), 9u);
  EXPECT_EQ(storage_->active.load(), 0u);

  // The next attempt on the same pin succeeds directly on shard 1. Only
  // the final 13-byte column needs ten inputs to cover shard 0.
  storage_->missingMask = 1 | (1u << 11);
  auto mixed = blockingWait(client_->readTree(journal_, options));
  ASSERT_OK(mixed);
  EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(mixed->data.bytes().data()), mixed->data.size()),
            std::string_view(input).substr(width - 6, 17));
  EXPECT_EQ(mixed->rangeQuorumColumns, 1u);
  EXPECT_EQ(mixed->verifiedPayloadBytes, block + 130u);
  auto complete = blockingWait(client_->readTree(journal_, control()));
  ASSERT_OK(complete);
  EXPECT_EQ(complete->wholeStripesVerified, 1u);
  EXPECT_EQ(complete->rangeQuorumColumns, 0u);
  EXPECT_EQ(complete->verifiedPayloadBytes, block + 10u * width);
  EXPECT_EQ(calls_->acquire, 1u);
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
}

TEST_F(TestEcTreeReadClient, RangeQuorumFollowsHeartbeatLossAndReturnOnTheSamePin) {
  constexpr uint32_t block = storage::kEcIntegrityBlockBytes, width = 16 * block;
  constexpr uint32_t offset = width - 2 * block - 7, length = 2 * block + 24;
  const auto input = rangeInput(2 * width);
  create(offset, length, input.size(), width);
  installData(input);
  auto options = control();
  options.recoverReadBlocks = true;
  // Shard 0 needs its last three columns. Shard 1 contributes one direct
  // block. The second unavailable shard moves from an RPC error to LASTSRV.
  for (unsigned step = 0; step < 3; ++step) {
    SCOPED_TRACE(step);
    auto next = mgmtd_->cloneRoutingInfo();
    if (step != 1) setHeartbeat(*next->raw(), 0, step == 2);
    if (step != 0) setHeartbeat(*next->raw(), 11, step == 2);
    mgmtd_->setRoutingInfo(next);
    storage_->missingMask = step == 0 ? 1u << 11 : 0;
    storage_->mask = storage_->columns = storage_->calls = 0;
    options.readQuorumFirst = step == 1;
    auto read = blockingWait(client_->readTree(journal_, options));
    ASSERT_OK(read);
    EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(read->data.bytes().data()), read->data.size()),
              std::string_view(input).substr(offset, length));
    EXPECT_EQ(read->rangeQuorumColumns, step == 2 ? 0u : 3u);
    EXPECT_EQ(read->wholeStripesVerified, 0u);
    EXPECT_EQ(read->fallbackStripes, step == 2 ? 0u : 1u);
    EXPECT_EQ(read->verifiedPayloadBytes, (step == 2 ? 4u : 31u) * block);
    EXPECT_EQ(storage_->columns.load(), 1u | (7u << 13));
    EXPECT_EQ(storage_->calls.load(), read->storageBlockCalls);
    if (step == 0) {
      EXPECT_EQ(storage_->mask.load() & 1u, 0u);
      EXPECT_GE(read->storageBlockCalls, 31u);
      EXPECT_LE(read->storageBlockCalls, 34u);
    } else {
      EXPECT_EQ(storage_->mask.load(), step == 1 ? 0x7feu : 3u);
      EXPECT_EQ(read->storageBlockCalls, step == 1 ? 31u : 4u);
    }
    EXPECT_EQ(storage_->active.load(), 0u);
  }
  EXPECT_EQ(calls_->acquire, 1u);
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
}

TEST_F(TestEcTreeReadClient, RangeQuorumRequiresPublishedConsistentRoutesAndAllGrants) {
  constexpr uint32_t block = storage::kEcIntegrityBlockBytes, width = 4 * block;
  const auto input = rangeInput(2 * width);
  create(block + 17, 53, input.size(), width);
  installData(input);
  auto options = control();
  options.recoverReadBlocks = true;
  storage_->missingMask = 0;
  auto offline = mgmtd_->cloneRoutingInfo();
  setHeartbeat(*offline->raw(), 0, false);
  setHeartbeat(*offline->raw(), 11, false);
  mgmtd_->setRoutingInfo(offline);
  auto &scope = calls_->data->readGrants[0]->claims.scopeId;
  const auto pin = scope;
  scope = Uuid::random();
  ASSERT_ERROR(blockingWait(client_->readTree(journal_, options)), StatusCode::kInvalidArg);
  scope = pin;
  auto unpublished = mgmtd_->cloneRoutingInfo();
  unpublished->raw()->routingInfoVersion = flat::RoutingInfoVersion(0);
  mgmtd_->setRoutingInfo(unpublished);
  ASSERT_ERROR(blockingWait(client_->readTree(journal_, options)), StorageClientCode::kNotInitialized);
  EXPECT_EQ(storage_->calls.load(), 0u);

  const auto &p = calls_->data->manifest.fragments[0].placement;
  const auto check = [&](const char *name, auto change) {
    SCOPED_TRACE(name);
    mgmtd_->setRoutingInfo(offline);
    auto next = mgmtd_->cloneRoutingInfo();
    change(*next->raw());
    mgmtd_->setRoutingInfo(next);
    storage_->columns = storage_->calls = storage_->mask = 0;
    auto read = blockingWait(client_->readTree(journal_, options));
    ASSERT_OK(read);
    EXPECT_EQ(read->rangeQuorumColumns, 0u);
    EXPECT_EQ(read->wholeStripesVerified, 1u);
    EXPECT_EQ(read->verifiedPayloadBytes, 10u * width);
    EXPECT_EQ(storage_->columns.load(), 15u);
    EXPECT_EQ(storage_->calls.load(), 40u);
    EXPECT_EQ(storage_->mask.load(), 0x7feu);
  };
  check("bootstrapping", [](auto &r) { r.bootstrapping = true; });
  check("chain version", [&](auto &r) { r.chains.at(p.chain).chainVersion = flat::ChainVersion(0); });
  check("absent node", [&](auto &r) { r.nodes.erase(p.node); });
  check("wrong node", [&](auto &r) { r.targets.at(p.target).nodeId = flat::NodeId(999); });
  check("state mismatch", [&](auto &r) { r.targets.at(p.target).publicState = flat::PublicTargetState::SERVING; });
  check("unknown status", [&](auto &r) { r.nodes.at(p.node).status = flat::NodeStatus::PRIMARY_MGMTD; });
  mgmtd_->setRoutingInfo(offline);
  auto read = blockingWait(client_->readTree(journal_, options));
  ASSERT_OK(read);
  EXPECT_EQ(read->rangeQuorumColumns, 1u);
  EXPECT_EQ(read->wholeStripesVerified, 0u);
  EXPECT_EQ(read->storageBlockCalls, 10u);
  EXPECT_EQ(read->verifiedPayloadBytes, 10u * block);
  EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(read->data.bytes().data()), read->data.size()),
            std::string_view(input).substr(block + 17, 53));
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
}

TEST_F(TestEcTreeReadClient, RangeQuorumNeverMasksMixedRouteAndDirectReadErrors) {
  constexpr uint32_t block = storage::kEcIntegrityBlockBytes, width = 4 * block;
  const auto input = rangeInput(2 * width);
  create(width - 7, 21, input.size(), width);
  installData(input);
  auto offline = mgmtd_->cloneRoutingInfo();
  setHeartbeat(*offline->raw(), 0, false);
  mgmtd_->setRoutingInfo(offline);
  auto &digest = calls_->record.stripes[0].slot.contentSha256;
  digest[0] ^= 1;
  calls_->data->contentSha256 = digest;
  auto options = control();
  options.recoverReadBlocks = true;
  storage_->missingMask = 0;
  storage_->staleMask = 2;
  ASSERT_ERROR(blockingWait(client_->readTree(journal_, options)), StatusCode::kTokenStale);
  EXPECT_EQ(storage_->calls.load(), 1u);
  storage_->staleMask = 0;
  storage_->corruptMask = 2;
  ASSERT_ERROR(blockingWait(client_->readTree(journal_, options)), StatusCode::kDataCorruption);
  EXPECT_EQ(storage_->columns.load(), 15u);
  storage_->columns = 0;
  storage_->corruptMask = 0;
  storage_->missingMask = 2;
  storage_->missingCode = StorageClientCode::kNotInitialized;
  ASSERT_ERROR(blockingWait(client_->readTree(journal_, options)), StatusCode::kDataCorruption);
  EXPECT_EQ(storage_->columns.load(), 15u);
  EXPECT_EQ(storage_->mask.load() & 1u, 0u);
  EXPECT_FALSE(journal_->latest()->dataReady);
  EXPECT_EQ(storage_->active.load(), 0u);
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
}

TEST_F(TestEcTreeReadClient, RangeQuorumReusesCallerDeadlineForAllSingleAndDoubleErasures) {
  constexpr uint32_t block = storage::kEcIntegrityBlockBytes, width = 3 * block;
  const auto input = rangeInput(9 * width + block + 23);
  create(block + 7, 211, input.size(), width);
  installData(input);
  unsigned attempts = 0;
  for (unsigned i = 0; i < 12; ++i) {
    for (unsigned j = i; j < 12; ++j) {
      SCOPED_TRACE((1u << i) | (1u << j));
      storage_->missingMask = (1u << i) | (1u << j);
      auto options = control();
      options.recoverReadBlocks = true;
      options.readQuorumFirst = (++attempts % 2 == 0);
      storage_->requireFullDeadline = options.deadline;
      auto read = blockingWait(client_->readTree(journal_, options));
      ASSERT_OK(read);
      EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(read->data.bytes().data()), read->data.size()),
                std::string_view(input).substr(block + 7, 211));
      EXPECT_EQ(read->rangeQuorumColumns, 1u);
      EXPECT_EQ(read->wholeStripesVerified, 0u);
      EXPECT_GE(read->verifiedPayloadBytes, 10u * block);
      EXPECT_LE(read->verifiedPayloadBytes, (i == j ? 11u : 10u) * block);
      EXPECT_EQ(storage_->active.load(), 0u);
    }
  }
  EXPECT_EQ(attempts, 78u);
  EXPECT_EQ(storage_->columns.load(), 2u);
  EXPECT_EQ(calls_->acquire, 1u);
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
}

TEST_F(TestEcTreeReadClient, RangeQuorumHandlesLastColumnAndTrailingLogicalHole) {
  constexpr uint32_t block = storage::kEcIntegrityBlockBytes, width = 16 * block;
  const auto input = rangeInput(width - 5);
  create(width - 24, 93, width + 69, width);
  installData(input);
  auto options = control();
  options.recoverReadBlocks = true;
  auto read = blockingWait(client_->readTree(journal_, options));
  ASSERT_OK(read);
  EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(read->data.bytes().data()), read->data.size()),
            input.substr(width - 24) + std::string(74, '\0'));
  EXPECT_EQ(read->contiguousDataBytes, 19u);
  EXPECT_EQ(read->rangeQuorumColumns, 1u);
  EXPECT_EQ(read->verifiedPayloadBytes, 10u * block);
  EXPECT_EQ(storage_->columns.load(), 1u << 15);
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
}

TEST_F(TestEcTreeReadClient, RangeQuorumVerifiesUnrequestedDecodedShardBeforeDelivery) {
  constexpr uint32_t block = storage::kEcIntegrityBlockBytes, width = 4 * block;
  const auto input = rangeInput(2 * width);
  create(17, 53, input.size(), width);
  installData(input);
  storage_->missingMask = 3;
  auto &read = *calls_->data;
  auto &fragment = read.manifest.fragments[1];
  auto inconsistent = storage_->shards[1];
  inconsistent[0] ^= 1;
  auto integrity = storage::computeEcIntegrity(fragment.identity, inconsistent);
  ASSERT_OK(integrity);
  fragment.integrity = *integrity;
  auto digest = storage::digestEcIntegrityV2(fragment.identity, fragment.integrity);
  ASSERT_OK(digest);
  auto &claims = read.readGrants[1]->claims;
  claims.expectedCrc32c = integrity->wholeCrc32c;
  claims.integrityDigest = *digest;
  auto options = control();
  options.recoverReadBlocks = true;
  ASSERT_ERROR(blockingWait(client_->readTree(journal_, options)), StatusCode::kDataCorruption);
  EXPECT_EQ(storage_->payloadBytes.load(), 10u * block);
  EXPECT_FALSE(journal_->latest()->dataReady);
  EXPECT_EQ(storage_->active.load(), 0u);
  options.verifyWholeStripe = true;
  ASSERT_ERROR(blockingWait(client_->readTree(journal_, options)), StatusCode::kDataCorruption);
  EXPECT_FALSE(journal_->latest()->dataReady);
  EXPECT_EQ(storage_->active.load(), 0u);
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
}

TEST_F(TestEcTreeReadClient, VerifiedPaddingRejectsNonzeroTailOutsideTheDirectSlice) {
  constexpr uint32_t block = storage::kEcIntegrityBlockBytes, width = block + 37;
  const auto input = rangeInput(2 * width - 11);
  create(width + block + 3, 4, input.size(), width);
  installData(input);
  storage_->missingMask = 0;
  auto &read = *calls_->data;
  auto &fragment = read.manifest.fragments[1];
  auto &row = storage_->shards[1];
  row.back() = 1;
  auto integrity = storage::computeEcIntegrity(fragment.identity, row);
  ASSERT_OK(integrity);
  fragment.integrity = *integrity;
  auto digest = storage::digestEcIntegrityV2(fragment.identity, fragment.integrity);
  ASSERT_OK(digest);
  auto &claims = read.readGrants[1]->claims;
  claims.expectedCrc32c = integrity->wholeCrc32c;
  claims.integrityDigest = *digest;
  for (bool padding : {false, true}) {
    auto options = control();
    options.recoverReadBlocks = true;
    options.verifiedPadding = padding;
    storage_->columns = 0;
    ASSERT_ERROR(blockingWait(client_->readTree(journal_, options)), StatusCode::kDataCorruption);
    EXPECT_TRUE(storage_->columns.load() & 2u);
    EXPECT_FALSE(journal_->latest()->dataReady);
    EXPECT_EQ(storage_->active.load(), 0u);
  }
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
}

TEST_F(TestEcTreeReadClient, RangeQuorumDoesNotMaskCorruptionOrBypassWholeDigest) {
  constexpr uint32_t block = storage::kEcIntegrityBlockBytes, width = 3 * block;
  const auto input = rangeInput(2 * width);
  create(23, 19, input.size(), width);
  installData(input);
  auto &digest = calls_->record.stripes[0].slot.contentSha256;
  digest[0] ^= 1;
  calls_->data->contentSha256 = digest;
  auto options = control();
  options.recoverReadBlocks = true;
  storage_->missingMask = 2;
  storage_->corruptMask = 1;
  ASSERT_ERROR(blockingWait(client_->readTree(journal_, options)), StatusCode::kDataCorruption);
  EXPECT_EQ(storage_->columns.load(), 7u);
  EXPECT_FALSE(journal_->latest()->dataReady);
  storage_->columns = 0;
  storage_->missingMask = 3;
  storage_->corruptMask = 0;
  options.verifyWholeStripe = true;
  ASSERT_ERROR(blockingWait(client_->readTree(journal_, options)), StatusCode::kDataCorruption);
  EXPECT_EQ(storage_->columns.load(), 7u);
  EXPECT_FALSE(journal_->latest()->dataReady);
  EXPECT_EQ(storage_->active.load(), 0u);
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
}

TEST_F(TestEcTreeReadClient, RangeQuorumRejectsStaleCancelledAndInsufficientSources) {
  constexpr uint32_t block = storage::kEcIntegrityBlockBytes, width = 3 * block;
  const auto input = rangeInput(2 * width);
  create(block - 13, 29, input.size(), width);
  installData(input);
  auto options = control();
  options.recoverReadBlocks = true;
  storage_->staleMask = 1;
  ASSERT_ERROR(blockingWait(client_->readTree(journal_, options)), StatusCode::kTokenStale);
  EXPECT_EQ(storage_->calls.load(), 2u);
  EXPECT_FALSE(journal_->latest()->dataReady);
  storage_->staleMask = 0;
  storage_->missingMask = 7;
  ASSERT_FALSE(blockingWait(client_->readTree(journal_, options)));
  EXPECT_FALSE(journal_->latest()->dataReady);
  EXPECT_EQ(storage_->active.load(), 0u);
  const auto calls = storage_->calls.load();
  folly::CancellationSource stop;
  stop.requestCancellation();
  options.cancellation = stop.getToken();
  ASSERT_FALSE(blockingWait(client_->readTree(journal_, options)));
  EXPECT_EQ(storage_->calls.load(), calls);
  EXPECT_FALSE(journal_->latest()->dataReady);
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
}

TEST_F(TestEcTreeReadClient, RangeQuorumKeepsFullDigestWhenEveryColumnIsNeeded) {
  constexpr uint32_t block = storage::kEcIntegrityBlockBytes, width = 2 * block;
  const auto input = rangeInput(2 * width);
  create(block - 8, 20, input.size(), width);
  installData(input);
  storage_->provisionalTags.emplace();
  auto options = control();
  storage_->faultDeadline = options.deadline;
  options.recoverReadBlocks = true;
  auto read = blockingWait(client_->readTree(journal_, options));
  ASSERT_OK(read);
  EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(read->data.bytes().data()), read->data.size()),
            std::string_view(input).substr(block - 8, 20));
  EXPECT_EQ(read->fallbackStripes, 1u);
  EXPECT_EQ(read->wholeStripesVerified, 1u);
  EXPECT_EQ(read->rangeQuorumColumns, 0u);
  EXPECT_EQ(read->verifiedPayloadBytes, 10u * width);
  // Two direct misses, then all twelve candidates in each column. These are
  // per-call placeholders before the native client assigns its wire tags.
  EXPECT_EQ(read->storageBlockCalls, 26u);
  {
    std::lock_guard lock(storage_->tagMutex);
    EXPECT_EQ(storage_->provisionalTags->size(), read->storageBlockCalls);
    EXPECT_FALSE(storage_->provisionalTags->contains(Uuid::zero()));
  }
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
}

TEST_F(TestEcTreeReadClient, LargeRangeFallbackFitsReservationAndPreservesOffset) {
  constexpr uint32_t width = 1u << 20, offset = width / 2 + 17, length = 9 * width;
  const auto input = rangeInput(10 * width);
  create(offset, length, input.size(), width);
  installData(input);
  // Every column of row 1 is missing. Both modes need a full decode after
  // the 9 MiB direct attempt, using the default two-block read window.
  storage_->missingMask = 1u << 1;
  for (const bool recoverBlocks : {false, true}) {
    SCOPED_TRACE(recoverBlocks);
    storage_->columns = 0;
    auto options = control();
    options.recoverReadBlocks = recoverBlocks;
    auto read = blockingWait(client_->readTree(journal_, options));
    ASSERT_OK(read);
    ASSERT_EQ(read->data.size(), length);
    const std::string_view actual(reinterpret_cast<const char *>(read->data.bytes().data()), length);
    EXPECT_EQ(actual.compare(std::string_view(input).substr(offset, length)), 0);
    EXPECT_EQ(read->fallbackStripes, 1u);
    EXPECT_EQ(read->wholeStripesVerified, 1u);
    EXPECT_EQ(read->rangeQuorumColumns, 0u);
    EXPECT_EQ(storage_->columns.load(), (1u << storage::kEcIntegrityMaxBlocks) - 1);
    EXPECT_EQ(storage_->active.load(), 0u);
  }
  EXPECT_EQ(calls_->acquire, 1u);
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
}

TEST_F(TestEcTreeReadClient, LargeRangeFallbackRejectsIncorrectWholeDigest) {
  constexpr uint32_t width = 1u << 20;
  create(0, 9 * width, 10 * width, width);
  installData(rangeInput(10 * width));
  storage_->missingMask = 1;
  auto &digest = calls_->record.stripes[0].slot.contentSha256;
  digest[0] ^= 1;
  calls_->data->contentSha256 = digest;
  for (const bool recoverBlocks : {false, true}) {
    SCOPED_TRACE(recoverBlocks);
    storage_->columns = 0;
    auto options = control();
    options.recoverReadBlocks = recoverBlocks;
    ASSERT_ERROR(blockingWait(client_->readTree(journal_, options)), StatusCode::kDataCorruption);
    EXPECT_EQ(storage_->columns.load(), (1u << storage::kEcIntegrityMaxBlocks) - 1);
    EXPECT_FALSE(journal_->latest()->dataReady);
    EXPECT_EQ(storage_->active.load(), 0u);
  }
  EXPECT_EQ(calls_->acquire, 1u);
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
}

TEST_F(TestEcTreeReadClient, StaleReadOrInvalidUntouchedGrantReturnsNoBytes) {
  create(9, 3, 19);
  installData();
  storage_->missingMask = 0;
  storage_->staleMask = 2;
  ASSERT_ERROR(blockingWait(client_->readTree(journal_, control())), StatusCode::kTokenStale);
  EXPECT_EQ(storage_->calls.load(), 1u);
  EXPECT_EQ(storage_->mask.load(), 2u);
  EXPECT_FALSE(journal_->latest()->dataReady);
  storage_->staleMask = 0;
  calls_->data->readGrants[11]->claims.scopeId = Uuid::random();
  ASSERT_FALSE(blockingWait(client_->readTree(journal_, control())));
  EXPECT_EQ(storage_->calls.load(), 1u);
  EXPECT_FALSE(journal_->latest()->dataReady);
}

TEST_F(TestEcTreeReadClient, ExtentInDataSlotsLogicalHoleReturnsZerosWithoutStorageReads) {
  create(25, 16, 60);
  installData();
  auto read = blockingWait(client_->readTree(journal_, control()));
  ASSERT_OK(read);
  EXPECT_EQ(read->data.size(), 16u);
  EXPECT_EQ(read->contiguousDataBytes, 0u);
  EXPECT_TRUE(std::all_of(read->data.bytes().begin(), read->data.bytes().end(), [](uint8_t b) { return b == 0; }));
  EXPECT_EQ(calls_->refresh, 1u);
  EXPECT_EQ(storage_->calls.load(), 0u);
  EXPECT_EQ(read->verifiedPayloadBytes, 0u);
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
}

TEST_F(TestEcTreeReadClient, VerifiedWholeStripeReturnsOverlappingSubrange) {
  create(2, 12, 19);
  installData();
  auto selected = control();
  selected.verifyWholeStripe = true;
  auto read = blockingWait(client_->readTree(journal_, selected));
  ASSERT_OK(read);
  EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(read->data.bytes().data()), read->data.size()),
            "23456789abcd");
  EXPECT_EQ(read->wholeStripesVerified, 1u);
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
}

TEST_F(TestEcTreeReadClient, VerifiedWholeStripeReturnsZerosBeyondDataSlotLength) {
  create(25, 16, 60);
  installData();
  auto selected = control();
  selected.verifyWholeStripe = true;
  auto read = blockingWait(client_->readTree(journal_, selected));
  ASSERT_OK(read);
  ASSERT_EQ(read->data.size(), 16u);
  EXPECT_TRUE(std::all_of(read->data.bytes().begin(), read->data.bytes().end(), [](uint8_t b) { return b == 0; }));
  EXPECT_EQ(read->wholeStripesVerified, 1u);
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
}

TEST_F(TestEcTreeReadClient, WholeStripeDigestFailureDoesNotDeliverAPartialRange) {
  create(2, 12, 19);
  installData();
  auto &digest = calls_->record.stripes[0].slot.contentSha256;
  digest[0] ^= 1;
  calls_->data->contentSha256 = digest;
  auto selected = control();
  selected.verifyWholeStripe = true;
  ASSERT_ERROR(blockingWait(client_->readTree(journal_, selected)), StatusCode::kDataCorruption);
  EXPECT_FALSE(journal_->latest()->dataReady);
  EXPECT_GT(storage_->calls.load(), 0u);
  EXPECT_EQ(storage_->active.load(), 0u);
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
}

TEST_F(TestEcTreeReadClient, ZeroLeafFollowedByExplicitlyWrittenZerosHasInteriorHole) {
  // Each stripe has 80 logical bytes. The last two bytes of stripe zero are sparse.
  create(78, 6, 84);
  installData(std::string(4, '\0'), 1);
  auto read = blockingWait(client_->readTree(journal_, control()));
  ASSERT_OK(read);
  EXPECT_FALSE(read->contiguousDataBytes.has_value());
  ASSERT_EQ(read->data.size(), 6u);
  EXPECT_TRUE(std::all_of(read->data.bytes().begin(), read->data.bytes().end(), [](uint8_t b) { return b == 0; }));
  EXPECT_GT(read->verifiedPayloadBytes, 0u);
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
}

TEST_F(TestEcTreeReadClient, WrittenZerosStayDataAndTrailingZeroLeafStopsThePrefix) {
  create(78, 6, 84);
  installData(std::string(80, '\0'));
  auto read = blockingWait(client_->readTree(journal_, control()));
  ASSERT_OK(read);
  ASSERT_EQ(read->data.size(), 6u);
  EXPECT_EQ(read->contiguousDataBytes, 2u);
  EXPECT_TRUE(std::all_of(read->data.bytes().begin(), read->data.bytes().end(), [](uint8_t b) { return b == 0; }));
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
}

TEST_F(TestEcTreeReadClient, EofHasEmptyVerifiedPrefix) {
  create(84, 6, 84);
  auto read = blockingWait(client_->readTree(journal_, control()));
  ASSERT_OK(read);
  EXPECT_EQ(read->contiguousDataBytes, 0u);
  EXPECT_EQ(read->data.size(), 0u);
  EXPECT_EQ(storage_->calls.load(), 0u);
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
}

TEST_F(TestEcTreeReadClient, ReleasedReadExportPreservesTwelveIdentitiesAndJournalBytes) {
  create(0, 80, 80);
  installData();
  ASSERT_OK(blockingWait(client_->readTree(journal_, control())));
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
  ASSERT_TRUE(journal_->latest());
  ASSERT_TRUE(journal_->latest()->snapshot);
  ASSERT_EQ(journal_->latest()->snapshot->state, meta::EcTreeReadState::Released);
  const auto sequence = journal_->latest()->sequence;
  const auto expected = *journal_->latest()->snapshot->stripes[0].snapshot;
  const auto run = journal_->record();
  journal_.reset();
  blockingWait(client_->close());
  client_.reset();
  meta_->stop();
  meta_.reset();  // export must not require even the mock services to remain live
  const auto before = journalBytes(path_);
  const auto storageCalls = storage_->calls.load();
  const auto acquire = calls_->acquire.load(), query = calls_->query.load(), release = calls_->release.load();
  const auto output = path_.parent_path() / "read-allocations.json";
  ASSERT_OK(exportEcTreeReadAllocations(path_, output));
  const auto bytes = fileBytes(output);
  const auto value = folly::parseJson(bytes);
  EXPECT_EQ(value["kind"].asString(), "ec_tree_read_allocations");
  EXPECT_EQ(value["scope"].asString(), "captured_read_snapshot");
  EXPECT_FALSE(value["gc_authorized"].asBool());
  EXPECT_FALSE(value["network_io_performed"].asBool());
  EXPECT_EQ(value["object"]["incarnation"].asString(), run.session.object.incarnation.toHexString());
  EXPECT_EQ(value["birth"].asString(), run.session.birth.toHexString());
  EXPECT_EQ(value["range"].asString(), run.intent.range.toHexString());
  EXPECT_EQ(value["journal"]["snapshot_state"].asString(), "released");
  EXPECT_EQ(value["journal"]["record_sha256"].asString(), bytesDigest(before.at("record.data")));
  EXPECT_EQ(value["journal"]["latest_state_sha256"].asString(),
            bytesDigest(before.at(fmt::format("state-{:020}.data", sequence))));
  ASSERT_EQ(value["revisions"].size(), 1u);
  const auto &revision = value["revisions"][0];
  ASSERT_EQ(revision["allocations"].size(), 12u);
  ASSERT_EQ(revision["endpoints"].size(), 12u);
  for (size_t shard = 0; shard < 12; ++shard) {
    const auto &identity = expected.endpoints[shard].identity;
    const auto &physical = expected.endpoints[shard].endpoint;
    const auto &item = revision["allocations"][shard];
    EXPECT_EQ(item["version"].asInt(), identity.version);
    EXPECT_EQ(item["object"].asString(), identity.object.toHexString());
    EXPECT_EQ(item["stripe_decimal"].asString(), std::to_string(identity.stripe));
    EXPECT_EQ(item["generation_decimal"].asString(), std::to_string(identity.generation));
    EXPECT_EQ(item["shard"].asInt(), shard);
    EXPECT_EQ(item["allocation"].asString(), identity.allocation.toHexString());
    const auto &endpoint = revision["endpoints"][shard];
    EXPECT_EQ(endpoint["origin_operation"].asString(), expected.endpoints[shard].operation.toHexString());
    EXPECT_EQ(endpoint["node_decimal"].asString(), std::to_string(physical.placement.node.toUnderType()));
    EXPECT_EQ(endpoint["chain_decimal"].asString(), std::to_string(physical.placement.chain.toUnderType()));
    EXPECT_EQ(endpoint["target_decimal"].asString(), std::to_string(physical.placement.target.toUnderType()));
    EXPECT_EQ(endpoint["engine_uuid"].asString(), physical.engineUuid.toHexString());
    EXPECT_EQ(endpoint["target_incarnation"].asString(), physical.targetIncarnation.toHexString());
  }
  EXPECT_EQ(bytes.find("test-token"), std::string::npos);
  EXPECT_EQ(bytes.find("readGrants"), std::string::npos);
  EXPECT_EQ(journalBytes(path_), before);
  EXPECT_EQ(storage_->calls.load(), storageCalls);
  EXPECT_EQ(calls_->acquire.load(), acquire);
  EXPECT_EQ(calls_->query.load(), query);
  EXPECT_EQ(calls_->release.load(), release);
  ASSERT_OK(exportEcTreeReadAllocations(path_, path_.parent_path() / "repeat.json"));
  EXPECT_EQ(fileBytes(path_.parent_path() / "repeat.json"), bytes);
}

TEST_F(TestEcTreeReadClient, ExplicitRdmaPolicyReachesEveryNativeBlockRead) {
  create(0, 80, 80);
  installData();
  auto selected = control();
  selected.transport = EcStorageTransportPolicy::RdmaOnly;
  auto output = blockingWait(client_->readTree(journal_, selected));
  ASSERT_OK(output);
  EXPECT_GT(storage_->calls.load(), 0u);
  EXPECT_EQ(storage_->transportMask.load(), 2u);
  EXPECT_EQ(storage_->active.load(), 0u);
  std::string expected = "0123456789abcdefXYZ";
  expected.resize(80, '\0');
  EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(output->data.bytes().data()), output->data.size()), expected);
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, selected)));
}

TEST_F(TestEcTreeReadClient, InvalidStoragePolicyHasNoRangeOrStorageSideEffect) {
  create(0, 80, 80);
  ASSERT_FALSE(journal_->latest());
  for (auto policy : {EcStorageTransportPolicy::Automatic, static_cast<EcStorageTransportPolicy>(255)}) {
    auto selected = control();
    selected.transport = policy;
    ASSERT_ERROR(blockingWait(client_->readTree(journal_, selected)), StatusCode::kInvalidArg);
    EXPECT_EQ(calls_->acquire.load(), 0u);
    EXPECT_EQ(calls_->query.load(), 0u);
    EXPECT_EQ(calls_->refresh.load(), 0u);
    EXPECT_EQ(storage_->calls.load(), 0u);
    EXPECT_FALSE(journal_->latest());
  }
}

TEST_F(TestEcFlatReadClient, ReceiverPartialReadOnlyChallengesItsCandidate) {
  const std::string contents(800, 'r');
  prepare(contents, 80, 17, 5);
  auto selected = direct();
  selected.receiverRead = true;
  auto output = blockingWait(client_->read(run_, selected));
  ASSERT_OK(output);
  EXPECT_EQ(bytes(*output), contents.substr(17, 5));
  EXPECT_EQ(calls_->oldAcquire.load(), 0u);
  EXPECT_EQ(calls_->receiverDescriptions.load(), 1u);
  EXPECT_EQ(storage_->challengeCalls.load(), 1u);
  EXPECT_EQ(calls_->receiverApprovals.load(), 1u);
  EXPECT_EQ(storage_->boundCalls.load(), 1u);
  EXPECT_EQ(storage_->calls.load(), 0u);
}

TEST_F(TestEcFlatReadClient, ReceiverWholeReadSurvivesTwoUnreachableChallenges) {
  const std::string contents(800, 'd');
  prepare(contents, 80, 0, contents.size());
  storage_->missingMask = 3;
  auto selected = control();
  selected.receiverRead = true;
  auto output = blockingWait(client_->read(run_, selected));
  ASSERT_OK(output);
  EXPECT_EQ(bytes(*output), contents);
  EXPECT_EQ(output->wholeStripesVerified, 1u);
  EXPECT_EQ(calls_->oldAcquire.load(), 0u);
  EXPECT_EQ(calls_->approvalsByShard[0].load(), 0u);
  EXPECT_EQ(calls_->approvalsByShard[1].load(), 0u);
  EXPECT_EQ(calls_->receiverApprovals.load(), 10u);
  EXPECT_EQ(storage_->active.load(), 0u);
}

TEST_F(TestEcFlatReadClient, ReceiverDirectChallengeTimeoutRetainsRecoveryBudgetAndJoins) {
  const std::string contents(800, 'b');
  prepare(contents, 80, 17, 5);
  storage_->stalledChallengeMask = 1;
  auto selected = direct();
  selected.receiverRead = true;
  selected.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
  auto output = blockingWait(client_->read(run_, selected));
  ASSERT_OK(output);
  EXPECT_EQ(bytes(*output), "bbbbb");
  EXPECT_EQ(output->wholeReadFallbacks, 1u);
  EXPECT_EQ(storage_->challengeCounts[0].load(), 1u);
  EXPECT_EQ(storage_->finishedStalledChallenges.load(), 1u);
  EXPECT_EQ(storage_->activeChallenges.load(), 0u);
  EXPECT_EQ(storage_->active.load(), 0u);
  EXPECT_EQ(calls_->approvalsByShard[0].load(), 0u);
  EXPECT_GT(storage_->requestedLifetimes[0].load(), storage_->challengeBudgetMicros[0].load());
  EXPECT_LT(std::chrono::steady_clock::now(), selected.deadline);
}

TEST_F(TestEcFlatReadClient, ReceiverWholeReadJoinsOneAndTwoUnansweredChallengesBeforeItsDeadline) {
  const std::string contents(800, 'q');
  for (const unsigned stalled : {1u, 3u}) {
    SCOPED_TRACE(stalled);
    prepare(contents, 80, 0, contents.size());
    storage_->stalledChallengeMask = stalled;
    storage_->enteredStalledChallenges = 0;
    // Healthy data cannot finish before the selected silent challenges have
    // actually entered their controlled transport calls. Their frames ignore
    // candidate cancellation and remain owned until their own finite cutoff.
    storage_->waitForStalledChallengesBeforeData = true;
    const auto finished = storage_->finishedStalledChallenges.load();
    std::array<unsigned, 2> challenged{}, approved{};
    for (size_t i = 0; i < challenged.size(); ++i) {
      challenged[i] = storage_->challengeCounts[i].load();
      approved[i] = calls_->approvalsByShard[i].load();
    }
    auto selected = control();
    selected.receiverRead = true;
    selected.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    auto output = blockingWait(client_->read(run_, selected));
    ASSERT_OK(output);
    EXPECT_EQ(bytes(*output), contents);
    EXPECT_EQ(output->wholeStripesVerified, 1u);
    EXPECT_EQ(storage_->enteredStalledChallenges.load(), stalled);
    EXPECT_EQ(storage_->finishedStalledChallenges.load() - finished, stalled == 1 ? 1u : 2u);
    for (size_t i = 0; i < challenged.size(); ++i) {
      if (!(stalled & (1u << i))) continue;
      EXPECT_EQ(storage_->challengeCounts[i].load() - challenged[i], 1u);
      EXPECT_EQ(calls_->approvalsByShard[i].load(), approved[i]);
      EXPECT_GT(storage_->requestedLifetimes[i].load(), storage_->challengeBudgetMicros[i].load());
    }
    EXPECT_EQ(storage_->activeChallenges.load(), 0u);
    EXPECT_EQ(storage_->active.load(), 0u);
    EXPECT_LT(std::chrono::steady_clock::now(), selected.deadline);
  }
}

TEST_F(TestEcTreeReadClient, ReceiverTreeDataUsesOriginalRangeAndOnlyNewReadMethods) {
  create(0, 80, 80);
  installData();
  auto selected = control();
  selected.receiverRead = true;
  auto output = blockingWait(client_->readTree(journal_, selected));
  ASSERT_OK(output);
  std::string expected = "0123456789abcdefXYZ";
  expected.resize(80, '\0');
  EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(output->data.bytes().data()), output->data.size()), expected);
  EXPECT_EQ(calls_->acquire.load(), 0u);
  EXPECT_EQ(calls_->refresh.load(), 0u);
  EXPECT_EQ(calls_->oldAcquire.load(), 0u);
  EXPECT_EQ(calls_->receiverDescriptions.load(), 2u);
  EXPECT_EQ(calls_->receiverApprovals.load(), 10u);
  EXPECT_EQ(storage_->calls.load(), 0u);
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, selected)));
}

TEST_F(TestEcFlatReadClient, ReceiverMetaFailuresKeepTheirSourceAndNeverBecomeQuorumFailure) {
  prepare(std::string(800, 'p'), 80, 3, 5);
  auto selected = direct();
  selected.receiverRead = true;
  for (const auto code : {MetaCode::kNoPermission, StatusCode::kTokenStale, RPCCode::kConnectFailed}) {
    SCOPED_TRACE(code);
    calls_->approvalFailure = code;
    ASSERT_ERROR(blockingWait(client_->read(run_, selected)), code);
    EXPECT_EQ(storage_->boundCalls.load(), 0u);
    EXPECT_EQ(storage_->active.load(), 0u);
  }
  calls_->approvalFailure = 0;
  calls_->changedDescriptor = true;
  ASSERT_ERROR(blockingWait(client_->read(run_, selected)), StatusCode::kTokenMismatch);
  EXPECT_EQ(storage_->boundCalls.load(), 0u);
}

TEST_F(TestEcFlatReadClient, ReceiverConcurrentBlocksShareTheSamePendingApproval) {
  const uint32_t width = 2 * storage::kEcIntegrityBlockBytes + 17;
  const std::string contents(10 * width, 's');
  prepare(contents, width, 0, contents.size());
  auto selected = control();
  selected.receiverRead = true;
  calls_->approvalHold = std::make_shared<folly::coro::Baton>();
  auto future = std::async(std::launch::async, [&] { return blockingWait(client_->read(run_, selected)); });
  SCOPE_EXIT { calls_->approvalHold->post(); if (future.valid()) future.wait(); };
  const auto limit = std::chrono::steady_clock::now() + std::chrono::seconds(5);
  while (calls_->approvalEntered.load() < 10 && std::chrono::steady_clock::now() < limit)
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  EXPECT_GE(calls_->approvalEntered.load(), 10u);
  EXPECT_EQ(storage_->boundCalls.load(), 0u);
  for (const auto &count : storage_->challengeCounts) EXPECT_LE(count.load(), 1u);
  calls_->approvalHold->post();
  auto output = future.get();
  ASSERT_OK(output);
  EXPECT_EQ(bytes(*output), contents);
  for (size_t i = 0; i < 12; ++i) {
    EXPECT_LE(storage_->challengeCounts[i].load(), 1u);
    EXPECT_EQ(storage_->challengeCounts[i].load(), calls_->approvalsByShard[i].load());
  }
  EXPECT_EQ(storage_->active.load(), 0u);
}

TEST_F(TestEcFlatReadClient, ReceiverExpiryAndRestartRefreshAtMostOnceWithinOriginalDeadline) {
  prepare(std::string(800, 'e'), 80, 7, 3);
  auto selected = direct();
  selected.receiverRead = true;
  for (const auto code : {StorageCode::kEcReadReceiverExpired, StorageCode::kEcReadRuntimeChanged}) {
    SCOPED_TRACE(code);
    storage_->receiverFailure = code;
    storage_->expireReads = 1;
    storage_->receiverReads[0] = 0;
    const auto before = storage_->challengeCounts[0].load();
    auto output = blockingWait(client_->read(run_, selected));
    ASSERT_OK(output);
    EXPECT_EQ(bytes(*output), "eee");
    EXPECT_EQ(storage_->challengeCounts[0].load() - before, 2u);
    EXPECT_EQ(storage_->receiverReads[0].load(), 2u);
  }
}

TEST_F(TestEcFlatReadClient, ReceiverRepeatedExpiryDoesNotKeepRenewing) {
  prepare(std::string(800, 'x'), 80, 0, 800);
  storage_->expireReads = UINT_MAX;
  auto selected = control();
  selected.receiverRead = true;
  ASSERT_ERROR(blockingWait(client_->read(run_, selected)), StorageClientCode::kChecksumMismatch);
  for (const auto &count : storage_->challengeCounts) EXPECT_LE(count.load(), 2u);
  EXPECT_GT(storage_->challengeCalls.load(), 0u);
}

TEST_F(TestEcFlatReadClient, ReceiverClockFailureRejectsOnlyThatCandidateWithoutRefresh) {
  const std::string contents(800, 'c');
  prepare(contents, 80, 0, contents.size());
  storage_->receiverFailure = StorageCode::kEcReadClockInvalid;
  storage_->receiverFailureMask = 3;
  auto selected = control();
  selected.receiverRead = true;
  auto output = blockingWait(client_->read(run_, selected));
  ASSERT_OK(output);
  EXPECT_EQ(bytes(*output), contents);
  EXPECT_EQ(storage_->challengeCounts[0].load(), 1u);
  EXPECT_EQ(storage_->challengeCounts[1].load(), 1u);
  EXPECT_EQ(storage_->receiverReads[0].load(), 1u);
  EXPECT_EQ(storage_->receiverReads[1].load(), 1u);
}

TEST_F(TestEcFlatReadClient, ReceiverCancellationJoinsAnAlreadyStartedBlock) {
  prepare(std::string(800, 'j'), 80, 4, 3);
  auto selected = direct();
  selected.receiverRead = true;
  CancellationSource cancel;
  selected.cancellation = cancel.getToken();
  storage_->boundHold = std::make_shared<folly::coro::Baton>();
  auto future = std::async(std::launch::async, [&] { return blockingWait(client_->read(run_, selected)); });
  SCOPE_EXIT { storage_->boundHold->post(); if (future.valid()) future.wait(); };
  const auto limit = std::chrono::steady_clock::now() + std::chrono::seconds(5);
  while (!storage_->boundCalls.load() && std::chrono::steady_clock::now() < limit)
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  EXPECT_GT(storage_->boundCalls.load(), 0u);
  cancel.requestCancellation();
  EXPECT_EQ(future.wait_for(std::chrono::milliseconds(10)), std::future_status::timeout);
  EXPECT_EQ(storage_->active.load(), 1u);
  storage_->boundHold->post();
  ASSERT_ERROR(future.get(), StorageClientCode::kRequestCanceled);
  EXPECT_EQ(storage_->active.load(), 0u);
}

TEST_F(TestEcFlatReadClient, ReceiverDeadlineNeverPublishesAResponseAfterItsOriginalBudget) {
  ASSERT_NO_FATAL_FAILURE(prepare(std::string(800, 't'), 80, 4, 3));
  storage_->boundHold = std::make_shared<folly::coro::Baton>();
  ASSERT_NO_FATAL_FAILURE(checkReceiverDeadline(*storage_->boundHold));
}

TEST_F(TestEcFlatReadClient, ReceiverRejectsSuccessfulBlockDeliveredAfterCallerDeadline) {
  ASSERT_NO_FATAL_FAILURE(prepare(std::string(800, 't'), 80, 4, 3));
  storage_->delayedReply = std::make_unique<TreeStorage::DelayedReply>();
  ASSERT_NO_FATAL_FAILURE(checkReceiverDeadline(storage_->delayedReply->release));
  EXPECT_EQ(storage_->delayedReply->preparedInTime.load(), 1u);
  EXPECT_EQ(storage_->delayedReply->deliveredLate.load(), 1u);
}

TEST_F(TestEcFlatReadClient, ReceiverUnselectedLateMetaRejectionIsCleanupDiagnostic) {
  const std::string contents(800, 'l');
  prepare(contents, 80, 0, contents.size());
  calls_->approvalHold = std::make_shared<folly::coro::Baton>();
  calls_->approvalHoldMask = calls_->approvalFailureMask = 1u << 10;
  calls_->approvalFailure = MetaCode::kNoPermission;
  storage_->waitForHeldApprovalBeforeData = true;
  auto connected = blockingWait(EcStripeClient::connect(meta_, storage_, mgmtd_,
      flat::UserInfo{session_.intent.owner.uid, flat::Gid(123), "test-token"},
      session_.intent.owner.client, pool_, EcStripeClient::Limits{}));
  ASSERT_OK(connected);
  auto stripe = *connected;
  SCOPE_EXIT { calls_->approvalHold->post(); blockingWait(stripe->close()); };
  const auto &slot = run_->record().slots[0];
  EcStripePinIds pin{run_->record().object, slot.stripe, slot.pin, slot.acquireRequest, slot.releaseRequest};
  auto selected = control();
  selected.receiverRead = true;
  auto read = stripe->startRead(pin, selected);
  ASSERT_OK(read);
  const auto limit = std::chrono::steady_clock::now() + std::chrono::seconds(5);
  while (!read->ready() && std::chrono::steady_clock::now() < limit)
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  ASSERT_TRUE(read->ready());
  ASSERT_EQ(calls_->approvalEntered.load(), 1u);
  EXPECT_FALSE(read->localCleanupComplete());
  auto output = blockingWait(read->takeReady());
  ASSERT_OK(output);
  EXPECT_EQ(output->logicalData, contents);
  EXPECT_FALSE(read->lateAuthorizationFailure());
  calls_->approvalHold->post();
  blockingWait(read->waitLocalCleanup());
  auto late = read->lateAuthorizationFailure();
  ASSERT_TRUE(late);
  EXPECT_EQ(late->code(), MetaCode::kNoPermission);
  EXPECT_EQ(output->logicalData, contents);
  EXPECT_EQ(storage_->active.load(), 0u);
}

// The journal publishes the immutable state and syncs the directory before
// updating latest(). Interrupt that last stretch of append on the worker.
void checkInterruptedRead(const std::filesystem::path &path,
                          EcStripeControl selected,
                          size_t sync,
                          status_code_t expected,
                          const auto &journal,
                          auto read) {
  CancellationSource cancel;
  selected.cancellation = cancel.getToken();
  const bool expire = expected == StorageClientCode::kTimeout;
  if (expire) selected.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
  std::atomic<bool> reachedInTime{false};
  std::atomic<size_t> interrupted{0};
  EcReadSyncProbe probe(path, [&](size_t n) {
    if (interrupted.load() || n < sync) return;
    // Select the actual state, even when a V1 writer uses separate
    // begin, dataReady and localComplete records.
    if constexpr (std::is_same_v<std::remove_cvref_t<decltype(journal)>, EcFileRunJournal>) {
      auto p = decodeEcFileRunProgress(fileBytes(path / fmt::format("state-{:020}.json", n - 1)));
      if (!p || !p->acquisitionIssued || (sync == 3 && !(p->dataReady && p->localComplete))) return;
    }
    interrupted = n;
    reachedInTime = std::chrono::steady_clock::now() < selected.deadline;
    if (expire)
      std::this_thread::sleep_until(selected.deadline);
    else
      cancel.requestCancellation();
  });
  ASSERT_TRUE(probe.valid());
  auto result = blockingWait(read(selected));
  EXPECT_TRUE(probe.valid());
  EXPECT_TRUE(reachedInTime.load());
  EXPECT_EQ(interrupted.load(), sync);
  if (expire) EXPECT_GE(std::chrono::steady_clock::now(), selected.deadline);
  EXPECT_EQ(probe.count(), sync + 1);  // One more durable observation records the error.
  ASSERT_ERROR(result, expected);
  ASSERT_TRUE(journal.latest());
  const auto &last = *journal.latest();
  EXPECT_EQ(last.sequence, sync);
  EXPECT_TRUE(last.acquisitionIssued);
  EXPECT_TRUE(last.localComplete);
  EXPECT_EQ(last.dataReady, sync == 3);
  EXPECT_EQ(last.errorCode, expected);
}

class TestEcFlatReadDurability : public TestEcFlatReadClient {
 protected:
  void SetUp() override {
    ASSERT_NO_FATAL_FAILURE(TestEcFlatReadClient::SetUp());
    ASSERT_NO_FATAL_FAILURE(prepare(std::string(800, 'r'), 80, 4, 3));
  }
  EcStripeControl receiver() {
    auto selected = direct();
    selected.receiverRead = true;
    return selected;
  }
  void checkStopped(size_t sync, status_code_t expected) {
    ASSERT_NO_FATAL_FAILURE(checkInterruptedRead(path_, receiver(), sync, expected, *run_,
                                                [&](const auto &c) { return client_->read(run_, c); }));
    const bool ready = sync == 3;
    auto saved = decodeEcFileRunProgress(fileBytes(path_ / fmt::format("state-{:020}.json", sync - 1)));
    ASSERT_OK(saved);
    EXPECT_TRUE(saved->acquisitionIssued);
    EXPECT_EQ(saved->snapshotObserved, ready);
    EXPECT_EQ(saved->dataReady, ready);
    EXPECT_EQ(saved->localComplete, ready);
    EXPECT_EQ(saved->errorCode, 0u);
    EXPECT_EQ(run_->latest()->snapshotObserved, ready);
    EXPECT_EQ(calls_->acquire.load(), ready ? 1u : 0u);
    EXPECT_EQ(calls_->query.load(), 0u);
    EXPECT_EQ(calls_->oldAcquire.load(), 0u);
    EXPECT_EQ(calls_->receiverDescriptions.load(), ready ? 1u : 0u);
    EXPECT_EQ(calls_->receiverApprovals.load(), ready ? 1u : 0u);
    EXPECT_EQ(storage_->challengeCalls.load(), ready ? 1u : 0u);
    EXPECT_EQ(storage_->boundCalls.load(), ready ? 1u : 0u);
    EXPECT_EQ(storage_->calls.load(), 0u);
    EXPECT_EQ(storage_->activeChallenges.load(), 0u);
    EXPECT_EQ(storage_->active.load(), 0u);
    EXPECT_EQ(client_->payloadBytes(), 0u);
    EXPECT_EQ(calls_->oldRelease.load(), 0u);
    if (!ready) return;

    ASSERT_TRUE(blockingWait(client_->releaseRead(run_, control())).allReleased);
    EXPECT_EQ(calls_->oldRelease.load(), 1u);
    EXPECT_EQ(calls_->acquire.load(), 1u);
    EXPECT_TRUE(run_->latest()->allPinsReleased());
    EXPECT_TRUE(run_->latest()->dataReady);
    EXPECT_EQ(run_->latest()->errorCode, 0u);
  }
};

TEST_F(TestEcFlatReadDurability, ReceiverReadSyncsIntentSnapshotAndCompletion) {
  EcReadSyncProbe probe(path_);
  ASSERT_TRUE(probe.valid());
  auto result = blockingWait(client_->read(run_, receiver()));
  ASSERT_OK(result);
  EXPECT_EQ(bytes(*result), "rrr");
  EXPECT_TRUE(probe.valid());
  EXPECT_EQ(probe.count(), 3u);
  ASSERT_TRUE(run_->latest());
  EXPECT_EQ(run_->latest()->sequence, 2u);
  EXPECT_TRUE(run_->latest()->dataReady && run_->latest()->localComplete);
}

TEST_F(TestEcFlatReadDurability, ReceiverCancellationDuringIntentSyncPreventsAcquire) {
  checkStopped(1, StorageClientCode::kRequestCanceled);
}

TEST_F(TestEcFlatReadDurability, ReceiverCancellationDuringCompletionSyncWithholdsPayload) {
  checkStopped(3, StorageClientCode::kRequestCanceled);
}

TEST_F(TestEcFlatReadDurability, ReceiverDeadlineDuringCompletionSyncWithholdsPayload) {
  checkStopped(3, StorageClientCode::kTimeout);
}

class TestEcTreeReadDurability : public TestEcTreeReadClient {
 protected:
  void SetUp() override {
    ASSERT_NO_FATAL_FAILURE(TestEcTreeReadClient::SetUp());
    ASSERT_NO_FATAL_FAILURE(create(9, 3, 19));
    ASSERT_NO_FATAL_FAILURE(installData());
    storage_->missingMask = 0;
  }
  void checkStopped(size_t sync, status_code_t expected) {
    ASSERT_NO_FATAL_FAILURE(checkInterruptedRead(path_, control(), sync, expected, *journal_,
                                                [&](const auto &c) { return client_->readTree(journal_, c); }));
    const bool ready = sync == 3;
    auto saved = decodeEcTreeReadProgress(fileBytes(path_ / fmt::format("state-{:020}.data", sync - 1)));
    ASSERT_OK(saved);
    EXPECT_TRUE(saved->acquisitionIssued);
    EXPECT_EQ(saved->snapshot.has_value(), ready);
    EXPECT_EQ(saved->dataReady, ready);
    EXPECT_EQ(saved->localComplete, ready);
    EXPECT_EQ(saved->errorCode, 0u);
    EXPECT_EQ(journal_->latest()->snapshot.has_value(), ready);
    EXPECT_EQ(calls_->acquire.load(), ready ? 1u : 0u);
    EXPECT_EQ(calls_->query.load(), 0u);
    EXPECT_EQ(calls_->refresh.load(), ready ? 1u : 0u);
    EXPECT_EQ(calls_->receiverDescriptions.load(), 0u);
    EXPECT_EQ(storage_->boundCalls.load(), 0u);
    EXPECT_EQ(storage_->calls.load(), ready ? 1u : 0u);
    EXPECT_EQ(storage_->active.load(), 0u);
    EXPECT_EQ(client_->payloadBytes(), 0u);
    EXPECT_EQ(calls_->release.load(), 0u);
    if (!ready) return;

    ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
    EXPECT_EQ(calls_->release.load(), 1u);
    EXPECT_EQ(calls_->acquire.load(), 1u);
    ASSERT_TRUE(journal_->latest()->snapshot);
    EXPECT_EQ(journal_->latest()->snapshot->state, meta::EcTreeReadState::Released);
    EXPECT_TRUE(journal_->latest()->dataReady && journal_->latest()->localComplete);
    EXPECT_EQ(journal_->latest()->errorCode, 0u);
  }
};

TEST_F(TestEcTreeReadDurability, LegacyReadSyncsIntentSnapshotAndCompletion) {
  EcReadSyncProbe probe(path_);
  ASSERT_TRUE(probe.valid());
  auto result = blockingWait(client_->readTree(journal_, control()));
  ASSERT_OK(result);
  EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(result->data.bytes().data()), result->data.size()), "9ab");
  EXPECT_TRUE(probe.valid());
  EXPECT_EQ(probe.count(), 3u);
  ASSERT_TRUE(journal_->latest());
  EXPECT_EQ(journal_->latest()->sequence, 2u);
  EXPECT_TRUE(journal_->latest()->dataReady && journal_->latest()->localComplete);
}

TEST_F(TestEcTreeReadDurability, LegacyCancellationDuringIntentSyncPreventsAcquire) {
  checkStopped(1, StorageClientCode::kRequestCanceled);
}

TEST_F(TestEcTreeReadDurability, LegacyCancellationDuringCompletionSyncWithholdsPayload) {
  checkStopped(3, StorageClientCode::kRequestCanceled);
}

TEST_F(TestEcTreeReadDurability, LegacyDeadlineDuringCompletionSyncWithholdsPayload) {
  checkStopped(3, StorageClientCode::kTimeout);
}
TEST_F(TestEcTreeReadDurability, CancellationDuringReleaseIntentRequiresExplicitRetry) {
  ASSERT_OK(blockingWait(client_->readTree(journal_, control())));
  const auto releaseSequence = journal_->latest()->sequence + 2;
  CancellationSource cancel;
  auto selected = control();
  selected.cancellation = cancel.getToken();
  {
    EcReadSyncProbe probe(path_, [&](size_t n) {
      if (n == 2) cancel.requestCancellation();
    });
    ASSERT_TRUE(probe.valid());
    ASSERT_ERROR(blockingWait(client_->releaseTree(journal_, selected)), StorageClientCode::kRequestCanceled);
    EXPECT_TRUE(probe.valid());
    EXPECT_EQ(probe.count(), 3u);
  }
  auto issued = decodeEcTreeReadProgress(fileBytes(path_ / fmt::format("state-{:020}.data", releaseSequence)));
  ASSERT_OK(issued);
  EXPECT_TRUE(issued->releaseIssued);
  EXPECT_FALSE(issued->localComplete);
  EXPECT_EQ(issued->errorCode, 0u);
  ASSERT_TRUE(issued->snapshot);
  EXPECT_TRUE(sameBytes(*issued->snapshot, calls_->record));
  EXPECT_EQ(calls_->release.load(), 0u);
  EXPECT_TRUE(journal_->latest()->releaseIssued);
  EXPECT_TRUE(journal_->latest()->localComplete);
  EXPECT_EQ(journal_->latest()->errorCode, StorageClientCode::kRequestCanceled);
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
  EXPECT_EQ(calls_->release.load(), 1u);
  EXPECT_EQ(calls_->query.load(), 2u);
  EXPECT_EQ(journal_->latest()->snapshot->state, meta::EcTreeReadState::Released);
}

TEST_F(TestEcFlatReadDurability, FailedLateErrorSaveWithholdsBytesAndRequiresReopen) {
  CancellationSource cancel;
  auto selected = receiver();
  selected.cancellation = cancel.getToken();
  const auto conflict = path_ / fmt::format("state-{:020}.json", 3);
  std::atomic<bool> injected{false};
  {
    EcReadSyncProbe probe(path_, [&](size_t n) {
      if (n != 3) return;
      injected = std::filesystem::create_directory(conflict);
      cancel.requestCancellation();
    });
    ASSERT_TRUE(probe.valid());
    ASSERT_ERROR(blockingWait(client_->read(run_, selected)), StorageClientCode::kRequestCanceled);
    ASSERT_TRUE(probe.valid());
    EXPECT_EQ(probe.count(), 3u);
  }
  ASSERT_TRUE(injected.load());
  ASSERT_TRUE(run_->poisoned());
  EXPECT_EQ(client_->payloadBytes(), 0u);
  ASSERT_TRUE(std::filesystem::remove(conflict));
  ASSERT_ERROR(blockingWait(client_->read(run_, receiver())), StatusCode::kIOError);
  run_.reset();
  auto reopened = EcFileRunJournal::resume(path_);
  ASSERT_OK(reopened);
  run_ = std::shared_ptr<EcFileRunJournal>(std::move(*reopened));
  ASSERT_TRUE(run_->latest());
  EXPECT_TRUE(run_->latest()->dataReady && run_->latest()->localComplete);
  EXPECT_EQ(run_->latest()->errorCode, 0u);  // Only the historical completion survived.
  ASSERT_TRUE(blockingWait(client_->releaseRead(run_, control())).allReleased);
  EXPECT_EQ(calls_->query.load(), 1u);
  EXPECT_EQ(calls_->acquire.load(), 1u);
  EXPECT_EQ(calls_->oldRelease.load(), 1u);
}

// Materialize a valid old prefix without 4,000 synchronous append calls.
// resume() must still verify and sync every file before admitting a retry.
void writeUnissuedPrefix(const std::filesystem::path &path, uint64_t count, bool tree) {
  for (uint64_t i = 0; i < count; ++i) {
    EcFileRunProgress flat;
    EcTreeReadProgress branch;
    flat.sequence = flat.localAttempt = branch.sequence = branch.attempt = i;
    auto encoded = tree ? encodeEcTreeReadProgress(branch) : encodeEcFileRunProgress(flat);
    ASSERT_OK(encoded);
    const auto name = path / fmt::format("state-{:020}.{}", i, tree ? "data" : "json");
    std::ofstream out(name, std::ios::binary);
    out.write(encoded->data(), encoded->size());
    out.close();
    ASSERT_TRUE(out.good());
    std::filesystem::permissions(name, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);
  }
}

TEST_F(TestEcFlatReadDurability, LastAdmissibleReadLeavesSpaceForRelease) {
  ASSERT_EQ(run_->record().count, 1u);
  run_.reset();
  ASSERT_NO_FATAL_FAILURE(writeUnissuedPrefix(path_, 4096 - 5 - 4, false));
  auto reopened = EcFileRunJournal::resume(path_);
  ASSERT_OK(reopened);
  run_ = std::shared_ptr<EcFileRunJournal>(std::move(*reopened));
  ASSERT_OK(blockingWait(client_->read(run_, receiver())));
  const auto sequence = run_->latest()->sequence;
  ASSERT_ERROR(blockingWait(client_->read(run_, receiver())), StorageClientCode::kResourceBusy);
  EXPECT_EQ(run_->latest()->sequence, sequence);
  EXPECT_EQ(calls_->query.load(), 0u);
  EXPECT_EQ(calls_->acquire.load(), 1u);
  EXPECT_TRUE(blockingWait(client_->releaseRead(run_, control())).allReleased);
  EXPECT_EQ(calls_->oldRelease.load(), 1u);
}

TEST_F(TestEcTreeReadDurability, LastAdmissibleReadLeavesSpaceForRetirement) {
  journal_.reset();
  ASSERT_NO_FATAL_FAILURE(writeUnissuedPrefix(path_, 4096 - 5 - 6, true));
  auto reopened = EcTreeReadJournal::resume(path_);
  ASSERT_OK(reopened);
  journal_ = std::shared_ptr<EcTreeReadJournal>(std::move(*reopened));
  ASSERT_OK(blockingWait(client_->readTree(journal_, control())));
  const auto sequence = journal_->latest()->sequence;
  ASSERT_ERROR(blockingWait(client_->readTree(journal_, control())), StorageClientCode::kResourceBusy);
  EXPECT_EQ(journal_->latest()->sequence, sequence);
  EXPECT_EQ(calls_->query.load(), 0u);
  EXPECT_EQ(calls_->acquire.load(), 1u);
  journal_.reset();
  auto retiring = EcTreeReadJournal::resumeRetirement(path_);
  ASSERT_OK(retiring);
  journal_ = std::shared_ptr<EcTreeReadJournal>(std::move(*retiring));
  ASSERT_OK(blockingWait(client_->releaseTree(journal_, control())));
  EXPECT_EQ(calls_->release.load(), 1u);
  EXPECT_EQ(journal_->latest()->snapshot->state, meta::EcTreeReadState::Released);
}
}  // namespace
}  // namespace hf3fs::client::ec
