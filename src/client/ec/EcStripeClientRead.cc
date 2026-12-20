#include <algorithm>
#include <bitset>
#include <folly/CancellationToken.h>
#include <optional>
#include <span>

#include "NativeEcBlockTransport.h"
#include "detail/EcStripeClientCore.h"
#include "detail/EcStripeReadAssembly.h"
#include "detail/EcReceiverReadTransport.h"
#include "detail/EcVerifiedPadding.h"
#include "fbs/meta/EcRequestDigest.h"
#include "fbs/storage/EcStageValidationV2.h"
#include "storage/ec_codec/EcCodec.h"

namespace hf3fs::client::ec::detail {

EcStripeReadOptions foregroundEcReadOptions(const std::array<std::optional<Status>, 12> &routeFailures,
                                            std::chrono::steady_clock::time_point deadline,
                                            bool quorumFirst) {
  EcStripeReadOptions options;
  options.deadline = deadline;
  options.quorumFirst = quorumFirst;
  // Keep all pinned identities, including the locally unsendable placeholders.
  std::stable_partition(options.order.begin(), options.order.end(), [&](uint16_t i) { return !routeFailures[i]; });
  return options;
}

namespace {
using ReadColumns = std::bitset<storage::kEcIntegrityMaxBlocks>;

// In range mode the buffer represents [begin, begin + size) in the pinned
// stripe. Logical tail validation still uses the full stripe length.
Result<EcReadBlockAssembly> assembleColumn(std::array<storage::EcCodecShardView, 10> sources,
                                          uint32_t shardBytes,
                                          uint32_t offset,
                                          uint32_t length,
                                          std::span<char> output,
                                          size_t begin,
                                          const meta::EcManifest *manifest) {
  const size_t logicalSize = manifest ? manifest->logicalLength : output.size();
  if (!shardBytes || shardBytes > storage::EcCodec::kMaxShardBytes || offset >= shardBytes || !length ||
      length > shardBytes - offset || logicalSize > uint64_t(shardBytes) * sources.size() ||
      begin > logicalSize || output.size() > logicalSize - begin)
    return makeError(StatusCode::kInvalidArg, "invalid EC read block extent");
  std::sort(sources.begin(), sources.end(), [](const auto &a, const auto &b) { return a.index < b.index; });
  std::array<size_t, 10> valid{};
  size_t logicalBlockLength = 0;
  for (size_t i = 0; i < sources.size(); ++i) {
    if (sources[i].data.size() != length || sources[i].index >= 12 || (i && sources[i - 1].index == sources[i].index))
      return makeError(StatusCode::kInvalidArg, "invalid EC read block sources");
    const size_t start = i * shardBytes + offset;
    if (start < logicalSize) valid[i] = std::min<size_t>(length, logicalSize - start);
    logicalBlockLength += valid[i];
  }
  auto copy = [&](size_t i, std::string_view bytes) {
    const size_t blockStart = i * shardBytes + offset;
    const size_t left = std::max(begin, blockStart);
    const size_t right = std::min(begin + output.size(), blockStart + valid[i]);
    if (left < right) std::copy_n(bytes.data() + (left - blockStart), right - left, output.data() + (left - begin));
  };
  if (sources.back().index == 9) {
    // All ten distinct sources are data. No independently observed parity
    // participates in the old recover-and-reencode check in this case.
    for (size_t i = 0; i < sources.size(); ++i) {
      if (sources[i].data.find_first_not_of('\0', valid[i]) != std::string_view::npos)
        return makeError(StatusCode::kDataCorruption, "EC logical tail has nonzero padding");
    }
    for (size_t i = 0; i < sources.size(); ++i) copy(i, sources[i].data);
    return EcReadBlockAssembly::Systematic;
  }
  // Stable source/byte pairs give all arrival permutations the same codec plan key.
  auto recovered = storage::EcCodec::recoverMissingData(sources, logicalBlockLength, length);
  RETURN_ON_ERROR(recovered);
  if (manifest) {
    // The logical SHA covers neither padding nor the binding to each missing
    // fragment. A full fallback must enforce the same checks as a column read.
    const auto block = offset / storage::kEcIntegrityBlockBytes;
    for (size_t i = 0; i < recovered->size(); ++i) {
      if ((*recovered)[i].empty()) continue;
      const auto &fragment = manifest->fragments[i];
      RETURN_ON_ERROR(storage::verifyEcIntegrityBlock(fragment.identity, fragment.integrity, block, (*recovered)[i]));
    }
  }
  for (const auto &source : sources) {
    if (source.index < valid.size()) copy(source.index, source.data);
  }
  for (size_t i = 0; i < recovered->size(); ++i) {
    if (!(*recovered)[i].empty()) copy(i, (*recovered)[i]);
  }
  return EcReadBlockAssembly::Recovered;
}
}  // namespace

Result<EcReadBlockAssembly> assembleEcReadBlock(std::array<storage::EcCodecShardView, 10> sources,
                                                uint32_t shardBytes,
                                                uint32_t offset,
                                                uint32_t length,
                                                std::span<char> logical) {
  return assembleColumn(sources, shardBytes, offset, length, logical, 0, nullptr);
}

// A missing/offline route is a failure of this one candidate, not a change to
// its immutable physical identity and not a reason to reject the other eleven.
// Unavailable slots carry an unsent chain-version placeholder only to validate
// the complete fixed input. This adapter never dispatches those placeholders.
class RoutedReadTransport final : public EcBlockReadTransport {
 public:
  RoutedReadTransport(std::shared_ptr<storage::client::StorageClient> client,
                      std::array<std::optional<Status>, 12> failures,
                      EcStorageTransportPolicy transport,
                      std::shared_ptr<EcPinnedReadRange> range,
                      std::shared_ptr<EcReceiverReadTransport> receiver = {})
      : native_(std::move(client), nullptr, transport),
        failures_(std::move(failures)), range_(std::move(range)), receiver_(std::move(receiver)) {}
  const std::optional<Status> &routeFailure(size_t shard) const { return failures_[shard]; }
  CoTryTask<storage::EcReadBlockResultV2> readSlice(storage::EcReadBlockV2Req request, EcReadControl control) {
    CO_RETURN_ON_ERROR(admit(request.request.identity.shard));
    auto value = co_await native_.read(std::move(request), control);
    if (range_ && value)
      range_->verifiedPayloadBytes.fetch_add(value->payload.data.size(), std::memory_order_relaxed);
    co_return value;
  }
  CoTryTask<storage::EcReadBlockResultV2> readReceiverSlice(storage::EcFragmentAccessV2 request, uint32_t block,
                                                          EcReadControl control) {
    auto value = co_await readReceiver(std::move(request), block, control);
    if (range_ && value)
      range_->verifiedPayloadBytes.fetch_add(value->payload.data.size(), std::memory_order_relaxed);
    co_return value;
  }

 private:
  // Only the quorum selector calls this transport entry. It validates each
  // response against its immutable request before accounting or selection.
  CoTryTask<storage::EcReadBlockResultV2> read(storage::EcReadBlockV2Req request, EcReadControl control) override {
    CO_RETURN_ON_ERROR(admit(request.request.identity.shard));
    co_return co_await native_.readOwned(std::move(request), control, NativeEcBlockTransport::VerifyAt::Quorum);
  }
  CoTryTask<storage::EcReadBlockResultV2> readReceiver(storage::EcFragmentAccessV2 request, uint32_t block,
                                                     EcReadControl control) override {
    if (!receiver_) co_return makeError(StatusCode::kNotImplemented);
    CO_RETURN_ON_ERROR(admit(request.identity.shard));
    co_return co_await receiver_->read(std::move(request), block, control);
  }
  Result<Void> admit(size_t index) const {
    if (index >= failures_.size()) return makeError(StatusCode::kInvalidArg);
    if (failures_[index]) return makeError(*failures_[index]);
    if (range_) range_->storageCalls.fetch_add(1, std::memory_order_relaxed);
    return Void{};
  }

  NativeEcBlockTransport native_;
  std::array<std::optional<Status>, 12> failures_;
  std::shared_ptr<EcPinnedReadRange> range_;
  std::shared_ptr<EcReceiverReadTransport> receiver_;
};

namespace {
struct BlockWork {
  std::shared_ptr<EcStripeClientCore> core;
  std::shared_ptr<EcStripeClientReadState> session;
  EcBlockRead &reader;
  const EcBlockReadInput initial;
  EcStripeReadOptions options;
  std::span<char> logical;
  std::mutex mutex;
  std::optional<Status> error;
  BlockWork(std::shared_ptr<EcStripeClientCore> manager,
            std::shared_ptr<EcStripeClientReadState> state,
            EcBlockRead &blocks,
            EcBlockReadInput &&fixed,
            EcStripeReadOptions readOptions,
            std::span<char> output)
      : core(std::move(manager)),
        session(std::move(state)),
        reader(blocks),
        initial(std::move(fixed)),
        options(readOptions),
        logical(output) {}
  Result<EcBlockReadHandle> start(uint32_t block) {
    // The grant binds the entire fragment. Keep the pin and routing snapshot
    // unchanged. Each column owns fresh tags and still passes start's checks.
    auto input = initial;
    input.blockIndex = block;
    input.verifiedPadding = session->control.verifiedPadding;
    for (auto &wire : input.requests) {
      wire.blockIndex = block;
      wire.request.tag = storage::MessageTag{};
    }
    for (auto &request : input.receiverRequests) request.tag = storage::MessageTag{};
    return reader.start(std::move(input), options);
  }
  bool failed() {
    std::lock_guard lock(mutex);
    return error.has_value();
  }
  void fail(Status value) {
    std::lock_guard lock(mutex);
    if (!error) error = std::move(value);
  }
};

CoTryTask<void> decodeBlock(std::shared_ptr<BlockWork> work, uint32_t block) {
  if (work->failed()) co_return Void{};
  CO_RETURN_ON_ERROR(work->core->active(work->session->control));
  if (work->session->stop.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
  auto handle = work->start(block);
  CO_RETURN_ON_ERROR(handle);
  folly::CancellationCallback cancelled(work->session->stop.getToken(), [&handle] { handle->cancel(); });
  auto selected = co_await handle->takeReady();
  CO_RETURN_ON_ERROR(selected);
  CO_RETURN_ON_ERROR(work->core->active(work->session->control));
  if (work->session->stop.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
  const auto &manifest = work->initial.pinned.manifest;
  const uint32_t shardBytes = manifest.fragments[0].integrity.wholeLength;
  const uint32_t offset = block * storage::kEcIntegrityBlockBytes;
  const uint32_t length = manifest.fragments[0].integrity.blocks[block].validLength;
  std::array<storage::EcCodecShardView, 10> views;
  for (size_t i = 0; i < selected->responseCount; ++i)
    views[i] = {selected->shards[i].index, selected->shards[i].result.payload.data};
  for (size_t i = selected->responseCount; i < views.size(); ++i)
    views[i] = {static_cast<uint16_t>(i), ecZeroBlock(length)};
  // Each actor writes disjoint ranges into a pre-sized logical buffer. No
  // resize, allocation or publication can occur while other actors write it.
  const auto &range = work->session->range;
  const auto begin = range && range->rangeQuorumColumns ? range->offset : 0;
  CO_RETURN_ON_ERROR(assembleColumn(views, shardBytes, offset, length, work->logical, begin, &manifest));
  // Local selector cleanup remains owned by EcBlockRead after this ready path.
  // Its 10+2 lease and this manager's outer lease both remain continuously held.
  co_return Void{};
}
CoTask<void> blockOwned(std::shared_ptr<BlockWork> work, uint32_t block) {
  try {
    auto result = co_await decodeBlock(work, block);
    if (!result) work->fail(result.error());
  } catch (const std::bad_alloc &) {
    work->fail(Status(StatusCode::kNotEnoughMemory));
  } catch (...) {
    work->fail(Status(StatusCode::kIOError));
  }
}

// Each job owns a disjoint output span and reads a whole integrity block. The
// transport verifies the receipt and the block CRC/SHA before exposing bytes.
CoTryTask<Void> readSliceBlock(RoutedReadTransport &transport,
                               const EcBlockReadInput &input,
                               uint16_t shard,
                               uint32_t block,
                               uint32_t logicalBytes,
                               uint32_t skip,
                               std::span<char> destination,
                               EcReadControl control) {
  if (control.cancellation.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
  if (std::chrono::steady_clock::now() >= control.deadline) co_return makeError(StorageClientCode::kTimeout);
  auto request = input.requests[shard];
  // A direct range visits each (shard, block) at most once. Only column
  // zero can use the tag created for the original request.
  if (block != request.blockIndex) request.request.tag = storage::MessageTag{};
  request.blockIndex = block;
  Result<storage::EcReadBlockResultV2> data = makeError(StatusCode::kUnknown);
  if (input.receiverDescriptor) {
    auto access = input.receiverRequests[shard];
    if (block != input.blockIndex) access.tag = storage::MessageTag{};
    data = co_await transport.readReceiverSlice(std::move(access), block, control);
  } else {
    data = co_await transport.readSlice(std::move(request), control);
  }
  CO_RETURN_ON_ERROR(data);
  const auto &bytes = data->payload.data;
  if (logicalBytes > bytes.size() || skip > logicalBytes || destination.size() > logicalBytes - skip)
    co_return makeError(StatusCode::kDataCorruption, "range exceeds verified block");
  if (bytes.find_first_not_of('\0', logicalBytes) != std::string::npos)
    co_return makeError(StatusCode::kDataCorruption, "EC logical tail has nonzero padding");
  std::copy_n(bytes.data() + skip, destination.size(), destination.data());
  co_return Void{};
}

bool unavailableForRange(const Status &error) {
  const auto code = error.code();
  return code == StorageClientCode::kChunkNotFound || code == StorageClientCode::kNotAvailable ||
         code == StorageClientCode::kCommError || code == StorageClientCode::kRoutingError ||
         code == StorageClientCode::kTimeout || code == StorageCode::kTargetStateInvalid ||
         code == RPCCode::kTimeout || code == RPCCode::kSocketError || code == RPCCode::kConnectFailed ||
         code == RPCCode::kSocketClosed || code == RPCCode::kSendFailed;
}

// Empty means all requested bytes were verified. All bits set requests
// full recovery with the logical SHA, including on any integrity error.
CoTryTask<ReadColumns> readSystematicRange(const EcBlockReadInput &initial,
                                           RoutedReadTransport &transport,
                                           const EcStripeClientReadState &state,
                                           const EcStripeClientCore &core,
                                           std::span<char> output) {
  const auto &range = *state.range;
  const auto &manifest = initial.pinned.manifest;
  const uint32_t width = manifest.fragments[0].integrity.wholeLength;
  if (output.size() != range.length) co_return makeError(StatusCode::kDataCorruption);
  // A stalled systematic target must leave time for the existing degraded
  // reader. All windows share this deadline, including jobs still queued.
  const auto now = std::chrono::steady_clock::now();
  if (now >= state.control.deadline) co_return makeError(StorageClientCode::kTimeout);
  const auto directDeadline = now + (state.control.deadline - now) / 2;
  std::vector<CoTryTask<Void>> tasks;
  ReadColumns missing;
  const auto markMissing = [&](const Status &error, uint32_t block) {
    if (state.control.recoverReadBlocks && unavailableForRange(error))
      missing.set(block);
    else
      missing.set();
  };
  // collectAllWindowed returns results in input order. A contiguous range
  // intersects at most one interval in each systematic block.
  std::array<uint8_t, 10 * storage::kEcIntegrityMaxBlocks> columns{};
  for (uint32_t copied = 0; copied < range.length;) {
    const auto cursor = range.offset + copied;
    const auto shard = cursor / width;
    const auto block = (cursor % width) / storage::kEcIntegrityBlockBytes;
    const auto skip = (cursor % width) % storage::kEcIntegrityBlockBytes;
    const auto bytes = manifest.fragments[shard].integrity.blocks[block].validLength;
    if (bytes <= skip) co_return makeError(StatusCode::kDataCorruption, "invalid systematic block extent");
    const auto length = std::min(range.length - copied, bytes - skip);
    // A known route failure needs no direct job. In particular, waiting for
    // another job must not turn an invalid mapping into a retryable timeout.
    if (const auto &error = transport.routeFailure(shard)) {
      markMissing(*error, block);
    } else {
      if (tasks.size() >= columns.size()) co_return makeError(StatusCode::kDataCorruption);
      columns[tasks.size()] = block;
      const uint32_t logicalBytes = std::min<uint64_t>(bytes, manifest.logicalLength - (cursor - skip));
      tasks.push_back(readSliceBlock(transport, initial, shard, block, logicalBytes, skip,
                                     output.subspan(copied, length),
                                     {directDeadline, state.stop.getToken()}));
    }
    copied += length;
  }
  auto results = co_await folly::coro::collectAllWindowed(std::move(tasks), core.limits.readBlocks);
  CO_RETURN_ON_ERROR(core.active(state.control));
  if (state.stop.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
  for (size_t i = 0; i < results.size(); ++i) {
    const auto &result = results[i];
    if (result) continue;
    const auto code = result.error().code();
    if (code == StatusCode::kAuthenticationFail || code == StatusCode::kTokenMismatch ||
        code == StatusCode::kTokenStale || code == MetaCode::kNoPermission ||
        code == StorageClientCode::kRequestCanceled)
      co_return makeError(result.error());
    markMissing(result.error(), columns[i]);
  }
  co_return missing;
}

CoTryTask<EcStripeReadOutput> readReady(std::shared_ptr<EcStripeClientCore> core,
                                        std::shared_ptr<EcStripeClientReadState> state,
                                        std::unique_ptr<EcBlockRead> &reader,
                                        std::optional<CoTask<void>> &closeReader) {
  const auto started = std::chrono::steady_clock::now();
  CO_RETURN_ON_ERROR(core->active(state->control));
  if (state->stop.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
  std::optional<meta::AcquireEcReadV2Rsp> legacy;
  std::optional<meta::AcquireEcReadBoundV2Rsp> receiver;
  meta::EcReceiverReadDescriptor fixed;
  if (state->control.receiverRead) {
    if (state->externalRange) {
      if (!state->suppliedReceiverRead || !state->range || !state->range->receiverTree)
        co_return makeError(StatusCode::kDataCorruption, "tree pin lost its receiver description");
      receiver = std::move(state->suppliedReceiverRead);
    } else {
      meta::AcquireEcReadBoundV2Req request;
      core->request(request, state->pin.acquireRequest);
      request.object = state->pin.object;
      request.stripe = state->pin.stripe;
      request.pin = state->pin.pin;
      request.phase = meta::EcReceiverReadPhase::Describe;
      storage::client::EcRequestControl options;
      options.deadline = state->control.deadline;
      options.cancellation = state->stop.getToken();
      auto result = co_await core->meta->acquireEcReadBoundV2(std::move(request), options);
      CO_RETURN_ON_ERROR(result);
      receiver = std::move(*result);
    }
    CO_RETURN_ON_ERROR(meta::validateEcReceiverReadDescriptor(receiver->descriptor));
    if (!receiver->maxLifetimeMicros || receiver->maxLifetimeMicros > storage::kEcReceiverReadMaxLifetimeMicros ||
        receiver->descriptor.origin != (state->externalRange ? storage::EcReadOrigin::TreeRange
                                                            : storage::EcReadOrigin::FlatPin) ||
        std::any_of(receiver->grants.begin(), receiver->grants.end(), [](const auto &grant) { return grant.has_value(); }))
      co_return makeError(StatusCode::kDataCorruption, "Describe returned authority or an invalid receiver policy");
    fixed = receiver->descriptor;
  } else {
    if (state->externalRange) {
      if (!state->suppliedRead || !state->range)
        co_return makeError(StatusCode::kDataCorruption, "tree pin lost its supplied read or range");
      legacy = std::move(state->suppliedRead);
    } else {
      meta::AcquireEcReadV2Req request;
      core->request(request, state->pin.acquireRequest);
      request.object = state->pin.object;
      request.stripe = state->pin.stripe;
      request.pin = state->pin.pin;
      auto result = co_await core->meta->acquireEcReadV2(std::move(request));
      CO_RETURN_ON_ERROR(result);
      legacy = std::move(*result);
    }
    fixed.manifest = legacy->manifest;
    fixed.snapshot = legacy->snapshot;
    fixed.contentSha256 = legacy->contentSha256;
  }
  CO_RETURN_ON_ERROR(core->validOwner(fixed.snapshot.owner));
  if (fixed.manifest.object != state->pin.object || fixed.manifest.stripe != state->pin.stripe ||
      fixed.snapshot.pin != state->pin.pin || !fixed.manifest.logicalLength ||
      fixed.manifest.logicalLength > uint64_t(storage::EcCodec::kMaxShardBytes) * 10) {
    co_return makeError(StatusCode::kDataCorruption, "Acquire differs from fixed read pin or bounded stripe shape");
  }
  if (state->range && !state->externalRange) {
    const auto &rangeFixed = state->range->flat;
    if (!rangeFixed || !serde::equals(rangeFixed->snapshot, fixed.snapshot) ||
        rangeFixed->logicalLength != fixed.manifest.logicalLength || rangeFixed->contentSha256 != fixed.contentSha256 ||
        state->range->flatShardBytes != fixed.manifest.fragments[0].integrity.wholeLength)
      co_return makeError(StatusCode::kDataCorruption, "flat read grant differs from the fixed range");
  }
  std::array<storage::EcCapabilityV2, 12> grants;
  std::array<storage::VersionedChainId, 12> routes;
  std::array<std::optional<Status>, 12> failures;
  {
    // Use one published snapshot for all twelve candidates. A heartbeat
    // transition must not mix membership and liveness from different versions.
    const auto routing = core->mgmtd->getRoutingInfo();
    if (!routing || !routing->raw() || routing->raw()->routingInfoVersion == 0)
      co_return makeError(StorageClientCode::kNotInitialized, "EC read routing snapshot unavailable");
    for (size_t index = 0; index != 12; ++index) {
      if (legacy) {
        if (!legacy->readGrants[index]) co_return makeError(StatusCode::kDataCorruption, "Acquire omitted a fixed grant");
        grants[index] = *legacy->readGrants[index];
      }
      const auto endpoint = fixed.snapshot.endpoints[index].endpoint.controlEndpoint();
      auto current = EcStripeClientCore::route(*routing->raw(), endpoint, EcStripeClientCore::RouteUse::ReadCandidate);
      if (current)
        routes[index] = *current;
      else {
        failures[index] = current.error();
        routes[index] = {endpoint.chainId, storage::ChainVer{0}};
      }
    }
  }
  // Validate the complete manifest and all grant bindings before allocating
  // logical output. Individual route failures are delivered only at attempts.
  auto initial = receiver ? makeEcReceiverBlockReadInput(fixed, routes, 0)
                          : makeEcBlockReadInput({fixed.manifest, fixed.snapshot}, grants, routes, 0);
  CO_RETURN_ON_ERROR(initial);
  const auto &pinned = initial->pinned;
  // A root can commit to inconsistent per-block and whole CRCs. Check the
  // relation once per pin, even for a direct read of just one byte.
  for (const auto &fragment : pinned.manifest.fragments)
    CO_RETURN_ON_ERROR(storage::validateEcCombinedCrc32c(fragment.integrity));
  const auto blocks = pinned.manifest.fragments[0].integrity.blockCount;
  EcBlockRead::Limits bounds;
  bounds.maxOperations = storage::kEcIntegrityMaxBlocks;
  bounds.maxPayloadBytes =
      (2 * storage::kEcIntegrityMaxBlocks + 12 * core->limits.readBlocks) * storage::kEcIntegrityBlockBytes;
  bounds.maxOperationTime = core->limits.maxOperationTime;
  auto options = foregroundEcReadOptions(failures, state->control.deadline, state->control.readQuorumFirst);
  // Only the tree reader consumes per-RPC counters.
  auto counters = state->externalRange ? state->range : nullptr;
  std::shared_ptr<EcReceiverReadTransport> receiverTransport;
  if (receiver) {
    auto bindings = meta::ecReadPinBindings(fixed);
    CO_RETURN_ON_ERROR(bindings);
    receiverTransport = std::make_shared<EcReceiverReadTransport>(core, state, std::move(*receiver), *bindings);
  }
  auto transport = std::make_shared<RoutedReadTransport>(core->storage, std::move(failures),
                                                        state->control.transport, counters, receiverTransport);
  EcStripeReadOutput output;
  output.pinned = pinned;
  output.contentSha256 = fixed.contentSha256;
  if (state->range && state->range->length &&
      (state->range->offset >= pinned.manifest.logicalLength ||
       state->range->length > pinned.manifest.logicalLength - state->range->offset))
    co_return makeError(StatusCode::kDataCorruption, "range exceeds pinned logical length");
  // Each tree session owns the complete file allocation but may write only
  // this slice. Empty intervals can start beyond the logical end of a stripe.
  auto *tree = state->externalRange ? state->range.get() : nullptr;
  std::span<char> slice;
  if (tree) {
    auto bytes = tree->staging.bytes();
    if (tree->flat || tree->stagedBytes || tree->stagingOffset > bytes.size() ||
        tree->length > bytes.size() - tree->stagingOffset)
      co_return makeError(StatusCode::kDataCorruption, "invalid private tree read slice");
    if (tree->length)
      slice = {reinterpret_cast<char *>(bytes.data() + tree->stagingOffset), tree->length};
  }
  // A clipped whole-stripe verification still needs all bytes for its SHA.
  auto buffer = [&](size_t size) -> std::span<char> {
    if (tree && size == slice.size()) return slice;
    output.logicalData.resize(size);
    return std::span<char>(output.logicalData);
  };
  std::span<char> logical;
  auto markReady = [&] {
    if (tree) tree->stagedBytes = logical.size();
    output.readyElapsed = std::chrono::steady_clock::now() - started;
  };
  ReadColumns required;
  required.set();
  if (state->range && !state->control.verifyWholeStripe && state->range->length < pinned.manifest.logicalLength) {
    logical = buffer(state->range->length);
    auto direct = co_await readSystematicRange(*initial, *transport, *state, *core, logical);
    CO_RETURN_ON_ERROR(direct);
    if (direct->none()) {
      markReady();
      co_return output;
    }
    state->range->fellBack = true;
    if (direct->count() < blocks) {
      required = *direct;
      state->range->rangeQuorumColumns = required.count();
    } else {
      // The direct reads have joined. A full decode replaces every byte, so
      // release the partial allocation first. Growing a 9 MiB range to a
      // 10 MiB stripe in place can otherwise retain an 18 MiB capacity.
      logical = {};
      std::string{}.swap(output.logicalData);
    }
  }
  reader = std::make_unique<EcBlockRead>(transport, core->executor, bounds, std::move(counters));
  if (required.all()) logical = buffer(pinned.manifest.logicalLength);
  auto work = std::make_shared<BlockWork>(core, state, *reader, std::move(*initial), options, logical);
  std::vector<CoTask<void>> tasks;
  tasks.reserve(blocks);
  for (uint32_t block = 0; block != blocks; ++block) {
    if (required.test(block)) tasks.push_back(blockOwned(work, block));
  }
  // The block tasks are lazy. If allocating the close coroutine fails now,
  // none of them has entered start(), so no AsyncScope needs a join.
  closeReader.emplace(reader->close());
  co_await folly::coro::collectAllWindowed(std::move(tasks), core->limits.readBlocks);
  if (work->error) co_return makeError(*work->error);
  CO_RETURN_ON_ERROR(core->active(state->control));
  if (state->stop.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
  if (!required.all()) {
    markReady();
    co_return output;
  }
  std::array<std::string_view, 10> data{};
  data[0] = std::string_view(logical.data(), logical.size());
  auto actual = meta::computeEcLogicalSha256(data, logical.size());
  CO_RETURN_ON_ERROR(actual);
  if (*actual != fixed.contentSha256)
    co_return makeError(StatusCode::kDataCorruption, "logical content SHA mismatch");
  output.verifiedWholeStripe = true;
  CO_RETURN_ON_ERROR(core->active(state->control));
  if (state->stop.isCancellationRequested()) co_return makeError(StorageClientCode::kRequestCanceled);
  if (tree && logical.size() != slice.size()) {
    // Discard all earlier direct bytes, even when only one column failed.
    if (!slice.empty()) std::copy_n(logical.data() + tree->offset, slice.size(), slice.data());
    logical = slice;
    std::string{}.swap(output.logicalData);
  }
  markReady();
  co_return output;
}
}  // namespace

Result<EcStripeReadSession> EcStripeClientCore::startRead(EcStripePinIds pin,
                                                          EcStripeControl control,
                                                          std::optional<meta::AcquireEcReadV2Rsp> supplied,
                                                          std::shared_ptr<EcPinnedReadRange> range,
                                                          std::optional<meta::AcquireEcReadBoundV2Rsp> suppliedReceiver) {
  RETURN_ON_ERROR(validControl(control));
  RETURN_ON_ERROR(validPin(pin));
  // Preserve the established admission bound, including selector responses,
  // codec scratch and pending completions. Each prior block can retain two late reads.
  const size_t bytes = size_t(storage::EcCodec::kMaxShardBytes) * 10 +
                       (2 * storage::kEcIntegrityMaxBlocks + 36 * limits.readBlocks) * storage::kEcIntegrityBlockBytes;
  try {
    std::lock_guard lock(mutex);
    const auto used = budget->bytes.load();
    if (closing || activeOperations >= limits.maxOperations || bytes > limits.maxApplicationBytes ||
        used > limits.maxApplicationBytes - bytes)
      return makeError(StorageClientCode::kResourceBusy);
    auto state = std::make_shared<EcStripeClientReadState>();
    state->pin = std::move(pin);
    state->externalRange = supplied.has_value() || suppliedReceiver.has_value();
    state->range = std::move(range);
    state->suppliedRead = std::move(supplied);
    state->suppliedReceiverRead = std::move(suppliedReceiver);
    state->control = control;
    state->reservation = std::make_shared<EcReadReservation>(budget, bytes);
    ++activeOperations;
    try {
      tasks.add(readOwned(shared_from_this(), state).scheduleOn(executorLease));
    } catch (...) {
      --activeOperations;
      throw;
    }
    return EcStripeReadSession(std::move(state));
  } catch (const std::bad_alloc &) {
    return makeError(StatusCode::kNotEnoughMemory);
  }
}
CoTask<void> EcStripeClientCore::readOwned(std::shared_ptr<EcStripeClientCore> core,
                                           std::shared_ptr<EcStripeClientReadState> state) {
  std::unique_ptr<EcBlockRead> reader;
  std::optional<CoTask<void>> closeReader;
  folly::CancellationCallback managerStop(core->stop.getToken(), [state] { state->stop.requestCancellation(); });
  folly::CancellationCallback callerStop(state->control.cancellation, [state] { state->stop.requestCancellation(); });
  std::optional<Result<EcStripeReadOutput>> ready;
  try {
    ready.emplace(
        co_await folly::coro::co_withCancellation(CancellationToken{}, readReady(core, state, reader, closeReader)));
    if (*ready) {
      const auto capacity = (*ready)->logicalData.capacity();
      if (capacity > state->reservation->bytes)
        ready.emplace(makeError(StorageClientCode::kResourceBusy, "EC read output exceeds reservation"));
      else
        (*ready)->reservation_ = state->reservation->split(capacity);
    }
  } catch (const std::bad_alloc &) {
    ready.emplace(makeError(StatusCode::kNotEnoughMemory));
  } catch (...) {
    ready.emplace(makeError(StatusCode::kIOError));
  }
  {
    std::lock_guard lock(state->mutex);
    if (state->authorizationFailure) ready.emplace(makeError(*state->authorizationFailure));
    state->result.emplace(std::move(*ready));
  }
  state->ready.post();
  if (closeReader) co_await folly::coro::co_withCancellation(CancellationToken{}, std::move(*closeReader));
  reader.reset();
  status_code_t lateAuthorizationCode = 0;
  {
    std::lock_guard lock(state->mutex);
    if (state->lateAuthorizationFailure) lateAuthorizationCode = state->lateAuthorizationFailure->code();
  }
  try {
    if (lateAuthorizationCode)
      XLOGF(WARN, "EC receiver read unselected authorization failed after ready: code={}", lateAuthorizationCode);
  } catch (...) {
    // Diagnostics never interrupt the final payload/reservation cleanup.
  }
  // Decoders are joined and every late request has released its payload before
  // the remaining reservation is released. Ready output retains its own lease.
  state->reservation.reset();
  {
    std::lock_guard lock(core->mutex);
    --core->activeOperations;
  }
  state->cleaned.post();
}
}  // namespace hf3fs::client::ec::detail
