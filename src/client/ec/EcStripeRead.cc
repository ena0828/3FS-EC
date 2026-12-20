#include "EcStripeRead.h"

#include <algorithm>
#include <bit>

#include "detail/EcQuorumRead.h"

namespace hf3fs::client::ec {
namespace {
Result<Void> checkGrants(const meta::EcManifest &manifest, uint16_t mask, const auto &grantAt) {
  if ((mask & ~meta::kEcAllShards) || std::popcount(mask) < 10)
    return makeError(StatusCode::kInvalidArg, "insufficient or invalid fragment grant mask");
  const storage::EcGrantClaims *first = nullptr;
  for (size_t i = 0; i < manifest.fragments.size(); ++i) {
    if (!(mask & (1u << i))) continue;
    const auto &f = manifest.fragments[i];
    const auto &c = grantAt(i).claims;
    RETURN_ON_ERROR(storage::validateEcFragmentClaims(c));
    if (!first) first = &c;
    if ((mask != meta::kEcAllShards && c.version != storage::kEcFragmentReceiverGrantVersion) ||
        c.version != first->version || c.scopeKind != storage::EcGrantScope::ReadPin ||
        c.scopeId != first->scopeId || c.ownerUid != first->ownerUid || c.clientUuid != first->clientUuid ||
        c.scopeObject != manifest.object.incarnation || !serde::equals(c.identity, f.identity) ||
        c.fragmentOperationId != f.operation || c.chainId != f.placement.chain || c.targetId != f.placement.target ||
        c.nodeId != f.placement.node || c.expectedLength != f.integrity.wholeLength ||
        c.expectedCrc32c != f.integrity.wholeCrc32c)
      return makeError(StatusCode::kInvalidArg, "fragment grant does not belong to the pinned read");
  }
  return Void{};
}

Result<Void> validateInput(const EcStripeReadInput &input) {
  const auto &manifest = input.manifest;
  if (manifest.version != meta::kEcCatalogVersion || manifest.object.incarnation.is_nil() || manifest.generation == 0 ||
      manifest.revision == 0) {
    return makeError(StatusCode::kInvalidArg, "EC selector requires a fixed manifest");
  }
  const auto length = manifest.fragments[0].integrity.wholeLength;
  if (length == 0 || length > storage::kEcFragmentRpcMaxBytes || manifest.logicalLength > uint64_t(length) * 10) {
    return makeError(StatusCode::kInvalidArg, "invalid EC stripe extent");
  }
  if (input.available != meta::kEcAllShards ||
      std::any_of(input.requests.begin(), input.requests.end(), [](const auto &r) {
        return r.grant.claims.version != storage::kEcGrantVersion;
      })) {
    RETURN_ON_ERROR(checkGrants(manifest, input.available, [&](size_t i) -> const auto & {
      return input.requests[i].grant;
    }));
  }
  for (size_t index = 0; index != 12; ++index) {
    const auto &fragment = manifest.fragments[index];
    const auto &request = input.requests[index].request;
    RETURN_ON_ERROR(storage::validateEcIntegrity(fragment.identity, fragment.integrity));
    if (fragment.identity.object != manifest.object.incarnation || fragment.identity.stripe != manifest.stripe ||
        fragment.identity.generation != manifest.generation || fragment.identity.shard != index ||
        fragment.integrity.wholeLength != length || fragment.operation.is_nil() ||
        fragment.placement.chain == storage::ChainId{} || fragment.placement.target == storage::TargetId{} ||
        fragment.placement.node == flat::NodeId{})
      return makeError(StatusCode::kInvalidArg, "invalid pinned fragment");
    if (!(input.available & (1u << index))) {
      if (serde::serialize(input.requests[index].grant) != serde::serialize(storage::EcCapability{}))
        return makeError(StatusCode::kInvalidArg, "unexpected credential in missing fragment slot");
      continue;
    }
    RETURN_ON_ERROR(request.validate());
    if (!serde::equals(request.identity, fragment.identity) ||
        request.operationId != fragment.operation || request.vChainId.chainId != fragment.placement.chain ||
        request.targetId != fragment.placement.target || request.expectedLength != length ||
        ~request.checksum.value != fragment.integrity.wholeCrc32c) {
      return makeError(StatusCode::kInvalidArg, "EC read candidate differs from pinned manifest");
    }
  }
  return Void{};
}

Result<Void> validateResponse(const EcStripeReadInput &input, uint16_t index, const storage::EcReadResult &result) {
  const auto &request = input.requests[index].request;
  const auto &receipt = result.receipt;
  if (receipt.version != storage::kEcFragmentProtocolVersion || !serde::equals(receipt.identity, request.identity) ||
      receipt.operationId != request.operationId || receipt.vChainId != request.vChainId ||
      receipt.targetId != request.targetId || receipt.length != request.expectedLength ||
      receipt.checksum != request.checksum || result.payload.data.size() != request.expectedLength) {
    return makeError(StorageClientCode::kProtocolMismatch, "EC read response differs from pinned request");
  }
  auto actual = storage::computeEcIntegrity(request.identity, result.payload.data);
  RETURN_ON_ERROR(actual);
  if (*actual != input.manifest.fragments[index].integrity) {
    return makeError(StorageClientCode::kChecksumMismatch, "EC read differs from authoritative integrity descriptor");
  }
  return Void{};
}

struct LegacyPolicy {
  using Input = EcStripeReadInput;
  using Response = storage::EcReadResult;
  static constexpr bool splitOutputReservation = false;
  std::shared_ptr<EcReadTransport> transport;
  bool available() const { return bool(transport); }
  bool eligible(const Input &input, uint16_t index) const { return input.available & (1u << index); }
  Result<Void> validateInput(const Input &input) const { return ec::validateInput(input); }
  size_t required(const Input &) const { return 10; }
  size_t payloadLength(const Input &input) const { return input.manifest.fragments[0].integrity.wholeLength; }
  CoTryTask<Response> read(const Input &input,
                           uint16_t index,
                           std::chrono::steady_clock::time_point deadline,
                           CancellationToken cancellation) const {
    return transport->read(input.requests[index], {deadline, cancellation});
  }
  Result<Void> validateResponse(const Input &input, uint16_t index, const Response &response) const {
    return ec::validateResponse(input, index, response);
  }
};
using Kernel = detail::EcQuorumRead<LegacyPolicy>;
}  // namespace

Result<Void> EcStripeReadInput::setGrants(const std::array<std::optional<storage::EcCapability>, 12> &grants) {
  uint16_t mask = 0;
  for (size_t i = 0; i < grants.size(); ++i) {
    if (grants[i]) mask |= uint16_t{1} << i;
  }
  RETURN_ON_ERROR(checkGrants(manifest, mask, [&](size_t i) -> const auto & { return *grants[i]; }));
  for (size_t i = 0; i < grants.size(); ++i) requests[i].grant = grants[i].value_or(storage::EcCapability{});
  available = mask;
  return Void{};
}

namespace detail {
struct EcReadState {
  Kernel::Handle handle;
  meta::EcManifest manifest;
  EcReadState(Kernel::Handle value, meta::EcManifest pinned)
      : handle(std::move(value)),
        manifest(std::move(pinned)) {}
  static CoTryTask<EcStripeSelection> take(std::shared_ptr<EcReadState> state) {
    if (!state) co_return makeError(StatusCode::kInvalidArg, "empty EC read handle");
    auto selected = co_await state->handle.takeReady();
    if (!selected) co_return makeError(selected.error());
    EcStripeSelection output;
    output.manifest = state->manifest;
    for (size_t index = 0; index != 10; ++index) {
      output.shards[index] = {selected->shards[index].index, std::move(selected->shards[index].result)};
    }
    output.attempted = selected->attempted;
    output.rejected = selected->rejected;
    output.quorumElapsed = selected->quorumElapsed;
    output.payloadReservation = std::move(selected->reservation);
    co_return output;
  }
  static CoTask<void> cleanup(std::shared_ptr<EcReadState> state) {
    if (state) co_await state->handle.waitLocalCleanup();
  }
};
}  // namespace detail

EcStripeSelection &EcStripeSelection::operator=(EcStripeSelection &&other) noexcept {
  if (this != &other) {
    detail::replaceReadShards(shards, std::move(other.shards));
    payloadReservation = std::move(other.payloadReservation);
    manifest = std::move(other.manifest);
    attempted = other.attempted;
    rejected = other.rejected;
    quorumElapsed = other.quorumElapsed;
  }
  return *this;
}

struct EcStripeRead::Impl {
  Kernel kernel;
  Impl(std::shared_ptr<EcReadTransport> reader, folly::CPUThreadPoolExecutor &pool, Limits limits)
      : kernel(std::make_shared<LegacyPolicy>(LegacyPolicy{std::move(reader)}),
               pool,
               {limits.maxOperations, limits.maxPayloadBytes, limits.maxOperationTime}) {}
};

EcStripeReadHandle::EcStripeReadHandle(std::shared_ptr<detail::EcReadState> state)
    : state_(std::move(state)) {}
EcStripeReadHandle::EcStripeReadHandle(EcStripeReadHandle &&) noexcept = default;
EcStripeReadHandle &EcStripeReadHandle::operator=(EcStripeReadHandle &&other) noexcept {
  if (this != &other) {
    cancel();
    state_ = std::move(other.state_);
  }
  return *this;
}
EcStripeReadHandle::~EcStripeReadHandle() { cancel(); }
CoTryTask<EcStripeSelection> EcStripeReadHandle::takeReady() { return detail::EcReadState::take(state_); }
CoTask<void> EcStripeReadHandle::waitLocalCleanup() { return detail::EcReadState::cleanup(state_); }
bool EcStripeReadHandle::ready() const { return state_ && state_->handle.ready(); }
bool EcStripeReadHandle::localCleanupComplete() const { return state_ && state_->handle.localCleanupComplete(); }
void EcStripeReadHandle::cancel() {
  if (state_) state_->handle.cancel();
}

EcStripeRead::EcStripeRead(std::shared_ptr<EcReadTransport> transport,
                           folly::CPUThreadPoolExecutor &executor,
                           Limits limits)
    : impl_(std::make_unique<Impl>(std::move(transport), executor, limits)) {}
EcStripeRead::~EcStripeRead() = default;
Result<EcStripeReadHandle> EcStripeRead::start(EcStripeReadInput input, EcStripeReadOptions options) {
  auto manifest = input.manifest;
  auto started =
      impl_->kernel.start(std::move(input), {options.deadline, options.hedgeAfter, options.order, options.quorumFirst});
  if (!started) return makeError(started.error());
  try {
    return EcStripeReadHandle(std::make_shared<detail::EcReadState>(std::move(*started), std::move(manifest)));
  } catch (const std::bad_alloc &) {
    return makeError(StatusCode::kNotEnoughMemory);
  }
}
CoTask<void> EcStripeRead::close() { return impl_->kernel.close(); }
EcStripeRead::Snapshot EcStripeRead::snapshot() const {
  const auto value = impl_->kernel.snapshot();
  return {value.activeOperations, value.activeRequests, value.reservedPayloadBytes};
}
}  // namespace hf3fs::client::ec
