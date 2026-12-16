#include "EcRepairPlan.h"

#include <algorithm>
#include <bit>
#include <cstring>
#include <folly/lang/Bits.h>
#include <new>
#include <openssl/evp.h>

#include "EcClientBlock.h"
#include "EcClientBlockSlot.h"
#include "fbs/storage/EcHelper.h"
#include "fbs/storage/EcStageValidationV2.h"
#include "storage/ec_codec/EcContribution.h"

namespace hf3fs::storage {
namespace {

void integer(std::string &out, uint64_t value, size_t width) {
  for (size_t i = width; i != 0; --i) out.push_back(static_cast<char>(value >> ((i - 1) * 8)));
}
void uuid(std::string &out, const Uuid &value) { out.append(value.asStringView()); }
void hash(std::string &out, const EcSha256 &value) {
  out.append(reinterpret_cast<const char *>(value.data()), value.size());
}
Result<EcSha256> sha256(std::string_view bytes) {
  EcSha256 result{};
  unsigned int length = 0;
  if (EVP_Digest(bytes.data(), bytes.size(), result.data(), &length, EVP_sha256(), nullptr) != 1 ||
      length != result.size()) {
    return makeError(StatusCode::kIOError, "repair plan SHA-256 failed");
  }
  return result;
}
bool sameEndpoint(const EcScopeEndpoint &a, const EcScopeEndpoint &b) {
  return a.nodeId == b.nodeId && a.chainId == b.chainId && a.targetId == b.targetId && a.engineUuid == b.engineUuid &&
         a.targetIncarnation == b.targetIncarnation;
}
void endpoint(std::string &out, const EcScopeEndpoint &value) {
  integer(out, value.nodeId.toUnderType(), 4);
  integer(out, value.chainId.toUnderType(), 4);
  integer(out, value.targetId.toUnderType(), 8);
  uuid(out, value.engineUuid);
  uuid(out, value.targetIncarnation);
}
Result<Void> fragment(std::string &out,
                      const EcRepairFragment &value,
                      const EcRepairPlanInput &input,
                      std::span<const EcScopeEndpoint> endpoints) {
  // The digest builder validates the identity, layout and descriptor root.
  CHECK_RESULT(descriptorDigest, digestEcIntegrityV2(value.identity, value.integrity));
  RETURN_ON_ERROR(validateEcCombinedCrc32c(value.integrity));
  if (value.operationId.is_nil() || value.writerNamespace.is_nil() || value.identity.shard >= 12 ||
      value.integrity.wholeLength == 0 || value.integrity.wholeLength > EcCodec::kMaxShardBytes ||
      std::none_of(endpoints.begin(), endpoints.end(), [&](const auto &item) {
        return sameEndpoint(item, value.endpoint);
      })) {
    return makeError(StatusCode::kInvalidArg, "repair fragment has invalid ownership, length or endpoint");
  }
  const auto &first = input.sources[0];
  if (value.identity.object != first.identity.object || value.identity.stripe != first.identity.stripe ||
      value.identity.generation != first.identity.generation ||
      value.integrity.wholeLength != first.integrity.wholeLength) {
    return makeError(StatusCode::kInvalidArg, "repair plan mixes stripe content identities or lengths");
  }
  integer(out, value.identity.version, 2);
  uuid(out, value.identity.object);
  integer(out, value.identity.stripe, 8);
  integer(out, value.identity.generation, 8);
  integer(out, value.identity.shard, 2);
  uuid(out, value.identity.allocation);
  uuid(out, value.operationId);
  uuid(out, value.writerNamespace);
  endpoint(out, value.endpoint);
  hash(out, descriptorDigest);
  return Void{};
}

}  // namespace

Result<std::shared_ptr<const EcRepairPlan>> EcRepairPlan::create(EcRepairPlanInput input) {
  try {
    if (input.planId.is_nil() || input.operationId.is_nil() || input.clientNamespace.is_nil() || input.baseEpoch == 0 ||
        input.baseRevision == 0 || input.targetCount == 0 || input.targetCount > 2 || input.maxBlocksInFlight == 0 ||
        input.maxBlocksInFlight > 4 || input.operationEndpointCount == 0 || input.operationEndpointCount > 24 ||
        input.logicalLength > uint64_t(input.sources[0].integrity.wholeLength) * 10) {
      return makeError(StatusCode::kInvalidArg, "invalid fixed repair plan bounds or identity");
    }
    auto plan = std::shared_ptr<EcRepairPlan>(new EcRepairPlan(std::move(input)));
    const auto &spec = plan->input_;
    auto endpoints = std::span(spec.operationEndpoints.data(), spec.operationEndpointCount);
    CHECK_RESULT(endpointDigest, computeEcScopeEndpointDigest(endpoints));
    plan->endpointDigest_ = endpointDigest;
    std::string canonical("3FSERPL1", 8);
    integer(canonical, 1, 2);
    uuid(canonical, spec.planId);
    uuid(canonical, spec.operationId);
    integer(canonical, spec.ownerUid.toUnderType(), 4);
    uuid(canonical, spec.clientNamespace);
    integer(canonical, spec.baseEpoch, 8);
    integer(canonical, spec.baseRevision, 8);
    integer(canonical, spec.logicalLength, 8);
    hash(canonical, spec.logicalSha256);
    integer(canonical, spec.maxBlocksInFlight, 1);
    hash(canonical, endpointDigest);
    integer(canonical, spec.targetCount, 1);
    std::array<bool, 12> seen{};
    std::array<Uuid, 12> allocations{};
    size_t count = 0;
    const auto append = [&](const EcRepairFragment &value) -> Result<Void> {
      RETURN_ON_ERROR(fragment(canonical, value, spec, endpoints));
      if (seen[value.identity.shard] ||
          std::find(allocations.begin(), allocations.begin() + count, value.identity.allocation) !=
              allocations.begin() + count) {
        return makeError(StatusCode::kInvalidArg, "duplicate repair shard or allocation");
      }
      seen[value.identity.shard] = true;
      allocations[count++] = value.identity.allocation;
      return Void{};
    };
    for (size_t i = 0; i != spec.sources.size(); ++i) {
      RETURN_ON_ERROR(append(spec.sources[i]));
      plan->healthy_[i] = spec.sources[i].identity.shard;
    }
    for (size_t i = 0; i != spec.targetCount; ++i) {
      if (spec.targets[i].operationId != spec.operationId || spec.targets[i].writerNamespace != spec.clientNamespace) {
        return makeError(StatusCode::kInvalidArg, "repair replacement must belong to the fixed write operation");
      }
      RETURN_ON_ERROR(append(spec.targets[i]));
      plan->targets_[i] = spec.targets[i].identity.shard;
    }
    CHECK_RESULT(digest, sha256(canonical));
    plan->digest_ = digest;
    return std::shared_ptr<const EcRepairPlan>(std::move(plan));
  } catch (const std::bad_alloc &) {
    return makeError(StatusCode::kNotEnoughMemory);
  }
}

Result<uint32_t> EcRepairPlan::blockLength(uint32_t index) const {
  if (index >= blockCount()) return makeError(StatusCode::kInvalidArg, "repair block index is out of range");
  return input_.sources[0].integrity.blocks[index].validLength;
}

Result<EcRepairBlock> EcRepairBlockCore::begin(const EcRepairPlan &plan, uint32_t blockIndex) {
  try {
    CHECK_RESULT(length, plan.blockLength(blockIndex));
    EcRepairBlock result;
    result.planDigest = plan.digest();
    result.blockIndex = blockIndex;
    result.targetCount = plan.input().targetCount;
    for (size_t i = 0; i != result.targetCount; ++i) result.outputs[i].assign(length, '\0');
    return result;
  } catch (const std::bad_alloc &) {
    return makeError(StatusCode::kNotEnoughMemory);
  }
}

namespace {

// Used synchronously while the arithmetic block or decoded RPC packet is alive.
struct BlockView {
  const EcSha256 &planDigest;
  uint32_t blockIndex;
  uint16_t contributorMask;
  uint8_t nextHelper;
  uint8_t targetCount;
  std::array<std::string_view, 2> outputs;
};

BlockView view(const EcRepairBlock &b) {
  return {b.planDigest, b.blockIndex, b.contributorMask, b.nextHelper, b.targetCount, {b.outputs[0], b.outputs[1]}};
}

BlockView view(const EcHelperPacket &p) {
  return {p.planDigest, p.blockIndex, p.contributorMask, p.nextHelper, p.targetCount,
          {p.outputs[0].data, p.outputs[1].data}};
}

Result<Void> validateAccumulator(const EcRepairPlan &plan, const BlockView &block) {
  CHECK_RESULT(length, plan.blockLength(block.blockIndex));
  if (block.planDigest != plan.digest() || block.targetCount != plan.input().targetCount ||
      block.contributorMask > 0x3ff || std::popcount(block.contributorMask) != block.nextHelper) {
    return makeError(StatusCode::kInvalidArg, "repair accumulator differs from the plan or contribution count");
  }
  for (size_t i = 0; i != block.outputs.size(); ++i) {
    if (block.outputs[i].size() != (i < block.targetCount ? length : 0)) {
      return makeError(StatusCode::kInvalidArg, "repair accumulator has wrong output extent");
    }
    if (block.nextHelper == 0 &&
        std::any_of(block.outputs[i].begin(), block.outputs[i].end(), [](char value) { return value != 0; })) {
      return makeError(StatusCode::kInvalidArg, "first repair accumulator must be zero");
    }
  }
  return Void{};
}

Result<Void> validateBlock(const EcRepairPlan &plan, const BlockView &block, uint8_t expectedNextHelper,
                           uint8_t firstSource = 0) {
  if (expectedNextHelper > 10 || firstSource >= 10) return makeError(StatusCode::kInvalidArg, "invalid source range");
  const uint16_t prefix = (1u << expectedNextHelper) - 1;
  const uint16_t expectedMask = ((prefix << firstSource) | (prefix >> (10 - firstSource))) & 0x3ff;
  if (block.nextHelper != expectedNextHelper || block.contributorMask != expectedMask) {
    return makeError(StatusCode::kInvalidArg, "repair block violates plan, hop or contribution prefix");
  }
  return validateAccumulator(plan, block);
}

// Apply the logical boundary to the actual source or completed target.
// A partial accumulator can still have nonzero bytes which cancel later.
// Return the arithmetic extent only after authenticating all physical
// bytes and checking every byte of the logically absent suffix.
Result<size_t> verifyRepairBytes(const EcRepairPlan &plan,
                                const EcRepairFragment &fragment,
                                uint32_t index,
                                std::string_view bytes) {
  RETURN_ON_ERROR(verifyEcIntegrityBlock(fragment.identity, fragment.integrity, index, bytes));
  const auto logical = plan.input().logicalLength;
  if (!logical) return bytes.size();  // A missing logical length cannot establish padding.
  const auto shard = fragment.identity.shard;
  // Parity combines equal offsets. Only offsets past the end of data
  // row 0 are padding across every input to a parity row.
  const uint64_t start = uint64_t(index) * kEcIntegrityBlockBytes +
                         (shard < 10 ? uint64_t(shard) * plan.shardBytes() : 0);
  if (start + bytes.size() <= logical) return bytes.size();
  const size_t valid = start < logical ? logical - start : 0;
  static constexpr std::array<char, kEcIntegrityBlockBytes> zeros{};
  if (std::memcmp(bytes.data() + valid, zeros.data(), bytes.size() - valid) != 0)
    return makeError(StatusCode::kDataCorruption, "repair block has nonzero logical padding");
  return valid;
}

Result<Void> validateCompleteBlock(const EcRepairPlan &plan, const BlockView &block) {
  RETURN_ON_ERROR(validateBlock(plan, block, 10));
  for (size_t i = 0; i != block.targetCount; ++i) {
    const auto &target = plan.input().targets[i];
    RETURN_ON_ERROR(verifyRepairBytes(plan, target, block.blockIndex, block.outputs[i]));
  }
  return Void{};
}

Result<EcSha256> packetDigest(const EcRepairPlan &plan, const BlockView &block) {
  try {
    RETURN_ON_ERROR(validateBlock(plan, block, block.nextHelper));
    // 3FSERPK1 is a fixed header followed by (big-endian u32 length, bytes)
    // for each target in plan order. Feed each extent directly from its owner.
    std::string header("3FSERPK1", 8);
    header.reserve(48);
    hash(header, block.planDigest);
    integer(header, block.blockIndex, 4);
    integer(header, block.contributorMask, 2);
    integer(header, block.nextHelper, 1);
    integer(header, block.targetCount, 1);

    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1 ||
        EVP_DigestUpdate(ctx.get(), header.data(), header.size()) != 1) {
      return makeError(StatusCode::kIOError, "repair packet SHA-256 failed");
    }
    for (size_t i = 0; i != block.targetCount; ++i) {
      const auto output = block.outputs[i];
      const auto encodedLength = folly::Endian::big32(static_cast<uint32_t>(output.size()));
      if (EVP_DigestUpdate(ctx.get(), &encodedLength, sizeof(encodedLength)) != 1 ||
          EVP_DigestUpdate(ctx.get(), output.data(), output.size()) != 1) {
        return makeError(StatusCode::kIOError, "repair packet SHA-256 failed");
      }
    }
    EcSha256 result{};
    unsigned int length = 0;
    if (EVP_DigestFinal_ex(ctx.get(), result.data(), &length) != 1 || length != result.size())
      return makeError(StatusCode::kIOError, "repair packet SHA-256 failed");
    return result;
  } catch (const std::bad_alloc &) {
    return makeError(StatusCode::kNotEnoughMemory);
  }
}

}  // namespace

Result<Void> EcRepairBlockCore::validate(const EcRepairPlan &plan,
                                         const EcRepairBlock &block,
                                         uint8_t expectedNextHelper) {
  return validateBlock(plan, view(block), expectedNextHelper);
}

Result<Void> EcRepairBlockCore::validate(const EcRepairPlan &plan,
                                         const EcHelperPacket &packet,
                                         uint8_t expectedNextHelper) {
  return validateBlock(plan, view(packet), expectedNextHelper);
}

Result<EcRepairBlock> EcRepairBlockCore::advance(const EcRepairPlan &plan,
                                                 uint8_t position,
                                                 EcRepairBlock incoming,
                                                 std::string_view localBlock) {
  return advanceClientBlock(plan, 0, position, std::move(incoming), localBlock);
}

namespace {
Result<EcRepairBlock> addVerifiedContribution(const EcRepairPlan &plan,
                                              uint8_t position,
                                              EcRepairBlock incoming,
                                              std::string_view localBlock,
                                              size_t valid) {
  try {
    const auto &source = plan.input().sources[position];
    const auto &format = source.integrity;
    const EcCodecFormat codec{
        format.codecId, format.matrixVersion, format.dataShards, format.parityShards, format.fieldPolynomial};
    auto outputs = std::span(incoming.outputs).first(incoming.targetCount);
    if (valid == localBlock.size()) {
      RETURN_ON_ERROR(EcCodec::accumulateContribution(
          plan.healthy(), plan.targets(), source.identity.shard, localBlock, outputs, codec));
    } else {
      if (valid > localBlock.size()) return makeError(StatusCode::kFoundBug, "invalid source extent");
      std::array<std::span<char>, 2> ranges{};
      for (size_t row = 0; row < outputs.size(); ++row) {
        if (outputs[row].size() != localBlock.size())
          return makeError(StatusCode::kInvalidArg, "invalid full output extent");
        ranges[row] = std::span<char>(outputs[row].data(), valid);
      }
      // Even zero-length arithmetic goes through the original plan, helper,
      // backend and row checks. No suffix byte is ever reset in a partial sum.
      RETURN_ON_ERROR(ec_codec_detail::accumulate(plan.healthy(),
                                                 plan.targets(),
                                                 source.identity.shard,
                                                 localBlock.substr(0, valid),
                                                 std::span(ranges).first(outputs.size()),
                                                 codec));
    }
    ++incoming.nextHelper;
    incoming.contributorMask |= uint16_t{1} << position;
    if (incoming.nextHelper == 10) RETURN_ON_ERROR(EcRepairBlockCore::validateComplete(plan, incoming));
    return incoming;
  } catch (const std::bad_alloc &) {
    // A slot which transferred its outputs must receive an error on failure.
    return makeError(StatusCode::kNotEnoughMemory);
  }
}

Result<EcRepairBlock> addContribution(const EcRepairPlan &plan,
                                      uint8_t position,
                                      EcRepairBlock &&incoming,
                                      std::string_view localBlock) {
  const auto &source = plan.input().sources[position];
  CHECK_RESULT(valid, verifyRepairBytes(plan, source, incoming.blockIndex, localBlock));
  return addVerifiedContribution(plan, position, std::move(incoming), localBlock, valid);
}

Result<Void> validateLocalSource(const EcRepairPlan &plan, uint8_t position, const EcRepairBlock &incoming) {
  if (position >= 10 || (incoming.contributorMask & (uint16_t{1} << position)))
    return makeError(StatusCode::kInvalidArg, "invalid or repeated local repair source");
  return validateAccumulator(plan, view(incoming));
}

}  // namespace

Result<EcRepairBlock> advanceClientBlock(const EcRepairPlan &plan,
                                        uint8_t firstSource,
                                        uint8_t step,
                                        EcRepairBlock incoming,
                                        std::string_view localBlock) {
  try {
    if (step >= 10) return makeError(StatusCode::kInvalidArg, "repair helper position is out of range");
    RETURN_ON_ERROR(validateBlock(plan, view(incoming), step, firstSource));
    return addContribution(plan, (firstSource + step) % 10, std::move(incoming), localBlock);
  } catch (const std::bad_alloc &) {
    return makeError(StatusCode::kNotEnoughMemory);
  }
}

Result<EcRepairBlock> accumulateClientSource(const EcRepairPlan &plan,
                                             uint8_t position,
                                             EcRepairBlock incoming,
                                             std::string_view localBlock) {
  try {
    RETURN_ON_ERROR(validateLocalSource(plan, position, incoming));
    return addContribution(plan, position, std::move(incoming), localBlock);
  } catch (const std::bad_alloc &) {
    return makeError(StatusCode::kNotEnoughMemory);
  }
}

Result<uint8_t> ec_client_detail::BlockSlot::accumulate(const EcRepairPlan &plan,
                                                        uint32_t index,
                                                        uint8_t position,
                                                        std::string_view bytes) {
  try {
    // The ticket and immutable plan identify the source independently of the
    // shared accumulator. No source bytes escape this validation and update.
    if (position >= plan.input().sources.size()) return makeError(StatusCode::kInvalidArg);
    const auto &source = plan.input().sources[position];
    CHECK_RESULT(valid, verifyRepairBytes(plan, source, index, bytes));

    std::lock_guard lock(mutex);
    if (!block) return makeError(block.error());
    if (block->blockIndex != index) return makeError(StatusCode::kInvalidArg, "wrong client repair block");
    RETURN_ON_ERROR(validateLocalSource(plan, position, *block));
    block = addVerifiedContribution(plan, position, std::move(*block), bytes, valid);
    if (!block) return makeError(block.error());
    return block->nextHelper;
  } catch (const std::bad_alloc &) {
    return makeError(StatusCode::kNotEnoughMemory);
  }
}

Result<Void> EcRepairBlockCore::validateComplete(const EcRepairPlan &plan, const EcRepairBlock &block) {
  return validateCompleteBlock(plan, view(block));
}

Result<Void> EcRepairBlockCore::validateComplete(const EcRepairPlan &plan, const EcHelperPacket &packet) {
  return validateCompleteBlock(plan, view(packet));
}

Result<EcSha256> EcRepairBlockCore::digestPacket(const EcRepairPlan &plan, const EcRepairBlock &block) {
  return packetDigest(plan, view(block));
}

Result<EcSha256> EcRepairBlockCore::digestPacket(const EcRepairPlan &plan, const EcHelperPacket &packet) {
  return packetDigest(plan, view(packet));
}

}  // namespace hf3fs::storage
