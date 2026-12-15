#include "EcRmwExecution.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <string_view>
#include <vector>

#include "fbs/meta/EcRequestDigest.h"
#include "storage/ec_codec/EcCodec.h"

namespace hf3fs::storage {
namespace {
Status mutationException(status_code_t cause) noexcept {
  try {
    return Status(StorageCode::kEcSealOutcomeUnknown,
                  "RMW stage outcome requires same-plan reconciliation",
                  Status(cause));
  } catch (...) {
    return Status(StorageCode::kEcSealOutcomeUnknown);
  }
}
Result<Void> receipt(const EcRmwPlan &plan,
                     size_t index,
                     const EcIntegrityDescriptor &descriptor,
                     const EcFragmentReceiptV2 &r) {
  const auto &p = plan.input();
  const auto &target = p.targets[index];
  if (r.version != kEcGrantVersionV2 || !serde::equals(r.identity, target.identity) || r.operationId != p.operationId ||
      r.engineUuid != target.endpoint.engineUuid || r.targetIncarnation != target.endpoint.targetIncarnation ||
      r.targetId != target.endpoint.targetId || r.vChainId.chainId != target.endpoint.chainId ||
      r.length != p.shardBytes || r.crc32c != descriptor.wholeCrc32c || r.integrityRoot != descriptor.root)
    return makeError(StatusCode::kDataCorruption, "RMW seal receipt differs from exact output");
  return Void{};
}
}  // namespace
CoTryTask<EcRmwSealedCandidate> EcRmwExecution::run(VerifiedEcRmwPlan authority,
                                                    std::string patch,
                                                    std::shared_ptr<EcRmwIo> io) {
  bool mutationCallEntered = false;
  try {
    if (authority.right() != EcRmwRight::Execute || !io) co_return makeError(StatusCode::kAuthenticationFail);
    const auto plan = authority.plan();
    const auto &p = plan->input();
    CO_RETURN_ON_ERROR(io->check());
    if (p.action == EcRmwAction::Repair)
      co_return makeError(StatusCode::kNotImplemented, "repair must execute its explicit repair strategy");
    if (patch.size() != p.patchLength) co_return makeError(StatusCode::kInvalidArg);
    auto patchHash = ec_rmw_detail::sha256(patch);
    CO_RETURN_ON_ERROR(patchHash);
    if (*patchHash != p.patchSha256) co_return makeError(StatusCode::kDataCorruption, "RMW input commitment differs");
    std::string logical(p.targetLogicalLength, '\0');
    if (p.sourceKind == EcRmwSourceKind::Data) {
      std::array<std::string, 10> bytes;
      std::vector<EcCodecShardView> selected;
      selected.reserve(10);
      Status lastError(StatusCode::kIOError);
      for (uint8_t source = 0; source < 12 && selected.size() < 10; ++source) {
        CO_RETURN_ON_ERROR(io->check());
        auto read = co_await io->readSource(source);
        if (!read) {
          lastError = std::move(read.error());
          continue;
        }
        const auto &expected = p.sources[source];
        auto actual = computeEcIntegrity(expected.identity, *read);
        if (!actual || *actual != expected.integrity) {
          lastError = Status(StatusCode::kDataCorruption);
          continue;
        }
        const size_t position = selected.size();
        bytes[position] = std::move(*read);
        selected.push_back({source, bytes[position]});
      }
      if (selected.size() != 10) co_return makeError(std::move(lastError));
      CO_RETURN_ON_ERROR(io->check());
      auto recovered = EcCodec::recoverMissingData(selected, p.sourceLogicalLength, p.shardBytes);
      CO_RETURN_ON_ERROR(recovered);
      // Ten consistent inputs determine a codeword. A missing data row must
      // also match its own pinned descriptor, including padding and any bytes
      // that this write or truncate will discard before encoding.
      std::array<std::string_view, 10> rows{};
      for (const auto &view : selected) {
        if (view.index < rows.size()) rows[view.index] = view.data;
      }
      for (size_t i = 0; i < rows.size(); ++i) {
        if (!rows[i].empty()) continue;  // Valid plans require a nonzero shard size.
        const auto &expected = p.sources[i];
        auto actual = computeEcIntegrity(expected.identity, (*recovered)[i]);
        CO_RETURN_ON_ERROR(actual);
        if (*actual != expected.integrity)
          co_return makeError(StatusCode::kDataCorruption, "RMW recovered data differs from pinned source");
        rows[i] = (*recovered)[i];
      }
      // Hash the entire old logical extent, including an overwritten or
      // truncated suffix. Both owners outlive these synchronous views.
      auto oldHash = hf3fs::meta::computeEcLogicalSha256(rows, p.sourceLogicalLength);
      CO_RETURN_ON_ERROR(oldHash);
      if (*oldHash != p.sourceLogicalSha256)
        co_return makeError(StatusCode::kDataCorruption, "RMW old logical SHA differs");
      const size_t retained = std::min(p.sourceLogicalLength, p.targetLogicalLength);
      const auto copyRange = [&](size_t begin, size_t end) {
        while (begin < end) {
          const auto offset = begin % p.shardBytes;
          const auto length = std::min(end - begin, p.shardBytes - offset);
          std::memcpy(logical.data() + begin, rows[begin / p.shardBytes].data() + offset, length);
          begin += length;
        }
      };
      // The gap between the old logical end and a later patch remains zero.
      copyRange(0, std::min<size_t>(retained, p.patchOffset));
      copyRange(size_t(p.patchOffset) + p.patchLength, retained);
    }
    CO_RETURN_ON_ERROR(io->check());
    if (!patch.empty()) std::memcpy(logical.data() + p.patchOffset, patch.data(), patch.size());
    EcRmwSealedCandidate result;
    result.commitment.planDigest = plan->digest();
    auto outputHash = ec_rmw_detail::sha256(logical);
    CO_RETURN_ON_ERROR(outputHash);
    result.commitment.logicalSha256 = *outputHash;
    auto encoded = EcCodec::encode(logical, p.shardBytes);
    CO_RETURN_ON_ERROR(encoded);
    for (size_t i = 0; i < 12; ++i) {
      auto descriptor = computeEcIntegrity(p.targets[i].identity, (*encoded)[i]);
      CO_RETURN_ON_ERROR(descriptor);
      result.commitment.descriptors[i] = *descriptor;
    }
    CO_RETURN_ON_ERROR(io->check());
    auto bound = co_await io->bindOutput(result.commitment);
    if (!bound) co_return makeError(std::move(bound.error()));
    CO_RETURN_ON_ERROR(io->check());
    for (uint8_t i = 0; i < 12; ++i) {
      CO_RETURN_ON_ERROR(io->check());
      mutationCallEntered = true;  // Includes a throwing task factory, not just its await.
      auto sealed = co_await io->writeTarget(i, result.commitment.descriptors[i], std::move((*encoded)[i]));
      if (!sealed) co_return makeError(std::move(sealed.error()));
      auto valid = receipt(*plan, i, result.commitment.descriptors[i], *sealed);
      if (!valid) co_return makeError(valid.error().convert(StorageCode::kEcSealOutcomeUnknown));
      result.receipts[i] = std::move(*sealed);
    }
    auto checked = io->check();
    if (!checked) co_return makeError(checked.error().convert(StorageCode::kEcSealOutcomeUnknown));
    co_return result;
  } catch (const std::bad_alloc &) {
    co_return makeError(mutationCallEntered ? mutationException(StatusCode::kNotEnoughMemory)
                                            : Status(StatusCode::kNotEnoughMemory));
  } catch (...) {
    co_return makeError(mutationCallEntered ? mutationException(StatusCode::kIOError) : Status(StatusCode::kIOError));
  }
}
}  // namespace hf3fs::storage
