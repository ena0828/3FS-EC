#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

#include "fbs/storage/EcIntegrity.h"

namespace hf3fs::client::ec::detail {

// Call after validating L <= 10*S and the common shard geometry. In column b,
// data row i starts at i*S + b*B. Even one user byte makes the row unknown.
// A missing logical length must never be treated as proof of all-zero data.
inline size_t ecRequiredDataRows(uint64_t logicalLength, uint32_t shardBytes, uint32_t block) {
  if (!logicalLength || !shardBytes || logicalLength > uint64_t(shardBytes) * 10) return 10;
  const uint64_t offset = uint64_t(block) * storage::kEcIntegrityBlockBytes;
  return logicalLength <= offset ? 0 : 1 + (logicalLength - offset - 1) / shardBytes;
}

inline std::string_view ecZeroBlock(size_t length) {
  static constexpr std::array<char, storage::kEcIntegrityBlockBytes> zeros{};
  return std::string_view(zeros.data(), zeros.size()).substr(0, length);
}

// A known equation is not a storage receipt. Check the content commitment
// under the original identity before admitting it to the decoder.
inline Result<std::string_view> ecVerifiedPadding(const storage::EcFragmentIdentity &identity,
                                                  const storage::EcIntegrityDescriptor &integrity,
                                                  uint32_t block) {
  if (identity.shard >= 10 || block >= integrity.blockCount || block >= integrity.blocks.size())
    return makeError(StatusCode::kInvalidArg, "invalid EC padding location");
  auto zeros = ecZeroBlock(integrity.blocks[block].validLength);
  RETURN_ON_ERROR(storage::verifyEcIntegrityBlock(identity, integrity, block, zeros));
  return zeros;
}
}  // namespace hf3fs::client::ec::detail
