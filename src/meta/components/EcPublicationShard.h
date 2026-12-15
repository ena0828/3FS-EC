#pragma once

#include <string>

#include "fbs/storage/EcStageValidationV2.h"

namespace hf3fs::meta::server {

// A read attempt borrows one pinned descriptor and its row. The caller keeps
// the row across a Busy retry and creates views only after finish succeeds.
class EcPublicationShard {
 public:
  EcPublicationShard(const storage::EcFragmentIdentity &identity,
                     const storage::EcIntegrityDescriptor &descriptor,
                     std::string &bytes)
      : identity_(identity), descriptor_(descriptor), bytes_(bytes) {
    if (descriptor_.blockCount > 1 && descriptor_.wholeLength <= storage::kEcFragmentRpcMaxBytes)
      bytes_.reserve(descriptor_.wholeLength);
  }

  Result<Void> append(const storage::EcReadBlockV2Req &request, storage::EcReadBlockResultV2 &&result) {
    RETURN_ON_ERROR(storage::validateEcReadBlockV2(result, request));
    if (descriptor_.blockCount != 1) {
      bytes_.append(result.payload.data);
      return Void{};
    }
    // The checked block covers the entire shard. Its canonical descriptor
    // binds length, block CRC, SHA and root, but the root can commit to a
    // different whole CRC. Check that last equality before taking ownership.
    if (!bytes_.empty() || !serde::equals(identity_, request.request.identity) ||
        descriptor_ != request.request.integrity || descriptor_.wholeCrc32c != descriptor_.blocks[0].crc32c)
      return makeError(StatusCode::kDataCorruption, "single-block publication differs from fixed descriptor");
    bytes_.swap(result.payload.data);
    adopted_ = true;
    return Void{};
  }

  Result<Void> finish() const {
    if (descriptor_.blockCount == 1) {
      if (!adopted_ || bytes_.size() != descriptor_.wholeLength) return makeError(StatusCode::kDataCorruption);
      return Void{};
    }
    // Recheck the actual concatenation, including any prefix from a prior attempt.
    CHECK_RESULT(actual, storage::computeEcIntegrity(identity_, bytes_));
    if (actual != descriptor_)
      return makeError(StatusCode::kDataCorruption, "V2 stored bytes differ from fixed descriptor");
    return Void{};
  }

 private:
  const storage::EcFragmentIdentity &identity_;
  const storage::EcIntegrityDescriptor &descriptor_;
  std::string &bytes_;
  bool adopted_ = false;
};

}  // namespace hf3fs::meta::server
