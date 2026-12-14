#pragma once

#include <algorithm>
#include <array>
#include <cstring>
#include <fcntl.h>
#include <new>
#include <optional>
#include <span>
#include <sys/types.h>

#include "EcFileMount.h"
#include "fbs/storage/EcIntegrity.h"

namespace hf3fs::fuse {
inline ssize_t ecRingExceptionResult() noexcept {
  try {
    throw;
  } catch (const StatusException &e) {
    return -ssize_t(e.get().code() ? e.get().code() : StatusCode::kIOError);
  } catch (const std::bad_alloc &) {
    return -ssize_t(StatusCode::kNotEnoughMemory);
  } catch (const OperationCancelled &) {
    return -ssize_t(StorageClientCode::kRequestCanceled);
  } catch (...) {
    return -ssize_t(StatusCode::kIOError);
  }
}

// A group is formed from already claimed reads on the same inode, user and
// job. It lives in the ring coroutine. The mount never borrows user memory.
class EcRingReadBatch {
 public:
  static constexpr size_t kMaxItems = 16;
  static constexpr size_t kMaxBytes = 1u << 20;

  explicit EcRingReadBatch(bool mergeOverlaps = false, bool mergeBlockGaps = false)
      : mergeOverlaps_(mergeOverlaps), mergeBlockGaps_(mergeBlockGaps) {}

  bool append(uint64_t pos, std::span<uint8_t> out, uint32_t shard) {
    // Bound the total scatter work even when every request reads the same page.
    if (!shard || !out.data() || out.empty() || count_ == kMaxItems || out.size() > kMaxBytes - requested_ ||
        pos > UINT64_MAX - out.size())
      return false;
    const uint64_t end = pos + out.size();
    if (count_ && (shard != shard_ || (!mergeOverlaps_ && pos < end_))) return false;
    const uint64_t stripe = uint64_t(shard) * 10;
    const auto start = count_ ? std::min(start_, pos) : pos;
    const auto stop = std::max(end_, end);
    if (start / stripe != (stop - 1) / stripe || stop - start > kMaxBytes) return false;

    // Once we bridge a gap, keep the entire batch in one integrity block,
    // even if a later SQE fills the gap. Block numbering restarts per shard.
    // A range starting at the stripe origin may cover all logical data after
    // clipping, switching the pinned reader to full-stripe verification.
    const bool gaps = hasGaps_ || (count_ && (end < start_ || pos > end_));
    if (gaps) {
      constexpr auto block = storage::kEcIntegrityBlockBytes;
      if (!mergeBlockGaps_ || start % stripe == 0 || start / shard != (stop - 1) / shard ||
          (start % shard) / block != ((stop - 1) % shard) / block)
        return false;
    }
    hasGaps_ = gaps;
    start_ = start;
    end_ = stop;
    shard_ = shard;
    outputs_[count_++] = {pos, out};
    requested_ += out.size();
    return true;
  }

  size_t count() const { return count_; }
  size_t bytes() const { return end_ - start_; }
  uint64_t offset() const { return start_; }
  uint32_t shardBytes() const { return shard_; }

  // The whole range has passed verification before the first copy. Scatter
  // in SQ order even if destinations overlap. Short reads leave tails intact.
  void scatter(std::span<const uint8_t> data) const {
    for (size_t i = 0; i < count_; ++i) {
      const auto &item = outputs_[i];
      const auto n = delivered(item, data.size());
      if (n) std::memcpy(item.out.data(), data.data() + (item.pos - start_), n);
    }
  }

  void complete(ssize_t result, std::span<ssize_t> results) const {
    for (size_t i = 0; i < count_; ++i) {
      results[i] = result < 0 ? result : static_cast<ssize_t>(delivered(outputs_[i], result));
    }
  }

 private:
  struct Item {
    uint64_t pos;
    std::span<uint8_t> out;
  };
  // Each completion is the intersection with the verified prefix. A request
  // ending past EOF must not consume bytes belonging to a later SQE.
  size_t delivered(const Item &item, size_t verified) const {
    const size_t from = item.pos - start_;
    return verified > from ? std::min(verified - from, item.out.size()) : 0;
  }

  std::array<Item, kMaxItems> outputs_{};
  size_t count_ = 0;
  size_t requested_ = 0;
  uint64_t start_ = 0, end_ = 0;
  uint32_t shard_ = 0;
  bool mergeOverlaps_;
  bool mergeBlockGaps_;
  bool hasGaps_ = false;
};

// The default independently opens each SQE. A read batch explicitly shares
// one open, snapshot and close. Both retain registered buffers through join.
template <class Mount, class ObserveLength, class ReportCloseFailure>
CoTask<ssize_t> runEcRingSqe(Mount &mount,
                            const meta::Inode &inode,
                            const flat::UserInfo &user,
                            bool forRead,
                            uint64_t offset,
                            std::span<uint8_t> buffer,
                            bool forbidReadHoles,
                            ObserveLength observe,
                            ReportCloseFailure report,
                            const EcRingReadBatch *batch = nullptr) {
  if (batch && (!forRead || forbidReadHoles || batch->count() < 2 || batch->offset() != offset))
    co_return -ssize_t(StatusCode::kInvalidArg);
  auto opened = co_await mount.open(inode, user, forRead ? O_RDONLY : O_WRONLY);
  if (!opened) co_return -ssize_t(opened.error().code());
  ssize_t result;
  std::optional<uint64_t> observedLength;
  try {
    if (batch && opened->handle.shardBytes != batch->shardBytes()) {
      result = -ssize_t(StatusCode::kTokenMismatch);
    } else if (forRead) {
      const auto requested = batch ? batch->bytes() : buffer.size();
      auto read = co_await mount.read(opened->handle, user, offset, requested, false);
      if (!read) {
        result = -ssize_t(read.error().code());
      } else if (read->data.size() > requested ||
                 (batch && read->data.size() != std::min<uint64_t>(requested, read->length > offset ? read->length - offset : 0)) ||
                 (read->contiguousDataBytes && *read->contiguousDataBytes > read->data.size())) {
        result = -ssize_t(StatusCode::kDataCorruption);
      } else if (forbidReadHoles && !read->contiguousDataBytes) {
        result = -ssize_t(ClientAgentCode::kHoleInIoOutcome);
      } else {
        const auto count = forbidReadHoles ? *read->contiguousDataBytes : read->data.size();
        if (batch)
          batch->scatter(read->data.bytes());
        else if (count)
          std::memcpy(buffer.data(), read->data.bytes().data(), count);
        observedLength = read->length;
        result = ssize_t(count);
      }
      // The payload holds a mount admission lease; destroy it before release.
    } else {
      auto written = co_await mount.write(opened->handle, user, offset, buffer);
      result = written ? ssize_t(*written) : -ssize_t(written.error().code());
    }
  } catch (...) {
    result = ecRingExceptionResult();
  }

  if (result >= 0) {
    try {
      observe(observedLength);
    } catch (...) {
      report();
    }
  }
  // Success and data errors alike close the same opened session. Closing is
  // separate from delivery: report cleanup debt even when the CQE is positive.
  try {
    auto closed = co_await folly::coro::co_withCancellation(CancellationToken{}, mount.releaseRing(opened->handle, user));
    if (!closed) report();
  } catch (...) {
    report();
  }
  co_return result;
}
}  // namespace hf3fs::fuse
