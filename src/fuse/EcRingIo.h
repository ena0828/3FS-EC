#pragma once

#include <algorithm>
#include <array>
#include <cstring>
#include <fcntl.h>
#include <new>
#include <optional>
#include <span>
#include <sys/types.h>
#include <type_traits>

#include "EcFileMount.h"
#include "EcFuseRead.h"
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
  enum class Holes { ZeroFill, Stop };
  struct Item {
    uint64_t pos;
    std::span<uint8_t> out;
  };

  explicit EcRingReadBatch(bool mergeOverlaps = false, bool mergeBlockGaps = false, Holes holes = Holes::ZeroFill)
      : mergeOverlaps_(mergeOverlaps), mergeBlockGaps_(mergeBlockGaps), holes_(holes) {}

  // Production selection uses a fresh batch and stops at the first different
  // range or lookup boundary. Do not let a later SQE invalidate an otherwise
  // shareable prefix, or skip it to join nonconsecutive requests.
  template <class Lookup>
  void collectIdenticalPrefix(uint32_t shard, size_t limit, Lookup lookup) {
    collect(shard, limit, false, [&](size_t i) -> std::optional<Item> {
      auto item = lookup(i);
      if (item && count_ && (item->pos != start_ || item->out.size() != bytes())) return std::nullopt;
      return item;
    });
  }

  // Look only at a claimed same-file prefix. A missing entry is a hard
  // boundary. A later SQE may fill a temporary gap, e.g. pages 0, 2, 1.
  template <class Lookup>
  void collect(uint32_t shard, size_t limit, bool mergeCovered, Lookup lookup) {
    limit = std::min(limit, kMaxItems);
    while (count_ < limit) {
      auto item = lookup(count_);
      if (!item) return;
      if (append(item->pos, item->out, shard)) continue;
      if (mergeCovered && mergeOverlaps_ && count_ && shard == shard_)
        extendCovered(*item, limit, lookup);
      return;
    }
  }

  // Start with a fresh batch. Joining a prefix of the next group could
  // split one block read across two snapshots. Plan the full group with
  // its original limit, even when only one slot is left in this batch.
  template <class Lookup>
  void collectGroups(uint32_t shard, size_t limit, size_t available, bool mergeCovered, Lookup lookup) {
    limit = std::min(limit, kMaxItems);
    collect(shard, std::min(limit, available), mergeCovered, lookup);
    if (!mergeBlockGaps_ || !count_) return;
    size_t extra = 0;
    while (count_ < limit && count_ < available) {
      EcRingReadBatch next(mergeOverlaps_, true, holes_);
      next.collect(shard, std::min(limit, available - count_), mergeCovered,
                   [&](size_t i) { return lookup(count_ + i); });
      if (!next.count_ || next.count_ > limit - count_ || !join(next, extra)) break;
    }
  }

  bool append(uint64_t pos, std::span<uint8_t> out, uint32_t shard) {
    // Bound the total scatter work even when every request reads the same page.
    if (!shard || count_ == kMaxItems || !fits(pos, out, requested_)) return false;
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
  bool stopsAtHole() const { return holes_ == Holes::Stop; }

  // A shared result is valid only for identical requested ranges. A wider
  // range can fail on a block another SQE never reads, or include an EOF-only
  // SQE that should succeed without reading data. At the stripe origin it can
  // also require whole-stripe verification. Check the final group, including
  // backward extensions and filled gaps, without sampling mutable file size.
  bool shouldBatch() const {
    if (count_ < 2) return false;
    return std::all_of(outputs_.begin(), outputs_.begin() + count_, [&](const Item &item) {
      return item.pos == start_ && item.out.size() == bytes();
    });
  }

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
  bool join(const EcRingReadBatch &next, size_t &extra) {
    if (next.requested_ > kMaxBytes - requested_ || (!mergeOverlaps_ && next.start_ < end_)) return false;
    const auto start = std::min(start_, next.start_);
    const auto stop = std::max(end_, next.end_);
    const auto stripe = uint64_t(shard_) * 10;
    // Clipping at EOF must not switch a partial read to full verification.
    if (stop - start > kMaxBytes || start % stripe == 0 || start / stripe != (stop - 1) / stripe) return false;

    const auto left = std::min(end_, next.end_);
    const auto right = std::max(start_, next.start_);
    if (left < right) {
      // Even if EOF falls inside the gap, every added byte must be covered
      // by the integrity block containing the last byte of the left group.
      constexpr auto block = storage::kEcIntegrityBlockBytes;
      if (right - left > block - extra || (left - 1) / shard_ != (right - 1) / shard_ ||
          ((left - 1) % shard_) / block != ((right - 1) % shard_) / block)
        return false;
      extra += right - left;
    }
    std::copy_n(next.outputs_.begin(), next.count_, outputs_.begin() + count_);
    count_ += next.count_;
    requested_ += next.requested_;
    start_ = start;
    end_ = stop;
    hasGaps_ = hasGaps_ || next.hasGaps_ || left < right;
    return true;
  }

  static bool fits(uint64_t pos, std::span<uint8_t> out, size_t requested) {
    return out.data() && !out.empty() && out.size() <= kMaxBytes - requested && pos <= UINT64_MAX - out.size();
  }

  // Track the disjoint intervals of each prefix, leaving destinations in SQ
  // order. A prefix can lose and regain coverage, so remember the last one
  // with a single interval. Its span cannot exceed the total scatter bytes.
  template <class Lookup>
  void extendCovered(Item first, size_t limit, Lookup &lookup) {
    struct Interval {
      uint64_t start, end;
    };
    std::array<Interval, kMaxItems> parts;
    size_t used = 0;
    const auto insert = [&](Interval next) {
      size_t keep = 0;
      for (size_t k = 0; k < used; ++k) {
        const auto part = parts[k];
        if (part.end < next.start || next.end < part.start) {
          parts[keep++] = part;
        } else {
          next.start = std::min(next.start, part.start);
          next.end = std::max(next.end, part.end);
        }
      }
      parts[keep] = next;
      used = keep + 1;
    };
    if (hasGaps_) {
      for (size_t i = 0; i < count_; ++i) insert({outputs_[i].pos, outputs_[i].pos + outputs_[i].out.size()});
    } else {
      insert({start_, end_});
    }
    const uint64_t stripe = uint64_t(shard_) * 10;
    const auto base = start_ - start_ % stripe;
    auto bytes = requested_;
    const size_t start = count_;
    for (size_t i = start; i < limit; ++i) {
      const auto item = i == start ? std::optional<Item>(first) : lookup(i);
      if (!item || !fits(item->pos, item->out, bytes) || item->pos < base ||
          item->pos + item->out.size() - base > stripe)
        break;
      bytes += item->out.size();
      outputs_[i] = *item;
      insert({item->pos, item->pos + item->out.size()});
      if (used != 1) continue;
      count_ = i + 1;
      start_ = parts[0].start;
      end_ = parts[0].end;
      requested_ = bytes;
      hasGaps_ = false;
    }
  }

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
  Holes holes_;
  bool hasGaps_ = false;
};

// One ring read, possibly serving several SQEs, holds a single mount
// admission from open through close. A write keeps its original Try path.
// The queue owns no user buffer, SQE, or mount job while waiting.
class EcRingOperation {
 public:
  explicit EcRingOperation(EcFileMount &mount)
      : mount_(mount) {}
  EcRingOperation(const EcRingOperation &) = delete;
  CoTryTask<EcMountOpenResult> open(const meta::Inode &inode, const flat::UserInfo &user, int flags) {
    if (flags != O_RDONLY) co_return co_await mount_.open(inode, user, flags);
    CO_RETURN_ON_ERROR(validateEcMountOpenFlags(flags, false));
    auto object = ecReadObject(inode);
    CO_RETURN_ON_ERROR(object);
    auto held = co_await mount_.admitRingRead();
    CO_RETURN_ON_ERROR(held);
    slot_ = std::move(*held);
    co_return co_await mount_.postOpen(slot_, *object, user, flags);
  }
  CoTryTask<EcMountReadResult> read(EcMountHandle h, flat::UserInfo user, uint64_t off, uint64_t len, bool shorten) {
    return mount_.postRead(slot_, h, std::move(user), off, len, shorten, true);
  }
  CoTryTask<uint64_t> write(EcMountHandle h, flat::UserInfo user, uint64_t off, std::span<const uint8_t> bytes) {
    return mount_.write(h, std::move(user), off, bytes);
  }
  CoTryTask<Void> releaseRing(EcMountHandle h, flat::UserInfo user) {
    if (!slot_) return mount_.releaseRing(h, std::move(user));
    return mount_.postClose(std::move(slot_), h, std::move(user));
  }

 private:
  EcFileMount &mount_;
  std::shared_ptr<EcFileMount::Admission> slot_;
};

// The default independently opens each SQE. A read batch explicitly shares
// one open, snapshot and close. Both retain registered buffers through join.
template <class Mount, class ObserveLength, class ReportCloseFailure>
CoTask<ssize_t> runEcRingSqe(Mount &source,
                            const meta::Inode &inode,
                            const flat::UserInfo &user,
                            bool forRead,
                            uint64_t offset,
                            std::span<uint8_t> buffer,
                            bool forbidReadHoles,
                            ObserveLength observe,
                            ReportCloseFailure report,
                            const EcRingReadBatch *batch = nullptr) {
  if (batch && (!forRead || batch->stopsAtHole() != forbidReadHoles || batch->count() < 2 || batch->offset() != offset))
    co_return -ssize_t(StatusCode::kInvalidArg);
  std::conditional_t<std::is_same_v<Mount, EcFileMount>, EcRingOperation, Mount &> mount(source);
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
        // A single tree stripe has at most a data prefix followed by a
        // hole. Use the same verified prefix for scatter and every CQE.
        if (batch)
          batch->scatter(read->data.bytes().first(count));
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
