#pragma once

#include <cstring>
#include <fcntl.h>
#include <new>
#include <optional>
#include <span>
#include <sys/types.h>

#include "EcFileMount.h"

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

// The ring job retains the registered buffer and inode through this await.
// Opening each SQE independently preserves its ACL check and snapshot boundary.
template <class Mount, class ObserveLength, class ReportCloseFailure>
CoTask<ssize_t> runEcRingSqe(Mount &mount,
                            const meta::Inode &inode,
                            const flat::UserInfo &user,
                            bool forRead,
                            uint64_t offset,
                            std::span<uint8_t> buffer,
                            bool forbidReadHoles,
                            ObserveLength observe,
                            ReportCloseFailure report) {
  auto opened = co_await mount.open(inode, user, forRead ? O_RDONLY : O_WRONLY);
  if (!opened) co_return -ssize_t(opened.error().code());
  ssize_t result;
  std::optional<uint64_t> observedLength;
  try {
    if (forRead) {
      auto read = co_await mount.read(opened->handle, user, offset, buffer.size(), false);
      if (!read) {
        result = -ssize_t(read.error().code());
      } else if (read->data.size() > buffer.size() ||
                 (read->contiguousDataBytes && *read->contiguousDataBytes > read->data.size())) {
        result = -ssize_t(StatusCode::kDataCorruption);
      } else if (forbidReadHoles && !read->contiguousDataBytes) {
        result = -ssize_t(ClientAgentCode::kHoleInIoOutcome);
      } else {
        const auto count = forbidReadHoles ? *read->contiguousDataBytes : read->data.size();
        if (count) std::memcpy(buffer.data(), read->data.bytes().data(), count);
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
