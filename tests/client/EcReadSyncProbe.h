#pragma once

#include <cstddef>
#include <filesystem>
#include <functional>
#include <sys/types.h>

namespace hf3fs::client::ec {
// Observe successful directory fsyncs on any test_client thread.
// Callbacks receive the one-based count. Nested callbacks are suppressed.
// A second probe is invalid while the first is alive. Destruction waits for
// the callback, so the callback must not destroy its own probe.
class EcReadSyncProbe {
 public:
  EcReadSyncProbe(const std::filesystem::path &directory, std::function<void(size_t)> callback = {}) noexcept;
  ~EcReadSyncProbe();
  EcReadSyncProbe(const EcReadSyncProbe &) = delete;
  EcReadSyncProbe &operator=(const EcReadSyncProbe &) = delete;

  size_t count() const noexcept;
  bool valid() const noexcept;

 private:
  friend void observeReadSync(int fd) noexcept;
  dev_t device_{};
  ino_t inode_{};
  std::function<void(size_t)> callback_;
  size_t count_ = 0;
  bool valid_ = false;
  bool inCallback_ = false;
};
}  // namespace hf3fs::client::ec
