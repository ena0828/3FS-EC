#pragma once

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <folly/experimental/coro/Baton.h>
#include <mutex>
#include <string_view>
#include <utility>

#include "common/kv/ITransaction.h"
#include "fbs/meta/EcFileTruncate.h"
#include "meta/store/detail/EcFileTreeKeys.h"

namespace hf3fs::meta::server::detail {
// One use per fixture. Only the two final transactions setting this file's
// root can pause. All earlier RPCs, reads, mutations and commit results pass
// through the actual storage and metadata implementations.
class EcRootCommitOrder {
 public:
  static constexpr size_t kWrite = 0, kRepair = 1, kNone = 2;
  struct Candidate {
    bool readObject = false, readRoot = false, wroteObject = false, wroteRoot = false;
    size_t root = kNone, edit = kNone;
    uint64_t revision = 0;
  };
  struct Outcome {
    uint64_t rawId = 0, revision = 0;
    uint32_t families = 0;
    bool matched = false, finished = false;
    status_code_t status = StorageClientCode::kNotInitialized;
  };

  void arm(const EcTreeRoot &old,
           std::array<Uuid, 2> operations,
           std::array<Uuid, 2> roots,
           const EcFileTruncateIntent *cut = nullptr) {
    old_ = old;
    operations_ = operations;
    for (size_t i = 0; i < 2; ++i) {
      next_[i] = old;
      next_[i].root = roots[i];
      ++next_[i].sequence;
    }
    if (cut) {
      truncate_ = cut->operation;
      next_[0].visibleLength = cut->length;
    }
    armed_.store(true);
  }

  void get(Candidate &c, std::string_view key) const {
    if (!armed_.load() || c.wroteRoot) return;
    if (matches(key, kv::KeyPrefix::EcTreeRoot)) c.readRoot = true;
    if (!c.wroteObject && matches(key, kv::KeyPrefix::EcObject)) c.readObject = true;
  }
  void set(Candidate &c, std::string_view key, std::string_view value) const {
    if (!armed_.load()) return;
    if (matches(key, kv::KeyPrefix::EcObject)) c.wroteObject = true;
    if (matches(key, kv::KeyPrefix::EcTreeRoot)) {
      c.wroteRoot = true;
      c.root = kNone;
      for (size_t i = 0; i < 2; ++i)
        if (std::string_view(serde::serialize(next_[i])) == value) c.root = i;
    }
    if (!truncate_.is_nil()) {
      // A cut stores its publication in the truncate record, not an edit.
      if (!key.starts_with(kv::toStr(kv::KeyPrefix::EcFileTruncate)) ||
          key != ec_tree_detail::idKey(kv::KeyPrefix::EcFileTruncate, old_.object, truncate_))
        return;
      c.edit = kNone;
      auto cut = ec_tree_detail::decodeTreeRecord<EcFileTruncateRecord>(value);
      if (!cut || cut->state != EcFileTruncateState::Published || cut->intent.operation != truncate_ ||
          cut->intent.child != operations_[0] || cut->intent.length != next_[0].visibleLength ||
          !ec_tree_detail::same(cut->fencedRoot, old_) || !cut->publishedRoot ||
          !ec_tree_detail::same(*cut->publishedRoot, next_[0]) || !cut->tail ||
          cut->tail->state != EcFileChildState::Published)
        return;
      c.edit = 0;
      c.revision = cut->tail->targetRevision;
      return;
    }
    if (!key.starts_with(kv::toStr(kv::KeyPrefix::EcTreeEdit))) return;
    c.edit = kNone;
    auto edit = ec_tree_detail::decodeTreeRecord<EcTreeEditResult>(value);
    if (!edit) return;
    const auto &intent = edit->intent;
    if (intent.object != old_.object || intent.expectedRoot != old_.root || intent.expectedSequence != old_.sequence ||
        intent.expectedEpoch != old_.epoch || intent.stripe != 0 || intent.replacement.kind != EcTreeSlotKind::Data)
      return;
    for (size_t i = 0; i < 2; ++i) {
      if (intent.operation != operations_[i] || intent.nodeIds.back() != next_[i].root ||
          key != ec_tree_detail::idKey(kv::KeyPrefix::EcTreeEdit, old_.object, operations_[i]) ||
          !ec_tree_detail::same(edit->root, next_[i]))
        continue;
      c.edit = i;
      c.revision = intent.replacement.revision;
    }
  }

  size_t arrive(const Candidate &c, uint64_t rawId, uint32_t families) {
    if (!c.wroteRoot || !armed_.load()) return kNone;
    std::lock_guard lock(mutex_);
    const size_t i = entries_++;
    if (i >= 2) return kNone;
    outcomes_[i] = {rawId, c.revision, families,
                    c.readRoot && c.readObject && c.wroteObject && c.root == i && c.edit == i};
    changed_.notify_all();
    return i;
  }
  void finish(size_t i, status_code_t status) {
    std::lock_guard lock(mutex_);
    outcomes_[i].status = status;
    outcomes_[i].finished = true;
    changed_.notify_all();
  }
  bool wait(size_t i, bool finished = false) {
    std::unique_lock lock(mutex_);
    return changed_.wait_for(lock, std::chrono::seconds(4), [&] {
      return finished ? outcomes_[i].finished : entries_ > i;
    });
  }
  void stop() {
    armed_.store(false);
    for (auto &gate : release)
      if (!gate.ready()) gate.post();
  }
  auto results() {
    std::lock_guard lock(mutex_);
    return std::make_pair(entries_, outcomes_);
  }
  std::array<folly::coro::Baton, 2> release;

 private:
  bool matches(std::string_view key, kv::KeyPrefix prefix) const {
    auto tag = kv::toStr(prefix);
    return key.starts_with(tag) && key.substr(tag.size()) == old_.object.incarnation.asStringView();
  }
  std::atomic<bool> armed_{false};
  EcTreeRoot old_;
  std::array<Uuid, 2> operations_{};
  std::array<EcTreeRoot, 2> next_{};
  Uuid truncate_ = Uuid::zero();
  std::mutex mutex_;
  std::condition_variable changed_;
  size_t entries_ = 0;
  std::array<Outcome, 2> outcomes_{};
};
}  // namespace hf3fs::meta::server::detail
