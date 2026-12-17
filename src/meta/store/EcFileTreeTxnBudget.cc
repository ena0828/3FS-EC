#include "EcFileTreeTxnBudget.h"

#include <algorithm>
#include <fmt/format.h>
#include <functional>
#include <limits>
#include <map>
#include <optional>
#include <string>

namespace hf3fs::meta::server {
namespace {
auto budgetError(const EcFileTreeTxnBudget &budget,
                 const Status &error,
                 std::string_view operation,
                 std::string_view phase,
                 std::string_view key,
                 std::optional<size_t> valueBytes) {
  using Profile = EcFileTreeTxnBudget::Profile;
  std::string_view profile = "unknown";
  switch (budget.profile()) {
    case Profile::W0:
      profile = "W0";
      break;
    case Profile::Range:
      profile = "Range";
      break;
    case Profile::Gc:
      profile = "Gc";
      break;
    case Profile::Repair:
      profile = "Repair";
      break;
    case Profile::Rmw:
      profile = "Rmw";
      break;
  }
  // Prefix bytes identify the record family without logging key IDs or values.
  constexpr char hex[] = "0123456789abcdef";
  std::string prefix;
  for (size_t i = 0; i < key.size() && i < 4; ++i) {
    const auto byte = static_cast<unsigned char>(key[i]);
    prefix.push_back(hex[byte >> 4]);
    prefix.push_back(hex[byte & 15]);
  }
  const auto &limits = budget.limits();
  const auto &usage = budget.usage();
  return makeError(
      error.code(),
      fmt::format("EC tree budget rejected: operation={} phase={} profile={} limits_bytes={} limits_ops={} "
                  "used_read={} used_mutation={} used_conflict={} used_ops={} key_prefix_hex={} "
                  "key_bytes={} value_bytes={} cause={}",
                  operation,
                  phase,
                  profile,
                  limits.bytes,
                  limits.keyOperations,
                  usage.readBytes,
                  usage.mutationBytes,
                  usage.conflictBytes,
                  usage.keyOperations,
                  prefix,
                  key.size(),
                  valueBytes ? std::to_string(*valueBytes) : "unknown",
                  error.message()));
}
}  // namespace
// Repeated catalog checks within one serial, read-only query see the same
// committed version. Keep the first ordinary (conflicting) read, including
// absence. Neither a different transaction nor a retry can reuse the value.
struct EcFileTreeTxnBudget::ProgressReads {
  std::map<String, std::optional<String>, std::less<>> rows;
  size_t bytesLeft = 128u << 10;
  void remember(std::string_view key, const std::optional<String> &value) {
    const auto bytes = value ? value->size() : 0;
    if (rows.size() >= 24 || key.size() > bytesLeft || bytes > bytesLeft - key.size()) return;
    if (rows.emplace(key, value).second) bytesLeft -= key.size() + bytes;
  }
};
void EcFileTreeTxnBudget::reuseProgressReads() {
  if (!poisoned_ && !usage_.keyOperations && attempt_ == 1 && commitOutcome_ == CommitOutcome::NotCalled &&
      (profile_ == Profile::Rmw || profile_ == Profile::Repair))
    progressReads_ = std::make_unique<ProgressReads>();
}

EcFileTreeTxnBudget::EcFileTreeTxnBudget(kv::IReadWriteTransaction &inner)
    : EcFileTreeTxnBudget(inner, Limits{}) {}
EcFileTreeTxnBudget::EcFileTreeTxnBudget(kv::IReadWriteTransaction &inner, Limits limits)
    : inner_(inner),
      limits_(limits) {
  poisoned_ = !validLimits();
}
EcFileTreeTxnBudget::EcFileTreeTxnBudget(kv::IReadWriteTransaction &inner, Profile profile,
                                         SourceAccountReads sourceAccountReads)
    : inner_(inner),
      limits_(profileLimits(profile)),
      profile_(profile),
      sourceAccountReads_(sourceAccountReads) {
  poisoned_ = !validLimits();
}
EcFileTreeTxnBudget::~EcFileTreeTxnBudget() { observe(ObservationPoint::Destroy); }
void EcFileTreeTxnBudget::observe(ObservationPoint point) noexcept {
  // inner_ already must outlive this borrowed wrapper. Publication's private
  // validation is gone before the outer wrapper is destroyed; never invoke an
  // observer from charge(), reads, writes or commit's critical body.
  if (auto *observer = dynamic_cast<SnapshotObserver *>(&inner_))
    observer->observeEcTreeBudget(
        Snapshot{profile_, limits_, usage_, attempt_, poisoned_, commitOutcome_, commitError_, point});
}
EcFileTreeTxnBudget::Limits EcFileTreeTxnBudget::profileLimits(Profile profile) noexcept {
  switch (profile) {
    case Profile::W0:
      return {};
    case Profile::Range:
    case Profile::Gc:
    case Profile::Repair:
    case Profile::Rmw:
      return {2u << 20, 8192};
  }
  return {0, 0};
}
bool EcFileTreeTxnBudget::validLimits() const noexcept {
  const auto maximum = profileLimits(profile_);
  return limits_.bytes && limits_.bytes <= maximum.bytes && limits_.keyOperations &&
         limits_.keyOperations <= maximum.keyOperations;
}
Status EcFileTreeTxnBudget::unavailable() {
  poisoned_ = true;
  return Status(StatusCode::kInvalidArg);
}
Result<Void> EcFileTreeTxnBudget::charge(size_t operations, size_t read, size_t mutation, size_t conflict) {
  if (poisoned_) return makeError(StatusCode::kInvalidArg, "EC tree transaction is poisoned");
  const size_t left = limits_.bytes - usage_.totalBytes();
  if (operations > limits_.keyOperations - usage_.keyOperations ||
      read > left || mutation > left - read || conflict > left - read - mutation) {
    exceededBudget_ = true;
    return makeError(unavailable());
  }
  usage_.keyOperations += operations;
  usage_.readBytes += read;
  usage_.mutationBytes += mutation;
  usage_.conflictBytes += conflict;
  return Void{};
}
void EcFileTreeTxnBudget::setReadVersion(int64_t version) {
  progressReads_.reset();
  if (!poisoned_) inner_.setReadVersion(version);
}
CoTryTask<std::optional<String>> EcFileTreeTxnBudget::snapshotGet(std::string_view) {
  co_return makeError(unavailable());
}
CoTryTask<std::optional<String>> EcFileTreeTxnBudget::get(std::string_view key) {
  auto keyCharge = charge(1, key.size(), 0, key.size());
  if (!keyCharge) co_return budgetError(*this, keyCharge.error(), "get", "key", key, std::nullopt);
  if (progressReads_) {
    auto hit = progressReads_->rows.find(key);
    if (hit != progressReads_->rows.end()) {
      const auto &value = hit->second;
      if (value) {
        auto charged = charge(0, value->size(), 0, 0);
        if (!charged) co_return budgetError(*this, charged.error(), "get", "value", key, value->size());
      }
      co_return value;
    }
  }
  auto result = co_await inner_.get(key);
  if (!result) {
    poisoned_ = true;
    co_return makeError(std::move(result.error()));
  }
  if (*result) {
    auto valueCharge = charge(0, (**result).size(), 0, 0);
    if (!valueCharge) co_return budgetError(*this, valueCharge.error(), "get", "value", key, (**result).size());
  }
  if (progressReads_) progressReads_->remember(key, *result);
  co_return std::move(*result);
}
CoTryTask<kv::IReadOnlyTransaction::GetRangeResult> EcFileTreeTxnBudget::snapshotGetRange(const KeySelector &,
                                                                                          const KeySelector &,
                                                                                          int32_t) {
  co_return makeError(unavailable());
}
CoTryTask<EcFileTreeTxnBudget::AllocationValues> EcFileTreeTxnBudget::prefetchAllocations(
    const AllocationKeys &keys) {
  AllocationValues values;
  if (std::adjacent_find(keys.begin(), keys.end(), std::greater_equal<>()) != keys.end()) co_return values;
  // A repaired generation can contain earlier allocations between these keys.
  // Bound the probe, charge even unrelated rows, and leave unreturned slots to get().
  CO_RETURN_ON_ERROR(charge(1, keys.front().size(), 0, 0));
  CO_RETURN_ON_ERROR(charge(1, keys.back().size(), 0, 0));
  auto rows = co_await inner_.snapshotGetRange({keys.front(), true}, {keys.back(), true}, 2 * keys.size());
  if (!rows) {
    poisoned_ = true;
    co_return makeError(std::move(rows.error()));
  }
  for (auto &row : rows->kvs) {
    CO_RETURN_ON_ERROR(charge(1, row.key.size(), 0, 0));
    CO_RETURN_ON_ERROR(charge(0, row.value.size(), 0, 0));
    const auto found = std::lower_bound(keys.begin(), keys.end(), row.key);
    if (found == keys.end() || *found != row.key) continue;
    CO_RETURN_ON_ERROR(co_await addReadConflict(*found));
    values[found - keys.begin()] = std::move(row.value);
  }
  co_return values;
}
CoTryTask<kv::IReadOnlyTransaction::GetRangeResult> EcFileTreeTxnBudget::getRange(const KeySelector &begin,
                                                                                  const KeySelector &end,
                                                                                  int32_t limit) {
  if (limit <= 0 || size_t(limit) > limits_.keyOperations) co_return makeError(unavailable());
  CO_RETURN_ON_ERROR(charge(1, begin.key.size(), 0, begin.key.size()));
  CO_RETURN_ON_ERROR(charge(1, end.key.size(), 0, end.key.size()));
  auto result = co_await inner_.getRange(begin, end, limit);
  if (!result) {
    poisoned_ = true;
    co_return makeError(std::move(result.error()));
  }
  for (const auto &entry : result->kvs) {
    CO_RETURN_ON_ERROR(charge(1, entry.key.size(), 0, entry.key.size()));
    CO_RETURN_ON_ERROR(charge(0, entry.value.size(), 0, 0));
  }
  co_return std::move(*result);
}
CoTryTask<void> EcFileTreeTxnBudget::cancel() {
  progressReads_.reset();
  poisoned_ = true;
  co_return co_await inner_.cancel();
}
void EcFileTreeTxnBudget::reset() {
  progressReads_.reset();
  observe(ObservationPoint::BeforeReset);
  inner_.reset();
  usage_ = {};
  exceededBudget_ = false;
  commitOutcome_ = CommitOutcome::NotCalled;
  commitError_ = StatusCode::kOK;
  ++attempt_;
  poisoned_ = !attempt_ || !validLimits();
}
CoTryTask<void> EcFileTreeTxnBudget::addReadConflict(std::string_view key) {
  CO_RETURN_ON_ERROR(charge(1, 0, 0, key.size()));
  auto result = co_await inner_.addReadConflict(key);
  if (!result) poisoned_ = true;
  co_return result;
}
CoTryTask<void> EcFileTreeTxnBudget::addReadConflictRange(std::string_view begin, std::string_view end) {
  CO_RETURN_ON_ERROR(charge(1, 0, 0, begin.size()));
  CO_RETURN_ON_ERROR(charge(1, 0, 0, end.size()));
  auto result = co_await inner_.addReadConflictRange(begin, end);
  if (!result) poisoned_ = true;
  co_return result;
}
CoTryTask<void> EcFileTreeTxnBudget::set(std::string_view key, std::string_view value) {
  progressReads_.reset();
  auto keyCharge = charge(1, 0, key.size(), key.size());
  if (!keyCharge) co_return budgetError(*this, keyCharge.error(), "set", "key", key, value.size());
  auto valueCharge = charge(0, 0, value.size(), 0);
  if (!valueCharge) co_return budgetError(*this, valueCharge.error(), "set", "value", key, value.size());
  auto result = co_await inner_.set(key, value);
  if (!result) poisoned_ = true;
  co_return result;
}
CoTryTask<void> EcFileTreeTxnBudget::clear(std::string_view key) {
  progressReads_.reset();
  CO_RETURN_ON_ERROR(charge(1, 0, key.size(), key.size()));
  auto result = co_await inner_.clear(key);
  if (!result) poisoned_ = true;
  co_return result;
}
CoTryTask<void> EcFileTreeTxnBudget::setVersionstampedKey(std::string_view, uint32_t, std::string_view) {
  co_return makeError(unavailable());
}
CoTryTask<void> EcFileTreeTxnBudget::setVersionstampedValue(std::string_view, std::string_view, uint32_t) {
  co_return makeError(unavailable());
}
CoTryTask<void> EcFileTreeTxnBudget::commit() {
  progressReads_.reset();
  auto admitted = charge(0, 0, 0, 0);
  if (!admitted) {
    commitOutcome_ = CommitOutcome::Rejected;
    commitError_ = admitted.error().code();
    co_return makeError(std::move(admitted.error()));
  }
  // An exception or cancellation after dispatch cannot be reported as success.
  commitOutcome_ = CommitOutcome::Unconfirmed;
  commitError_ = StatusCode::kOK;
  auto result = co_await inner_.commit();
  commitOutcome_ = result ? CommitOutcome::Succeeded : CommitOutcome::Failed;
  if (!result) {
    poisoned_ = true;
    commitError_ = result.error().code();
  }
  co_return result;
}
int64_t EcFileTreeTxnBudget::getCommittedVersion() { return inner_.getCommittedVersion(); }
}  // namespace hf3fs::meta::server
