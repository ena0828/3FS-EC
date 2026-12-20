#pragma once

#include <boost/multi_index/mem_fun.hpp>
#include <boost/multi_index/member.hpp>
#include <boost/multi_index/ordered_index.hpp>
#include <boost/multi_index_container.hpp>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>

#include "fbs/storage/EcHelperClock.h"

namespace hf3fs::storage {

// Only authenticated proposals enter this table. A ticket bounds admission on
// this running helper; callers must separately validate every data capability.
class EcHelperClockSamples {
 public:
  using Clock = std::function<std::optional<uint64_t>()>;
  static constexpr size_t kCapacity = 1024;
  static constexpr uint64_t kRateErrorPpm = 1000;
  // Fixed-size H claims plus their opaque MAC. The bounded table retains at
  // most 512 KiB of authority bytes, separately from its container overhead.
  static constexpr size_t kMaximumAuthorityBytes = 512;

  explicit EcHelperClockSamples(Clock clock = ecHelperBootMicros, size_t capacity = kCapacity)
      : clock_(std::move(clock)), capacity_(std::min(capacity, kCapacity)) {}

  Result<EcHelperClockConfirmation> prepare(const EcHelperClockBinding &binding);
  // The caller authenticates H before either call. V3 tickets bind its complete
  // binary encoding, including the MAC; legacy callers retain the old behavior.
  Result<EcHelperClockConfirmation> prepare(const EcHelperClockBinding &, const EcHelperCapability &);
  // The returned absolute CLOCK_BOOTTIME deadline is meaningful only in this
  // runtime. It must be checked again after waits and before forwarding.
  Result<uint64_t> consume(const EcHelperClockBinding &expected, const Uuid &ticket);
  Result<uint64_t> consume(const EcHelperClockBinding &, const Uuid &, const EcHelperCapability &);

 private:
  struct Sample {
    EcHelperClockConfirmation confirmation;
    uint64_t deadline;
    // Never serialize or log this internal bearer representation.
    std::string authority;

    const Uuid &ticket() const { return confirmation.ticket; }
    const Uuid &nonce() const { return confirmation.binding.nonce; }
  };
  struct ByNonce {};
  struct ByExpiry {};
  using Table = boost::multi_index_container<Sample, boost::multi_index::indexed_by<
      boost::multi_index::ordered_unique<boost::multi_index::const_mem_fun<Sample, const Uuid &, &Sample::ticket>>,
      boost::multi_index::ordered_unique<boost::multi_index::tag<ByNonce>,
          boost::multi_index::const_mem_fun<Sample, const Uuid &, &Sample::nonce>>,
      boost::multi_index::ordered_non_unique<boost::multi_index::tag<ByExpiry>,
          boost::multi_index::member<Sample, uint64_t, &Sample::deadline>>>>;

  Result<uint64_t> nowLocked();
  void removeExpiredLocked(uint64_t now);
  Result<EcHelperClockConfirmation> prepareBound(const EcHelperClockBinding &, std::string authority);
  Result<uint64_t> consumeBound(const EcHelperClockBinding &, const Uuid &, std::string_view authority);

  Clock clock_;
  const size_t capacity_;
  std::mutex mutex_;
  uint64_t lastSample_ = 0;
  bool clockRegressed_ = false;
  Table samples_;
};
}  // namespace hf3fs::storage
