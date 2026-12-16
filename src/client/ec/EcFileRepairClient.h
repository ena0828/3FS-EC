#pragma once
#include <mutex>

#include "EcStripeClient.h"
#include "EcTreeRepairJournal.h"
#include "NativeEcRepairTransport.h"
namespace hf3fs::client::ec {
namespace detail {
// Client-side shape and identity checks only. Storage authenticates each grant.
Result<std::shared_ptr<const storage::EcRepairPlan>> checkedFileRepairPlan(
    const meta::EcFileRepairAccess &, const EcTreeRepairRun &, const meta::EcFileRepairRecord &);
}
struct EcTreeRepairOutcome {
  meta::EcFileRepairProgress progress;
  // A real successful query in THIS call, separately from historical journal.
  bool revalidated = false;
  std::optional<Status> failure;
  EcRepairSample metrics;
};
// Serialized synchronous facade for an ordinary owned caller thread. Every
// actual RPC/pipeline child is joined before return; shared runtime outlives it.
class EcFileRepairClient final {
 public:
  static Result<std::unique_ptr<EcFileRepairClient>> connect(std::shared_ptr<meta::client::MetaClient>,
                                                             std::shared_ptr<storage::client::StorageClient>,
                                                             std::shared_ptr<hf3fs::client::ICommonMgmtdClient>,
                                                             flat::UserInfo,
                                                             Uuid expectedNamespace);
  // Opt-in observations describe this call only, never historical journal totals.
  EcTreeRepairOutcome repair(EcTreeRepairJournal &, EcStripeControl, bool collectMetrics = false);
  EcTreeRepairOutcome repair(EcTreeRepairJournal &, EcStripeControl, bool collectMetrics, uint32_t healthyCopyWindow);
  // Non-default source order applies only to ClientPipeline. Prefix reuse
  // applies to ClientPipeline and HelperChainDirect, including any complete
  // healthy copies after a lost response. No journal or plan format change.
  EcTreeRepairOutcome repair(EcTreeRepairJournal &, EcStripeControl, bool collectMetrics, uint32_t healthyCopyWindow,
                             EcClientSourceOrder sourceOrder, bool reusePrefix = false);
  // Scheduling is local to this invocation. Reopening the same journal may
  // select another policy without changing any persisted or signed field.
  EcTreeRepairOutcome repair(EcTreeRepairJournal &, EcStripeControl, bool collectMetrics, uint32_t healthyCopyWindow,
                             EcClientSourceOrder sourceOrder, bool reusePrefix, EcClientAppendPolicy appendPolicy);
  EcTreeRepairOutcome query(EcTreeRepairJournal &, EcStripeControl, bool collectMetrics = false);
  // Explicit close aborts a still-Planned operation. Published repair remains
  // published even if an unreachable original source keeps real T2 debt open.
  EcTreeRepairOutcome closeDebt(EcTreeRepairJournal &, EcStripeControl, bool collectMetrics = false);

 private:
  EcFileRepairClient(std::shared_ptr<meta::client::MetaClient> m,
                     std::shared_ptr<storage::client::StorageClient> s,
                     std::shared_ptr<hf3fs::client::ICommonMgmtdClient> g,
                     flat::UserInfo u)
      : meta_(std::move(m)),
        storage_(std::move(s)),
        mgmtd_(std::move(g)),
        user_(std::move(u)),
        executor_(1) {}
  Result<Void> check(const EcTreeRepairJournal &, EcStripeControl) const;
  void request(meta::EcFileRepairReq &, const EcTreeRepairRun &, Uuid) const;
  EcTreeRepairOutcome execute(EcTreeRepairJournal &, EcStripeControl, uint8_t action, bool collectMetrics,
                              uint32_t healthyCopyWindow = 1, EcClientSourceOrder sourceOrder = EcClientSourceOrder::Plan,
                              bool reusePrefix = false,
                              EcClientAppendPolicy appendPolicy = EcClientAppendPolicy::Sequential);
  CoTryTask<Void> transfer(meta::EcFileRepairAccess, std::shared_ptr<const storage::EcRepairPlan>,
                          const EcTreeRepairRun &, EcStripeControl, EcRepairObservation *,
                          uint32_t healthyCopyWindow, EcClientSourceOrder sourceOrder,
                          std::optional<storage::EcHelperDirectDelegation> direct, bool reusePrefix,
                          EcClientAppendPolicy appendPolicy);
  CoTryTask<EcRepairSealed> transferShared(meta::EcSharedFileRepairAccess, const meta::EcFileRepairRecord &,
                                           EcStripeControl, EcRepairObservation *, EcClientSourceOrder,
                                           std::optional<std::array<storage::EcHelperCapability, 10>>,
                                           std::optional<storage::EcHelperDirectDelegation>, bool reusePrefix,
                                           EcClientAppendPolicy appendPolicy);
  CoTryTask<Void> copyOne(const meta::EcV2AllocationBinding &,
                          const meta::EcV2AllocationBinding &,
                          storage::EcCapabilityV2,
                          storage::EcCapabilityV2,
                          EcStripeControl, EcRepairObservation *, bool probePrefix);
  std::shared_ptr<meta::client::MetaClient> meta_;
  std::shared_ptr<storage::client::StorageClient> storage_;
  std::shared_ptr<hf3fs::client::ICommonMgmtdClient> mgmtd_;
  flat::UserInfo user_;
  folly::CPUThreadPoolExecutor executor_;
  std::mutex mutex_;
};
}  // namespace hf3fs::client::ec
