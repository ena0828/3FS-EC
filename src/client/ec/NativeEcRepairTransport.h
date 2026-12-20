#pragma once

#include "EcStorageTransport.h"

#include <atomic>
#include <optional>

#include "EcRepairPipeline.h"
#include "client/storage/StorageClient.h"
#include "fbs/storage/EcHelperDirect.h"

namespace hf3fs::client::ec {

struct EcRepairNativeBindings {
  std::array<storage::EcReadBlockV2Req, 10> sources;
  // One immutable V2 grant per target, containing Begin/Append/Query/Reconcile/Seal rights.
  // Its scope and descriptor are issued by Meta, not constructed here.
  std::array<storage::EcBeginStageV2Req, 2> targets;
};

// Real StorageClient adapter. Helper mode additionally requires ten separately
// issued helper capabilities. RPC46 returns blocks; RPC50 additionally requires
// an exact direct delegation and returns only target states. Neither falls back.
class NativeEcRepairTransport final : public EcRepairTransport {
 public:
  // Optional observation must outlive this adapter and all its joined calls.
  // Local to a client pipeline or direct repair. Only a successful
  // Reconcile can remove durable blocks from the transfer.
  static Result<std::shared_ptr<NativeEcRepairTransport>> create(
      Plan plan,
      std::shared_ptr<storage::client::StorageClient> client,
      EcRepairNativeBindings bindings,
      std::optional<std::array<storage::EcHelperCapability, 10>> helpers = std::nullopt,
      EcRepairObservation *observation = nullptr,
      std::optional<storage::EcHelperDirectDelegation> direct = std::nullopt,
      EcStorageTransportPolicy transport = EcStorageTransportPolicy::TcpOnly,
      bool reusePrefix = false);
  static Result<std::shared_ptr<NativeEcRepairTransport>> createPinned(
      Plan plan, std::shared_ptr<storage::client::StorageClient> client, EcRepairNativeBindings bindings,
      Uuid sourcePin, EcRepairObservation *observation, EcStorageTransportPolicy transport, bool verifiedPadding = false);
  static Result<std::shared_ptr<NativeEcRepairTransport>> createPinned(
      Plan plan, std::shared_ptr<storage::client::StorageClient> client, EcRepairNativeBindings bindings,
      Uuid sourcePin, EcRepairObservation *observation, EcStorageTransportPolicy transport,
      bool verifiedPadding, bool reusePrefix);
  // Shared Helper sources join the child operation with ReadBlock only. The
  // physical targets are the one or two replacement allocations in the plan.
  static Result<std::shared_ptr<NativeEcRepairTransport>> createSharedHelper(
      Plan plan, std::shared_ptr<storage::client::StorageClient> client, EcRepairNativeBindings bindings,
      std::array<storage::EcHelperCapability, 10> helpers, EcRepairObservation *observation,
      std::optional<storage::EcHelperDirectDelegation> direct, EcStorageTransportPolicy transport,
      bool reusePrefix = false);
  bool supportsHelperChain() const override { return helpers_.has_value(); }
  bool usesHelperClockHandshake() const override {
    return (helpers_ && (*helpers_)[0].claims.version == storage::kEcReceiverHelperVersion) ||
           client_->useEcHelperClockHandshake();
  }
  bool supportsHelperDirect() const override { return helpers_.has_value() && direct_.has_value(); }
  CoTryTask<void> begin(Plan, uint8_t target, EcRepairControl) override;
  CoTryTask<std::string> read(Plan, uint8_t source, uint32_t block, EcRepairControl) override;
  CoTryTask<void> append(Plan, uint8_t target, uint32_t block, std::string data, EcRepairControl) override;
  CoTryTask<storage::EcFragmentReceiptV2> seal(Plan, uint8_t target, EcRepairControl) override;
  CoTryTask<storage::EcRepairBlock> helperBlock(Plan, uint32_t block, EcRepairControl) override;
  CoTryTask<void> helperDirectBlock(Plan, uint32_t block, EcRepairControl) override;
  uint32_t clientResumeBlock() const override;
  // Minimum durable prefix seen at Begin, never advanced by this transfer.
  // Direct helpers retain their own per-target dispatch rules.
  uint32_t reconciledPrefix() const;

 private:
  static Result<std::shared_ptr<NativeEcRepairTransport>> createChecked(
      Plan, std::shared_ptr<storage::client::StorageClient>, EcRepairNativeBindings,
      std::optional<std::array<storage::EcHelperCapability, 10>>, EcRepairObservation *,
      std::optional<storage::EcHelperDirectDelegation>, EcStorageTransportPolicy, std::optional<Uuid> sourcePin,
      bool verifiedPadding, bool reusePrefix);
  NativeEcRepairTransport(Plan plan,
                          std::shared_ptr<storage::client::StorageClient> client,
                          EcRepairNativeBindings bindings,
                          std::optional<std::array<storage::EcHelperCapability, 10>> helpers,
                          EcRepairObservation *observation,
                          std::optional<storage::EcHelperDirectDelegation> direct,
                          EcStorageTransportPolicy transport,
                          bool verifiedPadding,
                          bool reusePrefix)
      : observation_(observation),
        plan_(std::move(plan)),
        client_(std::move(client)),
        bindings_(std::move(bindings)),
        helpers_(std::move(helpers)),
        direct_(std::move(direct)),
        transport_(transport),
        verifiedPadding_(verifiedPadding),
        reusePrefix_(reusePrefix) {}
  Result<Void> check(const Plan &, const EcRepairControl &) const;
  Status preserveOutcome(uint8_t target, Status error);
  // Borrowed only until the enclosing owned pipeline and every call join.
  EcRepairObservation *observation_;
  Plan plan_;
  std::shared_ptr<storage::client::StorageClient> client_;
  EcRepairNativeBindings bindings_;
  std::optional<std::array<storage::EcHelperCapability, 10>> helpers_;
  std::optional<storage::EcHelperDirectDelegation> direct_;
  const EcStorageTransportPolicy transport_;
  const bool verifiedPadding_;
  const bool reusePrefix_;
  // Snapshot taken before launching block workers, never advanced by an ACK.
  // A pending intent is the next block to replay, never part of this count.
  std::array<std::atomic<uint32_t>, 2> reconciledBlocks_{};
  std::array<std::atomic<bool>, 2> alreadySealed_{};
  // A failed observer or pre-admission check cannot resolve a previously
  // dispatched mutation. Only a verified Reconcile/Seal clears this state.
  std::array<std::atomic<bool>, 2> unconfirmed_{};
};

}  // namespace hf3fs::client::ec
