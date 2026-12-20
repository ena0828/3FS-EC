#pragma once

#include <algorithm>

#include "EcStripeClientCore.h"
#include "fbs/storage/EcReceiverReadRpc.h"

namespace hf3fs::client::ec::detail {
// One stripe owns this bounded cache. The elected caller performs each lazy
// approval in its existing joined attempt; other blocks await the same Baton.
// Neither a waiter dropping nor a quorum cancellation detaches that producer.
class EcReceiverReadTransport {
 public:
  EcReceiverReadTransport(std::shared_ptr<EcStripeClientCore> core,
                          std::shared_ptr<EcStripeClientReadState> state,
                          meta::AcquireEcReadBoundV2Rsp description,
                          std::array<storage::EcReadPinBinding, 12> bindings)
      : core_(std::move(core)), state_(std::move(state)), description_(std::move(description)),
        bindings_(std::move(bindings)) {}

  CoTryTask<storage::EcReadBlockResultV2> read(storage::EcFragmentAccessV2 request,
                                              uint32_t block, EcReadControl control) {
    const auto index = request.identity.shard;
    if (index >= bindings_.size()) co_return makeError(StatusCode::kInvalidArg);
    CO_RETURN_ON_ERROR(storage::validateEcReadPinRequest(bindings_[index], request, block));
    CO_RETURN_ON_ERROR(active(control));
    std::shared_ptr<Approval> approval;
    for (unsigned attempt = 0; attempt != 2; ++attempt) {
      auto grant = co_await acquire(index, request.vChainId, control, approval, attempt != 0);
      if (!grant) {
        if (!attempt && refreshable(grant.error())) {
          continue;
        }
        co_return makeError(grant.error());
      }
      CO_RETURN_ON_ERROR(active(control));
      storage::EcReadBlockBoundV2Req wire;
      wire.request = request;
      wire.blockIndex = block;
      wire.grant = *grant;
      auto value = co_await core_->storage->readEcBlockBoundV2Controlled(std::move(wire), options(control));
      if (!value && !attempt && refreshable(value.error())) {
        continue;
      }
      if (!value) {
        if (terminalStorageError(value.error())) failAuthorization(value.error());
        co_return makeError(value.error());
      }
      CO_RETURN_ON_ERROR(storage::validateEcReceiverReadBlock(*value, request, block, bindings_[index]));
      CO_RETURN_ON_ERROR(active(control));
      co_return std::move(*value);
    }
    co_return makeError(StorageCode::kEcReadReceiverExpired);
  }

 private:
  struct Approval {
    folly::coro::Baton ready;
    std::optional<Result<storage::EcReceiverReadCapability>> result;
  };
  struct Selected {
    std::shared_ptr<Approval> value;
    bool producer = false;
  };
  Selected select(size_t index, const std::shared_ptr<Approval> &expired) {
    std::lock_guard lock(mutex_);
    if (!slots_[index] || (expired && slots_[index] == expired && !refreshed_[index])) {
      auto next = std::make_shared<Approval>();
      if (expired) refreshed_[index] = true;
      slots_[index] = next;
      return {std::move(next), true};
    }
    return {slots_[index], false};
  }
  static bool refreshable(const Status &error) {
    return error.code() == StorageCode::kEcReadReceiverExpired || error.code() == StorageCode::kEcReadRuntimeChanged;
  }
  static bool terminalStorageError(const Status &error) {
    const auto code = error.code();
    return code == StatusCode::kAuthenticationFail ||
           code == StatusCode::kTokenMismatch || code == StatusCode::kTokenStale || code == MetaCode::kNoPermission;
  }
  storage::client::EcRequestControl options(EcReadControl control) const {
    storage::client::EcRequestControl out;
    out.deadline = std::min(control.deadline, state_->control.deadline);
    out.cancellation = control.cancellation;
    out.transport = state_->control.transport;
    return out;
  }
  Result<Void> active(EcReadControl control) const {
    {
      std::lock_guard lock(state_->mutex);
      if (state_->authorizationFailure) return makeError(*state_->authorizationFailure);
    }
    RETURN_ON_ERROR(core_->active(state_->control));
    if (state_->stop.isCancellationRequested() || control.cancellation.isCancellationRequested())
      return makeError(StorageClientCode::kRequestCanceled);
    if (std::chrono::steady_clock::now() >= control.deadline) return makeError(StorageClientCode::kTimeout);
    return Void{};
  }
  void failAuthorization(const Status &error) {
    {
      std::lock_guard lock(state_->mutex);
      auto &slot = state_->result ? state_->lateAuthorizationFailure : state_->authorizationFailure;
      if (!slot) slot = error;
    }
    // Never invoke callbacks under the publication mutex.
    state_->stop.requestCancellation();
  }
  CoTryTask<storage::EcReceiverReadCapability> acquire(size_t index, storage::VersionedChainId route,
                                                        EcReadControl control, std::shared_ptr<Approval> &current,
                                                        bool refresh) {
    // Allocate this coroutine frame before publishing a pending cache slot.
    // A frame allocation failure must never leave followers on an unposted Baton.
    auto selected = select(index, refresh ? current : nullptr);
    current = selected.value;
    if (selected.producer) {
      Result<storage::EcReceiverReadCapability> result = makeError(StatusCode::kUnknown);
      try {
        // Give only the Storage challenge at most half the remaining stripe
        // budget, also respecting a direct probe's earlier candidate cutoff.
        // An unselected, non-cancellable native Waiter must join before the
        // file's final deadline check. Recovery and the sole refresh compute
        // their own cutoff without changing the stripe's original deadline.
        // This is an endpoint availability policy: capability lifetime and
        // Meta approval retain the full budget, regardless of any follower.
        const auto now = std::chrono::steady_clock::now();
        if (now >= state_->control.deadline || now >= control.deadline) {
          result = makeError(StorageClientCode::kTimeout);
        } else {
          const auto challengeDeadline = std::min(
              control.deadline, now + (state_->control.deadline - now) / 2);
          control.deadline = state_->control.deadline;
          control.cancellation = state_->stop.getToken();
          result = co_await authorize(index, route, control, challengeDeadline);
        }
      } catch (const std::bad_alloc &) {
        result = makeError(StatusCode::kNotEnoughMemory);
      } catch (const OperationCancelled &) {
        result = makeError(StorageClientCode::kRequestCanceled);
      } catch (...) {
        result = makeError(StatusCode::kIOError);
      }
      selected.value->result.emplace(std::move(result));
      selected.value->ready.post();
    } else {
      co_await selected.value->ready;
    }
    co_return *selected.value->result;
  }
  CoTryTask<storage::EcReceiverReadCapability> authorize(size_t index, storage::VersionedChainId route,
                                                          EcReadControl control,
                                                          std::chrono::steady_clock::time_point challengeDeadline) {
    CO_RETURN_ON_ERROR(active(control));
    storage::EcReadPinChallengeReq challengeRequest;
    challengeRequest.binding = bindings_[index];
    challengeRequest.vChainId = route;
    const auto left = std::chrono::duration_cast<std::chrono::microseconds>(
        std::min(control.deadline, state_->control.deadline) - std::chrono::steady_clock::now()).count();
    if (left <= 0) co_return makeError(StorageClientCode::kTimeout);
    challengeRequest.requestedLifetimeMicros = std::min<uint64_t>(description_.maxLifetimeMicros, left);
    auto challengeControl = options(control);
    challengeControl.deadline = challengeDeadline;
    auto challenge = co_await core_->storage->challengeEcReadPinControlled(challengeRequest, challengeControl);
    if (!challenge) {
      if (terminalStorageError(challenge.error())) failAuthorization(challenge.error());
      co_return makeError(challenge.error());
    }
    auto valid = storage::validateEcReadReceiverChallengeBinding(*challenge, bindings_[index],
                                                                 challengeRequest.requestedLifetimeMicros);
    if (!valid) {
      failAuthorization(valid.error());
      co_return makeError(valid.error());
    }
    CO_RETURN_ON_ERROR(active(control));
    Result<meta::AcquireEcReadBoundV2Rsp> approved = makeError(StatusCode::kUnknown);
    try {
      if (state_->externalRange) {
        if (!state_->range || !state_->range->receiverTree) co_return makeError(StatusCode::kInvalidArg);
        meta::AcquireEcTreeReadBoundReq request;
        core_->request(request, state_->pin.acquireRequest);
        request.intent = state_->range->receiverTree->intent;
        request.stripeIndex = state_->range->receiverStripe;
        request.phase = meta::EcReceiverReadPhase::Authorize;
        request.descriptorDigest = bindings_[index].descriptorDigest;
        request.challenges[index] = *challenge;
        auto response = co_await core_->meta->acquireEcTreeReadBound(std::move(request), options(control));
        if (!response) {
          approved = makeError(response.error());
        } else {
          auto context = meta::ecTreeReadContextDigest(response->record, state_->range->receiverStripe);
          if (!context || *context != description_.descriptor.contextDigest ||
              response->record.state != meta::EcTreeReadState::Active || !response->read)
            approved = makeError(StatusCode::kTokenMismatch, "tree approval changed the fixed range");
          else
            approved = std::move(*response->read);
        }
      } else {
        meta::AcquireEcReadBoundV2Req request;
        core_->request(request, state_->pin.acquireRequest);
        request.object = state_->pin.object;
        request.stripe = state_->pin.stripe;
        request.pin = state_->pin.pin;
        request.phase = meta::EcReceiverReadPhase::Authorize;
        request.descriptorDigest = bindings_[index].descriptorDigest;
        request.challenges[index] = *challenge;
        approved = co_await core_->meta->acquireEcReadBoundV2(std::move(request), options(control));
      }
    } catch (const std::bad_alloc &) {
      approved = makeError(StatusCode::kNotEnoughMemory);
    } catch (const OperationCancelled &) {
      approved = makeError(StorageClientCode::kRequestCanceled);
    } catch (...) {
      approved = makeError(StatusCode::kIOError);
    }
    if (!approved) {
      // A Meta timeout is still a Meta approval failure, never evidence of an
      // unavailable data fragment. Preserve the exact received status.
      failAuthorization(approved.error());
      co_return makeError(approved.error());
    }
    auto digest = meta::digestEcReceiverReadDescriptor(approved->descriptor);
    bool same = digest && *digest == bindings_[index].descriptorDigest && approved->maxLifetimeMicros &&
                approved->maxLifetimeMicros <= storage::kEcReceiverReadMaxLifetimeMicros;
    for (size_t i = 0; i < approved->grants.size(); ++i)
      same = same && (approved->grants[i].has_value() == (i == index));
    if (same) {
      const auto &actual = approved->grants[index]->challenge;
      same = storage::ec_receiver_read_detail::Codec::encode(actual) ==
                 storage::ec_receiver_read_detail::Codec::encode(*challenge) &&
             bool(storage::validateEcReadReceiverChallengeBinding(actual, bindings_[index],
                                                                   approved->maxLifetimeMicros));
    }
    if (!same) {
      Status failure(StatusCode::kTokenMismatch, "Meta approval changed the fixed receiver description or challenge");
      failAuthorization(failure);
      co_return makeError(std::move(failure));
    }
    CO_RETURN_ON_ERROR(active(control));
    co_return std::move(*approved->grants[index]);
  }

  std::shared_ptr<EcStripeClientCore> core_;
  std::shared_ptr<EcStripeClientReadState> state_;
  const meta::AcquireEcReadBoundV2Rsp description_;
  const std::array<storage::EcReadPinBinding, 12> bindings_;
  std::mutex mutex_;
  std::array<std::shared_ptr<Approval>, 12> slots_;
  std::array<bool, 12> refreshed_{};
};
}  // namespace hf3fs::client::ec::detail
