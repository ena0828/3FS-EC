#pragma once

#include <algorithm>
#include <folly/experimental/coro/BlockingWait.h>
#include <folly/hash/Checksum.h>
#include <fstream>
#include <sys/stat.h>

#include "common/kv/IKVEngine.h"
#include "fbs/meta/EcRequestDigest.h"
#include "meta/store/EcV2GcCatalog.h"
#include "storage/ec_codec/EcCodec.h"
#include "storage/ec_scope/EcScopeControlExecutor.h"
#include "storage/store/StorageTargets.h"
#include "tests/GtestHelpers.h"

namespace hf3fs::meta::server {

// A tracked write lost after sealing only shard zero. Drain all twelve real
// target instances locally, then leave G0 uncommitted for the caller. The
// completion tests model the G1 reply, while the RPC tests use the same disk.
struct EcGcClaimFixture {
  std::shared_ptr<storage::StorageTarget> target;
  storage::EcStageRequest stage;
  EcGcClaim claim;
  std::unique_ptr<kv::IReadWriteTransaction> pending;

  void prepare(kv::IKVEngine &engine,
               storage::AtomicallyTargetMap &map,
               const EcPlacement &first,
               const Path &keys,
               const Uuid &authority,
               const std::string &data,
               const auto &createTarget) {
    using folly::coro::blockingWait;
    using Reserve = EcV2ReservationCatalog;
    const EcObjectRef object{InodeId(1234), Uuid::random()};
    const EcOwner owner{flat::Uid(101), Uuid::random()};
    const auto createRequest = Uuid::random();
    Reserve::PhysicalPool pool;
    for (size_t i = 0; i < pool.size(); ++i) {
      storage::CreateTargetReq request;
      request.chainId = storage::ChainId(first.chain.toUnderType() + i);
      request.targetId = storage::TargetId(first.target.toUnderType() + i);
      request.onlyChunkEngine = true;
      ASSERT_OK(createTarget(request));
      auto found = map.getByTargetId(request.targetId);
      ASSERT_OK(found);
      auto state = (*found)->storageTarget->ecScopeState();
      ASSERT_OK(state);
      pool[i].placement = {request.chainId, request.targetId, first.node};
      const auto &id = state->second;
      std::copy(id.engine.begin(), id.engine.end(), std::begin(pool[i].engineUuid.data));
      std::copy(id.incarnation.begin(), id.incarnation.end(), std::begin(pool[i].targetIncarnation.data));
      if (i == 0) target = (*found)->storageTarget;
    }

    ASSERT_GT(data.size(), 0u);
    ASSERT_LE(data.size(), storage::EcCodec::kMaxShardBytes);
    const auto width = static_cast<uint32_t>(data.size());
    auto shards = storage::EcCodec::encode(data, width);
    ASSERT_OK(shards);
    std::array<std::string_view, 10> views;
    std::copy_n(shards->begin(), views.size(), views.begin());
    auto content = computeEcLogicalSha256(views, data.size());
    ASSERT_OK(content);
    EcMutationIntent intent;
    intent.object = object;
    intent.operation = Uuid::random();
    intent.expectedEpoch = 1;
    intent.logicalLength = data.size();
    intent.kind = EcMutationKind::Write;
    intent.replacementMask = kEcAllShards;
    for (size_t i = 0; i < pool.size(); ++i) {
      intent.placements[i] = pool[i].placement;
      const auto &bytes = (*shards)[i];
      intent.fragmentCrc32c[i] = ~folly::crc32c(reinterpret_cast<const uint8_t *>(bytes.data()), width, ~uint32_t{});
    }
    auto digest = computeEcRequestDigest(intent, width, *content);
    ASSERT_OK(digest);
    intent.requestDigest = *digest;
    auto txn = engine.createReadWriteTransaction();
    ASSERT_OK(blockingWait(EcV2BindingCatalog::createTrackedV2Object(*txn, object, width, true, owner, createRequest)));
    ASSERT_OK(blockingWait(txn->commit()));

    txn = engine.createReadWriteTransaction();
    auto op = blockingWait(EcCatalog::begin(*txn, intent, owner));
    ASSERT_OK(op);
    auto reservation = blockingWait(Reserve::reserve(*txn, *op, owner, *content, pool));
    ASSERT_OK(reservation);
    ASSERT_OK(blockingWait(txn->commit()));
    std::array<storage::EcIntegrityDescriptor, 12> descriptors;
    for (size_t i = 0; i < descriptors.size(); ++i) {
      auto descriptor = storage::computeEcIntegrity(reservation->candidates[i].identity, (*shards)[i]);
      ASSERT_OK(descriptor);
      descriptors[i] = *descriptor;
    }
    txn = engine.createReadWriteTransaction();
    auto bound = blockingWait(Reserve::bind(*txn, object, intent.operation, owner, descriptors));
    ASSERT_OK(bound);
    ASSERT_OK(blockingWait(txn->commit()));
    const auto &allocation = bound->allocations[0];
    ASSERT_EQ(allocation.endpoint(), pool[0]);
    stage.identity = allocation.fragment.identity;
    stage.operationId = allocation.fragment.operation;
    stage.writerNamespace = owner.client;
    stage.vChainId = {first.chain, storage::ChainVer(1)};
    stage.targetId = first.target;
    stage.integrity = allocation.fragment.integrity;
    ASSERT_NO_FATAL_FAILURE(sealFirst(owner, data));
    ASSERT_NO_FATAL_FAILURE(cancel(engine, map, keys, authority, object, owner));
    ASSERT_TRUE(serde::equals(claim.allocation, allocation));
    ASSERT_EQ(claim.enrollment.createRequest, createRequest);
  }

 private:
  void sealFirst(const EcOwner &owner, const std::string &data) {
    auto state = target->ecScopeState();
    ASSERT_OK(state);
    storage::EcScopeBinding binding{};
    binding.target = state->second;
    std::copy_n(std::begin(stage.identity.object.data), binding.object.size(), binding.object.begin());
    binding.kind = static_cast<uint8_t>(storage::EcGrantScope::WriteOperation);
    std::copy_n(std::begin(stage.operationId.data), binding.scope.size(), binding.scope.begin());
    binding.owner_uid = owner.uid;
    std::copy_n(std::begin(owner.client.data), binding.client_namespace.size(), binding.client_namespace.begin());
    ASSERT_OK(state->first->prepare(binding));
    auto ticket = state->first->tryAdmit(binding);
    ASSERT_OK(ticket);
    ASSERT_OK(ticket->checkExecution());
    auto request = stage;
    request.operation = storage::EcStageOperation::Begin;
    ASSERT_OK(target->executeEcStage(request));
    for (uint32_t i = 0; i < stage.integrity.blockCount; ++i) {
      request.operation = storage::EcStageOperation::Append;
      request.blockIndex = i;
      request.payload = data.substr(size_t(i) * storage::kEcIntegrityBlockBytes, storage::kEcIntegrityBlockBytes);
      ASSERT_OK(target->executeEcStage(request));
    }
    request = stage;
    request.operation = storage::EcStageOperation::Seal;
    auto result = target->executeEcStage(request);
    ASSERT_OK(result);
    ASSERT_TRUE(result->sealed);
    ASSERT_TRUE(serde::equals(result->sealed->identity, stage.identity));
    ASSERT_EQ(result->sealed->operationId, stage.operationId);
    ASSERT_GT(target->usedSize(), 0u);
  }

  void cancel(kv::IKVEngine &engine,
              storage::AtomicallyTargetMap &map,
              const Path &keys,
              const Uuid &authority,
              const EcObjectRef &object,
              const EcOwner &owner) {
    using folly::coro::blockingWait;
    using Drain = EcV2DrainCatalog;
    constexpr auto action = storage::EcScopeControlAction::Revoke;
    constexpr uint64_t now = 1700000000;
    const auto path = keys / "control.key";
    std::ofstream file(path.string(), std::ios::binary);
    file << std::string(32, 'C');
    file.close();
    ASSERT_TRUE(file.good());
    ASSERT_EQ(::chmod(path.c_str(), 0600), 0);
    auto loaded = storage::EcScopeControlKey::loadFile(std::filesystem::path(path.string()));
    ASSERT_OK(loaded);
    std::shared_ptr<const storage::EcScopeControlKey> key(std::move(*loaded));

    auto txn = engine.createReadWriteTransaction();
    auto closing = blockingWait(Drain::startCancel(*txn, object, stage.operationId, owner, authority, Uuid::random()));
    ASSERT_OK(closing);
    ASSERT_OK(blockingWait(txn->commit()));
    const auto &endpoints = closing->identity.endpoints;
    ASSERT_EQ(endpoints.count, 12u);
    auto executor = storage::EcScopeControlExecutor::create(
        key, authority, endpoints.endpoints[0].placement.node, [] { return now + 1; });
    ASSERT_OK(executor);
    for (size_t i = 0; i < endpoints.count; ++i) {
      auto request = Drain::makeRequest(*closing, i, action, *key, now);
      ASSERT_OK(request);
      auto found = map.getByTargetId(request->claims.targetId);
      ASSERT_OK(found);
      auto ack = blockingWait((*executor)->execute(action, *request, (*found)->storageTarget));
      ASSERT_OK(ack);
      ASSERT_EQ(ack->claims.state, storage::EcScopeControlState::Drained);
      auto verified = EcVerifiedDrainAck::verify(*key, *closing, i, *request, *ack);
      ASSERT_OK(verified);
      txn = engine.createReadWriteTransaction();
      ASSERT_OK(blockingWait(Drain::recordAck(*txn, *verified, *key)));
      ASSERT_OK(blockingWait(txn->commit()));
    }
    // Even a complete set of observations cannot release a scope without T2.
    const auto claimId = Uuid::random();
    txn = engine.createReadWriteTransaction();
    ASSERT_ERROR(blockingWait(EcV2GcCatalog::claim(*txn, object, stage.identity, claimId, *key)),
                 StatusCode::kTokenStale);
    txn = engine.createReadWriteTransaction();
    auto aborted = blockingWait(Drain::finishCancel(*txn, object, stage.operationId, owner, *key));
    ASSERT_OK(aborted);
    ASSERT_EQ(aborted->state, EcOperationState::Aborted);
    ASSERT_OK(blockingWait(txn->commit()));

    pending = engine.createReadWriteTransaction();
    auto protection = blockingWait(EcV2GcCatalog::getAllocation(*pending, object, stage.identity));
    ASSERT_OK(protection);
    ASSERT_EQ(protection->active, 0u);
    ASSERT_EQ(protection->registered, 1u);
    ASSERT_EQ(protection->released, 1u);
    auto ref = blockingWait(EcCatalog::getFragmentRef(*pending, stage.identity));
    ASSERT_OK(ref);
    ASSERT_TRUE(ref->gcCandidate);
    ASSERT_TRUE(ref->owner.is_nil());
    ASSERT_EQ(ref->references, 0u);
    auto qualified = blockingWait(EcV2GcCatalog::claim(*pending, object, stage.identity, claimId, *key));
    ASSERT_OK(qualified);
    claim = *qualified;
    ASSERT_EQ(claim.releaseHistory, protection->releaseHistory);
    ASSERT_NE(claim.originDrainEvidence, storage::EcSha256{});
  }
};
}  // namespace hf3fs::meta::server
