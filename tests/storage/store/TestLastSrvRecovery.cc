#include <algorithm>
#include <array>
#include <boost/filesystem/operations.hpp>
#include <folly/ScopeGuard.h>
#include <fstream>
#include <memory>
#include <utility>
#include <unistd.h>

#include "common/serde/Serde.h"
#include "mgmtd/service/updateChain.h"
#include "storage/store/StorageTargets.h"
#include "tests/GtestHelpers.h"

namespace hf3fs::storage {
namespace {

using PS = flat::PublicTargetState;
using LS = flat::LocalTargetState;
constexpr TargetId kA{71}, kB{72};
constexpr ChainId kChainA{81}, kChainB{82};

// A and B share one engine, but each has a distinct chain prefix and peer.
std::shared_ptr<client::RoutingInfo> recoveryRoute(PS role, uint32_t version, PS successor = PS::SYNCING) {
  auto info = std::make_shared<flat::RoutingInfo>();
  info->routingInfoVersion = flat::RoutingInfoVersion{version};
  for (auto id : {NodeId{1}, NodeId{2}}) {
    auto &node = info->nodes[id];
    node.app.nodeId = id;
    node.type = flat::NodeType::STORAGE;
    node.app.serviceGroups.emplace_back().endpoints.emplace_back();
  }
  auto add = [&](ChainId chainId, TargetId local, TargetId remote, PS state) {
    auto &chain = info->chains[chainId];
    chain.chainId = chainId;
    chain.chainVersion = ChainVer{version};
    auto append = [&](TargetId id, PS ps) {
      auto &target = info->targets[id];
      target.targetId = id;
      target.chainId = chainId;
      target.publicState = ps;
      target.nodeId = id == local ? NodeId{1} : NodeId{2};
      chain.targets.push_back(flat::ChainTargetInfo::create(id, ps));
    };
    if (state == PS::SYNCING) append(remote, PS::SERVING);
    if (state == PS::WAITING) append(remote, PS::LASTSRV);
    append(local, state);
    if (state == PS::LASTSRV) append(remote, PS::WAITING);
    if (state == PS::SERVING) append(remote, local == kA ? successor : PS::SYNCING);
  };
  add(kChainA, kA, TargetId{91}, role);
  add(kChainB, kB, TargetId{92}, PS::SERVING);
  return std::make_shared<client::RoutingInfo>(info, SteadyClock::now());
}

class TestLastSrvRecovery : public ::testing::Test {
 protected:
  using Page = std::array<uint8_t, kAIOAlignSize>;

  static Page payload(const ChunkId &id) {
    Page bytes{};
    bytes.fill(id == ChunkId{7, 1} ? 0x31 : 0xc7);
    return bytes;
  }

  void SetUp() override {
    config_.set_target_paths({directory_.path()});
    config_.set_allow_disk_without_uuid(true);
    targets_ = std::make_unique<StorageTargets>(config_, map_);
    ASSERT_OK(targets_->load(executor_));
    for (auto id : {kA, kB}) {
      CreateTargetReq req;
      req.targetId = id;
      req.chainId = id == kA ? kChainA : kChainB;
      req.onlyChunkEngine = true;
      req.allowExistingTarget = false;
      ASSERT_OK(targets_->create(req));
    }
    auto target = map_.getByTargetId(kA);
    ASSERT_OK(target);
    store_ = (*target)->storageTarget;
    ASSERT_TRUE(store_ && store_->useChunkEngine() && !store_->ecOnly());

    // One abandoned entry and one live owner exercise the whole prefix.
    for (const auto &id : ids_) {
      ASSERT_RESULT_EQ(kAIOAlignSize, preparePage(id, 8, owner_));
      ASSERT_NE(owner_.chunk(), nullptr);
      if (id == ids_.front()) owner_.reset();
    }
    ASSERT_NO_FATAL_FAILURE(checkPending());
  }

  Result<uint32_t> preparePage(const ChunkId &id, uint32_t version, ChunkEngineUpdateJob &owner) {
    alignas(kAIOAlignSize) const auto data = payload(id);
    ServiceRequestContext context;
    UpdateIO io;
    io.key.vChainId = VersionedChainId{kChainA, ChainVer{version}};
    io.key.chunkId = id;
    io.chunkSize = 1_MB;
    io.length = data.size();
    io.updateVer = ChunkVer{1};
    io.updateType = UpdateType::WRITE;
    io.checksum = ChecksumInfo::create(ChecksumType::CRC32C, data.data(), data.size());
    UpdateJob job(context, io, {}, owner, store_);
    job.state().data = data.data();
    store_->updateChunk(job, executor_.get(0));
    return job.result().lengthInfo;
  }

  void nominate() {
    ASSERT_OK(map_.updateRouting(recoveryRoute(PS::LASTSRV, 9)));
    ASSERT_NO_FATAL_FAILURE(checkPending());
  }

  void syncOne(const ChunkId &id, UpdateType type) {
    alignas(kAIOAlignSize) Page data{};
    data.fill(0xaa);
    ServiceRequestContext context;
    UpdateOptions options;
    options.isSyncing = true;
    options.commitChainVer = ChainVer{8};
    UpdateIO io;
    io.key.vChainId = VersionedChainId{kChainA, ChainVer{10}};
    io.key.chunkId = id;
    io.chunkSize = 1_MB;
    io.updateVer = ChunkVer{3};
    io.updateType = type;
    if (io.isWrite()) {
      io.length = data.size();
      io.checksum = ChecksumInfo::create(ChecksumType::CRC32C, data.data(), data.size());
    }
    ChunkEngineUpdateJob owner;
    UpdateJob replace(context, io, options, owner, store_);
    if (io.isWrite()) replace.state().data = data.data();
    store_->updateChunk(replace, executor_.get(0));
    ASSERT_RESULT_EQ(io.length, replace.result().lengthInfo);
    ASSERT_NE(owner.chunk(), nullptr);
    ASSERT_ERROR(map_.syncReceiveDone(io.key.vChainId), StorageClientCode::kResourceBusy);
    CommitIO commit;
    commit.key = io.key;
    commit.commitVer = io.updateVer;
    commit.commitChainVer = options.commitChainVer;
    commit.isSyncing = true;
    commit.isRemove = io.isRemove();
    UpdateJob publish(context, commit, options, owner, store_);
    store_->updateChunk(publish, executor_.get(0));
    ASSERT_OK(publish.result().lengthInfo);
    if (io.isRemove()) {
      ASSERT_ERROR(store_->queryChunk(id), StorageCode::kChunkMetadataNotFound);
    } else {
      auto meta = store_->queryChunk(id);
      ASSERT_OK(meta);
      ASSERT_EQ(meta->commitVer, io.updateVer);
      ASSERT_EQ(meta->chainVer, options.commitChainVer);
      ASSERT_EQ(meta->checksum(), io.checksum);
    }
  }

  void checkPending() {
    ChunkMetaVector metas;
    ASSERT_OK(store_->getAllMetadata(metas));
    ASSERT_EQ(metas.size(), ids_.size());
    for (const auto &id : ids_) {
      ASSERT_ERROR(store_->queryChunk(id), StorageCode::kChunkMetadataNotFound);
      auto it = std::find_if(metas.begin(), metas.end(), [&](const auto &m) { return m.chunkId == id; });
      ASSERT_NE(it, metas.end());
      ASSERT_EQ(it->chunkState, ChunkState::CLEAN);
      ASSERT_EQ(it->updateVer, ChunkVer{1});
      ASSERT_EQ(it->commitVer, ChunkVer{0});
      ASSERT_EQ(it->chainVer, ChainVer{8});
    }
  }

  void checkBlocked(uint32_t version, LS expected) {
    const VersionedChainId a{kChainA, ChainVer{version}};
    const VersionedChainId b{kChainB, ChainVer{version}};
    auto isolated = map_.getByTargetId(kA);
    ASSERT_OK(isolated);
    ASSERT_EQ((*isolated)->vChainId, a);
    ASSERT_EQ((*isolated)->localState, expected);
    ASSERT_FALSE((*isolated)->isHead || (*isolated)->isTail || (*isolated)->successor);
    ASSERT_FALSE((*isolated)->unrecoverableOffline());
    ASSERT_FALSE(map_.getByChainId(a));
    ASSERT_FALSE(map_.getByChainId({kChainA, ChainVer{8}}, true));
    ASSERT_FALSE(map_.syncReceiveDone(a));

    auto live = map_.getByChainId(b);
    ASSERT_OK(live);
    ASSERT_TRUE((*live)->upToDate() && (*live)->isHead && (*live)->successor);
    auto snapshot = map_.snapshot();
    ASSERT_EQ(snapshot->syncingChains().size(), 1);
    ASSERT_EQ(snapshot->syncingChains().front(), b);
    ASSERT_NO_FATAL_FAILURE(checkPending());
  }

  void failRecovery() {
    ASSERT_NO_FATAL_FAILURE(nominate());
    // Exercise the actual Rust ownership check before invoking the routing path.
    ASSERT_FALSE(store_->resetUncommitted(ChainVer{10}));
    ASSERT_OK(map_.updateRouting(recoveryRoute(PS::SERVING, 10)));
    ASSERT_NO_FATAL_FAILURE(checkBlocked(10, LS::OFFLINE));
  }

  void checkCommitted(const std::shared_ptr<StorageTarget> &store, uint32_t version) {
    auto pending = store->uncommitted();
    ASSERT_OK(pending);
    ASSERT_TRUE(pending->empty());
    for (const auto &id : ids_) {
      const auto expected = payload(id);
      auto meta = store->queryChunk(id);
      ASSERT_OK(meta);
      ASSERT_EQ(meta->chainVer, ChainVer{version});
      ASSERT_EQ(meta->commitVer, ChunkVer{1});
      ASSERT_EQ(meta->size, expected.size());
      ASSERT_EQ(meta->checksum(), ChecksumInfo::create(ChecksumType::CRC32C, expected.data(), expected.size()));
      ReadIO io;
      io.key.vChainId = VersionedChainId{kChainA, ChainVer{version}};
      io.key.chunkId = id;
      io.length = expected.size();
      IOResult result;
      BatchReadJob batch(io, store.get(), result, ChecksumType::CRC32C);
      ASSERT_OK(store->aioPrepareRead(batch.front()));
      const auto &state = batch.front().state();
      alignas(kAIOAlignSize) Page actual{};
      const auto bytesRead = ::pread(state.readFd, actual.data(), actual.size(), state.readOffset);
      ASSERT_EQ(bytesRead, static_cast<ssize_t>(actual.size()));
      ASSERT_TRUE(actual == expected);
      ASSERT_OK(store->aioFinishRead(batch.front()));
    }
  }

  void settleAndOffline() {
    owner_.reset();
    ASSERT_OK(store_->resetUncommitted(ChainVer{10}));
    ASSERT_NO_FATAL_FAILURE(checkCommitted(store_, 10));
    ASSERT_OK(map_.offlineTarget(kA));
    store_.reset();
  }

  void checkRawCount(size_t n, bool dropOne = false) {
    const auto &engine = *targets_->engines()[0];
    const std::string key(reinterpret_cast<const char *>(&kChainA), sizeof(kChainA));
    std::string error;
    if (dropOne) {
      ASSERT_EQ(engine.raw_batch_remove(ChunkEngine::toSlice(key), ChunkEngine::toSlice(key), 1, error), 1u);
      ASSERT_TRUE(error.empty());
    }
    auto left = engine.query_raw_chunks(ChunkEngine::toSlice(key), ChunkEngine::toSlice(key), 3, error);
    ASSERT_TRUE(error.empty());
    ASSERT_EQ(left->len(), n);
  }

  folly::test::TemporaryDirectory directory_;
  CPUExecutorGroup executor_{1, "LastSrv"};
  StorageTargets::Config config_;
  std::unique_ptr<StorageTargets> targets_;
  AtomicallyTargetMap map_;
  std::shared_ptr<StorageTarget> store_;
  const std::array<ChunkId, 2> ids_{ChunkId{7, 1}, ChunkId{7, 2}};
  ChunkEngineUpdateJob owner_;
};

TEST_F(TestLastSrvRecovery, RetiringMarkerReopensOfflineWithPartialPrefix) {
  const auto path = store_->path();
  ASSERT_NO_FATAL_FAILURE(settleAndOffline());
  // Reproduce the on-disk state after one durable batch and before the last.
  boost::filesystem::rename(path / kPhysicalConfigFileName, path / kRetiringReplicaConfig);
  ASSERT_NO_FATAL_FAILURE(checkRawCount(1, true));
  map_.release().reset();
  targets_.reset();

  AtomicallyTargetMap reopenedMap;
  StorageTargets reopened(config_, reopenedMap);
  ASSERT_OK(reopened.load(executor_));
  {
    auto stub = reopenedMap.getByTargetId(kA);
    ASSERT_OK(stub);
    ASSERT_TRUE((*stub)->unrecoverableOffline());
    ASSERT_EQ((*stub)->localState, LS::OFFLINE);
    ASSERT_FALSE((*stub)->storageTarget);
    ASSERT_TRUE((*stub)->weakStorageTarget.expired());
  }
  ASSERT_OK(reopenedMap.updateRouting(recoveryRoute(PS::SERVING, 11)));
  ASSERT_FALSE(reopenedMap.getByChainId({kChainA, ChainVer{11}}));
  ASSERT_OK(reopenedMap.getByChainId({kChainB, ChainVer{11}}));
  ASSERT_EQ(reopenedMap.snapshot()->syncingChains().size(), 1u);
  ASSERT_EQ(reopenedMap.snapshot()->syncingChains().front().chainId, kChainB);
  CreateTargetReq create;
  create.targetId = kA;
  create.chainId = kChainA;
  create.onlyChunkEngine = true;
  create.allowExistingTarget = true;
  ASSERT_ERROR(reopened.create(create), StorageCode::kStorageInitFailed);
  create.targetId = TargetId{73};
  ASSERT_ERROR(reopened.create(create), StorageCode::kStorageInitFailed);
  ASSERT_ERROR(reopened.removeChunkEngineTarget(kChainA, 0), StorageCode::kTargetStateInvalid);
  RemoveTargetReq remove;
  remove.targetId = kA;
  remove.force = true;
  ASSERT_OK(reopened.removeTarget(remove));
  ASSERT_FALSE(boost::filesystem::exists(path));
  ASSERT_FALSE(reopenedMap.getByTargetId(kA));
  ASSERT_OK(reopenedMap.getByChainId({kChainB, ChainVer{11}}));

  create.targetId = kA;
  create.allowExistingTarget = false;
  ASSERT_OK(reopened.create(create));
  auto fresh = reopenedMap.getByTargetId(kA);
  ASSERT_OK(fresh);
  ASSERT_EQ((*fresh)->storageTarget->usedSize(), 0u);
  for (const auto &id : ids_) {
    ASSERT_ERROR((*fresh)->storageTarget->queryChunk(id), StorageCode::kChunkMetadataNotFound);
  }
}

TEST_F(TestLastSrvRecovery, PrefixOnlyRetirementRetainsMarkerThroughRestart) {
  const auto path = store_->path();
  ASSERT_NO_FATAL_FAILURE(settleAndOffline());
  ASSERT_OK(targets_->removeChunkEngineTarget(kChainA, 0));
  ASSERT_TRUE(boost::filesystem::exists(path / kRetiringReplicaConfig));
  ASSERT_FALSE(boost::filesystem::exists(path / kPhysicalConfigFileName));
  auto config = StorageTarget::readPhysicalConfig(path);
  ASSERT_OK(config);
  ASSERT_EQ(config->target_id, kA.toUnderType());
  ASSERT_EQ(config->chain_id, kChainA.toUnderType());
  ASSERT_NO_FATAL_FAILURE(checkRawCount(0));
  map_.release().reset();
  targets_.reset();

  AtomicallyTargetMap reopenedMap;
  StorageTargets reopened(config_, reopenedMap);
  ASSERT_OK(reopened.load(executor_));
  auto stub = reopenedMap.getByTargetId(kA);
  ASSERT_OK(stub);
  ASSERT_TRUE((*stub)->unrecoverableOffline());
  ASSERT_FALSE((*stub)->storageTarget);
  RemoveTargetReq remove;
  remove.targetId = kA;
  ASSERT_OK(reopened.removeTarget(remove));
  ASSERT_FALSE(boost::filesystem::exists(path));
  ASSERT_FALSE(reopenedMap.getByTargetId(kA));
  ASSERT_OK(reopenedMap.getByTargetId(kB));
}

TEST_F(TestLastSrvRecovery, ActiveAndRetiringConfigsBlockRemoval) {
  const auto path = store_->path();
  ASSERT_NO_FATAL_FAILURE(settleAndOffline());
  boost::filesystem::copy_file(path / kPhysicalConfigFileName, path / kRetiringReplicaConfig);
  RemoveTargetReq remove;
  remove.targetId = kA;
  remove.force = true;
  ASSERT_ERROR(targets_->removeTarget(remove), StorageCode::kStorageInitFailed);
  ASSERT_TRUE(boost::filesystem::exists(path / kPhysicalConfigFileName));
  ASSERT_TRUE(boost::filesystem::exists(path / kRetiringReplicaConfig));
  ASSERT_OK(map_.getByTargetId(kA));
  ASSERT_NO_FATAL_FAILURE(checkRawCount(ids_.size()));
}

TEST_F(TestLastSrvRecovery, RetiringMarkerNeverOverridesAnUnsettledPrefix) {
  const auto path = store_->path();
  owner_.reset();
  ASSERT_OK(map_.offlineTarget(kA));
  store_.reset();
  boost::filesystem::rename(path / kPhysicalConfigFileName, path / kRetiringReplicaConfig);
  map_.release().reset();
  targets_.reset();
  AtomicallyTargetMap reopenedMap;
  StorageTargets reopened(config_, reopenedMap);
  ASSERT_OK(reopened.load(executor_));
  RemoveTargetReq remove;
  remove.targetId = kA;
  remove.force = true;
  ASSERT_ERROR(reopened.removeTarget(remove), StorageCode::kChunkMetadataSetError);
  ASSERT_TRUE(boost::filesystem::exists(path / kRetiringReplicaConfig));
  ASSERT_FALSE(boost::filesystem::exists(path / kPhysicalConfigFileName));
  ASSERT_OK(reopenedMap.getByTargetId(kA));
  ASSERT_OK(reopenedMap.getByTargetId(kB));
}

TEST_F(TestLastSrvRecovery, ForceNeverDropsPendingWritesOrTargetConfiguration) {
  ASSERT_NO_FATAL_FAILURE(nominate());
  const auto marker = store_->path() / kPhysicalConfigFileName;
  ASSERT_OK(map_.offlineTarget(kA));
  RemoveTargetReq req;
  req.targetId = kA;
  req.force = true;
  ASSERT_ERROR(targets_->removeTarget(req), StorageCode::kTargetStateInvalid);
  store_.reset();
  auto before = map_.snapshot();
  for (unsigned trial = 0; trial < 2; ++trial) {
    if (trial == 1) owner_.reset();
    ASSERT_ERROR(targets_->removeTarget(req), StorageCode::kChunkMetadataSetError);
    ASSERT_EQ(before.get(), map_.snapshot().get());
    ASSERT_TRUE(boost::filesystem::exists(marker));
  }
  before.reset();
  map_.release().reset();
  targets_.reset();
  AtomicallyTargetMap reopenedMap;
  StorageTargets reopened(config_, reopenedMap);
  ASSERT_OK(reopened.load(executor_));
  ASSERT_OK(reopenedMap.updateRouting(recoveryRoute(PS::LASTSRV, 11)));
  ASSERT_OK(reopenedMap.updateRouting(recoveryRoute(PS::SERVING, 12)));
  auto restored = reopenedMap.getByTargetId(kA);
  ASSERT_OK(restored);
  ASSERT_NO_FATAL_FAILURE(checkCommitted((*restored)->storageTarget, 12));
}

TEST_F(TestLastSrvRecovery, RetireAndRecreateUsesTheIdLockThroughMapRemoval) {
  owner_.reset();
  ASSERT_OK(map_.updateRouting(recoveryRoute(PS::LASTSRV, 9)));
  ASSERT_OK(map_.updateRouting(recoveryRoute(PS::SERVING, 10)));
  ASSERT_NO_FATAL_FAILURE(checkCommitted(store_, 10));
  const auto path = store_->path();
  ASSERT_OK(map_.offlineTarget(kA));
  store_.reset();
  RemoveTargetReq req;
  req.targetId = kA;
  ASSERT_ERROR(targets_->removeTarget(req), StorageCode::kTargetStateInvalid);
  req.force = true;
  {
    folly::coro::Baton baton;
    auto lock = targets_->tryLockTarget(baton, kA);
    ASSERT_TRUE(lock.locked());
    ASSERT_ERROR(targets_->removeTarget(req), StorageClientCode::kResourceBusy);
    ASSERT_ERROR(targets_->loadTarget(path), StorageClientCode::kResourceBusy);
    ASSERT_TRUE(boost::filesystem::exists(path / kPhysicalConfigFileName));
  }
  bool observedBusy = false;
  map_.setUpdateCallback([&](const TargetMap &) {
    // Probe at the actual map exchange, without sleeping or scheduling a race.
    folly::coro::Baton baton;
    auto lock = targets_->tryLockTarget(baton, kA);
    observedBusy = !lock.locked();
  });
  auto removed = targets_->removeTarget(req);
  map_.setUpdateCallback([](const TargetMap &) {});
  ASSERT_OK(removed);
  ASSERT_TRUE(observedBusy);
  ASSERT_FALSE(boost::filesystem::exists(path));
  ASSERT_FALSE(map_.getByTargetId(kA));
  ASSERT_FALSE(map_.snapshot()->getTargetId(kChainA));
  ASSERT_EQ(map_.snapshot()->syncingChains().size(), 1u);
  ASSERT_EQ(map_.snapshot()->syncingChains().front().chainId, kChainB);

  CreateTargetReq create;
  create.targetId = kA;
  create.chainId = kChainA;
  create.onlyChunkEngine = true;
  create.allowExistingTarget = false;
  ASSERT_OK(targets_->create(create));
  ASSERT_OK(map_.updateRouting(recoveryRoute(PS::LASTSRV, 11)));
  ASSERT_OK(map_.updateRouting(recoveryRoute(PS::SERVING, 12)));
  auto live = map_.getByChainId({kChainA, ChainVer{12}});
  ASSERT_OK(live);
  store_ = (*live)->storageTarget;
  ASSERT_EQ(store_->usedSize(), 0u);
  auto pending = store_->uncommitted();
  ASSERT_OK(pending);
  ASSERT_TRUE(pending->empty());
  for (const auto &id : ids_) {
    ASSERT_ERROR(store_->queryChunk(id), StorageCode::kChunkMetadataNotFound);
  }
  ASSERT_RESULT_EQ(kAIOAlignSize, preparePage(ids_[0], 12, owner_));
}

TEST_F(TestLastSrvRecovery, RemovingOneTargetPreservesPendingWritesOnItsNeighbour) {
  ASSERT_OK(map_.offlineTarget(kB));
  RemoveTargetReq req;
  req.targetId = kB;
  ASSERT_OK(targets_->removeTarget(req));
  ASSERT_FALSE(map_.getByTargetId(kB));
  ASSERT_NO_FATAL_FAILURE(checkPending());

  CreateTargetReq create;
  create.targetId = kB;
  create.chainId = kChainB;
  create.onlyChunkEngine = true;
  create.allowExistingTarget = false;
  ASSERT_OK(targets_->create(create));
  ASSERT_NO_FATAL_FAILURE(checkPending());
  owner_.reset();
  ASSERT_OK(map_.updateRouting(recoveryRoute(PS::LASTSRV, 9)));
  ASSERT_OK(map_.updateRouting(recoveryRoute(PS::SERVING, 10)));
  ASSERT_NO_FATAL_FAILURE(checkCommitted(store_, 10));
}

TEST_F(TestLastSrvRecovery, ExistingReplicaReplayRequiresItsPhysicalPrefix) {
  CreateTargetReq create;
  create.targetId = kA;
  create.onlyChunkEngine = true;
  create.allowExistingTarget = true;
  create.chainId = ChainId{83};
  ASSERT_ERROR(targets_->create(create), StorageCode::kStorageInitFailed);
  create.chainId = kChainA;
  ASSERT_OK(targets_->create(create));
  ASSERT_NO_FATAL_FAILURE(checkPending());
}

TEST_F(TestLastSrvRecovery, CachedReplicaReplayRequiresAnActiveConfig) {
  CreateTargetReq req;
  req.targetId = kA;
  req.chainId = kChainA;
  req.onlyChunkEngine = true;
  req.allowExistingTarget = true;
  ASSERT_OK(targets_->create(req));

  const auto before = map_.snapshot();
  const auto marker = store_->path() / kPhysicalConfigFileName;
  const auto saved = directory_.path() / "saved-active.toml";
  boost::filesystem::rename(marker, saved);
  ASSERT_TRUE(boost::filesystem::is_directory(store_->path()));
  ASSERT_FALSE(targets_->create(req));
  ASSERT_EQ(map_.snapshot().get(), before.get());
  ASSERT_FALSE(boost::filesystem::exists(marker));
  ASSERT_NO_FATAL_FAILURE(checkPending());

  boost::filesystem::rename(saved, marker);
  ASSERT_OK(targets_->create(req));
  ASSERT_NO_FATAL_FAILURE(checkPending());
}

TEST_F(TestLastSrvRecovery, CachedReplicaReplayChecksTheChainOnDisk) {
  CreateTargetReq req;
  req.targetId = kA;
  req.chainId = kChainA;
  req.onlyChunkEngine = true;
  req.allowExistingTarget = true;
  ASSERT_OK(targets_->create(req));

  const auto before = map_.snapshot();
  const auto marker = store_->path() / kPhysicalConfigFileName;
  const auto saved = directory_.path() / "saved-active.toml";
  auto physical = StorageTarget::readPhysicalConfig(store_->path());
  ASSERT_OK(physical);
  ASSERT_EQ(physical->chain_id, kChainA.toUnderType());
  physical->chain_id = ChainId{83}.toUnderType();
  boost::filesystem::rename(marker, saved);
  {
    std::ofstream out(marker.c_str(), std::ios::binary | std::ios::trunc);
    ASSERT_TRUE(out.is_open());
    out << serde::toTomlString(*physical);
    out.close();
    ASSERT_TRUE(out.good());
  }
  // Keep the directory, target id, mode and UUID valid. Only the chain differs.
  auto changed = StorageTarget::readPhysicalConfig(store_->path());
  ASSERT_OK(changed);
  ASSERT_EQ(changed->chain_id, physical->chain_id);
  ASSERT_ERROR(targets_->create(req), StorageCode::kStorageInitFailed);
  ASSERT_EQ(map_.snapshot().get(), before.get());
  auto after = StorageTarget::readPhysicalConfig(store_->path());
  ASSERT_OK(after);
  ASSERT_EQ(after->chain_id, physical->chain_id);
  ASSERT_NO_FATAL_FAILURE(checkPending());

  boost::filesystem::rename(marker, directory_.path() / "changed-active.toml");
  boost::filesystem::rename(saved, marker);
  ASSERT_OK(targets_->create(req));
  ASSERT_NO_FATAL_FAILURE(checkPending());
}

TEST_F(TestLastSrvRecovery, OfflineKeepsFirstBindingAfterRoutingFailsOnAnotherTarget) {
  folly::test::TemporaryDirectory directory;
  StorageTargets::Config config;
  config.set_target_paths({directory.path()});
  config.set_target_num_per_path(2);
  config.set_allow_disk_without_uuid(true);
  StorageTargets::CreateConfig batch;
  batch.set_target_ids({kA, kB});
  batch.set_only_chunk_engine(true);
  batch.set_allow_disk_without_uuid(true);
  AtomicallyTargetMap map;
  StorageTargets targets(config, map);
  SCOPE_EXIT { map.release().reset(); };
  ASSERT_OK(targets.create(batch));

  // Claim the second prefix in the actual traversal order of this exact route.
  const auto route = recoveryRoute(PS::SERVING, 1);
  const auto &chains = route->raw()->chains;
  ASSERT_EQ(chains.size(), 2u);
  const auto firstChain = chains.begin()->first;
  const auto firstId = firstChain == kChainA ? kA : kB;
  const auto secondId = firstId == kA ? kB : kA;
  CreateTargetReq claim;
  claim.targetId = TargetId{73};
  claim.chainId = firstChain == kChainA ? kChainB : kChainA;
  claim.onlyChunkEngine = true;
  claim.allowExistingTarget = false;
  ASSERT_OK(targets.create(claim));

  {
    const auto before = map.snapshot();
    ASSERT_ERROR(map.updateRouting(route), StorageCode::kTargetStateInvalid);
    ASSERT_EQ(map.snapshot().get(), before.get());
    auto first = map.getByTargetId(firstId);
    auto second = map.getByTargetId(secondId);
    ASSERT_OK(first);
    ASSERT_OK(second);
    ASSERT_TRUE((*first)->storageTarget);
    ASSERT_TRUE((*second)->storageTarget);
    ASSERT_EQ((*first)->storageTarget->chainId(), firstChain);
    ASSERT_EQ((*second)->storageTarget->chainId(), ChainId{});
    auto disk = StorageTarget::readPhysicalConfig((*first)->path);
    ASSERT_OK(disk);
    ASSERT_EQ(disk->chain_id, firstChain.toUnderType());
  }  // Release every alias of the old map before checking wrapper expiry.
  ASSERT_OK(map.offlineTarget(firstId));
  auto retired = map.getByTargetId(firstId);
  ASSERT_OK(retired);
  ASSERT_TRUE((*retired)->unrecoverableOffline());
  ASSERT_FALSE((*retired)->storageTarget);
  ASSERT_TRUE((*retired)->weakStorageTarget.expired());
  EXPECT_EQ((*retired)->chainId, firstChain);

  claim.targetId = TargetId{74};
  claim.chainId = firstChain;
  ASSERT_ERROR(targets.create(claim), StorageCode::kStorageInitFailed);
  ASSERT_FALSE(map.getByTargetId(claim.targetId));
  ASSERT_FALSE(boost::filesystem::exists(directory.path() / "74"));
}

TEST_F(TestLastSrvRecovery, BoundReplicaRejectsMissingEngineBeforeRecreation) {
  const auto engine = directory_.path() / "engine";
  const auto path = store_->path();
  folly::test::TemporaryDirectory backup;
  const auto saved = backup.path() / "engine";
  owner_.reset();
  store_.reset();
  map_.release().reset();
  targets_.reset();

  ASSERT_TRUE(boost::filesystem::is_directory(engine / "meta"));
  boost::filesystem::rename(engine, saved);
  auto physical = StorageTarget::readPhysicalConfig(path);
  ASSERT_OK(physical);
  ASSERT_TRUE(physical->only_chunk_engine && !physical->ec_only);
  ASSERT_EQ(physical->chain_id, kChainA.toUnderType());
  {
    AtomicallyTargetMap unavailable;
    StorageTargets probe(config_, unavailable);
    SCOPE_EXIT { unavailable.release().reset(); };
    ASSERT_FALSE(probe.load(executor_));
    ASSERT_TRUE(unavailable.snapshot()->getTargets().empty());
    ASSERT_FALSE(boost::filesystem::exists(engine));
  }

  // The directory alone is not an engine. The ordinary create-if-missing
  // setting must not initialize a replacement metadata database either.
  ASSERT_TRUE(boost::filesystem::create_directory(engine));
  {
    AtomicallyTargetMap missingDB;
    StorageTargets probe(config_, missingDB);
    SCOPE_EXIT { missingDB.release().reset(); };
    ASSERT_FALSE(probe.load(executor_));
    ASSERT_TRUE(missingDB.snapshot()->getTargets().empty());
    ASSERT_FALSE(boost::filesystem::exists(engine / "meta" / "CURRENT"));
  }
  boost::filesystem::rename(engine, backup.path() / "empty-root");

  // The exact original engine must still reopen and recover both pending writes.
  boost::filesystem::rename(saved, engine);
  AtomicallyTargetMap restored;
  StorageTargets reopened(config_, restored);
  SCOPE_EXIT { restored.release().reset(); };
  ASSERT_OK(reopened.load(executor_));
  auto target = restored.getByTargetId(kA);
  ASSERT_OK(target);
  ASSERT_TRUE((*target)->storageTarget);
  auto pending = (*target)->storageTarget->uncommitted();
  ASSERT_OK(pending);
  ASSERT_EQ(pending->size(), ids_.size());
  ASSERT_OK(restored.updateRouting(recoveryRoute(PS::LASTSRV, 9)));
  ASSERT_OK(restored.updateRouting(recoveryRoute(PS::SERVING, 10)));
  ASSERT_NO_FATAL_FAILURE(checkCommitted((*target)->storageTarget, 10));
}

TEST_F(TestLastSrvRecovery, ActiveWriterBlocksOnlyItsChainUntilSameVersionRetry) {
  ASSERT_NO_FATAL_FAILURE(failRecovery());
  const auto same = recoveryRoute(PS::SERVING, 10);
  ASSERT_OK(map_.updateRouting(same));
  ASSERT_NO_FATAL_FAILURE(checkBlocked(10, LS::OFFLINE));
  auto before = map_.snapshot();
  ASSERT_FALSE(map_.addStorageTarget(store_));
  ASSERT_FALSE(targets_->loadTarget(store_->path()));
  ASSERT_EQ(map_.snapshot().get(), before.get());

  owner_.reset();
  ASSERT_OK(map_.updateRouting(same));
  {
    const VersionedChainId a{kChainA, ChainVer{10}};
    auto live = map_.getByChainId(a);
    ASSERT_OK(live);
    ASSERT_TRUE((*live)->upToDate() && (*live)->isHead && (*live)->successor);
    ASSERT_EQ((*live)->storageTarget.get(), store_.get());
    auto current = map_.snapshot();
    const auto &syncing = current->syncingChains();
    const VersionedChainId b{kChainB, ChainVer{10}};
    ASSERT_EQ(syncing.size(), 2);
    ASSERT_EQ(std::count(syncing.begin(), syncing.end(), a), 1);
    ASSERT_EQ(std::count(syncing.begin(), syncing.end(), b), 1);
    ASSERT_FALSE(before->getByChainId(a, false));
  }
  ASSERT_NO_FATAL_FAILURE(checkCommitted(store_, 10));
  const auto used = store_->usedSize();
  ASSERT_GT(used, 0u);
  ASSERT_OK(map_.updateRouting(same));
  ASSERT_EQ(store_->usedSize(), used);
  ASSERT_NO_FATAL_FAILURE(checkCommitted(store_, 10));

  // Release all snapshots and handles before closing the disk engine.
  before.reset();
  store_.reset();
  map_.release().reset();
  targets_.reset();
  AtomicallyTargetMap reopenedMap;
  StorageTargets reopened(config_, reopenedMap);
  ASSERT_OK(reopened.load(executor_));
  auto physical = reopenedMap.getByTargetId(kA);
  ASSERT_OK(physical);
  ASSERT_EQ((*physical)->storageTarget->usedSize(), used);
  ASSERT_NO_FATAL_FAILURE(checkCommitted((*physical)->storageTarget, 10));
}

TEST_F(TestLastSrvRecovery, UserOfflineTakesPrecedenceOverRetry) {
  ASSERT_NO_FATAL_FAILURE(failRecovery());
  ASSERT_OK(map_.offlineTarget(kA));
  owner_.reset();
  ASSERT_OK(map_.updateRouting(recoveryRoute(PS::SERVING, 10)));
  auto target = map_.getByTargetId(kA);
  ASSERT_OK(target);
  ASSERT_TRUE((*target)->offlineUponUserRequest);
  ASSERT_EQ((*target)->localState, LS::OFFLINE);
  ASSERT_FALSE(map_.addStorageTarget(store_));
  ASSERT_FALSE(map_.getByChainId({kChainA, ChainVer{10}}));
  ASSERT_NO_FATAL_FAILURE(checkPending());
}

TEST_F(TestLastSrvRecovery, LosingTheServingRoleCancelsLocalRetry) {
  ASSERT_NO_FATAL_FAILURE(failRecovery());
  ASSERT_OK(map_.updateRouting(recoveryRoute(PS::SYNCING, 11)));
  ASSERT_NO_FATAL_FAILURE(checkBlocked(11, LS::OFFLINE));
  owner_.reset();
  ASSERT_OK(map_.updateRouting(recoveryRoute(PS::SERVING, 12)));
  ASSERT_NO_FATAL_FAILURE(checkBlocked(12, LS::OFFLINE));
}

TEST_F(TestLastSrvRecovery, DiskOfflineTakesPrecedenceOverRetry) {
  ASSERT_NO_FATAL_FAILURE(failRecovery());
  ASSERT_OK(map_.offlineTargets(directory_.path()));
  owner_.reset();
  ASSERT_OK(map_.updateRouting(recoveryRoute(PS::SERVING, 10)));
  auto target = map_.getByTargetId(kA);
  ASSERT_OK(target);
  ASSERT_TRUE((*target)->diskError);
  ASSERT_EQ((*target)->localState, LS::OFFLINE);
  ASSERT_FALSE(map_.addStorageTarget(store_));
  ASSERT_FALSE(map_.getByChainId({kChainA, ChainVer{10}}));
  ASSERT_NO_FATAL_FAILURE(checkPending());
}

TEST_F(TestLastSrvRecovery, ReelectionRequiresANewServingGrant) {
  ASSERT_NO_FATAL_FAILURE(failRecovery());
  owner_.reset();
  ASSERT_OK(map_.updateRouting(recoveryRoute(PS::LASTSRV, 11)));
  ASSERT_NO_FATAL_FAILURE(checkBlocked(11, LS::ONLINE));
  ASSERT_OK(map_.updateRouting(recoveryRoute(PS::LASTSRV, 11)));
  ASSERT_NO_FATAL_FAILURE(checkBlocked(11, LS::ONLINE));
  ASSERT_OK(map_.updateRouting(recoveryRoute(PS::SERVING, 12)));
  auto target = map_.getByChainId({kChainA, ChainVer{12}});
  ASSERT_OK(target);
  ASSERT_TRUE((*target)->upToDate());
  ASSERT_NO_FATAL_FAILURE(checkCommitted(store_, 12));
}

TEST_F(TestLastSrvRecovery, SyncReceiverReportsPendingWritesToItsPredecessor) {
  ASSERT_NO_FATAL_FAILURE(nominate());
  owner_.reset();
  ASSERT_OK(map_.updateRouting(recoveryRoute(PS::SYNCING, 10)));
  auto receiver = map_.getByChainId({kChainA, ChainVer{10}});
  ASSERT_OK(receiver);
  ASSERT_EQ((*receiver)->localState, LS::ONLINE);
  ASSERT_EQ((*receiver)->publicState, PS::SYNCING);
  ASSERT_FALSE(map_.syncReceiveDone({kChainA, ChainVer{10}}));
  ASSERT_FALSE(store_->recordSyncStart(ChainVer{9}));
  ASSERT_TRUE(store_->recordSyncStart(ChainVer{10}));
  ASSERT_FALSE(map_.syncReceiveDone({kChainA, ChainVer{10}}));
  ASSERT_NO_FATAL_FAILURE(checkPending());
}

TEST_F(TestLastSrvRecovery, WaitingDoesNotPublishPendingWrites) {
  ASSERT_NO_FATAL_FAILURE(nominate());
  owner_.reset();
  ASSERT_OK(map_.updateRouting(recoveryRoute(PS::WAITING, 10)));
  ASSERT_FALSE(map_.getByChainId({kChainA, ChainVer{10}}));
  ASSERT_FALSE(map_.syncReceiveDone({kChainA, ChainVer{10}}));
  ASSERT_NO_FATAL_FAILURE(checkPending());
  ASSERT_OK(map_.updateRouting(recoveryRoute(PS::SERVING, 12)));
  ASSERT_NO_FATAL_FAILURE(checkBlocked(12, LS::OFFLINE));
}

TEST_F(TestLastSrvRecovery, GrantMustAdvanceTheLastServerVersion) {
  ASSERT_NO_FATAL_FAILURE(nominate());
  owner_.reset();
  ASSERT_OK(map_.updateRouting(recoveryRoute(PS::SERVING, 9)));
  ASSERT_NO_FATAL_FAILURE(checkBlocked(9, LS::OFFLINE));
}

TEST_F(TestLastSrvRecovery, ASecondServingReplicaPreventsAutonomousCommit) {
  ASSERT_NO_FATAL_FAILURE(nominate());
  owner_.reset();
  ASSERT_OK(map_.updateRouting(recoveryRoute(PS::SERVING, 10, PS::SERVING)));
  ASSERT_NO_FATAL_FAILURE(checkBlocked(10, LS::OFFLINE));
}

TEST_F(TestLastSrvRecovery, ConflictingSuccessorRolesCannotGrantRecovery) {
  ASSERT_NO_FATAL_FAILURE(nominate());
  owner_.reset();
  auto inconsistent = std::make_shared<flat::RoutingInfo>(*recoveryRoute(PS::SERVING, 10)->raw());
  inconsistent->targets.at(TargetId{91}).publicState = PS::SERVING;
  ASSERT_OK(map_.updateRouting(std::make_shared<client::RoutingInfo>(inconsistent, SteadyClock::now())));
  ASSERT_NO_FATAL_FAILURE(checkBlocked(10, LS::OFFLINE));
}

TEST_F(TestLastSrvRecovery, AQueuedPrepareCannotCrossRecovery) {
  ASSERT_NO_FATAL_FAILURE(nominate());
  ChunkEngineUpdateJob late;
  const auto id = ChunkId{7, 3};
  ASSERT_ERROR(preparePage(id, 8, late), StorageCode::kTargetOffline);
  ASSERT_OK(map_.updateRouting(recoveryRoute(PS::SERVING, 10)));
  ASSERT_ERROR(preparePage(id, 10, late), StorageCode::kTargetOffline);
  owner_.reset();
  ASSERT_OK(map_.updateRouting(recoveryRoute(PS::SERVING, 10)));
  ASSERT_ERROR(preparePage(id, 8, late), StorageClientCode::kRoutingVersionMismatch);
  ASSERT_RESULT_EQ(kAIOAlignSize, preparePage(id, 10, late));
  ASSERT_FALSE(map_.syncReceiveDone({kChainA, ChainVer{10}}));
}

TEST_F(TestLastSrvRecovery, ElectionSurvivesRetirementAndGrantBeforeReload) {
  ASSERT_NO_FATAL_FAILURE(nominate());
  owner_.reset();
  ASSERT_OK(map_.updateRouting(recoveryRoute(PS::SERVING, 10)));
  ASSERT_NO_FATAL_FAILURE(checkCommitted(store_, 10));
  const auto path = store_->path();
  const auto id = ChunkId{7, 3};
  ASSERT_RESULT_EQ(kAIOAlignSize, preparePage(id, 10, owner_));
  owner_.reset();
  ASSERT_OK(map_.updateRouting(recoveryRoute(PS::LASTSRV, 11)));
  ASSERT_FALSE(map_.getByChainId({kChainA, ChainVer{11}}));
  ASSERT_FALSE(map_.addStorageTarget(store_));
  ChunkEngineUpdateJob late;
  ASSERT_ERROR(preparePage(ChunkId{7, 4}, 10, late), StorageCode::kTargetOffline);
  auto grant = recoveryRoute(PS::SERVING, 12);
  ASSERT_OK(map_.updateRouting(grant));
  ASSERT_FALSE(map_.getByChainId({kChainA, ChainVer{12}}));
  store_.reset();
  ASSERT_OK(targets_->loadTarget(path));
  ASSERT_FALSE(map_.getByChainId({kChainA, ChainVer{12}}));
  ASSERT_OK(map_.updateRouting(grant));
  auto live = map_.getByChainId({kChainA, ChainVer{12}});
  ASSERT_OK(live);
  store_ = (*live)->storageTarget;
  auto meta = store_->queryChunk(id);
  ASSERT_OK(meta);
  ASSERT_EQ(meta->chainVer, ChainVer{12});
  ASSERT_EQ(meta->commitVer, ChunkVer{1});
  const auto data = payload(id);
  ASSERT_EQ(meta->checksum(), ChecksumInfo::create(ChecksumType::CRC32C, data.data(), data.size()));
  ASSERT_NO_FATAL_FAILURE(checkCommitted(store_, 10));
}

TEST_F(TestLastSrvRecovery, ReplicaMustFinishBothReplacementsBeforeItCanServe) {
  ASSERT_NO_FATAL_FAILURE(nominate());
  owner_.reset();
  const auto sync = recoveryRoute(PS::SYNCING, 10);
  ASSERT_OK(map_.updateRouting(sync));
  const VersionedChainId receiving{kChainA, ChainVer{10}};
  ChunkEngineUpdateJob late;
  ASSERT_ERROR(preparePage(ChunkId{7, 3}, 10, late), StorageCode::kTargetStateInvalid);
  ASSERT_TRUE(store_->recordSyncStart(receiving.chainVer));
  ASSERT_OK(map_.updateRouting(sync));
  ASSERT_NO_FATAL_FAILURE(syncOne(ids_[0], UpdateType::WRITE));
  ASSERT_ERROR(map_.syncReceiveDone(receiving), StorageCode::kTargetStateInvalid);
  ASSERT_NO_FATAL_FAILURE(syncOne(ids_[1], UpdateType::REMOVE));
  ASSERT_OK(map_.syncReceiveDone(receiving));
  ASSERT_OK(map_.syncReceiveDone(receiving));
  ASSERT_OK(map_.updateRouting(sync));
  auto synced = map_.getByChainId(receiving);
  ASSERT_OK(synced);
  ASSERT_TRUE((*synced)->upToDate());
  ASSERT_ERROR(preparePage(ChunkId{7, 3}, 10, late), StorageCode::kTargetStateInvalid);
  ASSERT_OK(map_.updateRouting(recoveryRoute(PS::SERVING, 11, PS::SERVING)));
  auto live = map_.getByChainId({kChainA, ChainVer{11}});
  ASSERT_OK(live);
  ASSERT_TRUE((*live)->upToDate());
  ASSERT_ERROR(preparePage(ChunkId{7, 3}, 10, late), StorageClientCode::kRoutingVersionMismatch);
  ASSERT_RESULT_EQ(kAIOAlignSize, preparePage(ChunkId{7, 3}, 11, late));
}

TEST_F(TestLastSrvRecovery, ANewPredecessorMayReconcileAfterTheBusyWriterDrains) {
  ASSERT_NO_FATAL_FAILURE(failRecovery());
  auto sync = recoveryRoute(PS::SYNCING, 12);
  ASSERT_OK(map_.updateRouting(sync));
  ASSERT_NO_FATAL_FAILURE(checkBlocked(12, LS::OFFLINE));
  ASSERT_TRUE(map_.snapshot()->needsRecoveryRetry());
  owner_.reset();
  ASSERT_OK(map_.updateRouting(sync));
  ASSERT_FALSE(map_.snapshot()->needsRecoveryRetry());
  const VersionedChainId id{kChainA, ChainVer{12}};
  auto receiver = map_.getByChainId(id);
  ASSERT_OK(receiver);
  ASSERT_EQ((*receiver)->localState, LS::ONLINE);
  ASSERT_TRUE(store_->recordSyncStart(id.chainVer));
  ASSERT_FALSE(map_.syncReceiveDone(id));
  ASSERT_NO_FATAL_FAILURE(checkPending());
  ASSERT_OK(map_.updateRouting(recoveryRoute(PS::SERVING, 13)));
  ASSERT_NO_FATAL_FAILURE(checkBlocked(13, LS::OFFLINE));
}

TEST_F(TestLastSrvRecovery, AnOfflinePrefixCannotAcquireASecondPhysicalOwner) {
  CreateTargetReq other;
  other.chainId = kChainA;
  other.targetId = TargetId{73};
  other.onlyChunkEngine = true;
  other.allowExistingTarget = false;
  auto path = directory_.path() / "73";
  auto rejected = [&] {
    ASSERT_ERROR(targets_->create(other), StorageCode::kStorageInitFailed);
    ASSERT_FALSE(boost::filesystem::exists(path));
    ASSERT_FALSE(map_.getByTargetId(other.targetId));
    ASSERT_NO_FATAL_FAILURE(checkPending());
  };
  ASSERT_NO_FATAL_FAILURE(rejected());
  ASSERT_NO_FATAL_FAILURE(nominate());
  ASSERT_NO_FATAL_FAILURE(rejected());
  ASSERT_OK(map_.updateRouting(recoveryRoute(PS::SERVING, 10)));
  ASSERT_NO_FATAL_FAILURE(checkBlocked(10, LS::OFFLINE));
  ASSERT_NO_FATAL_FAILURE(rejected());
  ASSERT_FALSE(map_.removeTarget(kA));
}

TEST_F(TestLastSrvRecovery, ShutdownAllowsTheSecondCandidateToWinWithoutPublishingTheFirst) {
  // Drive the actual management transitions on two separate disk engines.
  folly::test::TemporaryDirectory other;
  StorageTargets::Config config;
  config.set_target_paths({other.path()});
  config.set_allow_disk_without_uuid(true);
  AtomicallyTargetMap peer;
  StorageTargets targets(config, peer);
  ASSERT_OK(targets.load(executor_));
  CreateTargetReq req;
  req.chainId = kChainA;
  req.targetId = TargetId{91};
  req.onlyChunkEngine = true;
  ASSERT_OK(targets.create(req));

  auto update = [&](const auto &members, uint32_t version) {
    auto raw = std::make_shared<flat::RoutingInfo>(*recoveryRoute(PS::LASTSRV, version)->raw());
    auto &chain = raw->chains.at(kChainA);
    chain.targets.clear();
    for (const auto &member : members) {
      chain.targets.push_back(member);
      raw->targets.at(member.targetId).publicState = member.publicState;
    }
    auto route = std::make_shared<client::RoutingInfo>(raw, SteadyClock::now());
    ASSERT_OK(map_.updateRouting(route));
    ASSERT_OK(peer.updateRouting(route));
  };
  auto running = recoveryRoute(PS::SERVING, 8, PS::SERVING);
  auto candidates = mgmtd::shutdownChain(running->raw()->chains.at(kChainA).targets);
  ASSERT_EQ(candidates.size(), 2);
  ASSERT_NO_FATAL_FAILURE(update(candidates, 9));
  for (const auto &member : candidates) {
    ASSERT_EQ(member.publicState, PS::LASTSRV);
    const auto &map = member.targetId == kA ? map_ : peer;
    auto local = map.getByTargetId(member.targetId);
    ASSERT_OK(local);
    ASSERT_EQ((*local)->localState, LS::ONLINE);
    ASSERT_FALSE(map.getByChainId({kChainA, ChainVer{9}}));
  }
  auto elected = mgmtd::generateNewChain({{candidates[0], LS::OFFLINE}, {candidates[1], LS::ONLINE}});
  ASSERT_EQ(elected.size(), 2);
  ASSERT_EQ(elected.front().targetId, req.targetId);
  ASSERT_EQ(elected.front().publicState, PS::SERVING);
  ASSERT_EQ(elected.back().publicState, PS::OFFLINE);
  ASSERT_NO_FATAL_FAILURE(update(elected, 10));
  auto head = peer.getByChainId({kChainA, ChainVer{10}});
  ASSERT_OK(head);
  ASSERT_TRUE((*head)->upToDate() && (*head)->isHead);
  auto lost = map_.getByTargetId(kA);
  ASSERT_OK(lost);
  ASSERT_EQ((*lost)->localState, LS::ONLINE);
  ASSERT_FALSE(map_.getByChainId({kChainA, ChainVer{10}}));
  ASSERT_NO_FATAL_FAILURE(checkPending());

  owner_.reset();
  elected.front().localState = (*head)->localState;
  elected.back().localState = (*lost)->localState;
  auto next = mgmtd::generateNewChain(elected);
  ASSERT_EQ(next.size(), 2);
  ASSERT_EQ(next.back().publicState, PS::SYNCING);
  ASSERT_NO_FATAL_FAILURE(update(next, 11));
  ASSERT_OK(map_.getByChainId({kChainA, ChainVer{11}}));
  ASSERT_FALSE(map_.syncReceiveDone({kChainA, ChainVer{11}}));
  ASSERT_NO_FATAL_FAILURE(checkPending());
}

TEST_F(TestLastSrvRecovery, FirstBindingChecksUnroutedAndReservedPrefixesBeforeWritingConfig) {
  folly::test::TemporaryDirectory directory;
  StorageTargets::Config config;
  config.set_target_paths({directory.path()});
  config.set_target_num_per_path(2);
  config.set_allow_disk_without_uuid(true);
  StorageTargets::CreateConfig batch;
  batch.set_target_ids({kA, kB});
  batch.set_only_chunk_engine(true);
  batch.set_allow_disk_without_uuid(true);
  AtomicallyTargetMap map;
  StorageTargets targets(config, map);
  ASSERT_OK(targets.create(batch));
  auto route = [](TargetId id, ChainId chainId, uint32_t version) {
    auto raw = std::make_shared<flat::RoutingInfo>();
    raw->routingInfoVersion = flat::RoutingInfoVersion{version};
    auto &info = raw->targets[id];
    info.targetId = id;
    info.chainId = chainId;
    info.publicState = PS::SERVING;
    auto &chain = raw->chains[chainId];
    chain.chainId = chainId;
    chain.chainVersion = ChainVer{1};
    chain.targets.push_back(flat::ChainTargetInfo::create(id, PS::SERVING));
    return std::make_shared<client::RoutingInfo>(raw, SteadyClock::now());
  };
  auto b = map.getByTargetId(kB);
  ASSERT_OK(b);
  auto check = [&](ChainId expected) {
    const auto &store = (*b)->storageTarget;
    ASSERT_EQ(store->chainId(), expected);
    auto config = StorageTarget::readPhysicalConfig(store->path());
    ASSERT_OK(config);
    ASSERT_EQ(config->chain_id, expected.toUnderType());
  };
  ASSERT_NO_FATAL_FAILURE(check(ChainId{}));
  ASSERT_OK(map.updateRouting(route(kA, kChainA, 1)));
  auto before = map.snapshot();
  ASSERT_ERROR(map.updateRouting(route(kB, kChainA, 2)), StorageCode::kTargetStateInvalid);
  ASSERT_EQ(map.snapshot().get(), before.get());
  ASSERT_NO_FATAL_FAILURE(check(ChainId{}));
  TargetMap::PendingCreates pending;
  pending.emplace(kChainB, TargetId{74});
  auto next = route(kB, kChainB, 3);
  ASSERT_ERROR(before->clone()->updateRouting(next, TargetMap::RoutingMode::Apply, pending),
               StorageCode::kTargetStateInvalid);
  ASSERT_NO_FATAL_FAILURE(check(ChainId{}));
  ASSERT_OK(map.updateRouting(next));
  ASSERT_NO_FATAL_FAILURE(check(kChainB));
}

TEST_F(TestLastSrvRecovery, EngineRemovalRequiresQuiescentAndSettledPrefix) {
  const auto path = store_->path();
  ASSERT_OK(map_.offlineTarget(kA));
  store_.reset();
  {
    auto retired = map_.getByTargetId(kA);
    ASSERT_OK(retired);
    ASSERT_TRUE((*retired)->weakStorageTarget.expired());
    ASSERT_TRUE((*retired)->unrecoverableOffline());
  }
  ASSERT_NE(owner_.chunk(), nullptr);
  ASSERT_ERROR(targets_->removeChunkEngineTarget(kChainA, 0), StorageCode::kChunkMetadataSetError);
  owner_.reset();
  ASSERT_ERROR(targets_->removeChunkEngineTarget(kChainA, 0), StorageCode::kChunkMetadataSetError);
  ASSERT_TRUE(boost::filesystem::exists(path / kPhysicalConfigFileName));

  map_.release().reset();
  targets_.reset();
  AtomicallyTargetMap reopenedMap;
  StorageTargets reopened(config_, reopenedMap);
  ASSERT_OK(reopened.load(executor_));
  auto restored = reopenedMap.getByTargetId(kA);
  ASSERT_OK(restored);
  auto pending = (*restored)->storageTarget->uncommitted();
  ASSERT_OK(pending);
  ASSERT_EQ(pending->size(), ids_.size());
  ASSERT_OK(reopenedMap.updateRouting(recoveryRoute(PS::LASTSRV, 9)));
  ASSERT_OK(reopenedMap.updateRouting(recoveryRoute(PS::SERVING, 10)));
  ASSERT_NO_FATAL_FAILURE(checkCommitted((*restored)->storageTarget, 10));
}

TEST_F(TestLastSrvRecovery, RecreateRejectsOrphanLogButAllowsReopeningItsOwner) {
  const auto path = store_->path();
  const auto marker = path / kPhysicalConfigFileName;
  const auto parked = directory_.path() / "saved-replica-config";
  CreateTargetReq request;
  request.targetId = kA;
  request.chainId = kChainA;
  request.onlyChunkEngine = true;
  request.allowExistingTarget = true;
  ASSERT_OK(targets_->create(request));
  ASSERT_NO_FATAL_FAILURE(checkPending());
  owner_.reset();
  ASSERT_OK(map_.offlineTarget(kA));
  store_.reset();
  // Simulate a pre-upgrade deletion that forgot the pending engine record.
  ASSERT_OK(map_.removeTarget(kA));
  boost::filesystem::rename(marker, parked);
  ASSERT_ERROR(targets_->create(request), StorageCode::kStorageInitFailed);
  ASSERT_FALSE(boost::filesystem::exists(marker));
  ASSERT_FALSE(map_.getByTargetId(kA));

  boost::filesystem::rename(parked, marker);
  ASSERT_OK(targets_->create(request));
  auto restored = map_.getByTargetId(kA);
  ASSERT_OK(restored);
  store_ = (*restored)->storageTarget;
  ASSERT_NO_FATAL_FAILURE(checkPending());
}

TEST_F(TestLastSrvRecovery, FreshReplicaCannotInheritUnownedCommittedChunks) {
  owner_.reset();
  ASSERT_OK(store_->resetUncommitted(ChainVer{10}));
  ASSERT_NO_FATAL_FAILURE(checkCommitted(store_, 10));
  const auto marker = store_->path() / kPhysicalConfigFileName;
  const auto parked = directory_.path() / "saved-replica-config";
  ASSERT_OK(map_.offlineTarget(kA));
  store_.reset();
  ASSERT_OK(map_.removeTarget(kA));
  boost::filesystem::rename(marker, parked);
  CreateTargetReq other;
  other.targetId = TargetId{73};
  other.chainId = kChainA;
  other.onlyChunkEngine = true;
  other.allowExistingTarget = false;
  ASSERT_ERROR(targets_->create(other), StorageCode::kStorageInitFailed);
  ASSERT_FALSE(boost::filesystem::exists(directory_.path() / "73"));
  boost::filesystem::rename(parked, marker);
  ASSERT_OK(targets_->loadTarget(marker.parent_path()));
  auto restored = map_.getByTargetId(kA);
  ASSERT_OK(restored);
  ASSERT_NO_FATAL_FAILURE(checkCommitted((*restored)->storageTarget, 10));
}

TEST_F(TestLastSrvRecovery, FirstBindingRejectsAnOrphanedPrefixAfterEngineReopen) {
  const auto path = store_->path();
  owner_.reset();
  store_.reset();
  map_.release().reset();
  targets_.reset();
  boost::filesystem::rename(path / kPhysicalConfigFileName, directory_.path() / "saved-replica-config");

  config_.set_target_num_per_path(1);
  StorageTargets::CreateConfig batch;
  batch.set_target_ids({kA});
  batch.set_only_chunk_engine(true);
  batch.set_allow_disk_without_uuid(true);
  AtomicallyTargetMap reopenedMap;
  StorageTargets reopened(config_, reopenedMap);
  ASSERT_OK(reopened.create(batch));
  auto before = reopenedMap.snapshot();
  auto unbound = reopenedMap.getByTargetId(kA);
  ASSERT_OK(unbound);
  ASSERT_EQ((*unbound)->storageTarget->chainId(), ChainId{});
  ASSERT_ERROR(reopenedMap.updateRouting(recoveryRoute(PS::SERVING, 1)), StorageCode::kStorageInitFailed);
  ASSERT_EQ(before.get(), reopenedMap.snapshot().get());
  auto config = StorageTarget::readPhysicalConfig(path);
  ASSERT_OK(config);
  ASSERT_EQ(config->chain_id, 0u);
  ASSERT_EQ((*unbound)->storageTarget->chainId(), ChainId{});
}

TEST_F(TestLastSrvRecovery, PrepareCannotUseAnotherPhysicalPrefixOnTheSameDisk) {
  auto neighbour = map_.getByTargetId(kB);
  ASSERT_OK(neighbour);
  auto original = std::exchange(store_, (*neighbour)->storageTarget);
  ChunkEngineUpdateJob owner;
  const auto result = preparePage(ChunkId{7, 3}, 8, owner);
  store_ = std::move(original);
  ASSERT_ERROR(result, StorageCode::kTargetStateInvalid);
  ASSERT_EQ(owner.chunk(), nullptr);
  ASSERT_NO_FATAL_FAILURE(checkPending());
}

TEST_F(TestLastSrvRecovery, StartupPreviewCannotPauseOrCommitTheSharedEngine) {
  auto probe = map_.snapshot()->clone();
  ASSERT_OK(probe->updateRouting(recoveryRoute(PS::LASTSRV, 9), TargetMap::RoutingMode::Preview));
  owner_.reset();
  ASSERT_OK(probe->updateRouting(recoveryRoute(PS::SERVING, 10), TargetMap::RoutingMode::Preview));
  ASSERT_NO_FATAL_FAILURE(checkPending());
  ChunkEngineUpdateJob fresh;
  ASSERT_RESULT_EQ(kAIOAlignSize, preparePage(ChunkId{7, 3}, 8, fresh));
}

}  // namespace
}  // namespace hf3fs::storage
