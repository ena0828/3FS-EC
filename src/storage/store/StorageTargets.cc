#include "storage/store/StorageTargets.h"

#include <boost/filesystem/operations.hpp>
#include <fcntl.h>
#include <folly/ScopeGuard.h>
#include <folly/experimental/coro/BlockingWait.h>
#include <folly/experimental/coro/Collect.h>
#include <folly/experimental/coro/Sleep.h>
#include <folly/experimental/coro/Task.h>
#include <memory>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>
#include <unordered_map>

#include "chunk_engine/src/cxx.rs.h"
#include "common/monitor/Sample.h"
#include "common/utils/CPUExecutorGroup.h"
#include "common/utils/Duration.h"
#include "common/utils/LogCommands.h"
#include "common/utils/Result.h"
#include "common/utils/SysResource.h"
#include "storage/service/Components.h"

namespace hf3fs::storage {
namespace {

bool pathPresent(const Path &path) { return boost::filesystem::exists(path) || boost::filesystem::is_symlink(path); }

Result<Void> syncRootFd(int fd, const Path &path) {
  while (::fsync(fd) != 0) {
    if (errno == EINTR) continue;
    return makeError(StorageCode::kStorageInitFailed, fmt::format("sync {} failed: {}", path, errno));
  }
  return Void{};
}

Result<Void> syncRetirementPath(const Path &path, bool directory) {
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | (directory ? O_DIRECTORY : 0));
  if (fd < 0) {
    return makeError(StorageCode::kStorageInitFailed, fmt::format("open {} for retirement failed: {}", path, errno));
  }
  SCOPE_EXIT { ::close(fd); };
  struct stat info {};
  if (::fstat(fd, &info) != 0 || (directory ? !S_ISDIR(info.st_mode) : !S_ISREG(info.st_mode))) {
    return makeError(StorageCode::kStorageInitFailed, "unexpected retirement path type");
  }
  return syncRootFd(fd, path);
}

Result<Void> retireReplicaOnDisk(chunk_engine::Engine &engine, const Target &target) {
  const auto &path = target.path;
  const auto active = path / kPhysicalConfigFileName;
  const auto retired = path / kRetiringReplicaConfig;
  // Retry after remove_all succeeded but the final parent sync failed.
  if (!pathPresent(path) ||
      (!boost::filesystem::is_symlink(path) && boost::filesystem::is_directory(path) &&
       boost::filesystem::is_empty(path))) {
    return ChunkEngine::checkFreshPrefix(&engine, target.chainId);
  }
  if (boost::filesystem::is_symlink(path)) {
    return makeError(StorageCode::kStorageInitFailed, "expected a physical replica directory");
  }
  CHECK_RESULT(config, StorageTarget::readPhysicalConfig(path));
  if (config.ec_only || !config.only_chunk_engine || config.target_id != target.targetId.toUnderType() ||
      config.chain_id != target.chainId.toUnderType()) {
    return makeError(StorageCode::kStorageInitFailed, "physical retirement identity differs");
  }
  rust::Slice<const uint8_t> prefix{reinterpret_cast<const uint8_t *>(&target.chainId), sizeof(target.chainId)};
  std::string error;
  engine.check_retiring_raw_prefix(prefix, error);
  if (!error.empty()) return makeError(StorageCode::kChunkMetadataSetError, std::move(error));

  // A restart after any committed batch must observe the retired name.
  // Preserve the old config contents for UUID and owner verification.
  if (!pathPresent(retired)) {
    RETURN_ON_ERROR(syncRetirementPath(active, false));
    boost::system::error_code ec;
    boost::filesystem::rename(active, retired, ec);
    if (ec.failed()) return makeError(StorageCode::kStorageInitFailed, ec.message());
  } else {
    RETURN_ON_ERROR(syncRetirementPath(retired, false));
  }
  RETURN_ON_ERROR(syncRetirementPath(path, true));
  RETURN_ON_ERROR(syncRetirementPath(path.parent_path(), true));
  return ChunkEngine::removeAllChunks(engine, target.chainId);
}

Result<Void> validateEcRootMarker(const Path &marker, std::string_view expected = kEcEngineRootMarker) {
  const int fd = ::open(marker.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) {
    return makeError(StorageCode::kStorageInitFailed, fmt::format("open EC root marker {} failed: {}", marker, errno));
  }
  SCOPE_EXIT { ::close(fd); };
  struct stat info {};
  if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_size != static_cast<off_t>(expected.size())) {
    return makeError(StorageCode::kStorageInitFailed, "EC root marker must be a regular file with the exact format");
  }
  std::string bytes(expected.size(), '\0');
  size_t offset = 0;
  while (offset != bytes.size()) {
    const auto count = ::read(fd, bytes.data() + offset, bytes.size() - offset);
    if (count < 0 && errno == EINTR) continue;
    if (count <= 0) return makeError(StorageCode::kStorageInitFailed, "cannot read the complete EC root marker");
    offset += static_cast<size_t>(count);
  }
  if (bytes != expected) return makeError(StorageCode::kStorageInitFailed, "EC root marker contents mismatch");
  return syncRootFd(fd, marker);
}

Result<Void> createEcRootMarker(const Path &marker, std::string_view bytes = kEcEngineRootMarker) {
  const int fd = ::open(marker.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
  if (fd < 0) {
    return makeError(StorageCode::kStorageInitFailed,
                     fmt::format("create EC root marker {} failed: {}", marker, errno));
  }
  SCOPE_EXIT { ::close(fd); };
  while (!bytes.empty()) {
    const auto count = ::write(fd, bytes.data(), bytes.size());
    if (count < 0 && errno == EINTR) continue;
    if (count <= 0) return makeError(StorageCode::kStorageInitFailed, "cannot write the complete EC root marker");
    bytes.remove_prefix(static_cast<size_t>(count));
  }
  return syncRootFd(fd, marker);
}

struct EngineRoot {
  Path path;
  bool hasBoundReplica = false;
};

// Run before opening any engine: opening RocksDB already performs recovery.
// This protects EC roots from the old root/engine layout without depending on
// the old executable understanding any new target or engine format field.
// V2 opens only through the owned staging facade, which restores all
// persistent reservations before exposing any data or admission operation.
Result<EngineRoot> prepareEngineRoot(const Path &root, bool ecOnly, bool stagingV2, bool exactGc) {
  constexpr std::string_view v2Marker = "3FS_EC_ENGINE_ROOT_V2\n";
  constexpr std::string_view v3Marker = "3FS_EC_ENGINE_ROOT_V3_GC\n";
  const std::string_view v1BlockerBytes =
      exactGc ? "3FS_EC_ENGINE_V1_BLOCKED_BY_V3_GC\n" : "3FS_EC_ENGINE_V1_BLOCKED_BY_V2\n";
  if (exactGc && (!ecOnly || !stagingV2)) {
    return makeError(StorageCode::kStorageInitFailed, "exact GC format requires EC-only staging mode");
  }
  if (stagingV2 && !ecOnly) {
    return makeError(StorageCode::kStorageInitFailed, "staging requires an EC-only process");
  }
  const auto legacyEngine = root / "engine";
  const auto v1Blocker = root / "engine-ec-v1";
  const auto v2Engine = root / "engine-ec-v2";
  const auto ecEngine = stagingV2 ? v2Engine : root / kEcEngineDirectoryName;
  const std::string_view expectedMarker = exactGc ? v3Marker : stagingV2 ? v2Marker : kEcEngineRootMarker;
  if (ecOnly) {
    if (!boost::filesystem::is_directory(root) || boost::filesystem::is_symlink(root)) {
      return makeError(StorageCode::kStorageInitFailed, "EC target root must be a real directory");
    }
    if (!pathPresent(legacyEngine)) {
      if (!boost::filesystem::is_empty(root)) {
        return makeError(StorageCode::kStorageInitFailed,
                         "unmarked EC target root must be empty; migration is forbidden");
      }
      RETURN_ON_ERROR(createEcRootMarker(legacyEngine, expectedMarker));
    } else {
      RETURN_ON_ERROR(validateEcRootMarker(legacyEngine, expectedMarker));
    }
    if (stagingV2) {
      if (!pathPresent(v1Blocker)) {
        // A crash between writing the two blockers is recoverable only before
        // engine creation. Never repurpose an existing V1 engine directory.
        if (pathPresent(v2Engine)) {
          return makeError(StorageCode::kStorageInitFailed, "V2 engine has lost its V1 downgrade blocker");
        }
        for (const auto &entry : boost::filesystem::directory_iterator(root)) {
          if (entry.path() != legacyEngine) {
            return makeError(StorageCode::kStorageInitFailed, "incomplete V2 root contains unexpected entries");
          }
        }
        RETURN_ON_ERROR(createEcRootMarker(v1Blocker, v1BlockerBytes));
      } else {
        RETURN_ON_ERROR(validateEcRootMarker(v1Blocker, v1BlockerBytes));
      }
    } else if (pathPresent(v2Engine)) {
      return makeError(StorageCode::kStorageInitFailed, "V1 process cannot open a V2 staging root");
    }
    const bool hasEngine = pathPresent(ecEngine);
    if (hasEngine && (!boost::filesystem::is_directory(ecEngine) || boost::filesystem::is_symlink(ecEngine))) {
      return makeError(StorageCode::kStorageInitFailed, "EC engine path must be a real directory");
    }
    for (const auto &entry : boost::filesystem::directory_iterator(root)) {
      const auto &path = entry.path();
      if (path == legacyEngine || path == ecEngine || (stagingV2 && path == v1Blocker)) continue;
      if (path.filename() == ".hf3fs_check" && boost::filesystem::is_regular_file(path) &&
          !boost::filesystem::is_symlink(path))
        continue;
      if (!hasEngine || !boost::filesystem::is_directory(path) || boost::filesystem::is_symlink(path)) {
        return makeError(StorageCode::kStorageInitFailed,
                         "EC root contains an unexpected entry or has lost its engine");
      }
      CHECK_RESULT(config, StorageTarget::readPhysicalConfig(path));
      if (!config.ec_only || config.ec_staging_v2 != stagingV2 || config.ec_exact_gc != exactGc ||
          path.filename().string() != std::to_string(config.target_id)) {
        return makeError(StorageCode::kStorageInitFailed, "EC root contains a legacy or mismatched target");
      }
    }
    const int fd = ::open(root.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return makeError(StorageCode::kStorageInitFailed, "cannot open EC root directory for synchronization");
    SCOPE_EXIT { ::close(fd); };
    RETURN_ON_ERROR(syncRootFd(fd, root));
    return EngineRoot{ecEngine};
  }
  if (pathPresent(v2Engine) || pathPresent(ecEngine) ||
      (pathPresent(legacyEngine) &&
       (!boost::filesystem::is_directory(legacyEngine) || boost::filesystem::is_symlink(legacyEngine)))) {
    return makeError(StorageCode::kStorageInitFailed, "legacy mode cannot open an EC or incompatible engine root");
  }
  bool hasBoundReplica = false;
  for (const auto &entry : boost::filesystem::directory_iterator(root)) {
    const auto &path = entry.path();
    if (path == legacyEngine || !boost::filesystem::is_directory(path)) continue;
    if (pathPresent(path / kPhysicalConfigFileName) || pathPresent(path / kEcPhysicalConfigFileName) ||
        pathPresent(path / kRetiringReplicaConfig)) {
      CHECK_RESULT(config, StorageTarget::readPhysicalConfig(path));
      if (config.ec_only) return makeError(StorageCode::kStorageInitFailed, "legacy process cannot load an EC target");
      hasBoundReplica |= config.only_chunk_engine && config.chain_id != 0;
    }
  }
  if (hasBoundReplica && !pathPresent(legacyEngine)) {
    return makeError(StorageCode::kStorageInitFailed, "bound replica has no engine directory");
  }
  return EngineRoot{legacyEngine, hasBoundReplica};
}

}  // namespace

using namespace std::chrono_literals;

StorageTargets::~StorageTargets() { void(); }

Result<Void> StorageTargets::init(CPUExecutorGroup &executor) {
  if (config_.ec_exact_gc() && (!config_.ec_only() || !config_.ec_staging_v2())) {
    return makeError(StorageCode::kStorageInitFailed, "exact GC format requires EC-only staging mode");
  }
  auto diskInfoResult = SysResource::scanDiskInfo();
  RETURN_AND_LOG_ON_ERROR(diskInfoResult);
  std::unordered_map<uint32_t, std::string> deviceIdToManufacturer;
  for (auto &info : *diskInfoResult) {
    deviceIdToManufacturer[info.deviceId] = info.manufacturer;
  }

  targetPaths_ = config_.target_paths();
  for (auto &path : targetPaths_) {
    struct stat st;
    int succ = ::stat(path.c_str(), &st);
    if (succ != 0) {
      auto msg = fmt::format("stat {} failed: {}", path, errno);
      XLOG(ERR, msg);
      return makeError(StorageCode::kStorageStatFailed, std::move(msg));
    }
    manufacturers_.push_back(deviceIdToManufacturer[st.st_dev]);
  }

  uint32_t i = 0;
  for (auto &path : targetPaths_) {
    pathToDiskIndex_[path] = i++;
  }

  std::vector<folly::coro::TaskWithExecutor<Result<rust::Box<chunk_engine::Engine>>>> tasks;
  std::vector<EngineRoot> enginePaths;
  for (auto &path : targetPaths_) {
    CHECK_RESULT(enginePath,
                 prepareEngineRoot(path, config_.ec_only(), config_.ec_staging_v2(), config_.ec_exact_gc()));
    enginePaths.push_back(std::move(enginePath));
  }
  if (config_.ec_staging_v2()) {
    for (const auto &root : enginePaths) {
      const auto &path = root.path;
      const bool create = !boost::filesystem::exists(path);
      CHECK_RESULT(
          engine,
          config_.ec_exact_gc() ? EcStagingEngine::openExactGc(path, create) : EcStagingEngine::open(path, create));
      CHECK_RESULT(format, engine->actualDiskFormat());
      if (format != (config_.ec_exact_gc() ? 3 : 2)) {
        return makeError(StorageCode::kStorageInitFailed, "opened staging format differs from process mode");
      }
      stagingEngines_.push_back(std::move(engine));
    }
    return Void{};
  }
  for (const auto &root : enginePaths) {
    const auto &engine_path = root.path;
    // A binding outlives the process. An empty replacement DB could make
    // pending work or committed data disappear during replica recovery.
    const bool create = !root.hasBoundReplica &&
                        (!boost::filesystem::exists(engine_path) || (!config_.ec_only() && config_.create_engine_path()));
    tasks.push_back(folly::coro::co_invoke([engine_path, create]() -> CoTryTask<rust::Box<chunk_engine::Engine>> {
                      std::string error;
                      auto engine = chunk_engine::create(engine_path.c_str(), create, sizeof(ChainId), error);
                      if (!error.empty()) {
                        co_return makeError(StorageCode::kStorageStatFailed, std::move(error));
                      }
                      co_return rust::Box<chunk_engine::Engine>::from_raw(engine);
                    }).scheduleOn(&executor.pickNext()));
  }

  auto results = folly::coro::blockingWait(folly::coro::collectAllRange(std::move(tasks)));
  for (auto &result : results) {
    RETURN_AND_LOG_ON_ERROR(result);
    engines_.push_back(std::move(result.value()));
  }

  return Void{};
}

chunk_engine::RawEcStageTrimResult StorageTargets::trimEmptyGroups(
    const chunk_engine::RawEcStageTrimLimits &limits) const {
  chunk_engine::RawEcStageTrimResult result{};
  result.report.complete = true;
  if (!config_.ec_only() || !config_.ec_staging_v2() || !config_.ec_exact_gc() || limits.max_groups == 0 ||
      limits.max_groups > 64 || limits.max_bytes == 0 || limits.max_bytes > (64ULL << 30) ||
      limits.keep_empty_groups > 1024) {
    result.status.error_code = StatusCode::kInvalidArg;
    result.status.error = rust::String("invalid exact-GC trim profile or round budget");
    return result;
  }
  auto lock = std::unique_lock(trimRoundMutex_, std::try_to_lock);
  if (!lock.owns_lock()) {
    result.status.error_code = 7012;
    result.status.error = rust::String("another trim round still owns synchronous I/O");
    return result;
  }
  if (stagingEngines_.empty()) return result;
  const auto first = trimDiskCursor_++ % stagingEngines_.size();
  for (size_t offset = 0; offset < stagingEngines_.size(); ++offset) {
    if (result.report.attempted_groups == limits.max_groups || result.report.charged_bytes == limits.max_bytes) break;
    const auto index = (first + offset) % stagingEngines_.size();
    const chunk_engine::RawEcStageTrimLimits remaining{limits.max_groups - result.report.attempted_groups,
                                                       limits.max_bytes - result.report.charged_bytes,
                                                       limits.keep_empty_groups};
    auto disk = stagingEngines_[index]->trimEmptyGroups(remaining);
    auto &sum = result.report;
    const auto &part = disk.report;
    sum.attempted_groups += part.attempted_groups;
    sum.charged_bytes += part.charged_bytes;
    sum.punch_confirmed_groups += part.punch_confirmed_groups;
    sum.punch_confirmed_bytes += part.punch_confirmed_bytes;
    sum.withdrawn_preallocation_bytes += part.withdrawn_preallocation_bytes;
    sum.unconfirmed_extent_bytes += part.unconfirmed_extent_bytes;
    sum.reconciled_groups += part.reconciled_groups;
    sum.quarantined_groups += part.quarantined_groups;
    sum.busy_classes += part.busy_classes;
    sum.oversized_classes += part.oversized_classes;
    sum.unsupported_groups += part.unsupported_groups;
    if (part.os_errno) sum.os_errno = part.os_errno;
    sum.complete = sum.complete && part.complete;
    if (disk.status.error_code || !part.complete) {
      result.status = std::move(disk.status);
      if (!result.status.error_code) {
        result.status.error_code = 4085;
        result.status.error = rust::String("incomplete trim result");
      }
      return result;
    }
  }
  return result;
}

Result<chunk_engine::RawUsedSize> StorageTargets::physicalUsedSize(uint32_t diskIndex) const {
  if (diskIndex >= targetPaths_.size()) return makeError(StatusCode::kInvalidArg, "invalid disk index");
  if (config_.ec_staging_v2()) {
    if (diskIndex >= stagingEngines_.size() || !stagingEngines_[diskIndex])
      return makeError(StorageCode::kStorageInitFailed, "V2 disk engine is not loaded");
    return stagingEngines_[diskIndex]->physicalUsedSize();
  }
  if (diskIndex >= engines_.size()) return makeError(StorageCode::kStorageInitFailed, "disk engine is not loaded");
  return engines_[diskIndex]->raw_used_size();
}
Result<chunk_engine::Metrics> StorageTargets::sampleEngineMetrics(uint32_t diskIndex) const {
  if (diskIndex >= targetPaths_.size()) return makeError(StatusCode::kInvalidArg, "invalid disk index");
  if (config_.ec_staging_v2()) {
    if (diskIndex >= stagingEngines_.size() || !stagingEngines_[diskIndex])
      return makeError(StorageCode::kStorageInitFailed, "V2 disk engine is not loaded");
    return stagingEngines_[diskIndex]->sampleMetrics();
  }
  if (diskIndex >= engines_.size()) return makeError(StorageCode::kStorageInitFailed, "disk engine is not loaded");
  return engines_[diskIndex]->get_metrics();
}
Result<Void> StorageTargets::setAllowToAllocate(uint32_t diskIndex, bool allow) const {
  if (diskIndex >= targetPaths_.size()) return makeError(StatusCode::kInvalidArg, "invalid disk index");
  if (config_.ec_staging_v2()) {
    if (diskIndex >= stagingEngines_.size() || !stagingEngines_[diskIndex])
      return makeError(StorageCode::kStorageInitFailed, "V2 disk engine is not loaded");
    return stagingEngines_[diskIndex]->setAllowToAllocate(allow);
  }
  if (diskIndex >= engines_.size()) return makeError(StorageCode::kStorageInitFailed, "disk engine is not loaded");
  engines_[diskIndex]->set_allow_to_allocate(allow);
  return Void{};
}

Result<Void> StorageTargets::create(const CreateConfig &createConfig) {
  if (config_.ec_only()) {
    return makeError(StorageCode::kStorageInitFailed, "legacy batch creation is forbidden in an EC-only process");
  }
  CPUExecutorGroup executor(1, "Creator");
  RETURN_AND_LOG_ON_ERROR(init(executor));
  auto targetPaths = config_.target_paths();
  auto targetNumPerPath = config_.target_num_per_path();
  auto targetIdSize = createConfig.target_ids().size();
  if (targetPaths.empty()) {
    auto msg = fmt::format("List of target path is empty");
    XLOG(ERR, msg);
    return makeError(StorageCode::kStorageInitFailed, std::move(msg));
  }
  if (targetNumPerPath == 0) {
    auto msg = fmt::format("Target num per path is 0!");
    XLOG(ERR, msg);
    return makeError(StorageCode::kStorageInitFailed, std::move(msg));
  }
  if (targetPaths.size() * targetNumPerPath != targetIdSize) {
    auto msg = fmt::format("Unable to arrange target. path size {}, target num per path {}, target id size {}",
                           targetPaths.size(),
                           targetNumPerPath,
                           targetIdSize);
    XLOG(ERR, msg);
    return makeError(StorageCode::kStorageInitFailed, msg);
  }

  size_t idx = 0;
  for (auto &targetId : createConfig.target_ids()) {
    auto diskIndex = idx / targetNumPerPath;
    auto storageTarget = StorageTarget::enable_shared_from_this::create(config_.storage_target(),
                                                                        globalFileStore_,
                                                                        diskIndex,
                                                                        &*engines_[diskIndex]);
    PhysicalConfig targetConfig;
    targetConfig.path = targetPaths[diskIndex] / std::to_string(targetId);
    targetConfig.target_id = targetId;
    targetConfig.allow_disk_without_uuid = createConfig.allow_disk_without_uuid();
    targetConfig.allow_existing_targets = createConfig.allow_existing_targets();
    targetConfig.physical_file_count = createConfig.physical_file_count();
    targetConfig.chunk_size_list = createConfig.chunk_size_list();
    targetConfig.only_chunk_engine = createConfig.only_chunk_engine();
    RETURN_AND_LOG_ON_ERROR(storageTarget->create(targetConfig));
    ++idx;
    RETURN_AND_LOG_ON_ERROR(targetMap_.addStorageTarget(std::move(storageTarget)));
  }
  return Void{};
}

Result<Void> StorageTargets::create(const CreateTargetReq &req, bool ecOnly) {
  if (config_.ec_exact_gc() && (!config_.ec_only() || !config_.ec_staging_v2())) {
    return makeError(StorageCode::kStorageInitFailed, "exact GC format requires EC-only staging mode");
  }
  if (ecOnly != config_.ec_only()) {
    return makeError(StorageCode::kStorageInitFailed, "target mode must match the dedicated process mode");
  }
  if (ecOnly && (!req.onlyChunkEngine || req.addChunkSize)) {
    return makeError(StorageCode::kStorageInitFailed, "EC targets require ChunkEngine and forbid legacy resizing");
  }
  if (req.diskIndex >= config_.target_paths().size()) {
    auto msg = fmt::format("disk index exceed {} >= {}", req.diskIndex, config_.target_paths().size());
    XLOG(ERR, msg);
    return makeError(StorageCode::kStorageInitFailed, std::move(msg));
  }
  if (config_.ec_staging_v2()) {
    if (req.diskIndex >= stagingEngines_.size() || !stagingEngines_[req.diskIndex]) {
      return makeError(StorageCode::kStorageInitFailed, "staging engine has not been initialized");
    }
    CHECK_RESULT(format, stagingEngines_[req.diskIndex]->actualDiskFormat());
    if (format != (config_.ec_exact_gc() ? 3 : 2)) {
      return makeError(StorageCode::kStorageInitFailed, "target creation differs from actual staging format");
    }
  }
  if (req.chainId == ChainId{}) {
    auto msg = fmt::format("target {} without chain id", req.targetId);
    XLOG(ERR, msg);
    return makeError(StorageCode::kStorageInitFailed, std::move(msg));
  }

  folly::coro::Baton baton;
  auto lock = targetLocks_.lock(baton, fmt::to_string(req.chainId));
  if (!lock.locked()) {
    folly::coro::blockingWait(lock.lock());
  }
  folly::coro::Baton targetBaton;
  auto targetLock = targetLocks_.lock(targetBaton, fmt::format("target:{}", req.targetId));
  if (!targetLock.locked()) {
    folly::coro::blockingWait(targetLock.lock());
  }
  CHECK_RESULT(resuming, targetMap_.reservePrefix(req));
  bool incomplete = resuming;
  SCOPE_EXIT { targetMap_.finishCreate(req, incomplete); };
  const auto snapshot = targetMap_.snapshot();
  if (auto existing = snapshot->getTarget(req.targetId)) {
    const auto *target = *existing;
    if (!ecOnly && (req.onlyChunkEngine || target->useChunkEngine)) {
      const auto physical = target->storageTarget ? target->storageTarget->chainId() : target->chainId;
      if (req.onlyChunkEngine != target->useChunkEngine || target->diskIndex != req.diskIndex ||
          req.chainId != physical || !target->storageTarget || target->unrecoverableOffline() ||
          target->path != config_.target_paths()[req.diskIndex] / std::to_string(req.targetId) ||
          pathPresent(target->path / kRetiringReplicaConfig)) {
        return makeError(StorageCode::kStorageInitFailed, "existing replica mode, disk or chain differs");
      }
      RETURN_ON_ERROR(target->storageTarget->checkReplicaBinding(req.chainId));
    }
    if (target->ecOnly != ecOnly ||
        (ecOnly && (target->chainId != req.chainId || target->diskIndex != req.diskIndex || !target->storageTarget))) {
      return makeError(StorageCode::kStorageInitFailed, "existing target mode, chain, disk or availability differs");
    }
  }
  if (auto existingTarget = snapshot->getByChainId(VersionedChainId{req.chainId, {}}, true)) {
    auto existingTargetId = (*existingTarget)->targetId;
    if (existingTargetId != req.targetId) {
      auto msg = fmt::format("target {} is existing with same chain id {}, req target {}",
                             existingTargetId,
                             req.chainId,
                             req.targetId);
      XLOG(ERR, msg);
      return makeError(StorageCode::kStorageInitFailed, std::move(msg));
    }
    if (req.addChunkSize) {
      if (!(*existingTarget)->storageTarget)
        return makeError(StorageCode::kTargetStateInvalid, "cannot resize an offline target");
      RETURN_AND_LOG_ON_ERROR((*existingTarget)->storageTarget->addChunkSize(req.chunkSizeList));
    }
  } else if (req.addChunkSize) {
    auto msg = fmt::format("target {} {} is not existing", req.chainId, req.targetId);
    XLOG(ERR, msg);
    return makeError(StorageCode::kStorageInitFailed, std::move(msg));
  }
  if (snapshot->getTarget(req.targetId)) {
    if (req.allowExistingTarget) {
      auto targetPath = config_.target_paths()[req.diskIndex] / std::to_string(req.targetId);
      if (!boost::filesystem::exists(targetPath)) {
        auto msg = fmt::format("target {} is existing in memory, but not found in disk", req.targetId);
        XLOG(ERR, msg);
        return makeError(StorageCode::kStorageInitFailed, std::move(msg));
      }
      if (ecOnly) {
        // An in-memory idempotent replay must not bypass persistent mode
        // checks. This reads config only and never converts or reopens a target.
        CHECK_RESULT(physical, StorageTarget::readPhysicalConfig(targetPath));
        if (!physical.ec_only || physical.ec_staging_v2 != config_.ec_staging_v2() ||
            physical.ec_exact_gc != config_.ec_exact_gc() || physical.chain_id != req.chainId.toUnderType() ||
            physical.target_id != req.targetId.toUnderType()) {
          return makeError(StorageCode::kStorageInitFailed, "existing EC target physical mode or identity differs");
        }
      }
      XLOGF(INFO, "target {} is already existing, return succ", req.targetId);
      return Void{};
    } else {
      auto msg = fmt::format("target {} is already existing", req.targetId);
      XLOG(ERR, msg);
      return makeError(StorageCode::kStorageInitFailed, std::move(msg));
    }
  }

  auto storageTarget = StorageTarget::enable_shared_from_this::create(
      config_.storage_target(),
      globalFileStore_,
      req.diskIndex,
      config_.ec_staging_v2() ? nullptr : &*engines_[req.diskIndex],
      config_.ec_staging_v2() ? stagingEngines_[req.diskIndex] : nullptr);
  PhysicalConfig targetConfig;
  auto targetPath = config_.target_paths()[req.diskIndex] / std::to_string(req.targetId);
  targetConfig.path = targetPath;
  targetConfig.target_id = req.targetId;
  targetConfig.chain_id = req.chainId;
  targetConfig.allow_disk_without_uuid = config_.allow_disk_without_uuid();
  if (resuming && (ecOnly || !pathPresent(targetPath / kPhysicalConfigFileName))) {
    return makeError(StorageCode::kStorageInitFailed, "interrupted replica has no active config");
  }
  targetConfig.allow_existing_targets = req.allowExistingTarget || resuming;
  targetConfig.physical_file_count = req.physicalFileCount;
  targetConfig.chunk_size_list = req.chunkSizeList;
  targetConfig.kv_store_type = config_.storage_target().kv_store().type();
  targetConfig.only_chunk_engine = req.onlyChunkEngine;
  targetConfig.ec_only = ecOnly;
  targetConfig.ec_staging_v2 = config_.ec_staging_v2();
  targetConfig.ec_exact_gc = config_.ec_exact_gc();
  if (config_.ec_staging_v2()) {
    CHECK_RESULT(scope, stagingEngines_[req.diskIndex]->scope());
    // Reserve the stable target identity before publishing physical config.
    // A failed fresh creation can retry this idempotent reservation; loading
    // any existing physical target never invents a missing incarnation.
    const bool existing =
        pathPresent(targetPath / kPhysicalConfigFileName) || pathPresent(targetPath / kEcPhysicalConfigFileName);
    auto identity =
        existing ? scope->loadTarget(req.chainId, req.targetId) : scope->registerTarget(req.chainId, req.targetId);
    RETURN_ON_ERROR(identity);
  }
  auto created = storageTarget->create(targetConfig);
  if (!ecOnly && req.onlyChunkEngine && (created || storageTarget->bindingNeedsSync_.load(std::memory_order_acquire))) {
    incomplete = true;
  }
  RETURN_AND_LOG_ON_ERROR(created);
  if (config_.ec_staging_v2()) {
    RETURN_AND_LOG_ON_ERROR(storageTarget->initializeEcScope(StorageTarget::EcScopeOpenMode::LoadExisting));
  }
  XLOGF(INFO, "Create storage target {} at {}", storageTarget->targetId(), targetPath.string());
  RETURN_AND_LOG_ON_ERROR(targetMap_.addStorageTarget(std::move(storageTarget)));
  incomplete = false;
  return Void{};
}

Result<Void> StorageTargets::removeRetiredPrefix(const Target &expected, bool force) {
  if (config_.ec_only() || expected.ecOnly) {
    return makeError(StatusCode::kInvalidArg, "legacy engine removal is forbidden for EC");
  }
  auto snapshot = targetMap_.snapshot();
  CHECK_RESULT(current, snapshot->getTarget(expected.targetId));
  // Even an expired weak_ptr retains the old control-block identity. A
  // concurrent recreation of the same target id must never satisfy this check.
  if (current->weakStorageTarget.owner_before(expected.weakStorageTarget) ||
      expected.weakStorageTarget.owner_before(current->weakStorageTarget) ||
      current->chainId != expected.chainId || current->diskIndex != expected.diskIndex ||
      current->path != expected.path || current->ecOnly || !current->useChunkEngine ||
      current->chainId == ChainId{} || current->diskIndex >= engines_.size() ||
      !current->unrecoverableOffline() || current->storageTarget || !current->weakStorageTarget.expired() ||
      (!force && current->vChainId != VersionedChainId{}) ||
      snapshot->recoveryPending(current->targetId) ||
      snapshot->prefixInUse(current->chainId, current->targetId, true)) {
    return makeError(StorageCode::kTargetStateInvalid, "retired replica does not exclusively own the prefix");
  }
  return retireReplicaOnDisk(*engines_[current->diskIndex], *current);
}

Result<Void> StorageTargets::removeChunkEngineTarget(ChainId chainId, uint32_t diskIndex) {
  if (config_.ec_only() || chainId == ChainId{} || diskIndex >= engines_.size()) {
    return makeError(StatusCode::kInvalidArg, "invalid legacy target or disk");
  }
  // Retain the old prefix-only entry point, but never operate on a live or
  // unowned prefix. The complete RPC holds this same lock through map removal.
  const auto snapshot = targetMap_.snapshot();
  for (const auto &[id, target] : snapshot->getTargets()) {
    if (target.diskIndex != diskIndex || target.chainId != chainId) continue;
    folly::coro::Baton baton;
    auto lock = tryLockTarget(baton, id);
    if (!lock.locked()) return makeError(StorageClientCode::kResourceBusy, "target lifecycle operation in progress");
    return removeRetiredPrefix(target);
  }
  return makeError(StorageCode::kTargetStateInvalid, "unowned target prefix");
}

Result<Void> StorageTargets::removeTarget(const RemoveTargetReq &req) {
  folly::coro::Baton baton;
  auto lock = tryLockTarget(baton, req.targetId);
  if (!lock.locked()) return makeError(StorageClientCode::kResourceBusy, "target lifecycle operation in progress");
  CHECK_RESULT(target, targetMap_.getByTargetId(req.targetId));
  if (target->ecOnly) {
    return makeError(StorageCode::kTargetStateInvalid, "legacy target removal cannot delete EC allocations");
  }
  if (!target->unrecoverableOffline() || !target->weakStorageTarget.expired() ||
      (target->vChainId != VersionedChainId{} && !req.force)) {
    return makeError(StorageCode::kTargetStateInvalid, "target must be offline, unused and detached from its chain");
  }
  if (target->useChunkEngine) {
    RETURN_AND_LOG_ON_ERROR(removeRetiredPrefix(*target, req.force));
  }
  boost::system::error_code ec;
  boost::filesystem::remove_all(target->path, ec);
  if (ec.failed()) {
    return makeError(StorageCode::kTargetStateInvalid,
                     fmt::format("target {} directory removal failed: {}", req.targetId, ec.message()));
  }
  if (target->useChunkEngine) RETURN_ON_ERROR(syncRetirementPath(target->path.parent_path(), true));
  return targetMap_.removeTarget(req.targetId);
}

Result<Void> StorageTargets::load(CPUExecutorGroup &executor) {
  RETURN_AND_LOG_ON_ERROR(init(executor));
  std::vector<folly::coro::TaskWithExecutor<Result<Void>>> tasks;
  for (auto &parentPath : config_.target_paths()) {
    auto writable = CheckWorker::checkWritable(parentPath);
    if (!writable) {
      XLOGF(DFATAL, "path {} isn't writable, skip it", parentPath);
    }
    for (auto &targetPath : boost::filesystem::directory_iterator(parentPath)) {
      auto targetConfigPath = targetPath / kPhysicalConfigFileName;
      if (boost::filesystem::is_directory(targetPath) &&
          (boost::filesystem::exists(targetConfigPath) || boost::filesystem::is_symlink(targetConfigPath) ||
           pathPresent(targetPath / kRetiringReplicaConfig) ||
           boost::filesystem::exists(targetPath / kEcPhysicalConfigFileName) ||
           boost::filesystem::is_symlink(targetPath / kEcPhysicalConfigFileName))) {
        tasks.push_back(folly::coro::co_invoke([this, targetPath]() -> CoTryTask<Void> {
                          co_return loadTarget(targetPath);
                        }).scheduleOn(&executor.pickNext()));
      }
    }
  }
  auto results = folly::coro::blockingWait(folly::coro::collectAllRange(std::move(tasks)));
  for (auto &result : results) {
    RETURN_AND_LOG_ON_ERROR(result);
  }
  if (config_.collect_all_fds()) {
    globalFileStore_.collect(fds_);
  }
  return Void{};
}

// load a target.
Result<Void> StorageTargets::loadTarget(const Path &targetPath) {
  auto diskPath = targetPath.parent_path();
  if (UNLIKELY(!pathToDiskIndex_.contains(diskPath))) {
    auto msg = fmt::format("Target path ({}) not belongs to any of disk paths", targetPath);
    XLOG(ERR, msg);
    return makeError(StorageCode::kStorageInitFailed, std::move(msg));
  }

  auto diskIndex = pathToDiskIndex_[diskPath];
  CHECK_RESULT(physical, StorageTarget::readPhysicalConfig(targetPath));
  // load() re-reads the physical config under the same id lock. A stale
  // check-worker snapshot cannot register a wrapper after removal.
  folly::coro::Baton targetBaton;
  auto targetLock = tryLockTarget(targetBaton, TargetId{physical.target_id});
  if (!targetLock.locked())
    return makeError(StorageClientCode::kResourceBusy, "target lifecycle operation in progress");
  if (physical.ec_only != config_.ec_only() || physical.ec_staging_v2 != config_.ec_staging_v2() ||
      physical.ec_exact_gc != config_.ec_exact_gc()) {
    return makeError(StorageCode::kStorageInitFailed, "restored target mode differs from the process mode");
  }
  auto storageTarget =
      StorageTarget::enable_shared_from_this::create(config_.storage_target(),
                                                     globalFileStore_,
                                                     diskIndex,
                                                     config_.ec_staging_v2() ? nullptr : &*engines_[diskIndex],
                                                     config_.ec_staging_v2() ? stagingEngines_[diskIndex] : nullptr);
  RETURN_AND_LOG_ON_ERROR(storageTarget->load(targetPath));
  if (storageTarget->targetId() != TargetId{physical.target_id}) {
    return makeError(StorageCode::kStorageInitFailed, "target identity changed while reloading");
  }
  if (config_.ec_staging_v2()) {
    RETURN_AND_LOG_ON_ERROR(storageTarget->initializeEcScope(StorageTarget::EcScopeOpenMode::LoadExisting));
  }
  XLOGF(INFO, "Load storage target {} at {}", storageTarget->targetId(), targetPath.string());
  auto targetId = storageTarget->targetId();
  if (UNLIKELY(targetPath.filename().string() != fmt::format("{}", targetId.toUnderType()))) {
    auto msg = fmt::format("Target id {} and path {} mismatch!", targetId, targetPath);
    XLOG(ERR, msg);
    return makeError(StorageCode::kStorageInitFailed, std::move(msg));
  }
  RETURN_AND_LOG_ON_ERROR(targetMap_.addStorageTarget(std::move(storageTarget)));
  return Void{};
}

Result<std::vector<SpaceInfo>> StorageTargets::spaceInfos(bool force) {
  folly::coro::Baton baton;
  auto lock = targetLocks_.lock(baton, "spaceInfos");
  if (!lock.locked()) {
    folly::coro::blockingWait(lock.lock());
  }

  auto now = RelativeTime::now();
  auto elapsedTime = now - spaceInfoUpdatedTime_;
  if (elapsedTime < config_.space_info_cache_timeout() && !force) {
    return cachedSpaceInfos_;
  }

  std::unordered_map<std::string, uint64_t> diskUnusedSize;
  std::unordered_map<std::string, std::vector<hf3fs::flat::TargetId>> pathToTargetIds;
  auto snapshot = targetMap_.snapshot();
  for (auto &[targetId, target] : snapshot->getTargets()) {
    pathToTargetIds[target.path.parent_path().string()].emplace_back(targetId);
    if (target.storageTarget != nullptr) {
      diskUnusedSize[target.path.parent_path().string()] += target.storageTarget->unusedSize();
    }
  }

  std::vector<SpaceInfo> ret;
  for (auto &[path, index] : pathToDiskIndex_) {
    SpaceInfo info;
    info.path = targetPaths_[index].string();
    info.targetIds = pathToTargetIds[info.path];

    boost::system::error_code ec{};
    auto spaceInfo = boost::filesystem::space(path, ec);
    if (UNLIKELY(ec.failed())) {
      auto msg = fmt::format("get space info of directory {} failed: {}", path, ec.message());
      XLOG(ERR, msg);
      return makeError(StorageCode::kChunkOpenFailed, std::move(msg));
    }
    const uint64_t reusable = config_.ec_staging_v2() ? 0 : engines_[index]->raw_used_size().reserved_size;
    info.capacity = spaceInfo.capacity;
    info.free = spaceInfo.free + diskUnusedSize[info.path] + reusable;
    info.available = spaceInfo.available;
    info.manufacturer = manufacturers_[index];
    ret.push_back(std::move(info));
  }
  cachedSpaceInfos_ = ret;
  spaceInfoUpdatedTime_ = RelativeTime::now();
  return ret;
}

}  // namespace hf3fs::storage
