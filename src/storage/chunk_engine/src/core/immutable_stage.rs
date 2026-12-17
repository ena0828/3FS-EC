//! Bounded immutable staging over the existing chunk allocator and MetaStore.
//!
//! This facade intentionally does not expose legacy update, auto-commit,
//! compaction, or delete operations. Admission/authentication belongs to the
//! enclosing Storage service; opening this local component is not authorization.

use crate::ec_scope::EcStagingFormat;
use crate::*;
#[path = "immutable_gc.rs"]
mod immutable_gc;
#[path = "immutable_absent.rs"]
mod immutable_absent;
pub(crate) use immutable_absent::EcStageAbsentClaim;
use immutable_gc::StageGcPending;
pub(crate) use immutable_gc::{
    EcStageGcReceipt, IMMUTABLE_GC_ROOT_MARKER, IMMUTABLE_GC_V1_BLOCKER,
};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::ops::{Deref, DerefMut};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

pub const IMMUTABLE_STAGE_ENGINE_DIRECTORY: &str = "engine-ec-v2";
pub const IMMUTABLE_STAGE_ROOT_MARKER: &[u8] = b"3FS_EC_ENGINE_ROOT_V2\n";
pub const IMMUTABLE_STAGE_V1_BLOCKER: &[u8] = b"3FS_EC_ENGINE_V1_BLOCKED_BY_V2\n";

/// Called only with the same exclusive RocksDB handle whose logical keys
/// were classified as an unprovisioned, strictly empty V2 namespace. Before
/// joint provisioning, no group has been allocated: existing cluster files
/// must therefore be ordinary zero-length files. Never walk arbitrary paths.
pub(crate) fn validate_empty_immutable_stage_paths(path: &std::path::Path) -> Result<()> {
    let classes: HashSet<_> = (0..CHUNK_SIZE_NUMBER)
        .map(|index| (CHUNK_SIZE_SMALL * (1u64 << index)).to_string())
        .collect();
    let io =
        |error: std::io::Error| Error::IoError(format!("inspect empty staging namespace: {error}"));
    for entry in std::fs::read_dir(path).map_err(io)? {
        let entry = entry.map_err(io)?;
        let metadata = std::fs::symlink_metadata(entry.path()).map_err(io)?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| Error::MetaError("non-UTF8 path in empty staging namespace".into()))?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(Error::MetaError(
                "empty staging namespace contains a non-directory or symlink".into(),
            ));
        }
        if name == "meta" {
            continue;
        }
        if !classes.contains(&name) {
            return Err(Error::MetaError(
                "unknown directory in empty staging namespace".into(),
            ));
        }
        for file in std::fs::read_dir(entry.path()).map_err(io)? {
            let file = file.map_err(io)?;
            let metadata = std::fs::symlink_metadata(file.path()).map_err(io)?;
            let name = file
                .file_name()
                .into_string()
                .map_err(|_| Error::MetaError("non-UTF8 cluster filename".into()))?;
            if name.len() != 2
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'A'..=b'F').contains(&byte))
                || !metadata.is_file()
                || metadata.file_type().is_symlink()
                || metadata.len() != 0
            {
                return Err(Error::MetaError(
                    "unprovisioned stage has unknown or nonempty cluster files".into(),
                ));
            }
        }
    }
    Ok(())
}

pub type ImmutableStageResult<T> = std::result::Result<T, ImmutableStageError>;

#[derive(Debug, PartialEq)]
pub enum ImmutableStageError {
    Storage(Error),
    Invalid(&'static str),
    Conflict,
    Missing,
    NotActive,
    Busy,
    Corrupt(&'static str),
    /// Never authorizes publication or freeing any possibly referenced extent.
    OutcomeUnknown(String),
}

impl From<Error> for ImmutableStageError {
    fn from(error: Error) -> Self {
        match error {
            Error::IoError(_) | Error::RocksDBError(_) => Self::OutcomeUnknown(error.to_string()),
            other => Self::Storage(other),
        }
    }
}

impl std::fmt::Display for ImmutableStageError {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "{self:?}")
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ImmutableStageLimits {
    /// Memory cache entries, not a limit on persisted terminal records.
    pub max_cached_records: usize,
    /// Non-evictable reservations, including writes with unknown outcomes.
    pub max_active: usize,
    pub max_concurrent_io: usize,
}

impl Default for ImmutableStageLimits {
    fn default() -> Self {
        Self {
            max_cached_records: 4096,
            max_active: 64,
            max_concurrent_io: 8,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImmutableStageStatus {
    pub stage_id: [u8; 16],
    pub state: ImmutableStageState,
    pub prefix_bytes: u32,
    pub pending_block: bool,
    pub revision: u64,
    /// Query alone is not a durability acknowledgment. Every reopened record
    /// starts unconfirmed until explicit reconciliation succeeds.
    pub needs_reconcile: bool,
}

#[derive(Default)]
struct StageSlot {
    record: Option<StageRecord>,
    chunk: Option<ChunkArc>,
    unknown: bool,
    // Only a newly allocated holder can lack a record. Observing the first
    // batch closes this exception, even if its durability is still unknown.
    reservation_unseen: bool,
    gc_pending: Option<StageGcPending>,
    // Set only for an empty, closed key immediately before writing its terminal receipt.
    pending_absence: Option<[u8; 32]>,
}

impl StageSlot {
    fn is_idle_placeholder(&self) -> bool {
        self.record.is_none()
            && self.chunk.is_none()
            && self.gc_pending.is_none()
            && self.pending_absence.is_none()
            && !self.reservation_unseen
            && !self.unknown
    }
}

#[derive(Default)]
struct StageRegistry {
    slots: HashMap<Bytes, Arc<Mutex<StageSlot>>>,
    active: usize,
}

struct StageInner {
    engine: Engine,
    format: EcStagingFormat,
    registry: Mutex<StageRegistry>,
    scopes: Arc<crate::ec_scope::EcScopeRegistry>,
    limits: ImmutableStageLimits,
    io_in_flight: AtomicUsize,
    long_absence_scans: AtomicUsize,
    trim_cursor: AtomicUsize,
    #[cfg(test)]
    fault: Mutex<Option<StageFault>>,
}

#[derive(Clone)]
pub struct ImmutableStagingEngine(Arc<StageInner>);

// The point names also document the only metadata transition boundaries.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum StageWritePoint {
    Reservation,
    Intent,
    Progress,
    Seal,
    Abort,
    ExactGc,
    Absent,
    #[cfg(test)]
    PanicAtAbsence,
    #[cfg(test)]
    AbsentWal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StageOpenPoint {
    AfterEngineOpen,
    AfterJointProvision,
}

#[cfg(test)]
#[derive(Clone, Copy)]
struct StageFault {
    point: StageWritePoint,
    after_commit: bool,
}

struct IoPermit<'a>(&'a AtomicUsize);
impl<'a> IoPermit<'a> {
    fn acquire(counter: &'a AtomicUsize, limit: usize) -> ImmutableStageResult<Self> {
        counter
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                (current < limit).then_some(current + 1)
            })
            .map_err(|_| ImmutableStageError::Busy)?;
        Ok(Self(counter))
    }
}

impl Drop for IoPermit<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Safe, fallible allocation with a 4096-aligned 64 KiB subslice. It never
/// touches the legacy safe_write 64 MiB thread-local buffer.
struct StageBuffer {
    bytes: Vec<u8>,
    start: usize,
}

impl StageBuffer {
    fn new() -> ImmutableStageResult<Self> {
        const ALIGN: usize = 4096;
        let capacity = IMMUTABLE_STAGE_BLOCK_BYTES + ALIGN - 1;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(capacity)
            .map_err(|_| ImmutableStageError::Busy)?;
        bytes.resize(capacity, 0);
        let start = (ALIGN - bytes.as_ptr() as usize % ALIGN) % ALIGN;
        Ok(Self { bytes, start })
    }
}

impl Deref for StageBuffer {
    type Target = [u8];
    fn deref(&self) -> &Self::Target {
        &self.bytes[self.start..self.start + IMMUTABLE_STAGE_BLOCK_BYTES]
    }
}

impl DerefMut for StageBuffer {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.bytes[self.start..self.start + IMMUTABLE_STAGE_BLOCK_BYTES]
    }
}

impl ImmutableStagingEngine {
    /// The caller creates and synchronizes the V2 root marker before opening
    /// the engine. No automatic migration or marker overwrite is permitted.
    /// Older EC loaders reject its exact V2 bytes; pre-EC loaders cannot open
    /// the regular file at root/engine as their engine directory.
    pub fn open(config: &EngineConfig, limits: ImmutableStageLimits) -> ImmutableStageResult<Self> {
        Self::open_with_hook(config, limits, |_, _| Ok(()))
    }

    // Private, per-call callback for deterministic startup interruption tests.
    // It is not a global failure switch or a public control-plane API.
    fn open_with_hook(
        config: &EngineConfig,
        limits: ImmutableStageLimits,
        hook: impl FnMut(StageOpenPoint, &Engine) -> ImmutableStageResult<()>,
    ) -> ImmutableStageResult<Self> {
        Self::open_format_with_hook(config, limits, EcStagingFormat::V2, hook)
    }

    fn open_format_with_hook(
        config: &EngineConfig,
        limits: ImmutableStageLimits,
        format: EcStagingFormat,
        mut hook: impl FnMut(StageOpenPoint, &Engine) -> ImmutableStageResult<()>,
    ) -> ImmutableStageResult<Self> {
        if config.prefix_len >= IMMUTABLE_STAGE_MAX_KEY_BYTES
            || limits.max_cached_records == 0
            || limits.max_cached_records > 65_536
            || limits.max_active == 0
            || limits.max_active > limits.max_cached_records
            || limits.max_active > 1024
            || limits.max_concurrent_io == 0
            || limits.max_concurrent_io > 64
        {
            return Err(ImmutableStageError::Invalid("invalid staging limits"));
        }
        Self::check_root_format(config, format)?;
        // Existing engine namespaces may resume a valid empty database under
        // the exclusive preflight token, but must never recreate a lost DB.
        let engine_config = EngineConfig {
            path: config.path.clone(),
            create: config.create && !config.path.exists(),
            prefix_len: config.prefix_len,
        };
        let engine = match format {
            EcStagingFormat::V2 => Engine::open_staging(&engine_config)?,
            EcStagingFormat::ExactGc => Engine::open_staging_gc(&engine_config)?,
        };
        hook(StageOpenPoint::AfterEngineOpen, &engine)?;
        // Identity bootstrapping shares this exact MetaStore and must complete
        // before returning any data/admission interface to the caller.
        let scopes = engine.ec_scope_registry().map_err(|error| {
            ImmutableStageError::OutcomeUnknown(format!("EC scope bootstrap: {error}"))
        })?;
        scopes
            .confirm_staging_format(config.prefix_len, format)
            .map_err(|error| {
                ImmutableStageError::OutcomeUnknown(format!(
                    "EC staging identity confirmation: {error}"
                ))
            })?;
        hook(StageOpenPoint::AfterJointProvision, &engine)?;
        let mut legacy = engine.meta_store.iterator();
        legacy.seek([MetaKey::WRITING_CHUNK_KEY_PREFIX])?;
        if legacy
            .key()
            .is_some_and(|key| key.first() == Some(&MetaKey::WRITING_CHUNK_KEY_PREFIX))
        {
            return Err(ImmutableStageError::Corrupt(
                "legacy writing records in V2 staging engine",
            ));
        }
        drop(legacy);
        let mut registry = StageRegistry::default();
        let mut positions = HashSet::new();
        engine
            .meta_store
            .iterator()
            .iterate([STAGE_PREFIX], |key, value| {
                let key = &key[1..];
                if key.len() <= config.prefix_len || key.len() > IMMUTABLE_STAGE_MAX_KEY_BYTES {
                    return Err(Error::MetaError("invalid recovered stage key".into()));
                }
                let record = StageRecord::decode(key, value)?;
                let actual = engine.meta_store.get_chunk_meta(key)?;
                let reserved = engine
                    .meta_store
                    .stage_get_exact(&stage_position_key(record.pos))?;
                let chunk = match record.state {
                    ImmutableStageState::Active => {
                        if actual.is_some()
                            || reserved.as_deref() != Some(stage_key(key).as_slice())
                            || !positions.insert(record.pos)
                            || registry.active >= limits.max_active
                        {
                            return Err(Error::MetaError(
                                "inconsistent active stage reservation".into(),
                            ));
                        }
                        Self::check_reservation(&engine, key, &record)?;
                        registry.active += 1;
                        let allocator = engine.allocators.select_by_pos(record.pos)?;
                        Some(Arc::new(allocator.try_reference(record.metadata(), false)?))
                    }
                    ImmutableStageState::Sealed => {
                        if actual != Some(record.metadata())
                            || reserved.is_some()
                            || engine
                                .meta_store
                                .stage_get_exact(MetaKey::pos_to_chunk_key(record.pos).as_ref())?
                                .as_deref()
                                != Some(key)
                        {
                            return Err(Error::MetaError(
                                "inconsistent sealed stage metadata".into(),
                            ));
                        }
                        Self::check_allocation(&engine, record.pos)?;
                        None
                    }
                    ImmutableStageState::Aborted => {
                        if actual.is_some()
                            || reserved.as_deref() == Some(stage_key(key).as_slice())
                        {
                            return Err(Error::MetaError(
                                "inconsistent aborted stage metadata".into(),
                            ));
                        }
                        None
                    }
                };
                // Validate all terminal records, but do not retain them in
                // memory. Only Active reservations must own an allocation.
                if chunk.is_some() {
                    registry.slots.insert(
                        key.into(),
                        Arc::new(Mutex::new(StageSlot {
                            record: Some(record),
                            chunk,
                            unknown: true,
                            ..Default::default()
                        })),
                    );
                }
                Ok(())
            })?;
        let mut reservations = 0;
        engine
            .meta_store
            .iterator()
            .iterate([STAGE_POSITION_PREFIX], |key, value| {
                if key.len() != 9
                    || value.first() != Some(&STAGE_PREFIX)
                    || value.len() <= 1 + config.prefix_len
                    || value.len() > 1 + IMMUTABLE_STAGE_MAX_KEY_BYTES
                {
                    return Err(Error::MetaError("invalid stage position index".into()));
                }
                let pos = Position(u64::from_be_bytes(key[1..].try_into().unwrap()));
                let Some(slot) = registry.slots.get(&Bytes::from(&value[1..])) else {
                    return Err(Error::MetaError("orphan stage position index".into()));
                };
                let slot = slot.lock().map_err(|_| {
                    Error::MetaError("poisoned slot during recovery".into())
                })?;
                let record = slot.record.as_ref().unwrap();
                if record.state != ImmutableStageState::Active || record.pos != pos {
                    return Err(Error::MetaError("mismatched stage position index".into()));
                }
                reservations += 1;
                Ok(())
            })?;
        if reservations != registry.active {
            return Err(ImmutableStageError::Corrupt(
                "stage reservation cardinality mismatch",
            ));
        }
        if format == EcStagingFormat::ExactGc {
            Self::validate_gc_ledger_on_open(&engine, &scopes)?;
            Self::validate_absence_on_open(&engine, &scopes)?;
        }
        Ok(Self(Arc::new(StageInner {
            engine,
            format,
            registry: Mutex::new(registry),
            scopes,
            limits,
            io_in_flight: AtomicUsize::new(0),
            long_absence_scans: AtomicUsize::new(0),
            trim_cursor: AtomicUsize::new(0),
            #[cfg(test)]
            fault: Mutex::new(None),
        })))
    }

    fn check_root(config: &EngineConfig) -> ImmutableStageResult<()> {
        Self::check_root_format(config, EcStagingFormat::V2)
    }

    fn check_root_format(
        config: &EngineConfig,
        format: EcStagingFormat,
    ) -> ImmutableStageResult<()> {
        if config.path.file_name().and_then(|name| name.to_str())
            != Some(IMMUTABLE_STAGE_ENGINE_DIRECTORY)
        {
            return Err(ImmutableStageError::Invalid(
                "staging requires the isolated V2 engine path",
            ));
        }
        let parent = config
            .path
            .parent()
            .ok_or(ImmutableStageError::Invalid("missing V2 root"))?;
        let parent_meta = std::fs::symlink_metadata(parent).map_err(Self::io_error)?;
        if !parent_meta.is_dir() || parent_meta.file_type().is_symlink() {
            return Err(ImmutableStageError::Invalid(
                "V2 root must be a real directory",
            ));
        }
        if let Ok(metadata) = std::fs::symlink_metadata(&config.path) {
            if !metadata.is_dir() || metadata.file_type().is_symlink() {
                return Err(ImmutableStageError::Invalid(
                    "V2 engine must be a real directory",
                ));
            }
        }
        if let Ok(metadata) = std::fs::symlink_metadata(config.path.join("meta")) {
            if !metadata.is_dir() || metadata.file_type().is_symlink() {
                return Err(ImmutableStageError::Invalid(
                    "V2 metadata store must be a real directory",
                ));
            }
        }
        let (root_marker, v1_blocker) = match format {
            EcStagingFormat::V2 => (IMMUTABLE_STAGE_ROOT_MARKER, IMMUTABLE_STAGE_V1_BLOCKER),
            EcStagingFormat::ExactGc => (IMMUTABLE_GC_ROOT_MARKER, IMMUTABLE_GC_V1_BLOCKER),
        };
        Self::check_marker(&parent.join("engine"), root_marker)?;
        Self::check_marker(&parent.join("engine-ec-v1"), v1_blocker)?;
        std::fs::File::open(parent)
            .and_then(|dir| dir.sync_all())
            .map_err(Self::io_error)?;
        Ok(())
    }

    fn check_marker(path: &std::path::Path, expected: &[u8]) -> ImmutableStageResult<()> {
        let mut marker = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)
            .map_err(Self::io_error)?;
        let metadata = marker.metadata().map_err(Self::io_error)?;
        if !metadata.is_file() || metadata.len() != expected.len() as u64 {
            return Err(ImmutableStageError::Invalid("invalid V2 root blocker"));
        }
        let mut bytes = vec![0u8; expected.len()];
        marker.read_exact(&mut bytes).map_err(Self::io_error)?;
        if bytes != expected {
            return Err(ImmutableStageError::Invalid(
                "V2 marker mismatch; migration is forbidden",
            ));
        }
        marker.sync_all().map_err(Self::io_error)?;
        Ok(())
    }

    fn io_error(error: std::io::Error) -> ImmutableStageError {
        ImmutableStageError::Storage(Error::IoError(error.to_string()))
    }

    pub fn scopes(&self) -> &Arc<crate::ec_scope::EcScopeRegistry> {
        &self.0.scopes
    }

    // Internal bridge binding check. Identity is immutable for the lifetime of
    // this key, including terminal tombstones. This performs no sync barrier.
    pub(crate) fn check_fragment_binding(
        &self,
        key: &[u8],
        id: &[u8; 16],
        length: u32,
        checksum: u32,
    ) -> ImmutableStageResult<()> {
        self.check_key(key)?;
        let slot = self.slot(key)?;
        let slot = self.lock_existing_stage(key, &slot)?;
        let record = slot.record.as_ref().ok_or_else(|| {
            ImmutableStageError::OutcomeUnknown("stage reservation not yet confirmed".into())
        })?;
        if record.spec.stage_id != *id
            || record.spec.length != length
            || record.spec.checksum != checksum
        {
            return Err(ImmutableStageError::Conflict);
        }
        Ok(())
    }

    // Maintenance access never exposes the underlying mutable Engine or any
    // legacy compaction/deletion entry point.
    pub(crate) fn physical_used_size(&self) -> UsedSize {
        self.0.engine.used_size()
    }

    pub(crate) fn allocation_metrics(&self) -> &Metrics {
        self.0.engine.metrics.as_ref()
    }

    pub(crate) fn set_allow_to_allocate(&self, allow: bool) {
        self.0.engine.set_allow_to_allocate(allow);
    }

    pub(crate) fn committed_size(&self, prefix: &[u8]) -> ImmutableStageResult<u64> {
        if prefix.len() != self.0.engine.prefix_len {
            return Err(ImmutableStageError::Invalid("invalid accounting prefix"));
        }
        Ok(self.0.engine.meta_store.query_used_size(prefix)?)
    }

    fn check_key(&self, key: &[u8]) -> ImmutableStageResult<()> {
        if key.len() <= self.0.engine.prefix_len || key.len() > IMMUTABLE_STAGE_MAX_KEY_BYTES {
            return Err(ImmutableStageError::Invalid("invalid immutable stage key"));
        }
        Ok(())
    }

    fn permit(&self) -> ImmutableStageResult<IoPermit<'_>> {
        IoPermit::acquire(&self.0.io_in_flight, self.0.limits.max_concurrent_io)
    }

    // A panic may have interrupted a durable write or changed ownership
    // accounting. Keep the holder pinned until the engine reopens its ledger.
    fn lock_slot(slot: &Mutex<StageSlot>) -> ImmutableStageResult<MutexGuard<'_, StageSlot>> {
        slot.lock().map_err(|_| {
            ImmutableStageError::OutcomeUnknown("stage slot poisoned; reopen the engine".into())
        })
    }

    // An absence check can leave an empty serialization slot in the cache.
    // Give existing-stage operations the same answer as a cold lookup. Missing
    // here says nothing about GC eligibility or permission to begin a write.
    fn lock_existing_stage<'a>(
        &self,
        key: &[u8],
        slot: &'a Mutex<StageSlot>,
    ) -> ImmutableStageResult<MutexGuard<'a, StageSlot>> {
        let guard = Self::lock_slot(slot)?;
        if guard.is_idle_placeholder() && self.0.engine.meta_store.stage_record(key)?.is_none() {
            return Err(ImmutableStageError::Missing);
        }
        Ok(guard)
    }

    fn lock_registry(&self) -> ImmutableStageResult<MutexGuard<'_, StageRegistry>> {
        self.0.registry.lock().map_err(|_| {
            ImmutableStageError::OutcomeUnknown("stage registry poisoned; reopen the engine".into())
        })
    }

    fn cache_space(registry: &mut StageRegistry, limit: usize) -> ImmutableStageResult<()> {
        if registry.slots.len() < limit {
            return Ok(());
        }
        // Never wait for a per-key lock while holding the registry lock: a
        // terminal transition takes them in the opposite order. Active and
        // unknown held allocations are never eviction candidates.
        let evict = registry.slots.iter().find_map(|(key, slot)| {
            if Arc::strong_count(slot) != 1 {
                return None;
            }
            let guard = slot.try_lock().ok()?;
            if guard.pending_absence.is_some() {
                return None;
            }
            if guard.is_idle_placeholder() {
                return Some(key.clone());
            }
            let record = guard.record.as_ref()?;
            if guard.chunk.is_none()
                && guard.gc_pending.is_none()
                && record.state != ImmutableStageState::Active
            {
                Some(key.clone())
            } else {
                None
            }
        });
        if let Some(key) = evict {
            registry.slots.remove(&key);
            Ok(())
        } else {
            Err(ImmutableStageError::Busy)
        }
    }

    fn lookup_slot(&self, key: &[u8]) -> ImmutableStageResult<Option<Arc<Mutex<StageSlot>>>> {
        self.check_key(key)?;
        if let Some(slot) = self
            .lock_registry()?
            .slots
            .get(&Bytes::from(key))
            .cloned()
        {
            return Ok(Some(slot));
        }
        let record = self.0.engine.meta_store.stage_record(key)?;
        self.finish_slot_lookup(key, record)
    }

    fn finish_slot_lookup(
        &self,
        key: &[u8],
        record: Option<StageRecord>,
    ) -> ImmutableStageResult<Option<Arc<Mutex<StageSlot>>>> {
        let mut registry = self.lock_registry()?;
        // A concurrent Begin may have installed its holder while the lookup
        // was reading RocksDB. Always prefer that serialized runtime slot.
        if let Some(slot) = registry.slots.get(&Bytes::from(key)) {
            return Ok(Some(slot.clone()));
        }
        let Some(mut record) = record else {
            return Ok(None);
        };
        if record.state == ImmutableStageState::Active {
            // Between the two registry checks another writer may have begun,
            // finished and lost its terminal cache entry. Only a terminal
            // successor can explain the missing holder. Never load a live
            // reservation here or wait for RocksDB under the registry lock.
            drop(registry);
            let current = self.0.engine.meta_store.stage_record(key)?;
            registry = self.lock_registry()?;
            if let Some(slot) = registry.slots.get(&Bytes::from(key)) {
                return Ok(Some(slot.clone()));
            }
            let current = current.ok_or(ImmutableStageError::Corrupt("stage record disappeared"))?;
            let prefix = record.completed as usize;
            if current.state == ImmutableStageState::Active
                || !current.same_reservation(&record)
                || current.revision <= record.revision
                || current.completed < record.completed
                || current.proofs[..prefix] != record.proofs[..prefix]
                || record.pending.is_some_and(|proof| {
                    current.completed > record.completed && current.proofs[prefix] != proof
                })
            {
                return Err(ImmutableStageError::Corrupt(
                    "active stage lost its non-evictable holder",
                ));
            }
            record = current;
        }
        Self::cache_space(&mut registry, self.0.limits.max_cached_records)?;
        let slot = Arc::new(Mutex::new(StageSlot {
            record: Some(record),
            unknown: true,
            ..Default::default()
        }));
        registry.slots.insert(key.into(), slot.clone());
        Ok(Some(slot))
    }

    fn slot(&self, key: &[u8]) -> ImmutableStageResult<Arc<Mutex<StageSlot>>> {
        self.lookup_slot(key)?.ok_or(ImmutableStageError::Missing)
    }

    fn record_for<'a>(
        slot: &'a StageSlot,
        stage_id: &[u8; 16],
    ) -> ImmutableStageResult<&'a StageRecord> {
        if slot.gc_pending.is_some() {
            return Err(ImmutableStageError::OutcomeUnknown(
                "exact GC confirmation pending".into(),
            ));
        }
        let record = slot.record.as_ref().ok_or_else(|| {
            ImmutableStageError::OutcomeUnknown("initial reservation is still in progress".into())
        })?;
        if &record.spec.stage_id != stage_id {
            return Err(ImmutableStageError::Conflict);
        }
        Ok(record)
    }

    fn status(slot: &StageSlot) -> ImmutableStageStatus {
        Self::record_status(slot.record.as_ref().unwrap(), slot.unknown)
    }

    fn record_status(record: &StageRecord, needs_reconcile: bool) -> ImmutableStageStatus {
        ImmutableStageStatus {
            stage_id: record.spec.stage_id,
            state: record.state,
            prefix_bytes: record.prefix_bytes(),
            pending_block: record.pending.is_some(),
            revision: record.revision,
            needs_reconcile,
        }
    }

    // A write can reach RocksDB before its acknowledgement reaches the slot.
    // Duplicate Begin and Query must report the same visible revision, without
    // installing that record, releasing the holder or skipping reconciliation.
    fn observed_status(
        &self,
        key: &[u8],
        slot: &mut StageSlot,
    ) -> ImmutableStageResult<ImmutableStageStatus> {
        let actual = self.actual(key, slot)?;
        slot.reservation_unseen = false;
        if Some(&actual) != slot.record.as_ref() {
            slot.unknown = true;
        }
        Ok(Self::record_status(&actual, slot.unknown))
    }

    fn reservation_record(
        &self,
        key: &[u8],
        slot: &StageSlot,
    ) -> ImmutableStageResult<Option<StageRecord>> {
        let expected = slot.record.as_ref().ok_or(ImmutableStageError::Missing)?;
        let store = &self.0.engine.meta_store;
        if let Some(actual) = store.stage_record(key)? {
            if !actual.same_reservation(expected)
                || actual.revision < expected.revision
                || (slot.reservation_unseen && actual != *expected)
            {
                return Err(ImmutableStageError::Corrupt("stage reservation changed"));
            }
            return Ok(Some(actual));
        }
        if !slot.reservation_unseen
            || !slot.unknown
            || expected.state != ImmutableStageState::Active
            || expected.revision != 1
            || expected.completed != 0
            || expected.pending.is_some()
            || slot.chunk.as_ref().map(|chunk| chunk.meta().pos) != Some(expected.pos)
        {
            return Err(ImmutableStageError::Corrupt("stage record disappeared"));
        }
        // The reverse index and allocation bit are in the very same batch
        // as the record. Even an index naming this key would be a torn state.
        let pos = expected.pos;
        let occupied = store
            .stage_get_exact(MetaKey::group_bits_key(pos.group_id()).as_ref())?
            .as_deref()
            .map(GroupState::from)
            .transpose()?
            .is_some_and(|bits| bits.check(pos.index()));
        if occupied
            || store.get_chunk_meta(key)?.is_some()
            || store.stage_get_exact(MetaKey::pos_to_chunk_key(pos).as_ref())?.is_some()
            || store.stage_get_exact(&stage_position_key(pos))?.is_some()
        {
            return Err(ImmutableStageError::Corrupt(
                "cannot reassert a conflicting reservation",
            ));
        }
        Ok(None)
    }

    fn actual(&self, key: &[u8], slot: &StageSlot) -> ImmutableStageResult<StageRecord> {
        self.reservation_record(key, slot)?.ok_or_else(|| {
            ImmutableStageError::OutcomeUnknown("initial reservation needs reconciliation".into())
        })
    }

    fn check_allocation(engine: &Engine, pos: Position) -> Result<()> {
        let bits = engine
            .meta_store
            .stage_get_exact(MetaKey::group_bits_key(pos.group_id()).as_ref())?
            .ok_or_else(|| Error::MetaError("stage allocation bitmap missing".into()))?;
        if !GroupState::from(&bits)?.check(pos.index()) {
            return Err(Error::MetaError("stage allocation is not reserved".into()));
        }
        Ok(())
    }

    fn check_reservation(engine: &Engine, key: &[u8], record: &StageRecord) -> Result<()> {
        Self::check_allocation(engine, record.pos)?;
        if engine
            .meta_store
            .stage_get_exact(MetaKey::pos_to_chunk_key(record.pos).as_ref())?
            .is_some()
            || engine
                .meta_store
                .stage_get_exact(&stage_position_key(record.pos))?
                .as_deref()
                != Some(stage_key(key).as_slice())
        {
            return Err(Error::MetaError(
                "stage extent is committed or belongs to another reservation".into(),
            ));
        }
        Ok(())
    }

    fn write_batch(
        &self,
        batch: rocksdb::WriteBatch,
        point: StageWritePoint,
    ) -> ImmutableStageResult<()> {
        #[cfg(not(test))]
        let _ = point;
        #[cfg(test)]
        let fault = {
            let mut fault = self.0.fault.lock().unwrap();
            if fault.as_ref().is_some_and(|fault| {
                fault.point == point
                    || (point == StageWritePoint::Absent && fault.point == StageWritePoint::PanicAtAbsence)
            }) {
                fault.take()
            } else {
                None
            }
        };
        #[cfg(test)]
        if let Some(fault) = fault.filter(|f| !f.after_commit) {
            if fault.point == StageWritePoint::PanicAtAbsence {
                panic!("interrupted before absence ledger write");
            }
            return Err(ImmutableStageError::OutcomeUnknown(format!(
                "test rejected {point:?} write"
            )));
        }
        self.0
            .engine
            .meta_store
            .write(batch, true)
            .map_err(|error| ImmutableStageError::OutcomeUnknown(error.to_string()))?;
        #[cfg(test)]
        if let Some(fault) = fault.filter(|f| f.after_commit) {
            if fault.point == StageWritePoint::PanicAtAbsence {
                panic!("interrupted after committing the absence ledger");
            }
            return Err(ImmutableStageError::OutcomeUnknown(format!(
                "test lost {point:?} confirmation after real commit"
            )));
        }
        Ok(())
    }

    /// Reserve exactly one physical allocation. Terminal records remain on
    /// disk for idempotency; the bounded cache is not a lifetime object quota.
    pub fn begin(
        &self,
        key: &[u8],
        spec: &ImmutableStageSpec,
    ) -> ImmutableStageResult<ImmutableStageStatus> {
        self.begin_with_hook(key, spec, || {})
    }

    fn begin_with_hook(
        &self,
        key: &[u8],
        spec: &ImmutableStageSpec,
        before_lookup: impl FnOnce(),
    ) -> ImmutableStageResult<ImmutableStageStatus> {
        self.check_key(key)?;
        spec.validate()?;
        let _permit = self.permit()?;
        before_lookup();
        let existing = self.lookup_slot(key)?;
        self.begin_after_lookup(key, spec, existing)
    }

    fn begin_after_lookup(
        &self,
        key: &[u8],
        spec: &ImmutableStageSpec,
        existing: Option<Arc<Mutex<StageSlot>>>,
    ) -> ImmutableStageResult<ImmutableStageStatus> {
        let (slot, inserted) = if let Some(slot) = existing {
            (slot, false)
        } else {
            let mut registry = self.lock_registry()?;
            if let Some(slot) = registry.slots.get(&Bytes::from(key)) {
                (slot.clone(), false)
            } else {
                if registry.active >= self.0.limits.max_active {
                    return Err(ImmutableStageError::Busy);
                }
                Self::cache_space(&mut registry, self.0.limits.max_cached_records)?;
                let slot = Arc::new(Mutex::new(StageSlot {
                    unknown: true,
                    ..Default::default()
                }));
                registry.slots.insert(key.into(), slot.clone());
                registry.active += 1;
                (slot, true)
            }
        };
        let mut slot_guard = Self::lock_slot(&slot)?;
        let engine = &self.0.engine;
        // A completed absence can be evicted between admission and lookup.
        // Check its durable ledger exactly once, while owning the same slot
        // that serializes confirmation. A new holder must roll back on error.
        let check_ledger = || match engine.meta_store.stage_absent_record(key)? {
            Some(_) => Err(ImmutableStageError::Conflict),
            None => Ok(()),
        };
        let resume = |slot: &mut StageSlot| {
            let record = Self::record_for(slot, &spec.stage_id)?;
            if record.spec != *spec {
                return Err(ImmutableStageError::Conflict);
            }
            self.observed_status(key, slot)
        };
        if !inserted {
            check_ledger()?;
            return resume(&mut slot_guard);
        }
        let allocation = (|| {
            check_ledger()?;
            if let Some(record) = engine.meta_store.stage_record(key)? {
                if record.state == ImmutableStageState::Active {
                    return Err(ImmutableStageError::Corrupt(
                        "active stage lost its non-evictable holder",
                    ));
                }
                // A concurrent Begin may have finished and been evicted since
                // our empty lookup. Keep this same slot for racing waiters.
                slot_guard.record = Some(record);
                return Ok(None);
            }
            if engine.meta_store.get_chunk_meta(key)?.is_some() {
                return Err(ImmutableStageError::Conflict);
            }
            Ok(Some(engine.allocators.allocate(
                Size::from(spec.length),
                engine.allow_to_allocate.load(Ordering::Acquire),
            )?))
        })();
        if !matches!(allocation, Ok(Some(_))) {
            let mut registry = self.lock_registry()?;
            registry.active = registry.active.checked_sub(1).ok_or(
                ImmutableStageError::Corrupt("missing provisional reservation"),
            )?;
            if allocation.is_err() {
                registry.slots.remove(&Bytes::from(key));
            }
        }
        let Some(chunk) = allocation? else {
            return resume(&mut slot_guard);
        };
        let chunk = Arc::new(chunk);
        let record = StageRecord::new(key, spec.clone(), chunk.meta().pos);
        slot_guard.record = Some(record.clone());
        slot_guard.chunk = Some(chunk.clone());
        slot_guard.reservation_unseen = true;
        // Keep the holder even on a failed/unknown reservation acknowledgment.
        // No fragment bytes have been written at this point.
        Engine::sync_immutable_data(&chunk)?;
        engine.sync_immutable_namespace()?;
        let mut batch = RocksDB::new_write_batch();
        MetaStore::stage_reserve(key, &record, &mut batch)?;
        self.write_batch(batch, StageWritePoint::Reservation)?;
        slot_guard.reservation_unseen = false;
        slot_guard.unknown = false;
        Ok(Self::status(&slot_guard))
    }

    /// Read current metadata only. This never converts an unknown result into
    /// a durable acknowledgment or authorizes reclamation.
    pub fn query(
        &self,
        key: &[u8],
        stage_id: &[u8; 16],
    ) -> ImmutableStageResult<ImmutableStageStatus> {
        let slot = self.slot(key)?;
        let mut slot = self.lock_existing_stage(key, &slot)?;
        Self::record_for(&slot, stage_id)?;
        self.observed_status(key, &mut slot)
    }

    /// Strict sequential blocks with exact-tail sizing. A duplicate block is
    /// accepted only after both its stored digest and actual bytes agree.
    pub fn append(
        &self,
        key: &[u8],
        stage_id: &[u8; 16],
        index: usize,
        bytes: &[u8],
    ) -> ImmutableStageResult<ImmutableStageStatus> {
        let _permit = self.permit()?;
        let slot = self.slot(key)?;
        let mut slot = self.lock_existing_stage(key, &slot)?;
        let record = Self::record_for(&slot, stage_id)?.clone();
        if slot.unknown {
            return Err(ImmutableStageError::OutcomeUnknown(
                "reconcile stage before retry".into(),
            ));
        }
        if record.state != ImmutableStageState::Active {
            return Err(ImmutableStageError::NotActive);
        }
        if index >= record.spec.block_count()
            || bytes.len() != record.spec.block_len(index)
            || index > record.completed as usize
        {
            return Err(ImmutableStageError::Invalid(
                "append must be the exact next block or an exact duplicate",
            ));
        }
        if self.actual(key, &slot)? != record {
            return Err(ImmutableStageError::Corrupt("stage metadata changed"));
        }
        Self::check_reservation(&self.0.engine, key, &record)?;
        let proof = StageBlockProof::of(bytes);
        let chunk = slot
            .chunk
            .as_ref()
            .ok_or(ImmutableStageError::Corrupt(
                "active stage has no allocation",
            ))?
            .clone();
        let offset = (index * IMMUTABLE_STAGE_BLOCK_BYTES) as u32;
        let mut buffer = StageBuffer::new()?;
        if index < record.completed as usize {
            if record.proofs[index] != proof {
                return Err(ImmutableStageError::Conflict);
            }
            chunk.pread(&mut buffer[..bytes.len()], offset)?;
            if &buffer[..bytes.len()] != bytes {
                return Err(ImmutableStageError::Corrupt(
                    "duplicate block differs on disk",
                ));
            }
            return Ok(Self::status(&slot));
        }
        if record.pending.is_some_and(|pending| pending != proof) {
            return Err(ImmutableStageError::Conflict);
        }
        slot.unknown = true;
        let mut next = record;
        if next.pending.is_none() {
            next.pending = Some(proof);
            next.advance_revision()?;
            let mut batch = RocksDB::new_write_batch();
            MetaStore::stage_put_record(key, &next, &mut batch)?;
            self.write_batch(batch, StageWritePoint::Intent)?;
            slot.record = Some(next.clone());
        }
        buffer[..bytes.len()].copy_from_slice(bytes);
        // The short tail is zero padded only to direct-I/O alignment, inside
        // the already reserved allocation. CRC/SHA cover the logical bytes.
        let write_len = bytes.len().next_multiple_of(4096);
        buffer[bytes.len()..write_len].fill(0);
        self.0
            .engine
            .allocators
            .select_by_pos(next.pos)?
            .clusters
            .pwrite(next.pos, &buffer[..write_len], offset)?;
        Engine::sync_immutable_data(&chunk)?;
        next.proofs[index] = proof;
        next.completed += 1;
        next.pending = None;
        next.advance_revision()?;
        let mut batch = RocksDB::new_write_batch();
        MetaStore::stage_put_record(key, &next, &mut batch)?;
        self.write_batch(batch, StageWritePoint::Progress)?;
        slot.record = Some(next);
        slot.unknown = false;
        Ok(Self::status(&slot))
    }

    fn verify_prefix(chunk: &Chunk, record: &StageRecord) -> ImmutableStageResult<u32> {
        let mut buffer = StageBuffer::new()?;
        let mut crc = 0;
        for index in 0..record.completed as usize {
            let len = record.proofs[index].length as usize;
            chunk.pread(
                &mut buffer[..len],
                (index * IMMUTABLE_STAGE_BLOCK_BYTES) as u32,
            )?;
            if StageBlockProof::of(&buffer[..len]) != record.proofs[index] {
                return Err(ImmutableStageError::Corrupt("stage block proof mismatch"));
            }
            crc = crc32c::crc32c_append(crc, &buffer[..len]);
        }
        Ok(crc)
    }

    fn publish_cache(&self, key: &[u8], record: &StageRecord) -> ImmutableStageResult<()> {
        let engine = &self.0.engine;
        let mut entry = engine.meta_cache.entry_by_ref(key);
        let meta = record.metadata();
        if engine.meta_store.get_chunk_meta(key)? != Some(meta.clone()) {
            return Err(ImmutableStageError::Corrupt(
                "sealed metadata is not authoritative",
            ));
        }
        Self::check_allocation(engine, record.pos)?;
        if engine
            .meta_store
            .stage_get_exact(MetaKey::pos_to_chunk_key(record.pos).as_ref())?
            .as_deref()
            != Some(key)
            || engine
                .meta_store
                .stage_get_exact(&stage_position_key(record.pos))?
                .is_some()
        {
            return Err(ImmutableStageError::Corrupt(
                "sealed allocation index differs",
            ));
        }
        if let Some(chunk) = entry.get() {
            if chunk.meta() != &meta {
                return Err(ImmutableStageError::Corrupt(
                    "sealed cache identity differs",
                ));
            }
        } else {
            let chunk = engine
                .allocators
                .select_by_pos(meta.pos)?
                .try_reference(meta, false)?;
            entry.insert(Arc::new(chunk));
        }
        Ok(())
    }

    fn finish_terminal(&self, slot: &mut StageSlot) -> ImmutableStageResult<()> {
        // The reference is released only after a confirmed terminal write or
        // successful reconciliation. There is at most one holder per stage.
        if slot.chunk.is_some() {
            let mut registry = self.lock_registry()?;
            registry.active = registry.active.checked_sub(1).ok_or(
                ImmutableStageError::Corrupt("terminal stage has no active reservation"),
            )?;
            drop(registry);
            slot.chunk.take();
        }
        Ok(())
    }

    /// Validate the exact authoritative state and completed prefix, then sync
    /// data, directory reachability, and WAL in that order. Pending data is not
    /// promoted: the sender must resend its bound bytes before progress moves.
    pub fn reconcile(
        &self,
        key: &[u8],
        stage_id: &[u8; 16],
    ) -> ImmutableStageResult<ImmutableStageStatus> {
        let _permit = self.permit()?;
        let slot = self.slot(key)?;
        let mut slot = self.lock_existing_stage(key, &slot)?;
        Self::record_for(&slot, stage_id)?;
        self.reconcile_locked(key, &mut slot)
    }

    fn reconcile_locked(
        &self,
        key: &[u8],
        slot: &mut StageSlot,
    ) -> ImmutableStageResult<ImmutableStageStatus> {
        slot.unknown = true;
        let record = if let Some(actual) = self.reservation_record(key, slot)? {
            actual
        } else {
            // A failed initial reservation may not be visible. Reassert this
            // same held position; do not allocate a replacement or release it.
            let candidate = slot.record.as_ref().unwrap();
            let chunk = slot.chunk.as_ref().unwrap();
            Engine::sync_immutable_data(chunk)?;
            self.0.engine.sync_immutable_namespace()?;
            let mut batch = RocksDB::new_write_batch();
            MetaStore::stage_reserve(key, candidate, &mut batch)?;
            self.write_batch(batch, StageWritePoint::Reservation)?;
            candidate.clone()
        };
        slot.reservation_unseen = false;
        match record.state {
            ImmutableStageState::Active => {
                if self.0.engine.meta_store.get_chunk_meta(key)?.is_some()
                    || self
                        .0
                        .engine
                        .meta_store
                        .stage_get_exact(&stage_position_key(record.pos))?
                        .as_deref()
                        != Some(stage_key(key).as_slice())
                {
                    return Err(ImmutableStageError::Corrupt(
                        "invalid active reservation during reconciliation",
                    ));
                }
                Self::check_reservation(&self.0.engine, key, &record)?;
                let chunk = slot
                    .chunk
                    .as_ref()
                    .ok_or(ImmutableStageError::Corrupt("lost reserved holder"))?;
                Self::verify_prefix(chunk, &record)?;
                Engine::sync_immutable_data(chunk)?;
            }
            ImmutableStageState::Sealed => {
                if self
                    .0
                    .engine
                    .meta_store
                    .stage_get_exact(&stage_position_key(record.pos))?
                    .is_some()
                {
                    return Err(ImmutableStageError::Corrupt(
                        "sealed object retains a staging index",
                    ));
                }
                self.publish_cache(key, &record)?;
                let chunk = self
                    .0
                    .engine
                    .get_immutable(key)?
                    .ok_or(ImmutableStageError::Missing)?;
                if Self::verify_prefix(&chunk, &record)? != record.spec.checksum {
                    return Err(ImmutableStageError::Corrupt("sealed fragment CRC mismatch"));
                }
                Engine::sync_immutable_data(&chunk)?;
            }
            ImmutableStageState::Aborted => {
                if self.0.engine.meta_store.get_chunk_meta(key)?.is_some()
                    || self
                        .0
                        .engine
                        .meta_store
                        .stage_get_exact(&stage_position_key(record.pos))?
                        .as_deref()
                        == Some(stage_key(key).as_slice())
                {
                    return Err(ImmutableStageError::Corrupt(
                        "aborted state still owns persistent data",
                    ));
                }
            }
        }
        self.0.engine.sync_immutable_namespace()?;
        self.0
            .engine
            .meta_store
            .sync_wal()
            .map_err(|error| ImmutableStageError::OutcomeUnknown(error.to_string()))?;
        slot.record = Some(record);
        slot.unknown = false;
        if slot.record.as_ref().unwrap().state != ImmutableStageState::Active {
            self.finish_terminal(slot)?;
        }
        Ok(Self::status(&slot))
    }

    /// Atomically install final metadata and its terminal staging record.
    /// add_chunk_mut (including used-size accounting) runs at most once.
    pub fn seal(&self, key: &[u8], stage_id: &[u8; 16]) -> ImmutableStageResult<ChunkMeta> {
        let _permit = self.permit()?;
        let slot = self.slot(key)?;
        let mut slot = self.lock_existing_stage(key, &slot)?;
        let mut record = Self::record_for(&slot, stage_id)?.clone();
        if slot.unknown {
            if record.state == ImmutableStageState::Sealed && slot.chunk.is_none() {
                // A terminal cache miss is never a new commit. Reconfirm its
                // bytes/barriers here instead of replaying additive accounting.
                self.reconcile_locked(key, &mut slot)?;
                record = slot.record.as_ref().unwrap().clone();
            } else {
                return Err(ImmutableStageError::OutcomeUnknown(
                    "reconcile stage before sealing".into(),
                ));
            }
        }
        if self.actual(key, &slot)? != record {
            return Err(ImmutableStageError::Corrupt("seal metadata changed"));
        }
        if record.state == ImmutableStageState::Sealed {
            self.publish_cache(key, &record)?;
            return Ok(record.metadata());
        }
        if record.state != ImmutableStageState::Active
            || record.prefix_bytes() != record.spec.length
            || record.pending.is_some()
        {
            return Err(ImmutableStageError::NotActive);
        }
        Self::check_reservation(&self.0.engine, key, &record)?;
        let chunk = slot
            .chunk
            .as_ref()
            .ok_or(ImmutableStageError::Corrupt("seal has no reservation"))?
            .clone();
        if Self::verify_prefix(&chunk, &record)? != record.spec.checksum {
            return Err(ImmutableStageError::Corrupt(
                "fragment CRC differs from begin intent",
            ));
        }
        slot.unknown = true;
        Engine::sync_immutable_data(&chunk)?;
        self.0.engine.sync_immutable_namespace()?;
        let engine = &self.0.engine;
        let mut entry = engine.meta_cache.entry_by_ref(key);
        if entry.get().is_some() || engine.meta_store.get_chunk_meta(key)?.is_some() {
            return Err(ImmutableStageError::Corrupt(
                "seal destination already exists",
            ));
        }
        record.state = ImmutableStageState::Sealed;
        record.advance_revision()?;
        let mut batch = RocksDB::new_write_batch();
        engine
            .meta_store
            .add_chunk_mut(key, &record.metadata(), &mut batch)?;
        MetaStore::stage_put_record(key, &record, &mut batch)?;
        batch.delete(stage_position_key(record.pos));
        self.write_batch(batch, StageWritePoint::Seal)?;
        drop(entry);
        self.publish_cache(key, &record)?;
        slot.record = Some(record.clone());
        slot.unknown = false;
        self.finish_terminal(&mut slot)?;
        Ok(record.metadata())
    }

    /// Internal cancellation after trusted scope admission has been fenced and
    /// all admitted jobs drained. A clock expiry is not such a fence. No public
    /// RPC/physical-delete authorization is provided by this component.
    pub(crate) fn cancel_after_fence(
        &self,
        key: &[u8],
        stage_id: &[u8; 16],
    ) -> ImmutableStageResult<ImmutableStageStatus> {
        let _permit = self.permit()?;
        let slot = self.slot(key)?;
        let mut slot = self.lock_existing_stage(key, &slot)?;
        let mut record = Self::record_for(&slot, stage_id)?.clone();
        if slot.unknown {
            if record.state == ImmutableStageState::Aborted && slot.chunk.is_none() {
                self.reconcile_locked(key, &mut slot)?;
                record = slot.record.as_ref().unwrap().clone();
            } else {
                return Err(ImmutableStageError::OutcomeUnknown(
                    "reconcile before cancellation".into(),
                ));
            }
        }
        if self.actual(key, &slot)? != record {
            return Err(ImmutableStageError::Corrupt("cancel metadata changed"));
        }
        if record.state == ImmutableStageState::Aborted {
            return Ok(Self::status(&slot));
        }
        if record.state != ImmutableStageState::Active {
            return Err(ImmutableStageError::NotActive);
        }
        Self::check_reservation(&self.0.engine, key, &record)?;
        if self.0.engine.meta_store.get_chunk_meta(key)?.is_some() {
            return Err(ImmutableStageError::Corrupt(
                "cannot cancel readable metadata",
            ));
        }
        slot.unknown = true;
        record.state = ImmutableStageState::Aborted;
        record.pending = None;
        record.advance_revision()?;
        let mut batch = RocksDB::new_write_batch();
        MetaStore::stage_abort(key, &record, &mut batch)?;
        self.write_batch(batch, StageWritePoint::Abort)?;
        slot.record = Some(record);
        slot.unknown = false;
        self.finish_terminal(&mut slot)?;
        Ok(Self::status(&slot))
    }

    /// Owned, verified block read; the persistent block digest was computed
    /// from bytes received by this engine. This is not remote authorization.
    pub fn read_sealed_block(
        &self,
        key: &[u8],
        stage_id: &[u8; 16],
        index: usize,
    ) -> ImmutableStageResult<Vec<u8>> {
        let _permit = self.permit()?;
        let slot = self.slot(key)?;
        let slot = self.lock_existing_stage(key, &slot)?;
        let record = Self::record_for(&slot, stage_id)?;
        if record.state != ImmutableStageState::Sealed || index >= record.spec.block_count() {
            return Err(ImmutableStageError::NotActive);
        }
        if self.actual(key, &slot)? != *record {
            return Err(ImmutableStageError::Corrupt("read stage metadata differs"));
        }
        let chunk = self
            .0
            .engine
            .get_immutable(key)?
            .ok_or(ImmutableStageError::Missing)?;
        if chunk.meta() != &record.metadata() {
            return Err(ImmutableStageError::Corrupt("read chunk identity differs"));
        }
        let len = record.spec.block_len(index);
        let mut buffer = StageBuffer::new()?;
        chunk.pread(
            &mut buffer[..len],
            (index * IMMUTABLE_STAGE_BLOCK_BYTES) as u32,
        )?;
        if StageBlockProof::of(&buffer[..len]) != record.proofs[index] {
            return Err(ImmutableStageError::Corrupt(
                "sealed block checksum mismatch",
            ));
        }
        let mut result = Vec::new();
        result
            .try_reserve_exact(len)
            .map_err(|_| ImmutableStageError::Busy)?;
        result.extend_from_slice(&buffer[..len]);
        Ok(result)
    }
}

#[path = "immutable_trim.rs"]
mod immutable_trim;

#[cfg(test)]
#[path = "immutable_stage_tests.rs"]
mod tests;
