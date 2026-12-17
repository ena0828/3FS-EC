//! Confirming absence is a separate, irreversible fact, never Collect(Missing).
use super::*;
use crate::ec_scope::{EcScopeRevocation, EcTargetRetirement};
use sha2::{Digest, Sha256};

pub(crate) struct EcStageAbsentClaim {
    pub gc: EcStageGcClaim,
    pub closure_digest: [u8; 32],
    pub scope: EcScopeRevocation,
    pub retirement: Option<EcTargetRetirement>,
}
pub(crate) struct EcStageAbsentReceipt {
    pub claim_id: [u8; 16],
    pub ledger_sha256: [u8; 32],
    pub record_revision: u64,
}

// Keep the original limits for a scan quantum. Past the first one, allow
// only one scanner per engine to retain a long-lived RocksDB view. Never
// wait for another scan while holding a slot or a metadata cache entry.
#[derive(Default)]
struct IndexScan<'a> {
    rows: usize,
    bytes: usize,
    extended: Option<IoPermit<'a>>,
}

impl<'a> IndexScan<'a> {
    const ROWS: usize = 65_536;
    const BYTES: usize = 16 * 1024 * 1024;

    fn charge(&mut self, size: usize, active: &'a AtomicUsize) -> ImmutableStageResult<()> {
        if size > Self::BYTES {
            return Err(ImmutableStageError::Corrupt("oversized reverse index entry"));
        }
        if self.rows == Self::ROWS || self.bytes > Self::BYTES - size {
            if self.extended.is_none() {
                self.extended = Some(IoPermit::acquire(active, 1)?);
            }
            std::thread::yield_now();
            self.rows = 0;
            self.bytes = 0;
        }
        self.rows += 1;
        self.bytes += size;
        Ok(())
    }
}

impl ImmutableStagingEngine {
    // One non-tailing iterator pins the same view across both seeks. Never
    // carry a cursor across requests. Closure and the per-key locks prevent
    // a new owner of this key between this view and the receipt write.
    fn absent_indexes(&self, key: &[u8]) -> ImmutableStageResult<()> {
        let mut scan = IndexScan::default();
        let mut it = self.0.engine.meta_store.scan_iterator();
        let reservation = stage_key(key);
        for (prefix, expected) in [
            (MetaKey::POS_TO_CHUNK_KEY_PREFIX, key),
            (STAGE_POSITION_PREFIX, reservation.as_slice()),
        ] {
            it.seek([prefix])?;
            while let Some(k) = it.key().filter(|k| k.first() == Some(&prefix)) {
                let v = it.value().ok_or(ImmutableStageError::Corrupt("missing index value"))?;
                scan.charge(k.len().saturating_add(v.len()), &self.0.long_absence_scans)?;
                if v == expected {
                    return Err(ImmutableStageError::Conflict);
                }
                it.next();
            }
            it.status()?;
        }
        Ok(())
    }

    pub(super) fn validate_absence_on_open(
        engine: &Engine,
        scopes: &crate::ec_scope::EcScopeRegistry,
    ) -> ImmutableStageResult<()> {
        engine.meta_store.iterator().iterate([STAGE_ABSENT_PREFIX], |key, bytes| {
            let key = &key[1..];
            let r = EcStageAbsentRecord::decode(key, bytes)?;
            if r.target.engine != scopes.engine_identity()
                || scopes
                    .load_target(r.target.chain, r.target.target)
                    .map_err(|e| Error::MetaError(format!("absence target: {e}")))?
                    != r.target
                || engine.meta_store.stage_record(key)?.is_some()
                || engine.meta_store.get_chunk_meta(key)?.is_some()
                || engine.meta_store.stage_gc_record(key)?.is_some()
            {
                return Err(Error::MetaError("absence ledger contradicts recovered state".into()));
            }
            Ok(())
        })?;
        // Normal staging recovery validates its reservation namespace. Each
        // receipt separately scans BOTH reverse namespaces at confirmation.
        engine.meta_store.sync_wal()?;
        Ok(())
    }

    // A poisoned registry, a live allocation or an interrupted GC transition
    // cannot be repaired from an absence record. Reject all of those before
    // considering a very narrow recovery of an interrupted receipt write.
    fn absence_slot(&self, key: &[u8]) -> ImmutableStageResult<Arc<Mutex<StageSlot>>> {
        // After reopen or eviction a terminal record can exist only on disk.
        // Installing an empty slot over it would hide the record from reads
        // and exact GC even after this absence request returns Conflict.
        if let Some(slot) = self.lookup_slot(key)? {
            return Ok(slot);
        }
        // The writer is already drained. Share a racing caller's slot and
        // recheck durable presence under the slot lock before any receipt.
        let mut registry = self.lock_registry()?;
        if let Some(slot) = registry.slots.get(&Bytes::from(key)) {
            return Ok(slot.clone());
        }
        Self::cache_space(&mut registry, self.0.limits.max_cached_records)?;
        let slot = Arc::new(Mutex::new(StageSlot::default()));
        registry.slots.insert(key.into(), slot.clone());
        Ok(slot)
    }

    fn sync_absence_wal(&self) -> Result<()> {
        // Target only the receipt barrier, never the earlier closure checks.
        #[cfg(test)]
        let fault = self
            .0
            .fault
            .lock()
            .expect("test stage fault lock")
            .take_if(|f| f.point == StageWritePoint::AbsentWal);
        #[cfg(test)]
        if fault.is_some_and(|f| !f.after_commit) {
            return Err(Error::RocksDBError("test rejected absence WAL sync".into()));
        }
        self.0.engine.meta_store.sync_wal()?;
        #[cfg(test)]
        if fault.is_some() {
            return Err(Error::RocksDBError("test lost absence WAL confirmation".into()));
        }
        Ok(())
    }

    pub(crate) fn confirm_absent_after_close(
        &self,
        key: &[u8],
        c: &EcStageAbsentClaim,
        query: bool,
    ) -> ImmutableStageResult<EcStageAbsentReceipt> {
        self.check_key(key)?;
        self.require_gc(&c.gc)?;
        if c.scope.binding.target != c.gc.target
            || c.scope.binding.scope != c.gc.spec.stage_id
            || c.scope.binding.kind != crate::ec_scope::EcScopeKind::WriteOperation
        {
            let equal = u16::from(c.scope.binding.target == c.gc.target)
                | (u16::from(c.scope.binding.scope == c.gc.spec.stage_id) << 1)
                | (u16::from(c.scope.binding.kind == crate::ec_scope::EcScopeKind::WriteOperation) << 2);
            Self::log_gc_rejection(&c.gc, "absent.scope_binding", 64, 0, 0, equal);
            return Err(ImmutableStageError::Conflict);
        }
        let _permit = self.permit()?;
        self.scopes().confirm_closed_for_absence(c.scope, c.retirement).map_err(|e| {
            Self::log_gc_rejection(&c.gc, "absent.fresh_closure", 4085, 0, 0, 0);
            ImmutableStageError::OutcomeUnknown(format!("absence closure: {e}"))
        })?;
        let expected = EcStageAbsentRecord::new(key, &c.gc, c.closure_digest)?;
        let encoded = expected.encode();
        let digest: [u8; 32] = Sha256::digest(encoded).into();
        let handle = self.absence_slot(key)?;
        let (mut slot, poisoned) = match handle.lock() {
            Ok(guard) => (guard, false),
            Err(error) => (error.into_inner(), true),
        };
        let engine = &self.0.engine;
        // This marker is installed only after checking both reverse indexes
        // under this same slot. It cannot establish durability by itself.
        if poisoned && (!slot.unknown
            || slot.pending_absence != Some(digest)
            || slot.record.is_some()
            || slot.chunk.is_some()
            || slot.gc_pending.is_some())
        {
            return Err(ImmutableStageError::OutcomeUnknown(
                "unrelated poisoned stage slot; reopen the engine".into(),
            ));
        }
        let prior = engine.meta_store.stage_absent_record(key)?;
        if prior.as_ref().is_some_and(|r| r != &expected)
            || slot.pending_absence.is_some_and(|d| d != digest)
        {
            Self::log_gc_rejection(&c.gc, "absent.prior_mismatch", 64, 0, 0, 0);
            return Err(ImmutableStageError::Conflict);
        }
        // Presence bits: cached record/chunk/pending, disk stage/GC/chunk.
        // Keep the original short-circuit DB read order. Unknown bits are not
        // read merely for diagnostics and must not be interpreted as absent.
        let held = u16::from(slot.record.is_some())
            | (u16::from(slot.chunk.is_some()) << 1)
            | (u16::from(slot.gc_pending.is_some()) << 2);
        if held != 0 {
            Self::log_gc_rejection(&c.gc, "absent.local_presence", 64, 7, held, 0);
            return Err(ImmutableStageError::Conflict);
        }
        if engine.meta_store.stage_record(key)?.is_some() {
            Self::log_gc_rejection(&c.gc, "absent.disk_stage", 64, 15, 8, 0);
            return Err(ImmutableStageError::Conflict);
        }
        if engine.meta_store.stage_gc_record(key)?.is_some() {
            Self::log_gc_rejection(&c.gc, "absent.disk_gc", 64, 31, 16, 0);
            return Err(ImmutableStageError::Conflict);
        }
        if engine.meta_store.get_chunk_meta(key)?.is_some() {
            Self::log_gc_rejection(&c.gc, "absent.disk_chunk", 64, 63, 32, 0);
            return Err(ImmutableStageError::Conflict);
        }
        if prior.is_none() && (slot.unknown || slot.pending_absence.is_some() || poisoned) {
            Self::log_gc_rejection(&c.gc, "absent.unconfirmed", 4085, 63, 0, 0);
            return Err(ImmutableStageError::OutcomeUnknown("absence write unconfirmed".into()));
        }
        if prior.is_none() && query {
            Self::log_gc_rejection(&c.gc, "absent.no_ledger", 4001, 63, 0, 0);
            return Err(ImmutableStageError::Missing);
        }
        let mut entry = engine.meta_cache.entry_by_ref(key);
        if entry.get().is_some() {
            Self::log_gc_rejection(&c.gc, "absent.metadata_cache", 64, 63, 0, 0);
            return Err(ImmutableStageError::Conflict);
        }
        self.absent_indexes(key).map_err(|error| {
            if matches!(&error, ImmutableStageError::Conflict) {
                Self::log_gc_rejection(&c.gc, "absent.reverse_index", 64, 63, 0, 0);
            }
            error
        })?;
        if prior.is_none() {
            slot.unknown = true;
            slot.pending_absence = Some(digest);
            let mut batch = RocksDB::new_write_batch();
            batch.put(stage_absent_key(key), encoded);
            self.write_batch(batch, StageWritePoint::Absent)?;
        }
        // Query never inserts a record. A matching committed receipt is
        // acknowledged only after fresh closure, presence and WAL checks.
        self.sync_absence_wal()?;
        slot.unknown = false;
        slot.pending_absence = None;
        if poisoned {
            handle.clear_poison();
        }
        drop(entry);
        Ok(EcStageAbsentReceipt {
            claim_id: expected.claim_id,
            ledger_sha256: digest,
            record_revision: 1,
        })
    }
}

#[test]
fn extended_scan_limit_is_shared_across_quanta_and_released_on_drop() {
    let active = AtomicUsize::new(0);
    let mut other = IndexScan::default();
    other.charge(IndexScan::BYTES, &active).unwrap();
    {
        let mut scan = IndexScan::default();
        for _ in 0..IndexScan::ROWS {
            scan.charge(1, &active).unwrap();
        }
        assert_eq!(active.load(Ordering::Acquire), 0);
        scan.charge(IndexScan::BYTES, &active).unwrap();
        scan.charge(1, &active).unwrap();
        assert_eq!(active.load(Ordering::Acquire), 1);
        assert_eq!(other.charge(1, &active), Err(ImmutableStageError::Busy));
        assert_eq!(other.bytes, IndexScan::BYTES);
    }
    assert_eq!(active.load(Ordering::Acquire), 0);
    other.charge(1, &active).unwrap();
    assert_eq!((other.bytes, other.rows), (1, 1));
    assert!(matches!(
        other.charge(usize::MAX, &active),
        Err(ImmutableStageError::Corrupt(_))
    ));
}
