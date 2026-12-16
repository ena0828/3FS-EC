use std::{cell::RefCell, collections::HashMap, ops::DerefMut};

use super::super::*;
use byteorder::{ByteOrder, LittleEndian};
use derse::{Deserialize, DownwardBytes, Serialize};

#[derive(Debug, Default, Clone)]
pub struct MetaStoreConfig {
    pub rocksdb: RocksDBConfig,
    pub prefix_len: usize,
}

pub struct MetaStore {
    rocksdb: RocksDB,
    config: MetaStoreConfig,
}

pub(crate) struct PendingPosition {
    pub id: Bytes,
    pub meta: ChunkMeta,
    pub intent: WriteIntent,
    occupied: bool,
}

impl PendingPosition {
    pub fn into_position(self) -> (Bytes, ChunkMeta, bool) {
        (self.id, self.meta, self.occupied)
    }
}

impl MetaStore {
    thread_local! {
        static BYTES: RefCell<DownwardBytes> = RefCell::new(DownwardBytes::with_capacity(Size::MB.into()));
    }

    #[cfg(test)]
    thread_local! {
        static LOST_BATCH: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
    }

    // Affect one write batch on the test thread only. Prepared-log puts,
    // WAL barriers and worker threads keep their real behavior.
    #[cfg(test)]
    pub(crate) fn lose_next_batch_for_test(applied: bool) {
        Self::LOST_BATCH.with(|slot| assert!(slot.replace(Some(applied)).is_none()));
    }

    pub fn open(config: &MetaStoreConfig) -> Result<Self> {
        Self::open_with_validation(config, |_| Ok(())).map(|(store, ())| store)
    }

    /// Validate logical records under the same exclusive RocksDB writer lock
    /// before prefix migration or any other MetaStore initialization mutates
    /// them. The validated handle is retained; there is no reopen/TOCTOU gap.
    pub(crate) fn open_with_validation<T>(
        config: &MetaStoreConfig,
        validate: impl FnOnce(&RocksDB) -> Result<T>,
    ) -> Result<(Self, T)> {
        let rocksdb = RocksDB::open::<MetaMergeOp>(&config.rocksdb)?;
        let validation = validate(&rocksdb)?;
        let mut this = MetaStore {
            rocksdb,
            config: config.clone(),
        };
        this.update_used_size_if_need()?;
        Ok((this, validation))
    }

    pub fn get_chunk_meta(&self, chunk_id: &[u8]) -> Result<Option<ChunkMeta>> {
        self.read_meta(MetaKey::chunk_meta_key(chunk_id))
    }

    #[cfg(test)]
    pub(crate) fn get_writing_chunk_meta(&self, chunk_id: &[u8]) -> Result<Option<ChunkMeta>> {
        Ok(self.pending_write(chunk_id)?.map(|(_, meta)| meta))
    }

    pub(crate) fn pending_write(&self, id: &[u8]) -> Result<Option<(WriteIntent, ChunkMeta)>> {
        self.rocksdb
            .get(MetaKey::writing_chunk_key(id))?
            .map(|bytes| WriteIntent::decode(id, bytes.as_ref()))
            .transpose()
    }

    fn read_meta(&self, key: MetaKey) -> Result<Option<ChunkMeta>> {
        let value = self.rocksdb.get(key)?;

        if let Some(value) = value {
            Ok(Some(
                ChunkMeta::deserialize(value.as_ref()).map_err(Error::SerializationError)?,
            ))
        } else {
            Ok(None)
        }
    }

    pub fn query_chunks(
        &self,
        begin: impl AsRef<[u8]>,
        end: impl AsRef<[u8]>,
        max_count: u64,
    ) -> Result<Vec<(Bytes, ChunkMeta)>> {
        let it = self.iterator();
        self.query_chunks_from_iterator(it, begin, end, max_count)
    }

    pub fn query_chunks_from_iterator(
        &self,
        mut it: RocksDBIterator,
        begin: impl AsRef<[u8]>,
        end: impl AsRef<[u8]>,
        max_count: u64,
    ) -> Result<Vec<(Bytes, ChunkMeta)>> {
        let end_key = MetaKey::chunk_meta_key(end.as_ref());
        it.seek(&end_key)?;

        if it.key() == Some(end_key.as_ref()) {
            it.next(); // [begin, end)
        }
        self.read_chunk_page(it, begin, max_count)
    }

    pub(crate) fn query_prefix_from_iterator(
        &self,
        mut it: RocksDBIterator,
        prefix: &[u8],
    ) -> Result<Vec<(Bytes, ChunkMeta)>> {
        if prefix.is_empty() || prefix.len() != self.config.prefix_len {
            return self.query_chunks_from_iterator(it, prefix, prefix, u64::MAX);
        }
        // A complete target inventory includes the shortest legal chunk ID,
        // which equals its prefix. Retain the original iterator's snapshot.
        it.seek(MetaKey::chunk_meta_key(prefix))?;
        self.read_chunk_page(it, prefix, u64::MAX)
    }

    fn read_chunk_page(
        &self,
        mut it: RocksDBIterator,
        begin: impl AsRef<[u8]>,
        max_count: u64,
    ) -> Result<Vec<(Bytes, ChunkMeta)>> {
        let mut out = Vec::<(Bytes, ChunkMeta)>::with_capacity(4096);
        while (out.len() as u64) < max_count {
            if !it.valid() {
                break;
            }
            let key = it.checked_key()?;
            if key[0] != MetaKey::CHUNK_META_KEY_PREFIX {
                break;
            }
            let chunk_id = MetaKey::parse_chunk_meta_key(key);
            // Complementing bytes reverses the first difference, but a
            // shorter ID still sorts before all its extensions. A strict
            // prefix of begin can therefore precede a qualifying chunk.
            let below = begin.as_ref() > chunk_id.as_ref();
            if below && !begin.as_ref().starts_with(chunk_id.as_slice()) {
                break;
            }
            self.check_chunk_id(&chunk_id)?;
            if below {
                it.next();
                continue;
            }
            let value = it
                .value()
                .ok_or_else(|| Error::MetaError("missing chunk metadata".into()))?;
            let chunk_meta = ChunkMeta::deserialize(value).map_err(Error::SerializationError)?;
            out.push((chunk_id, chunk_meta));
            it.next();
        }

        // An error on advance also ends iteration. A partial inventory
        // cannot establish that all chunks of a replica were reconciled.
        it.status()?;
        Ok(out)
    }

    pub fn query_chunks_by_timestamp(
        &self,
        prefix: &[u8],
        begin: u64,
        end: u64,
        max_count: u64,
    ) -> Result<Vec<Bytes>> {
        self.check_prefix(prefix)?;
        let mut it = self.iterator();
        let mut out = Vec::<Bytes>::with_capacity(4096);

        let begin_key = MetaKey::timestamp_key_filter(prefix, begin);
        it.seek(&begin_key)?;

        for _ in 0..max_count {
            if !it.valid() {
                break;
            }

            let key = it.checked_key()?;
            if key[0] != MetaKey::TIMESTAMP_KEY_PREFIX {
                break;
            }
            if !key[1..].starts_with(prefix) {
                break;
            }

            let (timestamp, chunk_id) = MetaKey::parse_timestamp_key(key, self.config.prefix_len)?;
            if timestamp < end {
                out.push(chunk_id)
            } else {
                break;
            }

            it.next();
        }

        it.status()?;
        Ok(out)
    }

    #[inline(always)]
    pub fn write(&self, write_batch: rocksdb::WriteBatch, sync: bool) -> Result<()> {
        #[cfg(test)]
        if let Some(applied) = Self::LOST_BATCH.with(|slot| slot.take()) {
            if applied {
                self.rocksdb.write(write_batch, sync)?;
            }
            return Err(Error::RocksDBError("injected lost batch status".into()));
        }
        self.rocksdb.write(write_batch, sync)
    }

    /// Synchronize existing metadata records; do not repeat allocation or size
    /// accounting updates while reconfirming an immutable committed object.
    pub fn sync_wal(&self) -> Result<()> {
        self.rocksdb.sync_wal()
    }

    pub fn add_chunk(&self, chunk_id: &[u8], chunk_meta: &ChunkMeta, sync: bool) -> Result<()> {
        let mut write_batch = RocksDB::new_write_batch();
        self.add_chunk_mut(chunk_id, chunk_meta, &mut write_batch)?;
        self.write(write_batch, sync)
    }

    pub fn add_chunk_mut(
        &self,
        chunk_id: &[u8],
        chunk_meta: &ChunkMeta,
        write_batch: &mut rocksdb::WriteBatch,
    ) -> Result<()> {
        // 1. add chunk meta.
        let chunk_meta_key = MetaKey::chunk_meta_key(chunk_id);
        Self::with_tls_bytes(|bytes| {
            chunk_meta
                .serialize_to(bytes)
                .map_err(Error::SerializationError)?;
            write_batch.put(chunk_meta_key, &bytes[..]);
            Ok(())
        })?;

        // 2. add pos->chunk map.
        let pos_to_chunk_key = MetaKey::pos_to_chunk_key(chunk_meta.pos);
        write_batch.put(pos_to_chunk_key, chunk_id);

        // 3. update group bits.
        let group_bits_key = MetaKey::group_bits_key(chunk_meta.pos.group_id());
        Self::with_tls_bytes(|bytes| {
            MergeState::acquire(chunk_meta.pos.index())
                .serialize_to(bytes)
                .map_err(Error::SerializationError)?;
            write_batch.merge(group_bits_key, &bytes[..]);
            Ok(())
        })?;

        // 4. update used size.
        self.update_used_size(chunk_id, chunk_meta.pos.chunk_size().0 as i64, write_batch)?;

        // 5. add timestamp->chunk map.
        let timestamp_key =
            MetaKey::timestamp_key(chunk_meta.timestamp, chunk_id, self.config.prefix_len);
        write_batch.put(timestamp_key, chunk_id);

        // 6. remove writing chunk log.
        self.remove_writing_chunk_mut(chunk_id, write_batch);

        Ok(())
    }

    pub fn move_chunk(
        &self,
        chunk_id: &[u8],
        old_meta: &ChunkMeta,
        new_meta: &ChunkMeta,
        sync: bool,
    ) -> Result<()> {
        let mut write_batch = RocksDB::new_write_batch();
        self.move_chunk_mut(chunk_id, old_meta, new_meta, &mut write_batch)?;
        self.write(write_batch, sync)
    }

    pub fn move_chunk_mut(
        &self,
        chunk_id: &[u8],
        old_meta: &ChunkMeta,
        new_meta: &ChunkMeta,
        write_batch: &mut rocksdb::WriteBatch,
    ) -> Result<()> {
        // 1. change chunk meta.
        let chunk_meta_key = MetaKey::chunk_meta_key(chunk_id);
        Self::with_tls_bytes(|bytes| {
            new_meta
                .serialize_to(bytes)
                .map_err(Error::SerializationError)?;
            write_batch.put(chunk_meta_key, bytes.as_slice());
            Ok(())
        })?;

        if old_meta.pos != new_meta.pos {
            // 2. remove old pos->chunk map.
            let old_pos = old_meta.pos;
            let pos_to_chunk_key = MetaKey::pos_to_chunk_key(old_pos);
            write_batch.delete(pos_to_chunk_key);

            let group_bits_key = MetaKey::group_bits_key(old_pos.group_id());
            Self::with_tls_bytes(|bytes| {
                MergeState::release(old_pos.index())
                    .serialize_to(bytes)
                    .map_err(Error::SerializationError)?;
                write_batch.merge(group_bits_key, &bytes[..]);
                Ok(())
            })?;

            // 3. add new pos->chunk map.
            let pos_to_chunk_key = MetaKey::pos_to_chunk_key(new_meta.pos);
            write_batch.put(pos_to_chunk_key, chunk_id);

            let group_bits_key = MetaKey::group_bits_key(new_meta.pos.group_id());
            Self::with_tls_bytes(|bytes| {
                MergeState::acquire(new_meta.pos.index())
                    .serialize_to(bytes)
                    .map_err(Error::SerializationError)?;
                write_batch.merge(group_bits_key, &bytes[..]);
                Ok(())
            })?;

            // 4. update used size.
            self.update_used_size(
                chunk_id,
                new_meta.pos.chunk_size().0 as i64 - old_pos.chunk_size().0 as i64,
                write_batch,
            )?;
        }

        // 5. Physical relocation keeps the timestamp. Deleting after
        // inserting the same key would make the chunk invisible to scans.
        self.check_chunk_id(chunk_id)?;
        if old_meta.timestamp != new_meta.timestamp {
            let old_key =
                MetaKey::timestamp_key(old_meta.timestamp, chunk_id, self.config.prefix_len);
            write_batch.delete(old_key);
        }
        let timestamp_key =
            MetaKey::timestamp_key(new_meta.timestamp, chunk_id, self.config.prefix_len);
        write_batch.put(timestamp_key, []);

        // 6. remove writing chunk log.
        self.remove_writing_chunk_mut(chunk_id, write_batch);

        Ok(())
    }

    pub fn remove(&self, chunk_id: &[u8], chunk_meta: &ChunkMeta, sync: bool) -> Result<()> {
        let mut write_batch = RocksDB::new_write_batch();
        self.remove_mut(chunk_id, chunk_meta, &mut write_batch)?;
        self.write(write_batch, sync)
    }

    pub fn remove_mut(
        &self,
        chunk_id: &[u8],
        chunk_meta: &ChunkMeta,
        write_batch: &mut rocksdb::WriteBatch,
    ) -> Result<()> {
        // 1. delete chunk meta.
        let chunk_meta_key = MetaKey::chunk_meta_key(chunk_id);
        write_batch.delete(chunk_meta_key);

        // 2. delete pos->chunk map.
        let pos_to_chunk_key = MetaKey::pos_to_chunk_key(chunk_meta.pos);
        write_batch.delete(pos_to_chunk_key);

        // 3. release position.
        let group_bits_key = MetaKey::group_bits_key(chunk_meta.pos.group_id());
        Self::with_tls_bytes(|bytes| {
            MergeState::release(chunk_meta.pos.index())
                .serialize_to(bytes)
                .map_err(Error::SerializationError)?;
            write_batch.merge(group_bits_key, &bytes[..]);
            Ok(())
        })?;

        // 4. update used size.
        self.update_used_size(
            chunk_id,
            -(chunk_meta.pos.chunk_size().0 as i64),
            write_batch,
        )?;

        // 5. delete timestamp->chunk map.
        let timestamp_key =
            MetaKey::timestamp_key(chunk_meta.timestamp, chunk_id, self.config.prefix_len);
        write_batch.delete(timestamp_key);

        // 6. remove writing chunk log.
        self.remove_writing_chunk_mut(chunk_id, write_batch);

        Ok(())
    }

    pub fn allocate_group(&self, group_id: GroupId) -> Result<()> {
        let group_bits_key = MetaKey::group_bits_key(group_id);
        self.rocksdb
            .put(group_bits_key, GroupState::empty().as_bytes(), true)
    }

    pub fn remove_group(&self, group_id: GroupId) -> Result<()> {
        let group_bits_key = MetaKey::group_bits_key(group_id);
        self.rocksdb.delete(group_bits_key, true)
    }

    pub fn iterator(&self) -> RocksDBIterator {
        self.rocksdb.new_iterator()
    }

    // A full reverse-index scan should not displace foreground point reads.
    pub(crate) fn scan_iterator(&self) -> RocksDBIterator {
        self.rocksdb.iterator_with_cache(false)
    }

    fn update_used_size(
        &self,
        chunk_id: &[u8],
        diff: i64,
        write_batch: &mut rocksdb::WriteBatch,
    ) -> Result<()> {
        self.check_chunk_id(chunk_id)?;
        let used_size_key = MetaKey::used_size_key(&chunk_id[..self.config.prefix_len]);
        write_batch.merge(used_size_key, diff.to_le_bytes());
        Ok(())
    }

    pub fn persist_writing_chunk(&self, chunk_id: &[u8], chunk_meta: &ChunkMeta) -> Result<()> {
        self.persist_pending_write(chunk_id, chunk_meta, WriteIntent::Untagged)
    }

    pub(crate) fn persist_pending_write(
        &self,
        chunk_id: &[u8],
        chunk_meta: &ChunkMeta,
        intent: WriteIntent,
    ) -> Result<()> {
        let key = MetaKey::writing_chunk_key(chunk_id);
        Self::with_tls_bytes(|bytes| {
            intent.encode(chunk_id, chunk_meta, bytes)?;
            self.rocksdb.put(key, &bytes[..], true)
        })
    }

    // A single removal of a missing key deletes its prepare log directly.
    // Keep this fault distinct from WriteBatch so the test must hit DB::delete.
    #[cfg(test)]
    thread_local! {
        static LOST_WRITING_DELETE: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
    }

    #[cfg(test)]
    pub(crate) fn lose_next_writing_delete_for_test(applied: bool) {
        Self::LOST_WRITING_DELETE.with(|slot| assert!(slot.replace(Some(applied)).is_none()));
    }

    pub fn remove_writing_chunk(&self, chunk_id: &[u8], sync: bool) -> Result<()> {
        let chunk_meta_key = MetaKey::writing_chunk_key(chunk_id);
        #[cfg(test)]
        if let Some(applied) = Self::LOST_WRITING_DELETE.with(|slot| slot.take()) {
            if applied {
                self.rocksdb.delete(chunk_meta_key, sync)?;
            }
            return Err(Error::RocksDBError(
                "injected lost writing delete status".into(),
            ));
        }
        self.rocksdb.delete(chunk_meta_key, sync)
    }

    pub fn remove_writing_chunk_mut(&self, chunk_id: &[u8], write_batch: &mut rocksdb::WriteBatch) {
        write_batch.delete(MetaKey::writing_chunk_key(chunk_id));
    }

    pub fn occupy_uncommitted_positions(&mut self) -> Result<Vec<(Bytes, ChunkMeta, bool)>> {
        Ok(self
            .reserve_pending_positions()?
            .into_iter()
            .map(PendingPosition::into_position)
            .collect())
    }

    // Read every pending key, including a malformed bare prefix, before
    // reserving any position. Keep the configured id length throughout.
    pub(crate) fn reserve_pending_positions(&self) -> Result<Vec<PendingPosition>> {
        let mut pending = Vec::new();
        let mut it = self.iterator();
        it.seek(MetaKey::writing_chunk_key_prefix())?;
        while let Some(key) = it.key() {
            if key.first() != Some(&MetaKey::WRITING_CHUNK_KEY_PREFIX) {
                break;
            }
            let id = MetaKey::parse_writing_chunk_key(key)?;
            self.check_chunk_id(&id)?;
            let (intent, meta) = WriteIntent::decode(
                &id,
                it.value()
                    .ok_or_else(|| Error::MetaError("missing pending value".into()))?,
            )?;
            pending.push(PendingPosition {
                id,
                meta,
                intent,
                occupied: false,
            });
            it.next();
        }
        it.status()?;
        drop(it);

        let mut write_batch = RocksDB::new_write_batch();
        let mut count = 0;
        let mut seen = std::collections::HashSet::with_capacity(pending.len());
        for record in &mut pending {
            let pos = record.meta.pos;
            pos.allocator_index()?;
            if Size::from(record.meta.len) > pos.chunk_size() || !seen.insert(pos) {
                return Err(Error::MetaError(format!(
                    "invalid or repeated pending position {pos:?}"
                )));
            }
            let committed = self
                .get_chunk_meta(&record.id)?
                .is_some_and(|meta| meta.pos == pos);
            let owner = self.rocksdb.get(MetaKey::pos_to_chunk_key(pos))?;
            let bits = self.rocksdb.get(MetaKey::group_bits_key(pos.group_id()))?;
            let allocated = bits
                .as_deref()
                .map(GroupState::from)
                .transpose()?
                .is_some_and(|group| group.check(pos.index()));

            // The reverse index and bitmap change in one batch. A prior open
            // may already have reserved this position but stopped before
            // loading the allocator. Vacate that temporary reservation only.
            record.occupied = !committed;
            if allocated && owner.as_deref() == Some(record.id.as_slice()) {
                continue;
            }
            if committed || allocated || owner.is_some() {
                return Err(Error::MetaError(format!(
                    "inconsistent ownership of pending position {pos:?}"
                )));
            }
            count += 1;
            write_batch.put(MetaKey::pos_to_chunk_key(pos), record.id.as_slice());
            let group_bits_key = MetaKey::group_bits_key(pos.group_id());
            Self::with_tls_bytes(|bytes| {
                MergeState::acquire(pos.index())
                    .serialize_to(bytes)
                    .map_err(Error::SerializationError)?;
                write_batch.merge(group_bits_key, &bytes[..]);
                Ok(())
            })?;
        }
        if count > 0 {
            self.write(write_batch, true)?;
            tracing::info!("occupy {} positions for writing chunks", count);
        }
        Ok(pending)
    }

    pub fn vacate_uncommitted_positions(
        &self,
        uncommitted_chunks: impl IntoIterator<Item = (Bytes, ChunkMeta, bool)>,
    ) -> Result<()> {
        let mut write_batch = RocksDB::new_write_batch();
        let mut count = 0;
        for (_, chunk_meta, occupied) in uncommitted_chunks {
            if !occupied {
                continue;
            }

            count += 1;
            let pos_to_chunk_key = MetaKey::pos_to_chunk_key(chunk_meta.pos);
            write_batch.delete(pos_to_chunk_key);

            let group_bits_key = MetaKey::group_bits_key(chunk_meta.pos.group_id());
            Self::with_tls_bytes(|bytes| {
                MergeState::release(chunk_meta.pos.index())
                    .serialize_to(bytes)
                    .map_err(Error::SerializationError)?;
                write_batch.merge(group_bits_key, &bytes[..]);
                Ok(())
            })?;
        }
        self.write(write_batch, true)?;
        tracing::info!("vacate {} positions for writing chunks", count);
        Ok(())
    }

    fn check_chunk_id(&self, chunk_id: &[u8]) -> Result<()> {
        let prefix_len = self.config.prefix_len;
        if chunk_id.len() < prefix_len {
            return Err(Error::InvalidArg(format!(
                "chunk_id.len() < prefix len: {:?}, {}",
                chunk_id, prefix_len
            )));
        }
        Ok(())
    }

    fn check_prefix(&self, prefix: &[u8]) -> Result<()> {
        let prefix_len = self.config.prefix_len;
        if prefix.len() != prefix_len {
            return Err(Error::InvalidArg(format!(
                "prefix.len() != prefix len: {:?}, {}",
                prefix, prefix_len
            )));
        }
        Ok(())
    }

    pub fn query_used_size(&self, prefix: &[u8]) -> Result<u64> {
        self.check_prefix(prefix)?;

        let used_size_key = MetaKey::used_size_key(prefix);
        let value = self.rocksdb.get(used_size_key)?;
        if let Some(size) = value {
            if size.len() != std::mem::size_of::<u64>() {
                Err(Error::InvalidArg(format!(
                    "invalid size length: {:?}",
                    size.as_ref()
                )))
            } else {
                Ok(LittleEndian::read_u64(size.as_ref()))
            }
        } else {
            Ok(0)
        }
    }

    fn with_tls_bytes<F, R>(f: F) -> R
    where
        F: FnOnce(&mut DownwardBytes) -> R,
    {
        Self::BYTES.with(|v| {
            let mut bytes = v.borrow_mut();
            let result = f(bytes.deref_mut());
            bytes.clear_and_shrink_to(Size::MB.into());
            result
        })
    }

    fn update_used_size_if_need(&mut self) -> Result<()> {
        let old_len = match self.rocksdb.get(MetaKey::used_size_prefix_len_key())? {
            Some(value) => {
                if value.len() != std::mem::size_of::<u32>() {
                    return Err(Error::InvalidArg(format!(
                        "invalid used size prefix length: {:?}",
                        value.as_ref()
                    )));
                }
                LittleEndian::read_u32(value.as_ref()) as usize
            }
            None => 0,
        };

        let prefix_len = self.config.prefix_len;
        if old_len == prefix_len {
            return Ok(());
        }

        let mut map = HashMap::<Bytes, u64>::new();
        if prefix_len == 0 {
            map.insert(Bytes::new(), 0);
        }
        let mut it = self.iterator();
        it.iterate(MetaKey::chunk_meta_key_prefix(), |key, value| {
            let mut chunk_id = MetaKey::parse_chunk_meta_key(key);
            chunk_id.resize(prefix_len, 0);
            let chunk_meta = ChunkMeta::deserialize(value).map_err(Error::SerializationError)?;
            let chunk_size = chunk_meta.pos.chunk_size().0;
            map.entry(chunk_id)
                .and_modify(|v| *v += chunk_size)
                .or_insert(chunk_size);
            Ok(())
        })?;

        let mut write_batch = RocksDB::new_write_batch();
        write_batch.put(
            MetaKey::used_size_prefix_len_key(),
            (prefix_len as u32).to_le_bytes(),
        );
        for (prefix, size) in map {
            write_batch.put(MetaKey::used_size_key(&prefix), size.to_le_bytes())
        }
        self.write(write_batch, true)
    }

    pub const V1_FIX_TIMESTAMP: u8 = 1;
    pub const LATEST_VERSION: u8 = Self::V1_FIX_TIMESTAMP;

    pub fn get_version(&self) -> Result<u8> {
        match self.rocksdb.get(MetaKey::version_key())? {
            Some(value) if !value.is_empty() => Ok(value[0]),
            Some(value) => Err(Error::InvalidArg(format!(
                "invalid version: {:?}",
                value.as_ref()
            ))),
            None => Ok(0),
        }
    }

    pub fn set_version(&self, version: u8) -> Result<()> {
        self.rocksdb.put(MetaKey::version_key(), [version], true)
    }

    pub fn remove_range_mut(
        &self,
        prefix: u8,
        write_batch: &mut rocksdb::WriteBatch,
    ) -> Result<()> {
        if prefix == MetaKey::CHUNK_META_KEY_PREFIX
            || prefix == MetaKey::GROUP_BITS_KEY_PREFIX
            || prefix == MetaKey::POS_TO_CHUNK_KEY_PREFIX
            || prefix == MetaKey::USED_SIZE_KEY_PREFIX
            || prefix == MetaKey::USED_SIZE_PREFIX_LEN_KEY
        {
            return Err(Error::InvalidArg(format!(
                "invalid remove range: {}",
                prefix
            )));
        }

        write_batch.delete_range(&[prefix], &[prefix + 1]);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_meta_store_normal() {
        let dir = tempfile::tempdir().unwrap();

        let config = MetaStoreConfig {
            rocksdb: RocksDBConfig {
                path: dir.path().into(),
                create: true,
                ..Default::default()
            },
            ..Default::default()
        };

        let meta_store = MetaStore::open(&config).unwrap();

        let chunk_id = "1000".as_bytes();
        let chunk_meta = meta_store.get_chunk_meta(chunk_id).unwrap();
        assert!(chunk_meta.is_none());

        let chunk_meta_in = ChunkMeta {
            chunk_ver: 1,
            ..Default::default()
        };
        meta_store
            .add_chunk(chunk_id, &chunk_meta_in, false)
            .unwrap();

        let chunk_id = "1000".as_bytes();
        let chunk_meta_out = meta_store.get_chunk_meta(chunk_id).unwrap().unwrap();
        assert_eq!(chunk_meta_in, chunk_meta_out);
        assert_eq!(meta_store.query_chunks([], "100", 10).unwrap().len(), 1);

        meta_store.remove(chunk_id, &chunk_meta_out, false).unwrap();

        let mut write_batch = RocksDB::new_write_batch();
        meta_store
            .remove_range_mut(MetaKey::CHUNK_META_KEY_PREFIX, &mut write_batch)
            .unwrap_err();

        meta_store
            .rocksdb
            .put(MetaKey::version_key(), &[], false)
            .unwrap();
        meta_store.get_version().unwrap_err();
    }

    #[test]
    fn test_meta_get_set() {
        let dir = tempfile::tempdir().unwrap();

        let config = MetaStoreConfig {
            rocksdb: RocksDBConfig {
                path: dir.path().into(),
                create: true,
                ..Default::default()
            },
            ..Default::default()
        };

        let meta_store = MetaStore::open(&config).unwrap();

        let group_id = GroupId::default();
        let mut chunk_meta = ChunkMeta::default();
        for i in 0..128u32 {
            chunk_meta.pos = Position::new(group_id, 2 * i as u8);
            meta_store
                .add_chunk(&i.to_be_bytes(), &chunk_meta, false)
                .unwrap();
        }

        let vec = meta_store
            .query_chunks(10u32.to_be_bytes(), 20u32.to_be_bytes(), 30)
            .unwrap();
        assert_eq!(vec.len(), 10);
        assert_eq!(vec.first().unwrap().0.as_ref(), &19u32.to_be_bytes());
        assert_eq!(vec.last().unwrap().0.as_ref(), &10u32.to_be_bytes());

        let vec = meta_store
            .query_chunks(80u32.to_be_bytes(), 100u32.to_be_bytes(), 30)
            .unwrap();
        assert_eq!(vec.len(), 20);

        let mut it = meta_store.iterator();
        let mut count = 0;
        it.iterate(MetaKey::group_bits_key_prefix(), |_key, value| {
            count += 1;
            let bits = GroupState::from(value)?;
            assert_eq!(bits.count(), 128);
            for i in 0..128 {
                assert!(bits.check(i * 2));
                assert!(!bits.check(i * 2 + 1));
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(count, 1);

        for i in 0..128u32 {
            chunk_meta.pos = Position::new(group_id, 1 + 2 * i as u8);
            meta_store
                .add_chunk(&i.to_be_bytes(), &chunk_meta, false)
                .unwrap();
        }

        let mut it = meta_store.iterator();
        let mut count = 0;
        it.iterate(MetaKey::group_bits_key_prefix(), |_key, value| {
            count += 1;
            let bits = GroupState::from(value)?;
            assert_eq!(bits.count(), 256);
            assert!(bits.is_full());
            Ok(())
        })
        .unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    fn test_meta_store_open_failed() {
        let config = MetaStoreConfig {
            rocksdb: RocksDBConfig {
                path: "/proc/test".into(),
                create: true,
                ..Default::default()
            },
            ..Default::default()
        };

        assert!(MetaStore::open(&config).is_err());
    }

    #[test]
    fn test_meta_store_update_used_size() {
        let dir = tempfile::tempdir().unwrap();

        let config = MetaStoreConfig {
            rocksdb: RocksDBConfig {
                path: dir.path().into(),
                create: true,
                ..Default::default()
            },
            prefix_len: 4,
        };

        let meta_store = MetaStore::open(&config).unwrap();

        let chunk_id = [0, 1, 2, 3];
        let group_id = GroupId::default();
        let chunk_meta = ChunkMeta {
            pos: Position::new(group_id, 0_u8),
            ..Default::default()
        };
        meta_store
            .add_chunk(&chunk_id[..3], &chunk_meta, false)
            .unwrap_err();
        meta_store.add_chunk(&chunk_id, &chunk_meta, false).unwrap();

        meta_store.query_used_size(&chunk_id[..3]).unwrap_err();
        assert_eq!(
            meta_store.query_used_size(&chunk_id).unwrap(),
            CHUNK_SIZE_NORMAL
        );
        assert_eq!(meta_store.query_used_size(&0u32.to_le_bytes()).unwrap(), 0);

        meta_store
            .query_chunks_by_timestamp(&0u32.to_le_bytes(), 0, u64::MAX, u64::MAX)
            .unwrap();

        meta_store.remove(&chunk_id, &chunk_meta, false).unwrap();
        assert_eq!(meta_store.query_used_size(&chunk_id).unwrap(), 0);

        let key = MetaKey::used_size_key(&chunk_id);
        meta_store.rocksdb.put(key, [], false).unwrap();
        meta_store.query_used_size(&chunk_id).unwrap_err();

        meta_store
            .rocksdb
            .put(MetaKey::used_size_prefix_len_key(), [233], false)
            .unwrap();
        drop(meta_store);
        assert!(MetaStore::open(&config).is_err());
    }

    #[test]
    fn test_meta_store_update_used_size_prefix_len() {
        let dir = tempfile::tempdir().unwrap();

        let mut config = MetaStoreConfig {
            rocksdb: RocksDBConfig {
                path: dir.path().into(),
                create: true,
                ..Default::default()
            },
            prefix_len: 0,
        };

        const N: u64 = 1024;
        let start = ChunkMeta::now();
        let meta_store = MetaStore::open(&config).unwrap();
        for i in 0..N {
            let chunk_id = i.to_le_bytes();
            let id = i as u8;
            let chunk_size = if id % 2 == 0 {
                CHUNK_SIZE_NORMAL
            } else {
                CHUNK_SIZE_SMALL
            };

            let pos = Position::new(GroupId::new(chunk_size, 0, 0), id);
            let meta = ChunkMeta {
                pos,
                ..Default::default()
            };
            meta_store.add_chunk(&chunk_id, &meta, false).unwrap();
        }

        let size = meta_store.query_used_size(&[]).unwrap();
        assert_eq!(size, N / 2 * (CHUNK_SIZE_NORMAL.0 + CHUNK_SIZE_SMALL.0));

        let mut write_batch = RocksDB::new_write_batch();
        write_batch.put("m", "m");
        meta_store.write(write_batch, false).unwrap();

        let end = ChunkMeta::now();
        let vec = meta_store
            .query_chunks_by_timestamp(&[], 0, start, u64::MAX)
            .unwrap();
        assert!(vec.is_empty());
        let vec = meta_store
            .query_chunks_by_timestamp(&[], start, end + 1, u64::MAX)
            .unwrap();
        assert_eq!(vec.len(), N as usize);

        drop(meta_store);

        config.prefix_len = 1;
        let meta_store = MetaStore::open(&config).unwrap();
        for i in 0..=u8::MAX {
            let size = meta_store.query_used_size(&[i]).unwrap();
            if i % 2 == 0 {
                assert_eq!(size, N / 256 * CHUNK_SIZE_NORMAL.0);
            } else {
                assert_eq!(size, N / 256 * CHUNK_SIZE_SMALL.0);
            }
        }

        for i in 0..N {
            let chunk_id = i.to_le_bytes();
            let meta = meta_store.get_chunk_meta(&chunk_id).unwrap().unwrap();
            meta_store.remove(&chunk_id, &meta, false).unwrap();
        }
        for i in 0..=u8::MAX {
            let size = meta_store.query_used_size(&[i]).unwrap();
            assert_eq!(size, 0);
        }

        drop(meta_store);
        config.prefix_len = 0;
        let meta_store = MetaStore::open(&config).unwrap();
        let size = meta_store.query_used_size(&[]).unwrap();
        assert_eq!(size, 0);
    }
}
