use super::*;

const PREFIX: &[u8] = b"ec";
const KEY: &[u8] = b"ec-rm";
const DATA: &[u8] = b"old-data";
const REQUEST: u64 = 41;

fn seed(engine: &Engine) -> ChunkMeta {
    let original = prepare(engine, KEY, DATA).unwrap();
    let base = engine.commit_chunk(original, true).unwrap();
    assert_eq!(base.meta().chunk_ver, 1);
    assert_eq!(base.meta().len, DATA.len() as u32);
    assert_eq!(committed_bytes(engine, KEY), DATA);
    base.meta().clone()
}

fn delete(chain_ver: u32, update_ver: u32) -> UpdateReq {
    UpdateReq {
        is_remove: true,
        chain_ver,
        update_ver,
        last_request_id: REQUEST,
        last_client_low: 9,
        last_client_high: 17,
        ..Default::default()
    }
}

fn count(engine: &Engine) -> usize {
    engine.query_chunks(KEY, b"ec-rn", 2).unwrap().len()
}

fn no_key(engine: &Engine, key: MetaKey) {
    let mut it = engine.meta_store.iterator();
    it.seek(key.as_ref()).unwrap();
    assert_ne!(it.key(), Some(key.as_ref()));
}

fn absent(engine: &Engine, original: Option<&ChunkMeta>, candidate: &ChunkMeta) {
    let from_cache = engine.get(KEY).unwrap().map(|c| c.meta().clone());
    let persisted = engine.meta_store.get_chunk_meta(KEY).unwrap();
    let billed = engine.meta_store.query_used_size(PREFIX).unwrap();
    assert_eq!(
        (count(engine), billed, from_cache, persisted),
        (0, 0, None, None),
        "REMOVE recovery must not publish the prepared metadata as an ordinary chunk"
    );
    assert!(engine.query_uncommitted_chunks(PREFIX).unwrap().is_empty());
    no_key(engine, MetaKey::writing_chunk_key(KEY));
    for m in original.into_iter().chain(std::iter::once(candidate)) {
        no_key(engine, MetaKey::pos_to_chunk_key(m.pos));
        no_key(
            engine,
            MetaKey::timestamp_key(m.timestamp, KEY, PREFIX.len()),
        );
    }
}

fn pending_delete(engine: &Engine, present: bool) -> ChunkMeta {
    // A head selects the next version. A successor can receive a
    // versioned delete even if its local copy is already absent.
    let mut req = delete(8, if present { 0 } else { 2 });
    let owner = engine.update_chunk(KEY, &mut req).unwrap();
    assert!(owner.is_remove);
    assert_eq!(req.out_non_existent, !present);
    let candidate = owner.meta().clone();
    assert_eq!(candidate.last_request_id, REQUEST);
    assert_eq!(candidate.chunk_ver, 2);
    assert!(candidate.uncommitted);
    assert_relocation_log(engine, KEY, &candidate);
    assert!(engine.handle_uncommitted_chunks(PREFIX, 10).is_err());
    assert_relocation_log(engine, KEY, &candidate);
    drop(owner);
    candidate
}

fn direct(present: bool, reopen: bool) {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    let mut engine = Engine::open(&cfg).unwrap();
    let base = present.then(|| seed(&engine));
    let billed = engine.meta_store.query_used_size(PREFIX).unwrap();
    let candidate = pending_delete(&engine, present);
    cfg.create = false;
    if reopen {
        drop(engine);
        engine = Engine::open(&cfg).unwrap();
    }
    assert_relocation_log(&engine, KEY, &candidate);
    assert_eq!(engine.meta_store.query_used_size(PREFIX).unwrap(), billed);
    assert_eq!(engine.meta_store.get_chunk_meta(KEY).unwrap(), base);
    if present {
        assert_eq!(committed_bytes(&engine, KEY), DATA);
    } else {
        assert_eq!(count(&engine), 0);
    }
    engine.handle_uncommitted_chunks(PREFIX, 10).unwrap();
    absent(&engine, base.as_ref(), &candidate);
    assert!(engine
        .handle_uncommitted_chunks(PREFIX, 10)
        .unwrap()
        .is_empty());
    drop(engine);
    let reopened = Engine::open(&cfg).unwrap();
    absent(&reopened, base.as_ref(), &candidate);
}

fn read_exact_record(engine: &Engine, key: MetaKey) -> Option<Vec<u8>> {
    let mut it = engine.meta_store.iterator();
    it.seek(key.as_ref()).unwrap();
    let value = (it.key() == Some(key.as_ref())).then(|| it.value().unwrap().to_vec());
    it.status().unwrap();
    value
}

fn inject_legacy_record(engine: &Engine, id: &[u8], meta: &ChunkMeta) {
    let bytes: derse::DownwardBytes = derse::Serialize::serialize(meta).unwrap();
    let mut batch = RocksDB::new_write_batch();
    batch.put(MetaKey::writing_chunk_key(id), bytes.as_slice());
    engine.meta_store.write(batch, true).unwrap();
}

// Exercise the startup preflight directly. An invalid pending record must
// never mutate a committed reverse index or allocator bitmap, even if a later
// part of Engine::open would discover the inconsistency and reject startup.
fn rejected_before_occupancy(engine: &Engine, pos: Position) {
    let snapshot = || {
        (
            read_exact_record(engine, MetaKey::pos_to_chunk_key(pos)),
            read_exact_record(engine, MetaKey::group_bits_key(pos.group_id())),
        )
    };
    let before = snapshot();
    let result = engine.meta_store.reserve_pending_positions();
    assert_eq!(
        snapshot(),
        before,
        "a rejected record changed position ownership"
    );
    assert!(result.is_err());
}

#[test]
fn legacy_record_cannot_borrow_another_prefix_committed_slot() {
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::open(&config(dir.path())).unwrap();
    let mut meta = seed(&engine);
    let pos = meta.pos;
    assert_eq!(
        read_exact_record(&engine, MetaKey::pos_to_chunk_key(pos)).as_deref(),
        Some(KEY)
    );
    meta.uncommitted = true;
    inject_legacy_record(&engine, b"ed-foreign", &meta);
    rejected_before_occupancy(&engine, pos);
    assert_eq!(committed_bytes(&engine, KEY), DATA);
}

#[test]
fn allocated_bit_without_reverse_owner_is_not_a_free_pending_slot() {
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::open(&config(dir.path())).unwrap();
    let mut meta = seed(&engine);
    let pos = meta.pos;
    let mut batch = RocksDB::new_write_batch();
    batch.delete(MetaKey::pos_to_chunk_key(pos));
    engine.meta_store.write(batch, true).unwrap();
    let bits = read_exact_record(&engine, MetaKey::group_bits_key(pos.group_id())).unwrap();
    assert!(GroupState::from(&bits).unwrap().check(pos.index()));
    meta.uncommitted = true;
    inject_legacy_record(&engine, b"ed-foreign", &meta);
    rejected_before_occupancy(&engine, pos);
}

#[test]
fn distinct_pending_keys_must_have_distinct_positions_before_any_reservation() {
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::open(&config(dir.path())).unwrap();
    let owner = prepare(&engine, KEY, DATA).unwrap();
    let meta = owner.meta().clone();
    drop(owner);
    inject_legacy_record(&engine, b"ed-mirror", &meta);
    rejected_before_occupancy(&engine, meta.pos);
}

#[test]
fn malformed_pending_position_is_rejected_before_writing_the_reverse_index() {
    for invalid_size in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let engine = Engine::open(&config(dir.path())).unwrap();
        let owner = prepare(&engine, KEY, DATA).unwrap();
        let mut meta = owner.meta().clone();
        drop(owner);
        if invalid_size {
            meta.pos = Position::from(0u64);
        } else {
            meta.len = meta.pos.chunk_size().0 as u32 + 1;
        }
        inject_legacy_record(&engine, KEY, &meta);
        rejected_before_occupancy(&engine, meta.pos);
    }
}

#[test]
fn repeated_reservation_of_the_same_pending_owner_survives_interrupted_open() {
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::open(&config(dir.path())).unwrap();
    let owner = prepare(&engine, KEY, DATA).unwrap();
    let pos = owner.meta().pos;
    drop(owner);
    let first = engine.meta_store.reserve_pending_positions().unwrap();
    assert_eq!(first.len(), 1);
    drop(first);
    // Same state as an interrupted startup between reserve and vacate.
    assert_eq!(
        read_exact_record(&engine, MetaKey::pos_to_chunk_key(pos)).as_deref(),
        Some(KEY)
    );
    let second = engine.meta_store.reserve_pending_positions().unwrap();
    assert_eq!(second.len(), 1);
    engine
        .meta_store
        .vacate_uncommitted_positions(second.into_iter().map(PendingPosition::into_position))
        .unwrap();
    no_key(&engine, MetaKey::pos_to_chunk_key(pos));
    let bits = read_exact_record(&engine, MetaKey::group_bits_key(pos.group_id())).unwrap();
    assert!(!GroupState::from(&bits).unwrap().check(pos.index()));
    engine.handle_uncommitted_chunks(PREFIX, 12).unwrap();
    assert_eq!(committed_bytes(&engine, KEY), DATA);
}

#[test]
fn startup_recovers_after_reservation_but_before_allocator_loading() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(dir.path());
    let pos = {
        let engine = Engine::open(&cfg).unwrap();
        let owner = prepare(&engine, KEY, DATA).unwrap();
        let pos = owner.meta().pos;
        drop(owner);
        let reserved = engine.meta_store.reserve_pending_positions().unwrap();
        assert_eq!(reserved.len(), 1);
        pos
    };
    let engine = Engine::open(&cfg).unwrap();
    no_key(&engine, MetaKey::pos_to_chunk_key(pos));
    let next = prepare(&engine, b"ed-second", b"other").unwrap();
    assert_ne!(next.meta().pos, pos);
    engine.commit_chunk(next, true).unwrap();
    engine.handle_uncommitted_chunks(PREFIX, 12).unwrap();
    assert_eq!(committed_bytes(&engine, KEY), DATA);
    assert_eq!(committed_bytes(&engine, b"ed-second"), b"other");
    assert_eq!(engine.get(KEY).unwrap().unwrap().meta().pos, pos);
}

#[test]
fn a_reverse_entry_alone_does_not_certify_an_interrupted_reservation() {
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::open(&config(dir.path())).unwrap();
    let owner = prepare(&engine, KEY, DATA).unwrap();
    let pos = owner.meta().pos;
    drop(owner);
    let mut batch = RocksDB::new_write_batch();
    batch.put(MetaKey::pos_to_chunk_key(pos), KEY);
    engine.meta_store.write(batch, true).unwrap();
    rejected_before_occupancy(&engine, pos);
}

#[test]
fn existing_key_in_memory() {
    direct(true, false);
}

#[test]
fn existing_key_after_reopen() {
    direct(true, true);
}

#[test]
fn absent_key_in_memory() {
    direct(false, false);
}

#[test]
fn absent_key_after_reopen() {
    direct(false, true);
}

#[test]
fn a_tail_observation_must_survive_recovery_at_the_head() {
    // Reproduce the two log states, not a network outage. The tail
    // committed and answered a query before the head got its reply.
    let first = tempfile::tempdir().unwrap();
    let second = tempfile::tempdir().unwrap();
    let mut cfg = config(first.path());
    let head = Engine::open(&cfg).unwrap();
    let tail = Engine::open(&config(second.path())).unwrap();
    let base = seed(&head);
    let tail_base = seed(&tail);
    let handle = head.update_chunk(KEY, &mut delete(8, 0)).unwrap();
    let candidate = handle.meta().clone();
    let remote = tail
        .update_chunk(KEY, &mut delete(8, candidate.chunk_ver))
        .unwrap();
    let remote_meta = remote.meta().clone();
    tail.commit_chunk(remote, true).unwrap();
    absent(&tail, Some(&tail_base), &remote_meta);
    let before = count(&tail);
    assert_eq!(before, 0);
    drop(handle);
    drop(tail);
    drop(head);

    cfg.create = false;
    let recovered = Engine::open(&cfg).unwrap();
    assert_relocation_log(&recovered, KEY, &candidate);
    recovered.handle_uncommitted_chunks(PREFIX, 10).unwrap();
    assert_eq!(count(&recovered), before, "no intervening create");
    absent(&recovered, Some(&base), &candidate);
}

#[test]
fn a_fresh_head_retry_with_the_same_request_id_removes_the_key() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    let engine = Engine::open(&cfg).unwrap();
    let base = seed(&engine);
    let candidate = pending_delete(&engine, true);
    drop(engine);
    cfg.create = false;
    let reopened = Engine::open(&cfg).unwrap();
    assert_relocation_log(&reopened, KEY, &candidate);
    assert_eq!(count(&reopened), 1);
    let fresh = reopened.update_chunk(KEY, &mut delete(10, 0)).unwrap();
    assert_eq!(fresh.meta().last_request_id, candidate.last_request_id);
    assert_eq!(fresh.meta().chunk_ver, candidate.chunk_ver);
    reopened.commit_chunk(fresh, true).unwrap();
    absent(&reopened, Some(&base), &candidate);
    assert!(reopened
        .handle_uncommitted_chunks(PREFIX, 10)
        .unwrap()
        .is_empty());
    drop(reopened);
    absent(&Engine::open(&cfg).unwrap(), Some(&base), &candidate);
}

#[test]
fn ordinary_truncation_to_the_same_length_keeps_the_key() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    let engine = Engine::open(&cfg).unwrap();
    let base = seed(&engine);
    let billed = engine.meta_store.query_used_size(PREFIX).unwrap();
    let owner = engine
        .update_chunk(
            KEY,
            &mut UpdateReq {
                is_truncate: true,
                offset: base.len,
                chain_ver: 8,
                last_request_id: REQUEST,
                last_client_low: 9,
                last_client_high: 17,
                ..Default::default()
            },
        )
        .unwrap();
    assert!(!owner.is_remove);
    let pending = owner.meta().clone();
    assert_eq!(pending.pos, base.pos);
    assert_eq!(pending.len, base.len);
    assert_eq!(pending.checksum, base.checksum);
    drop(owner);
    drop(engine);
    cfg.create = false;
    let reopened = Engine::open(&cfg).unwrap();
    reopened.handle_uncommitted_chunks(PREFIX, 10).unwrap();
    assert_eq!(committed_bytes(&reopened, KEY), DATA);
    assert_eq!(count(&reopened), 1);
    assert_eq!(reopened.meta_store.query_used_size(PREFIX).unwrap(), billed);
    let current = reopened.get(KEY).unwrap().unwrap();
    assert_eq!(current.meta().chunk_ver, 2);
    assert_eq!(current.meta().chain_ver, 10);
    assert!(!current.meta().uncommitted);
    assert!(reopened
        .query_uncommitted_chunks(PREFIX)
        .unwrap()
        .is_empty());
}

#[test]
fn a_failed_iterator_advance_must_not_return_a_partial_sync_inventory() {
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::open(&config(dir.path())).unwrap();
    for id in [KEY, b"ec-next"] {
        let owner = prepare(&engine, id, DATA).unwrap();
        engine.commit_chunk(owner, true).unwrap();
    }
    assert_eq!(engine.query_all_chunks(PREFIX).unwrap().len(), 2);
    let mut it = engine.meta_store.iterator();
    it.fail_next_advance_for_test();
    let rows = engine
        .meta_store
        .query_chunks_from_iterator(it, PREFIX, PREFIX, u64::MAX);
    assert!(matches!(rows, Err(Error::RocksDBError(_))));
    assert_eq!(engine.query_all_chunks(PREFIX).unwrap().len(), 2);
}

fn legacy_receiver(remove: bool) {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    let engine = Engine::open(&cfg).unwrap();
    let base = seed(&engine);
    let candidate = pending_delete(&engine, true);
    // Write exactly the old raw ChunkMeta, even under a newer encoder.
    let bytes: derse::DownwardBytes = derse::Serialize::serialize(&candidate).unwrap();
    let mut batch = RocksDB::new_write_batch();
    batch.put(MetaKey::writing_chunk_key(KEY), bytes.as_slice());
    engine.meta_store.write(batch, true).unwrap();
    drop(engine);

    cfg.create = false;
    let receiver = Engine::open(&cfg).unwrap();
    assert_relocation_log(&receiver, KEY, &candidate);
    let listed = receiver.query_all_chunks(PREFIX).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].0.as_slice(), KEY);
    assert_eq!(listed[0].1, candidate);
    assert_eq!(
        receiver.recover_prefix(PREFIX, Some(10)).unwrap(),
        PrefixRecovery::NeedsSync
    );
    assert_eq!(
        receiver.recover_prefix(PREFIX, None).unwrap(),
        PrefixRecovery::Ready(vec![])
    );
    assert!(receiver.update_chunk(KEY, &mut delete(10, 0)).is_err());
    assert_relocation_log(&receiver, KEY, &candidate);
    assert_eq!(committed_bytes(&receiver, KEY), DATA);
    let full = b"new data at predecessor";
    let mut req = if remove {
        delete(11, 1)
    } else {
        UpdateReq {
            chain_ver: 7,
            update_ver: 4,
            length: full.len() as u32,
            checksum: crc32c::crc32c(full),
            data: full.as_ptr() as u64,
            ..Default::default()
        }
    };
    req.is_syncing = true;
    req.last_request_id = 42;
    let replacement = receiver.update_chunk(KEY, &mut req).unwrap();
    receiver.commit_chunk(replacement, true).unwrap();
    assert!(receiver
        .query_uncommitted_chunks(PREFIX)
        .unwrap()
        .is_empty());
    no_key(&receiver, MetaKey::writing_chunk_key(KEY));
    drop(receiver);
    let reopened = Engine::open(&cfg).unwrap();
    if remove {
        absent(&reopened, Some(&base), &candidate);
    } else {
        assert_eq!(committed_bytes(&reopened, KEY), full);
        let meta = reopened.get(KEY).unwrap().unwrap();
        assert_eq!(meta.meta().chunk_ver, 4);
        assert_eq!(meta.meta().chain_ver, 7);
        assert_eq!(meta.meta().last_request_id, 42);
        assert!(!meta.meta().uncommitted);
        assert_eq!(count(&reopened), 1);
        assert!(reopened
            .query_uncommitted_chunks(PREFIX)
            .unwrap()
            .is_empty());
    }
}

#[test]
fn a_legacy_receiver_can_accept_an_explicit_predecessor_remove() {
    legacy_receiver(true);
}

#[test]
fn a_legacy_receiver_can_accept_a_full_predecessor_replacement() {
    legacy_receiver(false);
}

#[test]
fn one_ambiguous_entry_withholds_only_its_own_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    let engine = Engine::open(&cfg).unwrap();
    seed(&engine);
    let candidate = pending_delete(&engine, true);
    engine
        .meta_store
        .persist_writing_chunk(KEY, &candidate)
        .unwrap();
    drop(prepare(&engine, b"ec-put", b"one").unwrap());
    drop(prepare(&engine, b"ed-put", b"two").unwrap());
    drop(engine);
    cfg.create = false;
    let reopened = Engine::open(&cfg).unwrap();
    assert_eq!(reopened.query_uncommitted_chunks(PREFIX).unwrap().len(), 2);
    assert_eq!(
        reopened.recover_prefix(PREFIX, Some(11)).unwrap(),
        PrefixRecovery::NeedsSync
    );
    assert_eq!(reopened.query_uncommitted_chunks(PREFIX).unwrap().len(), 2);
    assert!(reopened.get(b"ec-put").unwrap().is_none());
    assert_eq!(committed_bytes(&reopened, KEY), DATA);
    reopened.handle_uncommitted_chunks(b"ed", 12).unwrap();
    assert_eq!(committed_bytes(&reopened, b"ed-put"), b"two");
    let mut remove = delete(13, 1);
    remove.is_syncing = true;
    let update = reopened.update_chunk(KEY, &mut remove).unwrap();
    reopened.commit_chunk(update, true).unwrap();
    let committed = reopened.handle_uncommitted_chunks(PREFIX, 14).unwrap();
    assert_eq!(committed.len(), 1);
    assert_eq!(committed[0].0.as_slice(), b"ec-put");
    drop(reopened);
    let final_state = Engine::open(&cfg).unwrap();
    assert!(final_state.get(KEY).unwrap().is_none());
    assert_eq!(committed_bytes(&final_state, b"ec-put"), b"one");
    assert_eq!(committed_bytes(&final_state, b"ed-put"), b"two");
}

#[test]
fn late_intent_mismatch_crc_error_or_truncation_cannot_publish_an_earlier_key() {
    const OTHER: &[u8] = b"ec-another";
    for fault in 0..3 {
        let dir = tempfile::tempdir().unwrap();
        let engine = Engine::open(&config(dir.path())).unwrap();
        seed(&engine);
        pending_delete(&engine, true);
        drop(prepare(&engine, OTHER, b"new").unwrap());
        // Make the final in-memory entry the bad one regardless of hash order.
        let (id, op, meta) = {
            let entries = engine.writing_list.get(PREFIX).unwrap();
            let (id, owner) = entries.iter().last().unwrap();
            (id.clone(), owner.intent, owner.chunk.meta().clone())
        };
        let read = || {
            let key = MetaKey::writing_chunk_key(&id);
            let mut it = engine.meta_store.iterator();
            it.seek(key.as_ref()).unwrap();
            assert_eq!(it.key(), Some(key.as_ref()));
            it.value().unwrap().to_vec()
        };
        let write = |bytes: &[u8]| {
            let mut batch = RocksDB::new_write_batch();
            batch.put(MetaKey::writing_chunk_key(&id), bytes);
            engine.meta_store.write(batch, true).unwrap();
        };
        let original = read();
        match fault {
            0 => {
                let other_op = match op {
                    WriteIntent::Put => WriteIntent::Remove,
                    WriteIntent::Remove => WriteIntent::Put,
                    WriteIntent::Untagged => unreachable!(),
                };
                engine
                    .meta_store
                    .persist_pending_write(&id, &meta, other_op)
                    .unwrap();
            }
            1 => {
                let mut flipped = original.clone();
                flipped[1] ^= 1;
                write(&flipped);
            }
            _ => write(&original[..original.len() - 1]),
        }
        let damaged = read();
        for grant in [None, Some(12)] {
            assert!(engine.recover_prefix(PREFIX, grant).is_err());
            assert_eq!(read(), damaged);
            assert_eq!(committed_bytes(&engine, KEY), DATA);
            assert!(engine.get(OTHER).unwrap().is_none());
            let list = engine.writing_list.get(PREFIX).unwrap();
            assert_eq!(list.len(), 2);
            assert!(list.values().all(|entry| entry.abort));
        }
        write(&original);
        assert_eq!(
            engine.handle_uncommitted_chunks(PREFIX, 13).unwrap().len(),
            2
        );
        assert!(engine.get(KEY).unwrap().is_none());
        assert_eq!(committed_bytes(&engine, OTHER), b"new");
    }
}

#[test]
fn immutable_preparation_keeps_the_legacy_bytes_even_with_an_empty_context_tag() {
    for tag in [b"".as_slice(), b"immutable-id"] {
        let dir = tempfile::tempdir().unwrap();
        let engine = Engine::open(&config(dir.path())).unwrap();
        let mut req = UpdateReq {
            length: DATA.len() as u32,
            checksum: crc32c::crc32c(DATA),
            create_new: true,
            ..Default::default()
        };
        let guard = engine.meta_cache.entry_by_ref(KEY);
        let owner = engine
            .prepare_update_chunk(KEY, &mut req, DATA, None, Some(tag))
            .unwrap();
        drop(guard);
        let expected: derse::DownwardBytes = derse::Serialize::serialize(owner.meta()).unwrap();
        let key = MetaKey::writing_chunk_key(KEY);
        let mut it = engine.meta_store.iterator();
        it.seek(key.as_ref()).unwrap();
        assert_eq!(it.key(), Some(key.as_ref()));
        assert_eq!(it.value(), Some(expected.as_slice()));
        assert_eq!(
            engine.meta_store.pending_write(KEY).unwrap(),
            Some((WriteIntent::Untagged, owner.meta().clone()))
        );
    }
}

#[test]
fn same_metadata_with_another_operation_cannot_replace_the_owner() {
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::open(&config(dir.path())).unwrap();
    let original = seed(&engine);
    let meta = pending_delete(&engine, true);
    for wrong in [WriteIntent::Put, WriteIntent::Untagged] {
        engine
            .meta_store
            .persist_pending_write(KEY, &meta, wrong)
            .unwrap();
        for grant in [None, Some(10)] {
            assert!(matches!(
                engine.recover_prefix(PREFIX, grant),
                Err(Error::MetaError(_))
            ));
            assert_relocation_log(&engine, KEY, &meta);
            assert_eq!(committed_bytes(&engine, KEY), DATA);
        }
    }
    engine
        .meta_store
        .persist_pending_write(KEY, &meta, WriteIntent::Remove)
        .unwrap();
    engine.handle_uncommitted_chunks(PREFIX, 10).unwrap();
    absent(&engine, Some(&original), &meta);
}

#[test]
fn a_prefix_of_length_zero_still_requires_a_chunk_id() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    cfg.prefix_len = 0;
    let engine = Engine::open(&cfg).unwrap();
    assert!(matches!(
        prepare(&engine, b"", b"no"),
        Err(Error::InvalidArg(_))
    ));
    drop(prepare(&engine, b"x", DATA).unwrap());
    drop(engine);
    cfg.create = false;
    let engine = Engine::open(&cfg).unwrap();
    engine.handle_uncommitted_chunks(&[], 4).unwrap();
    assert_eq!(committed_bytes(&engine, b"x"), DATA);
}

#[test]
fn a_malformed_key_aborts_the_scan_before_positions_are_reserved() {
    for id in [b"".as_slice(), b"e"] {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = config(dir.path());
        let engine = Engine::open(&cfg).unwrap();
        let owner = prepare(&engine, KEY, DATA).unwrap();
        let pos = owner.meta().pos;
        let bytes: derse::DownwardBytes = derse::Serialize::serialize(owner.meta()).unwrap();
        drop(owner);
        let mut batch = RocksDB::new_write_batch();
        batch.put(MetaKey::writing_chunk_key(id), bytes.as_slice());
        engine.meta_store.write(batch, true).unwrap();
        assert!(engine.meta_store.reserve_pending_positions().is_err());
        no_key(&engine, MetaKey::pos_to_chunk_key(pos));
        drop(engine);
        cfg.create = false;
        assert!(Engine::open(&cfg).is_err());
    }
}
