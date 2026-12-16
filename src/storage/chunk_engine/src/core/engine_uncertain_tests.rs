use super::*;

fn assert_fenced(engine: &Engine, key: &[u8]) {
    let prefix = &key[..engine.prefix_len];
    assert!(engine.query_all_chunks(prefix).is_err());
    assert!(engine.query_uncommitted_chunks(prefix).is_err());
    assert!(engine.query_chunks(prefix, prefix, 8).is_err());
    assert!(engine
        .query_chunks_by_timestamp(prefix, 0, u64::MAX, 8)
        .is_err());
    assert!(engine.get(key).is_err());
    assert!(engine.move_chunk(key).is_err());
    assert!(prepare(engine, key, b"replacement").is_err());
    assert!(engine.check_fresh_prefix(prefix).is_err());
    assert!(engine.recover_prefix(prefix, Some(88)).is_err());
    assert!(retire(engine, prefix).is_err());
}

#[test]
fn replica_fence_checks_short_bounds_even_when_the_scan_is_empty() {
    let key = b"bb".as_slice(); // A legal key as short as the target prefix.
    let healthy: [&[u8]; 4] = [b"aa-low", b"ba-left", b"bc-right", b"ca-high"];
    for applied in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = config(dir.path());
        let engine = Engine::open(&cfg).unwrap();
        for id in healthy.into_iter().chain([key]) {
            seed_retirement(&engine, id, id);
        }
        let deletion = remove_owner(&engine, key);
        MetaStore::lose_next_batch_for_test(applied);
        assert_lost_batch(engine.commit_chunk(deletion, true));
        assert_eq!(
            engine.meta_store.get_chunk_meta(key).unwrap().is_none(),
            applied
        );
        assert_fenced(&engine, key);
        assert!(engine.get(b"bb-neighbor").is_err());
        assert!(engine.remove(b"bb-neighbor").is_err());
        let ids = BTreeSet::from([Bytes::from(healthy[0]), Bytes::from(key)]);
        assert!(engine.batch_get(&ids).is_err());

        // Inverted byte order keeps extensions of a short upper bound.
        // Empty end means unbounded. No partial removal is allowed even
        // when a page limit would yield only an unrelated healthy key.
        let overlapping: [(&[u8], &[u8]); 7] = [
            (b"", b""),
            (b"", b"b"),
            (b"b", b"b"),
            (b"ba", b"bb"),
            (b"bb", b"bb"),
            (b"bb", b""),
            (b"bb-suffix", b"bc"),
        ];
        for (begin, end) in overlapping {
            for limit in [1, 8] {
                assert!(engine.query_chunks(begin, end, limit).is_err());
                assert!(engine.batch_remove(begin, end, limit).is_err());
            }
        }
        for id in healthy {
            assert_eq!(committed_bytes(&engine, id), id);
        }
        assert_eq!(engine.query_chunks([], b"a", 8).unwrap().len(), 1);
        assert_eq!(engine.query_chunks(b"ba", b"ba", 8).unwrap().len(), 1);
        assert_eq!(engine.query_chunks(b"bc", [], 8).unwrap().len(), 2);
        assert_eq!(engine.batch_remove([], b"a", 8).unwrap(), 1);
        assert_eq!(engine.batch_remove(b"bc", [], 8).unwrap(), 2);
        assert_eq!(committed_bytes(&engine, healthy[1]), healthy[1]);
        drop(engine);

        cfg.create = false;
        let reopened = Engine::open(&cfg).unwrap();
        assert_eq!(reopened.get(key).unwrap().is_none(), applied);
        if !applied {
            assert_eq!(committed_bytes(&reopened, key), key);
        }
        let recovered = reopened.handle_uncommitted_chunks(key, 12).unwrap();
        assert_eq!(recovered.len(), usize::from(!applied));
        assert!(reopened.get(key).unwrap().is_none());
        assert_eq!(committed_bytes(&reopened, healthy[1]), healthy[1]);
        for id in [healthy[0], healthy[2], healthy[3]] {
            assert!(reopened.get(id).unwrap().is_none());
        }
    }
}

#[test]
fn replica_zero_length_prefix_fences_the_entire_engine() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    cfg.prefix_len = 0;
    let engine = Engine::open(&cfg).unwrap();
    seed_retirement(&engine, b"a", b"left");
    let owner = prepare(&engine, b"z", b"right").unwrap();
    MetaStore::lose_next_batch_for_test(true);
    assert_lost_batch(engine.commit_chunk(owner, true));
    assert!(engine.get(b"a").is_err());
    assert!(engine.get(b"z").is_err());
    assert!(engine.query_chunks([], [], u64::MAX).is_err());
    assert!(engine.query_chunks(b"a", b"b", 1).is_err());
    assert!(engine.batch_remove([], [], u64::MAX).is_err());
    drop(engine);
    cfg.create = false;
    let reopened = Engine::open(&cfg).unwrap();
    assert_eq!(committed_bytes(&reopened, b"a"), b"left");
    assert_eq!(committed_bytes(&reopened, b"z"), b"right");
    assert_eq!(reopened.batch_remove([], [], u64::MAX).unwrap(), 2);
}

fn lost_relocation(applied: bool) {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    let key = b"aa-first";
    let original = b"original bytes";
    let expected;
    {
        let engine = Engine::open(&cfg).unwrap();
        let peer = engine.clone();
        let first = prepare(&engine, key, original).unwrap();
        let old = engine.commit_chunk(first, true).unwrap();
        let copy = old.copy_chunk().unwrap();
        let positions = [old.meta().pos, copy.meta().pos];
        assert_ne!(positions[0], positions[1]);
        expected = if applied { copy.meta() } else { old.meta() }.clone();
        let before = engine.used_size();
        MetaStore::lose_next_batch_for_test(applied);
        assert_lost_batch(engine.install_relocation(key, &old, copy));
        drop(old);
        drop(engine);
        assert_eq!(
            peer.meta_store.get_chunk_meta(key).unwrap(),
            Some(expected.clone())
        );
        // There is no pending-write holder for a background copy. A return
        // value alone cannot tell the allocator which position to recycle.
        assert_eq!(peer.used_size(), before);
        assert_fenced(&peer, key);
        let other = prepare(&peer, b"ab-other", b"another owner").unwrap();
        assert!(!positions.contains(&other.meta().pos));
        peer.commit_chunk(other, true).unwrap();
        assert_eq!(peer.query_chunks(b"ab", b"ab", 8).unwrap().len(), 1);
        assert!(peer.query_chunks(b"aa", b"ab", 8).is_err());
        assert!(peer.query_chunks([], [], 8).is_err());
    }
    cfg.create = false;
    let engine = Engine::open(&cfg).unwrap();
    assert_eq!(engine.get(key).unwrap().unwrap().meta(), &expected);
    assert_eq!(committed_bytes(&engine, key), original);
    assert_eq!(committed_bytes(&engine, b"ab-other"), b"another owner");
    assert!(engine.move_chunk(key).unwrap().is_some());
    assert_eq!(committed_bytes(&engine, key), original);
    assert_eq!(retire(&engine, b"aa").unwrap(), 1);
    engine.check_fresh_prefix(b"aa").unwrap();
    assert_eq!(committed_bytes(&engine, b"ab-other"), b"another owner");
}

#[test]
fn lost_batch_relocation_applied_retains_destination_until_reopen() {
    lost_relocation(true);
}

#[test]
fn lost_batch_relocation_unapplied_retains_source_until_reopen() {
    lost_relocation(false);
}

#[test]
fn replica_complete_inventory_includes_the_exact_prefix_key_once() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    let prefix = b"\x00\xff".as_slice();
    let child = b"\x00\xff\x00".as_slice();
    let neighbors: [&[u8]; 2] = [b"\x00\xfeX", b"\x01\x00Y"];
    let check = |engine: &Engine, expected: &ChunkMeta| {
        let inventory = engine.query_all_chunks(prefix).unwrap();
        assert_eq!(inventory.len(), 2);
        let by_id: BTreeMap<_, _> = inventory.into_iter().collect();
        assert_eq!(by_id.get(prefix), Some(expected));
        assert_eq!(
            by_id.get(child),
            Some(engine.get(child).unwrap().unwrap().meta())
        );
        // A page cursor still excludes an exact upper key. Only the complete
        // inventory and whole-prefix retirement include the bare prefix.
        let page = engine.query_chunks(prefix, prefix, 8).unwrap();
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].0.as_slice(), child);
    };
    let engine = Engine::open(&cfg).unwrap();
    for id in neighbors.into_iter().chain([prefix, child]) {
        seed_retirement(&engine, id, id);
    }
    check(&engine, engine.get(prefix).unwrap().unwrap().meta());
    let pending = prepare(&engine, prefix, b"replacement").unwrap();
    check(&engine, pending.meta());
    let prepared = pending.meta().clone();
    drop(pending);
    drop(engine);
    cfg.create = false;
    let reopened = Engine::open(&cfg).unwrap();
    check(&reopened, &prepared);
    assert_eq!(
        reopened
            .handle_uncommitted_chunks(prefix, 12)
            .unwrap()
            .len(),
        1
    );
    check(&reopened, reopened.get(prefix).unwrap().unwrap().meta());
    assert_eq!(reopened.batch_remove(prefix, prefix, 1).unwrap(), 1);
    assert!(reopened.get(child).unwrap().is_none());
    assert_eq!(committed_bytes(&reopened, prefix), b"replacement");
    assert_eq!(retire(&reopened, prefix).unwrap(), 1);
    reopened.check_fresh_prefix(prefix).unwrap();
    for neighbor in neighbors {
        assert_eq!(committed_bytes(&reopened, neighbor), neighbor);
    }
}

#[derive(Clone, Copy)]
enum Change {
    Create,
    Overwrite,
    Remove,
    Mixed,
    Recovery,
}

fn remove_owner(engine: &Engine, key: &[u8]) -> WritingChunk {
    engine
        .update_chunk(
            key,
            &mut UpdateReq {
                is_remove: true,
                ..Default::default()
            },
        )
        .unwrap()
}

fn lost_replica_commit(change: Change, applied: bool) {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    let key = b"aa-first";
    let companion = match change {
        Change::Mixed => Some(b"ab-delete".as_slice()),
        Change::Recovery => Some(b"aa-delete".as_slice()),
        _ => None,
    };
    let create = matches!(change, Change::Create);
    let remove = matches!(change, Change::Remove);
    let new = b"new contents";
    let pos;
    {
        let engine = Engine::open(&cfg).unwrap();
        let peer = engine.clone();
        if !create {
            seed_retirement(&engine, key, b"original");
        }
        if let Some(second) = companion {
            seed_retirement(&engine, second, b"delete me");
        }
        let first = if remove {
            remove_owner(&engine, key)
        } else {
            prepare(&engine, key, new).unwrap()
        };
        pos = first.meta().pos;
        let second = companion.map(|id| remove_owner(&engine, id));
        let positions = engine.used_size().position_count;
        MetaStore::lose_next_batch_for_test(applied);
        if matches!(change, Change::Recovery) {
            drop(first);
            drop(second);
            assert_lost_batch(engine.recover_prefix(b"aa", Some(9)));
        } else if let Some(second) = second {
            assert_lost_batch(engine.commit_chunks(vec![first, second], true));
        } else {
            assert_lost_batch(engine.commit_chunk(first, true));
        }
        drop(engine);
        assert_eq!(peer.used_size().position_count, positions);
        assert_eq!(
            peer.meta_store.pending_write(key).unwrap().is_none(),
            applied
        );
        let stored = peer.meta_store.get_chunk_meta(key).unwrap();
        assert_eq!(stored.is_some(), if applied { !remove } else { !create });
        if applied && !remove {
            assert_eq!(stored.unwrap().pos, pos);
        }
        assert_fenced(&peer, key);
        if let Some(second) = companion {
            assert_eq!(
                peer.meta_store.pending_write(second).unwrap().is_none(),
                applied
            );
            assert_eq!(
                peer.meta_store.get_chunk_meta(second).unwrap().is_none(),
                applied
            );
            assert_fenced(&peer, second);
        }
        let other = prepare(&peer, b"ac-other", b"separate").unwrap();
        assert_ne!(other.meta().pos, pos);
        peer.commit_chunk(other, true).unwrap();
        assert_eq!(committed_bytes(&peer, b"ac-other"), b"separate");
    }
    cfg.create = false;
    {
        let engine = Engine::open(&cfg).unwrap();
        if !applied {
            if create {
                assert!(engine.get(key).unwrap().is_none());
            } else {
                assert_eq!(committed_bytes(&engine, key), b"original");
            }
            if let Some(second) = companion {
                assert_eq!(committed_bytes(&engine, second), b"delete me");
            }
        }
        let expected = if applied {
            0
        } else {
            1 + usize::from(companion.is_some())
        };
        let mut count = 0;
        for prefix in [b"aa", b"ab"] {
            count += engine.handle_uncommitted_chunks(prefix, 10).unwrap().len();
            assert!(engine.query_uncommitted_chunks(prefix).unwrap().is_empty());
        }
        assert_eq!(count, expected);
    }
    let engine = Engine::open(&cfg).unwrap();
    if remove {
        engine.check_fresh_prefix(b"aa").unwrap();
        assert!(engine.get(key).unwrap().is_none());
    } else {
        assert_eq!(committed_bytes(&engine, key), new);
        assert_eq!(engine.get(key).unwrap().unwrap().meta().pos, pos);
        assert_eq!(retire(&engine, b"aa").unwrap(), 1);
        engine.check_fresh_prefix(b"aa").unwrap();
    }
    if let Some(second) = companion {
        assert!(engine.get(second).unwrap().is_none());
    }
    engine.check_fresh_prefix(b"ab").unwrap();
    assert_eq!(committed_bytes(&engine, b"ac-other"), b"separate");
}

#[test]
fn replica_range_skips_shorter_ancestors_without_consuming_the_page() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    let engine = Engine::open(&cfg).unwrap();
    let start = b"bbqB".as_slice();
    let high = b"bbqZ".as_slice();
    let untouched: [&[u8]; 4] = [b"ba", b"bb", b"bbq", b"bbqA"];
    for id in untouched.into_iter().chain([start, high]) {
        seed_retirement(&engine, id, id);
    }
    // Inverted encoding orders bb and bbq before their extensions. They
    // fall below the lower bound, but bbqZ and bbqB must still be visited.
    let page = |end: &[u8], limit| {
        engine
            .query_chunks(start, end, limit)
            .unwrap()
            .into_iter()
            .map(|(id, _)| id)
            .collect::<Vec<_>>()
    };
    assert!(page(b"", 0).is_empty());
    assert_eq!(page(b"", 1), vec![Bytes::from(high)]);
    assert_eq!(page(high, 1), vec![Bytes::from(start)]);
    for end in [b"".as_slice(), b"b", b"bb", b"bbq", b"bbr"] {
        assert_eq!(page(end, 8), vec![Bytes::from(high), Bytes::from(start)]);
    }
    assert_eq!(engine.batch_remove(start, [], 1).unwrap(), 1);
    assert!(engine.get(high).unwrap().is_none());
    assert_eq!(committed_bytes(&engine, start), start);
    assert_eq!(engine.batch_remove(start, [], u64::MAX).unwrap(), 1);
    drop(engine);
    cfg.create = false;
    let reopened = Engine::open(&cfg).unwrap();
    assert!(reopened.get(start).unwrap().is_none());
    assert!(reopened.get(high).unwrap().is_none());
    for id in untouched {
        assert_eq!(committed_bytes(&reopened, id), id);
    }
}

#[test]
fn lost_batch_replica_create_fences_first_lookup() {
    for applied in [true, false] {
        lost_replica_commit(Change::Create, applied);
    }
}

#[test]
fn lost_batch_replica_overwrite_preserves_both_versions() {
    for applied in [true, false] {
        lost_replica_commit(Change::Overwrite, applied);
    }
}

#[test]
fn lost_batch_replica_remove_cannot_resurrect_a_cached_chunk() {
    for applied in [true, false] {
        lost_replica_commit(Change::Remove, applied);
    }
}

#[test]
fn lost_batch_replica_mixed_commit_fences_all_affected_prefixes() {
    for applied in [true, false] {
        lost_replica_commit(Change::Mixed, applied);
    }
}

fn prepare_truncate(engine: &Engine, key: &[u8], len: usize) -> WritingChunk {
    engine
        .update_chunk(
            key,
            &mut UpdateReq {
                is_truncate: true,
                offset: len as u32,
                ..Default::default()
            },
        )
        .unwrap()
}

fn check_in_place_result(engine: &Engine, key: &[u8], pos: Position, expected: Option<&[u8]>) {
    let charged = engine.meta_store.query_used_size(&key[..2]).unwrap();
    let current = engine.get(key).unwrap();
    if let Some(bytes) = expected {
        let chunk = current.unwrap();
        assert_eq!(chunk.meta().pos, pos);
        assert_eq!(chunk.meta().len as usize, bytes.len());
        assert_eq!(chunk.meta().checksum, crc32c::crc32c(bytes));
        assert!(!chunk.meta().uncommitted);
        assert_eq!(committed_bytes(engine, key), bytes);
        assert_eq!(charged, pos.chunk_size().0);
    } else {
        assert!(current.is_none());
        assert!(engine.meta_store.get_chunk_meta(key).unwrap().is_none());
        assert_eq!(charged, 0);
    }
}

fn in_place_trial(batch: bool, sync: bool, fault: Option<bool>) {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    let engine = Engine::open(&cfg).unwrap();
    // Leave nonzero bytes beyond the visible end. Extending must actually
    // zero them, and an unconfirmed append must not change the old prefix.
    let seed: Vec<_> = (0..8195).map(|i| (1 + i % 251) as u8).collect();
    let old = &seed[..4097];
    let tail = vec![0xe3; 4098];
    let mut appended = old.to_vec();
    appended.extend_from_slice(&tail);
    let mut extended = old.to_vec();
    extended.resize(seed.len(), 0);
    const APPEND: &[u8] = b"a1-append";
    let cases: [(&[u8], Option<&[u8]>, Option<&[u8]>); 5] = [
        (APPEND, Some(old), Some(&appended)),
        (b"a2-shrink", Some(old), Some(&old[..4093])),
        (b"a3-grow", Some(old), Some(&extended)),
        (b"a4-remove", Some(old), None),
        (b"a5-missing", None, None),
    ];
    let mut prepared = Vec::new();
    let mut owners = Vec::new();
    for (key, before, after) in cases {
        let prior = before.map(|bytes| {
            let seed = engine
                .commit_chunk(prepare(&engine, key, &seed).unwrap(), true)
                .unwrap();
            let truncate = prepare_truncate(&engine, key, bytes.len());
            let base = engine.commit_chunk(truncate, true).unwrap();
            assert_eq!(seed.meta().pos, base.meta().pos);
            check_in_place_result(&engine, key, base.meta().pos, Some(bytes));
            base.meta().pos
        });
        let owner = match after {
            None => remove_owner(&engine, key),
            Some(_) if key == APPEND => prepare_at(&engine, key, &tail, old.len() as u32).unwrap(),
            Some(bytes) => prepare_truncate(&engine, key, bytes.len()),
        };
        if let Some(pos) = prior {
            assert_eq!(owner.meta().pos, pos);
        }
        // Fix data durability as a test precondition. Only the metadata
        // submission and its acknowledgement vary across the six trials.
        Engine::sync_immutable_data(&owner.chunk).unwrap();
        let intent = if after.is_some() {
            WriteIntent::Put
        } else {
            WriteIntent::Remove
        };
        prepared.push((intent, owner.meta().clone()));
        owners.push(owner);
    }
    engine.sync_immutable_namespace().unwrap();
    assert_eq!(engine.used_size().position_count, 5);
    if batch {
        if let Some(applied) = fault {
            MetaStore::lose_next_batch_for_test(applied);
        }
        let result = engine.commit_chunks(owners, sync);
        if fault.is_some() {
            assert_lost_batch(result);
        } else {
            result.unwrap();
        }
    } else {
        for (owner, (_, before, _)) in owners.into_iter().zip(cases) {
            if let Some(applied) = fault {
                if before.is_none() {
                    MetaStore::lose_next_writing_delete_for_test(applied);
                } else {
                    MetaStore::lose_next_batch_for_test(applied);
                }
            }
            let result = engine.commit_chunk(owner, sync);
            match (fault, before) {
                (None, _) => drop(result.unwrap()),
                (Some(_), Some(_)) => assert_lost_batch(result),
                (Some(_), None) => assert!(matches!(
                    result,
                    Err(Error::RocksDBError(ref s)) if s == "injected lost writing delete status"
                )),
            }
        }
    }

    let applied = fault != Some(false);
    for ((key, before, after), record) in cases.into_iter().zip(&prepared) {
        let log = engine.meta_store.pending_write(key).unwrap();
        assert_eq!(log.as_ref(), (!applied).then_some(record));
        let visible = if applied { after } else { before };
        let meta = engine.meta_store.get_chunk_meta(key).unwrap();
        assert_eq!(
            meta.as_ref().map(|m| m.len as usize),
            visible.map(<[u8]>::len)
        );
        if fault.is_some() {
            assert_fenced(&engine, key);
        } else {
            check_in_place_result(&engine, key, record.1.pos, after);
        }
    }
    assert_eq!(
        engine.used_size().position_count,
        if fault.is_some() { 5 } else { 3 }
    );
    if !sync {
        // Observability above is not durability. Cross a separate WAL
        // barrier before demanding a specific image on clean reopen.
        engine.meta_store.sync_wal().unwrap();
    }
    drop(engine);

    cfg.create = false;
    let engine = Engine::open(&cfg).unwrap();
    for ((key, before, after), record) in cases.into_iter().zip(&prepared) {
        let prefix = &key[..2];
        let visible = if applied { after } else { before };
        check_in_place_result(&engine, key, record.1.pos, visible);
        let log = engine.meta_store.pending_write(key).unwrap();
        assert_eq!(log.as_ref(), (!applied).then_some(record));
        let recovered = engine.handle_uncommitted_chunks(prefix, 11).unwrap();
        assert_eq!(recovered.len(), usize::from(!applied));
        check_in_place_result(&engine, key, record.1.pos, after);
        assert!(engine.meta_store.pending_write(key).unwrap().is_none());
        assert!(engine.query_uncommitted_chunks(prefix).unwrap().is_empty());
    }
    drop(engine);
    let engine = Engine::open(&cfg).unwrap();
    for ((key, _, after), record) in cases.into_iter().zip(&prepared) {
        check_in_place_result(&engine, key, record.1.pos, after);
        assert!(engine.meta_store.pending_write(key).unwrap().is_none());
    }
    assert_eq!(engine.used_size().position_count, 3);
    assert_eq!(engine.used_size().position_rc, 3);
}

#[test]
fn replica_in_place_single_commits_and_direct_log_delete() {
    for sync in [true, false] {
        for fault in [None, Some(false), Some(true)] {
            in_place_trial(false, sync, fault);
        }
    }
}

#[test]
fn replica_in_place_mixed_batch_preserves_each_prefix() {
    for sync in [true, false] {
        for fault in [None, Some(false), Some(true)] {
            in_place_trial(true, sync, fault);
        }
    }
}

#[test]
fn lost_batch_replica_recovery_reopens_with_exact_pending_set() {
    for applied in [true, false] {
        lost_replica_commit(Change::Recovery, applied);
    }
}
