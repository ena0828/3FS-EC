use super::*;

fn assert_fenced(engine: &Engine, key: &[u8]) {
    let prefix = &key[..engine.prefix_len];
    assert!(engine.query_all_chunks(prefix).is_err());
    assert!(engine.query_uncommitted_chunks(prefix).is_err());
    assert!(engine.query_chunks(prefix, prefix, 8).is_err());
    assert!(engine.query_chunks_by_timestamp(prefix, 0, u64::MAX, 8).is_err());
    assert!(engine.get(key).is_err());
    assert!(engine.move_chunk(key).is_err());
    assert!(prepare(engine, key, b"replacement").is_err());
    assert!(engine.check_fresh_prefix(prefix).is_err());
    assert!(engine.recover_prefix(prefix, Some(88)).is_err());
    assert!(retire(engine, prefix).is_err());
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
        assert_eq!(peer.meta_store.get_chunk_meta(key).unwrap(), Some(expected.clone()));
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
        assert_eq!(peer.meta_store.pending_write(key).unwrap().is_none(), applied);
        let stored = peer.meta_store.get_chunk_meta(key).unwrap();
        assert_eq!(stored.is_some(), if applied { !remove } else { !create });
        if applied && !remove {
            assert_eq!(stored.unwrap().pos, pos);
        }
        assert_fenced(&peer, key);
        if let Some(second) = companion {
            assert_eq!(peer.meta_store.pending_write(second).unwrap().is_none(), applied);
            assert_eq!(peer.meta_store.get_chunk_meta(second).unwrap().is_none(), applied);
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
        let expected = if applied { 0 } else { 1 + usize::from(companion.is_some()) };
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

#[test]
fn lost_batch_replica_recovery_reopens_with_exact_pending_set() {
    for applied in [true, false] {
        lost_replica_commit(Change::Recovery, applied);
    }
}
