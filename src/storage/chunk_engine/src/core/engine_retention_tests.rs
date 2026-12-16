use super::*;

#[path = "engine_intent_tests.rs"]
mod remove_replay;

#[path = "engine_uncertain_tests.rs"]
mod uncertain;

fn config(path: &std::path::Path) -> EngineConfig {
    EngineConfig {
        path: path.into(),
        create: true,
        prefix_len: 2,
    }
}

fn poison<T>(mutex: &Mutex<T>) {
    let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _owner = mutex.lock().unwrap();
        panic!("interrupt test lock owner");
    }));
    assert!(interrupted.is_err());
    assert!(mutex.is_poisoned());
}

#[test]
fn worker_failure_joins_peers_before_reporting_the_original_panic() {
    use std::sync::mpsc::{channel, TryRecvError};
    use std::time::Duration;

    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::open(&config(dir.path())).unwrap();
    let (entered, started) = channel();
    let failed = WorkerBuilder::default().spawn(move || {
        entered.send(()).unwrap();
        panic!("allocation failed in test")
    });
    started.recv_timeout(Duration::from_secs(5)).unwrap();
    let cleanup = Arc::new(AtomicBool::new(false));
    let stop = cleanup.clone();
    let (alive, exit) = channel::<()>();
    let peer = WorkerBuilder::default().spawn(move || {
        let _lifetime = &alive;
        if stop.load(Ordering::Acquire) {
            WorkerState::Stop
        } else {
            WorkerState::Wait(Duration::from_millis(10))
        }
    });
    engine.workers.lock().unwrap().extend([failed, peer]);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| engine.stop_and_join()));
    let joined = exit.try_recv();
    let poisoned = engine.workers.is_poisoned();
    // Even the failing control must release its detached test worker.
    cleanup.store(true, Ordering::Release);
    engine.workers.clear_poison();
    assert!(result.is_err());
    assert_eq!(joined, Err(TryRecvError::Disconnected));
    assert!(!poisoned);
    assert!(engine.workers.lock().unwrap().is_empty());
    engine.stop_and_join();
}

#[test]
fn worker_registry_poison_can_be_drained_on_drop() {
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::open(&config(dir.path())).unwrap();
    let registry = engine.workers.clone();
    let worker = WorkerBuilder::default().spawn(|| WorkerState::Stop);
    registry.lock().unwrap().push(worker);
    poison(&registry);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(engine)));
    assert!(result.is_ok());
    assert!(registry.lock().unwrap().is_empty());
}

fn prepare(engine: &Engine, key: &[u8], bytes: &[u8]) -> Result<WritingChunk> {
    prepare_at(engine, key, bytes, 0)
}

fn prepare_at(engine: &Engine, key: &[u8], bytes: &[u8], offset: u32) -> Result<WritingChunk> {
    let mut req = UpdateReq {
        offset,
        length: bytes.len() as u32,
        checksum: crc32c::crc32c(bytes),
        data: bytes.as_ptr() as u64,
        ..Default::default()
    };
    engine.update_chunk(key, &mut req)
}

fn readonly_store(path: &std::path::Path, prefix_len: usize) -> Arc<MetaStore> {
    let mut alternate = MetaStoreConfig {
        rocksdb: RocksDBConfig {
            path: path.join("readonly-meta"),
            create: true,
            ..Default::default()
        },
        prefix_len,
    };
    drop(MetaStore::open(&alternate).unwrap());
    alternate.rocksdb.create = false;
    alternate.rocksdb.read_only = true;
    Arc::new(MetaStore::open(&alternate).unwrap())
}

fn committed_bytes(engine: &Engine, key: &[u8]) -> Vec<u8> {
    let chunk = engine.get(key).unwrap().unwrap();
    let mut bytes = vec![0; chunk.meta().len as usize];
    chunk.pread(&mut bytes, 0).unwrap();
    bytes
}

fn retirement_log(engine: &Engine, id: &[u8]) -> Option<Vec<u8>> {
    let key = MetaKey::writing_chunk_key(id);
    let mut it = engine.meta_store.iterator();
    it.seek(&key).unwrap();
    (it.key() == Some(key.as_ref())).then(|| it.value().unwrap().to_vec())
}

fn retire(engine: &Engine, prefix: &[u8]) -> Result<u64> {
    engine.batch_remove(prefix, prefix, u64::MAX)
}

fn seed_retirement(engine: &Engine, key: &[u8], data: &[u8]) {
    engine.write(key, data, 0, crc32c::crc32c(data)).unwrap();
}

fn uncertain_retirement(applied: bool) {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    let prefix = b"rp";
    let first = b"rp-a".as_slice();
    let last = b"rp-b".as_slice();
    let neighbor = b"rq-other";
    {
        let engine = Engine::open(&cfg).unwrap();
        let peer = engine.clone();
        seed_retirement(&engine, first, b"first");
        seed_retirement(&engine, last, b"last");
        seed_retirement(&engine, neighbor, b"neighbor");
        engine.meta_store.sync_wal().unwrap();
        let old = peer.get(first).unwrap().unwrap();
        let moving = old.copy_chunk().unwrap();
        let mut ids = [Bytes::from(last), Bytes::from(first)];
        let error = engine.remove_batch_with(&mut ids, |batch| {
            if applied {
                engine.meta_store.write(batch, true)?;
            }
            Err(Error::RocksDBError("lost remove status".into()))
        });
        assert!(matches!(error, Err(Error::RocksDBError(ref s)) if s == "lost remove status"));
        assert!(peer.install_relocation(first, &old, moving).is_err());
        for id in [first, last] {
            assert_eq!(
                peer.meta_store.get_chunk_meta(id).unwrap().is_none(),
                applied
            );
            assert!(peer.get(id).is_err());
            assert!(peer.move_chunk(id).is_err());
        }
        assert!(prepare(&peer, b"rp-new", b"new").is_err());
        assert!(peer.recover_prefix(prefix, Some(7)).is_err());
        assert!(peer.check_fresh_prefix(prefix).is_err());
        assert!(retire(&peer, prefix).is_err());
        assert_eq!(committed_bytes(&peer, neighbor), b"neighbor");
        assert_eq!(retire(&peer, b"rq").unwrap(), 1);
        peer.check_fresh_prefix(b"rq").unwrap();
    }
    cfg.create = false;
    {
        let engine = Engine::open(&cfg).unwrap();
        assert!(engine.get(neighbor).unwrap().is_none());
        if !applied {
            assert_eq!(committed_bytes(&engine, first), b"first");
            assert_eq!(committed_bytes(&engine, last), b"last");
        }
        assert_eq!(
            retire(&engine, prefix).unwrap(),
            if applied { 0 } else { 2 }
        );
        engine.check_fresh_prefix(prefix).unwrap();
        seed_retirement(&engine, first, b"rebound");
        engine.meta_store.sync_wal().unwrap();
    }
    let engine = Engine::open(&cfg).unwrap();
    assert_eq!(committed_bytes(&engine, first), b"rebound");
    assert!(engine.get(last).unwrap().is_none());
}

#[test]
fn retire_reopens_after_a_failed_delete_without_freeing_cached_positions() {
    uncertain_retirement(false);
}

#[test]
fn retire_reopens_after_an_applied_delete_without_reinstalling_an_old_copy() {
    uncertain_retirement(true);
}

#[test]
fn retire_pending_new_chunk_never_crosses_prefix_reuse() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    let id = b"rp-only";
    let log;
    {
        let engine = Engine::open(&cfg).unwrap();
        drop(prepare(&engine, id, b"unpublished").unwrap());
        log = retirement_log(&engine, id).unwrap();
        let outcome = retire(&engine, b"rp");
        if outcome.is_ok() {
            // Old code reported zero removed. A later grant on the same
            // engine could then publish the previous target's new chunk.
            engine.handle_uncommitted_chunks(b"rp", 19).unwrap();
            assert!(
                engine.get(id).unwrap().is_none(),
                "a reported-success retirement allowed publication on the reused prefix"
            );
        }
        assert!(outcome.is_err());
        assert_eq!(retirement_log(&engine, id).as_ref(), Some(&log));
    }
    cfg.create = false;
    {
        let engine = Engine::open(&cfg).unwrap();
        assert!(retire(&engine, b"rp").is_err());
        assert_eq!(retirement_log(&engine, id).as_ref(), Some(&log));
        assert!(engine.get(id).unwrap().is_none());
        assert_eq!(
            engine.handle_uncommitted_chunks(b"rp", 20).unwrap().len(),
            1
        );
        assert_eq!(committed_bytes(&engine, id), b"unpublished");
        assert_eq!(retire(&engine, b"rp").unwrap(), 1);
        assert_eq!(retire(&engine, b"rp").unwrap(), 0);
    }
    let engine = Engine::open(&cfg).unwrap();
    assert!(engine
        .handle_uncommitted_chunks(b"rp", 21)
        .unwrap()
        .is_empty());
    assert!(engine.get(id).unwrap().is_none());
    assert!(retirement_log(&engine, id).is_none());
    assert_eq!(engine.meta_store.query_used_size(b"rp").unwrap(), 0);
}

#[test]
fn retire_live_owner_can_still_commit() {
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::open(&config(dir.path())).unwrap();
    let id = b"rp-held";
    let owner = prepare(&engine, id, b"written").unwrap();
    let before = retirement_log(&engine, id).unwrap();
    assert!(retire(&engine, b"rp").is_err());
    assert_eq!(retirement_log(&engine, id), Some(before));
    engine.commit_chunk(owner, true).unwrap();
    assert_eq!(committed_bytes(&engine, id), b"written");
    assert_eq!(retire(&engine, b"rp").unwrap(), 1);
}

#[test]
fn retire_abandoned_overwrite_preserves_prefix_before_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    let id = b"rp-key";
    let peer = b"rp-neighbour";
    {
        let engine = Engine::open(&cfg).unwrap();
        seed_retirement(&engine, id, b"old");
        seed_retirement(&engine, peer, b"keep");
        drop(prepare(&engine, id, b"new").unwrap());
        let before = retirement_log(&engine, id).unwrap();
        let size = engine.meta_store.query_used_size(b"rp").unwrap();
        let outcome = retire(&engine, b"rp");
        assert_eq!(retirement_log(&engine, id), Some(before));
        assert_eq!(committed_bytes(&engine, id), b"old");
        assert_eq!(committed_bytes(&engine, peer), b"keep");
        assert_eq!(engine.meta_store.query_used_size(b"rp").unwrap(), size);
        assert!(outcome.is_err());
    }
    cfg.create = false;
    let engine = Engine::open(&cfg).unwrap();
    assert_eq!(committed_bytes(&engine, id), b"old");
    assert_eq!(engine.handle_uncommitted_chunks(b"rp", 3).unwrap().len(), 1);
    assert_eq!(committed_bytes(&engine, id), b"new");
    assert_eq!(committed_bytes(&engine, peer), b"keep");
    assert_eq!(retire(&engine, b"rp").unwrap(), 2);
}

#[test]
fn retire_checks_persistent_log_independently_of_memory() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    let id: &[u8] = b"rp-detached";
    {
        let engine = Engine::open(&cfg).unwrap();
        seed_retirement(&engine, b"rp-other", b"keep");
        drop(prepare(&engine, id, b"survive").unwrap());
        let before = retirement_log(&engine, id).unwrap();
        // Simulate an inconsistent in-memory table without releasing the
        // physical position that is still named by the persistent record.
        let held = engine
            .writing_list
            .get_mut(&id[..2])
            .unwrap()
            .remove(id)
            .unwrap();
        assert!(engine.query_uncommitted_chunks(b"rp").unwrap().is_empty());
        let outcome = retire(&engine, b"rp");
        assert!(outcome.is_err());
        assert_eq!(retirement_log(&engine, id), Some(before));
        assert_eq!(committed_bytes(&engine, b"rp-other"), b"keep");
        drop(held);
    }
    cfg.create = false;
    let engine = Engine::open(&cfg).unwrap();
    assert_eq!(engine.handle_uncommitted_chunks(b"rp", 3).unwrap().len(), 1);
    assert_eq!(committed_bytes(&engine, id), b"survive");
}

#[test]
fn retire_checks_memory_when_the_persistent_log_is_missing() {
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::open(&config(dir.path())).unwrap();
    let id = b"rp-missing";
    seed_retirement(&engine, b"rp-other", b"keep");
    drop(prepare(&engine, id, b"abandoned").unwrap());
    engine.meta_store.remove_writing_chunk(id, true).unwrap();
    assert!(retirement_log(&engine, id).is_none());
    assert!(retire(&engine, b"rp").is_err());
    assert_eq!(committed_bytes(&engine, b"rp-other"), b"keep");
    assert_eq!(engine.query_uncommitted_chunks(b"rp").unwrap().len(), 1);
}

#[test]
fn retire_all_suffixes_preserves_lower_and_higher_prefixes() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    let prefix = b"\x00\xff";
    let lower = b"\x00\xfek";
    let upper = b"\x01\x00k";
    let ids: [&[u8]; 3] = [prefix, b"\x00\xff\x00", b"\x00\xff\xff\xff"];
    let log;
    {
        let engine = Engine::open(&cfg).unwrap();
        for id in ids {
            seed_retirement(&engine, id, b"old");
        }
        seed_retirement(&engine, lower, b"low");
        seed_retirement(&engine, upper, b"old");
        drop(prepare(&engine, upper, b"new").unwrap());
        log = retirement_log(&engine, upper).unwrap();
        assert_eq!(retire(&engine, prefix).unwrap(), 3);
        assert_eq!(engine.meta_store.query_used_size(prefix).unwrap(), 0);
        for id in ids {
            assert!(engine.get(id).unwrap().is_none());
        }
        assert_eq!(committed_bytes(&engine, lower), b"low");
        assert_eq!(committed_bytes(&engine, upper), b"old");
        assert_eq!(retirement_log(&engine, upper).as_ref(), Some(&log));
        seed_retirement(&engine, ids[1], b"recreated");
        engine.meta_store.sync_wal().unwrap();
    }
    cfg.create = false;
    let engine = Engine::open(&cfg).unwrap();
    assert!(engine.get(ids[0]).unwrap().is_none());
    assert_eq!(committed_bytes(&engine, ids[1]), b"recreated");
    assert!(engine.get(ids[2]).unwrap().is_none());
    assert_eq!(committed_bytes(&engine, lower), b"low");
    assert_eq!(retirement_log(&engine, upper), Some(log));
    assert_eq!(
        engine
            .handle_uncommitted_chunks(&upper[..2], 4)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(committed_bytes(&engine, upper), b"new");
}

#[test]
fn retire_pending_overwrite_before_first_batch_is_written() {
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::open(&config(dir.path())).unwrap();
    let id = |n: u32| [b'r', b'p', (n >> 8) as u8, n as u8];
    for n in 0..=4096 {
        seed_retirement(&engine, &id(n), &n.to_be_bytes());
    }
    // The chunk index sorts these ids in descending order. The only
    // pending overwrite sorts after every key in the first batch.
    drop(prepare(&engine, &id(0), b"last").unwrap());
    let size = engine.meta_store.query_used_size(b"rp").unwrap();
    let outcome = retire(&engine, b"rp");
    assert_eq!(engine.meta_store.query_used_size(b"rp").unwrap(), size);
    for n in [0, 1, 2048, 4096] {
        assert_eq!(committed_bytes(&engine, &id(n)), n.to_be_bytes());
    }
    assert!(outcome.is_err());
    assert_eq!(engine.handle_uncommitted_chunks(b"rp", 3).unwrap().len(), 1);
    assert_eq!(committed_bytes(&engine, &id(0)), b"last");
    assert_eq!(retire(&engine, b"rp").unwrap(), 4097);
    assert_eq!(engine.meta_store.query_used_size(b"rp").unwrap(), 0);
    assert!(engine.query_all_chunks(b"rp").unwrap().is_empty());
    for n in 0..=4096 {
        assert!(engine.get(&id(n)).unwrap().is_none());
    }
}

#[test]
fn retire_empty_prefix_after_last_unsynced_removal_is_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    {
        let engine = Engine::open(&cfg).unwrap();
        seed_retirement(&engine, b"rp-key", b"old");
        engine.remove(b"rp-key").unwrap();
        assert_eq!(retire(&engine, b"rp").unwrap(), 0);
    }
    cfg.create = false;
    let engine = Engine::open(&cfg).unwrap();
    assert_eq!(retire(&engine, b"rp").unwrap(), 0);
    assert!(engine.get(b"rp-key").unwrap().is_none());
    assert!(retirement_log(&engine, b"rp-key").is_none());
}

#[test]
fn poisoned_namespace_repeats_real_barrier_before_acknowledging() {
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::open(&config(dir.path())).unwrap();
    let mut expected = Vec::new();
    engine
        .sync_immutable_namespace_with(|path| {
            expected.push(path.to_path_buf());
            Engine::sync_immutable_directory(path)
        })
        .unwrap();
    poison(&engine.immutable_namespace.synced);
    // Even the previously true cache cannot skip this real filesystem error.
    let class = &engine.allocators.vec[0].clusters.path;
    let hidden = dir.path().join("moved-class");
    std::fs::rename(class, &hidden).unwrap();
    assert!(matches!(
        engine.sync_immutable_namespace(),
        Err(Error::IoError(_))
    ));
    assert!(engine.immutable_namespace.synced.is_poisoned());
    std::fs::rename(&hidden, class).unwrap();
    let mut actual = Vec::new();
    engine
        .sync_immutable_namespace_with(|path| {
            actual.push(path.to_path_buf());
            Engine::sync_immutable_directory(path)
        })
        .unwrap();
    assert_eq!(actual, expected);
    assert!(!engine.immutable_namespace.synced.is_poisoned());
    engine
        .sync_immutable_namespace_with(|_| panic!("healthy cache should be reusable"))
        .unwrap();
}

#[test]
fn poisoned_retention_keeps_the_position_named_in_the_durable_writing_log() {
    let dir = tempfile::tempdir().unwrap();
    let engine_path = dir.path().join("engine");
    std::fs::create_dir(&engine_path).unwrap();
    let mut cfg = config(&engine_path);
    let key = b"ec-pending";
    let bytes = vec![0x24; 4097];
    let old_position;
    {
        let mut engine = Engine::open(&cfg).unwrap();
        let original = prepare(&engine, key, &bytes).unwrap();
        old_position = original.meta().pos;
        drop(original);
        let store = std::mem::replace(
            &mut engine.meta_store,
            readonly_store(dir.path(), cfg.prefix_len),
        );
        assert!(matches!(
            prepare(&engine, key, &[0x92; 65]),
            Err(Error::RocksDBError(_))
        ));
        engine.meta_store = store;
        poison(&engine.retained_writing);
        let allocations = engine.metrics.allocate_times.load(Ordering::Acquire);
        for candidate in [key.as_slice(), b"ec-new"] {
            assert!(matches!(
                prepare(&engine, candidate, &[0xd2; 65]),
                Err(Error::MetaError(_))
            ));
        }
        assert_eq!(
            engine.metrics.allocate_times.load(Ordering::Acquire),
            allocations
        );
        assert!(matches!(
            engine.handle_uncommitted_chunks(b"ec", 1),
            Err(Error::MetaError(_))
        ));
        // Inspect the preserved references under exclusive ownership in the
        // test. Production cannot use this poisoned map to reclaim space.
        let retained = engine.retained_writing.lock().unwrap_err().into_inner();
        let old = retained.get(key.as_slice()).unwrap();
        assert_eq!(old.len(), 1);
        assert_eq!(old[0].meta().pos, old_position);
    }
    cfg.create = false;
    let engine = Engine::open(&cfg).unwrap();
    let pending = engine.query_uncommitted_chunks(b"ec").unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].1.pos, old_position);
    engine.handle_uncommitted_chunks(b"ec", 1).unwrap();
    assert_eq!(committed_bytes(&engine, key), bytes);
    assert!(engine.query_uncommitted_chunks(b"ec").unwrap().is_empty());
}

#[test]
fn retire_checks_retained_positions_independently_and_per_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::open(&config(dir.path())).unwrap();
    let id: &[u8] = b"rp-hidden";
    for key in [b"rp-keep".as_slice(), b"rq-erase"] {
        engine
            .write(key, b"data", 0, crc32c::crc32c(b"data"))
            .unwrap();
    }
    let prepared = prepare(&engine, id, b"old").unwrap();
    let position = prepared.meta().pos;
    drop(prepared);
    // Isolate exactly one source of uncertainty. A real failed replacement
    // can leave additional evidence in the log and the writing list.
    let held = engine
        .writing_list
        .get_mut(&id[..2])
        .unwrap()
        .remove(id)
        .unwrap();
    assert!(engine
        .retained_writing
        .lock()
        .unwrap()
        .insert(id.into(), vec![held.chunk])
        .is_none());
    engine.meta_store.remove_writing_chunk(id, true).unwrap();
    assert!(engine.query_uncommitted_chunks(b"rp").unwrap().is_empty());
    assert!(engine.batch_remove(b"rp", b"rp", u64::MAX).is_err());
    assert_eq!(committed_bytes(&engine, b"rp-keep"), b"data");
    assert_eq!(engine.batch_remove(b"rq", b"rq", u64::MAX).unwrap(), 1);
    assert!(engine.get(b"rq-erase").unwrap().is_none());
    let retained = engine.retained_writing.lock().unwrap();
    assert_eq!(retained.get(id).unwrap()[0].meta().pos, position);
}

#[test]
fn retire_requires_a_healthy_retention_lock_before_mutation() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    {
        let engine = Engine::open(&cfg).unwrap();
        engine
            .write(b"rp-keep", b"old", 0, crc32c::crc32c(b"old"))
            .unwrap();
        poison(&engine.retained_writing);
        assert!(engine.batch_remove(b"rp", b"rp", u64::MAX).is_err());
        assert_eq!(committed_bytes(&engine, b"rp-keep"), b"old");
    }
    cfg.create = false;
    let engine = Engine::open(&cfg).unwrap();
    assert_eq!(committed_bytes(&engine, b"rp-keep"), b"old");
    assert_eq!(engine.batch_remove(b"rp", b"rp", u64::MAX).unwrap(), 1);
}

#[test]
fn poisoned_retention_preserves_owned_single_remove_and_batch_commits() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    {
        let engine = Engine::open(&cfg).unwrap();
        let old = prepare(&engine, b"ec-remove", b"remove").unwrap();
        engine.commit_chunk(old, true).unwrap();
        let remove = engine
            .update_chunk(
                b"ec-remove",
                &mut UpdateReq {
                    is_remove: true,
                    ..Default::default()
                },
            )
            .unwrap();
        let single = prepare(&engine, b"ec-single", b"single").unwrap();
        let a = prepare(&engine, b"ec-batch-a", b"batch-a").unwrap();
        let b = prepare(&engine, b"ec-batch-b", b"batch-b").unwrap();
        poison(&engine.retained_writing);
        engine.commit_chunk(single, true).unwrap();
        engine.commit_chunk(remove, true).unwrap();
        engine.commit_chunks(vec![a, b], true).unwrap();
        assert!(engine.query_uncommitted_chunks(b"ec").unwrap().is_empty());
        assert_eq!(committed_bytes(&engine, b"ec-single"), b"single");
        assert_eq!(committed_bytes(&engine, b"ec-batch-a"), b"batch-a");
        assert_eq!(committed_bytes(&engine, b"ec-batch-b"), b"batch-b");
        assert!(engine.get(b"ec-remove").unwrap().is_none());
    }
    cfg.create = false;
    let engine = Engine::open(&cfg).unwrap();
    assert!(engine.query_uncommitted_chunks(b"ec").unwrap().is_empty());
    assert_eq!(committed_bytes(&engine, b"ec-single"), b"single");
    assert_eq!(committed_bytes(&engine, b"ec-batch-a"), b"batch-a");
    assert_eq!(committed_bytes(&engine, b"ec-batch-b"), b"batch-b");
    assert!(engine.get(b"ec-remove").unwrap().is_none());
}

#[test]
fn prefix_recovery_requires_exclusive_owners_and_the_exact_log() {
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::open(&config(dir.path())).unwrap();
    let left = b"ec-left";
    let right = b"ec-right";
    drop(prepare(&engine, left, b"first").unwrap());
    let active = prepare(&engine, right, b"second").unwrap();
    let before = engine.query_uncommitted_chunks(b"ec").unwrap();
    assert_eq!(before.len(), 2);
    for grant in [None, Some(7)] {
        assert_eq!(
            engine.recover_prefix(b"ec", grant).unwrap(),
            PrefixRecovery::Busy
        );
        assert_eq!(engine.query_uncommitted_chunks(b"ec").unwrap(), before);
    }
    assert!(matches!(
        engine.handle_uncommitted_chunks(b"ec", 7),
        Err(Error::InvalidArg(_))
    ));
    drop(active);

    let record = engine
        .meta_store
        .get_writing_chunk_meta(left)
        .unwrap()
        .unwrap();
    for absent in [false, true] {
        if absent {
            engine.meta_store.remove_writing_chunk(left, true).unwrap();
        } else {
            let mut changed = record.clone();
            changed.chain_ver += 1;
            engine
                .meta_store
                .persist_pending_write(left, &changed, WriteIntent::Put)
                .unwrap();
        }
        for grant in [None, Some(7)] {
            assert!(matches!(
                engine.recover_prefix(b"ec", grant),
                Err(Error::MetaError(_))
            ));
        }
        assert!(matches!(
            engine.handle_uncommitted_chunks(b"ec", 7),
            Err(Error::MetaError(_))
        ));
        assert_eq!(engine.query_uncommitted_chunks(b"ec").unwrap(), before);
        assert!(engine.get(left).unwrap().is_none());
        assert!(engine.get(right).unwrap().is_none());
    }
    engine
        .meta_store
        .persist_pending_write(left, &record, WriteIntent::Put)
        .unwrap();
    for _ in 0..2 {
        assert_eq!(
            engine.recover_prefix(b"ec", None).unwrap(),
            PrefixRecovery::Ready(vec![])
        );
        assert_eq!(engine.query_uncommitted_chunks(b"ec").unwrap(), before);
        for (key, meta) in &before {
            assert_eq!(
                engine.meta_store.get_writing_chunk_meta(key).unwrap(),
                Some(meta.clone())
            );
            assert!(engine.get(key).unwrap().is_none());
        }
    }
    let recovered = engine.handle_uncommitted_chunks(b"ec", 7).unwrap();
    assert_eq!(recovered.len(), 2);
    assert!(recovered.iter().all(|(_, meta)| meta.chain_ver == 7));
    assert_eq!(committed_bytes(&engine, left), b"first");
    assert_eq!(committed_bytes(&engine, right), b"second");
    assert!(engine
        .handle_uncommitted_chunks(b"ec", 8)
        .unwrap()
        .is_empty());
}

#[test]
fn interrupted_reference_acquisition_leaves_the_entire_prefix_retryable() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    let large = vec![0x68; 65_537];
    {
        let engine = Engine::open(&cfg).unwrap();
        drop(prepare(&engine, b"ec-small", b"small").unwrap());
        drop(prepare(&engine, b"ec-large", &large).unwrap());
        let before = engine.query_uncommitted_chunks(b"ec").unwrap();
        assert_eq!(before.len(), 2);
        let first = &before[0].1;
        let last = &before[1].1;
        assert_ne!(first.pos.chunk_size(), last.pos.chunk_size());
        let good = engine.allocators.select_by_pos(first.pos).unwrap();
        let refs = good.counter.position_rc.load(Ordering::Acquire);
        // Select the last key in this exact map. An earlier acquired
        // reference must unwind without trying to relock the prefix.
        engine
            .allocators
            .select_by_pos(last.pos)
            .unwrap()
            .poison_for_stage_test();
        for _ in 0..2 {
            assert!(matches!(
                engine.handle_uncommitted_chunks(b"ec", 19),
                Err(Error::MetaError(_))
            ));
            assert_eq!(engine.query_uncommitted_chunks(b"ec").unwrap(), before);
            assert_eq!(good.counter.position_rc.load(Ordering::Acquire), refs);
            for (id, meta) in &before {
                assert!(engine.meta_store.get_chunk_meta(id).unwrap().is_none());
                assert_eq!(
                    engine
                        .meta_store
                        .get_writing_chunk_meta(id)
                        .unwrap()
                        .as_ref(),
                    Some(meta)
                );
            }
        }
    }
    cfg.create = false;
    let engine = Engine::open(&cfg).unwrap();
    assert_eq!(
        engine.handle_uncommitted_chunks(b"ec", 19).unwrap().len(),
        2
    );
    assert_eq!(committed_bytes(&engine, b"ec-small"), b"small");
    assert_eq!(committed_bytes(&engine, b"ec-large"), large);
    assert!(engine.query_uncommitted_chunks(b"ec").unwrap().is_empty());
}

#[test]
fn interrupted_cache_reference_precedes_single_and_batch_publication() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    let large = vec![0x79; 65_537];
    {
        let engine = Engine::open(&cfg).unwrap();
        let single = prepare(&engine, b"ec-single", &large).unwrap();
        let missing = engine
            .update_chunk(
                b"ec-missing",
                &mut UpdateReq {
                    is_remove: true,
                    ..Default::default()
                },
            )
            .unwrap();
        let first = prepare(&engine, b"ec-first", b"first").unwrap();
        let last = prepare(&engine, b"ec-last", &large).unwrap();
        assert_ne!(first.meta().pos.chunk_size(), last.meta().pos.chunk_size());
        let before = engine.query_uncommitted_chunks(b"ec").unwrap();
        assert_eq!(before.len(), 4);
        engine
            .allocators
            .select_by_pos(last.meta().pos)
            .unwrap()
            .poison_for_stage_test();
        assert!(matches!(
            engine.commit_chunk(single, true),
            Err(Error::MetaError(_))
        ));
        assert!(matches!(
            engine.commit_chunks(vec![missing, first, last], true),
            Err(Error::MetaError(_))
        ));
        for (id, meta) in &before {
            assert!(engine.meta_store.get_chunk_meta(id).unwrap().is_none());
            assert_eq!(
                engine
                    .meta_store
                    .get_writing_chunk_meta(id)
                    .unwrap()
                    .as_ref(),
                Some(meta)
            );
        }
    }
    cfg.create = false;
    let engine = Engine::open(&cfg).unwrap();
    assert_eq!(engine.query_uncommitted_chunks(b"ec").unwrap().len(), 4);
    let remove = engine
        .update_chunk(
            b"ec-missing",
            &mut UpdateReq {
                is_remove: true,
                ..Default::default()
            },
        )
        .unwrap();
    engine.commit_chunks(vec![remove], true).unwrap();
    assert_eq!(engine.handle_uncommitted_chunks(b"ec", 9).unwrap().len(), 3);
    assert!(engine.query_uncommitted_chunks(b"ec").unwrap().is_empty());
    drop(engine);
    let engine = Engine::open(&cfg).unwrap();
    assert!(engine.get(b"ec-missing").unwrap().is_none());
    assert_eq!(committed_bytes(&engine, b"ec-first"), b"first");
    for id in [b"ec-last".as_slice(), b"ec-single"] {
        assert_eq!(committed_bytes(&engine, id), large);
    }
}

#[test]
fn a_rejected_append_cannot_change_the_pending_writers_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::open(&config(dir.path())).unwrap();
    for (index, offset) in [4093, 4096].into_iter().enumerate() {
        let key = format!("ec-tail-{index}");
        let key = key.as_bytes();
        let mut expected = vec![0x37; offset as usize];
        let base = prepare(&engine, key, &expected).unwrap();
        let committed = engine.commit_chunk(base, true).unwrap();
        let data = vec![0x64; 4097];
        let pending = prepare_at(&engine, key, &data, offset).unwrap();
        assert_eq!(committed.meta().pos, pending.meta().pos);
        assert!(matches!(
            prepare_at(&engine, key, &[0x91; 4097], offset),
            Err(Error::InvalidArg(_))
        ));
        expected.extend_from_slice(&data);
        let published = engine.commit_chunk(pending, true).unwrap();
        assert_eq!(published.meta().checksum, crc32c::crc32c(&expected));
        assert_eq!(committed_bytes(&engine, key), expected);
    }
}

#[test]
fn failed_replacement_preserves_the_exact_logged_append_across_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("engine");
    std::fs::create_dir(&path).unwrap();
    let mut cfg = config(&path);
    let key = b"ec-tail";
    let head = vec![0x22; 4093];
    let tail = vec![0x48; 4097];
    let position;
    {
        let mut engine = Engine::open(&cfg).unwrap();
        let base = prepare(&engine, key, &head).unwrap();
        position = engine.commit_chunk(base, true).unwrap().meta().pos;
        let original = prepare_at(&engine, key, &tail, head.len() as u32).unwrap();
        assert_eq!(original.meta().pos, position);
        drop(original);
        let store = std::mem::replace(
            &mut engine.meta_store,
            readonly_store(dir.path(), cfg.prefix_len),
        );
        let result = prepare_at(&engine, key, &[0xb2; 4097], head.len() as u32);
        engine.meta_store = store;
        assert!(matches!(result, Err(Error::RocksDBError(_))));
        assert_eq!(committed_bytes(&engine, key), head);
        assert!(matches!(
            engine.handle_uncommitted_chunks(b"ec", 4),
            Err(Error::MetaError(_))
        ));
    }
    cfg.create = false;
    let engine = Engine::open(&cfg).unwrap();
    let recovered = engine.handle_uncommitted_chunks(b"ec", 4).unwrap();
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].1.pos, position);
    let expected = [head, tail].concat();
    assert_eq!(committed_bytes(&engine, key), expected);
    assert_eq!(recovered[0].1.checksum, crc32c::crc32c(&expected));
}

fn assert_relocation_log(engine: &Engine, key: &[u8], expected: &ChunkMeta) {
    let durable = engine.meta_store.get_writing_chunk_meta(key).unwrap();
    assert_eq!(durable.as_ref(), Some(expected));
    let entries = engine.query_uncommitted_chunks(b"ec").unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].0.as_slice(), key);
    assert_eq!(&entries[0].1, expected);
}

#[test]
fn relocation_preserves_a_live_append_until_its_own_commit() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    let key = b"ec-live";
    let base = vec![0x37; 4093];
    let tail = vec![0x64; 4097];
    let expected = [base.as_slice(), tail.as_slice()].concat();
    {
        let engine = Engine::open(&cfg).unwrap();
        let first = prepare(&engine, key, &base).unwrap();
        let committed = engine.commit_chunk(first, true).unwrap().meta().clone();
        let owner = prepare_at(&engine, key, &tail, base.len() as u32).unwrap();
        let pending = owner.meta().clone();
        assert_eq!(pending.pos, committed.pos);
        assert_relocation_log(&engine, key, &pending);

        let moved = engine.move_chunk(key).unwrap();
        assert_relocation_log(&engine, key, &pending);
        assert!(moved.is_none());
        assert_eq!(engine.get(key).unwrap().unwrap().meta(), &committed);
        assert_eq!(committed_bytes(&engine, key), base);
        assert!(engine.handle_uncommitted_chunks(b"ec", 9).is_err());

        engine.commit_chunk(owner, true).unwrap();
        assert!(engine.query_uncommitted_chunks(b"ec").unwrap().is_empty());
        assert!(engine
            .meta_store
            .get_writing_chunk_meta(key)
            .unwrap()
            .is_none());
        assert_eq!(committed_bytes(&engine, key), expected);
    }
    cfg.create = false;
    let engine = Engine::open(&cfg).unwrap();
    assert_eq!(committed_bytes(&engine, key), expected);
    assert!(engine.query_uncommitted_chunks(b"ec").unwrap().is_empty());
}

#[test]
fn compaction_skips_an_abandoned_update_but_moves_its_clean_neighbor() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    let key = b"ec-pending";
    let other = b"ec-clean";
    let pending;
    {
        let engine = Engine::open(&cfg).unwrap();
        let first = prepare(&engine, key, b"before").unwrap();
        let base = engine.commit_chunk(first, true).unwrap().meta().clone();
        let other_owner = prepare(&engine, other, b"steady").unwrap();
        let neighbor = engine
            .commit_chunk(other_owner, true)
            .unwrap()
            .meta()
            .clone();
        assert_eq!(base.pos.group_id(), neighbor.pos.group_id());

        let abandoned = prepare(&engine, key, b"second").unwrap();
        pending = abandoned.meta().clone();
        assert_ne!(pending.pos, base.pos);
        drop(abandoned);
        assert_relocation_log(&engine, key, &pending);
        let used = engine.meta_store.query_used_size(b"ec").unwrap();

        assert!(engine.compact_groups(0) > 0);
        assert_relocation_log(&engine, key, &pending);
        assert_eq!(engine.get(key).unwrap().unwrap().meta(), &base);
        assert_ne!(engine.get(other).unwrap().unwrap().meta().pos, neighbor.pos);
        assert_eq!(committed_bytes(&engine, key), b"before");
        assert_eq!(committed_bytes(&engine, other), b"steady");
        assert_eq!(engine.meta_store.query_used_size(b"ec").unwrap(), used);
    }
    cfg.create = false;
    {
        let engine = Engine::open(&cfg).unwrap();
        assert_relocation_log(&engine, key, &pending);
        assert_eq!(committed_bytes(&engine, key), b"before");
        let recovered = engine.handle_uncommitted_chunks(b"ec", 9).unwrap();
        assert_eq!(recovered.len(), 1);
        let mut expected = pending.clone();
        expected.uncommitted = false;
        expected.chain_ver = 9;
        assert_eq!(engine.get(key).unwrap().unwrap().meta(), &expected);
        assert_eq!(committed_bytes(&engine, key), b"second");
        assert!(engine
            .meta_store
            .get_writing_chunk_meta(key)
            .unwrap()
            .is_none());
    }
    let engine = Engine::open(&cfg).unwrap();
    assert!(engine.query_uncommitted_chunks(b"ec").unwrap().is_empty());
    assert_eq!(committed_bytes(&engine, key), b"second");
    assert_eq!(committed_bytes(&engine, other), b"steady");
}

#[test]
fn relocation_preserves_identity_and_conditional_updates() {
    const TAG: &[u8] = b"non-inline-relocation-tag";
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    let key = b"ec-relocate";
    let data = b"same logical record";
    let check = |engine: &Engine, expected: &ChunkMeta| {
        assert_eq!(engine.get(key).unwrap().unwrap().meta(), expected);
        let stored = engine.meta_store.get_chunk_meta(key).unwrap();
        assert_eq!(stored.as_ref(), Some(expected));
        assert_eq!(committed_bytes(engine, key), data);
        let by_time = engine
            .query_chunks_by_timestamp(b"ec", expected.timestamp, expected.timestamp + 1, 2)
            .unwrap();
        assert_eq!(by_time.len(), 1);
        assert_eq!(by_time[0].0.as_slice(), key);
        assert_eq!(&by_time[0].1, expected);
    };
    let mut expected;
    let used;
    {
        let engine = Engine::open(&cfg).unwrap();
        let owner = engine
            .update_chunk(
                key,
                &mut UpdateReq {
                    chain_ver: 5,
                    last_request_id: 37,
                    last_client_low: 101,
                    last_client_high: 102,
                    desired_tag: TAG,
                    length: data.len() as u32,
                    checksum: crc32c::crc32c(data),
                    data: data.as_ptr() as u64,
                    ..Default::default()
                },
            )
            .unwrap();
        expected = engine.commit_chunk(owner, true).unwrap().meta().clone();
        assert_eq!(expected.etag.as_slice(), TAG);
        check(&engine, &expected);
        used = engine.meta_store.query_used_size(b"ec").unwrap();

        let moved = engine.move_chunk(key).unwrap().unwrap();
        assert_ne!(moved.meta().pos, expected.pos);
        expected.pos = moved.meta().pos;
        check(&engine, &expected);
        assert_eq!(engine.meta_store.query_used_size(b"ec").unwrap(), used);
    }
    cfg.create = false;
    let engine = Engine::open(&cfg).unwrap();
    check(&engine, &expected);
    assert_eq!(engine.meta_store.query_used_size(b"ec").unwrap(), used);
    let conditional = engine
        .update_chunk(
            key,
            &mut UpdateReq {
                chain_ver: expected.chain_ver,
                is_remove: true,
                expected_tag: TAG,
                ..Default::default()
            },
        )
        .unwrap();
    engine.commit_chunk(conditional, true).unwrap();
    assert!(engine.get(key).unwrap().is_none());
}

#[test]
fn preparation_after_copy_prevents_relocation_installation() {
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::open(&config(dir.path())).unwrap();
    assert!(matches!(engine.move_chunk(b"e"), Err(Error::InvalidArg(_))));
    let key = b"ec-interleave";
    let first = prepare(&engine, key, b"original").unwrap();
    let old = engine.commit_chunk(first, true).unwrap();
    let copy = old.copy_chunk().unwrap();
    let next = prepare(&engine, key, b"replacement").unwrap();
    assert!(engine
        .install_relocation(key, &old, copy)
        .unwrap()
        .is_none());
    assert_relocation_log(&engine, key, next.meta());
    assert_eq!(committed_bytes(&engine, key), b"original");
    let copy = old.copy_chunk().unwrap();
    engine.commit_chunk(next, true).unwrap();
    assert!(engine
        .install_relocation(key, &old, copy)
        .unwrap()
        .is_none());
    assert_eq!(committed_bytes(&engine, key), b"replacement");
    assert!(engine.move_chunk(key).unwrap().is_some());
    assert_eq!(committed_bytes(&engine, key), b"replacement");
}

#[test]
fn relocation_keeps_the_exact_timestamp_index_entry() {
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::open(&config(dir.path())).unwrap();
    let key = b"ec-index";
    let owner = prepare(&engine, key, b"data").unwrap();
    let committed = engine.commit_chunk(owner, true).unwrap();
    let t = committed.meta().timestamp;
    let lookup = || {
        engine
            .meta_store
            .query_chunks_by_timestamp(b"ec", t, t + 1, 2)
            .unwrap()
    };
    let before = lookup();
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].as_slice(), key);
    let moved = engine.move_chunk(key).unwrap().unwrap();
    assert_ne!(moved.meta().pos, committed.meta().pos);
    assert_eq!(moved.meta().timestamp, t);
    assert_eq!(lookup(), before);
}

fn assert_lost_batch<T>(result: Result<T>) {
    assert!(matches!(
        result,
        Err(Error::RocksDBError(ref s)) if s == "injected lost batch status"
    ));
}

fn lost_immutable_publication(applied: bool) {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    let key = b"ec-create";
    let data = [0x73; 4097];
    let checksum = crc32c::crc32c(&data);
    let tag = b"original-creation";
    let context = ImmutableCreateContext {
        desired_etag: tag,
        ..Default::default()
    };
    let charge;
    {
        let engine = Engine::open(&cfg).unwrap();
        MetaStore::lose_next_batch_for_test(applied);
        assert_lost_batch(
            engine.create_immutable_with_context(key, &data, checksum, true, &context),
        );
        assert_eq!(
            engine.meta_store.get_chunk_meta(key).unwrap().is_some(),
            applied
        );
        assert_eq!(
            engine.meta_store.pending_write(key).unwrap().is_none(),
            applied
        );
        assert_eq!(engine.used_size().position_count, 1);
        if !applied {
            engine
                .create_immutable_with_context(key, &data, checksum, true, &context)
                .unwrap();
        }
        // A duplicate create can arrive before any read or reconciliation.
        // The first attempt may still hold the committed position.
        charge = engine.meta_store.query_used_size(b"ec").unwrap();
        let before = engine.used_size();
        for candidate in [data.as_slice(), b"different"] {
            assert!(matches!(
                engine.create_immutable_with_context(
                    key,
                    candidate,
                    crc32c::crc32c(candidate),
                    true,
                    &context
                ),
                Err(Error::ChunkAlreadyExists)
            ));
        }
        assert_eq!(engine.used_size(), before);
        assert_eq!(engine.meta_store.query_used_size(b"ec").unwrap(), charge);
        engine
            .reconcile_immutable(key, data.len() as u32, checksum, tag)
            .unwrap();
        assert_eq!(committed_bytes(&engine, key), data);
    }
    cfg.create = false;
    let engine = Engine::open(&cfg).unwrap();
    assert_eq!(committed_bytes(&engine, key), data);
    assert_eq!(engine.meta_store.query_used_size(b"ec").unwrap(), charge);
    assert!(engine.query_uncommitted_chunks(b"ec").unwrap().is_empty());
}

#[test]
fn lost_batch_applied_immutable_create_rejects_replay_before_read() {
    lost_immutable_publication(true);
}

#[test]
fn lost_batch_unapplied_immutable_create_retries_before_read() {
    lost_immutable_publication(false);
}
