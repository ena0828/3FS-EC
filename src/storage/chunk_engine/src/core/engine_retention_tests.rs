use super::*;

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
                .persist_writing_chunk(left, &changed)
                .unwrap();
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
        .persist_writing_chunk(left, &record)
        .unwrap();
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
