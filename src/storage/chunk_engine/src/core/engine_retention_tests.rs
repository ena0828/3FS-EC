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
    let mut req = UpdateReq {
        length: bytes.len() as u32,
        checksum: crc32c::crc32c(bytes),
        data: bytes.as_ptr() as u64,
        ..Default::default()
    };
    engine.update_chunk(key, &mut req)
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
        let mut alternate = MetaStoreConfig {
            rocksdb: RocksDBConfig {
                path: dir.path().join("readonly-meta"),
                create: true,
                ..Default::default()
            },
            prefix_len: cfg.prefix_len,
        };
        drop(MetaStore::open(&alternate).unwrap());
        alternate.rocksdb.create = false;
        alternate.rocksdb.read_only = true;
        let store = std::mem::replace(
            &mut engine.meta_store,
            Arc::new(MetaStore::open(&alternate).unwrap()),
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
