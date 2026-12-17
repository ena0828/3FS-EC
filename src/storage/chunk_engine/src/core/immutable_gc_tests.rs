use super::*;
use std::io::Write;

// Real Engine fixtures are resource-heavy. The root runner must also keep its
// global Rust test thread limit small on the 16-GiB development machine.
static ENGINE_TEST: Mutex<()> = Mutex::new(());

fn root(gc: bool) -> (tempfile::TempDir, EngineConfig) {
    let dir = tempfile::tempdir().unwrap();
    let markers = if gc {
        (IMMUTABLE_GC_ROOT_MARKER, IMMUTABLE_GC_V1_BLOCKER)
    } else {
        (IMMUTABLE_STAGE_ROOT_MARKER, IMMUTABLE_STAGE_V1_BLOCKER)
    };
    for (name, bytes) in [("engine", markers.0), ("engine-ec-v1", markers.1)] {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.path().join(name))
            .unwrap();
        file.write_all(bytes).unwrap();
        file.sync_all().unwrap();
    }
    std::fs::File::open(dir.path()).unwrap().sync_all().unwrap();
    let config = EngineConfig {
        path: dir.path().join(IMMUTABLE_STAGE_ENGINE_DIRECTORY),
        create: true,
        prefix_len: 2,
    };
    (dir, config)
}
fn open(config: &EngineConfig) -> ImmutableStagingEngine {
    ImmutableStagingEngine::open_gc(config, ImmutableStageLimits::default()).unwrap()
}
fn data() -> Vec<u8> {
    (0..4097).map(|i| (i as u8).wrapping_mul(37)).collect()
}
fn spec(bytes: &[u8], id: u8) -> ImmutableStageSpec {
    ImmutableStageSpec {
        stage_id: [id; 16],
        length: bytes.len() as u32,
        checksum: crc32c::crc32c(bytes),
        chain_ver: 0,
        last_request_id: 81,
        last_client_low: 82,
        last_client_high: 83,
        etag: vec![id; 16],
    }
}
fn claim(engine: &ImmutableStagingEngine, spec: &ImmutableStageSpec, id: u8) -> EcStageGcClaim {
    EcStageGcClaim {
        claim_id: [id; 16],
        claim_digest: [id.wrapping_add(1); 32],
        eligibility_digest: [id.wrapping_add(2); 32],
        target: engine.scopes().register_target(1, 2).unwrap(),
        spec: spec.clone(),
    }
}
fn prepare(
    engine: &ImmutableStagingEngine,
    key: &[u8],
    id: u8,
    state: ImmutableStageState,
) -> EcStageGcClaim {
    let bytes = data();
    let spec = spec(&bytes, id);
    engine.begin(key, &spec).unwrap();
    if state == ImmutableStageState::Sealed {
        engine.append(key, &spec.stage_id, 0, &bytes).unwrap();
        engine.seal(key, &spec.stage_id).unwrap();
    }
    if state == ImmutableStageState::Aborted {
        engine.cancel_after_fence(key, &spec.stage_id).unwrap();
    }
    claim(engine, &spec, id)
}
fn inject(engine: &ImmutableStagingEngine, after_commit: bool) {
    *engine.0.fault.lock().unwrap() = Some(StageFault {
        point: StageWritePoint::ExactGc,
        after_commit,
    });
}
fn record(engine: &ImmutableStagingEngine, key: &[u8]) -> StageRecord {
    engine
        .0
        .engine
        .meta_store
        .stage_record(key)
        .unwrap()
        .unwrap()
}

#[test]
fn gc_fixed_ledger_rejects_truncation_changes_and_wrong_key() {
    let key = b"ec-ledger";
    let spec = spec(&data(), 1);
    let claim = EcStageGcClaim {
        claim_id: [1; 16],
        claim_digest: [2; 32],
        eligibility_digest: [3; 32],
        target: crate::ec_scope::EcTargetIdentity {
            engine: [4; 16],
            incarnation: [5; 16],
            chain: 1,
            target: 2,
        },
        spec: spec.clone(),
    };
    let before = StageRecord::new(
        key,
        spec,
        Position::new(GroupId::new(CHUNK_SIZE_SMALL, 0, 0), 0),
    );
    let mut terminal = before.clone();
    terminal.state = ImmutableStageState::Aborted;
    terminal.revision += 1;
    let ledger = EcStageGcRecord::new(key, &claim, &before, &terminal).unwrap();
    let bytes = ledger.encode();
    assert_eq!(bytes.len(), 384);
    assert_eq!(EcStageGcRecord::decode(key, &bytes).unwrap(), ledger);
    assert!(EcStageGcRecord::decode(key, &bytes[..383]).is_err());
    assert!(EcStageGcRecord::decode(b"ec-other", &bytes).is_err());
    for offset in [0, 8, 40, 90, 125, 180, 245, 275, 350, 383] {
        let mut changed = bytes;
        changed[offset] ^= 1;
        assert!(EcStageGcRecord::decode(key, &changed).is_err());
    }
    let mut changed = bytes;
    changed[300] = 1;
    let digest = Sha256::digest(&changed[..352]);
    changed[352..].copy_from_slice(&digest);
    assert!(EcStageGcRecord::decode(key, &changed).is_err());
}

#[test]
fn gc_active_sealed_aborted_accounting_is_exact_once() {
    let _serial = ENGINE_TEST.lock().unwrap();
    for state in [
        ImmutableStageState::Active,
        ImmutableStageState::Sealed,
        ImmutableStageState::Aborted,
    ] {
        let (_dir, config) = root(true);
        let engine = open(&config);
        let key = b"ec-exact-once";
        let claim = prepare(&engine, key, 1, state);
        let old = record(&engine, key);
        let size = engine.committed_size(b"ec").unwrap();
        assert_eq!(
            size,
            if state == ImmutableStageState::Sealed {
                old.pos.chunk_size().0
            } else {
                0
            }
        );
        let receipt = engine.collect_known_stage_after_claim(key, &claim).unwrap();
        assert_eq!(engine.committed_size(b"ec").unwrap(), 0);
        assert_eq!(engine.0.engine.used_size().position_count, 0);
        assert_eq!(engine.0.registry.lock().unwrap().active, 0);
        assert_eq!(record(&engine, key).revision, old.revision + 1);
        assert_eq!(
            engine.collect_known_stage_after_claim(key, &claim).unwrap(),
            receipt
        );
        assert_eq!(engine.query_known_stage_gc(key, &claim).unwrap(), receipt);
        assert_eq!(engine.committed_size(b"ec").unwrap(), 0);
        assert!(engine
            .read_sealed_block(key, &claim.spec.stage_id, 0)
            .is_err());
        assert_eq!(
            engine.begin(key, &claim.spec).unwrap().state,
            ImmutableStageState::Aborted
        );
        assert!(engine
            .append(key, &claim.spec.stage_id, 0, &data())
            .is_err());
        assert!(engine.seal(key, &claim.spec.stage_id).is_err());
    }
}

#[test]
fn gc_absence_wrong_instance_and_changed_claim_fail_closed() {
    let _serial = ENGINE_TEST.lock().unwrap();
    let (_dir, config) = root(true);
    let engine = open(&config);
    let key = b"ec-claim-match";
    let original = prepare(&engine, key, 1, ImmutableStageState::Sealed);
    assert_eq!(
        engine.query_known_stage_gc(key, &original),
        Err(ImmutableStageError::Missing)
    );
    assert_eq!(
        engine.collect_known_stage_after_claim(b"ec-absent", &original),
        Err(ImmutableStageError::Missing)
    );
    let mut changed = original.clone();
    changed.target.incarnation[0] ^= 1;
    assert_eq!(
        engine.collect_known_stage_after_claim(key, &changed),
        Err(ImmutableStageError::Conflict)
    );
    changed = original.clone();
    changed.spec.last_client_high += 1;
    assert_eq!(
        engine.collect_known_stage_after_claim(key, &changed),
        Err(ImmutableStageError::Conflict)
    );
    let receipt = engine
        .collect_known_stage_after_claim(key, &original)
        .unwrap();
    for field in 0..4 {
        let mut changed = original.clone();
        match field {
            0 => changed.claim_id[0] ^= 1,
            1 => changed.claim_digest[0] ^= 1,
            2 => changed.eligibility_digest[0] ^= 1,
            _ => changed.spec.checksum ^= 1,
        }
        assert_eq!(
            engine.collect_known_stage_after_claim(key, &changed),
            Err(ImmutableStageError::Conflict)
        );
    }
    assert_eq!(
        engine.query_known_stage_gc(key, &original).unwrap(),
        receipt
    );
}

#[test]
fn gc_wrong_writer_cannot_resolve_an_unknown_stage_write() {
    let _serial = ENGINE_TEST.lock().unwrap();
    let (_dir, mut config) = root(true);
    let engine = open(&config);
    let store = &engine.0.engine.meta_store;
    let bytes = data();
    let mut receipts = Vec::new();
    use StageWritePoint::{Abort, Intent, Progress, Reservation, Seal};
    for (index, point) in [Reservation, Intent, Progress, Seal, Abort]
        .into_iter()
        .enumerate()
    {
        for after_commit in [false, true] {
            let id = 1 + index as u8 * 2 + u8::from(after_commit);
            let key = [b'e', b'c', id];
            let writer = spec(&bytes, id);
            let stage = &writer.stage_id;
            let valid = claim(&engine, &writer, id);
            let mut wrong = valid.clone();
            wrong.spec.last_client_high ^= 1;
            if point != Reservation {
                engine.begin(&key, &writer).unwrap();
            }
            if point == Seal {
                engine.append(&key, stage, 0, &bytes).unwrap();
            }
            *engine.0.fault.lock().unwrap() = Some(StageFault {
                point,
                after_commit,
            });
            let outcome = match point {
                Reservation => engine.begin(&key, &writer).map(|_| ()),
                Intent | Progress => engine.append(&key, stage, 0, &bytes).map(|_| ()),
                Seal => engine.seal(&key, stage).map(|_| ()),
                Abort => engine.cancel_after_fence(&key, stage).map(|_| ()),
                _ => unreachable!(),
            };
            assert!(matches!(
                outcome,
                Err(ImmutableStageError::OutcomeUnknown(_))
            ));
            let before = store.stage_record(&key).unwrap();
            assert_eq!(before.is_none(), point == Reservation && !after_commit);
            let used = engine.0.engine.used_size();
            let held = engine.slot(&key).unwrap();
            let snapshot = || {
                let slot = held.lock().unwrap();
                (
                    slot.record.clone(),
                    slot.chunk.as_ref().map(|chunk| chunk.meta().pos),
                    slot.unknown,
                    slot.reservation_unseen,
                )
            };
            let local = snapshot();
            assert!(local.2 && local.1.is_some());
            assert_eq!(
                engine.collect_known_stage_after_claim(&key, &wrong),
                Err(ImmutableStageError::Conflict)
            );
            // A rejected claim cannot write a missing reservation, confirm a
            // prefix, or finish an uncertain Seal/Abort on the writer's behalf.
            assert_eq!(
                store.stage_record(&key).unwrap(),
                before,
                "{point:?}/{after_commit}"
            );
            assert_eq!(snapshot(), local, "{point:?}/{after_commit}");
            assert_eq!(engine.0.engine.used_size(), used);
            assert_eq!(engine.lock_registry().unwrap().active, 1);
            assert!(store.stage_gc_record(&key).unwrap().is_none());
            assert!(matches!(
                engine.append(&key, stage, 0, &bytes),
                Err(ImmutableStageError::OutcomeUnknown(_))
            ));
            let receipt = engine
                .collect_known_stage_after_claim(&key, &valid)
                .unwrap();
            assert_eq!(engine.query_known_stage_gc(&key, &valid).unwrap(), receipt);
            assert_eq!(engine.lock_registry().unwrap().active, 0);
            assert_eq!(engine.0.engine.used_size().position_count, 0);
            assert_eq!(engine.committed_size(b"ec").unwrap(), 0);
            receipts.push((key, valid, receipt));
        }
    }
    drop(engine);
    config.create = false;
    let reopened = open(&config);
    for (key, valid, receipt) in receipts {
        assert_eq!(
            reopened.query_known_stage_gc(&key, &valid).unwrap(),
            receipt
        );
    }
    assert_eq!(reopened.committed_size(b"ec").unwrap(), 0);
}

#[test]
fn gc_unknown_before_and_after_batch_retains_original_position() {
    let _serial = ENGINE_TEST.lock().unwrap();
    for state in [ImmutableStageState::Active, ImmutableStageState::Sealed] {
        for after in [false, true] {
            let (_dir, config) = root(true);
            let engine = open(&config);
            let key = b"ec-unknown";
            let claim = prepare(&engine, key, 1, state);
            let original = record(&engine, key);
            inject(&engine, after);
            assert!(matches!(
                engine.collect_known_stage_after_claim(key, &claim),
                Err(ImmutableStageError::OutcomeUnknown(_))
            ));
            assert_eq!(engine.0.engine.used_size().position_count, 1);
            let slot = engine.slot(key).unwrap();
            let slot = slot.lock().unwrap();
            assert!(slot.gc_pending.is_some());
            if state == ImmutableStageState::Sealed {
                assert!(slot.gc_pending.as_ref().unwrap()._sealed_holder.is_some());
            } else {
                assert!(slot.chunk.is_some());
            }
            drop(slot);
            assert!(matches!(
                engine.reconcile(key, &claim.spec.stage_id),
                Err(ImmutableStageError::OutcomeUnknown(_))
            ));
            assert!(matches!(
                engine.begin(key, &claim.spec),
                Err(ImmutableStageError::OutcomeUnknown(_))
            ));
            let other = b"ec-concurrent-position";
            let other_spec = spec(&data(), 2);
            engine.begin(other, &other_spec).unwrap();
            assert_ne!(record(&engine, other).pos, original.pos);
            let receipt = engine.collect_known_stage_after_claim(key, &claim).unwrap();
            assert_eq!(receipt.terminal_revision, original.revision + 1);
            assert_eq!(engine.0.engine.used_size().position_count, 1);
            assert_eq!(engine.committed_size(b"ec").unwrap(), 0);
        }
    }
}

#[test]
fn gc_wal_confirmation_failure_keeps_holder_and_does_not_acknowledge() {
    let _serial = ENGINE_TEST.lock().unwrap();
    let (_dir, config) = root(true);
    let engine = open(&config);
    let key = b"ec-wal-failure";
    let claim = prepare(&engine, key, 1, ImmutableStageState::Sealed);
    inject(&engine, true);
    assert!(engine.collect_known_stage_after_claim(key, &claim).is_err());
    let ledger = engine
        .0
        .engine
        .meta_store
        .stage_gc_record(key)
        .unwrap()
        .unwrap();
    let slot = engine.slot(key).unwrap();
    let mut guard = slot.lock().unwrap();
    let result = engine.finish_gc_locked_with(key, &mut guard, &ledger, |_| {
        Err(Error::IoError("test sync failure".into()))
    });
    assert!(matches!(
        result,
        Err(ImmutableStageError::OutcomeUnknown(_))
    ));
    assert!(guard.gc_pending.is_some());
    assert!(guard.unknown);
    assert_eq!(engine.0.engine.used_size().position_count, 1);
    drop(guard);
    engine.query_known_stage_gc(key, &claim).unwrap();
    assert_eq!(engine.0.engine.used_size().position_count, 0);
}

#[test]
fn gc_reopen_recovers_unknown_commit_without_repeating_accounting() {
    let _serial = ENGINE_TEST.lock().unwrap();
    for after in [false, true] {
        let (_dir, mut config) = root(true);
        let key = b"ec-reopen-gc";
        let claim;
        {
            let engine = open(&config);
            claim = prepare(&engine, key, 1, ImmutableStageState::Sealed);
            inject(&engine, after);
            assert!(engine.collect_known_stage_after_claim(key, &claim).is_err());
        }
        config.create = false;
        let engine = open(&config);
        let receipt = engine.collect_known_stage_after_claim(key, &claim).unwrap();
        assert_eq!(engine.committed_size(b"ec").unwrap(), 0);
        assert_eq!(engine.query_known_stage_gc(key, &claim).unwrap(), receipt);
        assert_eq!(engine.0.engine.used_size().position_count, 0);
    }
}

#[test]
fn gc_old_claim_cannot_free_a_reused_position() {
    let _serial = ENGINE_TEST.lock().unwrap();
    let (_dir, mut config) = root(true);
    let old_key = b"ec-old-position";
    let new_key = b"ec-new-position";
    let old_claim;
    let old_receipt;
    {
        let engine = open(&config);
        old_claim = prepare(&engine, old_key, 1, ImmutableStageState::Sealed);
        let old_pos = record(&engine, old_key).pos;
        old_receipt = engine
            .collect_known_stage_after_claim(old_key, &old_claim)
            .unwrap();
        let new_claim = prepare(&engine, new_key, 2, ImmutableStageState::Sealed);
        assert_eq!(
            record(&engine, new_key).pos,
            old_pos,
            "fixture must actually exercise position ABA"
        );
        let size = engine.committed_size(b"ec").unwrap();
        assert_eq!(
            engine
                .collect_known_stage_after_claim(old_key, &old_claim)
                .unwrap(),
            old_receipt
        );
        assert_eq!(engine.committed_size(b"ec").unwrap(), size);
        assert_eq!(
            engine
                .read_sealed_block(new_key, &new_claim.spec.stage_id, 0)
                .unwrap(),
            data()
        );
    }
    config.create = false;
    let engine = open(&config);
    assert_eq!(
        engine.query_known_stage_gc(old_key, &old_claim).unwrap(),
        old_receipt
    );
    assert_eq!(
        engine.read_sealed_block(new_key, &[2; 16], 0).unwrap(),
        data()
    );
    assert_eq!(
        engine.committed_size(b"ec").unwrap(),
        record(&engine, new_key).pos.chunk_size().0
    );
}

#[test]
fn gc_format_and_root_blockers_forbid_both_implicit_directions() {
    let _serial = ENGINE_TEST.lock().unwrap();
    let (_dir, config) = root(true);
    {
        let _engine = open(&config);
    }
    assert!(ImmutableStagingEngine::open(&config, ImmutableStageLimits::default()).is_err());
    assert!(Engine::open(&config).is_err());
    assert!(Engine::open_staging(&config).is_err());
    let (_v2dir, v2config) = root(false);
    {
        let engine =
            ImmutableStagingEngine::open(&v2config, ImmutableStageLimits::default()).unwrap();
        let claim = prepare(&engine, b"ec-v2-no-gc", 1, ImmutableStageState::Sealed);
        assert!(matches!(
            engine.collect_known_stage_after_claim(b"ec-v2-no-gc", &claim),
            Err(ImmutableStageError::Invalid(_))
        ));
    }
    assert!(ImmutableStagingEngine::open_gc(&v2config, ImmutableStageLimits::default()).is_err());
    assert!(Engine::open_staging_gc(&v2config).is_err());
}

#[test]
fn gc_startup_rejects_corrupt_ledger_and_orphan_tombstone_pair() {
    let _serial = ENGINE_TEST.lock().unwrap();
    for corrupt_stage in [false, true] {
        let (_dir, mut config) = root(true);
        let key = b"ec-corrupt-ledger";
        {
            let engine = open(&config);
            let claim = prepare(&engine, key, 1, ImmutableStageState::Sealed);
            engine.collect_known_stage_after_claim(key, &claim).unwrap();
            let mut batch = RocksDB::new_write_batch();
            if corrupt_stage {
                batch.delete(stage_key(key));
            } else {
                let mut bytes = engine
                    .0
                    .engine
                    .meta_store
                    .stage_gc_record(key)
                    .unwrap()
                    .unwrap()
                    .encode();
                bytes[30] ^= 1;
                batch.put(stage_gc_key(key), bytes);
            }
            engine.0.engine.meta_store.write(batch, true).unwrap();
        }
        config.create = false;
        assert!(ImmutableStagingEngine::open_gc(&config, ImmutableStageLimits::default()).is_err());
    }
}

#[test]
fn gc_concurrent_same_claim_is_one_transition() {
    let _serial = ENGINE_TEST.lock().unwrap();
    let (_dir, config) = root(true);
    let engine = open(&config);
    let key = b"ec-concurrent-claim";
    let claim = prepare(&engine, key, 1, ImmutableStageState::Sealed);
    let before = record(&engine, key);
    let start = Arc::new(std::sync::Barrier::new(3));
    let threads: Vec<_> = (0..2)
        .map(|_| {
            let engine = engine.clone();
            let claim = claim.clone();
            let start = start.clone();
            std::thread::spawn(move || {
                start.wait();
                engine.collect_known_stage_after_claim(key, &claim).unwrap()
            })
        })
        .collect();
    start.wait();
    let results: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    assert_eq!(results[0], results[1]);
    assert_eq!(record(&engine, key).revision, before.revision + 1);
    assert_eq!(engine.committed_size(b"ec").unwrap(), 0);
}

#[test]
fn gc_permanent_ledger_does_not_consume_lifetime_cache_capacity() {
    let _serial = ENGINE_TEST.lock().unwrap();
    let (_dir, mut config) = root(true);
    let limits = ImmutableStageLimits {
        max_cached_records: 2,
        max_active: 1,
        max_concurrent_io: 1,
    };
    let mut claims = Vec::new();
    {
        let engine = ImmutableStagingEngine::open_gc(&config, limits).unwrap();
        for id in 1..=7 {
            let key = format!("ec-gc-cache-{id}");
            let claim = prepare(&engine, key.as_bytes(), id, ImmutableStageState::Sealed);
            engine
                .collect_known_stage_after_claim(key.as_bytes(), &claim)
                .unwrap();
            claims.push((key, claim));
            assert!(engine.0.registry.lock().unwrap().slots.len() <= 2);
        }
    }
    config.create = false;
    let engine = ImmutableStagingEngine::open_gc(&config, limits).unwrap();
    for (key, claim) in claims {
        engine.query_known_stage_gc(key.as_bytes(), &claim).unwrap();
    }
    assert_eq!(engine.committed_size(b"ec").unwrap(), 0);
}

#[test]
fn gc_process_kill_after_atomic_batch_recovers_terminal_ledger() {
    const CHILD: &str = "HF3FS_EXACT_GC_TEST_CHILD";
    const READY: &str = "HF3FS_EXACT_GC_TEST_READY";
    const FILTER: &str = "core::immutable_stage::immutable_gc::tests::gc_process_kill_after_atomic_batch_recovers_terminal_ledger";
    let key = b"ec-gc-kill";
    if let Some(path) = std::env::var_os(CHILD) {
        let config = EngineConfig {
            path: path.into(),
            create: true,
            prefix_len: 2,
        };
        let engine = open(&config);
        let claim = prepare(&engine, key, 1, ImmutableStageState::Sealed);
        inject(&engine, true);
        assert!(engine.collect_known_stage_after_claim(key, &claim).is_err());
        let mut ready = std::fs::File::create(std::env::var_os(READY).unwrap()).unwrap();
        ready
            .write_all(b"GC batch committed; holders retained\n")
            .unwrap();
        ready.sync_all().unwrap();
        loop {
            std::thread::park();
        }
    }
    let _serial = ENGINE_TEST.lock().unwrap();
    let (_dir, mut config) = root(true);
    let control = tempfile::tempdir().unwrap();
    let ready = control.path().join("ready");
    let stderr_path = control.path().join("stderr");
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", FILTER, "--nocapture"])
        .env(CHILD, &config.path)
        .env(READY, &ready)
        .stdout(std::process::Stdio::null())
        .stderr(std::fs::File::create(&stderr_path).unwrap())
        .spawn()
        .unwrap();
    struct Reap(std::process::Child);
    impl Drop for Reap {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut child = Reap(child);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(45);
    while !ready.exists() {
        if let Some(status) = child.0.try_wait().unwrap() {
            panic!(
                "GC child exited {status}: {}",
                std::fs::read_to_string(&stderr_path).unwrap()
            );
        }
        assert!(
            std::time::Instant::now() < deadline,
            "GC child readiness timeout"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    child.0.kill().unwrap();
    let status = child.0.wait().unwrap();
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(status.signal(), Some(libc::SIGKILL));
    config.create = false;
    let engine = open(&config);
    let claim = claim(&engine, &spec(&data(), 1), 1);
    let receipt = engine.query_known_stage_gc(key, &claim).unwrap();
    assert_eq!(
        engine.collect_known_stage_after_claim(key, &claim).unwrap(),
        receipt
    );
    assert_eq!(engine.committed_size(b"ec").unwrap(), 0);
    assert_eq!(engine.0.engine.used_size().position_count, 0);
    // Process crash with no destructors; this is not power-failure validation.
}

#[test]
fn gc_joint_provision_reopens_after_both_initialization_boundaries() {
    let _serial = ENGINE_TEST.lock().unwrap();
    for point in [
        StageOpenPoint::AfterEngineOpen,
        StageOpenPoint::AfterJointProvision,
    ] {
        let (_dir, mut config) = root(true);
        let mut expected_identity = None;
        let result = ImmutableStagingEngine::open_format_with_hook(
            &config,
            ImmutableStageLimits::default(),
            EcStagingFormat::ExactGc,
            |at, engine| {
                if at == point {
                    if at == StageOpenPoint::AfterJointProvision {
                        expected_identity =
                            Some(engine.ec_scope_registry().unwrap().engine_identity());
                    }
                    return Err(ImmutableStageError::OutcomeUnknown(
                        "test factory confirmation lost".into(),
                    ));
                }
                Ok(())
            },
        );
        assert!(result.is_err());
        config.create = false;
        let engine = open(&config);
        if let Some(expected) = expected_identity {
            assert_eq!(engine.scopes().engine_identity(), expected);
        }
        assert_eq!(engine.0.format, EcStagingFormat::ExactGc);
        assert!(engine
            .scopes()
            .confirm_staging_identity(config.prefix_len)
            .is_err());
    }
}

fn absent_claim(engine:&ImmutableStagingEngine,id:u8)->EcStageAbsentClaim {
    use crate::ec_scope::{EcScopeBinding,EcScopeKind,EcScopeRevocation};
    let gc=claim(engine,&spec(&data(),id),id.wrapping_add(10));
    let scope=EcScopeRevocation {binding:EcScopeBinding {target:gc.target,object:[90;16],
        kind:EcScopeKind::WriteOperation,scope:gc.spec.stage_id,owner_uid:1000,client_namespace:[91;16]},
        id:[92;16],endpoint_set_digest:[93;32]};
    EcStageAbsentClaim {gc,closure_digest:[94;32],scope,retirement:None}
}

fn assert_missing_stage(engine: &ImmutableStagingEngine, key: &[u8], spec: &ImmutableStageSpec) {
    use ImmutableStageError::Missing;

    let id = &spec.stage_id;
    // The CXX entry points check the binding before calling the stage methods.
    assert_eq!(
        engine.check_fragment_binding(key, id, spec.length, spec.checksum),
        Err(Missing)
    );
    assert_eq!(engine.query(key, id), Err(Missing));
    assert_eq!(engine.reconcile(key, id), Err(Missing));
    assert_eq!(engine.append(key, id, 0, &data()), Err(Missing));
    assert_eq!(engine.seal(key, id).err(), Some(Missing));
    assert_eq!(engine.read_sealed_block(key, id, 0), Err(Missing));
    assert_eq!(engine.cancel_after_fence(key, id), Err(Missing));
    assert!(engine.0.engine.meta_store.stage_record(key).unwrap().is_none());
    assert_eq!(engine.lock_registry().unwrap().active, 0);
    assert_eq!(engine.0.engine.used_size().position_count, 0);
}

#[test]
fn absence_query_is_not_confirmation_and_original_close_survives_reopen() {
    let _serial = ENGINE_TEST.lock().unwrap();
    let (_root, config) = root(true);
    let engine = open(&config);
    let key = b"ec-absent";
    let c = absent_claim(&engine, 4);
    let store = &engine.0.engine.meta_store;
    assert!(engine.confirm_absent_after_close(key, &c, false).is_err());
    assert!(store.stage_absent_record(key).unwrap().is_none());
    engine.scopes().revoke(c.scope).unwrap();
    assert_missing_stage(&engine, key, &c.gc.spec);
    assert!(matches!(
        engine.confirm_absent_after_close(key, &c, true),
        Err(ImmutableStageError::Missing)
    ));
    assert_missing_stage(&engine, key, &c.gc.spec);
    assert!(store.stage_absent_record(key).unwrap().is_none());

    // Even a cached empty slot cannot mask an invalid durable stage record.
    let mut corrupt = RocksDB::new_write_batch();
    corrupt.put(stage_key(key), b"truncated");
    store.write(corrupt, true).unwrap();
    assert!(matches!(
        engine.query(key, &c.gc.spec.stage_id),
        Err(ImmutableStageError::Storage(Error::MetaError(_)))
    ));
    let mut undo = RocksDB::new_write_batch();
    undo.delete(stage_key(key));
    store.write(undo, true).unwrap();

    let first = engine.confirm_absent_after_close(key, &c, false).unwrap();
    assert_eq!(first.record_revision, 1);
    assert_missing_stage(&engine, key, &c.gc.spec);
    assert_eq!(engine.begin(key, &c.gc.spec), Err(ImmutableStageError::Conflict));
    assert_eq!(engine.collect_known_stage_after_claim(key, &c.gc), Err(ImmutableStageError::Conflict));
    assert!(store.stage_record(key).unwrap().is_none());
    drop(engine);
    let engine = open(&config);
    assert_missing_stage(&engine, key, &c.gc.spec);
    let queried = engine.confirm_absent_after_close(key, &c, true).unwrap();
    assert_eq!(first.ledger_sha256, queried.ledger_sha256);
    assert_missing_stage(&engine, key, &c.gc.spec);
    assert_eq!(engine.begin(key, &c.gc.spec), Err(ImmutableStageError::Conflict));
    let mut changed = c;
    changed.closure_digest = [7; 32];
    assert!(matches!(
        engine.confirm_absent_after_close(key, &changed, true),
        Err(ImmutableStageError::Conflict)
    ));
}

#[test]
fn delayed_begin_cannot_replace_an_evicted_absence_receipt() {
    let _serial = ENGINE_TEST.lock().unwrap();
    let (_root, config) = root(true);
    let limits = ImmutableStageLimits {
        max_cached_records: 1,
        max_active: 1,
        max_concurrent_io: 2,
    };
    let engine = ImmutableStagingEngine::open_gc(&config, limits).unwrap();
    let key = b"ec-late-allocation";
    let c = absent_claim(&engine, 41);
    let other = absent_claim(&engine, 42);
    engine.scopes().revoke(c.scope).unwrap();
    engine.scopes().revoke(other.scope).unwrap();
    // Exercise the local engine independently of the service's admission
    // checks. Even a different operation may not reuse a closed physical key.
    let mut digest = None;
    let result = engine.begin_with_hook(key, &spec(&data(), 43), || {
        let first = engine.confirm_absent_after_close(key, &c, false).unwrap();
        digest = Some(first.ledger_sha256);
        engine.confirm_absent_after_close(b"ec-pressure", &other, false).unwrap();
        assert!(engine.lookup_slot(key).unwrap().is_none());
        assert_missing_stage(&engine, key, &c.gc.spec);
    });
    assert_eq!(result.err(), Some(ImmutableStageError::Conflict));
    assert_eq!(engine.lock_registry().unwrap().active, 0);
    assert_eq!(engine.0.engine.used_size().position_count, 0);
    assert!(engine.0.engine.meta_store.stage_record(key).unwrap().is_none());
    assert_eq!(Some(engine.confirm_absent_after_close(key, &c, true).unwrap().ledger_sha256), digest);
    drop(engine);
    let reopened = open(&config);
    assert_eq!(Some(reopened.confirm_absent_after_close(key, &c, true).unwrap().ledger_sha256), digest);
}

#[test]
fn absence_scan_checks_entries_beyond_the_combined_row_budget() {
    // Exactly one full quantum of committed positions, then a reservation.
    check_absence_scan(65_536, 16, true);
}

#[test]
fn absence_scan_checks_entries_beyond_the_byte_budget() {
    // 64,000 * (9 + 256) exceeds 16 MiB before the row limit.
    check_absence_scan(64_000, 256, false);
}

fn check_absence_scan(rows: u64, width: usize, reservation: bool) {
    let _serial = ENGINE_TEST.lock().unwrap();
    let (_root, config) = root(true);
    let engine = open(&config);
    let key = b"ec-absent-large-index";
    let c = absent_claim(&engine, 28);
    engine.scopes().revoke(c.scope).unwrap();
    let index = |i| MetaKey::pos_to_chunk_key(Position(i));
    // Populate only the reverse mappings under test, in physical order.
    // Remove these synthetic entries before opening the engine again.
    let mut value = vec![b'x'; width];
    value[..2].copy_from_slice(b"ec");
    let mut batch = RocksDB::new_write_batch();
    for i in 0..rows {
        value[2..10].copy_from_slice(&i.to_be_bytes());
        batch.put(index(i).as_ref(), &value);
    }
    let (last, owner) = if reservation {
        (stage_position_key(Position(rows)).to_vec(), stage_key(key))
    } else {
        (index(rows).as_ref().to_vec(), key.to_vec())
    };
    let store = &engine.0.engine.meta_store;
    batch.put(&last, &owner);
    store.write(batch, true).unwrap();
    let blocked = engine.confirm_absent_after_close(key, &c, false);
    assert_eq!(blocked.err(), Some(ImmutableStageError::Conflict));
    assert!(store.stage_absent_record(key).unwrap().is_none());

    let replace_last = |bytes: &[u8]| {
        let mut batch = RocksDB::new_write_batch();
        batch.put(&last, bytes);
        store.write(batch, true).unwrap();
    };
    let other = stage_key(b"ec-unrelated");
    replace_last(if reservation { other.as_slice() } else { b"ec-unrelated" });
    let receipt = engine.confirm_absent_after_close(key, &c, false).unwrap();
    assert_eq!(receipt.record_revision, 1);
    replace_last(&owner);
    assert!(matches!(
        engine.confirm_absent_after_close(key, &c, true),
        Err(ImmutableStageError::Conflict)
    ));
    let mut cleanup = RocksDB::new_write_batch();
    cleanup.delete(&last);
    for i in 0..rows {
        cleanup.delete(index(i).as_ref());
    }
    store.write(cleanup, true).unwrap();
    drop(engine);
    let reopened = open(&config);
    let confirmed = reopened.confirm_absent_after_close(key, &c, true).unwrap();
    assert_eq!(confirmed.claim_id, receipt.claim_id);
    assert_eq!(confirmed.ledger_sha256, receipt.ledger_sha256);
    assert_eq!(confirmed.record_revision, 1);
}

#[test]
fn absence_rejection_preserves_cold_terminal_reads_and_exact_gc() {
    use ImmutableStageState::{Aborted, Sealed};

    let _serial = ENGINE_TEST.lock().unwrap();
    let (_root, config) = root(true);
    let engine = open(&config);
    // Each operation must be the first lookup of its key after reopen.
    let cases = [(24, Sealed, true), (25, Sealed, false), (26, Aborted, true), (27, Aborted, false)]
        .map(|(id, state, query)| {
            let key = format!("ec-cold-terminal-{id}").into_bytes();
            let c = absent_claim(&engine, id);
            let stage = &c.gc.spec.stage_id;
            engine.scopes().prepare_scope(c.scope.binding).unwrap();
            let ticket = engine.scopes().try_admit(c.scope.binding).unwrap();
            engine.begin(&key, &c.gc.spec).unwrap();
            if state == Sealed {
                engine.append(&key, stage, 0, &data()).unwrap();
                engine.seal(&key, stage).unwrap();
            }
            drop(ticket);
            engine.scopes().revoke(c.scope).unwrap();
            if state == Aborted {
                engine.cancel_after_fence(&key, stage).unwrap();
            }
            (key, c, state, query)
        });
    drop(engine);
    let engine = open(&config);
    for (key, c, state, query) in cases {
        let before = record(&engine, &key);
        let used = engine.committed_size(b"ec").unwrap();
        assert!(matches!(
            engine.confirm_absent_after_close(&key, &c, query),
            Err(ImmutableStageError::Conflict)
        ));
        assert!(engine.0.engine.meta_store.stage_absent_record(&key).unwrap().is_none());
        assert_eq!(record(&engine, &key), before);
        assert_eq!(engine.committed_size(b"ec").unwrap(), used);
        let stage = &c.gc.spec.stage_id;
        let status = engine.query(&key, stage).unwrap();
        assert_eq!(status.state, state);
        assert_eq!(status.revision, before.revision);
        assert!(status.needs_reconcile);
        if state == Sealed {
            assert_eq!(engine.read_sealed_block(&key, stage, 0).unwrap(), data());
        } else {
            assert_eq!(
                engine.read_sealed_block(&key, stage, 0),
                Err(ImmutableStageError::NotActive)
            );
        }
        let receipt = engine.collect_known_stage_after_claim(&key, &c.gc).unwrap();
        assert_eq!(engine.query_known_stage_gc(&key, &c.gc).unwrap(), receipt);
        assert_eq!(
            engine.collect_known_stage_after_claim(&key, &c.gc).unwrap(),
            receipt
        );
        assert_eq!(receipt.terminal_revision, before.revision + 1);
        let released = if state == Sealed {
            before.pos.chunk_size().0
        } else {
            0
        };
        assert_eq!(engine.committed_size(b"ec").unwrap(), used - released);
    }
    assert_eq!(engine.committed_size(b"ec").unwrap(), 0);
    assert_eq!(engine.0.engine.used_size().position_count, 0);
}

#[test]
fn absence_rejects_inflight_stage_unknown_holders_and_reverse_indexes() {
    let _serial=ENGINE_TEST.lock().unwrap();
    let (_root,config)=root(true);let engine=open(&config);let key=b"ec-held";
    let c=absent_claim(&engine,5);
    engine.scopes().prepare_scope(c.scope.binding).unwrap();
    let ticket=engine.scopes().try_admit(c.scope.binding).unwrap();
    engine.scopes().revoke(c.scope).unwrap();
    assert!(engine.confirm_absent_after_close(key,&c,false).is_err());
    drop(ticket);
    // A reverse entry alone is not invisible absence. No accounting is changed.
    let mut batch=RocksDB::new_write_batch();
    batch.put(stage_position_key(Position(0)),stage_key(key));
    engine.0.engine.meta_store.write(batch,true).unwrap();
    assert!(matches!(engine.confirm_absent_after_close(key,&c,false),Err(ImmutableStageError::Conflict)));
    assert!(engine.0.engine.meta_store.stage_absent_record(key).unwrap().is_none());
    let mut batch=RocksDB::new_write_batch();batch.delete(stage_position_key(Position(0)));
    engine.0.engine.meta_store.write(batch,true).unwrap();
    // A separate legitimate live scope starts the real stage BEFORE closing.
    // Never clear the reverse-check slot or bypass its original closed scope.
    let key2=b"ec-actual-stage";
    let c2=absent_claim(&engine,7);
    engine.scopes().prepare_scope(c2.scope.binding).unwrap();
    let ticket=engine.scopes().try_admit(c2.scope.binding).unwrap();
    engine.begin(key2,&c2.gc.spec).unwrap();
    drop(ticket);
    engine.scopes().revoke(c2.scope).unwrap();
    assert!(engine.confirm_absent_after_close(key2,&c2,false).is_err());
    assert!(engine.0.engine.meta_store.stage_absent_record(key2).unwrap().is_none());
    let key3=b"ec-unknown-reservation";
    let c3=absent_claim(&engine,8);
    engine.scopes().prepare_scope(c3.scope.binding).unwrap();
    let ticket=engine.scopes().try_admit(c3.scope.binding).unwrap();
    *engine.0.fault.lock().unwrap()=Some(StageFault {point:StageWritePoint::Reservation,after_commit:false});
    assert!(engine.begin(key3,&c3.gc.spec).is_err());
    drop(ticket);
    engine.scopes().revoke(c3.scope).unwrap();
    assert!(engine.0.engine.meta_store.stage_record(key3).unwrap().is_none());
    assert!(engine.confirm_absent_after_close(key3,&c3,false).is_err());
    assert!(engine.0.engine.meta_store.stage_absent_record(key3).unwrap().is_none());
}
#[test]
fn absence_lost_confirmation_reconciles_same_ledger_and_target_retirement_is_exact() {
    let _serial=ENGINE_TEST.lock().unwrap();
    let (_root,config)=root(true);let engine=open(&config);let key=b"ec-retired";
    let mut c=absent_claim(&engine,6);
    let retirement=crate::ec_scope::EcTargetRetirement {target:c.gc.target,id:[81;16]};
    c.retirement=Some(retirement);
    assert!(engine.confirm_absent_after_close(key,&c,false).is_err());
    engine.scopes().prepare_target_retirement(retirement).unwrap();
    *engine.0.fault.lock().unwrap()=Some(StageFault {point:StageWritePoint::Absent,after_commit:true});
    assert!(engine.confirm_absent_after_close(key,&c,false).is_err());
    assert!(matches!(
        engine.query(key, &c.gc.spec.stage_id),
        Err(ImmutableStageError::OutcomeUnknown(_))
    ));
    let r=engine.confirm_absent_after_close(key,&c,true).unwrap();assert_eq!(r.record_revision,1);
    assert_missing_stage(&engine, key, &c.gc.spec);
    c.retirement.as_mut().unwrap().id=[82;16];
    assert!(engine.confirm_absent_after_close(key,&c,true).is_err());
}

fn interrupt_absence_write(
    engine: &ImmutableStagingEngine,
    key: &[u8],
    claim: &EcStageAbsentClaim,
    after_commit: bool,
) -> Arc<Mutex<StageSlot>> {
    engine.scopes().revoke(claim.scope).unwrap();
    *engine.0.fault.lock().unwrap() = Some(StageFault {
        point: StageWritePoint::PanicAtAbsence,
        after_commit,
    });
    let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = engine.confirm_absent_after_close(key, claim, false);
    }));
    assert!(interrupted.is_err());
    assert_eq!(
        engine.0.engine.meta_store.stage_absent_record(key).unwrap().is_some(),
        after_commit
    );
    let slot = engine.slot(key).unwrap();
    assert!(slot.is_poisoned());
    slot
}

#[test]
fn committed_absence_poison_requires_exact_claim_and_both_reverse_indexes() {
    let _serial = ENGINE_TEST.lock().unwrap();
    let (_root, config) = root(true);
    let engine = open(&config);
    let key = b"ec-absent-interrupt-after";
    let mut c = absent_claim(&engine, 21);
    let slot = interrupt_absence_write(&engine, key, &c, true);
    let expected = EcStageAbsentRecord::new(key, &c.gc, c.closure_digest).unwrap();
    let digest: [u8; 32] = Sha256::digest(expected.encode()).into();
    let original = c.closure_digest;
    c.closure_digest = [23; 32];
    assert!(engine.confirm_absent_after_close(key, &c, true).is_err());
    assert!(slot.is_poisoned());
    c.closure_digest = original;
    for (index, value) in [
        (stage_position_key(Position(0)).to_vec(), stage_key(key).to_vec()),
        (MetaKey::pos_to_chunk_key(Position(0)).as_ref().to_vec(), key.to_vec()),
    ] {
        let mut write = RocksDB::new_write_batch();
        write.put(&index, &value);
        engine.0.engine.meta_store.write(write, true).unwrap();
        assert!(matches!(
            engine.confirm_absent_after_close(key, &c, true),
            Err(ImmutableStageError::Conflict)
        ));
        assert!(slot.is_poisoned());
        let mut undo = RocksDB::new_write_batch();
        undo.delete(&index);
        engine.0.engine.meta_store.write(undo, true).unwrap();
    }
    // A simultaneous reader cannot observe a partial reset. Query must not
    // synthesize an absence record or invoke another ledger write.
    *engine.0.fault.lock().unwrap() = Some(StageFault {
        point: StageWritePoint::Absent,
        after_commit: false,
    });
    let start = std::sync::Barrier::new(4);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                start.wait();
                let r = engine.confirm_absent_after_close(key, &c, true).unwrap();
                assert_eq!(r.ledger_sha256, digest);
                assert_eq!(r.claim_id, c.gc.claim_id);
                assert_eq!(r.record_revision, 1);
            });
        }
    });
    assert!(engine.0.fault.lock().unwrap().take().is_some());
    assert!(!slot.is_poisoned());
    assert!(slot.lock().unwrap().pending_absence.is_none());
    assert!(!slot.lock().unwrap().unknown);
    assert!(matches!(engine.begin(key, &c.gc.spec), Err(ImmutableStageError::Conflict)));
    assert_eq!(engine.0.engine.meta_store.stage_absent_record(key).unwrap(), Some(expected));
    drop(slot);
    drop(engine);
    let restored = open(&config);
    let r = restored.confirm_absent_after_close(key, &c, true).unwrap();
    assert_eq!(r.ledger_sha256, digest);
    assert!(restored.0.engine.meta_store.stage_record(key).unwrap().is_none());
}

#[test]
fn poisoned_absence_wal_failure_preserves_exact_receipt_until_retry_or_reopen() {
    let _serial = ENGINE_TEST.lock().unwrap();
    let cases = [(false, false), (false, true), (true, false), (true, true)];
    for (after_commit, reopen_first) in cases {
        let (_dir, mut config) = root(true);
        let engine = open(&config);
        let key = b"ec-absent-wal";
        let mut c = absent_claim(&engine, 24);
        let slot = interrupt_absence_write(&engine, key, &c, true);
        let expected = EcStageAbsentRecord::new(key, &c.gc, c.closure_digest).unwrap();
        let digest: [u8; 32] = Sha256::digest(expected.encode()).into();

        for query in [true, false] {
            *engine.0.fault.lock().unwrap() = Some(StageFault {
                point: StageWritePoint::AbsentWal,
                after_commit,
            });
            assert!(matches!(
                engine.confirm_absent_after_close(key, &c, query),
                Err(ImmutableStageError::OutcomeUnknown(_))
            ));
            assert!(engine.0.fault.lock().unwrap().is_none());
            let guard = match slot.lock() {
                Err(error) => error.into_inner(),
                Ok(_) => panic!("receipt slot cleared before WAL confirmation"),
            };
            assert!(guard.unknown);
            assert_eq!(guard.pending_absence, Some(digest));
            drop(guard);
            assert_eq!(
                engine.0.engine.meta_store.stage_absent_record(key).unwrap().as_ref(),
                Some(&expected)
            );
        }

        c.closure_digest[0] ^= 1;
        assert!(matches!(
            engine.confirm_absent_after_close(key, &c, true),
            Err(ImmutableStageError::OutcomeUnknown(_))
        ));
        assert!(slot.is_poisoned());
        c.closure_digest[0] ^= 1;
        let verify = |e: &ImmutableStagingEngine| {
            // Query must recover the existing receipt without rewriting it.
            *e.0.fault.lock().unwrap() = Some(StageFault {
                point: StageWritePoint::Absent,
                after_commit: false,
            });
            let r = e.confirm_absent_after_close(key, &c, true).unwrap();
            assert!(e.0.fault.lock().unwrap().take().is_some());
            assert_eq!(r.claim_id, c.gc.claim_id);
            assert_eq!(r.ledger_sha256, digest);
            assert_eq!(r.record_revision, 1);
            assert_eq!(
                e.0.engine.meta_store.stage_absent_record(key).unwrap().as_ref(),
                Some(&expected)
            );
            assert_eq!(e.begin(key, &c.gc.spec), Err(ImmutableStageError::Conflict));
            assert_missing_stage(e, key, &c.gc.spec);
        };
        if !reopen_first {
            verify(&engine);
            assert!(slot.lock().unwrap().is_idle_placeholder());
        }
        drop(slot);
        drop(engine);
        config.create = false;
        verify(&open(&config));
    }
}

#[test]
fn uncommitted_absence_poison_never_creates_a_receipt_before_reopen() {
    let _serial = ENGINE_TEST.lock().unwrap();
    let (_root, config) = root(true);
    let engine = open(&config);
    let key = b"ec-absent-interrupt-before";
    let c = absent_claim(&engine, 22);
    let slot = interrupt_absence_write(&engine, key, &c, false);
    assert!(matches!(
        engine.query(key, &c.gc.spec.stage_id),
        Err(ImmutableStageError::OutcomeUnknown(_))
    ));
    for query in [true, false] {
        assert!(matches!(
            engine.confirm_absent_after_close(key, &c, query),
            Err(ImmutableStageError::OutcomeUnknown(_))
        ));
        assert!(slot.is_poisoned());
        assert!(engine.0.engine.meta_store.stage_absent_record(key).unwrap().is_none());
    }
    drop(slot);
    drop(engine);
    let restored = open(&config);
    assert!(matches!(
        restored.confirm_absent_after_close(key, &c, true),
        Err(ImmutableStageError::Missing)
    ));
    assert!(restored.0.engine.meta_store.stage_absent_record(key).unwrap().is_none());
    let ack = restored.confirm_absent_after_close(key, &c, false).unwrap();
    assert_eq!(ack.claim_id, c.gc.claim_id);
    assert_eq!(ack.record_revision, 1);
}

#[test]
fn live_stage_poison_cannot_be_cleared_by_an_absence_request() {
    let _serial = ENGINE_TEST.lock().unwrap();
    let (_root, config) = root(true);
    let engine = open(&config);
    let key = b"ec-poisoned-live-stage";
    let c = absent_claim(&engine, 23);
    engine.scopes().prepare_scope(c.scope.binding).unwrap();
    let ticket = engine.scopes().try_admit(c.scope.binding).unwrap();
    engine.begin(key, &c.gc.spec).unwrap();
    drop(ticket);
    engine.scopes().revoke(c.scope).unwrap();
    let slot = engine.slot(key).unwrap();
    let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = slot.lock().unwrap();
        panic!("unrelated stage interruption");
    }));
    assert!(interrupted.is_err());
    for query in [false, true] {
        assert!(matches!(
            engine.confirm_absent_after_close(key, &c, query),
            Err(ImmutableStageError::OutcomeUnknown(_))
        ));
        assert!(slot.is_poisoned());
        assert!(engine.0.engine.meta_store.stage_absent_record(key).unwrap().is_none());
    }
    let record = engine.0.engine.meta_store.stage_record(key).unwrap().unwrap();
    drop(slot);
    drop(engine);
    let restored = open(&config);
    assert_eq!(restored.0.engine.meta_store.stage_record(key).unwrap().unwrap(), record);
    assert!(restored.confirm_absent_after_close(key, &c, false).is_err());
}

#[test]
fn gc_seal_retains_the_holder_if_cache_admission_fails_after_commit() {
    let _serial = ENGINE_TEST.lock().unwrap();
    let (_dir, mut config) = root(true);
    let key = b"ec-sealed-before-cache";
    let bytes = data();
    let request = spec(&bytes, 53);
    let id = &request.stage_id;
    let engine = open(&config);
    engine.begin(key, &request).unwrap();
    let progress = engine.append(key, id, 0, &bytes).unwrap();
    let pos = record(&engine, key).pos;
    engine
        .0
        .engine
        .allocators
        .select_by_pos(pos)
        .unwrap()
        .poison_for_stage_test();
    assert!(matches!(
        engine.seal(key, id),
        Err(ImmutableStageError::Storage(Error::MetaError(_)))
    ));
    let sealed = record(&engine, key);
    assert_eq!(sealed.state, ImmutableStageState::Sealed);
    assert_eq!(sealed.pos, pos);
    assert_eq!(sealed.revision, progress.revision + 1);
    let pending = engine.query(key, id).unwrap();
    assert_eq!(
        pending,
        ImmutableStagingEngine::record_status(&sealed, true)
    );
    assert_eq!(engine.begin(key, &request).unwrap(), pending);
    assert!(matches!(
        engine.reconcile(key, id),
        Err(ImmutableStageError::Storage(Error::MetaError(_)))
    ));
    assert_eq!(engine.lock_registry().unwrap().active, 1);
    assert_eq!(engine.0.engine.used_size().position_rc, 1);
    assert_eq!(engine.committed_size(b"ec").unwrap(), pos.chunk_size().0);
    drop(engine);

    config.create = false;
    let engine = open(&config);
    assert_eq!(engine.lock_registry().unwrap().active, 0);
    assert_eq!(engine.query(key, id).unwrap(), pending);
    assert_eq!(
        engine.reconcile(key, id).unwrap(),
        ImmutableStagingEngine::record_status(&sealed, false)
    );
    assert_eq!(engine.seal(key, id).unwrap().pos, pos);
    assert_eq!(engine.read_sealed_block(key, id, 0).unwrap(), bytes);
    assert_eq!(engine.committed_size(b"ec").unwrap(), pos.chunk_size().0);
    let claim = claim(&engine, &request, 65);
    let receipt = engine.collect_known_stage_after_claim(key, &claim).unwrap();
    assert_eq!(engine.query_known_stage_gc(key, &claim).unwrap(), receipt);
    assert_eq!(
        engine.collect_known_stage_after_claim(key, &claim).unwrap(),
        receipt
    );
    assert_eq!(engine.committed_size(b"ec").unwrap(), 0);
    assert_eq!(engine.0.engine.used_size().position_rc, 0);
}

#[test]
fn gc_poisoned_allocator_reopens_original_reservations() {
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::process::{Command, Stdio};

    const CHILD: &str = "HF3FS_STAGE_ALLOCATOR_TEST_CHILD";
    const FILTER: &str = "core::immutable_stage::immutable_gc::tests::gc_poisoned_allocator_reopens_original_reservations";
    let keys: [&[u8]; 3] = [b"ec-held-a", b"ec-held-b", b"ec-cold"];
    let other = b"ec-other-class";
    let refused = b"ec-refused";
    let small = [data(), data().into_iter().map(|b| !b).collect(), data()[..4096].to_vec()];
    let large = vec![0x5a; CHUNK_SIZE_SMALL.0 as usize + 1];
    let independent = spec(&large, 4);

    // A panic in the second Chunk destructor during unwinding would abort the
    // process. Keep that failure observable without losing the test runner.
    if let Some(path) = std::env::var_os(CHILD) {
        let engine = open(&EngineConfig {
            path: path.into(),
            create: false,
            prefix_len: 2,
        });
        let class = engine.0.engine.allocators.select_by_size(CHUNK_SIZE_SMALL).unwrap().clone();
        let held = class.counter.used_size();
        assert_eq!((held.position_count, held.position_rc), (2, 2));
        // Keep two independent slot pins through teardown. Tuple fields drop
        // in order, even on unwind. Do not depend on HashMap's drop order.
        let holders = (engine.slot(keys[0]).unwrap(), engine.slot(keys[1]).unwrap());
        class.poison_for_stage_test();

        // A different size class must still support the complete write path.
        let id = &independent.stage_id;
        engine.begin(other, &independent).unwrap();
        for (i, bytes) in large.chunks(IMMUTABLE_STAGE_BLOCK_BYTES).enumerate() {
            engine.append(other, id, i, bytes).unwrap();
        }
        let sealed = engine.seal(other, id).unwrap();
        assert_ne!(sealed.pos.chunk_size(), CHUNK_SIZE_SMALL);
        for (i, bytes) in large.chunks(IMMUTABLE_STAGE_BLOCK_BYTES).enumerate() {
            assert_eq!(engine.read_sealed_block(other, id, i).unwrap(), bytes);
        }

        // Catch and report each additional panic separately. Check outcomes
        // after normal drop so a failed assertion cannot cause the unwind.
        let begin = catch_unwind(AssertUnwindSafe(|| engine.begin(refused, &spec(&small[0], 5))));
        let cold = catch_unwind(AssertUnwindSafe(|| engine.read_sealed_block(keys[2], &[3; 16], 0)));
        let active = engine.lock_registry().unwrap().active;
        let absent = engine.query(refused, &[5; 16]);
        eprintln!(
            "allocator before drop: begin_panic={} read_panic={} active={active}",
            begin.is_err(),
            cold.is_err()
        );
        drop((engine, holders));
        assert_eq!(Arc::strong_count(&class), 1);
        assert_eq!(class.counter.used_size(), held);
        assert!(matches!(class.get_allocate_task(1, 2), AllocateTask::None));
        assert!(class.get_compact_task(0).is_none());
        assert_eq!(active, 2);
        assert_eq!(absent, Err(ImmutableStageError::Missing));
        for error in [begin.unwrap().unwrap_err(), cold.unwrap().unwrap_err()] {
            assert!(matches!(error, ImmutableStageError::Storage(Error::MetaError(_))));
        }
        eprintln!("allocator child closed");
        return;
    }

    let _serial = ENGINE_TEST.lock().unwrap();
    let (dir, mut config) = root(true);
    let engine = open(&config);
    for (i, &key) in keys.iter().enumerate() {
        let request = spec(&small[i], i as u8 + 1);
        engine.begin(key, &request).unwrap();
        engine.append(key, &request.stage_id, 0, &small[i]).unwrap();
        if i == 2 {
            engine.seal(key, &request.stage_id).unwrap();
        }
    }
    let original = keys.map(|key| record(&engine, key));
    assert_ne!(original[0].pos, original[1].pos);
    drop(engine);

    let log = dir.path().join("allocator-child.stderr");
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", FILTER, "--nocapture"])
        .env(CHILD, &config.path)
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(&log).unwrap())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("allocator child timed out");
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    let output = std::fs::read_to_string(log).unwrap();
    assert!(
        status.success() && output.lines().any(|line| line == "allocator child closed"),
        "allocator child exited {status}: {output}"
    );

    config.create = false;
    let engine = open(&config);
    assert_eq!(engine.lock_registry().unwrap().active, 2);
    assert_eq!(engine.query(refused, &[5; 16]), Err(ImmutableStageError::Missing));
    assert_eq!(keys.map(|key| record(&engine, key)), original);
    let mut bound = Vec::new();
    for (i, key) in keys.into_iter().chain([other.as_slice()]).enumerate() {
        let before = record(&engine, key);
        let id = &before.spec.stage_id;
        let bytes = if i < 3 { &small[i] } else { &large };
        assert_eq!(before.spec, spec(bytes, i as u8 + 1));
        assert!(engine.query(key, id).unwrap().needs_reconcile);
        let confirmed = engine.reconcile(key, id).unwrap();
        assert!(!confirmed.needs_reconcile);
        assert_eq!(confirmed.prefix_bytes as usize, bytes.len());
        assert_eq!(engine.seal(key, id).unwrap().pos, before.pos);
        for (index, block) in bytes.chunks(IMMUTABLE_STAGE_BLOCK_BYTES).enumerate() {
            assert_eq!(engine.read_sealed_block(key, id, index).unwrap(), block);
        }
        bound.push((key, claim(&engine, &before.spec, i as u8 + 10)));
    }
    assert_eq!(engine.lock_registry().unwrap().active, 0);
    assert_eq!(engine.0.engine.used_size().position_count, 4);
    assert_eq!(engine.committed_size(b"ec").unwrap(), 5 * CHUNK_SIZE_SMALL.0);
    for (i, (key, gc)) in bound.into_iter().enumerate() {
        let receipt = engine.collect_known_stage_after_claim(key, &gc).unwrap();
        assert_eq!(engine.query_known_stage_gc(key, &gc).unwrap(), receipt);
        assert_eq!(engine.collect_known_stage_after_claim(key, &gc).unwrap(), receipt);
        assert_eq!(engine.0.engine.used_size().position_count, 3 - i as u64);
    }
    assert_eq!(engine.committed_size(b"ec").unwrap(), 0);
    assert_eq!(engine.0.engine.used_size().position_rc, 0);
}
