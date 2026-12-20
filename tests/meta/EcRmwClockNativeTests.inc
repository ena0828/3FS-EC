class TestEcRmwGrantClock : public TestEcFileNativeWrite {
 protected:
  using Mode = detail::EcRmwClockFault::Mode;
  bool enableRmwClockFault() const override { return true; }
  void SetUp() override {
    TestEcFileNativeWrite::SetUp();
    if (HasFatalFailure() || IsSkipped()) return;
    // These cases deliberately exercise adjacent wall seconds and shortened
    // Unix deadlines. Receiver grants have a separate native test group.
    metaConfig_.set_ec_v2_stage_legacy_timing(true);
    ASSERT_NO_FATAL_FAILURE(restartCoordinator());
  }
  void modes(Mode install, Mode bind) {
    auto &clock = *controlFault_.rmwClock;
    std::lock_guard lock(clock.mutex);
    clock.installMode = install;
    clock.bindMode = bind;
    clock.until = {};
  }
  Result<OpenEcFileSessionRsp> openFile() {
    auto open = request<OpenEcFileSessionReq>();
    open.createNew = true;
    open.path = PathAt(parent_, "rmw-clock");
    open.shardBytes = kShardBytes;
    open.session = Uuid::random();
    open.rights = kEcSessionWrite;
    open.perm = Permission{0600};
    return blockingWait(metaClient_->openEcFileSession(open));
  }
  void counters(size_t installs, size_t data, size_t binds, size_t begins) {
    const auto &probe = controlFault_.rmwClock;
    std::lock_guard lock(probe->mutex);
    EXPECT_EQ(probe->installs, installs);
    EXPECT_EQ(probe->dataInstalls, data);
    EXPECT_EQ(probe->binds, binds);
    EXPECT_EQ(probe->begins, begins);
    RecordProperty("storage_install_rpcs", std::to_string(probe->installs));
    RecordProperty("data_install_rpcs", std::to_string(probe->dataInstalls));
    RecordProperty("successful_meta_binds", std::to_string(probe->binds));
    RecordProperty("storage_begin_rpcs", std::to_string(probe->begins));
    if (probe->bindMode != Mode::Normal) EXPECT_GT(probe->bindIssued, probe->installIssued);
  }
  void checkNoPublication(const AdvanceEcFilePwriteReq &accepted, bool bound) {
    auto query = request<QueryEcFilePwriteReq>();
    query.object = accepted.object;
    query.session = accepted.session;
    query.operation = accepted.operation;
    query.child = accepted.child;
    auto observed = blockingWait(metaClient_->queryEcFilePwrite(query));
    ASSERT_OK(observed);
    ASSERT_TRUE(observed->progress.parent && observed->progress.child);
    EXPECT_EQ(observed->progress.parent->confirmedPrefix, 0);
    EXPECT_EQ(observed->progress.child->state, EcFileChildState::Planned);
    auto output = observeFileOutput(accepted.object, accepted.operation, accepted.child, EcFileOutputOwner::Pwrite);
    ASSERT_OK(output);
    EXPECT_EQ(output->observation.state, bound ? EcFileOutputState::Bound : EcFileOutputState::Reserved);
    ASSERT_EQ(output->observation.allocations.has_value(), bound);
    if (!bound) return;
    for (const auto &a : *output->observation.allocations) {
      ASSERT_ERROR(observeStage(a, storage::EcStageOperation::Query), StorageCode::kChunkMetadataNotFound);
    }
    RecordProperty("absent_bound_stage_records", "12");
  }
  // Replay a genuinely signed, refused installation over the native TCP
  // service. Only the caller's deadline may be shortened, never the grant.
  template <class Steps>
  void withShortInstall(Steps steps) {
    AdvanceEcFilePwriteReq accepted;
    ASSERT_NO_FATAL_FAILURE(deniedInstall(Mode::Frozen, accepted));
    auto &probe = *controlFault_.rmwClock;
    storage::EcRmwInstallReq original;
    {
      std::lock_guard lock(probe.mutex);
      ASSERT_TRUE(probe.captured);
      original = *probe.captured;
    }
    net::Client::Config config;
    smallClient(config);
    auto rpc = std::make_shared<storage::client::EcRmwTransport>(config);
    ASSERT_OK(rpc->start());
    auto stopped = folly::makeGuard([&] { rpc->stopAndJoin(); });
    EcV2PhysicalEndpoint endpoint;
    endpoint.placement.node = original.grant.claims.worker.nodeId;
    const auto address = workerAddressFor(endpoint);
    auto install = [&](uint64_t budgetMs) {
      auto req = original;
      const uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
                               std::chrono::system_clock::now().time_since_epoch()).count();
      req.deadlineUnixMillis = std::min(req.deadlineUnixMillis, now + budgetMs);
      return blockingWait(rpc->install(address, std::move(req), control()));
    };
    auto query = [&] {
      storage::EcRmwActionReq action;
      action.planId = original.plan.input.planId;
      action.grant = original.grant;
      action.action = storage::EcRmwActionRequest::Query;
      return blockingWait(rpc->action(address, std::move(action), control()));
    };
    steps(accepted, probe, install, query);
  }
  void deniedInstall(Mode mode, AdvanceEcFilePwriteReq &accepted) {
    auto opened = openFile();
    ASSERT_OK(opened);
    modes(mode, Mode::Normal);
    ASSERT_NO_FATAL_FAILURE(acceptPatch(*opened, 0, bytes(257, 61), accepted));
    ASSERT_ERROR(blockingWait(metaClient_->advanceEcFilePwrite(accepted)), StatusCode::kAuthenticationFail);
    ASSERT_NO_FATAL_FAILURE(checkNoPublication(accepted, false));
  }
};

TEST_F(TestEcRmwGrantClock, ShortInstallObservesActualTickAndKeepsTheOriginalDeadline) {
  withShortInstall([&](const auto &accepted, auto &probe, auto install, auto query) {
    modes(Mode::Distant, Mode::Normal);
    ASSERT_ERROR(install(800), StatusCode::kAuthenticationFail);
    modes(Mode::Frozen, Mode::Normal);
    ASSERT_ERROR(install(250), StorageClientCode::kTimeout);
    ASSERT_ERROR(query(), StatusCode::kKVStoreNotFound);
    ASSERT_NO_FATAL_FAILURE(checkNoPublication(accepted, false));

    modes(Mode::CatchUp, Mode::Normal);
    {
      std::lock_guard lock(probe.mutex);
      probe.catchUpDelay = std::chrono::milliseconds(100);
    }
    const auto started = std::chrono::steady_clock::now();
    auto status = install(800);
    const auto installed = std::chrono::steady_clock::now();
    ASSERT_OK(status);
    constexpr auto receiving = static_cast<uint8_t>(storage::EcRmwLocalState::Receiving);
    ASSERT_EQ(status->state, receiving);
    ASSERT_EQ(status->receivedBlocks, 0);
    {
      std::lock_guard lock(probe.mutex);
      ASSERT_GE(probe.earlySamples, 2);
      ASSERT_GE(installed, probe.until);
      RecordProperty("short_install_early_clock_samples", std::to_string(probe.earlySamples));
      RecordProperty("short_install_elapsed_us",
                     std::to_string(std::chrono::duration_cast<std::chrono::microseconds>(installed - started).count()));
    }
    // The idle upload must lose its ticket on the original deadline, well
    // before the signed grant expires. Query never submits the job.
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (status->state == receiving && std::chrono::steady_clock::now() < until) {
      std::this_thread::sleep_for(std::chrono::milliseconds(25));
      status = query();
      ASSERT_OK(status);
    }
    ASSERT_EQ(status->state, static_cast<uint8_t>(storage::EcRmwLocalState::Complete));
    ASSERT_EQ(status->executionError, StorageClientCode::kTimeout);
    RecordProperty("short_install_timeout_observed_us", std::to_string(
        std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - started).count()));
    ASSERT_NO_FATAL_FAILURE(checkNoPublication(accepted, false));
    auto cleanup = accepted;
    cleanup.action = EcFileAdvanceAction::CleanupChild;
    cleanup.outputRevocation = Uuid::random();
    cleanup.sourceRevocation = Uuid::random();
    auto drained = blockingWait(metaClient_->advanceEcFilePwrite(cleanup));
    ASSERT_OK(drained);
    ASSERT_TRUE(drained->progress.outputDrained);
    ASSERT_ERROR(install(800), StatusCode::kTokenStale);
    ASSERT_NO_FATAL_FAILURE(counters(5, 0, 0, 0));
  });
}

TEST_F(TestEcRmwGrantClock, StopAndJoinDrainsFrozenShortInstallWithoutAdmission) {
  withShortInstall([&](const auto &, auto &probe, auto install, auto) {
    auto first = std::async(std::launch::async, [&] { return install(900); });
    bool waiting = false;
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (std::chrono::steady_clock::now() < until) {
      {
        std::lock_guard lock(probe.mutex);
        waiting = probe.installs == 2 && probe.earlySamples >= 2;
      }
      if (waiting || first.wait_for(std::chrono::milliseconds(2)) == std::future_status::ready) break;
    }
    ASSERT_TRUE(waiting);
    ASSERT_ERROR(install(900), StorageClientCode::kResourceBusy);
    ASSERT_OK(components_->storageOperator.stopAndJoin());
    storageInitialized_ = false;
    ASSERT_ERROR(first.get(), StorageClientCode::kTimeout);
    ASSERT_NO_FATAL_FAILURE(counters(3, 0, 0, 0));
  });
}

TEST_F(TestEcRmwGrantClock, ZeroThenDataActivateAtInstallAndAtOutputBind) {
  auto opened = openFile();
  ASSERT_OK(opened);
  modes(Mode::CatchUp, Mode::CatchUp);
  AdvanceEcFilePwriteReq zero, data;
  auto logical = bytes(8199, 123);
  const auto patch = bytes(257, 137);
  ASSERT_NO_FATAL_FAILURE(writePatch(*opened, 0, logical, false, zero));
  ASSERT_NO_FATAL_FAILURE(writePatch(*opened, 17, patch, false, data));
  ASSERT_NO_FATAL_FAILURE(counters(2, 1, 2, 24));
  logical.replace(17, patch.size(), patch);
  auto expected = storage::EcCodec::encode(logical, kShardBytes);
  ASSERT_OK(expected);
  auto output = observeFileOutput(data.object, data.operation, data.child, EcFileOutputOwner::Pwrite);
  ASSERT_OK(output);
  ASSERT_TRUE(output->observation.allocations);
  for (const auto &a : *output->observation.allocations) {
    auto block = observeStage(a, storage::EcStageOperation::ReadBlock);
    ASSERT_OK(block);
    ASSERT_EQ(block->data, (*expected)[a.fragment.identity.shard]);
  }
}

TEST_F(TestEcRmwGrantClock, FrozenBindingLeavesBoundRecordTwelveAbsentStagesAndZeroPrefix) {
  auto opened = openFile();
  ASSERT_OK(opened);
  modes(Mode::Normal, Mode::Frozen);
  AdvanceEcFilePwriteReq accepted;
  ASSERT_NO_FATAL_FAILURE(writePatch(*opened, 0, bytes(257, 61), false, accepted, false, false,
                                    StatusCode::kAuthenticationFail));
  ASSERT_NO_FATAL_FAILURE(checkNoPublication(accepted, true));
  ASSERT_NO_FATAL_FAILURE(counters(1, 0, 1, 0));
}

TEST_F(TestEcRmwGrantClock, InstallRefusesFrozenDistantInvalidAndShortBudgetAndRechecksDurableRevocation) {
  AdvanceEcFilePwriteReq accepted;
  ASSERT_NO_FATAL_FAILURE(deniedInstall(Mode::Frozen, accepted));
  auto &probe = *controlFault_.rmwClock;
  storage::EcRmwInstallReq original;
  {
    std::lock_guard lock(probe.mutex);
    ASSERT_TRUE(probe.captured);
    original = *probe.captured;
  }
  net::Client::Config config;
  smallClient(config);
  auto rpc = std::make_shared<storage::client::EcRmwTransport>(config);
  ASSERT_OK(rpc->start());
  auto stopped = folly::makeGuard([&] { rpc->stopAndJoin(); });
  EcV2PhysicalEndpoint endpoint;
  endpoint.placement.node = original.grant.claims.worker.nodeId;
  const auto address = workerAddressFor(endpoint);
  auto install = [&](storage::EcRmwInstallReq req) { return blockingWait(rpc->install(address, std::move(req), control())); };
  modes(Mode::Distant, Mode::Normal);
  ASSERT_ERROR(install(original), StatusCode::kAuthenticationFail);
  modes(Mode::Frozen, Mode::Normal);
  auto invalid = original;
  invalid.grant.claims.grantId = Uuid::random();
  ASSERT_ERROR(install(std::move(invalid)), StatusCode::kAuthenticationFail);
  auto shortDeadline = original;
  const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::system_clock::now().time_since_epoch()).count();
  shortDeadline.deadlineUnixMillis = ms + 350;
  ASSERT_ERROR(install(std::move(shortDeadline)), StorageClientCode::kTimeout);
  auto pair = blockingWait(folly::coro::collectAll(rpc->install(address, original, control()),
                                                   rpc->install(address, original, control())));
  auto &[a, b] = pair;
  ASSERT_FALSE(a);
  ASSERT_FALSE(b);
  const std::set<status_code_t> pairErrors{a.error().code(), b.error().code()};
  EXPECT_EQ(pairErrors, (std::set<status_code_t>{StatusCode::kAuthenticationFail, StorageClientCode::kResourceBusy}));
  ASSERT_NO_FATAL_FAILURE(checkNoPublication(accepted, false));

  modes(Mode::Normal, Mode::Normal);
  auto cleanup = accepted;
  cleanup.action = EcFileAdvanceAction::CleanupChild;
  cleanup.outputRevocation = Uuid::random();
  cleanup.sourceRevocation = Uuid::random();
  auto drained = blockingWait(metaClient_->advanceEcFilePwrite(cleanup));
  ASSERT_OK(drained);
  ASSERT_TRUE(drained->progress.outputDrained);
  modes(Mode::CatchUp, Mode::Normal);
  ASSERT_ERROR(install(original), StatusCode::kTokenStale);
  ASSERT_NO_FATAL_FAILURE(counters(7, 0, 0, 0));
}

TEST_F(TestEcRmwGrantClock, ConcurrentCleanupDuringOutputActivationStopsAllCandidateWrites) {
  auto opened = openFile();
  ASSERT_OK(opened);
  modes(Mode::Normal, Mode::CatchUp);
  auto &probe = *controlFault_.rmwClock;
  {
    std::lock_guard lock(probe.mutex);
    // Keep the worker one tick behind until 1 s. Scope control catches
    // up at 700 ms, so the original revoke window no longer depends on
    // the worker sleeping for a full second without resampling.
    probe.dataDelay = std::chrono::milliseconds(1000);
  }
  const auto payload = bytes(257, 61);
  AdvanceEcFilePwriteReq accepted;
  ASSERT_NO_FATAL_FAILURE(acceptPatch(*opened, 0, payload, accepted));
  auto cleanup = accepted;
  cleanup.action = EcFileAdvanceAction::CleanupChild;
  cleanup.outputRevocation = Uuid::random();
  cleanup.sourceRevocation = Uuid::random();
  auto running = std::async(std::launch::async, [&] {
    runAcceptedPatch(payload, false, accepted, false, false, StatusCode::kTokenStale);
    return std::chrono::steady_clock::now();
  });
  bool bound = false;
  const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(10);
  while (std::chrono::steady_clock::now() < until) {
    {
      std::lock_guard lock(probe.mutex);
      // The real revoke RPC has its own signed control grant. Send it only
      // after that grant can be admitted, while the RMW timer is pending.
      bound = probe.binds == 1 && std::chrono::steady_clock::now() >= probe.until;
    }
    if (bound) break;
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
  }
  ASSERT_TRUE(bound);
  ASSERT_ERROR(blockingWait(metaClient_->advanceEcFilePwrite(cleanup)), StorageClientCode::kResourceBusy);
  const auto workerFinished = running.get();
  auto drained = blockingWait(metaClient_->advanceEcFilePwrite(cleanup));
  ASSERT_OK(drained);
  ASSERT_TRUE(drained->progress.outputDrained);
  ASSERT_EQ(drained->progress.parent->confirmedPrefix, 0);
  ASSERT_EQ(drained->progress.child->state, EcFileChildState::Fenced);
  {
    std::lock_guard lock(probe.mutex);
    ASSERT_TRUE(probe.workerRevoke);
    ASSERT_EQ(probe.pendingRevoke, cleanup.outputRevocation);
    ASSERT_EQ(probe.drainedRevoke, cleanup.outputRevocation);
    ASSERT_GT(probe.pendingInflight, 0);
    RecordProperty("pending_durable_inflight", std::to_string(probe.pendingInflight));
    const auto elapsed = [&](const auto t) {
      return std::chrono::duration_cast<std::chrono::milliseconds>(t - probe.boundAt).count();
    };
    ASSERT_GE(elapsed(*probe.workerRevoke), 700);
    ASSERT_LT(elapsed(*probe.workerRevoke), 1000);
    ASSERT_GE(elapsed(workerFinished), 1000);
    ASSERT_GT(probe.lateDataSamples, 0);
    RecordProperty("delayed_data_clock_samples", std::to_string(probe.lateDataSamples));
    ASSERT_FALSE(probe.firstBegin);
    RecordProperty("worker_revoke_ms_after_real_bind", std::to_string(elapsed(*probe.workerRevoke)));
    RecordProperty("worker_finish_ms_after_real_bind", std::to_string(elapsed(workerFinished)));
  }
  ASSERT_NO_FATAL_FAILURE(counters(1, 0, 1, 0));
}

TEST_F(TestEcRmwGrantClock, StopAndJoinTracksInstallerBeforeItsJobLease) {
  AdvanceEcFilePwriteReq accepted;
  ASSERT_NO_FATAL_FAILURE(deniedInstall(Mode::Frozen, accepted));
  auto &probe = *controlFault_.rmwClock;
  storage::EcRmwInstallReq original;
  {
    std::lock_guard lock(probe.mutex);
    ASSERT_TRUE(probe.captured);
    original = *probe.captured;
  }
  modes(Mode::CatchUp, Mode::Normal);
  net::Client::Config config;
  smallClient(config);
  auto rpc = std::make_shared<storage::client::EcRmwTransport>(config);
  ASSERT_OK(rpc->start());
  auto stopped = folly::makeGuard([&] { rpc->stopAndJoin(); });
  EcV2PhysicalEndpoint endpoint;
  endpoint.placement.node = original.grant.claims.worker.nodeId;
  const auto address = workerAddressFor(endpoint);
  auto install = [&] { return blockingWait(rpc->install(address, original, control())); };
  auto first = std::async(std::launch::async, install);
  bool entered = false;
  const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(5);
  while (std::chrono::steady_clock::now() < until) {
    {
      std::lock_guard lock(probe.mutex);
      entered = probe.installs == 2;
    }
    if (entered) break;
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
  }
  ASSERT_TRUE(entered);
  // This genuine contender's rejection witnesses that an installer owns the
  // bounded wait slot before asking the real StorageOperator to stop.
  ASSERT_ERROR(install(), StorageClientCode::kResourceBusy);
  ASSERT_OK(components_->storageOperator.stopAndJoin());
  storageInitialized_ = false;
  ASSERT_ERROR(first.get(), StorageClientCode::kResourceBusy);
  ASSERT_NO_FATAL_FAILURE(counters(3, 0, 0, 0));
}

class TestEcRmwShortBinding : public TestEcRmwGrantClock {
 protected:
  void exercise(Mode mode) {
    using Probe = detail::EcRmwClockFault;
    using Clock = std::chrono::steady_clock;
    using namespace std::chrono_literals;
    const bool frozen = mode == Mode::Frozen;
    const auto payload = bytes(257, 61);
    auto opened = openFile();
    ASSERT_OK(opened);
    modes(Mode::Normal, mode);
    AdvanceEcFilePwriteReq accepted;
    ASSERT_NO_FATAL_FAILURE(acceptPatch(*opened, 0, payload, accepted));
    auto planned = blockingWait(metaClient_->advanceEcFilePwrite(accepted));
    ASSERT_OK(planned);
    ASSERT_TRUE(planned->progress.worker);
    const auto access = *planned->progress.worker;
    ASSERT_EQ(access.grant.claims.rights & uint16_t(storage::EcRmwRight::Install), 0);
    auto &probe = *controlFault_.rmwClock;
    storage::EcRmwInstallReq replay;
    {
      std::lock_guard lock(probe.mutex);
      ASSERT_TRUE(probe.captured);
      replay = *probe.captured;
      probe.catchUpDelay = 100ms;
    }
    ASSERT_EQ(replay.plan.input.planId, accepted.intent.plan);
    ASSERT_EQ(replay.grant.claims.planDigest, access.planDigest);
    net::Client::Config config;
    smallClient(config);
    auto rpc = std::make_shared<storage::client::EcRmwTransport>(config);
    ASSERT_OK(rpc->start());
    auto stopped = folly::makeGuard([&] { rpc->stopAndJoin(); });
    const auto address = workerAddressFor(access.worker);

    // Separate the two issuance seconds before starting the short budget.
    // The first installation is Receiving and has not accepted any bytes.
    const auto next = Clock::now() + 3s;
    while (Probe::wall() <= replay.grant.claims.issuedAtSeconds) {
      ASSERT_LT(Clock::now(), next);
      std::this_thread::sleep_for(5ms);
    }
    constexpr uint64_t budgetMs = 950;
    const auto start = Clock::now();
    const auto deadline = Probe::wallMillis() + budgetMs;
    ASSERT_GT(replay.deadlineUnixMillis, deadline);
    replay.deadlineUnixMillis = deadline;
    auto installed = blockingWait(rpc->install(address, replay, control()));
    ASSERT_OK(installed);
    ASSERT_EQ(installed->state, static_cast<uint8_t>(storage::EcRmwLocalState::Receiving));
    ASSERT_EQ(installed->receivedBlocks, 0);

    // Use only the public worker grant for upload, submission and observation.
    storage::EcRmwPutReq put;
    put.planId = accepted.intent.plan;
    put.grant = access.grant;
    put.blockIndex = 0;
    put.payload.data = payload;
    auto upload = blockingWait(rpc->put(address, std::move(put), control()));
    ASSERT_OK(upload);
    ASSERT_EQ(upload->receivedBlocks, 1);
    storage::EcRmwActionReq action;
    action.planId = accepted.intent.plan;
    action.grant = access.grant;
    action.action = storage::EcRmwActionRequest::Submit;
    auto status = blockingWait(rpc->action(address, action, control()));
    ASSERT_OK(status);

    // No Query while collecting the first observations of the slow clock.
    // An observer would itself sample the clock to validate its grant.
    const auto limit = start + 5s;
    for (;;) {
      {
        std::lock_guard lock(probe.mutex);
        if (probe.binds && probe.earlySamples >= 3) {
          ASSERT_EQ(probe.binds, 1);
          ASSERT_GT(probe.bindIssued, probe.installIssued);
          ASSERT_TRUE(probe.captured);
          ASSERT_EQ(probe.captured->deadlineUnixMillis, deadline);
          ASSERT_GT(deadline, probe.installArrivalMillis);
          ASSERT_LE(deadline - probe.installArrivalMillis, budgetMs);
          ASSERT_GE(probe.boundAt, start);
          ASSERT_LT(probe.boundAt, start + std::chrono::milliseconds(budgetMs));
          if (Clock::now() < probe.until) {
            ASSERT_EQ(probe.begins, 0);
          }
          RecordProperty("bind_install_deadline_ms", std::to_string(deadline));
          RecordProperty("bind_install_arrival_ms", std::to_string(probe.installArrivalMillis));
          RecordProperty("bind_install_issued_s", std::to_string(probe.installIssued));
          RecordProperty("bind_output_issued_s", std::to_string(probe.bindIssued));
          RecordProperty("bind_before_query_samples", std::to_string(probe.earlySamples));
          RecordProperty("bind_from_install_us", std::to_string(
              std::chrono::duration_cast<std::chrono::microseconds>(probe.boundAt - start).count()));
          break;
        }
      }
      ASSERT_LT(Clock::now(), limit);
      std::this_thread::sleep_for(5ms);
    }
    action.action = storage::EcRmwActionRequest::Query;
    while (status->state != static_cast<uint8_t>(storage::EcRmwLocalState::Complete)) {
      ASSERT_LT(Clock::now(), limit);
      std::this_thread::sleep_for(5ms);
      status = blockingWait(rpc->action(address, action, control()));
      ASSERT_OK(status);
    }
    const auto completed = Clock::now();
    RecordProperty("bind_observed_finish_us", std::to_string(
        std::chrono::duration_cast<std::chrono::microseconds>(completed - start).count()));
    RecordProperty("bind_execution_error", std::to_string(status->executionError));
    ASSERT_NO_FATAL_FAILURE(counters(2, 0, 1, frozen ? 0 : 12));
    ASSERT_EQ(status->executionError, frozen ? StorageClientCode::kTimeout : StatusCode::kOK);
    if (frozen) {
      // The wire time is rounded to whole milliseconds. An immediate
      // refusal just after a successful binding must not pass this check.
      ASSERT_GE(completed - start + 1ms, std::chrono::milliseconds(budgetMs));
      ASSERT_NO_FATAL_FAILURE(checkNoPublication(accepted, true));
    } else {
      {
        std::lock_guard lock(probe.mutex);
        ASSERT_TRUE(probe.firstBegin);
        ASSERT_GE(*probe.firstBegin, probe.until);
        ASSERT_LT(*probe.firstBegin, start + std::chrono::milliseconds(budgetMs));
        ASSERT_GE(completed, *probe.firstBegin);
        RecordProperty("bind_first_begin_us", std::to_string(
            std::chrono::duration_cast<std::chrono::microseconds>(*probe.firstBegin - probe.boundAt).count()));
      }
      accepted.action = EcFileAdvanceAction::Publish;
      auto published = blockingWait(metaClient_->advanceEcFilePwrite(accepted));
      ASSERT_OK(published);
      ASSERT_TRUE(published->progress.parent && published->progress.child);
      ASSERT_EQ(published->progress.parent->confirmedPrefix, payload.size());
      ASSERT_EQ(published->progress.child->state, EcFileChildState::Published);
      auto output = observeFileOutput(accepted.object, accepted.operation, accepted.child, EcFileOutputOwner::Pwrite);
      ASSERT_OK(output);
      ASSERT_EQ(output->observation.state, EcFileOutputState::Published);
      ASSERT_TRUE(output->observation.allocations);
      auto expected = storage::EcCodec::encode(payload, kShardBytes);
      ASSERT_OK(expected);
      uint16_t mask = 0;
      for (const auto &a : *output->observation.allocations) {
        const auto index = a.fragment.identity.shard;
        ASSERT_LT(index, expected->size());
        auto block = observeStage(a, storage::EcStageOperation::ReadBlock);
        ASSERT_OK(block);
        ASSERT_EQ(block->data, (*expected)[index]);
        mask |= uint16_t{1} << index;
      }
      ASSERT_EQ(mask, 0xfff);
      RecordProperty("bind_verified_shards", "12");
    }

    // Let the independent cleanup control grants use the real Storage clock.
    modes(Mode::Normal, Mode::Normal);
    accepted.action = EcFileAdvanceAction::CleanupChild;
    accepted.outputRevocation = Uuid::random();
    accepted.sourceRevocation = Uuid::random();
    auto cleaned = blockingWait(metaClient_->advanceEcFilePwrite(accepted));
    ASSERT_OK(cleaned);
    ASSERT_TRUE(cleaned->progress.outputDrained && cleaned->progress.sourceReleased);
    ASSERT_TRUE(cleaned->progress.parent && cleaned->progress.child);
    ASSERT_EQ(cleaned->progress.parent->confirmedPrefix, frozen ? 0 : payload.size());
    ASSERT_EQ(cleaned->progress.child->state, frozen ? EcFileChildState::Fenced : EcFileChildState::Published);
  }
};

TEST_F(TestEcRmwShortBinding, OutputGrantActivatesWithinTheRemainingInstallBudget) {
  ASSERT_NO_FATAL_FAILURE(exercise(Mode::CatchUp));
}

TEST_F(TestEcRmwShortBinding, FrozenOutputGrantExhaustsBudgetBeforeAnyBegin) {
  ASSERT_NO_FATAL_FAILURE(exercise(Mode::Frozen));
}
