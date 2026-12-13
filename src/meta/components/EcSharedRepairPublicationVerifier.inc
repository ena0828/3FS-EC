// The W1 and shared verifiers use the same per-instance memory admission.
class EcSharedRepairPublicationVerifier {
  using State = EcRmwPublicationVerifier::State;
  using Tx = EcFileTreeTxnBudget;

  template <typename T, typename Fn>
  static CoTryTask<T> transaction(State &s, Fn fn, bool *probeSourceAccounts = nullptr) {
    for (;;) {
      const bool probe = probeSourceAccounts && *probeSourceAccounts;
      auto raw = s.db->createReadWriteTransaction();
      if (!raw) co_return makeError(StatusCode::kKVStoreNotFound);
      Tx tx(*raw, Tx::Profile::Repair, probe ? Tx::SourceAccountReads::BoundedSpan : Tx::SourceAccountReads::Points);
      auto result = co_await fn(tx);
      if (!result && probe && tx.exceededBudget()) {
        // Old allocations can fill the span. Retry the same signed receipt
        // with point reads in a fresh transaction before sending another revoke.
        *probeSourceAccounts = false;
        continue;
      }
      CO_RETURN_ON_ERROR(result);
      CO_RETURN_ON_ERROR(co_await tx.commit());
      co_return std::move(*result);
    }
  }

  static CoTryTask<Void> verifyReplacementData(State &s, const EcSharedRepairVerificationAccess &issued,
                                                const Control &control, bool &irreversible) {
    const auto &o = issued.observed;
    const auto &child = o.repair.child;
    const auto targets = o.plan->targets();
    if (targets.empty() || targets.size() > 2 || issued.reads.size() != targets.size() ||
        issued.seals.size() != targets.size() || child.targetGeneration != child.source.generation ||
        child.targetLogicalLength != child.source.logicalLength || child.source.contentSha256 == storage::EcSha256{})
      co_return makeError(StatusCode::kDataCorruption);
    uint16_t replaced = 0;
    for (auto index : targets) replaced |= uint16_t{1} << index;
    if (replaced != o.layout.replacementMask) co_return makeError(StatusCode::kDataCorruption);
    for (size_t i = 0; i < o.sources.size(); ++i) {
      const auto &old = o.sources[i];
      const auto &out = o.layout.allocations[i];
      // A repair preserves the published codeword, including zero padding.
      // The integrity domain binds object, generation, stripe and shard;
      // allocation identity and endpoint may change only for a replacement.
      if (old.object != out.object || old.fragment.identity.shard != i ||
          out.fragment != o.manifest.fragments[i] || old.fragment.integrity != out.fragment.integrity)
        co_return makeError(StatusCode::kDataCorruption);
      if (!(replaced & (uint16_t{1} << i))) {
        if (old != out) co_return makeError(StatusCode::kDataCorruption);
      } else {
        auto expected = old.fragment.identity;
        expected.allocation = out.fragment.identity.allocation;
        if (!ec_tree_detail::same(expected, out.fragment.identity) ||
            expected.allocation == old.fragment.identity.allocation || out.fragment.operation != child.intent.child)
          co_return makeError(StatusCode::kDataCorruption);
      }
    }
    const auto blocks = o.plan->blockCount();
    if (!blocks || blocks > storage::kEcIntegrityMaxBlocks) co_return makeError(StatusCode::kDataCorruption);
    for (auto target : targets) {
      const auto &a = o.layout.allocations[target];
      CO_RETURN_ON_ERROR(storage::validateEcReadbackDescriptorV2(a.fragment.identity, a.fragment.integrity));
      if (a.fragment.integrity.blockCount != blocks) co_return makeError(StatusCode::kDataCorruption);
    }

    auto readBlock = [&](size_t n, uint32_t block) -> CoTryTask<Void> {
      CO_RETURN_ON_ERROR(ready(control));
      const auto &a = o.layout.allocations[targets[n]];
      auto route = s.config.route(a.endpoint());
      CO_RETURN_ON_ERROR(route);
      storage::EcReadBlockV2Req req;
      req.request = access(a, *route);
      req.grant = issued.reads[n];
      req.blockIndex = block;
      auto read = co_await s.storage->readEcBlockV2Controlled(req, control);
      CO_RETURN_ON_ERROR(read);
      CO_RETURN_ON_ERROR(storage::validateEcReadBlockV2(*read, req));
      co_return Void{};
    };
    // For payload readback only, batch two adjacent block indices on both
    // targets of a long repair. Shorter payload reads keep target-major order.
    constexpr uint32_t minPairedBlocks = 8;
    const bool pair = targets.size() == 2 && o.plan->input().maxBlocksInFlight >= 2;
    if (s.config.sharedRepairLocalReadback) {
      // Only unchanged codewords have authoritative per-block expectations
      // before readback. A new write still requires full RS verification.
      auto measure = [&](size_t n) -> CoTryTask<Void> {
        CO_RETURN_ON_ERROR(ready(control));
        const auto &a = o.layout.allocations[targets[n]];
        auto route = s.config.route(a.endpoint());
        CO_RETURN_ON_ERROR(route);
        storage::EcReadbackV2Req req{access(a, *route), issued.reads[n]};
        auto measured = co_await s.storage->readbackEcReplacementV2Controlled(req, control);
        CO_RETURN_ON_ERROR(measured);
        co_return storage::validateEcReadbackV2(*measured, req);
      };
      if (pair) {
        CO_RETURN_ON_ERROR(co_await forEachPublicationItem(targets.size(), measure));
      } else {
        for (size_t n = 0; n < targets.size(); ++n) CO_RETURN_ON_ERROR(co_await measure(n));
      }
    } else if (pair && blocks >= minPairedBlocks) {
      auto paired = [&](size_t i) { return readBlock(i % 2, static_cast<uint32_t>(i / 2)); };
      CO_RETURN_ON_ERROR(co_await forEachPublicationItem(targets.size() * blocks, paired));
    } else {
      for (size_t n = 0; n < targets.size(); ++n)
        for (uint32_t block = 0; block < blocks; ++block)
          CO_RETURN_ON_ERROR(co_await readBlock(n, block));
    }

    // Only a fully verified replacement set may reach the first seal.
    for (size_t n = 0; n < targets.size(); ++n) {
      CO_RETURN_ON_ERROR(ready(control));
      const auto &a = o.layout.allocations[targets[n]];
      auto route = s.config.route(a.endpoint());
      CO_RETURN_ON_ERROR(route);
      storage::EcSealStageV2Req req;
      req.request = access(a, *route);
      req.grant = issued.seals[n];
      irreversible = true;
      auto sealed = co_await s.storage->sealEcStageV2Controlled(req, control);
      CO_RETURN_ON_ERROR(sealed);
      CO_RETURN_ON_ERROR(storage::validateEcReceiptV2(*sealed, req.request, req.grant.claims));
    }
    co_return Void{};
  }

 public:
  static CoTryTask<Void> run(std::shared_ptr<State> s, EcObjectRef object, EcOwner owner, Uuid child, Control control) {
    CO_RETURN_ON_ERROR(ready(control));
    const auto slot = s->acquire(object.inode);
    if (!slot) co_return makeError(StorageClientCode::kResourceBusy);
    auto release = folly::makeGuard([&] { s->release(*slot); });
    bool irreversible = false;
    try {
      auto current = co_await transaction<EcSharedRepairObservation>(*s, [&](Tx &tx) {
        return EcSharedRepairCatalog::get(tx, owner, object, child);
      });
      CO_RETURN_ON_ERROR(current);
      if (current->state == EcSharedRepairState::Issued) {
        auto issued = co_await s->issuer->issueSharedRepairVerification(object, owner, child);
        CO_RETURN_ON_ERROR(issued);
        CO_RETURN_ON_ERROR(co_await verifyReplacementData(*s, *issued, control, irreversible));
        CO_RETURN_ON_ERROR(ready(control));
        const auto revocation = Uuid::random();
        auto closing = co_await transaction<EcV2DrainRecord>(*s, [&](Tx &tx) {
          return EcSharedRepairCatalog::startPublishClosing(tx, owner, object, child, issued->observed.manifest,
              issued->observed.repair.child.source.contentSha256, s->config.authority, revocation);
        });
        CO_RETURN_ON_ERROR(closing);
        current->drain = std::move(*closing);
        current->state = EcSharedRepairState::Closing;
      }
      if (!current->drain || !current->drain->verifiedManifest ||
          current->repair.state == EcFileRepairState::Aborted) co_return makeError(StatusCode::kTokenStale);
      irreversible = true;
      if (current->state == EcSharedRepairState::Closing) {
        const auto &drain = *current->drain;
        bool probeSourceAccounts = true;
        EcDrainRound round;
        for (size_t n = 0; n < drain.identity.endpoints.count; ++n) {
          if (drain.observations[n]) continue;
          CO_RETURN_ON_ERROR(ready(control));
          auto observation = co_await round.revoke(*s->storage, drain, n, *s->controlKey, s->config.now, control);
          CO_RETURN_ON_ERROR(observation);
          if (observation->ack.claims.state != storage::EcScopeControlState::Drained)
            co_return makeError(StorageClientCode::kResourceBusy);
          auto saved = co_await transaction<EcV2DrainRecord>(*s, [&](Tx &tx) {
            return EcSharedRepairCatalog::recordAck(
                tx, owner, object, child, n, *s->controlKey, observation->request, observation->ack);
          }, &probeSourceAccounts);
          CO_RETURN_ON_ERROR(saved);
        }
        auto finished = co_await transaction<EcSharedRepairObservation>(*s, [&](Tx &tx) {
          return EcSharedRepairCatalog::finishDrain(tx, owner, object, child, *s->controlKey);
        });
        CO_RETURN_ON_ERROR(finished);
      }
      CO_RETURN_ON_ERROR(ready(control));
      auto installed = co_await transaction<EcFileRepairRecord>(*s, [&](Tx &tx) {
        return EcFileRepairCatalog::publishShared(tx, owner, object, child, *s->controlKey);
      });
      CO_RETURN_ON_ERROR(installed);
      co_return Void{};
    } catch (const std::bad_alloc &) {
      co_return makeError(irreversible ? StorageCode::kEcSealOutcomeUnknown : StatusCode::kNotEnoughMemory);
    } catch (...) {
      co_return makeError(irreversible ? StorageCode::kEcSealOutcomeUnknown : StatusCode::kIOError);
    }
  }
};

CoTryTask<Void> EcRmwPublicationVerifier::publishSharedRepair(EcObjectRef object, EcOwner owner, Uuid child,
                                                             Control control) const {
  return EcSharedRepairPublicationVerifier::run(state_, object, owner, child, std::move(control));
}
