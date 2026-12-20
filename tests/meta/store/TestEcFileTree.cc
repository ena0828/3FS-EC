#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <limits>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <span>
#include <set>
#include <sys/stat.h>
#include <type_traits>
#include <utility>
#include <vector>

#include "common/kv/mem/MemKVEngine.h"
#include "client/storage/StorageClientInMem.h"
#include "common/kv/mem/MemTransaction.h"
#include "fbs/meta/EcRequestDigest.h"
#include "fbs/meta/EcV2Grants.h"
#include "fdb/FDBKVEngine.h"
#include "meta/components/EcRmwPlanIssuer.h"
#include "meta/store/EcExactGcCatalog.h"
#include "meta/store/EcTargetRetirementCatalog.h"
#include "meta/store/EcTerminalEvidence.h"
#include "meta/store/EcV2LifecycleUtils.h"
#include "storage/ec_scope/EcTargetRetirementExecutor.h"
#include "meta/store/EcFileExecutionCatalog.h"
#include "meta/store/EcFileRepairCatalog.h"
#include "meta/store/EcFileTreeCatalog.h"
#include "meta/store/EcFileTreeGcGuard.h"
#include "meta/store/EcFileTreeReadCatalog.h"
#include "meta/store/EcGcCompletionCatalog.h"
#include "meta/store/EcSharedRepairCatalog.h"
#include "meta/store/EcTreeGcCatalog.h"
#include "meta/store/EcTreeSourcePinCatalog.h"
#include "meta/store/detail/EcSourceEvidenceTxn.h"
#include "meta/store/EcV2BindingCatalog.h"
#include "meta/store/Inode.h"
#include "meta/store/detail/EcFileTreeKeys.h"
#include "meta/store/detail/EcManifestReferences.h"
#include "meta/store/detail/EcTreeSourceAck.h"
#include "storage/ec_codec/EcCodec.h"
#include "storage/ec_scope/EcScopeControlExecutor.h"
#include "storage/store/StorageTargets.h"
#include "tests/GtestHelpers.h"
#include "tests/FakeMgmtdClient.h"
#include "tests/storage/EcRmwTestAccess.h"
#include "tests/fdb/SetupFDB.h"

namespace hf3fs::meta::server {
namespace detail {
struct EcTreeTestMetadata {
  EcObjectRef object;
  EcManifest manifest;
  EcV2AllocationBindings allocations;
  storage::EcSha256 contentSha256{};
};
// Metadata assembly only. This is intentionally not a production installer,
// seal, drain, publication certificate or claim. It never admits mode-2/3 data.
struct EcFileTreeTestAccess {
  static CoTryTask<EcTreeRoot> cut(EcTreeContext &context, const EcTreeCut &cut) {
    co_return co_await EcFileTreeCatalog::cut(context, cut);
  }
  static CoTryTask<EcTreeSlot> assemble(EcFileTreeTxnBudget &txn,
                                        const EcTreeBirth &birth,
                                        const EcTreeTestMetadata &installed,
                                        uint16_t inheritedMask = 0) {
    using namespace ec_tree_detail;
    auto context = co_await EcFileTreeCatalog::open(txn, birth.object);
    CO_RETURN_ON_ERROR(context);
    if (!same(context->birth(), birth) || installed.object != birth.object)
      co_return makeError(StatusCode::kInvalidArg);
    const auto &m = installed.manifest;
    const auto mk = manifestKey(kv::KeyPrefix::EcTreeManifest, birth.object, m.stripe, m.revision);
    auto old = co_await txn.get(mk);
    CO_RETURN_ON_ERROR(old);
    if (*old) co_return makeError(StatusCode::kTokenDuplicated);
    EcManifestRecord record;
    record.manifest = m;
    CO_RETURN_ON_ERROR(
        co_await store(txn, manifestKey(kv::KeyPrefix::EcManifest, birth.object, m.stripe, m.revision), record));
    for (const auto &binding : installed.allocations) {
      auto bindingKey = allocationKey(kv::KeyPrefix::EcV2Allocation, binding.fragment.identity);
      CO_RETURN_ON_ERROR(bindingKey);
      auto refKey = allocationKey(kv::KeyPrefix::EcFragmentRef, binding.fragment.identity);
      CO_RETURN_ON_ERROR(refKey);
      EcFragmentRefRecord ref;
      if (inheritedMask & (1u << binding.fragment.identity.shard)) {
        auto immutable = co_await require<EcV2AllocationBinding>(txn, *bindingKey);
        CO_RETURN_ON_ERROR(immutable);
        if (!same(*immutable, binding))
          co_return makeError(StatusCode::kTokenMismatch, "inherited allocation or origin changed");
        auto prior = co_await EcCatalog::getFragmentRef(txn, binding.fragment.identity);
        CO_RETURN_ON_ERROR(prior);
        ref = std::move(*prior);
        CO_RETURN_ON_ERROR(ec_manifest_ref::retainShared(ref, binding.fragment));
      } else {
        if (inheritedMask) {
          auto existing = co_await txn.get(*bindingKey);
          CO_RETURN_ON_ERROR(existing);
          if (*existing) co_return makeError(StatusCode::kTokenDuplicated);
        }
        CO_RETURN_ON_ERROR(co_await store(txn, *bindingKey, binding));
        ref.fragment = binding.fragment;
        ref.references = 1;
      }
      CO_RETURN_ON_ERROR(co_await store(txn, *refKey, ref));
    }
    auto compact = EcFileTreeCatalog::commitment(birth.object, m, installed.allocations, installed.contentSha256);
    CO_RETURN_ON_ERROR(compact);
    CO_RETURN_ON_ERROR(co_await store(txn, mk, *compact));
    EcTreeSlot slot;
    slot.kind = EcTreeSlotKind::Data;
    slot.stripe = m.stripe;
    slot.revision = m.revision;
    slot.generation = m.generation;
    slot.logicalLength = m.logicalLength;
    slot.contentSha256 = installed.contentSha256;
    // Exercise the actual metadata validator before the seam can return a leaf.
    auto checked = co_await EcFileTreeCatalog::installed(*context, slot);
    CO_RETURN_ON_ERROR(checked);
    co_return slot;
  }
  static CoTryTask<EcTreeEditResult> data(EcTreeContext &context, const EcTreeEdit &edit) {
    co_return co_await EcFileTreeCatalog::replace(context, edit);
  }
  // Structural tree-layer fixture only: detach a whole validated root so one
  // final dense leaf can release all sixteen outgoing holds in one transaction.
  // This creates no public truncate/unlink path or data publication evidence.
  static CoTryTask<Void> detachRoot(EcFileTreeTxnBudget &txn, const EcTreeBirth &birth) {
    using namespace ec_tree_detail;
    auto context = co_await EcFileTreeCatalog::open(txn, birth.object);
    CO_RETURN_ON_ERROR(context);
    auto root = co_await EcFileTreeCatalog::getRoot(*context);
    CO_RETURN_ON_ERROR(root);
    if (root->root.is_nil() || root->sequence == std::numeric_limits<uint64_t>::max())
      co_return makeError(StatusCode::kInvalidArg);
    auto refs = co_await require<EcTreeNodeRefs>(txn, idKey(kv::KeyPrefix::EcTreeNodeRefs, birth.object, root->root));
    CO_RETURN_ON_ERROR(refs);
    if (refs->state != EcTreeRefState::Live || refs->references != 1 || refs->level != 15 || refs->prefix)
      co_return makeError(StatusCode::kDataCorruption);
    refs->references = 0;
    refs->state = EcTreeRefState::Reclaimable;
    EcTreeReclaimWork work;
    work.object = birth.object;
    work.node = root->root;
    CO_RETURN_ON_ERROR(co_await store(txn, idKey(kv::KeyPrefix::EcTreeReclaim, birth.object, root->root), work));
    CO_RETURN_ON_ERROR(co_await store(txn, idKey(kv::KeyPrefix::EcTreeNodeRefs, birth.object, root->root), *refs));
    root->root = Uuid::zero();
    root->visibleLength = 0;
    ++root->sequence;
    auto object = co_await EcCatalog::getObject(txn, birth.object);
    CO_RETURN_ON_ERROR(object);
    object->length = 0;
    CO_RETURN_ON_ERROR(co_await store(txn, objectKey(kv::KeyPrefix::EcObject, birth.object), *object));
    co_return co_await store(txn, objectKey(kv::KeyPrefix::EcTreeRoot, birth.object), *root);
  }
};
}  // namespace detail

class TestEcProgressReads : public hf3fs::testing::SetupFDB {
 protected:
  using Budget = EcFileTreeTxnBudget;
  static void enable(Budget &tx) { tx.reuseProgressReads(); }
  static bool retaining(const Budget &tx) { return tx.progressReads_ != nullptr; }
  struct Points final : kv::MemTransaction {
    using kv::MemTransaction::MemTransaction;
    size_t gets = 0;
    size_t failAt = 0;
    CoTryTask<std::optional<String>> get(std::string_view key) override {
      if (++gets == failAt) co_return makeError(TransactionCode::kTooOld);
      co_return co_await kv::MemTransaction::get(key);
    }
  };
  kv::mem::MemKV db;
};

namespace {
using namespace ec_tree_detail;
using folly::coro::blockingWait;
using Tree = EcFileTreeCatalog;
using Tx = EcFileTreeTxnBudget;
static_assert(!std::is_default_constructible_v<EcTreeContext>);
static_assert(!std::is_constructible_v<EcTreeContext, Tx &, EcTreeBirth>);

class TestEcFileTree : public hf3fs::testing::SetupFDB {};

struct Fixture {
  std::unique_ptr<kv::IKVEngine> engine;
  EcTreeBirth birth;
  Tx::Usage lastUsage;
  Fixture() {
    birth.object = {InodeId(2301), Uuid::random()};
    birth.creator = {flat::Uid(103), Uuid::random()};
    birth.createRequest = Uuid::random();
    birth.shardBytes = 64;
    birth.allowColocated = true;
  }
  auto run(auto fn, Tx::Limits limits = {}) {
    auto inner = engine->createReadWriteTransaction();
    Tx txn(*inner, limits);
    auto result = blockingWait(fn(txn));
    lastUsage = txn.usage();
    if (result) {
      auto committed = blockingWait(txn.commit());
      if (!committed) return decltype(result)(makeError(std::move(committed.error())));
    }
    return result;
  }
  auto runProfile(auto fn, Tx::Profile profile = Tx::Profile::Gc) {
    auto inner = engine->createReadWriteTransaction();
    Tx txn(*inner, profile);
    auto result = blockingWait(fn(txn));
    lastUsage = txn.usage();
    if (result) {
      auto committed = blockingWait(txn.commit());
      if (!committed) return decltype(result)(makeError(std::move(committed.error())));
    }
    return result;
  }
  Result<Void> initialize(bool fdb = false) {
    if (fdb) {
      const auto *cluster = std::getenv("EC_CATALOG_TEST_CLUSTER");
      if (!cluster) return makeError(StatusCode::kInvalidConfig, "private FDB is required");
      kv::fdb::DB db(cluster, false);
      if (db.error()) return makeError(StatusCode::kInvalidConfig);
      engine = std::make_unique<kv::FDBKVEngine>(std::move(db));
    } else
      engine = std::make_unique<kv::MemKVEngine>();
    auto created = run([&](Tx &txn) { return Tree::createBirth(txn, birth); });
    RETURN_ON_ERROR(created);
    return Void{};
  }
  Result<EcTreeRoot> root() {
    return run([&](Tx &txn) -> CoTryTask<EcTreeRoot> {
      auto context = co_await Tree::open(txn, birth.object);
      CO_RETURN_ON_ERROR(context);
      co_return co_await Tree::getRoot(*context);
    });
  }
  EcTreeEdit edit(const EcTreeRoot &root, uint64_t stripe = 0) {
    EcTreeEdit value;
    value.object = birth.object;
    value.operation = Uuid::random();
    value.expectedRoot = root.root;
    value.expectedSequence = root.sequence;
    value.expectedEpoch = root.epoch;
    value.stripe = stripe;
    value.visibleLength = root.visibleLength;
    for (auto &id : value.nodeIds) id = Uuid::random();
    return value;
  }
  Result<EcTreeEditResult> apply(const EcTreeEdit &edit, bool testData = false, Tx::Limits limits = {}) {
    return run(
        [&](Tx &txn) -> CoTryTask<EcTreeEditResult> {
          auto context = co_await Tree::open(txn, birth.object);
          CO_RETURN_ON_ERROR(context);
          if (testData) co_return co_await detail::EcFileTreeTestAccess::data(*context, edit);
          co_return co_await Tree::replaceZero(*context, edit);
        },
        limits);
  }
  Result<EcTreeNodeRefs> reclaim(const Uuid &id) {
    return run([&](Tx &txn) -> CoTryTask<EcTreeNodeRefs> {
      auto context = co_await Tree::open(txn, birth.object);
      CO_RETURN_ON_ERROR(context);
      co_return co_await Tree::reclaimNode(*context, id);
    });
  }
  Result<detail::EcTreeTestMetadata> metadata(uint64_t stripe = 0) {
    const std::string logical(37, 'k');
    CHECK_RESULT(shards, storage::EcCodec::encode(logical, birth.shardBytes));
    std::array<std::string_view, 10> views;
    for (size_t i = 0; i < 10; ++i) views[i] = shards[i];
    CHECK_RESULT(sha, computeEcLogicalSha256(views, logical.size()));
    detail::EcTreeTestMetadata value;
    value.object = birth.object;
    value.contentSha256 = sha;
    auto &m = value.manifest;
    m.object = birth.object;
    m.stripe = stripe;
    m.revision = 1;
    m.generation = 1;
    m.logicalLength = logical.size();
    const auto operation = Uuid::random();
    for (size_t i = 0; i < 12; ++i) {
      auto &f = m.fragments[i];
      f.identity.object = birth.object.incarnation;
      f.identity.stripe = stripe;
      f.identity.generation = 1;
      f.identity.shard = i;
      f.identity.allocation = Uuid::random();
      f.operation = operation;
      f.placement = {storage::ChainId(100 + i), storage::TargetId(200 + i), flat::NodeId(9)};
      CHECK_RESULT(descriptor, storage::computeEcIntegrity(f.identity, shards[i]));
      f.integrity = descriptor;
      auto &b = value.allocations[i];
      b.object = birth.object;
      b.fragment = f;
      b.writer = birth.creator;
      b.engineUuid = Uuid::random();
      b.targetIncarnation = Uuid::random();
    }
    return value;
  }
};

TEST_F(TestEcFileTree, FirstManifestActivationRejectsChangedEvidenceAndLeavesNoPartialHolds) {
  for (int corruption = 0; corruption < 4; ++corruption) {
    SCOPED_TRACE(corruption);
    Fixture f;
    ASSERT_OK(f.initialize());
    auto metadata = f.metadata();
    ASSERT_OK(metadata);
    auto slot = f.run([&](Tx &t) { return detail::EcFileTreeTestAccess::assemble(t, f.birth, *metadata); });
    ASSERT_OK(slot);
    auto root = f.root();
    ASSERT_OK(root);
    const auto &identity = metadata->manifest.fragments[11].identity;
    ASSERT_OK(f.run([&](Tx &t) -> CoTryTask<Void> {
      if (corruption == 0) {
        const auto key = manifestKey(kv::KeyPrefix::EcManifest, f.birth.object, slot->stripe, slot->revision);
        auto record = co_await EcCatalog::getManifest(t, f.birth.object, slot->stripe, slot->revision);
        CO_RETURN_ON_ERROR(record);
        record->manifest.fragments[11].operation = Uuid::random();
        co_return co_await store(t, key, *record);
      }
      if (corruption == 1) {
        auto key = allocationKey(kv::KeyPrefix::EcV2Allocation, identity);
        CO_RETURN_ON_ERROR(key);
        auto binding = co_await require<EcV2AllocationBinding>(t, *key);
        CO_RETURN_ON_ERROR(binding);
        binding->engineUuid = Uuid::random();
        co_return co_await store(t, *key, *binding);
      }
      if (corruption == 2) {
        auto key = allocationKey(kv::KeyPrefix::EcFragmentRef, identity);
        CO_RETURN_ON_ERROR(key);
        auto ref = co_await EcCatalog::getFragmentRef(t, identity);
        CO_RETURN_ON_ERROR(ref);
        ref->references = 0;
        co_return co_await store(t, *key, *ref);
      }
      auto key = allocationKey(kv::KeyPrefix::EcGcClaim, identity);
      CO_RETURN_ON_ERROR(key);
      // The last allocation fails after earlier hold writes in this attempt.
      CO_RETURN_ON_ERROR(co_await t.set(*key, "TEST-ONLY-PERMANENT-CLAIM-FENCE"));
      co_return Void{};
    }));
    auto edit = f.edit(*root);
    edit.replacement = *slot;
    edit.visibleLength = slot->logicalLength;
    auto rejected = f.apply(edit, true);
    ASSERT_ERROR(rejected, corruption == 3 ? StatusCode::kTokenStale : StatusCode::kDataCorruption);
    auto after = f.root();
    ASSERT_OK(after);
    EXPECT_EQ(serde::serialize(*after), serde::serialize(*root));
    ASSERT_OK(f.run([&](Tx &t) -> CoTryTask<Void> {
      auto compact = co_await require<EcTreeManifestHolds>(
          t,
          manifestKey(kv::KeyPrefix::EcTreeManifest, f.birth.object, slot->stripe, slot->revision));
      CO_RETURN_ON_ERROR(compact);
      if (compact->treeHolds) co_return makeError(StatusCode::kDataCorruption, "failed activation persisted a hold");
      for (const auto &fragment : metadata->manifest.fragments) {
        auto key = allocationKey(kv::KeyPrefix::EcTreeAllocationHold, fragment.identity);
        CO_RETURN_ON_ERROR(key);
        auto hold = co_await t.get(*key);
        CO_RETURN_ON_ERROR(hold);
        if (*hold) co_return makeError(StatusCode::kDataCorruption, "failed activation persisted an allocation hold");
      }
      auto node = co_await t.get(idKey(kv::KeyPrefix::EcTreeNode, f.birth.object, edit.nodeIds[0]));
      CO_RETURN_ON_ERROR(node);
      if (*node) co_return makeError(StatusCode::kDataCorruption, "failed activation persisted a new leaf");
      co_return Void{};
    }));
  }
}

TEST(TestEcManifestReferences, RejectsResurrectionOverflowAndChangedOriginWithoutMutatingRecord) {
  Fixture f;
  auto metadata = f.metadata();
  ASSERT_OK(metadata);
  const auto original = metadata->manifest.fragments[0];
  EcFragmentRefRecord ref;
  ref.fragment = original;
  ref.references = 1;
  ASSERT_OK(ec_manifest_ref::retainShared(ref, original));
  EXPECT_EQ(ref.references, 2u);
  auto changed = original;
  changed.operation = Uuid::random();
  ASSERT_ERROR(ec_manifest_ref::retainShared(ref, changed), StatusCode::kTokenStale);
  ASSERT_ERROR(ec_manifest_ref::release(ref, changed), StatusCode::kDataCorruption);
  EXPECT_EQ(ref.references, 2u);
  ASSERT_OK(ec_manifest_ref::release(ref, original));
  ASSERT_OK(ec_manifest_ref::release(ref, original));
  EXPECT_TRUE(ref.gcCandidate);
  ASSERT_ERROR(ec_manifest_ref::retainShared(ref, original), StatusCode::kTokenStale);
  ASSERT_ERROR(ec_manifest_ref::release(ref, original), StatusCode::kDataCorruption);
  EXPECT_EQ(ref.references, 0u);
  ref.references = std::numeric_limits<uint64_t>::max();
  ref.gcCandidate = false;
  ASSERT_ERROR(ec_manifest_ref::retainShared(ref, original), StatusCode::kTokenStale);
  EXPECT_EQ(ref.references, std::numeric_limits<uint64_t>::max());
}

// Seed exact historical manifests through the test assembler. The reference,
// root, conflict, reclaim and retirement transitions use production catalog code.
// This fixture issues no Storage grants or GC deletion authorization.
TEST_F(TestEcFileTree, TwoRevisionsKeepSharedHealthyAllocationsUntilLastRetirement) {
  Fixture f;
  ASSERT_OK(f.initialize(std::getenv("EC_CATALOG_TEST_CLUSTER") != nullptr));
  auto first = f.metadata();
  auto second = f.metadata();
  ASSERT_OK(first);
  ASSERT_OK(second);
  second->manifest.revision = 2;
  constexpr uint16_t inherited = 0x3ff;  // two fresh parity allocations
  for (size_t i = 0; i < 10; ++i) {
    second->manifest.fragments[i] = first->manifest.fragments[i];
    second->allocations[i] = first->allocations[i];
  }
  auto install = [&](const detail::EcTreeTestMetadata &metadata, const EcTreeEdit &intent, uint16_t inheritedMask) {
    return f.runProfile([&](Tx &txn) -> CoTryTask<EcTreeEditResult> {
      auto slot = co_await detail::EcFileTreeTestAccess::assemble(txn, f.birth, metadata, inheritedMask);
      CO_RETURN_ON_ERROR(slot);
      auto edit = intent;
      edit.replacement = *slot;
      edit.visibleLength = metadata.manifest.logicalLength;
      auto context = co_await Tree::open(txn, f.birth.object);
      CO_RETURN_ON_ERROR(context);
      co_return co_await detail::EcFileTreeTestAccess::data(*context, edit);
    }, Tx::Profile::Repair);
  };
  auto reference = [&](const EcFragment &fragment) {
    return f.run([&](Tx &txn) { return EcCatalog::getFragmentRef(txn, fragment.identity); });
  };
  auto root = f.root();
  ASSERT_OK(root);
  auto oldEdit = f.edit(*root);
  ASSERT_OK(install(*first, oldEdit, 0));
  root = f.root();
  ASSERT_OK(root);
  auto newEdit = f.edit(*root);
  auto changedOrigin = *second;
  changedOrigin.allocations[9].engineUuid = Uuid::random();
  ASSERT_ERROR(install(changedOrigin, newEdit, inherited), StatusCode::kTokenMismatch);
  // Nine retains were staged before the wrong binding. None may survive.
  auto unchanged = reference(first->manifest.fragments[0]);
  ASSERT_OK(unchanged);
  EXPECT_EQ(unchanged->references, 1u);

  ASSERT_OK(install(*second, newEdit, inherited));
  auto firstShared = first->manifest.fragments[0];
  auto sharedRef = reference(firstShared);
  ASSERT_OK(sharedRef);
  EXPECT_EQ(sharedRef->references, 2u);
  EXPECT_EQ(sharedRef->fragment.operation, firstShared.operation);
  auto guard = [&] {
    return f.run([&](Tx &txn) {
      return EcFileTreeGcGuard::requireUnheld(txn, f.birth.object, firstShared.identity);
    });
  };
  ASSERT_ERROR(guard(), StatusCode::kTokenStale);

  EcRevisionRetirementReq req;
  req.object = f.birth.object;
  req.stripe = first->manifest.stripe;
  req.revision = first->manifest.revision;
  req.client.uuid = Uuid::random();
  req.uuid = Uuid::random();
  auto retire = [&] { return f.run([&](Tx &t) { return EcTreeGcCatalog::retire(t, req, false); }); };
  ASSERT_ERROR(retire(), StatusCode::kTokenStale);
  for (int i = 15; i >= 0; --i) ASSERT_OK(f.reclaim(oldEdit.nodeIds[i]));
  ASSERT_OK(retire());
  ASSERT_OK(retire());  // no second decrement after an unknown commit/retry
  ASSERT_ERROR(guard(), StatusCode::kTokenStale);
  for (size_t i = 0; i < 12; ++i) {
    auto ref = reference(first->manifest.fragments[i]);
    ASSERT_OK(ref);
    EXPECT_EQ(ref->references, i < 10 ? 1u : 0u);
    EXPECT_EQ(ref->gcCandidate, i >= 10);
    EXPECT_EQ(ref->fragment, first->manifest.fragments[i]);
  }
  req.revision = second->manifest.revision;
  req.uuid = Uuid::random();
  ASSERT_ERROR(retire(), StatusCode::kTokenStale);
  root = f.root();
  ASSERT_OK(root);
  ASSERT_OK(f.apply(f.edit(*root)));
  for (int i = 15; i >= 0; --i) ASSERT_OK(f.reclaim(newEdit.nodeIds[i]));
  ASSERT_OK(retire());
  ASSERT_OK(retire());
  ASSERT_OK(guard());
  for (const auto &fragment : second->manifest.fragments) {
    auto ref = reference(fragment);
    ASSERT_OK(ref);
    EXPECT_EQ(ref->references, 0u);
    EXPECT_TRUE(ref->gcCandidate);
    EXPECT_EQ(ref->fragment, fragment);
  }
}

TEST_F(TestEcFileTree, TreeRetirementRequiresZeroHoldsPinsAndCannotInventExecutionEvidence) {
  Fixture f;
  ASSERT_OK(f.initialize());
  auto metadata = f.metadata();
  ASSERT_OK(metadata);
  auto slot = f.run([&](Tx &t) { return detail::EcFileTreeTestAccess::assemble(t, f.birth, *metadata); });
  ASSERT_OK(slot);
  auto root = f.root();
  ASSERT_OK(root);
  auto edit = f.edit(*root);
  edit.replacement = *slot;
  edit.visibleLength = 37;
  ASSERT_OK(f.apply(edit, true));
  EcRevisionRetirementReq req;
  req.object = f.birth.object;
  req.stripe = 0;
  req.revision = 1;
  req.client.uuid = Uuid::random();
  req.uuid = Uuid::random();
  auto retire = [&](const auto &q, bool query = false) {
    return f.run([&](Tx &t) { return EcTreeGcCatalog::retire(t, q, query); });
  };
  ASSERT_ERROR(retire(req), StatusCode::kTokenStale);
  auto current = f.root();
  ASSERT_OK(current);
  auto zero = f.edit(*current);
  ASSERT_OK(f.apply(zero));
  for (int level = 15; level >= 0; --level) ASSERT_OK(f.reclaim(edit.nodeIds[level]));
  for (const auto &id : edit.nodeIds) {
    ASSERT_OK(f.run([&](Tx &t) -> CoTryTask<Void> {
      auto body = co_await t.get(idKey(kv::KeyPrefix::EcTreeNode, f.birth.object, id));
      CO_RETURN_ON_ERROR(body);
      if (*body) co_return makeError(StatusCode::kDataCorruption, "terminal body was retained");
      auto refs =
          co_await ec_tree_detail::require<EcTreeNodeRefs>(t, idKey(kv::KeyPrefix::EcTreeNodeRefs, f.birth.object, id));
      CO_RETURN_ON_ERROR(refs);
      if (refs->state != EcTreeRefState::Reclaimed || refs->references)
        co_return makeError(StatusCode::kDataCorruption);
      co_return Void{};
    }));
    ASSERT_OK(f.reclaim(id));  // Tombstone-only replay, with no second decrement.
  }
  auto now = f.root();
  ASSERT_OK(now);
  auto reused = f.edit(*now);
  reused.nodeIds[0] = edit.nodeIds[0];
  ASSERT_ERROR(f.apply(reused), StatusCode::kTokenDuplicated);
  ASSERT_OK(f.run([&](Tx &t) -> CoTryTask<Void> {
    auto m = co_await EcCatalog::getManifest(t, f.birth.object, 0, 1);
    CO_RETURN_ON_ERROR(m);
    m->pins = 1;
    co_return co_await ec_tree_detail::store(
        t,
        ec_tree_detail::manifestKey(kv::KeyPrefix::EcManifest, f.birth.object, 0, 1),
        *m);
  }));
  ASSERT_ERROR(retire(req), StatusCode::kTokenStale);
  ASSERT_OK(f.run([&](Tx &t) -> CoTryTask<Void> {
    auto m = co_await EcCatalog::getManifest(t, f.birth.object, 0, 1);
    CO_RETURN_ON_ERROR(m);
    m->pins = 0;
    co_return co_await ec_tree_detail::store(
        t,
        ec_tree_detail::manifestKey(kv::KeyPrefix::EcManifest, f.birth.object, 0, 1),
        *m);
  }));
  auto retired = retire(req);
  ASSERT_OK(retired);
  ASSERT_TRUE(retired->referencesReleased);
  ASSERT_OK(retire(req));
  auto another = req;
  another.uuid = Uuid::random();
  ASSERT_OK(retire(another));
  auto changed = req;
  changed.stripe = 1;
  ASSERT_ERROR(retire(changed), StatusCode::kTokenMismatch);
  for (const auto &fragment : metadata->manifest.fragments) {
    auto ref = f.run([&](Tx &t) { return EcCatalog::getFragmentRef(t, fragment.identity); });
    ASSERT_OK(ref);
    EXPECT_EQ(ref->references, 0);
    EXPECT_TRUE(ref->gcCandidate);
  }
  // The W0 seam assembled real metadata but no production execution/T2. It
  // must never be promoted to physical eligibility by zero refcounts alone.
  folly::test::TemporaryDirectory directory;
  const auto path = directory.path() / "control.key";
  {
    std::ofstream out(path.string(), std::ios::binary);
    out << std::string(32, 'C');
  }
  ASSERT_EQ(::chmod(path.c_str(), 0600), 0);
  auto key = storage::EcScopeControlKey::loadFile(path.string());
  ASSERT_OK(key);
  const auto rejectedClaimId = Uuid::random();
  auto claim = f.run([&](Tx &t) {
    return EcTreeGcCatalog::claim(t, f.birth.object, metadata->manifest.fragments[0].identity, rejectedClaimId, **key);
  });
  ASSERT_FALSE(claim);
}

TEST_F(TestEcFileTree, NewBirthIsTypedAndCannotUpgradeFlatOrPartialHistory) {
  Fixture f;
  ASSERT_OK(f.initialize());
  ASSERT_OK(f.run([&](Tx &t) { return Tree::createBirth(t, f.birth); }));
  auto changed = f.birth;
  changed.createRequest = Uuid::random();
  ASSERT_ERROR(f.run([&](Tx &t) { return Tree::createBirth(t, changed); }), StatusCode::kTokenMismatch);
  auto oldApi = f.run([&](Tx &t) { return EcV2BindingCatalog::requireV2Mode(t, f.birth.object); });
  ASSERT_ERROR(oldApi, StatusCode::kDataCorruption);
  for (bool tracked : {false, true}) {
    const EcObjectRef old{InodeId(2502), Uuid::random()};
    const auto create = Uuid::random();
    ASSERT_OK(f.run([&](Tx &t) {
      return tracked ? EcV2BindingCatalog::createTrackedV2Object(t, old, 64, true, f.birth.creator, create)
                     : EcV2BindingCatalog::createV2Object(t, old, 64, true, f.birth.creator, create);
    }));
    auto attempt = f.birth;
    attempt.object = old;
    attempt.createRequest = create;
    ASSERT_ERROR(f.run([&](Tx &t) { return Tree::createBirth(t, attempt); }), StatusCode::kTokenMismatch);
  }
  const auto birthKey = objectKey(kv::KeyPrefix::EcTreeBirth, f.birth.object);
  ASSERT_OK(f.run([&](Tx &t) { return t.clear(birthKey); }));
  ASSERT_ERROR(f.root(), StatusCode::kDataCorruption);
  ASSERT_ERROR(f.run([&](Tx &t) { return Tree::createBirth(t, f.birth); }), StatusCode::kTokenMismatch);
}

TEST_F(TestEcFileTree, RealFdbSparseRootAndLostCommitReplayKeepAllFixedIds) {
  if (!std::getenv("EC_CATALOG_TEST_CLUSTER")) GTEST_SKIP() << "private FDB is required";
  Fixture f;
  ASSERT_OK(f.initialize(true));
  auto root = f.root();
  ASSERT_OK(root);
  auto edit = f.edit(*root, uint64_t{1} << 48);
  edit.visibleLength = (uint64_t{1} << 48) * 640 + 1;
  auto inner = f.engine->createReadWriteTransaction();
  Tx txn(*inner);
  auto context = blockingWait(Tree::open(txn, f.birth.object));
  ASSERT_OK(context);
  auto saved = blockingWait(Tree::replaceZero(*context, edit));
  ASSERT_OK(saved);
  const auto observed = txn.usage();
  EXPECT_GT(observed.mutationBytes, 4096);
  EXPECT_LE(observed.totalBytes(), 256u << 10);
  EXPECT_GT(observed.keyOperations, 64);
  EXPECT_LE(observed.keyOperations, 1024);
  auto lost = [&]() -> CoTryTask<Void> {
    CO_RETURN_ON_ERROR(co_await txn.commit());
    co_return makeError(TransactionCode::kMaybeCommitted, "test discards acknowledgement after actual FDB commit");
  };
  ASSERT_ERROR(blockingWait(lost()), TransactionCode::kMaybeCommitted);
  auto replay = f.apply(edit);
  ASSERT_OK(replay);
  EXPECT_TRUE(same(*saved, *replay));
  auto changed = edit;
  changed.nodeIds[0] = Uuid::random();
  ASSERT_ERROR(f.apply(changed), StatusCode::kTokenMismatch);
  auto slot = f.run([&](Tx &t) -> CoTryTask<EcTreeSlot> {
    auto ctx = co_await Tree::open(t, f.birth.object);
    CO_RETURN_ON_ERROR(ctx);
    co_return co_await Tree::lookup(*ctx, edit.stripe);
  });
  ASSERT_OK(slot);
  EXPECT_EQ(slot->kind, EcTreeSlotKind::Zero);
  // New wrapper/transaction, original IDs, no recreated in-memory root proof.
  auto after = f.root();
  ASSERT_OK(after);
  EXPECT_EQ(after->root, edit.nodeIds[15]);
}

TEST_F(TestEcProgressReads, MissingAndEmptyKeepTheOriginalReadConflicts) {
  const String empty("k\0a", 3), missing("k\0b", 3);
  kv::MemTransaction seed(db);
  ASSERT_OK(blockingWait(seed.set(empty, "")));
  ASSERT_OK(blockingWait(seed.commit()));
  Points raw(db);
  Tx tx(raw, Tx::Profile::Repair);
  enable(tx);
  for (size_t pass = 0; pass < 2; ++pass) {
    ASSERT_RESULT_EQ(std::optional<String>(""), blockingWait(tx.get(empty)));
    ASSERT_RESULT_EQ(std::optional<String>{}, blockingWait(tx.get(missing)));
  }
  EXPECT_EQ(raw.gets, 2u);
  EXPECT_TRUE(raw.checkConflictSet({empty, missing}, {}, true));
  EXPECT_EQ(tx.usage().keyOperations, 4u);
  EXPECT_EQ(tx.usage().readBytes, 12u);
  EXPECT_EQ(tx.usage().conflictBytes, 12u);

  kv::MemTransaction writer(db);
  ASSERT_OK(blockingWait(writer.set(missing, "now present")));
  ASSERT_OK(blockingWait(writer.commit()));
  ASSERT_RESULT_EQ(std::optional<String>{}, blockingWait(tx.get(missing)));
  EXPECT_EQ(raw.gets, 2u);
  // A real mutation forces the memory engine to validate the original read set.
  ASSERT_OK(blockingWait(tx.set("marker", "observed")));
  ASSERT_ERROR(blockingWait(tx.commit()), TransactionCode::kConflict);
}

TEST_F(TestEcProgressReads, InnerReadFailureBlocksHitsAndCommit) {
  Points raw(db);
  raw.failAt = 2;
  Tx tx(raw, Tx::Profile::Repair);
  enable(tx);
  ASSERT_RESULT_EQ(std::optional<String>{}, blockingWait(tx.get("a")));
  ASSERT_ERROR(blockingWait(tx.get("b")), TransactionCode::kTooOld);
  ASSERT_TRUE(tx.poisoned());
  ASSERT_ERROR(blockingWait(tx.get("a")), StatusCode::kInvalidArg);
  ASSERT_ERROR(blockingWait(tx.commit()), StatusCode::kInvalidArg);
  EXPECT_EQ(raw.gets, 2u);
  EXPECT_FALSE(tx.exceededBudget());
}

TEST_F(TestEcProgressReads, RealFdbPreservesExactConflictOnAbsentAndPresentKeys) {
  if (!std::getenv("EC_CATALOG_TEST_CLUSTER")) GTEST_SKIP() << "private FDB is required";
  Fixture f;
  ASSERT_OK(f.initialize(true));
  for (bool present : {false, true}) {
    for (bool sameKey : {false, true}) {
      SCOPED_TRACE(fmt::format("present={} sameKey={}", present, sameKey));
      const String prefix = "progress/" + Uuid::random().toHexString() + "/";
      const String key = prefix + "k", neighbor = key + '\0', marker = prefix + "marker";
      const std::optional<String> before = present ? std::optional<String>("old") : std::nullopt;
      if (before) {
        auto seed = f.engine->createReadWriteTransaction();
        ASSERT_OK(blockingWait(seed->set(key, *before)));
        ASSERT_OK(blockingWait(seed->commit()));
      }
      auto inner = f.engine->createReadWriteTransaction();
      Tx query(*inner, Tx::Profile::Rmw);
      enable(query);
      ASSERT_RESULT_EQ(before, blockingWait(query.get(key)));
      auto writer = f.engine->createReadWriteTransaction();
      ASSERT_OK(blockingWait(writer->set(sameKey ? key : neighbor, "new")));
      ASSERT_OK(blockingWait(writer->commit()));
      ASSERT_RESULT_EQ(before, blockingWait(query.get(key)));

      // A read-only commit need not check conflicts. Writing an unrelated
      // marker makes the conflict range of the first read observable.
      ASSERT_OK(blockingWait(query.set(marker, "seen")));
      auto committed = blockingWait(query.commit());
      if (sameKey) {
        ASSERT_ERROR(committed, TransactionCode::kConflict);
      } else {
        ASSERT_OK(committed);
      }
      auto next = f.engine->createReadWriteTransaction();
      Tx fresh(*next, Tx::Profile::Rmw);
      enable(fresh);
      const auto expected = sameKey ? std::optional<String>("new") : before;
      const auto written = sameKey ? std::nullopt : std::optional<String>("seen");
      ASSERT_RESULT_EQ(expected, blockingWait(fresh.get(key)));
      ASSERT_RESULT_EQ(written, blockingWait(fresh.get(marker)));
      ASSERT_OK(blockingWait(fresh.commit()));
    }
  }
}

TEST_F(TestEcProgressReads, RowAndByteLimitsFallBackToOrdinaryReads) {
  Points rows(db);
  Tx limited(rows, Tx::Profile::Rmw);
  enable(limited);
  for (size_t pass = 0; pass < 2; ++pass) {
    for (int i = 0; i < 25; ++i) {
      const auto key = std::to_string(i);
      ASSERT_RESULT_EQ(std::optional<String>{}, blockingWait(limited.get(key)));
    }
    EXPECT_EQ(rows.gets, 25u + pass);
  }
  // Including the one-byte keys, a and c fit exactly. b is one byte too large
  // for the remaining space, and even the missing d no longer fits after c.
  const String half((64u << 10) - 1, 'v'), over(half.size() + 1, 'w');
  kv::MemTransaction seed(db);
  ASSERT_OK(blockingWait(seed.set("a", half)));
  ASSERT_OK(blockingWait(seed.set("b", over)));
  ASSERT_OK(blockingWait(seed.set("c", half)));
  ASSERT_OK(blockingWait(seed.commit()));
  Points bytes(db);
  Tx bounded(bytes, Tx::Profile::Repair);
  enable(bounded);
  for (size_t pass = 0; pass < 2; ++pass) {
    ASSERT_RESULT_EQ(half, blockingWait(bounded.get("a")));
    ASSERT_RESULT_EQ(over, blockingWait(bounded.get("b")));
    EXPECT_EQ(bytes.gets, 2u + 3u * pass);
    ASSERT_RESULT_EQ(half, blockingWait(bounded.get("c")));
    ASSERT_RESULT_EQ(std::optional<String>{}, blockingWait(bounded.get("d")));
    EXPECT_EQ(bytes.gets, 4u + 2u * pass);
  }
}

TEST_F(TestEcProgressReads, HitsStillExhaustTheOperationAndValueBudgets) {
  const String value((64u << 10) - 1, 'v');
  kv::MemTransaction seed(db);
  ASSERT_OK(blockingWait(seed.set("v", value)));
  ASSERT_OK(blockingWait(seed.commit()));
  for (bool present : {false, true}) {
    Points raw(db);
    Tx tx(raw, Tx::Profile::Rmw);
    enable(tx);
    const auto key = present ? "v" : "m";
    const size_t count = present ? tx.limits().bytes / (value.size() + 2) : tx.limits().keyOperations;
    for (size_t i = 0; i < count; ++i) ASSERT_OK(blockingWait(tx.get(key)));
    ASSERT_ERROR(blockingWait(tx.get(key)), StatusCode::kInvalidArg);
    EXPECT_EQ(raw.gets, 1u);
    // Only a value rejection has already paid for the final key and conflict.
    const size_t charged = count + (present ? 1u : 0u);
    EXPECT_EQ(tx.usage().keyOperations, charged);
    EXPECT_EQ(tx.usage().conflictBytes, charged);
    EXPECT_EQ(tx.usage().readBytes, charged + (present ? count * value.size() : 0));
    EXPECT_TRUE(tx.poisoned());
    EXPECT_TRUE(tx.exceededBudget());
    ASSERT_ERROR(blockingWait(tx.commit()), StatusCode::kInvalidArg);
  }
}

TEST_F(TestEcProgressReads, DropsRetainedValuesWhenTheViewOrAttemptEnds) {
  const auto before = db.version();
  kv::MemTransaction seed(db);
  ASSERT_OK(blockingWait(seed.set("k", "initial")));
  ASSERT_OK(blockingWait(seed.commit()));
  Points gc(db);
  Tx unrelated(gc, Tx::Profile::Gc);
  enable(unrelated);
  EXPECT_FALSE(retaining(unrelated));
  Points late(db);
  Tx started(late, Tx::Profile::Rmw);
  ASSERT_OK(blockingWait(started.get("k")));
  enable(started);
  EXPECT_FALSE(retaining(started));

  auto check = [&](auto transition) {
    Points raw(db);
    Tx tx(raw, Tx::Profile::Repair);
    enable(tx);
    ASSERT_TRUE(retaining(tx));
    ASSERT_RESULT_EQ(std::optional<String>("initial"), blockingWait(tx.get("k")));
    transition(tx);
    EXPECT_FALSE(retaining(tx));
  };
  check([&](Tx &tx) {
    // The memory backend permits switching to an earlier version here.
    tx.setReadVersion(before);
    ASSERT_RESULT_EQ(std::optional<String>{}, blockingWait(tx.get("k")));
  });
  check([](Tx &tx) {
    ASSERT_OK(blockingWait(tx.set("k", "changed")));
    ASSERT_RESULT_EQ(std::optional<String>("changed"), blockingWait(tx.get("k")));
  });
  check([](Tx &tx) {
    ASSERT_OK(blockingWait(tx.clear("k")));
    ASSERT_RESULT_EQ(std::optional<String>{}, blockingWait(tx.get("k")));
  });
  check([](Tx &tx) {
    ASSERT_OK(blockingWait(tx.cancel()));
    ASSERT_ERROR(blockingWait(tx.get("k")), StatusCode::kInvalidArg);
  });
  check([](Tx &tx) {
    tx.reset();
    EXPECT_EQ(tx.attempt(), 2u);
    EXPECT_EQ(tx.usage().totalBytes(), 0u);
    enable(tx);
  });
  check([](Tx &tx) { ASSERT_OK(blockingWait(tx.commit())); });
}

TEST_F(TestEcFileTree, RealFdbAllocationPrefetchConflictsOnlyOnSelectedKeys) {
  if (!std::getenv("EC_CATALOG_TEST_CLUSTER")) GTEST_SKIP() << "private FDB is required";
  Fixture f;
  ASSERT_OK(f.initialize(true));
  const std::string prefix = "span/" + Uuid::random().toHexString() + "/";
  Tx::AllocationKeys wanted;
  for (size_t i = 0; i < wanted.size(); ++i) wanted[i] = fmt::format("{}{:02}/new", prefix, i);
  const auto nearby = prefix + "01/old";
  auto seed = f.engine->createReadWriteTransaction();
  for (const auto &key : wanted) ASSERT_OK(blockingWait(seed->set(key, key)));
  ASSERT_OK(blockingWait(seed->set(nearby, "before")));
  ASSERT_OK(blockingWait(seed->commit()));
  for (const bool writeSelected : {false, true}) {
    auto raw = f.engine->createReadWriteTransaction();
    Tx read(*raw, Tx::Profile::Rmw);
    auto values = blockingWait(read.prefetchAllocations(wanted));
    ASSERT_OK(values);
    for (size_t i = 0; i < wanted.size(); ++i) EXPECT_EQ((*values)[i], wanted[i]);
    ASSERT_OK(blockingWait(read.set(prefix + "ack", "observed")));
    auto writer = f.engine->createReadWriteTransaction();
    ASSERT_OK(blockingWait(writer->set(writeSelected ? wanted.back() : nearby, "after")));
    ASSERT_OK(blockingWait(writer->commit()));
    auto committed = blockingWait(read.commit());
    if (writeSelected) {
      ASSERT_ERROR(committed, TransactionCode::kConflict);
    } else {
      ASSERT_OK(committed);
    }
  }

  auto crowd = f.engine->createReadWriteTransaction();
  const std::string history(512, 'h');
  for (size_t i = 0; i < 40; ++i) ASSERT_OK(blockingWait(crowd->set(fmt::format("{}00/old{:02}", prefix, i), history)));
  ASSERT_OK(blockingWait(crowd->commit()));
  auto raw = f.engine->createReadWriteTransaction();
  Tx read(*raw, Tx::Profile::Rmw);
  auto subset = blockingWait(read.prefetchAllocations(wanted));
  ASSERT_OK(subset);
  ASSERT_TRUE((*subset)[0]);
  EXPECT_EQ(std::count_if(subset->begin(), subset->end(), [](const auto &v) { return v.has_value(); }), 1);
  for (size_t i = 1; i < wanted.size(); ++i) {
    auto point = blockingWait(read.get(wanted[i]));
    ASSERT_OK(point);
    EXPECT_EQ(*point, i + 1 == wanted.size() ? "after" : wanted[i]);
  }
  ASSERT_OK(blockingWait(read.set(prefix + "ack", "crowded")));
  ASSERT_OK(blockingWait(read.commit()));
  const Tx::Limits small{4096, 128};
  auto probeRaw = f.engine->createReadWriteTransaction();
  Tx probe(*probeRaw, small);
  ASSERT_ERROR(blockingWait(probe.prefetchAllocations(wanted)), StatusCode::kInvalidArg);
  EXPECT_TRUE(probe.poisoned());
  EXPECT_TRUE(probe.exceededBudget());
  ASSERT_ERROR(blockingWait(probe.commit()), StatusCode::kInvalidArg);
  probe.reset();
  EXPECT_FALSE(probe.exceededBudget());
  ASSERT_ERROR(blockingWait(probe.snapshotGet(nearby)), StatusCode::kInvalidArg);
  EXPECT_TRUE(probe.poisoned());
  EXPECT_FALSE(probe.exceededBudget());
  auto pointsRaw = f.engine->createReadWriteTransaction();
  Tx points(*pointsRaw, small);
  for (const auto &k : wanted) {
    auto value = blockingWait(points.get(k));
    ASSERT_OK(value);
    ASSERT_TRUE(*value);
  }
  ASSERT_OK(blockingWait(points.set(prefix + "ack", "point-fallback")));
  ASSERT_OK(blockingWait(points.commit()));
}

TEST_F(TestEcFileTree, SourceEvidenceRetriesBudgetOnlyBeforeCommit) {
  if (!std::getenv("EC_CATALOG_TEST_CLUSTER")) GTEST_SKIP() << "private FDB is required";
  Fixture f;
  ASSERT_OK(f.initialize(true));
  using Reads = Tx::SourceAccountReads;
  for (const auto profile : {Tx::Profile::Repair, Tx::Profile::Range}) {
    const std::string prefix = "receipt/" + Uuid::random().toHexString() + "/";
    SourceEvidenceTransaction receipts(*f.engine, profile);
    std::vector<Reads> attempts;
    auto work = [&](Tx &tx) -> CoTryTask<EcV2DrainRecord> {
      EXPECT_EQ(tx.profile(), profile);
      attempts.push_back(tx.sourceAccountReads());
      if (tx.sourceAccountReads() == Reads::BoundedSpan) {
        CO_RETURN_ON_ERROR(co_await tx.set(prefix + "discard", "tentative"));
        // Trigger the application budget before the oversized value reaches FDB.
        const std::string excess(tx.limits().bytes + 1, 'x');
        CO_RETURN_ON_ERROR(co_await tx.set(prefix + "excess", excess));
        ADD_FAILURE() << "the transaction should have been rejected";
      }
      auto discarded = co_await tx.get(prefix + "discard");
      CO_RETURN_ON_ERROR(discarded);
      EXPECT_FALSE(*discarded);
      CO_RETURN_ON_ERROR(co_await tx.set(prefix + "ack", "committed"));
      co_return EcV2DrainRecord{};
    };
    ASSERT_OK(blockingWait(receipts.record(work)));
    ASSERT_OK(blockingWait(receipts.record(work)));
    EXPECT_EQ(attempts, (std::vector{Reads::BoundedSpan, Reads::Points, Reads::Points}));
    auto read = f.engine->createReadWriteTransaction();
    auto ack = blockingWait(read->get(prefix + "ack"));
    ASSERT_OK(ack);
    EXPECT_EQ(*ack, "committed");
    auto discarded = blockingWait(read->get(prefix + "discard"));
    ASSERT_OK(discarded);
    EXPECT_FALSE(*discarded);
  }
}

TEST_F(TestEcFileTree, SourceEvidenceDoesNotReplayInvalidContextOrConflictingCommit) {
  if (!std::getenv("EC_CATALOG_TEST_CLUSTER")) GTEST_SKIP() << "private FDB is required";
  Fixture f;
  ASSERT_OK(f.initialize(true));
  const std::string prefix = "closing/" + Uuid::random().toHexString() + "/";
  using Reads = Tx::SourceAccountReads;
  SourceEvidenceTransaction receipts(*f.engine, Tx::Profile::Range);
  size_t attempts = 0;
  auto invalid = [&](Tx &tx) -> CoTryTask<EcV2DrainRecord> {
    ++attempts;
    EXPECT_EQ(tx.sourceAccountReads(), Reads::BoundedSpan);
    // A poisoned transaction may be a semantic error, not a budget overflow.
    CO_RETURN_ON_ERROR(co_await tx.snapshotGet(prefix));
    co_return EcV2DrainRecord{};
  };
  ASSERT_ERROR(blockingWait(receipts.record(invalid)), StatusCode::kInvalidArg);
  ASSERT_EQ(attempts, 1u);
  auto conflict = [&](Tx &tx) -> CoTryTask<EcV2DrainRecord> {
    ++attempts;
    EXPECT_EQ(tx.sourceAccountReads(), Reads::BoundedSpan);
    CO_RETURN_ON_ERROR(co_await tx.get(prefix + "active"));
    auto changed = f.engine->createReadWriteTransaction();
    CO_RETURN_ON_ERROR(co_await changed->set(prefix + "active", "other"));
    CO_RETURN_ON_ERROR(co_await changed->commit());
    CO_RETURN_ON_ERROR(co_await tx.set(prefix + "ack", "stale"));
    co_return EcV2DrainRecord{};
  };
  ASSERT_ERROR(blockingWait(receipts.record(conflict)), TransactionCode::kConflict);
  EXPECT_EQ(attempts, 2u);
  auto read = f.engine->createReadWriteTransaction();
  auto ack = blockingWait(read->get(prefix + "ack"));
  ASSERT_OK(ack);
  EXPECT_FALSE(*ack);
}

TEST_F(TestEcFileTree, RealFdbCompetingRootsConflictAndNodeTombstonesNeverReborn) {
  if (!std::getenv("EC_CATALOG_TEST_CLUSTER")) GTEST_SKIP() << "private FDB is required";
  Fixture f;
  ASSERT_OK(f.initialize(true));
  auto root = f.root();
  ASSERT_OK(root);
  auto a = f.edit(*root, 1), b = f.edit(*root, 16);
  auto ra = f.engine->createReadWriteTransaction(), rb = f.engine->createReadWriteTransaction();
  Tx ta(*ra), tb(*rb);
  auto ca = blockingWait(Tree::open(ta, f.birth.object)), cb = blockingWait(Tree::open(tb, f.birth.object));
  ASSERT_OK(ca);
  ASSERT_OK(cb);
  ASSERT_OK(blockingWait(Tree::replaceZero(*ca, a)));
  ASSERT_OK(blockingWait(Tree::replaceZero(*cb, b)));
  ASSERT_OK(blockingWait(ta.commit()));
  ASSERT_ERROR(blockingWait(tb.commit()), TransactionCode::kConflict);
  auto current = f.root();
  ASSERT_OK(current);
  auto next = f.edit(*current, 1);
  ASSERT_OK(f.apply(next));
  for (int level = 15; level >= 0; --level) {
    auto reclaimed = f.reclaim(a.nodeIds[level]);
    ASSERT_OK(reclaimed);
    EXPECT_EQ(reclaimed->state, EcTreeRefState::Reclaimed);
    auto again = f.reclaim(a.nodeIds[level]);
    ASSERT_OK(again);
    EXPECT_TRUE(same(*again, *reclaimed));
  }
  current = f.root();
  ASSERT_OK(current);
  auto aba = f.edit(*current);
  aba.nodeIds[0] = a.nodeIds[0];
  ASSERT_ERROR(f.apply(aba), StatusCode::kTokenDuplicated);
  auto unchanged = f.root();
  ASSERT_OK(unchanged);
  EXPECT_TRUE(same(*unchanged, *current));
}

TEST_F(TestEcFileTree, BudgetCountsActualKeyValueBytesAndRejectsCommitAfterOverflow) {
  Fixture f;
  ASSERT_OK(f.initialize());
  auto inner = f.engine->createReadWriteTransaction();
  Tx txn(*inner, {128, 5});
  ASSERT_OK(blockingWait(txn.set("alpha", "1234567")));
  ASSERT_OK(blockingWait(txn.set("beta", "123")));
  EXPECT_EQ(txn.usage().mutationBytes, 5 + 7 + 4 + 3);
  EXPECT_EQ(txn.usage().conflictBytes, 5 + 4);
  ASSERT_ERROR(blockingWait(txn.set("gamma", std::string(128, 'x'))), StatusCode::kInvalidArg);
  EXPECT_TRUE(txn.poisoned());
  ASSERT_ERROR(blockingWait(txn.commit()), StatusCode::kInvalidArg);
  auto check = f.engine->createReadWriteTransaction();
  auto absent = blockingWait(check->get("alpha"));
  ASSERT_OK(absent);
  EXPECT_FALSE(*absent);
  auto root = f.root();
  ASSERT_OK(root);
  auto edit = f.edit(*root);
  ASSERT_ERROR(f.apply(edit, false, {4096, 1024}), StatusCode::kInvalidArg);
  auto unchanged = f.root();
  ASSERT_OK(unchanged);
  EXPECT_TRUE(same(*root, *unchanged));
  ASSERT_OK(f.apply(edit));
  EXPECT_GT(f.lastUsage.mutationBytes, 4096);
  EXPECT_LE(f.lastUsage.totalBytes(), 256u << 10);
}

TEST_F(TestEcFileTree, ResetInvalidatesTypedContextAndSnapshotReadsCannotBypassConflicts) {
  Fixture f;
  ASSERT_OK(f.initialize());
  auto inner = f.engine->createReadWriteTransaction();
  Tx txn(*inner);
  auto context = blockingWait(Tree::open(txn, f.birth.object));
  ASSERT_OK(context);
  txn.reset();
  ASSERT_ERROR(blockingWait(Tree::getRoot(*context)), StatusCode::kTokenStale);
  ASSERT_ERROR(blockingWait(txn.snapshotGet("key")), StatusCode::kInvalidArg);
  ASSERT_ERROR(blockingWait(txn.commit()), StatusCode::kInvalidArg);
}

TEST_F(TestEcFileTree, FixedArrayCountsRangeOverflowAndUnusedZeroFieldsAreRejected) {
  std::array<Uuid, 16> output{};
  std::array<Uuid, 15> shortInput{};
  auto bytes = serde::serialize(shortInput);
  ASSERT_ERROR(serde::deserialize(output, bytes), StatusCode::kInvalidFormat);
  Fixture f;
  ASSERT_OK(f.initialize());
  auto root = f.root();
  ASSERT_OK(root);
  auto overflow = f.edit(*root, std::numeric_limits<uint64_t>::max());
  ASSERT_ERROR(f.apply(overflow), StatusCode::kInvalidArg);
  ASSERT_ERROR(rangeEnd(std::numeric_limits<uint64_t>::max(), 1), StatusCode::kInvalidArg);
  auto changed = f.edit(*root);
  changed.replacement.revision = 1;
  ASSERT_ERROR(f.apply(changed), StatusCode::kNotImplemented);
  auto duplicate = f.edit(*root);
  duplicate.nodeIds[1] = duplicate.nodeIds[0];
  ASSERT_ERROR(f.apply(duplicate), StatusCode::kInvalidArg);
}

TEST_F(TestEcFileTree, SameModeMetadataSeamHoldsUntilTheLastLeafThenReclaimIsIdempotent) {
  Fixture f;
  ASSERT_OK(f.initialize());
  auto metadata = f.metadata();
  ASSERT_OK(metadata);
  auto slot = f.run([&](Tx &txn) { return detail::EcFileTreeTestAccess::assemble(txn, f.birth, *metadata); });
  ASSERT_OK(slot);
  auto root = f.root();
  ASSERT_OK(root);
  auto a = f.edit(*root);
  a.replacement = *slot;
  a.visibleLength = slot->logicalLength;
  ASSERT_ERROR(f.apply(a), StatusCode::kNotImplemented);
  ASSERT_OK(f.apply(a, true));
  const auto identity = metadata->manifest.fragments[0].identity;
  ASSERT_ERROR(f.run([&](Tx &txn) { return EcFileTreeGcGuard::requireUnheld(txn, f.birth.object, identity); }),
               StatusCode::kTokenStale);
  root = f.root();
  ASSERT_OK(root);
  auto b = f.edit(*root, 1);
  ASSERT_OK(f.apply(b));
  for (int level = 15; level >= 0; --level) ASSERT_OK(f.reclaim(a.nodeIds[level]));
  ASSERT_ERROR(f.run([&](Tx &txn) { return EcFileTreeGcGuard::requireUnheld(txn, f.birth.object, identity); }),
               StatusCode::kTokenStale);
  root = f.root();
  ASSERT_OK(root);
  auto zero = f.edit(*root, 0);
  ASSERT_OK(f.apply(zero));
  for (int level = 15; level >= 0; --level) {
    ASSERT_OK(f.reclaim(b.nodeIds[level]));
    ASSERT_OK(f.reclaim(b.nodeIds[level]));
  }
  ASSERT_OK(f.run([&](Tx &txn) { return EcFileTreeGcGuard::requireUnheld(txn, f.birth.object, identity); }));
  // Releasing a tree hold alone does NOT retire the manifest/allocation refs.
  auto ref = f.run([&](Tx &txn) { return EcCatalog::getFragmentRef(txn, identity); });
  ASSERT_OK(ref);
  EXPECT_EQ(ref->references, 1);
  EXPECT_FALSE(ref->gcCandidate);
}

TEST_F(TestEcFileTree, RealFdbHoldAndPermanentClaimFenceConflictInBothCommitOrders) {
  if (!std::getenv("EC_CATALOG_TEST_CLUSTER")) GTEST_SKIP() << "private FDB is required";
  for (bool claimFirst : {false, true}) {
    Fixture f;
    ASSERT_OK(f.initialize(true));
    auto metadata = f.metadata();
    ASSERT_OK(metadata);
    auto slot = f.run([&](Tx &t) { return detail::EcFileTreeTestAccess::assemble(t, f.birth, *metadata); });
    ASSERT_OK(slot);
    auto root = f.root();
    ASSERT_OK(root);
    auto edit = f.edit(*root);
    edit.replacement = *slot;
    edit.visibleLength = slot->logicalLength;
    const auto identity = metadata->manifest.fragments[0].identity;
    auto first = f.engine->createReadWriteTransaction(), second = f.engine->createReadWriteTransaction();
    Tx hold(*first), claim(*second);
    auto ctx = blockingWait(Tree::open(hold, f.birth.object));
    ASSERT_OK(ctx);
    ASSERT_OK(blockingWait(detail::EcFileTreeTestAccess::data(*ctx, edit)));
    ASSERT_OK(blockingWait(EcFileTreeGcGuard::requireUnheld(claim, f.birth.object, identity)));
    auto key = allocationKey(kv::KeyPrefix::EcGcClaim, identity);
    ASSERT_OK(key);
    // Exact conflict-key experiment, not a valid G0 claim or deletion permit.
    ASSERT_OK(blockingWait(claim.set(*key, "TEST-ONLY-CLAIM-FENCE-NOT-A-CERTIFICATE")));
    if (claimFirst) {
      ASSERT_OK(blockingWait(claim.commit()));
      ASSERT_ERROR(blockingWait(hold.commit()), TransactionCode::kConflict);
      ASSERT_ERROR(f.apply(edit, true), StatusCode::kTokenStale);
    } else {
      ASSERT_OK(blockingWait(hold.commit()));
      ASSERT_ERROR(blockingWait(claim.commit()), TransactionCode::kConflict);
    }
  }
}

TEST_F(TestEcFileTree, RealFdbDenseDataLeafAndSiblingCopiesStayWithinMeasuredBudget) {
  if (!std::getenv("EC_CATALOG_TEST_CLUSTER")) GTEST_SKIP() << "private FDB is required";
  Fixture f;
  f.birth.shardBytes = storage::kEcFragmentRpcMaxBytes;
  ASSERT_OK(f.initialize(true));
  std::array<EcTreeEditResult, 16> edits;
  size_t maximumBytes = 0, maximumKeys = 0;
  auto rememberUsage = [&] {
    maximumBytes = std::max(maximumBytes, f.lastUsage.totalBytes());
    maximumKeys = std::max(maximumKeys, f.lastUsage.keyOperations);
    EXPECT_LE(f.lastUsage.totalBytes(), 256u << 10);
    EXPECT_LE(f.lastUsage.keyOperations, 1024);
  };
  for (uint64_t stripe = 0; stripe < 16; ++stripe) {
    auto metadata = f.metadata(stripe);
    ASSERT_OK(metadata);
    ASSERT_EQ(metadata->manifest.fragments[0].integrity.blockCount, storage::kEcIntegrityMaxBlocks);
    auto slot = f.run([&](Tx &txn) { return detail::EcFileTreeTestAccess::assemble(txn, f.birth, *metadata); });
    ASSERT_OK(slot);
    rememberUsage();
    auto root = f.root();
    ASSERT_OK(root);
    auto edit = f.edit(*root, stripe);
    edit.replacement = *slot;
    auto start = stripeStart(stripe, f.birth.shardBytes);
    ASSERT_OK(start);
    edit.visibleLength = *start + slot->logicalLength;
    auto applied = f.apply(edit, true);
    ASSERT_OK(applied);
    edits[stripe] = *applied;
    rememberUsage();
    // Drain the previous path so the current dense leaf eventually owns the
    // last hold of every manifest; no old copy masks final release work.
    if (stripe)
      for (int level = 15; level >= 0; --level) {
        ASSERT_OK(f.reclaim(edits[stripe - 1].intent.nodeIds[level]));
        rememberUsage();
      }
  }
  // Populate every representable sibling position on the path of stripe zero.
  // Each insertion is its own bounded transaction, not one enormous FDB batch.
  for (uint8_t level = 1; level < 16; ++level)
    for (uint64_t child = 1; child < 16; ++child) {
      const uint64_t stripe = child << (4 * level);
      if (!stripeStart(stripe, f.birth.shardBytes)) continue;
      auto root = f.root();
      ASSERT_OK(root);
      auto edit = f.edit(*root, stripe);
      ASSERT_OK(f.apply(edit));
      rememberUsage();
    }
  auto root = f.root();
  ASSERT_OK(root);
  auto copy = f.edit(*root, 0);
  auto data = f.run([&](Tx &txn) -> CoTryTask<EcTreeSlot> {
    auto context = co_await Tree::open(txn, f.birth.object);
    CO_RETURN_ON_ERROR(context);
    co_return co_await Tree::lookup(*context, 0);
  });
  ASSERT_OK(data);
  rememberUsage();
  copy.replacement = *data;
  ASSERT_OK(f.apply(copy, true));
  rememberUsage();
  EXPECT_GT(maximumBytes, 32u << 10);
  EXPECT_GT(maximumKeys, 100);
  RecordProperty("w0_measured_dense_max_key_value_conflict_bytes", std::to_string(maximumBytes));
  RecordProperty("w0_measured_dense_max_key_operations", std::to_string(maximumKeys));
  // A normal successful wrapper transaction is the evidence, not a precomputed
  // depth estimate. This metadata seam is not a mode-4 data publication proof.
}

TEST_F(TestEcFileTree, RealFdbDenseLeafFinalReleaseIsBoundedAndDoesNotReleaseManifestReferences) {
  if (!std::getenv("EC_CATALOG_TEST_CLUSTER")) GTEST_SKIP() << "private FDB is required";
  Fixture f;
  f.birth.shardBytes = storage::kEcFragmentRpcMaxBytes;
  ASSERT_OK(f.initialize(true));
  std::array<EcTreeEditResult, 16> history;
  std::array<EcTreeSlot, 16> slots;
  std::array<std::array<storage::EcFragmentIdentity, 12>, 16> identities;
  for (uint64_t stripe = 0; stripe < 16; ++stripe) {
    auto metadata = f.metadata(stripe);
    ASSERT_OK(metadata);
    for (size_t shard = 0; shard < 12; ++shard)
      identities[stripe][shard] = metadata->manifest.fragments[shard].identity;
    auto slot = f.run([&](Tx &txn) { return detail::EcFileTreeTestAccess::assemble(txn, f.birth, *metadata); });
    ASSERT_OK(slot);
    slots[stripe] = *slot;
    auto root = f.root();
    ASSERT_OK(root);
    auto edit = f.edit(*root, stripe);
    edit.replacement = *slot;
    edit.visibleLength = stripe * uint64_t(f.birth.shardBytes) * 10 + slot->logicalLength;
    auto applied = f.apply(edit, true);
    ASSERT_OK(applied);
    history[stripe] = *applied;
    if (stripe)
      for (int level = 15; level >= 0; --level) ASSERT_OK(f.reclaim(history[stripe - 1].intent.nodeIds[level]));
  }
  // W0 has no public truncate; the private structural seam removes the root
  // reference atomically. Prior copies were already reclaimed, so leaf0 now
  // releases sixteen manifests / 192 allocation holds in a single real call.
  ASSERT_OK(f.run([&](Tx &txn) { return detail::EcFileTreeTestAccess::detachRoot(txn, f.birth); }));
  size_t maximumBytes = 0, maximumKeys = 0;
  for (int level = 15; level >= 0; --level) {
    ASSERT_OK(f.reclaim(history.back().intent.nodeIds[level]));
    maximumBytes = std::max(maximumBytes, f.lastUsage.totalBytes());
    maximumKeys = std::max(maximumKeys, f.lastUsage.keyOperations);
    EXPECT_LE(f.lastUsage.totalBytes(), 256u << 10);
    EXPECT_LE(f.lastUsage.keyOperations, 1024);
  }
  EXPECT_GT(maximumKeys, 384);  // Actual 192 ECTA get/set pairs, plus node/manifest accounting.
  // Reinstall the same immutable metadata under a new COW path. This second
  // pass measures the real RPC60 catalog path, including all sixteen complete
  // manifest hints and the permanent ECTJ result. It does not replace the W0
  // 256 KiB assertions above or model Storage deletion.
  for (uint64_t stripe = 0; stripe < 16; ++stripe) {
    auto root = f.root();
    ASSERT_OK(root);
    auto edit = f.edit(*root, stripe);
    edit.replacement = slots[stripe];
    edit.visibleLength = stripe * uint64_t(f.birth.shardBytes) * 10 + slots[stripe].logicalLength;
    auto applied = f.apply(edit, true);
    ASSERT_OK(applied);
    history[stripe] = *applied;
    if (stripe)
      for (int level = 15; level >= 0; --level) ASSERT_OK(f.reclaim(history[stripe - 1].intent.nodeIds[level]));
  }
  ASSERT_OK(f.run([&](Tx &txn) { return detail::EcFileTreeTestAccess::detachRoot(txn, f.birth); }));
  size_t gcBytes = 0, gcKeys = 0, gcMutationConflict = 0;
  for (int level = 15; level >= 0; --level) {
    AdvanceEcTreeReclaimReq request;
    request.object = f.birth.object;
    request.node = history.back().intent.nodeIds[level];
    request.client.uuid = f.birth.creator.client;
    request.uuid = Uuid::random();
    auto result = f.runProfile([&](Tx &txn) { return EcTreeGcCatalog::reclaimRequest(txn, request, false); });
    ASSERT_OK(result);
    ASSERT_TRUE(result->needsCommit);
    ASSERT_TRUE(result->response.progress.reclaimed);
    gcBytes = std::max(gcBytes, f.lastUsage.totalBytes());
    gcKeys = std::max(gcKeys, f.lastUsage.keyOperations);
    gcMutationConflict = std::max(gcMutationConflict, f.lastUsage.mutationAndConflictBytes());
    EXPECT_LE(f.lastUsage.totalBytes(), 2u << 20);
    EXPECT_LE(f.lastUsage.keyOperations, 8192);
    if (!level) {
      for (size_t stripe = 0; stripe < 16; ++stripe) {
        EXPECT_TRUE(same(result->response.progress.revisions[stripe], slots[stripe]));
        EXPECT_TRUE(same(result->response.progress.identities[stripe].fragments, identities[stripe]));
      }
    }
    // The same permanent identity recovers the complete response after the
    // deleting commit, even in readonly mode and after ECNT has disappeared.
    auto replay = f.runProfile([&](Tx &txn) { return EcTreeGcCatalog::reclaimRequest(txn, request, true); });
    ASSERT_OK(replay);
    EXPECT_FALSE(replay->needsCommit);
    EXPECT_TRUE(same(replay->response, result->response));
    auto changed = request;
    changed.node = Uuid::random();
    ASSERT_ERROR(f.runProfile([&](Tx &txn) { return EcTreeGcCatalog::reclaimRequest(txn, changed, false); }),
                 StatusCode::kTokenMismatch);
  }
  RecordProperty("gc_rpc60_max_key_value_conflict_bytes", std::to_string(gcBytes));
  RecordProperty("gc_rpc60_max_key_operations", std::to_string(gcKeys));
  RecordProperty("gc_rpc60_max_mutation_and_conflict_bytes", std::to_string(gcMutationConflict));
  for (const auto &stripe : identities)
    for (const auto &identity : stripe) {
      ASSERT_OK(f.run([&](Tx &txn) { return EcFileTreeGcGuard::requireUnheld(txn, f.birth.object, identity); }));
      auto ref = f.run([&](Tx &txn) { return EcCatalog::getFragmentRef(txn, identity); });
      ASSERT_OK(ref);
      EXPECT_EQ(ref->references, 1);
      EXPECT_FALSE(ref->gcCandidate);
    }
  RecordProperty("w0_measured_reclaim_max_key_value_conflict_bytes", std::to_string(maximumBytes));
  RecordProperty("w0_measured_reclaim_max_key_operations", std::to_string(maximumKeys));
}

// This fixture holds known test keys and models signed observations. It does
// not start Storage, create a physical fragment, or prove 22 failure domains.
// The actual catalogs still verify every MAC and the complete endpoint set.
std::string_view gcBudgetBytes(const auto &bytes) {
  return {reinterpret_cast<const char *>(bytes.data()), bytes.size()};
}
Result<storage::EcSha256> gcBudgetSha(std::string_view input) {
  storage::EcSha256 result{};
  unsigned length = 0;
  if (EVP_Digest(input.data(), input.size(), result.data(), &length, EVP_sha256(), nullptr) != 1 ||
      length != result.size())
    return makeError(StatusCode::kIOError);
  return result;
}
Result<storage::EcSha256> gcBudgetMac(std::string_view key, std::string_view input) {
  storage::EcSha256 result{};
  unsigned length = 0;
  if (!HMAC(EVP_sha256(),
            key.data(),
            int(key.size()),
            reinterpret_cast<const unsigned char *>(input.data()),
            input.size(),
            result.data(),
            &length) ||
      length != result.size())
    return makeError(StatusCode::kIOError);
  return result;
}
Result<EcV2DrainObservation> gcBudgetObservation(const EcV2DrainRecord &drain,
                                                 size_t index,
                                                 const storage::EcScopeControlKey &key,
                                                 std::string_view rawKey) {
  constexpr uint64_t now = 1700000000;
  CHECK_RESULT(request, EcV2DrainCatalog::makeRequest(drain, index, storage::EcScopeControlAction::Revoke, key, now));
  const auto &r = request.claims;
  std::string deny = "3FSECDN1";
  const auto uuid = [&](const Uuid &id) { deny.append(id.asStringView()); };
  const auto integer = [&](uint64_t value, size_t width) {
    for (size_t n = width; n; --n) deny.push_back(char(value >> ((n - 1) * 8)));
  };
  uuid(r.engineUuid);
  uuid(r.targetIncarnation);
  integer(r.chainId.toUnderType(), 4);
  integer(r.targetId.toUnderType(), 8);
  uuid(r.object);
  integer(uint8_t(r.scopeKind), 1);
  uuid(r.scopeId);
  integer(r.ownerUid.toUnderType(), 4);
  uuid(r.clientNamespace);
  uuid(r.revocationId);
  deny.append(gcBudgetBytes(r.endpointSetDigest));
  if (deny.size() != 153) return makeError(StatusCode::kDataCorruption);
  storage::EcScopeControlAckClaims claims;
  CHECK_RESULT(requestHash, gcBudgetSha(gcBudgetBytes(storage::ec_scope_control_detail::Codec::encode(r))));
  CHECK_RESULT(denyHash, gcBudgetSha(deny));
  claims.requestDigest = requestHash;
  claims.revocationDigest = denyHash;
  claims.bootNonce = Uuid::random();
  claims.durable = true;
  claims.state = storage::EcScopeControlState::Drained;
  claims.observedAtSeconds = now;
  const auto encoded = storage::ec_scope_control_detail::Codec::encode(claims);
  CHECK_RESULT(mac, gcBudgetMac(rawKey, gcBudgetBytes(encoded)));
  // The production ACK uses an array of two fields, not a Serde table.
  const std::array<std::string, 2> wire{std::string(gcBudgetBytes(encoded)), std::string(gcBudgetBytes(mac))};
  storage::EcScopeControlAck ack;
  RETURN_ON_ERROR(serde::deserialize(ack, serde::serialize(wire)));
  RETURN_ON_ERROR(storage::verifyEcScopeControlAck(key, ack, request));
  return EcV2DrainObservation{std::move(request), std::move(ack)};
}

void prepareRepairFixture(Fixture &f,
                          uint16_t mask,
                          EcFileRepairIntent &intent,
                          detail::EcTreeTestMetadata &original,
                          const std::function<void(detail::EcTreeTestMetadata &)> &attachTargets = {}) {
  f.birth.shardBytes = storage::kEcFragmentRpcMaxBytes;
  uint64_t randomInode = 0;
  const auto randomId = Uuid::random();
  std::memcpy(&randomInode, randomId.data, sizeof(randomInode));
  f.birth.object.inode = InodeId((randomInode & InodeId::normalMax().u64()) | 0x101);
  ASSERT_OK(f.initialize(true));
  auto metadata = f.metadata();
  ASSERT_OK(metadata);
  if (attachTargets) ASSERT_NO_FATAL_FAILURE(attachTargets(*metadata));
  if (!f.birth.allowColocated) {
    for (size_t n = 0; n < metadata->allocations.size(); ++n) {
      auto &fragment = metadata->manifest.fragments[n];
      fragment.placement.node = flat::NodeId(100 + n);
      metadata->allocations[n].fragment = fragment;
    }
  }
  for (const auto &fragment : metadata->manifest.fragments) EXPECT_EQ(fragment.integrity.blockCount, 16);
  auto slot = f.run([&](Tx &t) { return detail::EcFileTreeTestAccess::assemble(t, f.birth, *metadata); });
  ASSERT_OK(slot);
  auto root = f.root();
  ASSERT_OK(root);
  auto edit = f.edit(*root);
  edit.replacement = *slot;
  edit.visibleLength = slot->logicalLength;
  ASSERT_OK(f.apply(edit, true));
  root = f.root();
  ASSERT_OK(root);
  flat::UserInfo user(f.birth.creator.uid, flat::Gid(103));
  EcFileOpenIntent opening;
  opening.object = f.birth.object;
  opening.birth = f.birth.createRequest;
  opening.owner = f.birth.creator;
  opening.session = Uuid::random();
  opening.openRequest = Uuid::random();
  opening.rights = kEcSessionRead | kEcSessionWrite;
  ASSERT_OK(f.run([&](Tx &t) -> CoTryTask<Void> {
    auto old = co_await Inode::load(t, f.birth.object.inode);
    CO_RETURN_ON_ERROR(old);
    if (*old) co_return makeError(StatusCode::kTokenDuplicated);
    EcManifestLayoutV1 ec;
    ec.incarnation = f.birth.object.incarnation;
    ec.shardBytes = f.birth.shardBytes;
    Layout layout{ChainTableId(0), ChainTableVersion(0), 0, 0, ec};
    auto inode =
        Inode::newFile(f.birth.object.inode, Acl(user.uid, user.gid, Permission(0600)), layout, UtcClock::now());
    inode.asFile().length = root->visibleLength;
    CO_RETURN_ON_ERROR(co_await inode.store(t));
    auto object = co_await EcCatalog::getObject(t, f.birth.object);
    CO_RETURN_ON_ERROR(object);
    object->nextGeneration = object->nextRevision = 2;
    CO_RETURN_ON_ERROR(co_await store(t, objectKey(kv::KeyPrefix::EcObject, f.birth.object), *object));
    auto opened = co_await EcFileSessionCatalog::open(t, user, opening);
    CO_RETURN_ON_ERROR(opened);
    co_return Void{};
  }));
  intent.object = f.birth.object;
  intent.owner = f.birth.creator;
  intent.session = opening.session;
  intent.request = Uuid::random();
  intent.operation = Uuid::random();
  intent.child = Uuid::random();
  intent.sourcePin = Uuid::random();
  intent.expectedRoot = root->root;
  intent.expectedSequence = root->sequence;
  intent.expectedEpoch = root->epoch;
  intent.replacementMask = mask;
  intent.selection.planId = Uuid::random();
  intent.selection.maxBlocksInFlight = 4;
  for (size_t n = 0; n < 10; ++n) intent.selection.sourceOrder[n] = uint8_t(n + 2);
  for (auto &id : intent.nodeIds) id = Uuid::random();
  original = std::move(*metadata);
}

TEST_F(TestEcFileTree, ReadOnlySharedRepairLayoutKeepsEveryOriginAndRejectsMixedFailureDomains) {
  if (!std::getenv("EC_CATALOG_TEST_CLUSTER")) GTEST_SKIP() << "private FDB is required";
  for (uint16_t mask : {1, 3}) {
    Fixture f;
    f.birth.allowColocated = mask != 1;
    EcFileRepairIntent i;
    detail::EcTreeTestMetadata original;
    ASSERT_NO_FATAL_FAILURE(prepareRepairFixture(f, mask, i, original));
    auto accepted = f.runProfile([&](Tx &t) { return EcFileRepairCatalog::begin(t, i); }, Tx::Profile::Repair);
    ASSERT_OK(accepted);
    std::array<EcRepairLayoutProposal, 2> proposals{};
    const size_t missing = mask == 1 ? 1 : 2;
    for (size_t j = 0; j < missing; ++j) {
      proposals[j].allocation = Uuid::random();
      proposals[j].endpoint = {{storage::ChainId(300 + j), storage::TargetId(400 + j), flat::NodeId(19)},
                               Uuid::random(), Uuid::random()};
    }
    auto preview = [&](const auto &next) {
      return f.runProfile([&](Tx &t) { return EcFileRepairCatalog::previewSharedLayout(t, i.owner, i.object, i.child, next); },
                          Tx::Profile::Repair);
    };
    auto layout = preview(proposals);
    ASSERT_OK(layout);
    EXPECT_EQ(f.lastUsage.mutationBytes, 0u);
    const auto prefix = "shared_layout_" + std::to_string(missing) + "_";
    RecordProperty(prefix + "key_operations", std::to_string(f.lastUsage.keyOperations));
    RecordProperty(prefix + "read_bytes", std::to_string(f.lastUsage.readBytes));
    RecordProperty(prefix + "mutation_bytes", std::to_string(f.lastUsage.mutationBytes));
    ASSERT_EQ(layout->replacementMask, mask);
    EXPECT_NE(layout->digest, storage::EcSha256{});
    EXPECT_EQ(layout->target.slot.revision, accepted->child.targetRevision);
    EXPECT_EQ(layout->target.slot.generation, original.manifest.generation);
    EXPECT_EQ(layout->target.slot.contentSha256, original.contentSha256);
    for (size_t j = 0; j < layout->allocations.size(); ++j) {
      if (j >= missing) {
        EXPECT_EQ(layout->allocations[j], original.allocations[j]);
      } else {
        const auto &a = layout->allocations[j];
        EXPECT_EQ(a.fragment.identity.allocation, proposals[j].allocation);
        EXPECT_EQ(a.fragment.operation, i.child);
        EXPECT_EQ(a.endpoint(), proposals[j].endpoint);
        EXPECT_EQ(a.fragment.integrity, original.allocations[j].fragment.integrity);
      }
    }
    auto retry = preview(proposals);
    ASSERT_OK(retry);
    EXPECT_EQ(retry->digest, layout->digest);
    auto changed = proposals;
    changed[0].endpoint.targetIncarnation = Uuid::random();
    auto changedLayout = preview(changed);
    ASSERT_OK(changedLayout);
    EXPECT_NE(changedLayout->digest, layout->digest);
    auto collision = proposals;
    collision[0].endpoint.placement.chain = original.allocations[11].fragment.placement.chain;
    ASSERT_ERROR(preview(collision), StatusCode::kInvalidArg);
    collision = proposals;
    collision[0].endpoint.placement.target = original.allocations[11].fragment.placement.target;
    ASSERT_ERROR(preview(collision), StatusCode::kInvalidArg);
    if (!f.birth.allowColocated) {
      collision = proposals;
      collision[0].endpoint.placement.node = original.allocations[11].fragment.placement.node;
      ASSERT_ERROR(preview(collision), StatusCode::kInvalidArg);
    }
    collision = proposals;
    collision[0].allocation = original.allocations[11].fragment.identity.allocation;
    ASSERT_ERROR(preview(collision), StatusCode::kInvalidArg);
    collision = proposals;
    collision[1].allocation = collision[0].allocation;
    ASSERT_ERROR(preview(collision), StatusCode::kInvalidArg);
    auto impostor = i.owner;
    impostor.client = Uuid::random();
    ASSERT_ERROR(f.runProfile([&](Tx &t) {
      return EcFileRepairCatalog::previewSharedLayout(t, impostor, i.object, i.child, proposals);
    }, Tx::Profile::Repair), MetaCode::kNoPermission);
    auto unchanged = f.root();
    ASSERT_OK(unchanged);
    EXPECT_EQ(unchanged->root, i.expectedRoot);
    auto ref = f.run([&](Tx &t) { return EcCatalog::getFragmentRef(t, original.manifest.fragments[11].identity); });
    ASSERT_OK(ref);
    EXPECT_EQ(ref->references, 1u);
    EcFileExecutionCatalog::TrustedPool legacy;
    for (size_t j = 0; j < legacy.size(); ++j)
      legacy[j] = {{storage::ChainId(500 + j), storage::TargetId(600 + j), flat::NodeId(700 + j)},
                   Uuid::random(), Uuid::random()};
    ASSERT_OK(f.runProfile([&](Tx &t) {
      return EcFileExecutionCatalog::reserveExecution(t, i.owner, i.object, i.child, legacy, 0, EcFileExecutionOwner::Repair);
    }, Tx::Profile::Repair));
    ASSERT_ERROR(preview(proposals), StatusCode::kTokenStale);
    ASSERT_OK(f.runProfile([&](Tx &t) { return EcFileRepairCatalog::abort(t, i.owner, i.object, i.operation); },
                           Tx::Profile::Repair));
    ASSERT_ERROR(preview(proposals), StatusCode::kTokenStale);
  }
}

TEST_F(TestEcFileTree, SharedRepairChoiceAndAbortConflictInBothCommitOrders) {
  if (!std::getenv("EC_CATALOG_TEST_CLUSTER")) GTEST_SKIP() << "private FDB is required";
  for (const bool choiceFirst : {false, true}) {
    Fixture f;
    EcFileRepairIntent i;
    detail::EcTreeTestMetadata original;
    ASSERT_NO_FATAL_FAILURE(prepareRepairFixture(f, 1, i, original));
    auto run = [&](auto fn) { return f.runProfile(fn, Tx::Profile::Repair); };
    ASSERT_OK(run([&](Tx &t) { return EcFileRepairCatalog::begin(t, i); }));
    std::array<EcRepairLayoutProposal, 2> p{};
    p[0].allocation = Uuid::random();
    p[0].endpoint = {
        {storage::ChainId(300), storage::TargetId(400), flat::NodeId(19)}, Uuid::random(), Uuid::random()};
    auto choose = [&](Tx &t) { return EcFileRepairCatalog::chooseSharedLayout(t, i.owner, i.object, i.child, p); };
    auto abort = [&](Tx &t) { return EcFileRepairCatalog::abort(t, i.owner, i.object, i.operation); };
    auto a = f.engine->createReadWriteTransaction(), b = f.engine->createReadWriteTransaction();
    Tx select(*a, Tx::Profile::Repair), cancel(*b, Tx::Profile::Repair);
    auto planned = blockingWait(choose(select));
    ASSERT_OK(planned);
    auto aborted = blockingWait(abort(cancel));
    ASSERT_OK(aborted);
    ASSERT_OK(blockingWait((choiceFirst ? select : cancel).commit()));
    ASSERT_ERROR(blockingWait((choiceFirst ? cancel : select).commit()), TransactionCode::kConflict);
    ASSERT_OK(run(abort));
    auto recovered = run(choose);
    auto key = ec_tree_detail::allocationKey(kv::KeyPrefix::EcFileExecutionAllocation,
                                             planned->allocations[0].fragment.identity);
    ASSERT_OK(key);
    auto claim = run([&](Tx &t) { return ec_tree_detail::load<EcFileExecutionAllocation>(t, *key); });
    ASSERT_OK(claim);
    if (choiceFirst) {
      ASSERT_OK(recovered);
      EXPECT_EQ(recovered->digest, planned->digest);
      EXPECT_EQ(recovered->activeNewAllocations, 0);
      ASSERT_TRUE(*claim);
      EXPECT_FALSE((**claim).active);
    } else {
      ASSERT_ERROR(recovered, StatusCode::kTokenStale);
      EXPECT_FALSE(*claim);
      auto lookup = run([&](Tx &t) { return EcFileRepairCatalog::getSharedLayout(t, i.owner, i.object, i.child); });
      ASSERT_ERROR(lookup, MetaCode::kNotFound);
    }
  }
}

TEST_F(TestEcFileTree, ExclusiveSharedRepairChoiceSurvivesConflictsAndLostCommitResponse) {
  if (!std::getenv("EC_CATALOG_TEST_CLUSTER")) GTEST_SKIP() << "private FDB is required";
  for (int scenario = 0; scenario < 3; ++scenario) {
    const bool sharedCompetitor = scenario == 2;
    const bool legacyWins = scenario == 1;
    Fixture f;
    EcFileRepairIntent i;
    detail::EcTreeTestMetadata original;
    ASSERT_NO_FATAL_FAILURE(prepareRepairFixture(f, sharedCompetitor ? 1 : 3, i, original));
    ASSERT_OK(f.runProfile([&](Tx &t) { return EcFileRepairCatalog::begin(t, i); }, Tx::Profile::Repair));
    const size_t missing = sharedCompetitor ? 1 : 2;
    using Proposals = std::array<EcRepairLayoutProposal, 2>;
    Proposals first{}, second{};
    for (size_t j = 0; j < missing; ++j) {
      first[j].allocation = Uuid::random();
      first[j].endpoint = {{storage::ChainId(300 + j), storage::TargetId(400 + j), flat::NodeId(19)},
                           Uuid::random(), Uuid::random()};
      second[j] = first[j];
      second[j].allocation = Uuid::random();
    }
    EcFileExecutionCatalog::TrustedPool pool;
    for (size_t j = 0; j < pool.size(); ++j)
      pool[j] = {{storage::ChainId(500 + j), storage::TargetId(600 + j), flat::NodeId(700 + j)},
                 Uuid::random(), Uuid::random()};
    // One old shard retains the same inactive origin row a prior published
    // execution leaves behind. The remaining source metadata is assembled by
    // the tree fixture. Selection/abort may touch none of these old origins.
    const auto &prior = original.allocations[11];
    EcFileExecutionAllocation historical;
    historical.object = i.object;
    historical.child = prior.fragment.operation;
    historical.allocation.identity = prior.fragment.identity;
    historical.allocation.operation = prior.fragment.operation;
    historical.allocation.endpoint = prior.endpoint();
    historical.allocation.writer = prior.writer;
    historical.active = false;
    auto historicalKey = ec_tree_detail::allocationKey(kv::KeyPrefix::EcFileExecutionAllocation, prior.fragment.identity);
    ASSERT_OK(historicalKey);
    ASSERT_OK(f.runProfile([&](Tx &t) { return store(t, *historicalKey, historical); }, Tx::Profile::Repair));
    auto choose = [&](Tx &t, Proposals proposals) {
      return EcFileRepairCatalog::chooseSharedLayout(t, i.owner, i.object, i.child, std::move(proposals));
    };
    auto legacy = [&](Tx &t) {
      return EcFileExecutionCatalog::reserveExecution(t, i.owner, i.object, i.child, pool, 0, EcFileExecutionOwner::Repair);
    };
    auto observe = [&](Tx &t) { return EcFileRepairCatalog::getSharedLayout(t, i.owner, i.object, i.child); };
    auto local = [&](auto fn) { return f.runProfile(fn, Tx::Profile::Repair); };
    auto firstRaw = f.engine->createReadWriteTransaction();
    auto otherRaw = f.engine->createReadWriteTransaction();
    Tx one(*firstRaw, Tx::Profile::Repair), two(*otherRaw, Tx::Profile::Repair);
    auto proposed = blockingWait(choose(one, first));
    ASSERT_OK(proposed);
    const auto prefix = "selection_" + std::to_string(scenario) + "_";
    RecordProperty(prefix + "read_bytes", std::to_string(one.usage().readBytes));
    RecordProperty(prefix + "mutation_bytes", std::to_string(one.usage().mutationBytes));
    if (sharedCompetitor) {
      auto other = blockingWait(choose(two, second));
      ASSERT_OK(other);
      EXPECT_NE(other->digest, proposed->digest);
    } else {
      ASSERT_OK(blockingWait(legacy(two)));
    }
    auto &winner = legacyWins ? two : one;
    auto lost = [&]() -> CoTryTask<Void> {
      CO_RETURN_ON_ERROR(co_await winner.commit());
      co_return makeError(TransactionCode::kMaybeCommitted, "discarded the actual FDB commit response");
    };
    ASSERT_ERROR(blockingWait(lost()), TransactionCode::kMaybeCommitted);
    ASSERT_ERROR(blockingWait((legacyWins ? one : two).commit()), TransactionCode::kConflict);
    if (legacyWins) {
      ASSERT_OK(local(legacy));
      ASSERT_ERROR(local([&](Tx &t) { return choose(t, second); }), StatusCode::kTokenMismatch);
      auto rejected = ec_tree_detail::allocationKey(kv::KeyPrefix::EcFileExecutionAllocation,
                                                    proposed->allocations[0].fragment.identity);
      ASSERT_OK(rejected);
      auto ghost = local([&](Tx &t) { return t.get(*rejected); });
      ASSERT_OK(ghost);
      EXPECT_FALSE(*ghost);
      continue;
    }
    auto recovered = local(observe);
    ASSERT_OK(recovered);
    EXPECT_EQ(recovered->digest, proposed->digest);
    EXPECT_EQ(recovered->activeNewAllocations, missing);
    auto replay = local([&](Tx &t) { return choose(t, second); });
    ASSERT_OK(replay);
    EXPECT_EQ(replay->digest, proposed->digest);
    EXPECT_EQ(f.lastUsage.mutationBytes, 0u);
    ASSERT_ERROR(local(legacy), StatusCode::kTokenMismatch);
    ASSERT_ERROR(local([&](Tx &t) { return EcFileExecutionCatalog::bindRepairOutput(t, i.owner, i.object, i.child); }),
                 StatusCode::kTokenMismatch);
    ASSERT_ERROR(local([&](Tx &t) { return EcFileExecutionCatalog::reserveIssuance(t, i.owner, i.object, i.child); }),
                 StatusCode::kTokenMismatch);
    const auto executionKey = idKey(kv::KeyPrefix::EcFileExecution, i.object, i.child);
    // Exact canonical decoder used by the old W1 get()/resume path.
    ASSERT_ERROR(local([&](Tx &t) { return ec_tree_detail::require<EcFileExecutionRecord>(t, executionKey); }),
                 StatusCode::kDataCorruption);
    for (size_t j = 0; j < recovered->allocations.size(); ++j) {
      const auto &a = recovered->allocations[j];
      auto holdKey = ec_tree_detail::allocationKey(kv::KeyPrefix::EcFileExecutionAllocation, a.fragment.identity);
      ASSERT_OK(holdKey);
      auto hold = local([&](Tx &t) { return ec_tree_detail::load<EcFileExecutionAllocation>(t, *holdKey); });
      ASSERT_OK(hold);
      if (j < missing) {
        ASSERT_TRUE(*hold);
        EXPECT_TRUE((**hold).active);
        auto bindingKey = ec_tree_detail::allocationKey(kv::KeyPrefix::EcV2Allocation, a.fragment.identity);
        ASSERT_OK(bindingKey);
        auto binding = local([&](Tx &t) { return t.get(*bindingKey); });
        ASSERT_OK(binding);
        EXPECT_FALSE(*binding);
      } else {
        if (j == 11) {
          ASSERT_TRUE(*hold);
          EXPECT_TRUE(same(**hold, historical));
        } else {
          EXPECT_FALSE(*hold);
        }
        EXPECT_EQ(a, original.allocations[j]);
      }
    }
    auto selectedId = recovered->allocations[0].fragment.identity;
    ASSERT_ERROR(local([&](Tx &t) { return EcFileExecutionCatalog::requireUnheld(t, i.object, selectedId); }),
                 StatusCode::kTokenStale);
    auto corrupt = local([&](Tx &t) -> CoTryTask<EcFileRepairLayout> {
      auto bytes = co_await t.get(executionKey);
      CO_RETURN_ON_ERROR(bytes);
      if (!*bytes) co_return makeError(MetaCode::kNotFound);
      auto damaged = std::string(**bytes);
      damaged.back() ^= 1;
      CO_RETURN_ON_ERROR(co_await t.set(executionKey, damaged));
      co_return co_await observe(t);
    });
    ASSERT_ERROR(corrupt, StatusCode::kDataCorruption);
    auto selectedBytes = local([&](Tx &t) { return t.get(executionKey); });
    ASSERT_OK(selectedBytes);
    ASSERT_TRUE(*selectedBytes);
    size_t retainedBytes = executionKey.size() + (**selectedBytes).size();
    for (size_t j = 0; j < missing; ++j) {
      auto key = ec_tree_detail::allocationKey(kv::KeyPrefix::EcFileExecutionAllocation,
                                               recovered->allocations[j].fragment.identity);
      ASSERT_OK(key);
      auto row = local([&](Tx &t) { return t.get(*key); });
      ASSERT_OK(row);
      ASSERT_TRUE(*row);
      retainedBytes += key->size() + (**row).size();
    }
    RecordProperty(prefix + "exclusive_choice_and_holds_bytes", std::to_string(retainedBytes));
    auto abort = [&](Tx &t) { return EcFileRepairCatalog::abort(t, i.owner, i.object, i.operation); };
    ASSERT_OK(local(abort));
    auto terminal = local(observe);
    ASSERT_OK(terminal);
    EXPECT_EQ(terminal->activeNewAllocations, 0u);
    EXPECT_EQ(terminal->digest, proposed->digest);
    ASSERT_OK(local([&](Tx &t) { return EcFileExecutionCatalog::requireUnheld(t, i.object, selectedId); }));
    ASSERT_OK(local(abort));
    EXPECT_EQ(f.lastUsage.mutationBytes, 0u);
    ASSERT_ERROR(local(legacy), StatusCode::kTokenMismatch);
    auto originalRef = local([&](Tx &t) { return EcCatalog::getFragmentRef(t, original.manifest.fragments[11].identity); });
    ASSERT_OK(originalRef);
    EXPECT_EQ(originalRef->references, 1u);
    auto after = local([&](Tx &t) {
      return ec_tree_detail::require<EcFileExecutionAllocation>(t, *historicalKey);
    });
    ASSERT_OK(after);
    EXPECT_TRUE(same(*after, historical));
  }
}

void checkIssuanceConflicts(Fixture &f, const EcFileRepairIntent &intent, const detail::EcTreeTestMetadata &original,
                            auto issue, auto sequence) {
  const auto pin = idKey(kv::KeyPrefix::EcTreeSourcePin, intent.object, intent.sourcePin);
  const auto output = idKey(kv::KeyPrefix::EcFileExecution, intent.object, intent.child);
  std::vector<String> keys{pin, output, manifestKey(kv::KeyPrefix::EcManifest, intent.object, intent.stripe,
                                                   original.manifest.revision)};
  // Even the two originals outside the selected ten are pinned until release.
  for (const auto &a : original.allocations) {
    auto key = allocationKey(kv::KeyPrefix::EcTreeSourceAllocation, a.fragment.identity);
    ASSERT_OK(key);
    keys.push_back(*key);
  }
  for (const auto mode : {Tx::SourceAccountReads::Points, Tx::SourceAccountReads::BoundedSpan}) {
    SCOPED_TRACE(static_cast<int>(mode));
    for (const auto &key : keys) {
      SCOPED_TRACE(&key - keys.data());
      auto value = f.runProfile([&](Tx &t) { return t.get(key); });
      ASSERT_OK(value);
      ASSERT_TRUE(*value);
      auto inner = f.engine->createReadWriteTransaction();
      Tx tx(*inner, Tx::Profile::Repair, mode);
      auto pending = blockingWait(issue(tx));
      ASSERT_OK(pending);
      ASSERT_EQ(sequence(*pending), 2);
      ASSERT_OK(f.runProfile([&](Tx &t) { return t.clear(key); }));
      ASSERT_ERROR(blockingWait(tx.commit()), TransactionCode::kConflict);
      tx.reset();
      // A retry while the key is missing must never reuse the previous read.
      ASSERT_FALSE(blockingWait(issue(tx)));
      ASSERT_OK(f.runProfile([&](Tx &t) { return t.set(key, **value); }));
    }
  }
}

void recordRepairBudget(const std::string &prefix, const Tx::Usage &usage) {
  ::testing::Test::RecordProperty(prefix + "key_operations", std::to_string(usage.keyOperations));
  ::testing::Test::RecordProperty(prefix + "read_bytes", std::to_string(usage.readBytes));
  ::testing::Test::RecordProperty(prefix + "mutation_bytes", std::to_string(usage.mutationBytes));
  ::testing::Test::RecordProperty(prefix + "conflict_bytes", std::to_string(usage.conflictBytes));
  EXPECT_LE(usage.totalBytes(), 2u << 20);
  EXPECT_LE(usage.keyOperations, 8192);
}

template <class Catalog>
void checkDrainAckBatches(Fixture &f,
                          const EcFileRepairIntent &i,
                          const Uuid &authority,
                          std::span<const EcV2PhysicalEndpoint> expected) {
  folly::test::TemporaryDirectory keys;
  const auto path = keys.path() / "control.key";
  const std::string raw(32, 'D');
  std::ofstream(path.string(), std::ios::binary) << raw;
  ASSERT_EQ(::chmod(path.c_str(), 0600), 0);
  auto key = storage::EcScopeControlKey::loadFile(path.string());
  ASSERT_OK(key);
  const auto revoke = Uuid::random();
  auto closing = f.runProfile(
      [&](Tx &t) { return Catalog::startCancelClosing(t, i.owner, i.object, i.child, authority, revoke); },
      Tx::Profile::Repair);
  ASSERT_OK(closing);
  const size_t count = closing->identity.endpoints.count;
  ASSERT_EQ(count, expected.size());
  ASSERT_LE(count, closing->identity.endpoints.endpoints.size());
  ASSERT_EQ(closing->identity.clusterAuthority, authority);
  ASSERT_EQ(closing->identity.revocationId, revoke);
  ASSERT_EQ(closing->identity.scopeId, i.child);
  std::vector<EcIndexedDrainAck> replies;
  for (size_t n = 0; n < count; ++n) {
    ASSERT_EQ(closing->identity.endpoints.endpoints[n], expected[n]);
    auto reply = gcBudgetObservation(*closing, n, **key, raw);
    ASSERT_OK(reply);
    replies.push_back({n, std::move(*reply)});
  }
  using Batch = std::span<const EcIndexedDrainAck>;
  using Reads = EcFileExecutionCatalog::AckReads;
  const auto write = [&](Tx &t, Batch batch, Reads mode = Reads::BoundedSpan) {
    if constexpr (std::is_same_v<Catalog, EcFileExecutionCatalog>) {
      return Catalog::recordAcks(t, i.owner, i.object, i.child, **key, batch, mode);
    } else {
      return Catalog::recordAcks(t, i.owner, i.object, i.child, **key, batch);
    }
  };
  const auto persist = [&](Batch batch) {
    return f.runProfile([&](Tx &t) { return write(t, batch); }, Tx::Profile::Repair);
  };
  const auto finish = [&] {
    return f.runProfile([&](Tx &t) { return Catalog::finishDrain(t, i.owner, i.object, i.child, **key); },
                        Tx::Profile::Repair);
  };

  // Keep the same fenced child and revocation. Each synthetic receipt is
  // valid for its own key, including one for a previously untouched slot.
  const auto checkKeyChange = [&](const EcV2DrainRecord &before) {
    const auto otherPath = keys.path() / "rotated.key";
    const std::string otherBytes(32, 'K');
    std::ofstream(otherPath.string(), std::ios::binary) << otherBytes;
    ASSERT_EQ(::chmod(otherPath.c_str(), 0600), 0);
    auto other = storage::EcScopeControlKey::loadFile(otherPath.string());
    ASSERT_OK(other);
    ASSERT_TRUE(before.observations[0]);
    if (count > 1) ASSERT_FALSE(before.observations[count - 1]);
    for (const size_t n : {count - 1, size_t{0}}) {
      SCOPED_TRACE(n);
      auto ack = gcBudgetObservation(*closing, n, **other, otherBytes);
      ASSERT_OK(ack);
      ASSERT_OK(EcVerifiedDrainAck::verify(**other, *closing, n, ack->request, ack->ack));
      ASSERT_ERROR(EcVerifiedDrainAck::verify(**key, *closing, n, ack->request, ack->ack),
                   StatusCode::kAuthenticationFail);
      const EcIndexedDrainAck one{n, *ack};
      auto rejected = f.runProfile([&](Tx &t) {
        if constexpr (std::is_same_v<Catalog, EcFileExecutionCatalog>) {
          return Catalog::recordAcks(t, i.owner, i.object, i.child, **other, Batch(&one, 1), Reads::BoundedSpan);
        } else {
          return Catalog::recordAcks(t, i.owner, i.object, i.child, **other, Batch(&one, 1));
        }
      }, Tx::Profile::Repair);
      if (rejected) {
        ASSERT_EQ(f.lastUsage.mutationBytes != 0, n != 0);
        FAIL() << "accepted a new control key after the first durable receipt";
      }
      ASSERT_ERROR(rejected, StatusCode::kAuthenticationFail);
      ASSERT_EQ(f.lastUsage.mutationBytes, 0);
      if (n == 0) break;
    }
    // Replaying terminal evidence via the retirement path must not bypass
    // validation. With the original key this is a no-op, even without lookup.
    auto retire = [&](const storage::EcScopeControlKey &current) {
      return f.runProfile([&](Tx &t) {
        return Catalog::recordRetirement(t, i.owner, i.object, i.child, 0, current);
      }, Tx::Profile::Repair);
    };
    ASSERT_ERROR(retire(**other), StatusCode::kAuthenticationFail);
    ASSERT_EQ(f.lastUsage.mutationBytes, 0);
    auto replay = retire(**key);
    ASSERT_OK(replay);
    ASSERT_EQ(f.lastUsage.mutationBytes, 0);
    EXPECT_TRUE(same(*replay, before));
  };

  auto copy = *closing;
  ASSERT_ERROR(persist({}), StatusCode::kInvalidArg);
  ASSERT_ERROR(finish(), StatusCode::kTokenStale);
  if (i.version == kEcSharedFileRepairVersion) {
    // V2 grants the child scope only to replacements. The ten sources
    // remain under the separate read pin and must not appear in this drain.
    ASSERT_EQ(count, i.replacementMask == 1 ? 1u : 2u);
    const auto last = count - 1;
    auto invalid = replies;
    invalid.push_back(replies[0]);
    ASSERT_ERROR(persist(invalid), StatusCode::kInvalidArg);
    invalid = replies;
    invalid[last].index = count;
    ASSERT_ERROR(persist(invalid), StatusCode::kInvalidArg);
    auto other = *closing;
    other.identity.revocationId = Uuid::random();
    auto unrelated = gcBudgetObservation(other, last, **key, raw);
    ASSERT_OK(unrelated);
    invalid = replies;
    invalid[last].observation = *unrelated;
    auto check = f.engine->createReadWriteTransaction();
    ASSERT_TRUE(check);
    ASSERT_ERROR(blockingWait(mergeEcDrainAcks(*check, copy, **key, invalid)), StatusCode::kTokenMismatch);
    ASSERT_TRUE(same(copy, *closing));
    ASSERT_ERROR(persist(invalid), StatusCode::kTokenMismatch);
    ASSERT_EQ(f.lastUsage.mutationBytes, 0);

    auto rawTx = f.engine->createReadWriteTransaction();
    Tx pending(*rawTx, Tx::Profile::Repair);
    ASSERT_OK(blockingWait(write(pending, replies)));
    auto first = persist(Batch(replies).first(1));
    ASSERT_OK(first);
    ASSERT_GT(f.lastUsage.mutationBytes, 0);
    ASSERT_TRUE(first->observations[0]);
    ASSERT_ERROR(blockingWait(pending.commit()), TransactionCode::kConflict);
    ASSERT_NO_FATAL_FAILURE(checkKeyChange(*first));
    if (count == 2) {
      ASSERT_FALSE(first->observations[1]);
      ASSERT_ERROR(finish(), StatusCode::kTokenStale);
    }
    auto later = gcBudgetObservation(*closing, 0, **key, raw);
    ASSERT_OK(later);
    replies[0].observation = *later;
    auto merged = persist(replies);
    ASSERT_OK(merged);
    ASSERT_EQ(f.lastUsage.mutationBytes != 0, count == 2);
    ASSERT_TRUE(merged->observations[0]);
    EXPECT_TRUE(same(*merged->observations[0], *first->observations[0]));
    if (count == 2) {
      ASSERT_TRUE(merged->observations[1]);
      EXPECT_TRUE(same(*merged->observations[1], replies[1].observation));
    }
    ASSERT_ERROR(persist(invalid), StatusCode::kTokenMismatch);
    auto replay = persist(replies);
    ASSERT_OK(replay);
    EXPECT_EQ(f.lastUsage.mutationBytes, 0);
    EXPECT_TRUE(same(*replay, *merged));
    ASSERT_OK(finish());
    return;
  }

  ASSERT_GE(count, 11);
  const auto first = Batch(replies).first(8);
  ASSERT_ERROR(persist(Batch(replies).first(9)), StatusCode::kInvalidArg);
  replies[7].index = 0;
  ASSERT_ERROR(persist(first), StatusCode::kInvalidArg);
  replies[7].index = count;
  ASSERT_ERROR(persist(first), StatusCode::kInvalidArg);
  replies[7].index = 8;
  auto check = f.engine->createReadWriteTransaction();
  ASSERT_TRUE(check);
  ASSERT_ERROR(blockingWait(mergeEcDrainAcks(*check, copy, **key, first)), StatusCode::kTokenMismatch);
  ASSERT_TRUE(same(copy, *closing));
  ASSERT_ERROR(persist(first), StatusCode::kTokenMismatch);
  ASSERT_EQ(f.lastUsage.mutationBytes, 0);
  replies[7].index = 7;

  // Two verifiers race on 0..7 and 4..9. Only the first transaction may
  // commit at its old read version. A retry must preserve the winner's ACKs.
  auto rawTx = f.engine->createReadWriteTransaction();
  Tx pending(*rawTx, Tx::Profile::Repair);
  auto overlap = Batch(replies).subspan(4, 6);
  ASSERT_OK(blockingWait(write(pending, overlap, Reads::Points)));
  auto accepted = persist(first);
  ASSERT_OK(accepted);
  ASSERT_GT(f.lastUsage.mutationBytes, 0);
  ASSERT_ERROR(blockingWait(pending.commit()), TransactionCode::kConflict);
  ASSERT_NO_FATAL_FAILURE(checkKeyChange(*accepted));
  // Drop the commit result from the writer's perspective. Even a new valid
  // observation with a different boot nonce cannot replace a terminal ACK.
  auto renewed = gcBudgetObservation(*closing, 7, **key, raw);
  ASSERT_OK(renewed);
  replies[7].observation = *renewed;
  auto replay = persist(first);
  ASSERT_OK(replay);
  EXPECT_EQ(f.lastUsage.mutationBytes, 0);
  EXPECT_TRUE(same(*replay, *accepted));
  replies[7].observation.ack = replies[6].observation.ack;
  ASSERT_FALSE(persist(overlap));
  ASSERT_EQ(f.lastUsage.mutationBytes, 0);
  replies[7].observation = *renewed;
  auto merged = persist(overlap);
  ASSERT_OK(merged);
  ASSERT_GT(f.lastUsage.mutationBytes, 0);
  for (size_t n = 0; n < 10; ++n) {
    ASSERT_TRUE(merged->observations[n]);
    if (n < 8) {
      ASSERT_TRUE(accepted->observations[n]);
      EXPECT_TRUE(same(*merged->observations[n], *accepted->observations[n]));
    }
  }
  for (size_t n = 10; n < count; n += 8) {
    ASSERT_ERROR(finish(), StatusCode::kTokenStale);
    ASSERT_OK(persist(Batch(replies).subspan(n, std::min<size_t>(8, count - n))));
  }
  ASSERT_OK(finish());
}

TEST_F(TestEcFileTree, RealFdbRepairIssuanceConflictsWithEverySourceHoldAndRetriesFromStorage) {
  if (!std::getenv("EC_CATALOG_TEST_CLUSTER")) GTEST_SKIP() << "private FDB is required";
  using Execution = EcFileExecutionCatalog;
  Fixture f;
  EcFileRepairIntent intent;
  detail::EcTreeTestMetadata original;
  ASSERT_NO_FATAL_FAILURE(prepareRepairFixture(f, 3, intent, original));
  std::swap(intent.selection.sourceOrder.front(), intent.selection.sourceOrder.back());
  ASSERT_OK(f.runProfile([&](Tx &t) { return EcFileRepairCatalog::begin(t, intent); }, Tx::Profile::Repair));
  Execution::TrustedPool fresh;
  for (size_t n = 0; n < fresh.size(); ++n)
    fresh[n] = {{storage::ChainId(300 + n), storage::TargetId(400 + n), flat::NodeId(19)},
                Uuid::random(), Uuid::random()};
  auto first = f.runProfile(
      [&](Tx &t) -> CoTryTask<EcFileExecutionObservation> {
        auto reserved = co_await Execution::reserveExecution(
            t, intent.owner, intent.object, intent.child, fresh, 0, EcFileExecutionOwner::Repair);
        CO_RETURN_ON_ERROR(reserved);
        co_return co_await Execution::bindRepairOutput(t, intent.owner, intent.object, intent.child);
      },
      Tx::Profile::Repair);
  ASSERT_OK(first);
  recordRepairBudget("repair_bind_", f.lastUsage);
  ASSERT_EQ(first->record.issuanceSequence, 1);
  ASSERT_EQ(first->record.endpoints.count, 22);
  const auto issue = [&](Tx &t) { return Execution::reserveIssuance(t, intent.owner, intent.object, intent.child); };
  ASSERT_NO_FATAL_FAILURE(checkIssuanceConflicts(f, intent, original, issue,
                                                 [](const auto &o) { return o.record.issuanceSequence; }));
  const auto pin = idKey(kv::KeyPrefix::EcTreeSourcePin, intent.object, intent.sourcePin);
  auto next = f.runProfile(issue, Tx::Profile::Repair);
  ASSERT_OK(next);
  recordRepairBudget("repair_renew_", f.lastUsage);
  ASSERT_EQ(next->record.issuanceSequence, 2);
  ASSERT_TRUE(same(next->record.endpoints, first->record.endpoints));
  ASSERT_EQ(next->record.planDigest, first->record.planDigest);
  auto held = f.runProfile([&](Tx &t) { return require<EcTreeSourcePinRecord>(t, pin); });
  ASSERT_OK(held);
  ASSERT_EQ(held->issuanceSequence, 2);
  // Both records exist here. Their disagreement is not an empty reservation.
  ++held->issuanceSequence;
  ASSERT_OK(f.runProfile([&](Tx &t) { return store(t, pin, *held); }));
  ASSERT_ERROR(f.runProfile(issue, Tx::Profile::Repair), StatusCode::kDataCorruption);
  --held->issuanceSequence;
  ASSERT_OK(f.runProfile([&](Tx &t) { return store(t, pin, *held); }));
  auto restored = f.runProfile(issue, Tx::Profile::Repair);
  ASSERT_OK(restored);
  ASSERT_EQ(restored->record.issuanceSequence, 3);
  std::vector<EcV2PhysicalEndpoint> expected(fresh.begin(), fresh.end());
  for (auto index : intent.selection.sourceOrder) expected.push_back(original.allocations[index].endpoint());
  ASSERT_EQ(expected.size(), 22u);
  ASSERT_NO_FATAL_FAILURE(checkDrainAckBatches<Execution>(f, intent, Uuid::random(), expected));
}

TEST_F(TestEcFileTree, RealFdbSharedRepairRetainsSourceConflictsOnRenewal) {
  if (!std::getenv("EC_CATALOG_TEST_CLUSTER")) GTEST_SKIP() << "private FDB is required";
  for (const auto &[version, missing] : {std::pair{kEcSharedFileRepairVersion, 1u},
                                        std::pair{kEcSharedHelperRepairVersion, 1u},
                                        std::pair{kEcSharedFileRepairVersion, 2u},
                                        std::pair{kEcSharedHelperRepairVersion, 2u}}) {
    SCOPED_TRACE(version);
    SCOPED_TRACE(missing);
    Fixture f;
    detail::EcTreeTestMetadata original;
    EcFileRepairIntent intent;
    ASSERT_NO_FATAL_FAILURE(prepareRepairFixture(f, (1u << missing) - 1, intent, original));
    intent.version = version;
    intent.mode = version == kEcSharedHelperRepairVersion ? EcFileRepairMode::HelperChainDirect
                                                         : EcFileRepairMode::ClientPipeline;
    ASSERT_OK(f.runProfile([&](Tx &t) { return EcFileRepairCatalog::begin(t, intent); }, Tx::Profile::Repair));
    const auto authority = Uuid::random();
    std::array<EcRepairLayoutProposal, 2> proposals{};
    std::vector<EcV2PhysicalEndpoint> expected;
    if (version == kEcSharedHelperRepairVersion)
      for (auto index : intent.selection.sourceOrder) expected.push_back(original.allocations[index].endpoint());
    for (size_t j = 0; j < missing; ++j) {
      proposals[j].allocation = Uuid::random();
      proposals[j].endpoint = original.allocations[j].endpoint();
      expected.push_back(proposals[j].endpoint);
    }
    ASSERT_EQ(expected.size(), missing + (version == kEcSharedHelperRepairVersion ? 10u : 0u));
    const auto issue = [&](Tx &t) {
      return EcSharedRepairCatalog::reserveIssuance(t, intent.owner, intent.object, intent.child, authority, proposals);
    };
    const auto prefix = fmt::format("shared_v{}_{}", version, missing == 1 ? "" : "double_");
    auto first = f.runProfile(issue, Tx::Profile::Repair);
    ASSERT_OK(first);
    recordRepairBudget(prefix + "bind_", f.lastUsage);
    ASSERT_EQ(first->issuanceSequence, 1);
    ASSERT_NO_FATAL_FAILURE(checkIssuanceConflicts(f, intent, original, issue,
                                                   [](const auto &o) { return o.issuanceSequence; }));
    // A retry's suggested allocation cannot replace the first durable choice.
    proposals[0].allocation = Uuid::random();
    auto renewed = f.runProfile(issue, Tx::Profile::Repair);
    ASSERT_OK(renewed);
    recordRepairBudget(prefix + "renew_", f.lastUsage);
    ASSERT_EQ(renewed->issuanceSequence, 2);
    ASSERT_EQ(renewed->layout.digest, first->layout.digest);
    ASSERT_TRUE(same(renewed->sources, first->sources));
    ASSERT_TRUE(same(renewed->layout.allocations, first->layout.allocations));
    auto held = f.runProfile([&](Tx &t) {
      return require<EcTreeSourcePinRecord>(t, idKey(kv::KeyPrefix::EcTreeSourcePin, intent.object, intent.sourcePin));
    });
    ASSERT_OK(held);
    ASSERT_EQ(held->issuanceSequence, 2);
    ASSERT_NO_FATAL_FAILURE(checkDrainAckBatches<EcSharedRepairCatalog>(f, intent, authority, expected));
  }
}

TEST_F(TestEcFileTree, RealFdbSharedRepairRenewalChecksEveryInheritedTarget) {
  if (!std::getenv("EC_CATALOG_TEST_CLUSTER")) GTEST_SKIP() << "private FDB is required";
  for (const auto version : {kEcSharedFileRepairVersion, kEcSharedHelperRepairVersion}) {
    SCOPED_TRACE(version);
    Fixture f;
    detail::EcTreeTestMetadata original;
    EcFileRepairIntent i;
    ASSERT_NO_FATAL_FAILURE(prepareRepairFixture(f, 1, i, original));
    i.version = version;
    i.mode = version == kEcSharedHelperRepairVersion ? EcFileRepairMode::HelperChainDirect
                                                    : EcFileRepairMode::ClientPipeline;
    auto accepted = f.runProfile([&](Tx &t) { return EcFileRepairCatalog::begin(t, i); }, Tx::Profile::Repair);
    ASSERT_OK(accepted);
    const auto authority = Uuid::random();
    std::array<EcRepairLayoutProposal, 2> proposals{};
    proposals[0].allocation = Uuid::random();
    proposals[0].endpoint = {
        {storage::ChainId(300), storage::TargetId(400), flat::NodeId(19)}, Uuid::random(), Uuid::random()};
    auto issue = [&](Tx &t) {
      return EcSharedRepairCatalog::reserveIssuance(t, i.owner, i.object, i.child, authority, proposals);
    };
    auto first = f.runProfile(issue, Tx::Profile::Repair);
    ASSERT_OK(first);
    ASSERT_EQ(first->issuanceSequence, 1u);
    ASSERT_EQ(first->plan->targets().size(), 1u);
    ASSERT_EQ(first->plan->targets().front(), 0u);
    ASSERT_EQ(first->layout.allocations[0].endpoint(), proposals[0].endpoint);
    ASSERT_EQ(first->plan->healthy().size(), 10u);
    for (size_t n = 0; n < 10; ++n) ASSERT_EQ(first->plan->healthy()[n], n + 2);
    ASSERT_EQ(first->layout.allocations[1], original.allocations[1]);

    auto retire = [&](Tx &t, EcV2PhysicalEndpoint endpoint) -> CoTryTask<EcTargetRetirementRecord> {
      EcTargetRetirementIntent intent;
      intent.endpoint = endpoint;
      intent.authority = authority;
      intent.retirementId = Uuid::random();
      intent.owner = {flat::Uid(0), Uuid::random()};
      intent.requestId = Uuid::random();
      co_return co_await EcTargetRetirementCatalog::prepare(t, intent);
    };
    // Check the replacement and each selected source in separate discarded transactions.
    for (size_t n = 0; n < first->layout.allocations.size(); ++n) {
      if (n == 1) continue;
      SCOPED_TRACE(n);
      auto inner = f.engine->createReadWriteTransaction();
      Tx txn(*inner, Tx::Profile::Repair);
      ASSERT_OK(blockingWait(retire(txn, first->layout.allocations[n].endpoint())));
      const auto before = txn.usage().mutationBytes;
      ASSERT_ERROR(blockingWait(issue(txn)), StatusCode::kTokenStale);
      EXPECT_EQ(txn.usage().mutationBytes, before);
    }

    // The old target of shard 0 is no longer in the layout. Its retirement
    // must neither conflict with this renewal nor prevent the next attempt.
    auto inner = f.engine->createReadWriteTransaction();
    Tx txn(*inner, Tx::Profile::Repair);
    auto renewed = blockingWait(issue(txn));
    ASSERT_OK(renewed);
    ASSERT_EQ(renewed->issuanceSequence, 2u);
    ASSERT_OK(f.run([&](Tx &t) { return retire(t, original.allocations[0].endpoint()); }));
    ASSERT_OK(blockingWait(txn.commit()));
    txn.reset();
    auto pending = blockingWait(issue(txn));
    ASSERT_OK(pending);
    ASSERT_EQ(pending->issuanceSequence, 3u);
    ASSERT_EQ(pending->layout.digest, first->layout.digest);
    const auto prefix = fmt::format("renew_v{}_", version);
    recordRepairBudget(prefix, txn.usage());

    // Shard 1 is inherited without participating in reconstruction.
    ASSERT_OK(f.run([&](Tx &t) { return retire(t, original.allocations[1].endpoint()); }));
    auto committed = blockingWait(txn.commit());
    const auto commitCode = committed ? StatusCode::kOK : committed.error().code();
    RecordProperty(prefix + "commit", std::to_string(commitCode));
    EXPECT_EQ(commitCode, TransactionCode::kConflict);
    txn.reset();
    auto retry = blockingWait(issue(txn));
    const auto retryCode = retry ? StatusCode::kOK : retry.error().code();
    RecordProperty(prefix + "retry", std::to_string(retryCode));
    RecordProperty(prefix + "retry_mutation_bytes", std::to_string(txn.usage().mutationBytes));
    EXPECT_EQ(retryCode, StatusCode::kTokenStale);
    EXPECT_EQ(txn.usage().mutationBytes, 0u);

    auto saved = f.runProfile([&](Tx &t) { return EcSharedRepairCatalog::get(t, i.owner, i.object, i.child); });
    ASSERT_OK(saved);
    const auto pin = EcFileRepairCatalog::sourceIntent(*accepted);
    auto source = f.runProfile([&](Tx &t) { return EcTreeSourcePinCatalog::query(t, pin); });
    ASSERT_OK(source);
    RecordProperty(prefix + "output_sequence", std::to_string(saved->issuanceSequence));
    RecordProperty(prefix + "source_sequence", std::to_string(source->issuanceSequence));
    EXPECT_EQ(saved->issuanceSequence, 2u);
    EXPECT_EQ(source->issuanceSequence, 2u);
    EXPECT_EQ(saved->layout.digest, first->layout.digest);
    EXPECT_EQ(saved->state, EcSharedRepairState::Issued);
    EXPECT_EQ(source->state, EcTreeSourcePinState::Active);
  }
}

TEST_F(TestEcFileTree, RealFdbFullRepairRenewalChecksFinalTargets) {
  if (!std::getenv("EC_CATALOG_TEST_CLUSTER")) GTEST_SKIP() << "private FDB is required";
  using Execution = EcFileExecutionCatalog;
  for (bool rebind : {false, true}) {
    const std::string prefix = rebind ? "full_rebind_" : "full_issue_";
    SCOPED_TRACE(prefix);
    Fixture f;
    EcFileRepairIntent i;
    detail::EcTreeTestMetadata original;
    ASSERT_NO_FATAL_FAILURE(prepareRepairFixture(f, 3, i, original));
    auto accepted = f.runProfile([&](Tx &t) { return EcFileRepairCatalog::begin(t, i); }, Tx::Profile::Repair);
    ASSERT_OK(accepted);
    Execution::TrustedPool fresh;
    for (size_t n = 0; n < fresh.size(); ++n)
      fresh[n] = {{storage::ChainId(300 + n), storage::TargetId(400 + n), flat::NodeId(19)},
                  Uuid::random(), Uuid::random()};
    auto first = f.runProfile(
        [&](Tx &t) -> CoTryTask<EcFileExecutionObservation> {
          auto reserved = co_await Execution::reserveExecution(
              t, i.owner, i.object, i.child, fresh, 0, EcFileExecutionOwner::Repair);
          CO_RETURN_ON_ERROR(reserved);
          co_return co_await Execution::bindRepairOutput(t, i.owner, i.object, i.child);
        },
        Tx::Profile::Repair);
    ASSERT_OK(first);
    ASSERT_EQ(first->record.issuanceSequence, 1u);
    ASSERT_EQ(first->record.endpoints.count, 22u);
    const auto sourceOnly = original.allocations[11].endpoint();
    ASSERT_EQ(first->record.endpoints.endpoints[21], sourceOnly);
    const auto profile = rebind ? Tx::Profile::Repair : Tx::Profile::Rmw;
    auto renew = [&](Tx &t) {
      return rebind ? Execution::bindRepairOutput(t, i.owner, i.object, i.child)
                    : Execution::reserveIssuance(t, i.owner, i.object, i.child);
    };
    const auto authority = Uuid::random();
    auto retire = [&](Tx &t, EcV2PhysicalEndpoint endpoint) -> CoTryTask<EcTargetRetirementRecord> {
      EcTargetRetirementIntent intent;
      intent.endpoint = endpoint;
      intent.authority = authority;
      intent.retirementId = Uuid::random();
      intent.owner = {flat::Uid(0), Uuid::random()};
      intent.requestId = Uuid::random();
      co_return co_await EcTargetRetirementCatalog::prepare(t, intent);
    };
    // Check all but the last output in isolated, discarded transactions.
    uint32_t refused = 0;
    for (size_t n = 0; n + 1 < fresh.size(); ++n) {
      auto inner = f.engine->createReadWriteTransaction();
      Tx txn(*inner, profile);
      ASSERT_OK(blockingWait(retire(txn, fresh[n])));
      const auto before = txn.usage().mutationBytes;
      auto result = blockingWait(renew(txn));
      if (!result && result.error().code() == StatusCode::kTokenStale && txn.usage().mutationBytes == before)
        refused |= 1u << n;
    }
    RecordProperty(prefix + "refused_mask", std::to_string(refused));
    EXPECT_EQ(refused, 0x7ffu);

    // An original helper participates in the drain, but is not a new output.
    auto inner = f.engine->createReadWriteTransaction();
    Tx txn(*inner, profile);
    auto renewed = blockingWait(renew(txn));
    ASSERT_OK(renewed);
    ASSERT_EQ(renewed->record.issuanceSequence, 2u);
    ASSERT_OK(f.run([&](Tx &t) { return retire(t, sourceOnly); }));
    ASSERT_OK(blockingWait(txn.commit()));
    txn.reset();
    auto pending = blockingWait(renew(txn));
    ASSERT_OK(pending);
    ASSERT_EQ(pending->record.issuanceSequence, 3u);
    ASSERT_TRUE(same(pending->record.candidates, first->record.candidates));
    recordRepairBudget(prefix, txn.usage());

    ASSERT_OK(f.run([&](Tx &t) { return retire(t, fresh.back()); }));
    auto committed = blockingWait(txn.commit());
    const auto commitCode = committed ? StatusCode::kOK : committed.error().code();
    RecordProperty(prefix + "commit", std::to_string(commitCode));
    EXPECT_EQ(commitCode, TransactionCode::kConflict);
    txn.reset();
    auto retry = blockingWait(renew(txn));
    const auto retryCode = retry ? StatusCode::kOK : retry.error().code();
    RecordProperty(prefix + "retry", std::to_string(retryCode));
    RecordProperty(prefix + "retry_mutation_bytes", std::to_string(txn.usage().mutationBytes));
    EXPECT_EQ(retryCode, StatusCode::kTokenStale);
    EXPECT_EQ(txn.usage().mutationBytes, 0u);

    auto saved = f.runProfile([&](Tx &t) { return Execution::get(t, i.owner, i.object, i.child); });
    ASSERT_OK(saved);
    const auto pin = EcFileRepairCatalog::sourceIntent(*accepted);
    auto source = f.runProfile([&](Tx &t) { return EcTreeSourcePinCatalog::query(t, pin); });
    ASSERT_OK(source);
    RecordProperty(prefix + "output_sequence", std::to_string(saved->record.issuanceSequence));
    RecordProperty(prefix + "source_sequence", std::to_string(source->issuanceSequence));
    EXPECT_EQ(saved->record.issuanceSequence, 2u);
    EXPECT_EQ(source->issuanceSequence, 2u);
    EXPECT_EQ(saved->record.planDigest, first->record.planDigest);
    EXPECT_EQ(saved->record.state, EcFileExecutionState::Bound);
    EXPECT_EQ(source->state, EcTreeSourcePinState::Active);
  }
}

TEST_F(TestEcFileTree, RealFdbRepairTwentyTwoAckClaimAndCompletionUseOneMeasuredBudget) {
  if (!std::getenv("EC_CATALOG_TEST_CLUSTER")) GTEST_SKIP() << "private FDB is required";
  Fixture f;
  EcFileRepairIntent intent;
  detail::EcTreeTestMetadata original;
  ASSERT_NO_FATAL_FAILURE(prepareRepairFixture(f, 3, intent, original));
  size_t maximumBytes = 0, maximumKeys = 0, maximumMutationConflict = 0;
  const auto measured = [&] {
    maximumBytes = std::max(maximumBytes, f.lastUsage.totalBytes());
    maximumKeys = std::max(maximumKeys, f.lastUsage.keyOperations);
    maximumMutationConflict = std::max(maximumMutationConflict, f.lastUsage.mutationAndConflictBytes());
    EXPECT_LE(f.lastUsage.totalBytes(), 2u << 20);
    EXPECT_LE(f.lastUsage.keyOperations, 8192);
  };
  auto accepted = f.runProfile([&](Tx &t) { return EcFileRepairCatalog::begin(t, intent); }, Tx::Profile::Repair);
  ASSERT_OK(accepted);
  measured();
  EcFileExecutionCatalog::TrustedPool fresh;
  for (size_t n = 0; n < 12; ++n)
    fresh[n] = {{storage::ChainId(300 + n), storage::TargetId(400 + n), flat::NodeId(19)},
                Uuid::random(),
                Uuid::random()};
  auto bound = f.runProfile(
      [&](Tx &t) -> CoTryTask<EcFileExecutionObservation> {
        auto reserved = co_await EcFileExecutionCatalog::reserveExecution(t,
                                                                          intent.owner,
                                                                          intent.object,
                                                                          intent.child,
                                                                          fresh,
                                                                          0,
                                                                          EcFileExecutionOwner::Repair);
        CO_RETURN_ON_ERROR(reserved);
        co_return co_await EcFileExecutionCatalog::bindRepairOutput(t, intent.owner, intent.object, intent.child);
      },
      Tx::Profile::Repair);
  ASSERT_OK(bound);
  measured();
  ASSERT_EQ(bound->record.endpoints.count, 22);
  ASSERT_TRUE(bound->record.allocations);
  for (const auto &allocation : *bound->record.allocations) EXPECT_EQ(allocation.fragment.integrity.blockCount, 16);

  folly::test::TemporaryDirectory keys;
  const std::string rawControl(32, 'C'), rawGc(32, 'G');
  const auto controlPath = keys.path() / "control.key", gcPath = keys.path() / "gc.key";
  {
    std::ofstream out(controlPath.string(), std::ios::binary);
    out << rawControl;
  }
  {
    std::ofstream out(gcPath.string(), std::ios::binary);
    out << rawGc;
  }
  ASSERT_EQ(::chmod(controlPath.c_str(), 0600), 0);
  ASSERT_EQ(::chmod(gcPath.c_str(), 0600), 0);
  auto control = storage::EcScopeControlKey::loadFile(controlPath.string());
  auto gc = storage::EcGcKey::loadFile(gcPath.string(), Uuid::random(), {});
  ASSERT_OK(control);
  ASSERT_OK(gc);
  const auto authority = Uuid::random(), revocation = Uuid::random();
  auto closing = f.runProfile(
      [&](Tx &t) {
        return EcFileExecutionCatalog::startCancelClosing(t,
                                                          intent.owner,
                                                          intent.object,
                                                          intent.child,
                                                          authority,
                                                          revocation);
      },
      Tx::Profile::Repair);
  ASSERT_OK(closing);
  measured();
  ASSERT_EQ(closing->identity.endpoints.count, 22);
  for (size_t n = 0; n < 22; ++n) {
    if (n == 21) {
      ASSERT_ERROR(
          f.runProfile(
              [&](Tx &t) {
                return EcFileExecutionCatalog::finishDrain(t, intent.owner, intent.object, intent.child, **control);
              },
              Tx::Profile::Repair),
          StatusCode::kTokenStale);
    }
    auto observation = gcBudgetObservation(*closing, n, **control, rawControl);
    ASSERT_OK(observation);
    if (n == 0) {
      // Stage a genuine ACK write but change one dependency in another FDB
      // transaction before commit. Both prefetched and point-read allocations
      // must install exact conflict ranges on every required key.
      for (const auto &candidate : bound->record.candidates) {
        for (auto prefix : {kv::KeyPrefix::EcFileExecutionAllocation, kv::KeyPrefix::EcV2Allocation}) {
          auto changedKey = allocationKey(prefix, candidate.identity);
          ASSERT_OK(changedKey);
          auto original = f.runProfile([&](Tx &tx) { return tx.get(*changedKey); });
          ASSERT_OK(original);
          ASSERT_TRUE(*original);
          const auto stage = [&](Tx &tx) {
            return EcFileExecutionCatalog::recordAck(tx, intent.owner, intent.object, intent.child, n,
                                                     **control, observation->request, observation->ack,
                                                     EcFileExecutionCatalog::AckReads::BoundedSpan);
          };
          auto inner = f.engine->createReadWriteTransaction();
          Tx inFlight(*inner, Tx::Profile::Repair);
          ASSERT_OK(blockingWait(stage(inFlight)));
          ASSERT_OK(f.runProfile([&](Tx &tx) { return tx.clear(*changedKey); }));
          ASSERT_ERROR(blockingWait(inFlight.commit()), TransactionCode::kConflict);
          ASSERT_ERROR(f.runProfile(stage), StatusCode::kDataCorruption);
          ASSERT_OK(f.runProfile([&](Tx &tx) { return tx.set(*changedKey, "malformed-allocation"); }));
          ASSERT_ERROR(f.runProfile(stage), StatusCode::kDataCorruption);
          ASSERT_OK(f.runProfile([&](Tx &tx) { return tx.set(*changedKey, **original); }));
        }
      }
      auto untouched = f.runProfile([&](Tx &tx) {
        return EcFileExecutionCatalog::get(tx, intent.owner, intent.object, intent.child);
      });
      ASSERT_OK(untouched);
      ASSERT_TRUE(untouched->record.drain);
      EXPECT_FALSE(untouched->record.drain->observations[n]);
      const auto executionKey = idKey(kv::KeyPrefix::EcFileExecution, intent.object, intent.child);
      auto invalid = untouched->record;
      invalid.candidates.back().identity.shard = 256;
      ASSERT_OK(f.runProfile([&](Tx &tx) { return store(tx, executionKey, invalid); }));
      for (auto mode : {EcFileExecutionCatalog::AckReads::Points, EcFileExecutionCatalog::AckReads::BoundedSpan}) {
        auto check = f.runProfile([&](Tx &tx) {
          return EcFileExecutionCatalog::recordAck(tx, intent.owner, intent.object, intent.child, n,
                                                   **control, observation->request, observation->ack, mode);
        });
        ASSERT_ERROR(check, StatusCode::kInvalidArg);
      }
      ASSERT_OK(f.runProfile([&](Tx &tx) { return store(tx, executionKey, untouched->record); }));
    }
    auto saved = f.runProfile(
        [&](Tx &t) {
          return EcFileExecutionCatalog::recordAck(t,
                                                   intent.owner,
                                                   intent.object,
                                                   intent.child,
                                                   n,
                                                   **control,
                                                   observation->request,
                                                   observation->ack);
        },
        Tx::Profile::Repair);
    ASSERT_OK(saved);
    measured();
  }
  // The release step may reconstruct inactive records only after get() has
  // checked every persisted field. Damage must not be overwritten as release.
  auto reservedKey = allocationKey(kv::KeyPrefix::EcFileExecutionAllocation, bound->record.candidates[11].identity);
  ASSERT_OK(reservedKey);
  auto reserved = f.runProfile([&](Tx &t) { return require<EcFileExecutionAllocation>(t, *reservedKey); });
  ASSERT_OK(reserved);
  ASSERT_TRUE(reserved->active);
  for (int corruption = 0; corruption < 6; ++corruption) {
    SCOPED_TRACE(corruption);
    auto damaged = *reserved;
    switch (corruption) {
      case 0:
        ++damaged.version;
        break;
      case 1:
        damaged.object.incarnation = Uuid::random();
        break;
      case 2:
        damaged.child = Uuid::random();
        break;
      case 3:
        damaged.allocation.writer.client = Uuid::random();
        break;
      case 4:
        damaged.allocation.endpoint.engineUuid = Uuid::random();
        break;
      case 5:
        damaged.active = false;
        break;
    }
    const auto bytes = serde::serialize(damaged);
    ASSERT_OK(f.runProfile([&](Tx &t) { return store(t, *reservedKey, damaged); }));
    ASSERT_ERROR(
        f.runProfile(
            [&](Tx &t) {
              return EcFileExecutionCatalog::finishDrain(t, intent.owner, intent.object, intent.child, **control);
            },
            Tx::Profile::Repair),
        StatusCode::kDataCorruption);
    auto persisted = f.runProfile([&](Tx &t) { return t.get(*reservedKey); });
    ASSERT_OK(persisted);
    ASSERT_TRUE(*persisted);
    EXPECT_EQ(**persisted, bytes);
    ASSERT_OK(f.runProfile([&](Tx &t) -> CoTryTask<Void> {
      auto execution =
          co_await require<EcFileExecutionRecord>(t,
                                                  idKey(kv::KeyPrefix::EcFileExecution, intent.object, intent.child));
      CO_RETURN_ON_ERROR(execution);
      if (execution->state != EcFileExecutionState::Closing)
        co_return makeError(StatusCode::kDataCorruption, "failed release changed execution state");
      for (size_t n = 0; n < 11; ++n) {
        auto key = allocationKey(kv::KeyPrefix::EcFileExecutionAllocation, bound->record.candidates[n].identity);
        CO_RETURN_ON_ERROR(key);
        auto held = co_await require<EcFileExecutionAllocation>(t, *key);
        CO_RETURN_ON_ERROR(held);
        if (!held->active)
          co_return makeError(StatusCode::kDataCorruption, "failed release persisted a partial update");
      }
      co_return Void{};
    }));
    ASSERT_OK(f.runProfile([&](Tx &t) { return store(t, *reservedKey, *reserved); }));
  }
  auto drained = f.runProfile(
      [&](Tx &t) {
        return EcFileExecutionCatalog::finishDrain(t, intent.owner, intent.object, intent.child, **control);
      },
      Tx::Profile::Repair);
  ASSERT_OK(drained);
  measured();
  ASSERT_EQ(drained->record.state, EcFileExecutionState::Aborted);
  auto drainReplay = f.runProfile(
      [&](Tx &t) {
        return EcFileExecutionCatalog::finishDrain(t, intent.owner, intent.object, intent.child, **control);
      },
      Tx::Profile::Repair);
  ASSERT_OK(drainReplay);
  EXPECT_EQ(serde::serialize(drainReplay->record), serde::serialize(drained->record));
  ASSERT_OK(f.runProfile([&](Tx &t) -> CoTryTask<Void> {
    for (const auto &candidate : drained->record.candidates) {
      auto key = allocationKey(kv::KeyPrefix::EcFileExecutionAllocation, candidate.identity);
      CO_RETURN_ON_ERROR(key);
      auto released = co_await require<EcFileExecutionAllocation>(t, *key);
      CO_RETURN_ON_ERROR(released);
      if (released->active) co_return makeError(StatusCode::kDataCorruption, "terminal replay reactivated a candidate");
    }
    co_return Void{};
  }));
  const auto identity = (*drained->record.allocations)[0].fragment.identity;
  const auto claimId = Uuid::random();
  // A corrupted twenty-second MAC must block G0 although all earlier slots
  // remain valid and the serialized endpoint count is still exactly 22.
  auto corrupt = drained->record;
  corrupt.drain->observations[21]->ack.claims.bootNonce = Uuid::random();
  ASSERT_OK(f.runProfile(
      [&](Tx &t) { return store(t, idKey(kv::KeyPrefix::EcFileExecution, intent.object, intent.child), corrupt); }));
  ASSERT_ERROR(
      f.runProfile([&](Tx &t) { return EcExactGcCatalog::claim(t, intent.object, identity, claimId, **control); }),
      StatusCode::kAuthenticationFail);
  ASSERT_OK(f.runProfile([&](Tx &t) {
    return store(t, idKey(kv::KeyPrefix::EcFileExecution, intent.object, intent.child), drained->record);
  }));
  auto claim =
      f.runProfile([&](Tx &t) { return EcExactGcCatalog::claim(t, intent.object, identity, claimId, **control); });
  ASSERT_OK(claim);
  measured();
  auto replay =
      f.runProfile([&](Tx &t) { return EcExactGcCatalog::claim(t, intent.object, identity, claimId, **control); });
  ASSERT_OK(replay);
  measured();
  EXPECT_TRUE(same(*claim, *replay));
  const auto changedClaimId = Uuid::random();
  ASSERT_ERROR(f.runProfile([&](Tx &t) {
    return EcExactGcCatalog::claim(t, intent.object, identity, changedClaimId, **control);
  }),
               StatusCode::kTokenMismatch);

  using Codec = storage::ec_gc_control_detail::Codec;
  auto certificate = EcGcCompletionCatalog::project(*claim);
  ASSERT_OK(certificate);
  storage::EcGcRequestClaims requestClaims;
  requestClaims.keyId = (*gc)->keyId();
  requestClaims.authority = authority;
  requestClaims.nonce = Uuid::random();
  requestClaims.issuedAtSeconds = 1700000000;
  requestClaims.expiresAtSeconds = 1700000060;
  requestClaims.certificate = *certificate;
  const auto requestBytes = Codec::encode(requestClaims);
  auto requestMac = gcBudgetMac(rawGc, gcBudgetBytes(requestBytes));
  ASSERT_OK(requestMac);
  auto request = Codec::decodeRequest(gcBudgetBytes(requestBytes), gcBudgetBytes(*requestMac));
  ASSERT_OK(request);
  storage::EcGcAckClaims ackClaims;
  ackClaims.keyId = requestClaims.keyId;
  ackClaims.authority = authority;
  auto requestHash = gcBudgetSha(gcBudgetBytes(requestBytes)), claimHash = Codec::claimDigest(*certificate);
  ASSERT_OK(requestHash);
  ASSERT_OK(claimHash);
  ackClaims.requestDigest = *requestHash;
  ackClaims.claimDigest = *claimHash;
  ackClaims.claimId = claimId;
  ackClaims.eligibilityDigest = certificate->eligibilityDigest;
  ackClaims.endpoint = certificate->endpoint;
  ackClaims.ledgerSha256.back() = 17;
  ackClaims.terminalRevision = 2;
  ackClaims.observedAtSeconds = requestClaims.issuedAtSeconds;
  ackClaims.bootNonce = Uuid::random();
  const auto ackBytes = Codec::encode(ackClaims);
  auto ackMac = gcBudgetMac(rawGc, gcBudgetBytes(ackBytes));
  ASSERT_OK(ackMac);
  auto ack = Codec::decodeAck(gcBudgetBytes(ackBytes), gcBudgetBytes(*ackMac));
  ASSERT_OK(ack);
  auto completion = f.runProfile([&](Tx &t) {
    return EcGcCompletionCatalog::record(t, intent.object, identity, claimId, *request, *ack, **gc, authority);
  });
  ASSERT_OK(completion);
  measured();
  auto completedAgain = f.runProfile([&](Tx &t) {
    return EcGcCompletionCatalog::record(t, intent.object, identity, claimId, *request, *ack, **gc, authority);
  });
  ASSERT_OK(completedAgain);
  measured();
  EXPECT_TRUE(same(*completion, *completedAgain));
  auto queried = f.runProfile(
      [&](Tx &t) { return EcGcCompletionCatalog::get(t, intent.object, identity, claimId, **gc, authority); });
  ASSERT_OK(queried);
  ASSERT_TRUE(*queried);
  measured();
  EXPECT_TRUE(same(**queried, *completion));
  ASSERT_ERROR(f.runProfile([&](Tx &t) {
    return EcGcCompletionCatalog::retained(t, intent.object, identity, claimId, authority, true);
  }), StatusCode::kTokenStale);
  // Completing the fresh output's GC never invents T2 for the old source pin.
  auto source = f.runProfile([&](Tx &t) {
    return require<EcTreeSourcePinRecord>(t, idKey(kv::KeyPrefix::EcTreeSourcePin, intent.object, intent.sourcePin));
  });
  ASSERT_OK(source);
  EXPECT_EQ(source->state, EcTreeSourcePinState::Active);
  for (const auto &old : source->allocations) {
    auto key = allocationKey(kv::KeyPrefix::EcTreeSourceAllocation, old.fragment.identity);
    ASSERT_OK(key);
    auto protection = f.runProfile([&](Tx &t) { return require<EcTreeSourceAllocationRecord>(t, *key); });
    ASSERT_OK(protection);
    EXPECT_EQ(protection->active, 1);
  }
  RecordProperty("gc_repair22_max_key_value_conflict_bytes", std::to_string(maximumBytes));
  RecordProperty("gc_repair22_max_key_operations", std::to_string(maximumKeys));
  RecordProperty("gc_repair22_max_mutation_and_conflict_bytes", std::to_string(maximumMutationConflict));
  RecordProperty("scope",
                 "private FDB; max descriptors; 22 synthetic signed endpoint observations; no Storage deletion");
}

TEST_F(TestEcFileTree, RealFdbConcurrentReclaimAndLostCommitReplayNeverRepeatChildDecrements) {
  if (!std::getenv("EC_CATALOG_TEST_CLUSTER")) GTEST_SKIP() << "private FDB is required";
  Fixture f;
  ASSERT_OK(f.initialize(true));
  auto root = f.root();
  ASSERT_OK(root);
  auto old = f.edit(*root);
  ASSERT_OK(f.apply(old));
  root = f.root();
  ASSERT_OK(root);
  auto next = f.edit(*root);
  ASSERT_OK(f.apply(next));
  auto ia = f.engine->createReadWriteTransaction(), ib = f.engine->createReadWriteTransaction();
  Tx a(*ia), b(*ib);
  auto ca = blockingWait(Tree::open(a, f.birth.object)), cb = blockingWait(Tree::open(b, f.birth.object));
  ASSERT_OK(ca);
  ASSERT_OK(cb);
  auto ra = blockingWait(Tree::reclaimNode(*ca, old.nodeIds[15]));
  ASSERT_OK(ra);
  auto rb = blockingWait(Tree::reclaimNode(*cb, old.nodeIds[15]));
  ASSERT_OK(rb);
  auto lost = [&]() -> CoTryTask<Void> {
    CO_RETURN_ON_ERROR(co_await a.commit());
    co_return makeError(TransactionCode::kMaybeCommitted, "test discards acknowledgement after actual reclaim commit");
  };
  ASSERT_ERROR(blockingWait(lost()), TransactionCode::kMaybeCommitted);
  ASSERT_ERROR(blockingWait(b.commit()), TransactionCode::kConflict);
  auto repeated = f.reclaim(old.nodeIds[15]);
  ASSERT_OK(repeated);
  EXPECT_TRUE(same(*repeated, *ra));
  auto child = f.run([&](Tx &txn) {
    return require<EcTreeNodeRefs>(txn, idKey(kv::KeyPrefix::EcTreeNodeRefs, f.birth.object, old.nodeIds[14]));
  });
  ASSERT_OK(child);
  EXPECT_EQ(child->references, 0);
  EXPECT_EQ(child->state, EcTreeRefState::Reclaimable);
  for (int level = 14; level >= 0; --level) ASSERT_OK(f.reclaim(old.nodeIds[level]));
  // The original successful edit is historical evidence, not an instruction
  // to restore an obsolete root or resurrect its reclaimed nodes/holds.
  auto history = f.apply(old);
  ASSERT_OK(history);
  EXPECT_EQ(history->root.root, old.nodeIds[15]);
  auto current = f.root();
  ASSERT_OK(current);
  EXPECT_EQ(current->root, next.nodeIds[15]);
}

TEST_F(TestEcFileTree, CompactCommitmentAndImmutableNodePathsRejectCorruption) {
  Fixture f;
  ASSERT_OK(f.initialize());
  auto metadata = f.metadata();
  ASSERT_OK(metadata);
  auto slot = f.run([&](Tx &txn) { return detail::EcFileTreeTestAccess::assemble(txn, f.birth, *metadata); });
  ASSERT_OK(slot);
  auto root = f.root();
  ASSERT_OK(root);
  auto edit = f.edit(*root);
  edit.replacement = *slot;
  edit.visibleLength = slot->logicalLength;
  ASSERT_OK(f.run([&](Tx &txn) -> CoTryTask<Void> {
    const auto key = manifestKey(kv::KeyPrefix::EcTreeManifest, f.birth.object, 0, 1);
    auto summary = co_await require<EcTreeManifestHolds>(txn, key);
    CO_RETURN_ON_ERROR(summary);
    summary->bindingsDigest[0] ^= 1;
    co_return co_await store(txn, key, *summary);
  }));
  ASSERT_ERROR(f.apply(edit, true), StatusCode::kDataCorruption);
  auto zero = f.edit(*root);
  ASSERT_OK(f.apply(zero));
  ASSERT_OK(f.run([&](Tx &txn) -> CoTryTask<Void> {
    const auto key = idKey(kv::KeyPrefix::EcTreeNodeRefs, f.birth.object, zero.nodeIds[0]);
    auto refs = co_await require<EcTreeNodeRefs>(txn, key);
    CO_RETURN_ON_ERROR(refs);
    refs->prefix = 16;
    co_return co_await store(txn, key, *refs);
  }));
  auto queried = f.run([&](Tx &txn) -> CoTryTask<EcTreeSlot> {
    auto context = co_await Tree::open(txn, f.birth.object);
    CO_RETURN_ON_ERROR(context);
    co_return co_await Tree::lookup(*context, 0);
  });
  ASSERT_ERROR(queried, StatusCode::kDataCorruption);
}

TEST_F(TestEcFileTree, MissingNodeIsCorruptionRatherThanAZeroHole) {
  Fixture f;
  ASSERT_OK(f.initialize());
  auto root = f.root();
  ASSERT_OK(root);
  auto edit = f.edit(*root);
  ASSERT_OK(f.apply(edit));
  // The lazy clear task borrows its key until f.run finishes awaiting it.
  const auto nodeKey = idKey(kv::KeyPrefix::EcTreeNode, f.birth.object, edit.nodeIds[0]);
  auto before = f.run([&](Tx &txn) { return txn.get(nodeKey); });
  ASSERT_OK(before);
  ASSERT_TRUE(before->has_value());
  ASSERT_OK(f.run([&](Tx &txn) { return txn.clear(nodeKey); }));
  auto after = f.run([&](Tx &txn) { return txn.get(nodeKey); });
  ASSERT_OK(after);
  ASSERT_FALSE(after->has_value());
  auto read = f.run([&](Tx &txn) -> CoTryTask<EcTreeSlot> {
    auto ctx = co_await Tree::open(txn, f.birth.object);
    CO_RETURN_ON_ERROR(ctx);
    co_return co_await Tree::lookup(*ctx, 0);
  });
  ASSERT_ERROR(read, StatusCode::kDataCorruption);
}
// Shared fixture declarations must precede the tests that consume them.
// clang-format off
#include "TestEcTreeSourcePin.inc"
#include "TestEcTreeCut.inc"
#include "TestEcTreeRead.inc"
#include "TestEcTargetRetirementEvidence.inc"
// clang-format on
}  // namespace
}  // namespace hf3fs::meta::server
