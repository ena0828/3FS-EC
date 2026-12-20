#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <folly/experimental/coro/BlockingWait.h>
#include <fstream>
#include <limits>
#include <sys/stat.h>
#include <thread>
#include <type_traits>

#include "common/kv/KeyPrefix.h"
#include "common/kv/mem/MemKVEngine.h"
#include "fbs/meta/EcRequestDigest.h"
#include "fdb/FDBKVEngine.h"
#include "meta/components/EcDrainExchange.h"
#include "meta/store/EcFileTreeTxnBudget.h"
#include "meta/store/EcTargetRetirementCatalog.h"
#include "meta/store/EcV2DrainCatalog.h"
#include "meta/store/EcV2LifecycleUtils.h"
#include "meta/store/detail/EcFileTreeKeys.h"
#include "storage/ec_codec/EcCodec.h"
#include "storage/ec_scope/EcScopeControlExecutor.h"
#include "storage/store/StorageTargets.h"
#include "tests/GtestHelpers.h"
#include "tests/fdb/SetupFDB.h"

namespace hf3fs::meta::server {
namespace {
using folly::coro::blockingWait;
using Reserve = EcV2ReservationCatalog;
using Drain = EcV2DrainCatalog;
using Kind = storage::EcGrantScope;
constexpr uint64_t kNow = 1700000000;
static_assert(!std::is_default_constructible_v<EcV2PublishEvidence>);
static_assert(!std::is_constructible_v<EcV2PublishEvidence, EcOperationRecord, EcManifest, storage::EcSha256>);
static_assert(!std::is_default_constructible_v<EcVerifiedDrainAck>);
static_assert(!std::is_constructible_v<EcVerifiedDrainAck, EcV2DrainIdentity, size_t, EcV2DrainObservation>);

Uuid uuid(const std::array<uint8_t, 16> &bytes) {
  Uuid out = Uuid::zero();
  std::copy(bytes.begin(), bytes.end(), std::begin(out.data));
  return out;
}
Result<std::shared_ptr<const storage::EcScopeControlKey>> loadKey(const Path &directory) {
  const auto path = directory / "control.key";
  std::array<uint8_t, 32> bytes{};
  for (size_t i = 0; i != bytes.size(); ++i) bytes[i] = i + 1;
  std::ofstream out(path.string(), std::ios::binary | std::ios::trunc);
  out.write(reinterpret_cast<const char *>(bytes.data()), bytes.size());
  out.close();
  if (!out.good() || ::chmod(path.c_str(), 0600) != 0) return makeError(StatusCode::kIOError);
  CHECK_RESULT(key, storage::EcScopeControlKey::loadFile(std::filesystem::path(path.string())));
  return std::shared_ptr<const storage::EcScopeControlKey>(std::move(key));
}

TEST(TestEcDrainRound, CertificateRoundExpiresAtItsOriginalSteadyDeadline) {
  using Clock = std::chrono::steady_clock;
  using Action = storage::EcScopeControlAction;
  folly::test::TemporaryDirectory keys;
  auto key = loadKey(keys.path());
  ASSERT_OK(key);
  // Synthetic identity for the local pass budget only; this does not claim
  // that a catalog transaction committed or that Storage drained a scope.
  EcV2DrainRecord record;
  record.state = EcV2DrainState::Closing;
  auto &id = record.identity;
  id.kind = Kind::ReadPin;
  id.object = EcObjectRef{InodeId(1234), Uuid::random()};
  id.scopeId = Uuid::random();
  id.owner = EcOwner{flat::Uid(101), Uuid::random()};
  id.objectEpoch = id.generation = id.revision = 1;
  id.clusterAuthority = Uuid::random();
  id.revocationId = Uuid::random();
  id.endpoints.count = 3;
  for (size_t i = 0; i != id.endpoints.count; ++i) {
    id.endpoints.endpoints[i] = {{storage::ChainId(100 + i), storage::TargetId(200 + i), flat::NodeId(300)},
                                Uuid::random(), Uuid::random()};
  }
  auto digest = ec_v2_lifecycle::setDigest(id.endpoints);
  ASSERT_OK(digest);
  id.endpoints.digest = *digest;
  ASSERT_OK(ec_v2_lifecycle::drainValid(record));
  size_t wallSamples = 0;
  auto wall = [&] { return ++wallSamples % 2 ? uint64_t{0} : std::numeric_limits<uint64_t>::max(); };
  EcDrainRound round;
  const auto before = Clock::now();
  auto first = round.take(record, 0, **key, Action::Revoke, wall);
  const auto after = Clock::now();
  ASSERT_OK(first);
  ASSERT_EQ(first->claims.version, storage::kEcScopeControlCertificateVersion);
  const auto deadline = round.deadline();
  ASSERT_GE(deadline, before + std::chrono::seconds(60));
  ASSERT_LE(deadline, after + std::chrono::seconds(60));
  ASSERT_EQ(wallSamples, 0u);
  // Exercise the real fixed pass deadline, with no caller/RPC timeout and
  // no configurable production clock or shortened test-only lifetime.
  std::this_thread::sleep_until(deadline + std::chrono::milliseconds(1));
  ASSERT_GE(Clock::now(), deadline);
  ASSERT_ERROR(round.checkLifetime(0), StorageClientCode::kTimeout);
  ASSERT_ERROR(round.take(record, 1, **key, Action::Revoke, wall), StorageClientCode::kTimeout);
  ASSERT_ERROR(round.checkLifetime(std::numeric_limits<uint64_t>::max()), StorageClientCode::kTimeout);
  ASSERT_ERROR(round.take(record, 2, **key, Action::Revoke, wall), StorageClientCode::kTimeout);
  EXPECT_EQ(round.deadline(), deadline);
  EXPECT_EQ(wallSamples, 0u);
}

// Metadata fixtures use computed codewords but synthetic read/seal receipts.
// They establish database state, not a V2 publication/drain acceptance claim.
struct CatalogFixture {
  std::unique_ptr<kv::IKVEngine> engine;
  EcObjectRef object{InodeId(1234), Uuid::random()};
  EcOwner owner{flat::Uid(101), Uuid::random()};
  Uuid createRequest = Uuid::random();
  Uuid authority = Uuid::random();
  Reserve::PhysicalPool pool;
  storage::EcCodec::Shards shards;
  storage::EcSha256 content{};
  const std::string logical = std::string(613, 'd');

  auto run(auto fn) {
    auto txn = engine->createReadWriteTransaction();
    auto result = blockingWait(fn(*txn));
    if (result) {
      auto committed = blockingWait(txn->commit());
      if (!committed) return decltype(result)(makeError(committed.error()));
    }
    return result;
  }
  Result<Void> initialize(bool fdb) {
    if (fdb) {
      const auto *cluster = std::getenv("EC_CATALOG_TEST_CLUSTER");
      if (!cluster) return makeError(StatusCode::kInvalidConfig, "EC_CATALOG_TEST_CLUSTER is unset");
      kv::fdb::DB db(cluster, false);
      if (db.error()) return makeError(StatusCode::kInvalidConfig, "private FDB could not open");
      engine = std::make_unique<kv::FDBKVEngine>(std::move(db));
    } else {
      engine = std::make_unique<kv::MemKVEngine>();
    }
    CHECK_RESULT(codeword, storage::EcCodec::encode(logical, 64));
    shards = std::move(codeword);
    std::array<std::string_view, 10> views;
    for (size_t i = 0; i != 10; ++i) views[i] = shards[i];
    CHECK_RESULT(hash, computeEcLogicalSha256(views, logical.size()));
    content = hash;
    for (size_t i = 0; i != 12; ++i) {
      pool[i] = {{storage::ChainId(100 + i), storage::TargetId(200 + i), flat::NodeId(300)},
                 Uuid::random(),
                 Uuid::random()};
    }
    auto created =
        run([&](auto &txn) { return EcV2BindingCatalog::createV2Object(txn, object, 64, true, owner, createRequest); });
    RETURN_ON_ERROR(created);
    return Void{};
  }
  Result<EcMutationIntent> intent(uint64_t revision = 0, uint16_t repair = 0) {
    EcMutationIntent value;
    value.object = object;
    value.operation = Uuid::random();
    value.expectedEpoch = 1;
    value.expectedRevision = revision;
    value.logicalLength = logical.size();
    value.kind = repair ? EcMutationKind::Repair : EcMutationKind::Write;
    value.replacementMask = repair ? repair : kEcAllShards;
    for (size_t i = 0; i != 12; ++i) {
      value.placements[i] = pool[i].placement;
      storage::EcFragmentIdentity identity;
      identity.object = object.incarnation;
      identity.generation = 1;
      identity.shard = i;
      identity.allocation = Uuid::random();
      CHECK_RESULT(integrity, storage::computeEcIntegrity(identity, shards[i]));
      value.fragmentCrc32c[i] = integrity.wholeCrc32c;
    }
    CHECK_RESULT(digest, computeEcRequestDigest(value, 64, content));
    value.requestDigest = digest;
    return value;
  }
  Result<EcV2Reservation> begin(const EcMutationIntent &request) {
    return run([&](auto &txn) -> CoTryTask<EcV2Reservation> {
      auto op = co_await EcCatalog::begin(txn, request, owner);
      CO_RETURN_ON_ERROR(op);
      co_return co_await Reserve::reserve(txn, *op, owner, content, pool);
    });
  }
  Result<std::array<storage::EcIntegrityDescriptor, 12>> descriptors(const EcOperationRecord &op) {
    std::array<storage::EcIntegrityDescriptor, 12> result;
    for (size_t i = 0; i != 12; ++i) {
      CHECK_RESULT(value, storage::computeEcIntegrity(op.candidate.fragments[i].identity, shards[i]));
      result[i] = value;
    }
    return result;
  }
  Result<EcOperationRecord> publishedFixture() {
    CHECK_RESULT(request, intent());
    CHECK_RESULT(reserved, begin(request));
    CHECK_RESULT(integrities, descriptors(reserved.original));
    CHECK_RESULT(bound,
                 run([&](auto &txn) { return Reserve::bind(txn, object, request.operation, owner, integrities); }));
    auto manifest = reserved.original.candidate;
    std::array<storage::EcReadResult, 12> reads;
    std::array<storage::EcFragmentReceipt, 12> seals;
    for (size_t i = 0; i != 12; ++i) {
      manifest.fragments[i] = bound.allocations[i].fragment;
      const auto &fragment = manifest.fragments[i];
      auto &read = reads[i];
      read.payload.data = shards[i];
      read.receipt.identity = fragment.identity;
      read.receipt.operationId = fragment.operation;
      read.receipt.vChainId = {fragment.placement.chain, storage::ChainVer(3)};
      read.receipt.targetId = fragment.placement.target;
      read.receipt.length = 64;
      read.receipt.checksum = {storage::ChecksumType::CRC32C, ~fragment.integrity.wholeCrc32c};
      seals[i] = read.receipt;
    }
    CHECK_RESULT(proof, EcVerifiedManifest::fromStorageResponses(manifest, reads, seals));
    return run([&](auto &txn) { return EcCatalog::publish(txn, object, request.operation, proof); });
  }
};

template <typename UseFDB>
class TestEcV2DrainCatalog : public hf3fs::testing::SetupFDB {
 protected:
  void SetUp() override {
    if constexpr (UseFDB::value) {
      if (!std::getenv("EC_CATALOG_TEST_CLUSTER")) GTEST_SKIP() << "EC_CATALOG_TEST_CLUSTER not set";
    }
    ASSERT_OK(fixture.initialize(UseFDB::value));
    auto loaded = loadKey(keys.path());
    ASSERT_OK(loaded);
    key = *loaded;
  }
  CatalogFixture fixture;
  folly::test::TemporaryDirectory keys;
  std::shared_ptr<const storage::EcScopeControlKey> key;
};
using Backends = ::testing::Types<std::false_type, std::true_type>;
TYPED_TEST_SUITE(TestEcV2DrainCatalog, Backends);

TYPED_TEST(TestEcV2DrainCatalog, BindConsumesOneIssuanceOnlyOnSuccessfulCommit) {
  auto &f = this->fixture;
  auto base = f.publishedFixture();
  ASSERT_OK(base);
  for (uint16_t mask : {uint16_t{0}, uint16_t{1}, uint16_t{0x801}, kEcAllShards}) {
    SCOPED_TRACE(mask);
    auto request = f.intent(base->candidate.revision, mask);
    ASSERT_OK(request);
    auto reservation = f.begin(*request);
    ASSERT_OK(reservation);
    auto descriptors = f.descriptors(reservation->original);
    ASSERT_OK(descriptors);
    const auto &id = request->operation;
    auto sequence = [&] {
      return f.run([&](auto &txn) {
        return ec_v2_lifecycle::readIssuanceSequence(txn, f.object, Kind::WriteOperation, id);
      });
    };
    ASSERT_RESULT_EQ(0u, sequence());
    for (unsigned attempt = 1; attempt <= 2; ++attempt) {
      auto invalid = *descriptors;
      invalid.back().wholeLength = 0;
      ASSERT_FALSE(f.run([&](auto &txn) { return Reserve::bind(txn, f.object, id, f.owner, invalid); }));
      ASSERT_RESULT_EQ(attempt - 1, sequence());
      auto raw = f.engine->createReadWriteTransaction();
      EcFileTreeTxnBudget txn(*raw, EcFileTreeTxnBudget::Profile::Repair);
      auto bound = blockingWait(Reserve::bind(txn, f.object, id, f.owner, *descriptors));
      ASSERT_OK(bound);
      EXPECT_EQ(bound->operationEndpoints.digest, reservation->operationEndpoints.digest);
      const auto prefix = (attempt == 1 ? "first_" : "replay_") + std::to_string(mask) + "_";
      this->RecordProperty(prefix + "keys", std::to_string(txn.usage().keyOperations));
      this->RecordProperty(prefix + "read_bytes", std::to_string(txn.usage().readBytes));
      this->RecordProperty(prefix + "mutation_bytes", std::to_string(txn.usage().mutationBytes));
      ASSERT_OK(blockingWait(txn.commit()));
      ASSERT_RESULT_EQ(attempt, sequence());
    }
  }
}

TYPED_TEST(TestEcV2DrainCatalog, ReservationFixesInstancesBeforeBindingAndCancelClosesIssuance) {
  auto &f = this->fixture;
  auto request = f.intent();
  ASSERT_OK(request);
  auto reservation = f.begin(*request);
  ASSERT_OK(reservation);
  auto pool = f.pool;
  pool[0].engineUuid = Uuid::random();
  ASSERT_ERROR(f.run([&](auto &txn) { return Reserve::reserve(txn, reservation->original, f.owner, f.content, pool); }),
               StatusCode::kTokenMismatch);
  auto descriptors = f.descriptors(reservation->original);
  ASSERT_OK(descriptors);
  auto bound =
      f.run([&](auto &txn) { return Reserve::bind(txn, f.object, request->operation, f.owner, *descriptors); });
  ASSERT_OK(bound);
  EXPECT_EQ(bound->allocations[0].engineUuid, f.pool[0].engineUuid);
  const auto revoke = Uuid::random();
  auto closing = f.run(
      [&](auto &txn) { return Drain::startCancel(txn, f.object, request->operation, f.owner, f.authority, revoke); });
  ASSERT_OK(closing);
  ASSERT_ERROR(f.run([&](auto &txn) {
    return Reserve::checkIssuanceOpen(txn, f.object, Kind::WriteOperation, request->operation, f.owner);
  }),
               StatusCode::kTokenStale);
  ASSERT_ERROR(
      f.run([&](auto &txn) { return Reserve::bind(txn, f.object, request->operation, f.owner, *descriptors); }),
      StatusCode::kTokenStale);
  ASSERT_ERROR(
      f.run([&](auto &txn) { return Drain::finishCancel(txn, f.object, request->operation, f.owner, *this->key); }),
      StatusCode::kTokenStale);
  auto current = f.run([&](auto &txn) { return EcCatalog::getOperation(txn, f.object, request->operation); });
  ASSERT_OK(current);
  EXPECT_EQ(current->state, EcOperationState::Preparing);
}

TYPED_TEST(TestEcV2DrainCatalog, ClosingBeforeBindingStillFixesTwelveEndpointsAndSurvivesLostCommitAck) {
  auto &f = this->fixture;
  auto request = f.intent();
  ASSERT_OK(request);
  auto reserved = f.begin(*request);
  ASSERT_OK(reserved);
  const auto revoke = Uuid::random();
  auto txn = f.engine->createReadWriteTransaction();
  auto closing = blockingWait(Drain::startCancel(*txn, f.object, request->operation, f.owner, f.authority, revoke));
  ASSERT_OK(closing);
  auto loseAck = [&]() -> CoTryTask<Void> {
    CO_RETURN_ON_ERROR(co_await txn->commit());
    co_return makeError(TransactionCode::kMaybeCommitted, "lost T0 ACK after actual commit");
  };
  ASSERT_ERROR(blockingWait(loseAck()), TransactionCode::kMaybeCommitted);
  txn.reset();
  const auto retryRevoke = Uuid::random();
  auto retry = f.run([&](auto &next) {
    return Drain::startCancel(next, f.object, request->operation, f.owner, f.authority, retryRevoke);
  });
  ASSERT_OK(retry);
  EXPECT_EQ(retry->identity.revocationId, revoke);
  EXPECT_EQ(retry->identity.endpoints.count, 12);
  EXPECT_EQ(retry->identity.endpoints.digest, reserved->operationEndpoints.digest);
  ASSERT_ERROR(
      f.run([&](auto &next) { return Drain::finishPublish(next, f.object, request->operation, f.owner, *this->key); }),
      StatusCode::kTokenStale);
}

TYPED_TEST(TestEcV2DrainCatalog, ConcurrentBindingCannotCommitAfterClosingAndFailedTxnAddsNoBinding) {
  auto &f = this->fixture;
  auto request = f.intent();
  ASSERT_OK(request);
  auto reserved = f.begin(*request);
  ASSERT_OK(reserved);
  auto descriptors = f.descriptors(reserved->original);
  ASSERT_OK(descriptors);
  auto binder = f.engine->createReadWriteTransaction();
  ASSERT_OK(blockingWait(Reserve::bind(*binder, f.object, request->operation, f.owner, *descriptors)));
  const auto revoke = Uuid::random();
  ASSERT_OK(f.run(
      [&](auto &txn) { return Drain::startCancel(txn, f.object, request->operation, f.owner, f.authority, revoke); }));
  ASSERT_ERROR(blockingWait(binder->commit()), TransactionCode::kConflict);
  binder.reset();
  ASSERT_ERROR(f.run([&](auto &txn) {
    return EcV2BindingCatalog::getOperationBinding(txn, f.object, request->operation, f.owner);
  }),
               StatusCode::kNotImplemented);
  ASSERT_ERROR(f.run([&](auto &txn) {
    return Reserve::checkIssuanceOpen(txn, f.object, Kind::WriteOperation, request->operation, f.owner);
  }),
               StatusCode::kTokenStale);
}

TYPED_TEST(TestEcV2DrainCatalog, ReadClosingPreservesPinAndRejectsOwnerOrFabricatedAck) {
  auto &f = this->fixture;
  auto published = f.publishedFixture();
  ASSERT_OK(published);
  const auto pin = Uuid::random();
  ASSERT_OK(f.run([&](auto &txn) { return EcV2BindingCatalog::acquireRead(txn, f.object, 0, pin, f.owner); }));
  const auto revoke = Uuid::random();
  auto closing = f.run([&](auto &txn) { return Drain::startRead(txn, f.object, pin, f.owner, f.authority, revoke); });
  ASSERT_OK(closing);
  auto other = f.owner;
  other.uid = flat::Uid(999);
  ASSERT_ERROR(f.run([&](auto &txn) { return Drain::finishRead(txn, f.object, pin, other, *this->key); }),
               MetaCode::kNoPermission);
  ASSERT_ERROR(f.run([&](auto &txn) { return Reserve::checkIssuanceOpen(txn, f.object, Kind::ReadPin, pin, f.owner); }),
               StatusCode::kTokenStale);
  auto request = Drain::makeRequest(*closing, 0, storage::EcScopeControlAction::Revoke, *this->key, kNow);
  ASSERT_OK(request);
  storage::EcScopeControlAck fake;
  fake.claims.state = storage::EcScopeControlState::Drained;
  fake.claims.durable = true;
  fake.claims.bootNonce = Uuid::random();
  fake.claims.requestDigest.fill(1);
  fake.claims.revocationDigest.fill(2);
  fake.claims.observedAtSeconds = kNow;
  ASSERT_FALSE(EcVerifiedDrainAck::verify(*this->key, *closing, 0, *request, fake));
  ASSERT_ERROR(f.run([&](auto &txn) { return Drain::finishRead(txn, f.object, pin, f.owner, *this->key); }),
               StatusCode::kTokenStale);
  auto original = f.run([&](auto &txn) { return EcCatalog::getPin(txn, f.object, pin); });
  ASSERT_OK(original);
  EXPECT_FALSE(original->released);
  auto manifest =
      f.run([&](auto &txn) { return EcCatalog::getManifest(txn, f.object, 0, published->candidate.revision); });
  ASSERT_OK(manifest);
  EXPECT_EQ(manifest->pins, 1);
}

TYPED_TEST(TestEcV2DrainCatalog, IssuanceAndClosingSerializeInEitherCommitOrder) {
  auto &f = this->fixture;
  for (bool issuanceFirst : {false, true}) {
    auto request = f.intent();
    ASSERT_OK(request);
    request->stripe = issuanceFirst ? 1 : 0;
    auto digest = computeEcRequestDigest(*request, 64, f.content);
    ASSERT_OK(digest);
    request->requestDigest = *digest;
    auto reserved = f.begin(*request);
    ASSERT_OK(reserved);
    auto issuance = f.engine->createReadWriteTransaction();
    auto closer = f.engine->createReadWriteTransaction();
    ASSERT_OK(blockingWait(
        Reserve::checkIssuanceOpen(*issuance, f.object, Kind::WriteOperation, request->operation, f.owner)));
    const auto revoke = Uuid::random();
    ASSERT_OK(blockingWait(Drain::startCancel(*closer, f.object, request->operation, f.owner, f.authority, revoke)));
    ASSERT_OK(blockingWait((issuanceFirst ? issuance : closer)->commit()));
    if (issuanceFirst) {
      ASSERT_OK(blockingWait(closer->commit()));
    } else {
      ASSERT_ERROR(blockingWait(issuance->commit()), TransactionCode::kConflict);
    }
    issuance.reset();
    closer.reset();
    auto count = f.run([&](auto &txn) {
      return ec_v2_lifecycle::readIssuanceSequence(txn, f.object, Kind::WriteOperation, request->operation);
    });
    ASSERT_OK(count);
    EXPECT_EQ(*count, issuanceFirst ? 1u : 0u);
    ASSERT_OK(f.run([&](auto &txn) {
      return Drain::startCancel(txn, f.object, request->operation, f.owner, f.authority, revoke);
    }));
    ASSERT_ERROR(f.run([&](auto &txn) {
      return Reserve::checkIssuanceOpen(txn, f.object, Kind::WriteOperation, request->operation, f.owner);
    }),
                 StatusCode::kTokenStale);
  }
}

TYPED_TEST(TestEcV2DrainCatalog, IssuanceSequenceActuallyChangesWithoutChangingImmutableBindings) {
  auto &f = this->fixture;
  auto published = f.publishedFixture();
  ASSERT_OK(published);
  const auto pin = Uuid::random();
  ASSERT_OK(f.run([&](auto &txn) { return EcV2BindingCatalog::acquireRead(txn, f.object, 0, pin, f.owner); }));
  auto request = f.intent();
  ASSERT_OK(request);
  request->stripe = 9;
  auto digest = computeEcRequestDigest(*request, 64, f.content);
  ASSERT_OK(digest);
  request->requestDigest = *digest;
  ASSERT_OK(f.begin(*request));
  for (const auto kind : {Kind::ReadPin, Kind::WriteOperation}) {
    const auto scope = kind == Kind::ReadPin ? pin : request->operation;
    std::string bindingKey = kind == Kind::WriteOperation ? ec_v2_lifecycle::reservationKey(f.object, scope)
                                                          : std::string(kv::toStr(kv::KeyPrefix::EcV2Pin)) +
                                                                std::string(f.object.incarnation.asStringView()) +
                                                                std::string(scope.asStringView());
    auto before = f.run([&](auto &txn) { return txn.get(bindingKey); });
    ASSERT_OK(before);
    ASSERT_TRUE(*before);
    for (uint64_t expected = 1; expected != 3; ++expected) {
      ASSERT_OK(f.run([&](auto &txn) { return Reserve::checkIssuanceOpen(txn, f.object, kind, scope, f.owner); }));
      auto sequence =
          f.run([&](auto &txn) { return ec_v2_lifecycle::readIssuanceSequence(txn, f.object, kind, scope); });
      ASSERT_OK(sequence);
      EXPECT_EQ(*sequence, expected);
      auto after = f.run([&](auto &txn) { return txn.get(bindingKey); });
      ASSERT_OK(after);
      EXPECT_EQ(*after, *before);
    }
    ec_v2_lifecycle::IssuanceSequence exhausted;
    exhausted.sequence = std::numeric_limits<uint64_t>::max();
    ASSERT_OK(f.run([&](auto &txn) {
      return ec_v2_lifecycle::save(txn, ec_v2_lifecycle::issuanceKey(f.object, kind, scope), exhausted);
    }));
    ASSERT_ERROR(f.run([&](auto &txn) { return Reserve::checkIssuanceOpen(txn, f.object, kind, scope, f.owner); }),
                 StatusCode::kInvalidArg);
    auto unchanged =
        f.run([&](auto &txn) { return ec_v2_lifecycle::readIssuanceSequence(txn, f.object, kind, scope); });
    ASSERT_OK(unchanged);
    EXPECT_EQ(*unchanged, exhausted.sequence);
    exhausted.sequence = 0;
    ASSERT_OK(f.run([&](auto &txn) {
      return ec_v2_lifecycle::save(txn, ec_v2_lifecycle::issuanceKey(f.object, kind, scope), exhausted);
    }));
    ASSERT_ERROR(f.run([&](auto &txn) { return Reserve::checkIssuanceOpen(txn, f.object, kind, scope, f.owner); }),
                 StatusCode::kDataCorruption);
  }
}

TYPED_TEST(TestEcV2DrainCatalog, ReadIssuanceAndClosingSerializeInEitherCommitOrder) {
  auto &f = this->fixture;
  ASSERT_OK(f.publishedFixture());
  for (const bool issuanceFirst : {false, true}) {
    const auto pin = Uuid::random();
    ASSERT_OK(f.run([&](auto &txn) { return EcV2BindingCatalog::acquireRead(txn, f.object, 0, pin, f.owner); }));
    auto issuer = f.engine->createReadWriteTransaction();
    auto closer = f.engine->createReadWriteTransaction();
    ASSERT_OK(blockingWait(Reserve::checkIssuanceOpen(*issuer, f.object, Kind::ReadPin, pin, f.owner)));
    const auto revoke = Uuid::random();
    ASSERT_OK(blockingWait(Drain::startRead(*closer, f.object, pin, f.owner, f.authority, revoke)));
    ASSERT_OK(blockingWait((issuanceFirst ? issuer : closer)->commit()));
    if (issuanceFirst) {
      ASSERT_OK(blockingWait(closer->commit()));
    } else {
      ASSERT_ERROR(blockingWait(issuer->commit()), TransactionCode::kConflict);
    }
    issuer.reset();
    closer.reset();
    auto count =
        f.run([&](auto &txn) { return ec_v2_lifecycle::readIssuanceSequence(txn, f.object, Kind::ReadPin, pin); });
    ASSERT_OK(count);
    EXPECT_EQ(*count, issuanceFirst ? 1u : 0u);
    ASSERT_OK(f.run([&](auto &txn) { return Drain::startRead(txn, f.object, pin, f.owner, f.authority, revoke); }));
    ASSERT_ERROR(
        f.run([&](auto &txn) { return Reserve::checkIssuanceOpen(txn, f.object, Kind::ReadPin, pin, f.owner); }),
        StatusCode::kTokenStale);
  }
}

// This fixture exercises real V2 Rust target identities, durable denies and
// controller-signed ACKs. It invokes the control executor locally, not TCP;
// public Meta/Storage network acceptance belongs to the subsequent RPC batch.
class TestEcV2DrainPersistence : public hf3fs::testing::SetupFDB {
 protected:
  void SetUp() override {
    auto loaded = loadKey(keys.path());
    ASSERT_OK(loaded);
    key = *loaded;
    config.set_target_paths({directory.path()});
    config.set_allow_disk_without_uuid(true);
    config.set_ec_only(true);
    config.set_ec_staging_v2(true);
    targets = std::make_unique<storage::StorageTargets>(config, map);
    ASSERT_OK(targets->load(cpu));
    for (size_t i = 0; i != physical.size(); ++i) {
      storage::CreateTargetReq request;
      request.chainId = storage::ChainId(100 + i);
      request.targetId = storage::TargetId(200 + i);
      request.onlyChunkEngine = true;
      ASSERT_OK(targets->create(request, true));
      auto found = map.getByTargetId(request.targetId);
      ASSERT_OK(found);
      physical[i] = (*found)->storageTarget;
      auto state = physical[i]->ecScopeState();
      ASSERT_OK(state);
      endpoints[i] = {{request.chainId, request.targetId, flat::NodeId(300)},
                      uuid(state->second.engine),
                      uuid(state->second.incarnation)};
    }
  }
  void TearDown() override {
    control.reset();
    for (auto &target : physical) target.reset();
    map.release().reset();
    targets.reset();
    key.reset();
  }
  void initialize(CatalogFixture &f, bool fdb) {
    ASSERT_OK(f.initialize(fdb));
    std::copy_n(endpoints.begin(), 12, f.pool.begin());
    auto opened = storage::EcScopeControlExecutor::create(key, f.authority, flat::NodeId(300), [] { return kNow + 1; });
    ASSERT_OK(opened);
    control = std::move(*opened);
  }
  Result<storage::EcScopeTicket> hold(const EcV2DrainRecord &record, size_t index) {
    const auto &endpoint = record.identity.endpoints.endpoints[index];
    CHECK_RESULT(target, map.getByTargetId(endpoint.placement.target));
    CHECK_RESULT(state, target->storageTarget->ecScopeState());
    storage::EcScopeBinding binding{};
    binding.target = state.second;
    std::copy(std::begin(record.identity.object.incarnation.data),
              std::end(record.identity.object.incarnation.data),
              binding.object.begin());
    binding.kind = static_cast<uint8_t>(record.identity.kind);
    std::copy(std::begin(record.identity.scopeId.data), std::end(record.identity.scopeId.data), binding.scope.begin());
    binding.owner_uid = record.identity.owner.uid;
    std::copy(std::begin(record.identity.owner.client.data),
              std::end(record.identity.owner.client.data),
              binding.client_namespace.begin());
    RETURN_ON_ERROR(state.first->prepare(binding));
    return state.first->tryAdmit(binding);
  }
  Result<std::pair<storage::EcScopeControlRequest, storage::EcScopeControlAck>>
  observe(const EcV2DrainRecord &record, size_t index, storage::EcScopeControlAction action,
          bool certificate = false) {
    CHECK_RESULT(request, certificate ? Drain::makeCertificate(record, index, action, *key)
                                     : Drain::makeRequest(record, index, action, *key, kNow));
    CHECK_RESULT(target, map.getByTargetId(request.claims.targetId));
    CHECK_RESULT(ack, blockingWait(control->execute(action, request, target->storageTarget)));
    return std::pair{std::move(request), std::move(ack)};
  }
  Result<EcV2DrainRecord> record(CatalogFixture &f,
                                 const EcV2DrainRecord &snapshot,
                                 size_t index,
                                 storage::EcScopeControlAction action) {
    CHECK_RESULT(observation, observe(snapshot, index, action));
    CHECK_RESULT(verified, EcVerifiedDrainAck::verify(*key, snapshot, index, observation.first, observation.second));
    return f.run([&](auto &txn) { return Drain::recordAck(txn, verified, *key); });
  }
  folly::test::TemporaryDirectory directory, keys;
  CPUExecutorGroup cpu{1, "EcMetaDrainTest"};
  storage::StorageTargets::Config config;
  storage::AtomicallyTargetMap map;
  std::unique_ptr<storage::StorageTargets> targets;
  std::array<std::shared_ptr<storage::StorageTarget>, 24> physical;
  std::array<EcV2PhysicalEndpoint, 24> endpoints;
  std::shared_ptr<const storage::EcScopeControlKey> key;
  std::unique_ptr<storage::EcScopeControlExecutor> control;
};

TEST_F(TestEcV2DrainPersistence, MixedTimedAndCertificateObservationsReloadBeforeExactReadRelease) {
  using Action = storage::EcScopeControlAction;
  for (const bool fdb : {false, true}) {
    if (fdb && !std::getenv("EC_CATALOG_TEST_CLUSTER")) GTEST_SKIP() << "EC_CATALOG_TEST_CLUSTER not set";
    CatalogFixture f;
    ASSERT_NO_FATAL_FAILURE(initialize(f, fdb));
    auto published = f.publishedFixture();
    ASSERT_OK(published);
    const auto pin = Uuid::random();
    ASSERT_OK(f.run([&](auto &tx) { return EcV2BindingCatalog::acquireRead(tx, f.object, 0, pin, f.owner); }));
    const auto revocation = Uuid::random();
    auto closing = f.run([&](auto &tx) {
      return Drain::startRead(tx, f.object, pin, f.owner, f.authority, revocation);
    });
    ASSERT_OK(closing);
    ASSERT_EQ(closing->identity.endpoints.count, 12u);
    auto held = hold(*closing, 11);
    ASSERT_OK(held);
    std::optional<storage::EcScopeTicket> ticket(std::move(*held));
    for (size_t i = 0; i != 12; ++i) {
      auto observed = observe(*closing, i, Action::Revoke, i >= 6);
      ASSERT_OK(observed);
      EXPECT_EQ(observed->first.claims.version, i < 6 ? storage::kEcScopeControlVersion
                                                     : storage::kEcScopeControlCertificateVersion);
      EXPECT_EQ(observed->second.claims.version, observed->first.claims.version);
      auto verified = EcVerifiedDrainAck::verify(*key, *closing, i, observed->first, observed->second);
      if (i == 11) {
        ASSERT_EQ(observed->second.claims.state, storage::EcScopeControlState::Pending);
        ASSERT_ERROR(verified, StatusCode::kTokenStale);
      } else {
        ASSERT_OK(verified);
        ASSERT_OK(f.run([&](auto &tx) { return Drain::recordAck(tx, *verified, *key); }));
      }
    }
    ASSERT_ERROR(f.run([&](auto &tx) { return Drain::finishRead(tx, f.object, pin, f.owner, *key); }),
                 StatusCode::kTokenStale);
    auto reload = [&] {
      return f.run([&](auto &tx) { return Drain::get(tx, f.object, Kind::ReadPin, pin, f.owner); });
    };
    auto saved = reload();
    ASSERT_OK(saved);
    ASSERT_TRUE(*saved);
    ASSERT_ERROR(Drain::makeCertificate(**saved, 0, Action::Revoke, *key), StatusCode::kTokenStale);
    ASSERT_ERROR(Drain::makeCertificate(**saved, 12, Action::Query, *key), StatusCode::kTokenStale);
    ASSERT_OK(Drain::makeCertificate(**saved, 11, Action::Query, *key));
    EcV2DrainRecord decoded;
    const auto bytes = serde::serialize(**saved);
    ASSERT_OK(serde::deserialize(decoded, bytes));
    ASSERT_EQ(serde::serialize(decoded), bytes);
    ASSERT_OK(verifyEcDrainObservations(decoded, *key));
    ASSERT_FALSE(decoded.observations[11]);
    for (size_t i = 0; i != 11; ++i) {
      ASSERT_TRUE(decoded.observations[i]);
      ASSERT_EQ(decoded.observations[i]->request.claims.version,
                i < 6 ? storage::kEcScopeControlVersion : storage::kEcScopeControlCertificateVersion);
    }
    auto mismatched = decoded;
    mismatched.observations[6]->ack.claims.version = storage::kEcScopeControlVersion;
    ASSERT_FALSE(verifyEcDrainObservations(mismatched, *key));
    mismatched = decoded;
    mismatched.observations[6]->ack.claims.observedAtSeconds = kNow;
    ASSERT_FALSE(verifyEcDrainObservations(mismatched, *key));
    ticket.reset();
    auto last = observe(*closing, 11, Action::Query, true);
    ASSERT_OK(last);
    auto verified = EcVerifiedDrainAck::verify(*key, *closing, 11, last->first, last->second);
    ASSERT_OK(verified);
    ASSERT_OK(f.run([&](auto &tx) { return Drain::recordAck(tx, *verified, *key); }));
    ASSERT_OK(f.run([&](auto &tx) { return Drain::finishRead(tx, f.object, pin, f.owner, *key); }));
    ASSERT_OK(f.run([&](auto &tx) { return Drain::finishRead(tx, f.object, pin, f.owner, *key); }));
    saved = reload();
    ASSERT_OK(saved);
    ASSERT_TRUE(*saved);
    ASSERT_EQ((**saved).state, EcV2DrainState::ReadReleased);
    ASSERT_ERROR(Drain::makeCertificate(**saved, 11, Action::Query, *key), StatusCode::kTokenStale);
    ASSERT_OK(verifyEcDrainObservations(**saved, *key));
    auto manifest = f.run([&](auto &tx) {
      return EcCatalog::getManifest(tx, f.object, 0, published->candidate.revision);
    });
    ASSERT_OK(manifest);
    EXPECT_EQ(manifest->pins, 0);
    control.reset();
  }
}

TEST_F(TestEcV2DrainPersistence, RealFdbReadDrainKeepsOneControlKeyAcrossRetries) {
  if (!std::getenv("EC_CATALOG_TEST_CLUSTER")) GTEST_SKIP() << "EC_CATALOG_TEST_CLUSTER not set";
  using Action = storage::EcScopeControlAction;
  using Key = storage::EcScopeControlKey;
  CatalogFixture f;
  ASSERT_NO_FATAL_FAILURE(initialize(f, true));
  auto published = f.publishedFixture();
  ASSERT_OK(published);
  const auto pin = Uuid::random();
  ASSERT_OK(f.run([&](auto &txn) { return EcV2BindingCatalog::acquireRead(txn, f.object, 0, pin, f.owner); }));
  const auto revoke = Uuid::random();
  auto closing = f.run([&](auto &txn) { return Drain::startRead(txn, f.object, pin, f.owner, f.authority, revoke); });
  ASSERT_OK(closing);
  ASSERT_EQ(closing->identity.endpoints.count, 12u);
  auto reload = [&] {
    return f.run([&](auto &txn) { return Drain::get(txn, f.object, Kind::ReadPin, pin, f.owner); });
  };
  auto finish = [&](const Key &current) {
    return f.run([&](auto &txn) { return Drain::finishRead(txn, f.object, pin, f.owner, current); });
  };
  auto checkPin = [&](bool released) {
    auto held = f.run([&](auto &txn) { return EcCatalog::getPin(txn, f.object, pin); });
    ASSERT_OK(held);
    ASSERT_EQ(held->released, released);
    auto manifest = f.run([&](auto &txn) {
      return EcCatalog::getManifest(txn, f.object, 0, published->candidate.revision);
    });
    ASSERT_OK(manifest);
    ASSERT_EQ(manifest->pins, released ? 0u : 1u);
  };

  const auto original = key;
  const auto path = keys.path() / "rotated.key";
  std::ofstream out(path.string(), std::ios::binary | std::ios::trunc);
  out << std::string(32, 'R');
  out.close();
  ASSERT_TRUE(out.good());
  ASSERT_EQ(::chmod(path.c_str(), 0600), 0);
  auto loaded = Key::loadFile(std::filesystem::path(path.string()));
  ASSERT_OK(loaded);
  const std::shared_ptr<const Key> rotated(std::move(*loaded));
  auto install = [&](std::shared_ptr<const Key> selected) {
    auto opened =
        storage::EcScopeControlExecutor::create(selected, f.authority, flat::NodeId(300), [] { return kNow + 1; });
    ASSERT_OK(opened);
    key = std::move(selected);
    control = std::move(*opened);
  };

  // Even an empty prefix must not accept a delayed proof checked with
  // another key. The same proof succeeds with its original key.
  auto earliest = observe(*closing, 0, Action::Revoke);
  ASSERT_OK(earliest);
  auto delayed = EcVerifiedDrainAck::verify(*original, *closing, 0, earliest->first, earliest->second);
  ASSERT_OK(delayed);
  auto storeFirst = [&](const Key &current) {
    return f.run([&](auto &txn) { return Drain::recordAck(txn, *delayed, current); });
  };
  ASSERT_ERROR(storeFirst(*rotated), StatusCode::kAuthenticationFail);
  auto unchanged = reload();
  ASSERT_OK(unchanged);
  ASSERT_TRUE(*unchanged);
  ASSERT_EQ(serde::serialize(**unchanged), serde::serialize(*closing));
  ASSERT_OK(storeFirst(*original));
  for (size_t i = 1; i < 11; ++i) ASSERT_OK(record(f, *closing, i, Action::Revoke));
  auto before = reload();
  ASSERT_OK(before);
  ASSERT_TRUE(*before);
  ASSERT_FALSE((**before).observations[11]);
  for (size_t i = 0; i < 11; ++i) ASSERT_TRUE((**before).observations[i]);

  // Keep the same authority and physical targets. Only the control key changes.
  ASSERT_NO_FATAL_FAILURE(install(rotated));
  auto denied = observe(*closing, 11, Action::Revoke);
  ASSERT_OK(denied);
  ASSERT_OK(EcVerifiedDrainAck::verify(*rotated, *closing, 11, denied->first, denied->second));
  ASSERT_ERROR(EcVerifiedDrainAck::verify(*original, *closing, 11, denied->first, denied->second),
               StatusCode::kAuthenticationFail);
  auto last = record(f, *closing, 11, Action::Query);
  auto after = reload();
  ASSERT_OK(after);
  ASSERT_TRUE(*after);
  ASSERT_NO_FATAL_FAILURE(checkPin(false));
  if (last) {
    // A mixed set looks complete but neither key can release the pin.
    for (size_t i = 0; i < 12; ++i) ASSERT_TRUE((**after).observations[i]);
    ASSERT_ERROR(finish(*original), StatusCode::kAuthenticationFail);
    ASSERT_ERROR(finish(*rotated), StatusCode::kAuthenticationFail);
    FAIL() << "persisted a mixed-key drain and stranded the historical pin";
  }
  ASSERT_ERROR(last, StatusCode::kAuthenticationFail);
  ASSERT_EQ(serde::serialize(**after), serde::serialize(**before));
  ASSERT_ERROR(record(f, *closing, 0, Action::Query), StatusCode::kAuthenticationFail);
  ASSERT_ERROR(finish(*original), StatusCode::kTokenStale);

  // Recover the durable denial by query alone, with no second revocation.
  ASSERT_NO_FATAL_FAILURE(install(original));
  ASSERT_OK(record(f, *closing, 11, Action::Query));
  ASSERT_ERROR(finish(*rotated), StatusCode::kAuthenticationFail);
  ASSERT_NO_FATAL_FAILURE(checkPin(false));
  ASSERT_OK(finish(*original));
  ASSERT_OK(finish(*original));
  ASSERT_NO_FATAL_FAILURE(checkPin(true));
}

TEST_F(TestEcV2DrainPersistence, RealPendingThenAllAckReleaseSurvivesCommitRetryAndEpochAdvance) {
  for (bool fdb : {false, true}) {
    if (fdb && !std::getenv("EC_CATALOG_TEST_CLUSTER")) GTEST_SKIP() << "EC_CATALOG_TEST_CLUSTER not set";
    CatalogFixture f;
    ASSERT_NO_FATAL_FAILURE(initialize(f, fdb));
    auto published = f.publishedFixture();
    ASSERT_OK(published);
    const auto pin = Uuid::random();
    ASSERT_OK(f.run([&](auto &txn) { return EcV2BindingCatalog::acquireRead(txn, f.object, 0, pin, f.owner); }));
    const auto revoke = Uuid::random();
    auto closing = f.run([&](auto &txn) { return Drain::startRead(txn, f.object, pin, f.owner, f.authority, revoke); });
    ASSERT_OK(closing);
    auto admitted = hold(*closing, 11);
    ASSERT_OK(admitted);
    std::optional<storage::EcScopeTicket> ticket(std::move(*admitted));
    for (size_t i = 0; i != 11; ++i) ASSERT_OK(record(f, *closing, i, storage::EcScopeControlAction::Revoke));
    auto pending = observe(*closing, 11, storage::EcScopeControlAction::Revoke);
    ASSERT_OK(pending);
    ASSERT_EQ(pending->second.claims.state, storage::EcScopeControlState::Pending);
    ASSERT_ERROR(EcVerifiedDrainAck::verify(*key, *closing, 11, pending->first, pending->second),
                 StatusCode::kTokenStale);
    ASSERT_ERROR(f.run([&](auto &txn) { return Drain::finishRead(txn, f.object, pin, f.owner, *key); }),
                 StatusCode::kTokenStale);
    ticket.reset();
    auto observed = observe(*closing, 11, storage::EcScopeControlAction::Query);
    ASSERT_OK(observed);
    ASSERT_FALSE(EcVerifiedDrainAck::verify(*key, *closing, 10, observed->first, observed->second));
    auto forged = observed->second;
    forged.claims.bootNonce.data[0] ^= 1;
    ASSERT_FALSE(EcVerifiedDrainAck::verify(*key, *closing, 11, observed->first, forged));
    auto verified = EcVerifiedDrainAck::verify(*key, *closing, 11, observed->first, observed->second);
    ASSERT_OK(verified);
    ASSERT_OK(f.run([&](auto &txn) { return Drain::recordAck(txn, *verified, *key); }));
    ASSERT_OK(f.run([&](auto &txn) { return Drain::recordAck(txn, *verified, *key); }));
    // An advanced inode epoch stops new publication but is not permission to
    // leak the historical read reference of its authenticated owner forever.
    ASSERT_OK(f.run([&](auto &txn) -> CoTryTask<Void> {
      auto object = co_await EcCatalog::getObject(txn, f.object);
      CO_RETURN_ON_ERROR(object);
      ++object->epoch;
      std::string packed(kv::toStr(kv::KeyPrefix::EcObject));
      packed.append(f.object.incarnation.asStringView());
      const auto bytes = serde::serialize(*object);
      CO_RETURN_ON_ERROR(co_await txn.set(packed, bytes));
      co_return Void{};
    }));
    auto txn = f.engine->createReadWriteTransaction();
    ASSERT_OK(blockingWait(Drain::finishRead(*txn, f.object, pin, f.owner, *key)));
    auto loseFinalAck = [&]() -> CoTryTask<Void> {
      CO_RETURN_ON_ERROR(co_await txn->commit());
      co_return makeError(TransactionCode::kMaybeCommitted, "lost T2 ACK after actual commit");
    };
    ASSERT_ERROR(blockingWait(loseFinalAck()), TransactionCode::kMaybeCommitted);
    txn.reset();
    auto retry = f.run([&](auto &next) { return Drain::finishRead(next, f.object, pin, f.owner, *key); });
    ASSERT_OK(retry);
    EXPECT_TRUE(retry->released);
    auto manifest =
        f.run([&](auto &next) { return EcCatalog::getManifest(next, f.object, 0, published->candidate.revision); });
    ASSERT_OK(manifest);
    EXPECT_EQ(manifest->pins, 0);
    control.reset();
  }
}

TEST_F(TestEcV2DrainPersistence, RepairCancellationRequiresEveryOldAndNewInstanceBeforeReleasingImplicitPin) {
  for (bool fdb : {false, true}) {
    if (fdb && !std::getenv("EC_CATALOG_TEST_CLUSTER")) GTEST_SKIP() << "EC_CATALOG_TEST_CLUSTER not set";
    CatalogFixture f;
    ASSERT_NO_FATAL_FAILURE(initialize(f, fdb));
    auto published = f.publishedFixture();
    ASSERT_OK(published);
    std::copy_n(endpoints.begin() + 12, 12, f.pool.begin());
    auto request = f.intent(published->candidate.revision, kEcAllShards);
    ASSERT_OK(request);
    auto reserved = f.begin(*request);
    ASSERT_OK(reserved);
    ASSERT_EQ(reserved->operationEndpoints.count, 24);
    const auto revoke = Uuid::random();
    auto closing = f.run(
        [&](auto &txn) { return Drain::startCancel(txn, f.object, request->operation, f.owner, f.authority, revoke); });
    ASSERT_OK(closing);
    auto admitted = hold(*closing, 0);
    ASSERT_OK(admitted);
    std::optional<storage::EcScopeTicket> ticket(std::move(*admitted));
    auto pending = observe(*closing, 0, storage::EcScopeControlAction::Revoke);
    ASSERT_OK(pending);
    ASSERT_EQ(pending->second.claims.state, storage::EcScopeControlState::Pending);
    // Draining all twelve candidates (and eleven other sources) is insufficient.
    for (size_t i = 1; i != 24; ++i) ASSERT_OK(record(f, *closing, i, storage::EcScopeControlAction::Revoke));
    ASSERT_ERROR(
        f.run([&](auto &txn) { return Drain::finishCancel(txn, f.object, request->operation, f.owner, *key); }),
        StatusCode::kTokenStale);
    auto base =
        f.run([&](auto &txn) { return EcCatalog::getManifest(txn, f.object, 0, published->candidate.revision); });
    ASSERT_OK(base);
    EXPECT_EQ(base->pins, 1);
    ticket.reset();
    ASSERT_OK(record(f, *closing, 0, storage::EcScopeControlAction::Query));
    auto canceled =
        f.run([&](auto &txn) { return Drain::finishCancel(txn, f.object, request->operation, f.owner, *key); });
    ASSERT_OK(canceled);
    EXPECT_EQ(canceled->state, EcOperationState::Aborted);
    ASSERT_OK(f.run([&](auto &txn) { return Drain::finishCancel(txn, f.object, request->operation, f.owner, *key); }));
    base = f.run([&](auto &txn) { return EcCatalog::getManifest(txn, f.object, 0, published->candidate.revision); });
    ASSERT_OK(base);
    EXPECT_EQ(base->pins, 0);
    for (const auto &fragment : reserved->original.candidate.fragments) {
      auto reference = f.run([&](auto &txn) { return EcCatalog::getFragmentRef(txn, fragment.identity); });
      ASSERT_OK(reference);
      EXPECT_TRUE(reference->gcCandidate);
      EXPECT_EQ(reference->references, 0);
    }
    control.reset();
  }
}

TEST_F(TestEcV2DrainPersistence, RealFdbRepairReservationChecksFinalTargets) {
  if (!std::getenv("EC_CATALOG_TEST_CLUSTER")) GTEST_SKIP() << "EC_CATALOG_TEST_CLUSTER not set";
  for (uint16_t mask : {1, 3}) {
    SCOPED_TRACE(mask);
    CatalogFixture f;
    ASSERT_OK(f.initialize(true));
    const auto original = f.pool;
    auto published = f.publishedFixture();
    ASSERT_OK(published);
    // A replacement at the same logical address is a distinct instance.
    for (size_t i = 0; i < 2; ++i)
      if (mask & (1u << i)) f.pool[i].targetIncarnation = Uuid::random();
    auto request = f.intent(published->candidate.revision, mask);
    ASSERT_OK(request);
    auto reserve = [&](kv::IReadWriteTransaction &txn) -> CoTryTask<EcV2Reservation> {
      auto op = co_await EcCatalog::begin(txn, *request, f.owner);
      CO_RETURN_ON_ERROR(op);
      co_return co_await Reserve::reserve(txn, *op, f.owner, f.content, f.pool);
    };
    auto retire = [&](const EcV2PhysicalEndpoint &endpoint) {
      EcTargetRetirementIntent intent;
      intent.endpoint = endpoint;
      intent.authority = f.authority;
      intent.retirementId = Uuid::random();
      intent.owner = {flat::Uid(0), Uuid::random()};
      intent.requestId = Uuid::random();
      return intent;
    };
    const std::string prefix = mask == 1 ? "single_" : "double_";
    uint16_t rejected = 0;
    for (size_t i = 0; i < f.pool.size(); ++i) {
      SCOPED_TRACE(i);
      auto txn = f.engine->createReadWriteTransaction();
      ASSERT_OK(blockingWait(EcTargetRetirementCatalog::prepare(*txn, retire(f.pool[i]))));
      auto result = blockingWait(reserve(*txn));
      if (!result) {
        ASSERT_EQ(result.error().code(), StatusCode::kTokenStale);
        rejected |= 1u << i;
      }
      // Discard the entire transaction, including Begin's tentative pin.
    }
    RecordProperty(prefix + "refused", std::to_string(rejected));
    EXPECT_EQ(rejected, kEcAllShards);
    {
      auto txn = f.engine->createReadWriteTransaction();
      ASSERT_OK(blockingWait(EcTargetRetirementCatalog::prepare(*txn, retire(original[0]))));
      auto result = blockingWait(reserve(*txn));
      ASSERT_OK(result);
      EXPECT_EQ(result->operationEndpoints.count, mask == 1 ? 13 : 14);
      for (size_t i = 0; i < f.pool.size(); ++i) EXPECT_EQ(result->candidates[i].endpoint, f.pool[i]);
    }

    // Both the retained binding and its (initially absent) retirement key
    // must participate in conflict detection. Rewrite identical bytes so the
    // first race leaves the layout unchanged for the second one.
    for (bool retiring : {false, true}) {
      auto raw = f.engine->createReadWriteTransaction();
      EcFileTreeTxnBudget pending(*raw, EcFileTreeTxnBudget::Profile::Repair);
      ASSERT_OK(blockingWait(reserve(pending)));
      auto other = f.engine->createReadWriteTransaction();
      if (retiring) {
        const auto &usage = pending.usage();
        RecordProperty(prefix + "keys", std::to_string(usage.keyOperations));
        RecordProperty(prefix + "read_bytes", std::to_string(usage.readBytes));
        RecordProperty(prefix + "mutation_bytes", std::to_string(usage.mutationBytes));
        RecordProperty(prefix + "conflict_bytes", std::to_string(usage.conflictBytes));
        ASSERT_OK(blockingWait(EcTargetRetirementCatalog::prepare(*other, retire(f.pool.back()))));
      } else {
        auto key = ec_tree_detail::allocationKey(kv::KeyPrefix::EcV2Allocation,
                                                 published->candidate.fragments.back().identity);
        ASSERT_OK(key);
        auto bytes = blockingWait(other->get(*key));
        ASSERT_OK(bytes);
        ASSERT_TRUE(*bytes);
        ASSERT_OK(blockingWait(other->set(*key, **bytes)));
      }
      ASSERT_OK(blockingWait(other->commit()));
      auto commit = blockingWait(pending.commit());
      const auto code = commit ? StatusCode::kOK : commit.error().code();
      RecordProperty(prefix + (retiring ? "retirement_commit" : "binding_commit"), std::to_string(code));
      EXPECT_EQ(code, TransactionCode::kConflict);
    }
  }
}
}  // namespace
}  // namespace hf3fs::meta::server
