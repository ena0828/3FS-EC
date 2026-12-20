#include <array>
#include <fstream>
#include <functional>
#include <limits>
#include <memory>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <vector>

#include "fbs/storage/EcGcProbe.h"
#include "tests/GtestHelpers.h"

namespace hf3fs::storage {
namespace {
using Codec = ec_gc_probe_detail::Codec;
constexpr std::array kinds{EcGcProbeKind::Gc, EcGcProbeKind::Absent};
constexpr uint64_t lifetime = 1000;
static_assert(EcGcProbeRequest::kFrameBytes == 113);
static_assert(EcGcProbeChallenge::kFrameBytes == 201);
static_assert(EcGcProbeConfirmation::kFrameBytes == 241);
static_assert(EcGcProbeObservation::kFrameBytes == 345);

Uuid uuid(uint8_t first) {
  Uuid result;
  for (size_t i = 0; i != 16; ++i) result.data[i] = static_cast<uint8_t>(first + i);
  return result;
}
template <size_t N>
std::string bytes(const std::array<uint8_t, N> &value) {
  return {reinterpret_cast<const char *>(value.data()), value.size()};
}
void append(std::string &out, const Uuid &value) {
  out.append(reinterpret_cast<const char *>(value.data), 16);
}
void append(std::string &out, uint64_t value, size_t width) {
  for (size_t i = 0; i != width; ++i) out.push_back(static_cast<char>(value >> (8 * (width - i - 1))));
}
std::string tag(std::string_view body) {
  std::array<uint8_t, 32> key{}, digest{};
  for (size_t i = 0; i != key.size(); ++i) key[i] = static_cast<uint8_t>(i + 1);
  unsigned int size = 0;
  if (!HMAC(EVP_sha256(), key.data(), key.size(), reinterpret_cast<const uint8_t *>(body.data()),
            body.size(), digest.data(), &size) || size != digest.size()) {
    throw std::runtime_error("test HMAC failed");
  }
  return bytes(digest);
}
template <typename T>
void roundTrip(const T &value, std::string_view readable) {
  const auto frame = bytes(Codec::frame(value));
  EXPECT_EQ(frame.size(), T::kFrameBytes);
  EXPECT_EQ(serde::serialize(value), serde::serialize(std::string_view(frame)));
  T decoded;
  ASSERT_OK(serde::deserialize(decoded, serde::serialize(value)));
  EXPECT_EQ(Codec::frame(decoded), Codec::frame(value));
  ASSERT_OK(Codec::decode<T>(frame));
  EXPECT_FALSE(Codec::decode<T>(std::string_view(frame).substr(0, frame.size() - 1)));
  EXPECT_FALSE(Codec::decode<T>(frame + '\0'));
  auto wrongDomain = frame;
  wrongDomain[0] ^= 1;
  EXPECT_FALSE(Codec::decode<T>(wrongDomain));
  EXPECT_EQ(fmt::format("{}", value), readable);
  EXPECT_EQ(serde::toJsonString(value), '"' + std::string(readable) + '"');
  EXPECT_FALSE(serde::fromJsonString(decoded, serde::toJsonString(value)));
}

class TestEcGcProbe : public ::testing::Test {
 protected:
  void SetUp() override {
    auto loaded = loadKey("g.key");
    ASSERT_OK(loaded);
    key_ = std::move(*loaded);
  }
  Result<std::shared_ptr<const EcGcKey>> loadKey(std::string_view filename, uint8_t offset = 0) {
    const auto path = directory_.path() / std::string(filename);
    std::array<uint8_t, 32> secret{};
    for (size_t i = 0; i != secret.size(); ++i) secret[i] = static_cast<uint8_t>(i + 1 + offset);
    std::ofstream output(path.string(), std::ios::binary | std::ios::trunc);
    output.write(reinterpret_cast<const char *>(secret.data()), secret.size());
    output.close();
    if (!output.good() || ::chmod(path.c_str(), 0600) != 0) return makeError(StatusCode::kIOError);
    CHECK_RESULT(key, EcGcKey::loadFile(std::filesystem::path(path.string()), keyId_, {}));
    return std::shared_ptr<const EcGcKey>(std::move(key));
  }
  EcGcProbeClock clientClock() {
    return [this]() -> std::optional<uint64_t> {
      if (clientThrows_) throw std::runtime_error("client boot clock unavailable");
      return client_;
    };
  }
  EcGcProbeClock receiverClock() {
    return [this]() -> std::optional<uint64_t> {
      if (receiverThrows_) throw std::runtime_error("receiver boot clock unavailable");
      return receiver_;
    };
  }
  Result<std::shared_ptr<EcGcProbeSession>> session(EcGcProbeKind kind, uint64_t duration = lifetime) {
    return EcGcProbeSession::start(key_, kind, authority_, node_, chain_, target_, duration, clientClock());
  }
  Result<EcGcProbeChallenge> challenge(EcGcProbeRuntime &runtime, const EcGcProbeSession &call, EcGcProbeKind kind) {
    return runtime.challenge(*key_, kind, authority_, node_, boot_, call.request());
  }
  Result<Void> verify(EcGcProbeRuntime &runtime, const EcGcProbeConfirmation &confirmation, EcGcProbeKind kind) {
    return runtime.verify(*key_, kind, authority_, node_, boot_, confirmation);
  }

  folly::test::TemporaryDirectory directory_;
  std::shared_ptr<const EcGcKey> key_;
  Uuid keyId_ = uuid(0x10), authority_ = uuid(0x30), boot_ = uuid(0x50);
  NodeId node_{0x01020304};
  ChainId chain_{0x05060708};
  TargetId target_{0x0102030405060708};
  std::optional<uint64_t> client_ = 1'000'000, receiver_ = 9'000'000'000;
  bool clientThrows_ = false, receiverThrows_ = false;
};

TEST_F(TestEcGcProbe, IdentityOnlyUsesTheControlRoleAndIndependentDeadlines) {
  // Use identical fixture bytes under both types to test the role checks
  // independently of production key-file separation.
  auto loaded = EcScopeControlKey::loadFile(std::filesystem::path((directory_.path() / "g.key").string()));
  ASSERT_OK(loaded);
  std::shared_ptr<const EcScopeControlKey> control(std::move(*loaded));
  constexpr auto identity = EcGcProbeKind::Target;
  auto start = [&](uint64_t ttl) {
    return EcGcProbeSession::startTarget(control, authority_, node_, chain_, target_, ttl, clientClock());
  };
  EXPECT_FALSE(session(identity));
  EXPECT_FALSE(start(0));
  EXPECT_FALSE(start(kEcTargetProbeMaxMicros + 1));
  auto call = start(lifetime);
  ASSERT_OK(call);
  const auto &request = (*call)->request();
  EXPECT_EQ(request.kind, identity);
  EXPECT_TRUE(request.keyId.is_nil());
  const auto frame = bytes(Codec::frame(request));
  EXPECT_EQ(frame.substr(0, 8), "3FSCPQ01");
  EXPECT_EQ(frame.substr(frame.size() - 32), tag(frame.substr(0, frame.size() - 32)));
  roundTrip(request, "EcGcProbeRequest(REDACTED)");
  EcGcProbeRuntime runtime(receiverClock());
  EXPECT_FALSE(runtime.challenge(*key_, identity, authority_, node_, boot_, request));
  for (auto kind : kinds) {
    auto gc = session(kind);
    ASSERT_OK(gc);
    EXPECT_FALSE(runtime.challenge(*control, kind, authority_, node_, boot_, (*gc)->request()));
    EXPECT_FALSE(runtime.challenge(*control, identity, authority_, node_, boot_, (*gc)->request()));
  }
  auto challenge = runtime.challenge(*control, identity, authority_, node_, boot_, request);
  ASSERT_OK(challenge);
  EXPECT_EQ(bytes(Codec::frame(*challenge)).substr(0, 8), "3FSCPC01");
  roundTrip(*challenge, "EcGcProbeChallenge(REDACTED)");
  auto confirmation = (*call)->confirm(*challenge);
  ASSERT_OK(confirmation);
  EXPECT_FALSE((*call)->confirm(*challenge));
  EXPECT_EQ(bytes(Codec::frame(*confirmation)).substr(0, 8), "3FSCPA01");
  roundTrip(*confirmation, "EcGcProbeConfirmation(REDACTED)");
  EXPECT_FALSE(runtime.verify(*key_, identity, authority_, node_, boot_, *confirmation));
  EXPECT_FALSE(runtime.verify(*control, identity, authority_, node_, uuid(0x60), *confirmation));
  *receiver_ += lifetime - 1;
  ASSERT_OK(runtime.verify(*control, identity, authority_, node_, boot_, *confirmation));
  ++*receiver_;
  EXPECT_FALSE(runtime.verify(*control, identity, authority_, node_, boot_, *confirmation));
  ASSERT_OK((*call)->check());
  *client_ += lifetime;
  EXPECT_FALSE((*call)->check());
}

TEST_F(TestEcGcProbe, CanonicalDomainsFullPredecessorsAndBinaryRoundtrip) {
  for (const auto kind : kinds) {
    SCOPED_TRACE(static_cast<int>(kind));
    auto call = session(kind);
    ASSERT_OK(call);
    EcGcProbeRuntime runtime(receiverClock());
    auto offered = challenge(runtime, **call, kind);
    ASSERT_OK(offered);
    auto confirmed = (*call)->confirm(*offered);
    ASSERT_OK(confirmed);
    ASSERT_OK(verify(runtime, *confirmed, kind));
    const auto &request = (*call)->request();
    std::string expected = kind == EcGcProbeKind::Gc ? "3FSGPQ01" : "3FSAPQ01";
    append(expected, static_cast<uint8_t>(kind), 1);
    append(expected, keyId_);
    append(expected, authority_);
    append(expected, node_.toUnderType(), 4);
    append(expected, chain_.toUnderType(), 4);
    append(expected, target_.toUnderType(), 8);
    append(expected, request.nonce);
    append(expected, lifetime, 8);
    expected += tag(expected);
    EXPECT_EQ(bytes(Codec::frame(request)), expected);
    std::string next = kind == EcGcProbeKind::Gc ? "3FSGPC01" : "3FSAPC01";
    next += expected;
    append(next, boot_);
    append(next, offered->nonce);
    append(next, *receiver_, 8);
    append(next, *receiver_ + lifetime, 8);
    next += tag(next);
    EXPECT_EQ(bytes(Codec::frame(*offered)), next);
    std::string final = kind == EcGcProbeKind::Gc ? "3FSGPA01" : "3FSAPA01";
    final += next;
    final += tag(final);
    EXPECT_EQ(bytes(Codec::frame(*confirmed)), final);
    roundTrip(request, "EcGcProbeRequest(REDACTED)");
    roundTrip(*offered, "EcGcProbeChallenge(REDACTED)");
    roundTrip(*confirmed, "EcGcProbeConfirmation(REDACTED)");
  }
  // A valid observation must come from the real executor and target. Its
  // frame/domain, redaction and repeated consumer verification belong there.
}

TEST_F(TestEcGcProbe, IndependentClockOriginsAndSuspendConsumeEachLocalBudget) {
  constexpr std::array<uint64_t, 2> origins{100, uint64_t{1} << 60};
  for (const auto kind : kinds) {
    for (const auto origin : origins) {
      client_ = origin;
      receiver_ = origin == origins[0] ? origins[1] : origins[0];
      EcGcProbeRuntime runtime(receiverClock());
      auto call = session(kind);
      ASSERT_OK(call);
      auto offered = challenge(runtime, **call, kind);
      ASSERT_OK(offered);
      // BOOTTIME advances across a simulated pause; no wall-clock comparison
      // between the two hosts is involved.
      *client_ += lifetime - 1;
      *receiver_ += lifetime - 1;
      auto confirmed = (*call)->confirm(*offered);
      ASSERT_OK(confirmed);
      ASSERT_OK(verify(runtime, *confirmed, kind));
      ASSERT_OK((*call)->check());
      ++*client_;
      ++*receiver_;
      EXPECT_FALSE((*call)->check());
      EXPECT_FALSE(verify(runtime, *confirmed, kind));
    }
  }
}

TEST_F(TestEcGcProbe, ConfirmationIsSingleUseAndDoesNotRenewTheCallDeadline) {
  for (const auto kind : kinds) {
    client_ = 1000;
    EcGcProbeRuntime runtime(receiverClock());
    auto call = session(kind);
    ASSERT_OK(call);
    const auto request = Codec::frame((*call)->request());
    auto first = challenge(runtime, **call, kind);
    auto second = challenge(runtime, **call, kind);
    ASSERT_OK(first);
    ASSERT_OK(second);
    client_ = 1000 + lifetime - 1;
    auto confirmed = (*call)->confirm(*first);
    ASSERT_OK(confirmed);
    EXPECT_FALSE((*call)->confirm(*first));
    EXPECT_FALSE((*call)->confirm(*second));
    EXPECT_EQ(Codec::frame((*call)->request()), request);
    client_ = 1000 + lifetime;
    EXPECT_FALSE((*call)->check());
    EXPECT_FALSE((*call)->confirm(*second));
  }
}

TEST_F(TestEcGcProbe, ReceiverDeadlineIsFixedWhenConfirmationArrivesLate) {
  for (const auto kind : kinds) {
    receiver_ = 100;
    EcGcProbeRuntime runtime(receiverClock());
    auto call = session(kind);
    ASSERT_OK(call);
    auto offered = challenge(runtime, **call, kind);
    ASSERT_OK(offered);
    receiver_ = 100 + lifetime - 1;
    auto confirmed = (*call)->confirm(*offered);
    ASSERT_OK(confirmed);
    ASSERT_OK(verify(runtime, *confirmed, kind));
    receiver_ = 100 + lifetime;
    EXPECT_FALSE(verify(runtime, *confirmed, kind));
    ASSERT_OK((*call)->check());  // The client clock has not advanced.
  }
}

TEST_F(TestEcGcProbe, DelayedChallengeCannotRestartAnUnconfirmedCall) {
  for (const auto kind : kinds) {
    client_ = 100;
    auto call = session(kind);
    ASSERT_OK(call);
    // A receiver may answer a delayed first message with a fresh local window.
    // That window cannot restart the already exhausted caller's original call.
    client_ = 100 + lifetime;
    EcGcProbeRuntime runtime(receiverClock());
    auto offered = challenge(runtime, **call, kind);
    ASSERT_OK(offered);
    EXPECT_FALSE((*call)->confirm(*offered));
    EXPECT_FALSE((*call)->check());
  }
}

TEST_F(TestEcGcProbe, ClientClockRollbackFailureAndExceptionArePermanent) {
  for (const auto kind : kinds) {
    for (const int fault : {0, 1, 2}) {
      SCOPED_TRACE(fault);
      client_ = 100;
      clientThrows_ = false;
      auto call = session(kind);
      ASSERT_OK(call);
      client_ = 110;
      ASSERT_OK((*call)->check());
      if (fault == 0) client_ = 109;
      if (fault == 1) client_.reset();
      if (fault == 2) clientThrows_ = true;
      EXPECT_FALSE((*call)->check());
      client_ = 111;
      clientThrows_ = false;
      EXPECT_FALSE((*call)->check());
      EcGcProbeRuntime runtime(receiverClock());
      auto offered = challenge(runtime, **call, kind);
      ASSERT_OK(offered);
      EXPECT_FALSE((*call)->confirm(*offered));
    }
  }
}

TEST_F(TestEcGcProbe, ReceiverClockRollbackFailureAndExceptionArePermanent) {
  for (const auto kind : kinds) {
    for (const int fault : {0, 1, 2}) {
      SCOPED_TRACE(fault);
      receiver_ = 100;
      receiverThrows_ = false;
      EcGcProbeRuntime runtime(receiverClock());
      auto call = session(kind);
      ASSERT_OK(call);
      auto offered = challenge(runtime, **call, kind);
      ASSERT_OK(offered);
      auto confirmed = (*call)->confirm(*offered);
      ASSERT_OK(confirmed);
      receiver_ = 110;
      ASSERT_OK(verify(runtime, *confirmed, kind));
      if (fault == 0) receiver_ = 109;
      if (fault == 1) receiver_.reset();
      if (fault == 2) receiverThrows_ = true;
      EXPECT_FALSE(verify(runtime, *confirmed, kind));
      receiver_ = 111;
      receiverThrows_ = false;
      EXPECT_FALSE(verify(runtime, *confirmed, kind));
      EXPECT_FALSE(challenge(runtime, **call, kind));
    }
  }
}

TEST_F(TestEcGcProbe, OldBootIdentityAndStoppedRuntimeRejectConfirmation) {
  for (const auto kind : kinds) {
    EcGcProbeRuntime first(receiverClock());
    auto call = session(kind);
    ASSERT_OK(call);
    auto offered = challenge(first, **call, kind);
    ASSERT_OK(offered);
    auto confirmed = (*call)->confirm(*offered);
    ASSERT_OK(confirmed);
    ASSERT_OK(verify(first, *confirmed, kind));
    EcGcProbeRuntime reopened(receiverClock());
    EXPECT_FALSE(reopened.verify(*key_, kind, authority_, node_, uuid(0x60), *confirmed));
    first.stop();
    first.stop();
    EXPECT_FALSE(verify(first, *confirmed, kind));
    EXPECT_FALSE(challenge(first, **call, kind));
  }
}

TEST_F(TestEcGcProbe, ExactRequestAndTargetBindingRejectAnotherValidChallenge) {
  for (const auto kind : kinds) {
    for (const int changed : {0, 1, 2}) {
      auto call = session(kind);
      ASSERT_OK(call);
      auto other = EcGcProbeSession::start(key_, kind, authority_, node_,
                                           changed == 1 ? ChainId{chain_.toUnderType() + 1} : chain_,
                                           changed == 2 ? TargetId{target_.toUnderType() + 1} : target_,
                                           lifetime, clientClock());
      ASSERT_OK(other);
      EcGcProbeRuntime runtime(receiverClock());
      auto offered = challenge(runtime, **other, kind);
      ASSERT_OK(offered);
      EXPECT_FALSE((*call)->confirm(*offered));
      ASSERT_OK((*other)->confirm(*offered));
    }
  }
}

TEST_F(TestEcGcProbe, RequestAuthenticationIncludesEveryPublicFieldAndRole) {
  auto wrong = loadKey("other.key", 1);
  ASSERT_OK(wrong);
  const std::vector<std::function<void(EcGcProbeRequest &)>> changes{
      [](auto &v) { v.kind = v.kind == EcGcProbeKind::Gc ? EcGcProbeKind::Absent : EcGcProbeKind::Gc; },
      [](auto &v) { v.keyId.data[0] ^= 1; }, [](auto &v) { v.authority.data[0] ^= 1; },
      [](auto &v) { ++v.nodeId; }, [](auto &v) { ++v.chainId; }, [](auto &v) { ++v.targetId; },
      [](auto &v) { v.nonce.data[0] ^= 1; }, [](auto &v) { --v.lifetimeMicros; }};
  for (const auto kind : kinds) {
    auto call = session(kind);
    ASSERT_OK(call);
    for (const auto &change : changes) {
      EcGcProbeRuntime runtime(receiverClock());
      ASSERT_OK(challenge(runtime, **call, kind));
      auto altered = (*call)->request();
      change(altered);
      EXPECT_FALSE(runtime.challenge(*key_, kind, authority_, node_, boot_, altered));
    }
    EcGcProbeRuntime runtime(receiverClock());
    const auto &request = (*call)->request();
    EXPECT_FALSE(runtime.challenge(**wrong, kind, authority_, node_, boot_, request));
    EXPECT_FALSE(runtime.challenge(*key_, kind, uuid(0x31), node_, boot_, request));
    EXPECT_FALSE(runtime.challenge(*key_, kind, authority_, NodeId{7}, boot_, request));
    const auto otherKind = kind == EcGcProbeKind::Gc ? EcGcProbeKind::Absent : EcGcProbeKind::Gc;
    EXPECT_FALSE(runtime.challenge(*key_, otherKind, authority_, node_, boot_, request));
    auto frame = bytes(Codec::frame(request));
    frame.back() ^= 1;
    auto altered = Codec::decode<EcGcProbeRequest>(frame);
    ASSERT_OK(altered);
    EXPECT_FALSE(runtime.challenge(*key_, kind, authority_, node_, boot_, *altered));
  }
}

TEST_F(TestEcGcProbe, ChallengeAndConfirmationAuthenticateTheCompletePrecedingFrame) {
  const std::vector<std::function<void(EcGcProbeChallenge &)>> changes{
      [](auto &v) { v.request.nonce.data[0] ^= 1; }, [](auto &v) { ++v.request.targetId; },
      [](auto &v) { v.bootNonce.data[0] ^= 1; }, [](auto &v) { v.nonce.data[0] ^= 1; },
      [](auto &v) { ++v.issuedBootMicros; }, [](auto &v) { --v.expiresBootMicros; }};
  for (const auto kind : kinds) {
    for (const auto &change : changes) {
      auto call = session(kind);
      ASSERT_OK(call);
      EcGcProbeRuntime runtime(receiverClock());
      auto offered = challenge(runtime, **call, kind);
      ASSERT_OK(offered);
      auto altered = *offered;
      change(altered);
      EXPECT_FALSE((*call)->confirm(altered));
    }
    auto call = session(kind);
    ASSERT_OK(call);
    EcGcProbeRuntime runtime(receiverClock());
    auto offered = challenge(runtime, **call, kind);
    ASSERT_OK(offered);
    auto confirmed = (*call)->confirm(*offered);
    ASSERT_OK(confirmed);
    for (const auto &change : changes) {
      EcGcProbeRuntime verifier(receiverClock());
      ASSERT_OK(verify(verifier, *confirmed, kind));
      auto altered = *confirmed;
      change(altered.challenge);
      EXPECT_FALSE(verify(verifier, altered, kind));
    }
    auto frame = bytes(Codec::frame(*confirmed));
    frame.back() ^= 1;
    auto altered = Codec::decode<EcGcProbeConfirmation>(frame);
    ASSERT_OK(altered);
    EXPECT_FALSE(verify(runtime, *altered, kind));
  }
}

TEST_F(TestEcGcProbe, InvalidInputsClockReadsAndDeadlineOverflowFailClosed) {
  for (const auto kind : kinds) {
    client_ = 100;
    ASSERT_OK(session(kind, kEcGcProbeMaxMicros));
    EXPECT_FALSE(session(kind, 0));
    EXPECT_FALSE(session(kind, kEcGcProbeMaxMicros + 1));
    EXPECT_FALSE(EcGcProbeSession::start({}, kind, authority_, node_, chain_, target_, lifetime, clientClock()));
    EXPECT_FALSE(EcGcProbeSession::start(key_, kind, Uuid::zero(), node_, chain_, target_, lifetime, clientClock()));
    EXPECT_FALSE(EcGcProbeSession::start(key_, kind, authority_, NodeId{}, chain_, target_, lifetime, clientClock()));
    EXPECT_FALSE(EcGcProbeSession::start(key_, kind, authority_, node_, ChainId{}, target_, lifetime, clientClock()));
    EXPECT_FALSE(EcGcProbeSession::start(key_, kind, authority_, node_, chain_, TargetId{}, lifetime, clientClock()));
    EXPECT_FALSE(EcGcProbeSession::start(key_, kind, authority_, node_, chain_, target_, lifetime, EcGcProbeClock{}));
    client_.reset();
    EXPECT_FALSE(session(kind));
    client_ = 100;
    clientThrows_ = true;
    EXPECT_FALSE(session(kind));
    clientThrows_ = false;
    client_ = std::numeric_limits<uint64_t>::max() - lifetime + 1;
    EXPECT_FALSE(session(kind));
    client_ = 100;
    auto call = session(kind);
    ASSERT_OK(call);
    receiver_.reset();
    EcGcProbeRuntime unavailable(receiverClock());
    EXPECT_FALSE(challenge(unavailable, **call, kind));
    receiver_ = 100;
    EXPECT_FALSE(challenge(unavailable, **call, kind));
    receiver_ = std::numeric_limits<uint64_t>::max() - lifetime + 1;
    EcGcProbeRuntime runtime(receiverClock());
    EXPECT_FALSE(challenge(runtime, **call, kind));
  }
  EXPECT_FALSE(session(static_cast<EcGcProbeKind>(0)));
  EXPECT_FALSE(session(static_cast<EcGcProbeKind>(3)));
}
}  // namespace
}  // namespace hf3fs::storage
