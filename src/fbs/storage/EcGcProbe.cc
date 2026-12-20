#include "EcGcProbe.h"

#include <algorithm>
#include <cassert>
#include <cstring>
#include <type_traits>

#include "fbs/storage/EcAuthorizationCrypto.h"

namespace hf3fs::storage {
namespace {
using Codec = ec_gc_probe_detail::Codec;
using Crypto = ec_authorization_detail::Access;
using Request = EcGcProbeRequest;
using Challenge = EcGcProbeChallenge;
using Confirmation = EcGcProbeConfirmation;
using Observation = EcGcProbeObservation;

bool gcRole(EcGcProbeKind kind) {
  return kind == EcGcProbeKind::Gc || kind == EcGcProbeKind::Absent;
}

const Request &intent(const Request &r) { return r; }
const Request &intent(const Challenge &c) { return c.request; }
const Request &intent(const Confirmation &c) { return c.challenge.request; }
const Request &intent(const Observation &o) { return intent(o.confirmation); }

std::string_view domain(const Request &r) {
  if (r.kind == EcGcProbeKind::Target) return "3FSCPQ01";
  return r.kind == EcGcProbeKind::Gc ? "3FSGPQ01" : "3FSAPQ01";
}
std::string_view domain(const Challenge &c) {
  if (intent(c).kind == EcGcProbeKind::Target) return "3FSCPC01";
  return intent(c).kind == EcGcProbeKind::Gc ? "3FSGPC01" : "3FSAPC01";
}
std::string_view domain(const Confirmation &c) {
  if (intent(c).kind == EcGcProbeKind::Target) return "3FSCPA01";
  return intent(c).kind == EcGcProbeKind::Gc ? "3FSGPA01" : "3FSAPA01";
}
std::string_view domain(const Observation &o) {
  if (intent(o).kind == EcGcProbeKind::Target) return "3FSCPR01";
  return intent(o).kind == EcGcProbeKind::Gc ? "3FSGPR01" : "3FSAPR01";
}

bool valid(const Request &r) {
  const bool permitted = r.kind == EcGcProbeKind::Target
                             ? r.keyId.is_nil() && r.lifetimeMicros <= kEcTargetProbeMaxMicros
                             : gcRole(r.kind) && !r.keyId.is_nil();
  return permitted && !r.authority.is_nil() && !r.nonce.is_nil() &&
         r.nodeId != NodeId{} && r.chainId != ChainId{} && r.targetId != TargetId{} &&
         r.lifetimeMicros && r.lifetimeMicros <= kEcGcProbeMaxMicros;
}
bool valid(const Challenge &c) {
  return valid(c.request) && !c.bootNonce.is_nil() && !c.nonce.is_nil() &&
         c.expiresBootMicros > c.issuedBootMicros &&
         c.expiresBootMicros - c.issuedBootMicros == c.request.lifetimeMicros;
}
bool valid(const Confirmation &c) { return valid(c.challenge); }
bool valid(const Observation &o) {
  const auto &r = intent(o);
  const auto &c = o.confirmation.challenge;
  const auto &e = o.endpoint;
  if (!valid(c) || e.nodeId != r.nodeId || e.chainId != r.chainId || e.targetId != r.targetId ||
      e.engineUuid.is_nil() || e.targetIncarnation.is_nil() || o.dataProtocol != 2 ||
      o.observedBootMicros < c.issuedBootMicros || o.observedBootMicros >= c.expiresBootMicros)
    return false;
  if (r.kind == EcGcProbeKind::Target)
    return !o.diskFormat && !o.gcProtocol && !o.capabilities;
  return o.diskFormat == 3 && ecGcProtocolSupports(o.gcProtocol, r.kind == EcGcProbeKind::Gc ? 1 : 2) &&
         (o.capabilities == 2 || o.capabilities == 3);
}

struct Writer {
  std::span<uint8_t> rest;
  void raw(std::span<const uint8_t> bytes) {
    assert(bytes.size() <= rest.size());
    std::copy(bytes.begin(), bytes.end(), rest.begin());
    rest = rest.subspan(bytes.size());
  }
  void uuid(const Uuid &v) { raw({v.data, 16}); }
  void number(uint64_t value, size_t width) {
    assert(width <= 8 && width <= rest.size());
    for (size_t i = 0; i < width; ++i) rest[i] = static_cast<uint8_t>(value >> (8 * (width - 1 - i)));
    rest = rest.subspan(width);
  }
};

struct Reader {
  std::string_view rest;
  std::string_view take(size_t n) {
    assert(n <= rest.size());
    auto prefix = rest.substr(0, n);
    rest.remove_prefix(n);
    return prefix;
  }
  uint64_t number(size_t width) {
    uint64_t value = 0;
    for (auto byte : take(width)) value = (value << 8) | static_cast<uint8_t>(byte);
    return value;
  }
  Uuid uuid() {
    Uuid value;
    std::memcpy(value.data, take(16).data(), 16);
    return value;
  }
};

Result<uint64_t> sample(EcGcProbeClock &clock, uint64_t &last, bool &closed) {
  if (!closed && clock) {
    try {
      auto now = clock();
      if (now && *now >= last) {
        last = *now;
        return last;
      }
    } catch (...) {
      // An exception and a missing sample have the same fail-closed semantics.
    }
  }
  closed = true;
  return makeError(StatusCode::kAuthenticationFail, "unavailable GC probe clock or closed runtime");
}

Result<Void> matches(const Request &r, EcGcProbeKind kind, const Uuid &authority, NodeId node) {
  if (r.kind != kind || r.authority != authority || r.nodeId != node)
    return makeError(StatusCode::kAuthenticationFail, "wrong GC probe recipient or role");
  return Void{};
}
}  // namespace

namespace ec_gc_probe_detail {
template <typename T>
std::array<uint8_t, T::kFrameBytes> Codec::frame(const T &value) {
  std::array<uint8_t, T::kFrameBytes> bytes{};
  Writer w{bytes};
  const auto tag = domain(value);
  w.raw({reinterpret_cast<const uint8_t *>(tag.data()), tag.size()});
  if constexpr (std::is_same_v<T, Request>) {
    w.number(static_cast<uint8_t>(value.kind), 1);
    w.uuid(value.keyId);
    w.uuid(value.authority);
    w.number(value.nodeId.toUnderType(), 4);
    w.number(value.chainId.toUnderType(), 4);
    w.number(value.targetId.toUnderType(), 8);
    w.uuid(value.nonce);
    w.number(value.lifetimeMicros, 8);
  } else if constexpr (std::is_same_v<T, Challenge>) {
    w.raw(frame(value.request));
    w.uuid(value.bootNonce);
    w.uuid(value.nonce);
    w.number(value.issuedBootMicros, 8);
    w.number(value.expiresBootMicros, 8);
  } else if constexpr (std::is_same_v<T, Confirmation>) {
    w.raw(frame(value.challenge));
  } else {
    static_assert(std::is_same_v<T, Observation>);
    w.raw(frame(value.confirmation));
    w.number(value.endpoint.nodeId.toUnderType(), 4);
    w.number(value.endpoint.chainId.toUnderType(), 4);
    w.number(value.endpoint.targetId.toUnderType(), 8);
    w.uuid(value.endpoint.engineUuid);
    w.uuid(value.endpoint.targetIncarnation);
    w.number(value.dataProtocol, 2);
    w.number(value.diskFormat, 2);
    w.number(value.gcProtocol, 2);
    w.number(value.capabilities, 2);
    w.number(value.observedBootMicros, 8);
  }
  w.raw(value.signature_);
  assert(w.rest.empty());
  return bytes;
}

template <typename T>
Result<T> Codec::decode(std::string_view bytes) {
  if (bytes.size() != T::kFrameBytes) return makeError(StatusCode::kInvalidFormat, "wrong GC probe size");
  Reader r{bytes};
  const auto tag = r.take(8);
  T value;
  if constexpr (std::is_same_v<T, Request>) {
    value.kind = static_cast<EcGcProbeKind>(r.number(1));
    value.keyId = r.uuid();
    value.authority = r.uuid();
    value.nodeId = NodeId(r.number(4));
    value.chainId = ChainId(r.number(4));
    value.targetId = TargetId(r.number(8));
    value.nonce = r.uuid();
    value.lifetimeMicros = r.number(8);
  } else if constexpr (std::is_same_v<T, Challenge>) {
    CHECK_RESULT(request, decode<Request>(r.take(Request::kFrameBytes)));
    value.request = request;
    value.bootNonce = r.uuid();
    value.nonce = r.uuid();
    value.issuedBootMicros = r.number(8);
    value.expiresBootMicros = r.number(8);
  } else if constexpr (std::is_same_v<T, Confirmation>) {
    CHECK_RESULT(challenge, decode<Challenge>(r.take(Challenge::kFrameBytes)));
    value.challenge = challenge;
  } else {
    static_assert(std::is_same_v<T, Observation>);
    CHECK_RESULT(confirmation, decode<Confirmation>(r.take(Confirmation::kFrameBytes)));
    value.confirmation = confirmation;
    value.endpoint.nodeId = NodeId(r.number(4));
    value.endpoint.chainId = ChainId(r.number(4));
    value.endpoint.targetId = TargetId(r.number(8));
    value.endpoint.engineUuid = r.uuid();
    value.endpoint.targetIncarnation = r.uuid();
    value.dataProtocol = r.number(2);
    value.diskFormat = r.number(2);
    value.gcProtocol = r.number(2);
    value.capabilities = r.number(2);
    value.observedBootMicros = r.number(8);
  }
  if (tag != domain(value) || !valid(value) || r.rest.size() != value.signature_.size())
    return makeError(StatusCode::kInvalidFormat, "invalid GC probe frame");
  std::memcpy(value.signature_.data(), r.rest.data(), r.rest.size());
  return value;
}

template <typename T>
Result<Void> Codec::sign(const auto &key, T &value) {
  const auto &r = intent(value);
  if (!valid(value)) return makeError(StatusCode::kInvalidArg, "invalid discovery binding");
  if constexpr (std::is_same_v<std::remove_cvref_t<decltype(key)>, EcGcKey>) {
    if (!gcRole(r.kind) || r.keyId != key.keyId())
      return makeError(StatusCode::kInvalidArg, "invalid GC probe binding");
  } else {
    static_assert(std::is_same_v<std::remove_cvref_t<decltype(key)>, EcScopeControlKey>);
    if (r.kind != EcGcProbeKind::Target) return makeError(StatusCode::kInvalidArg, "invalid target probe binding");
  }
  auto bytes = frame(value);
  CHECK_RESULT(mac, Crypto::authenticate(*key.key_, {bytes.data(), bytes.size() - value.signature_.size()}));
  value.signature_ = mac;
  return Void{};
}

template <typename T>
Result<Void> Codec::verify(const auto &key, const T &value) {
  auto copy = value;
  RETURN_ON_ERROR(sign(key, copy));
  if (!Crypto::constantTimeEqual(copy.signature_, value.signature_))
    return makeError(StatusCode::kAuthenticationFail, "invalid GC probe authentication");
  return Void{};
}

template std::array<uint8_t, Request::kFrameBytes> Codec::frame(const Request &);
template std::array<uint8_t, Challenge::kFrameBytes> Codec::frame(const Challenge &);
template std::array<uint8_t, Confirmation::kFrameBytes> Codec::frame(const Confirmation &);
template std::array<uint8_t, Observation::kFrameBytes> Codec::frame(const Observation &);
template Result<Request> Codec::decode<Request>(std::string_view);
template Result<Challenge> Codec::decode<Challenge>(std::string_view);
template Result<Confirmation> Codec::decode<Confirmation>(std::string_view);
template Result<Observation> Codec::decode<Observation>(std::string_view);
}  // namespace ec_gc_probe_detail

EcGcProbeSession::EcGcProbeSession(Key key, EcGcProbeClock clock)
    : key_(std::move(key)), clock_(std::move(clock)) {}

Result<std::shared_ptr<EcGcProbeSession>> EcGcProbeSession::start(std::shared_ptr<const EcGcKey> key,
                                                                 EcGcProbeKind kind,
                                                                 const Uuid &authority,
                                                                 NodeId node,
                                                                 ChainId chain,
                                                                 TargetId target,
                                                                 uint64_t lifetimeMicros,
                                                                 EcGcProbeClock clock) {
  if (!key || !gcRole(kind)) return makeError(StatusCode::kInvalidArg);
  const auto id = key->keyId();
  return startImpl(std::move(key), kind, id, authority, node, chain, target, lifetimeMicros, std::move(clock));
}

Result<std::shared_ptr<EcGcProbeSession>> EcGcProbeSession::startTarget(
    std::shared_ptr<const EcScopeControlKey> key, const Uuid &authority, NodeId node, ChainId chain, TargetId target,
    uint64_t lifetimeMicros, EcGcProbeClock clock) {
  if (!key || lifetimeMicros > kEcTargetProbeMaxMicros) return makeError(StatusCode::kInvalidArg);
  return startImpl(std::move(key), EcGcProbeKind::Target, Uuid::zero(), authority, node, chain, target,
                   lifetimeMicros, std::move(clock));
}

Result<std::shared_ptr<EcGcProbeSession>> EcGcProbeSession::startImpl(
    Key key, EcGcProbeKind kind, const Uuid &id, const Uuid &authority, NodeId node, ChainId chain, TargetId target,
    uint64_t lifetimeMicros, EcGcProbeClock clock) {
  if (!clock || !lifetimeMicros || lifetimeMicros > kEcGcProbeMaxMicros)
    return makeError(StatusCode::kInvalidArg, "invalid GC probe session");
  auto session = std::shared_ptr<EcGcProbeSession>(new EcGcProbeSession(std::move(key), std::move(clock)));
  CHECK_RESULT(now, sample(session->clock_, session->last_, session->failed_));
  if (now > std::numeric_limits<uint64_t>::max() - lifetimeMicros)
    return makeError(StatusCode::kInvalidArg, "GC probe deadline overflow");
  session->deadline_ = now + lifetimeMicros;
  auto &r = session->request_;
  r.kind = kind;
  r.keyId = id;
  r.authority = authority;
  r.nodeId = node;
  r.chainId = chain;
  r.targetId = target;
  r.nonce = Uuid::random();
  r.lifetimeMicros = lifetimeMicros;
  RETURN_ON_ERROR(std::visit([&](const auto &signer) { return Codec::sign(*signer, r); }, session->key_));
  return session;
}

Result<Void> EcGcProbeSession::checkLocked() {
  CHECK_RESULT(now, sample(clock_, last_, failed_));
  if (now >= deadline_) return makeError(StorageClientCode::kTimeout, "GC discovery deadline reached");
  return Void{};
}

Result<Void> EcGcProbeSession::check() {
  std::lock_guard lock(mutex_);
  return checkLocked();
}

Result<Confirmation> EcGcProbeSession::confirm(const Challenge &challenge) {
  std::lock_guard lock(mutex_);
  RETURN_ON_ERROR(checkLocked());
  RETURN_ON_ERROR(std::visit([&](const auto &key) { return Codec::verify(*key, challenge); }, key_));
  if (confirmation_ || Codec::frame(challenge.request) != Codec::frame(request_))
    return makeError(StatusCode::kAuthenticationFail, "unexpected or repeated GC challenge");
  Confirmation confirmation;
  confirmation.challenge = challenge;
  RETURN_ON_ERROR(std::visit([&](const auto &key) { return Codec::sign(*key, confirmation); }, key_));
  RETURN_ON_ERROR(checkLocked());
  confirmation_ = confirmation;
  return confirmation;
}

Result<Void> EcGcProbeSession::verify(const Observation &observation) {
  std::lock_guard lock(mutex_);
  RETURN_ON_ERROR(checkLocked());
  RETURN_ON_ERROR(std::visit([&](const auto &key) { return Codec::verify(*key, observation); }, key_));
  if (!confirmation_ || Codec::frame(observation.confirmation) != Codec::frame(*confirmation_))
    return makeError(StatusCode::kAuthenticationFail, "GC observation does not bind this call");
  return checkLocked();
}

Result<uint64_t> EcGcProbeRuntime::sampleLocked() { return sample(clock_, last_, stopped_); }

void EcGcProbeRuntime::stop() {
  std::lock_guard lock(mutex_);
  stopped_ = true;
}

Result<Challenge> EcGcProbeRuntime::challengeImpl(const auto &key,
                                              EcGcProbeKind kind,
                                              const Uuid &authority,
                                              NodeId node,
                                              const Uuid &bootNonce,
                                              const Request &request) {
  RETURN_ON_ERROR(matches(request, kind, authority, node));
  RETURN_ON_ERROR(Codec::verify(key, request));
  std::lock_guard lock(mutex_);
  CHECK_RESULT(now, sampleLocked());
  if (now > std::numeric_limits<uint64_t>::max() - request.lifetimeMicros)
    return makeError(StatusCode::kInvalidArg, "GC challenge deadline overflow");
  Challenge c;
  c.request = request;
  c.bootNonce = bootNonce;
  c.nonce = Uuid::random();
  c.issuedBootMicros = now;
  c.expiresBootMicros = now + request.lifetimeMicros;
  RETURN_ON_ERROR(Codec::sign(key, c));
  return c;
}

Result<Challenge> EcGcProbeRuntime::challenge(const EcGcKey &key, EcGcProbeKind kind, const Uuid &authority,
                                              NodeId node, const Uuid &bootNonce, const Request &request) {
  return challengeImpl(key, kind, authority, node, bootNonce, request);
}

Result<Challenge> EcGcProbeRuntime::challenge(const EcScopeControlKey &key, EcGcProbeKind kind, const Uuid &authority,
                                              NodeId node, const Uuid &bootNonce, const Request &request) {
  return challengeImpl(key, kind, authority, node, bootNonce, request);
}

// Check each domain and its original time window. An authenticated challenge
// alone cannot trigger the observation, even while that challenge is current.
Result<uint64_t> EcGcProbeRuntime::verifyLocked(const auto &key,
                                               EcGcProbeKind kind,
                                               const Uuid &authority,
                                               NodeId node,
                                               const Uuid &bootNonce,
                                               const Confirmation &confirmation) {
  const auto &c = confirmation.challenge;
  RETURN_ON_ERROR(matches(c.request, kind, authority, node));
  if (bootNonce != c.bootNonce) return makeError(StatusCode::kAuthenticationFail, "different GC runtime");
  RETURN_ON_ERROR(Codec::verify(key, c.request));
  RETURN_ON_ERROR(Codec::verify(key, c));
  RETURN_ON_ERROR(Codec::verify(key, confirmation));
  CHECK_RESULT(now, sampleLocked());
  if (now < c.issuedBootMicros || now >= c.expiresBootMicros)
    return makeError(StatusCode::kAuthenticationFail, "GC challenge outside its local lifetime");
  return now;
}

Result<Void> EcGcProbeRuntime::verify(const EcGcKey &key,
                                      EcGcProbeKind kind,
                                      const Uuid &authority,
                                      NodeId node,
                                      const Uuid &bootNonce,
                                      const Confirmation &confirmation) {
  std::lock_guard lock(mutex_);
  RETURN_ON_ERROR(verifyLocked(key, kind, authority, node, bootNonce, confirmation));
  return Void{};
}

Result<Void> EcGcProbeRuntime::verify(const EcScopeControlKey &key, EcGcProbeKind kind, const Uuid &authority,
                                      NodeId node, const Uuid &bootNonce, const Confirmation &confirmation) {
  std::lock_guard lock(mutex_);
  RETURN_ON_ERROR(verifyLocked(key, kind, authority, node, bootNonce, confirmation));
  return Void{};
}

Result<Observation> EcGcProbeRuntime::observeTarget(const EcScopeControlKey &key, const Uuid &authority,
                                                   NodeId node, const Uuid &bootNonce,
                                                   const Confirmation &confirmation, const EcScopeEndpoint &endpoint) {
  std::lock_guard lock(mutex_);
  CHECK_RESULT(now, verifyLocked(key, EcGcProbeKind::Target, authority, node, bootNonce, confirmation));
  Observation observation;
  observation.confirmation = confirmation;
  observation.endpoint = endpoint;
  observation.dataProtocol = 2;
  observation.observedBootMicros = now;
  if (!valid(observation)) return makeError(StorageCode::kTargetStateInvalid);
  RETURN_ON_ERROR(Codec::sign(key, observation));
  return observation;
}

Result<Observation> EcGcProbeRuntime::observe(const EcGcKey &key,
                                             EcGcProbeKind kind,
                                             const Uuid &authority,
                                             NodeId node,
                                             const Uuid &bootNonce,
                                             const Confirmation &confirmation,
                                             const EcGcLocalTarget &target,
                                             uint16_t capabilities) {
  std::lock_guard lock(mutex_);
  CHECK_RESULT(now, verifyLocked(key, kind, authority, node, bootNonce, confirmation));
  Observation observation;
  observation.confirmation = confirmation;
  observation.endpoint = target.endpoint;
  observation.dataProtocol = target.dataProtocol;
  observation.diskFormat = target.diskFormat;
  observation.gcProtocol = target.gcProtocol;
  observation.capabilities = capabilities;
  observation.observedBootMicros = now;
  if (!target.enabled || !valid(observation))
    return makeError(StorageCode::kTargetStateInvalid, "GC probe target is not eligible");
  RETURN_ON_ERROR(Codec::sign(key, observation));
  return observation;
}
}  // namespace hf3fs::storage
