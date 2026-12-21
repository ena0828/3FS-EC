std::string fragmentReceiverReference(const EcGrantClaims &c) {
  std::string out(204, '\0');
  const auto number = [&](size_t offset, uint64_t value, size_t width) {
    for (size_t n = 0; n < width; ++n) out.at(offset + n) = static_cast<char>(value >> (8 * (width - n - 1)));
  };
  const auto uuid = [&](size_t offset, const Uuid &value) { out.replace(offset, 16, value.asStringView()); };
  out.replace(0, 8, "3FSFGW04");
  number(8, c.version, 2);
  number(10, c.identity.version, 2);
  uuid(12, c.identity.object);
  number(28, c.identity.stripe, 8);
  number(36, c.identity.generation, 8);
  number(44, c.identity.shard, 2);
  uuid(46, c.identity.allocation);
  uuid(62, c.fragmentOperationId);
  number(78, c.chainId.toUnderType(), 4);
  number(82, c.targetId.toUnderType(), 8);
  number(90, c.nodeId.toUnderType(), 4);
  number(94, c.expectedLength, 4);
  number(98, c.expectedCrc32c, 4);
  number(102, c.rights, 1);
  uuid(103, c.grantId);
  number(119, c.ownerUid.toUnderType(), 4);
  uuid(123, c.clientUuid);
  uuid(139, c.scopeObject);
  number(155, static_cast<uint8_t>(c.scopeKind), 1);
  uuid(156, c.scopeId);
  uuid(172, c.receiver.runtime);
  number(188, c.receiver.issuedBootMicros, 8);
  number(196, c.receiver.expiresBootMicros, 8);
  return out;
}
Result<VerifiedEcStageClock> fragmentClock(const EcCapabilityKey &key, NodeId node,
                                           EcDataWindow window = {grantUuid(131), 1000, 1100}) {
  EcStageClockReq request{node, grantUuid(151), window.expiresBootMicros - window.issuedBootMicros};
  CHECK_RESULT(sample, signEcStageClockSample(key, request, window));
  return verifyEcStageClockSample(key, sample, request);
}

TEST(TestEcAuthorization, ReceiverFragmentCanonicalMacAndRightsRemainDistinctFromBlockGrants) {
  const auto secret = keyBytes();
  EcCapabilityKey key(secret);
  auto binding = claims();
  auto clock = fragmentClock(key, binding.nodeId);
  ASSERT_OK(clock);
  auto grant = signEcReceiverFragmentGrant(key, *clock, binding, 7, 1);
  ASSERT_OK(grant);
  ASSERT_EQ(grant->claims.version, kEcFragmentReceiverGrantVersion);
  EXPECT_EQ(grant->claims.receiver, clock->window());
  EXPECT_EQ(grant->claims.issuedAtSeconds, 0u);
  EXPECT_EQ(grant->claims.expiresAtSeconds, 0u);
  const auto reference = fragmentReceiverReference(grant->claims);
  EcSha256 mac{};
  unsigned int length = 0;
  ASSERT_NE(HMAC(EVP_sha256(), secret.data(), static_cast<int>(secret.size()),
                 reinterpret_cast<const uint8_t *>(reference.data()), reference.size(), mac.data(), &length), nullptr);
  ASSERT_EQ(length, mac.size());
  const auto wire = tokenFrame(reference, {reinterpret_cast<const char *>(mac.data()), mac.size()});
  EXPECT_EQ(wire.size(), 240u);
  EXPECT_EQ(serde::serialize(*grant), wire);
  EcCapability decoded;
  ASSERT_OK(serde::deserialize(decoded, wire));
  EXPECT_EQ(serde::serialize(decoded), wire);
  EcCapabilityV2 block;
  EXPECT_FALSE(serde::deserialize(block, wire));
  for (auto right : {EcGrantRight::Create, EcGrantRight::Read, EcGrantRight::Reconcile}) {
    auto single = signEcReceiverFragmentGrant(key, *clock, binding, static_cast<uint8_t>(right), 1);
    ASSERT_OK(single);
    for (auto required : {EcGrantRight::Create, EcGrantRight::Read, EcGrantRight::Reconcile}) {
      const auto verified = verifyEcGrant(key, *single, binding, required, EcGrantTime::receiver(clock->window().runtime, 1000));
      EXPECT_EQ(bool(verified), right == required);
    }
  }
  EXPECT_FALSE(verifyEcGrant(key, *grant, binding, static_cast<EcGrantRight>(8),
                            EcGrantTime::receiver(clock->window().runtime, 1000)));
  EXPECT_FALSE(signEcGrant(key, grant->claims, 1000));
  auto legacy = signEcGrant(key, binding, kIssued);
  ASSERT_OK(legacy);
  EXPECT_EQ(serde::serialize(*legacy).size(), 224u);
  ASSERT_OK(verifyEcGrant(key, *legacy, binding, EcGrantRight::Create, kIssued));
  EXPECT_FALSE(verifyEcGrant(key, *legacy, binding, EcGrantRight::Create,
                            EcGrantTime::receiver(clock->window().runtime, kIssued)));
}

TEST(TestEcAuthorization, ReceiverFragmentUsesExactSampleKeyNodeAndUnextendedWindow) {
  const auto secret = keyBytes();
  EcCapabilityKey key(secret), equalBytesDifferentObject(secret);
  auto binding = claims();
  auto clock = fragmentClock(key, binding.nodeId);
  ASSERT_OK(clock);
  auto grant = signEcReceiverFragmentGrant(key, *clock, binding, 7, 1);
  ASSERT_OK(grant);
  for (uint64_t now : {uint64_t{1000}, uint64_t{1099}})
    ASSERT_OK(verifyEcGrant(key, *grant, binding, EcGrantRight::Create, EcGrantTime::receiver(clock->window().runtime, now)));
  for (uint64_t now : {uint64_t{0}, uint64_t{999}, uint64_t{1100}, std::numeric_limits<uint64_t>::max()})
    EXPECT_FALSE(verifyEcGrant(key, *grant, binding, EcGrantRight::Read, EcGrantTime::receiver(clock->window().runtime, now)));
  EXPECT_FALSE(verifyEcGrant(key, *grant, binding, EcGrantRight::Read, 1000));
  EXPECT_FALSE(verifyEcGrant(key, *grant, binding, EcGrantRight::Read, EcGrantTime::receiver(grantUuid(132), 1000)));
  EXPECT_FALSE(signEcReceiverFragmentGrant(equalBytesDifferentObject, *clock, binding, 7, 1));
  auto wrongNode = binding;
  wrongNode.nodeId = NodeId(7);
  EXPECT_FALSE(signEcReceiverFragmentGrant(key, *clock, wrongNode, 7, 1));
  EXPECT_FALSE(signEcReceiverFragmentGrant(key, *clock, binding, 0, 1));
  EXPECT_FALSE(signEcReceiverFragmentGrant(key, *clock, binding, 8, 1));
  EXPECT_FALSE(signEcReceiverFragmentGrant(key, *clock, binding, 7, 0));
  EXPECT_FALSE(signEcReceiverFragmentGrant(key, *clock, binding, 7, kEcGrantMaxTtlSeconds + 1));
  auto renewed = signEcReceiverFragmentGrant(key, *clock, binding, 7, kEcGrantMaxTtlSeconds);
  ASSERT_OK(renewed);
  EXPECT_EQ(renewed->claims.receiver, grant->claims.receiver);
  EXPECT_NE(renewed->claims.grantId, grant->claims.grantId);
  auto longClock = fragmentClock(key, binding.nodeId, {grantUuid(131), 1000, 1001001});
  ASSERT_OK(longClock);
  EXPECT_FALSE(signEcReceiverFragmentGrant(key, *longClock, binding, 7, 1));
  ASSERT_OK(signEcReceiverFragmentGrant(key, *longClock, binding, 7, 2));
  binding.scopeKind = EcGrantScope::ReadPin;
  binding.scopeId = grantUuid(211);
  auto read = signEcReceiverFragmentGrant(key, *clock, binding, static_cast<uint8_t>(EcGrantRight::Read), 1);
  ASSERT_OK(read);
  ASSERT_OK(verifyEcGrant(key, *read, binding, EcGrantRight::Read, EcGrantTime::receiver(clock->window().runtime, 1000)));
  EXPECT_FALSE(signEcReceiverFragmentGrant(key, *clock, binding, 7, 1));
  EXPECT_FALSE(signEcReceiverFragmentGrant(key, *clock, binding, static_cast<uint8_t>(EcGrantRight::Create), 1));
}

TEST(TestEcAuthorization, ReceiverFragmentRejectsMixedMemoryFieldsFrameExtentsAndChangedMacClaims) {
  const auto secret = keyBytes();
  EcCapabilityKey key(secret);
  const auto binding = claims();
  auto clock = fragmentClock(key, binding.nodeId);
  ASSERT_OK(clock);
  auto grant = signEcReceiverFragmentGrant(key, *clock, binding, 7, 1);
  ASSERT_OK(grant);
  const auto wire = serde::serialize(*grant);
  const auto expectMixedFrameRejected = [&](const EcCapability &mixed, std::string_view original) {
    const auto encoded = serde::serialize(mixed);
    ASSERT_EQ(encoded, tokenFrame("", original.substr(original.size() - 32)));
    ASSERT_EQ(serde::serializeLength(mixed), encoded.size());
    // Three one-byte varints (field count, zero claims, signature length).
    std::array<uint8_t, 3 + 32> buffer{};
    ASSERT_EQ(encoded.size(), buffer.size());
    serde::serializeToUserBuffer(mixed, buffer.data(), buffer.size());
    EXPECT_EQ(std::string_view(reinterpret_cast<const char *>(buffer.data()), buffer.size()), encoded);
    EcCapability decoded = *grant;
    ASSERT_ERROR(serde::deserialize(decoded, encoded), StatusCode::kInvalidFormat);
    EXPECT_EQ(serde::serialize(decoded), wire);
  };
  auto changed = *grant;
  for (bool start : {false, true}) {
    changed = *grant;
    (start ? changed.claims.issuedAtSeconds : changed.claims.expiresAtSeconds) = 1;
    EXPECT_FALSE(verifyEcGrant(key, changed, binding, EcGrantRight::Read, EcGrantTime::receiver(clock->window().runtime, 1000)));
    expectMixedFrameRejected(changed, wire);
  }
  auto legacy = signEcGrant(key, binding, kIssued);
  ASSERT_OK(legacy);
  const auto legacyWire = serde::serialize(*legacy);
  legacy->claims.receiver = clock->window();
  expectMixedFrameRejected(*legacy, legacyWire);
  for (int field = 0; field < 9; ++field) {
    SCOPED_TRACE(field);
    changed = *grant;
    switch (field) {
      case 0: changed.claims.receiver.runtime = grantUuid(133); break;
      case 1: --changed.claims.receiver.issuedBootMicros; break;
      case 2: ++changed.claims.receiver.expiresBootMicros; break;
      case 3: changed.claims.grantId = grantUuid(161); break;
      case 4: changed.claims.fragmentOperationId = grantUuid(162); break;
      case 5: changed.claims.identity.allocation = grantUuid(163); break;
      case 6: ++changed.claims.expectedLength; break;
      case 7: changed.claims.rights = static_cast<uint8_t>(EcGrantRight::Read); break;
      case 8: changed.claims.scopeId = grantUuid(164); break;
    }
    EXPECT_FALSE(verifyEcGrant(key, changed, changed.claims, EcGrantRight::Read,
                              EcGrantTime::receiver(changed.claims.receiver.runtime, 1000)));
  }
  auto corrupt = wire;
  corrupt.back() ^= 1;
  EcCapability decoded;
  ASSERT_OK(serde::deserialize(decoded, corrupt));
  EXPECT_FALSE(verifyEcGrant(key, decoded, binding, EcGrantRight::Read,
                            EcGrantTime::receiver(clock->window().runtime, 1000)));
  const auto canonical = fragmentReceiverReference(grant->claims);
  const auto signature = wire.substr(wire.size() - 32);
  for (const auto &bad : {canonical.substr(1), canonical + "x", canonical.substr(0, 188)})
    EXPECT_FALSE(serde::deserialize(decoded, tokenFrame(bad, signature)));
  auto wrongVersion = canonical;
  wrongVersion[9] = 1;
  EXPECT_FALSE(serde::deserialize(decoded, tokenFrame(wrongVersion, signature)));
  auto wrongDomain = canonical;
  wrongDomain.replace(0, 8, std::string_view("3FSECG\0\1", 8));
  EXPECT_FALSE(serde::deserialize(decoded, tokenFrame(wrongDomain, signature)));
  GrantEnvelope envelope;
  envelope.token = *grant;
  const auto json = serde::toJsonString(envelope);
  EXPECT_EQ(json.find(signature), std::string::npos);
  EXPECT_EQ(json.find(canonical), std::string::npos);
  EXPECT_FALSE(serde::fromJsonString(envelope, json));
}
