#pragma once

#include <array>
#include <bit>
#include <cstdint>
#include <string_view>
#include <utility>

#include "client/ec/EcTreeReadJournal.h"
#include "client/ec/detail/EcStripeClientCore.h"
#include "common/app/AppInfo.h"
#include "fbs/mgmtd/RoutingInfo.h"

namespace hf3fs::client::ec::detail {

using HelperOrder = std::array<uint8_t, 10>;
using HelperZones = std::array<std::string_view, 12>;

// Keep both ends: the first receives the client's accumulators and the last
// delivers to targets which Meta has not assigned yet. Only the nine links
// between sources can be compared using this observation.
inline HelperOrder groupHelperZones(const HelperOrder &initial, const HelperZones &zones) {
  for (auto shard : initial) {
    if (shard >= zones.size() || zones[shard].empty()) return initial;
  }
  auto crossings = [&](const HelperOrder &order) {
    size_t count = 0;
    for (size_t i = 1; i < order.size(); ++i) count += zones[order[i - 1]] != zones[order[i]];
    return count;
  };

  // Emit zones in order of first appearance, deferring the last zone.
  // Each distinct zone requires one run, except that equal end zones must
  // be visited twice if any other zone occurs. This attains that bound.
  auto grouped = initial;
  size_t next = 1;
  const auto first = zones[initial.front()];
  const auto last = zones[initial.back()];
  auto append = [&](std::string_view zone) {
    for (size_t i = 1; i + 1 < initial.size(); ++i) {
      if (zones[initial[i]] == zone) grouped[next++] = initial[i];
    }
  };
  append(first);
  for (size_t i = 1; i + 1 < initial.size(); ++i) {
    const auto zone = zones[initial[i]];
    if (zone == first || zone == last) continue;
    bool seen = false;
    for (size_t j = 1; j < i; ++j) seen |= zones[initial[j]] == zone;
    if (!seen) append(zone);
  }
  if (last != first) append(last);
  return crossings(grouped) < crossings(initial) ? grouped : initial;
}

// Rotation balances positions over successive stripes with the same candidate
// set. It does not rely on process-local hashing, random seeds or wall time.
inline Result<HelperOrder> rotateHelperSources(const Uuid &object, uint64_t stripe, uint16_t candidates) {
  const size_t count = std::popcount(candidates);
  if (candidates >= (1u << 12) || count < 10 || count > 11) return makeError(StatusCode::kInvalidArg);
  size_t offset = stripe % count;
  for (auto byte : object) offset = (offset + byte) % count;
  HelperOrder order{};
  for (size_t i = 0; candidates; ++i) {
    const auto shard = std::countr_zero(candidates);
    const auto position = (i + count - offset) % count;
    if (position < order.size()) order[position] = static_cast<uint8_t>(shard);
    candidates &= candidates - 1;
  }
  return order;
}

inline Result<HelperOrder> selectHelperSources(const meta::EcTreeRoot &root,
                                               uint64_t stripe,
                                               uint16_t replacements,
                                               const meta::EcV2PinSnapshot *source,
                                               const flat::RoutingInfo *routing) {
  if (!replacements || replacements >= (1u << 12) || std::popcount(replacements) > 2)
    return makeError(StatusCode::kInvalidArg);
  uint16_t candidates = 0xfff ^ replacements;
  if (!source) return rotateHelperSources(root.object.incarnation, stripe, candidates);
  if (!routing || routing->bootstrapping) return makeError(MgmtdClientCode::kRoutingInfoNotReady);
  if (source->object != root.object || source->stripe != stripe) return makeError(StatusCode::kTokenMismatch);
  HelperZones zones{};
  for (size_t shard = 0; shard < source->endpoints.size(); ++shard) {
    const uint16_t bit = 1u << shard;
    if (!(candidates & bit)) continue;
    const auto &entry = source->endpoints[shard];
    if (entry.identity.shard != shard) return makeError(StatusCode::kTokenMismatch);
    const auto endpoint = entry.endpoint.controlEndpoint();
    auto route = EcStripeClientCore::route(*routing, endpoint, EcStripeClientCore::RouteUse::ReadCandidate);
    if (!route) {
      // Only a correctly bound, known unavailable source can be left out.
      if (route.error().code() != StorageClientCode::kNotAvailable) return makeError(std::move(route.error()));
      candidates &= ~bit;
      continue;
    }
    for (const auto &tag : routing->getNode(endpoint.nodeId)->tags) {
      if (tag.key != flat::kTrafficZoneTagKey) continue;
      if (tag.value.empty() || !zones[shard].empty()) {
        zones[shard] = {};
        break;
      }
      zones[shard] = tag.value;
    }
  }
  if (std::popcount(candidates) < 10) return makeError(StorageClientCode::kNotAvailable);
  CHECK_RESULT(order, rotateHelperSources(root.object.incarnation, stripe, candidates));
  return groupHelperZones(order, zones);
}

// Inspection is local. The snapshot is a placement hint, never a replacement
// for the fixed root precondition, routing checks or new grants during repair.
inline Result<HelperOrder> planHelperSources(const meta::EcTreeRoot &root,
                                             uint64_t stripe,
                                             uint16_t replacements,
                                             std::string_view cluster,
                                             const EcTreeReadJournal &journal,
                                             const flat::RoutingInfo *routing) {
  const auto &progress = journal.latest();
  if (journal.record().cluster != cluster || journal.retiring() || journal.poisoned() || !progress ||
      !progress->dataReady || !progress->localComplete || progress->errorCode || progress->releaseIssued ||
      !progress->snapshot || progress->snapshot->state != meta::EcTreeReadState::Active)
    return makeError(StatusCode::kInvalidArg, "expected an active, successful read of the repair source");
  const auto &snapshot = *progress->snapshot;
  RETURN_ON_ERROR(validateEcTreeReadSnapshot(journal.record(), snapshot));
  if (serde::serialize(root) != serde::serialize(snapshot.root))
    return makeError(StatusCode::kTokenStale, "placement observation names a different file root");
  for (size_t i = 0; i < snapshot.stripeCount; ++i) {
    const auto &s = snapshot.stripes[i];
    if (s.slot.stripe == stripe && s.snapshot)
      return selectHelperSources(root, stripe, replacements, &*s.snapshot, routing);
  }
  return makeError(StatusCode::kInvalidArg, "placement observation does not cover this data stripe");
}

}  // namespace hf3fs::client::ec::detail
