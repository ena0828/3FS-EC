#include <atomic>
#include <bit>
#include <gtest/gtest.h>
#include <iostream>
#include <random>
#include <thread>

#include "client/storage/blob/ErasureCode.h"
#include "erasure_coding/ErasureCodeFactory.h"
#include "erasure_coding/IErasureCode.h"
#include "erasure_coding/IsalErasureCodeHelper.h"
#include "tests/GtestHelpers.h"

namespace hf3fs::tests {
namespace {
using namespace ::hf3fs::erasure_coding;

[[maybe_unused]] std::vector<uint8_t> generateData(uint64_t length) {
  std::vector<uint8_t> data(length);
  for (uint64_t i = 0; i < length; i++) {
    data[i] = i % 128;
  }

  return data;
}

[[maybe_unused]] std::vector<uint8_t> generateRandomData(uint64_t length) {
  std::random_device rd;
  std::mt19937 gen(rd());
  std::uniform_int_distribution<uint16_t> dis(0, 255);

  std::vector<uint8_t> data(length);
  for (uint64_t i = 0; i < length; ++i) {
    data[i] = static_cast<uint8_t>(dis(gen));
  }

  return data;
}

std::pair<std::vector<FragmentRef>, uint32_t> generateAvailableRefs(const std::vector<FragmentRef> &refs,
                                                                    uint32_t size) {
  std::random_device rd;
  std::mt19937 gen(rd());
  std::uniform_int_distribution<uint16_t> dis(size, refs.size() - 1);

  std::vector<FragmentRef> shuffledRefs = refs;
  std::shuffle(shuffledRefs.begin(), shuffledRefs.end(), gen);
  return std::make_pair(std::vector<FragmentRef>(shuffledRefs.begin(), shuffledRefs.begin() + size),
                        shuffledRefs[dis(gen)].meta.idx);
}

TEST(TestErasureCoding, EncodeIrregularLength) {
  constexpr uint64_t dataLength = 9;

  EncodingArgs args;
  args.encodingType = EncodingType::ISA_L_RS_CAUCHY;
  args.dataFragments = 4;
  args.parityFragments = 2;
  args.wordSize = 8;
  auto ec = ErasureCodeFactory::createErasureCode(args);
  ASSERT_NE(ec, nullptr);

  auto data = generateRandomData(dataLength);
  auto encodeRes = ec->encode(data);
  ASSERT_OK(encodeRes);

  auto result = encodeRes.value().get();
  for (int i = 0; i < 6; i++) {
    auto ref = result->getRef(i);
    ASSERT_EQ(ref.data.size(), (dataLength + args.dataFragments - 1) / args.dataFragments);
  }
}

TEST(TestErasureCoding, EncodeAndReconstruct) {
  constexpr uint64_t fragmentLength = 512_KB;

  EncodingArgs args;
  args.encodingType = EncodingType::JERASURE_RS_CAUCHY;
  args.dataFragments = 6;
  args.parityFragments = 2;
  args.wordSize = 8;
  auto ec = ErasureCodeFactory::createErasureCode(args);
  ASSERT_NE(ec, nullptr)
      << "Failed to load Jerasure backend (libJerasure.so.2); install libjerasure2 and libgf-complete1t64";

  auto length = args.dataFragments * fragmentLength;
  auto data = generateRandomData(length);
  auto encodeRes = ec->encode(data);
  ASSERT_OK(encodeRes);

  std::vector<FragmentRef> refs;
  for (uint32_t i = 0; i < args.dataFragments + args.parityFragments; i++) {
    refs.push_back((*encodeRes)->getRef(i));
    ASSERT_EQ(refs[i].data.size(), fragmentLength);
  }

  for (uint32_t fragment = 0; fragment < args.dataFragments; fragment++) {
    for (uint64_t i = 0; i < fragmentLength; i++) {
      ASSERT_EQ(data[fragment * fragmentLength + i], refs[fragment].data[i]);
    }
  }

  auto [availableRefs, reconstructIdx] = generateAvailableRefs(refs, args.dataFragments);
  auto reconstructRes = ec->reconstruct(reconstructIdx, availableRefs);
  ASSERT_OK(reconstructRes);

  auto reconstructFragment = std::move(*reconstructRes);
  ASSERT_EQ(reconstructFragment->getRef().meta.idx, reconstructIdx);
  ASSERT_EQ(reconstructFragment->getRef().meta.size, fragmentLength);
  ASSERT_EQ(reconstructFragment->getRef().data.size(), fragmentLength);

  for (uint64_t i = 0; i < fragmentLength; i++) {
    ASSERT_EQ(reconstructFragment->getRef().data[i], refs[reconstructIdx].data[i]);
  }
}

TEST(TestErasureCoding, PartialReconstruct) {
  constexpr uint32_t partialOffset = 64_KB + 1;
  constexpr uint32_t partialLength = 64_KB + 2;
  constexpr uint64_t fragmentLength = 512_KB;

  EncodingArgs args;
  args.encodingType = EncodingType::ISA_L_RS_CAUCHY;
  args.dataFragments = 6;
  args.parityFragments = 2;
  args.wordSize = 8;
  auto ec = ErasureCodeFactory::createErasureCode(args);
  ASSERT_NE(ec, nullptr);

  auto length = args.dataFragments * fragmentLength;
  auto data = generateRandomData(length);
  auto encodeRes = ec->encode(data);
  ASSERT_OK(encodeRes);

  std::vector<FragmentRef> refs;
  for (uint32_t i = 0; i < args.dataFragments + args.parityFragments; i++) {
    refs.push_back((*encodeRes)->getRef(i));
    ASSERT_EQ(refs[i].data.size(), fragmentLength);
  }

  auto [availableRefs, reconstructIdx] = generateAvailableRefs(refs, args.dataFragments);
  std::vector<FragmentRef> partialRefs;
  std::vector<FragmentMeta> partialMetas(availableRefs.size());
  for (uint32_t i = 0; i < availableRefs.size(); i++) {
    auto &ref = availableRefs[i];
    FragmentRef partialRef;
    auto meta = ref.meta;
    meta.size = partialLength;
    partialMetas[i] = meta;
    partialRef.meta = partialMetas[i];
    partialRef.data = ref.data.subspan(partialOffset, partialLength);
    partialRefs.push_back(partialRef);
  }

  auto reconstructRes = ec->reconstruct(reconstructIdx, partialRefs);
  ASSERT_OK(reconstructRes);

  auto reconstructFragment = std::move(*reconstructRes);
  ASSERT_EQ(reconstructFragment->getRef().meta.idx, reconstructIdx);
  ASSERT_EQ(reconstructFragment->getRef().meta.size, partialLength);
  // ASSERT_EQ(reconstructFragment->getRef().meta->origDataSize, partialLength);
  ASSERT_EQ(reconstructFragment->getRef().data.size(), partialLength);

  for (uint64_t i = 0; i < partialLength; i++) {
    ASSERT_EQ(reconstructFragment->getRef().data[i], refs[reconstructIdx].data[partialOffset + i]);
  }
}

TEST(TestErasureCoding, GetAlignSize) {
  EncodingArgs args;
  args.encodingType = EncodingType::JERASURE_RS_CAUCHY;
  args.dataFragments = 6;
  args.parityFragments = 2;
  args.wordSize = 8;
  auto ec = ErasureCodeFactory::createErasureCode(args);
  ASSERT_NE(ec, nullptr)
      << "Failed to load Jerasure backend (libJerasure.so.2); install libjerasure2 and libgf-complete1t64";
  auto alignRes = ec->getAlignSize();
  ASSERT_OK(alignRes);
  ASSERT_EQ(*alignRes, 1_KB * args.wordSize);

  args.encodingType = EncodingType::ISA_L_RS_CAUCHY;
  ec = ErasureCodeFactory::createErasureCode(args);
  ASSERT_NE(ec, nullptr);
  alignRes = ec->getAlignSize();
  ASSERT_OK(alignRes);
  ASSERT_EQ(*alignRes, args.wordSize / 8);
}

TEST(TestErasureCoding, ReconstructionCorrectness) {
  constexpr uint64_t fragmentLength = 512_KB;
  std::vector<EncodingType> types{EncodingType::ISA_L_RS_VAND,
                                  EncodingType::ISA_L_RS_CAUCHY,
                                  EncodingType::JERASURE_RS_VAND,
                                  EncodingType::JERASURE_RS_CAUCHY};

  for (auto encodingType : types) {
    EncodingArgs args;
    args.encodingType = encodingType;
    args.dataFragments = 8;
    args.parityFragments = 4;
    args.wordSize = 8;
    auto ec = ErasureCodeFactory::createErasureCode(args);
    ASSERT_NE(ec, nullptr)
        << "Failed to load Jerasure backend (libJerasure.so.2); install libjerasure2 and libgf-complete1t64";

    auto length = args.dataFragments * fragmentLength;
    auto data = generateRandomData(length);
    auto encodeRes = ec->encode(data);
    ASSERT_OK(encodeRes);

    std::vector<FragmentRef> refs;
    for (uint32_t i = 0; i < args.dataFragments + args.parityFragments; i++) {
      refs.push_back((*encodeRes)->getRef(i));
      ASSERT_EQ(refs[i].data.size(), fragmentLength);
    }

    for (uint64_t set = 0; set < (1 << (args.dataFragments + args.parityFragments)); set++) {
      if (std::popcount(set) == (int)args.dataFragments) {
        std::vector<uint32_t> available, reconstruct;
        for (uint32_t k = 0; k < args.dataFragments + args.parityFragments; k++) {
          if (set & (1 << k)) {
            available.push_back(k);
          } else {
            reconstruct.push_back(k);
          }
        }

        std::vector<FragmentRef> availableRefs(args.dataFragments);
        for (uint32_t i = 0; i < args.dataFragments; i++) {
          availableRefs[i] = refs[available[i]];
        }

        for (auto idx : reconstruct) {
          auto reconstructRes = ec->reconstruct(idx, availableRefs);
          ASSERT_OK(reconstructRes);
          auto reconstructFragment = std::move(*reconstructRes);
          ASSERT_EQ(reconstructFragment->getRef().meta.idx, idx);
          ASSERT_EQ(reconstructFragment->getRef().meta.size, fragmentLength);
          ASSERT_EQ(reconstructFragment->getRef().data.size(), fragmentLength);

          for (uint64_t i = 0; i < fragmentLength; i++) {
            ASSERT_EQ(reconstructFragment->getRef().data[i], refs[idx].data[i]);
          }
        }
      }
    }
  }
}

TEST(TestErasureCoding, FragmentNeeded) {
  EncodingArgs args;
  args.encodingType = EncodingType::ISA_L_RS_CAUCHY;
  args.dataFragments = 8;
  args.parityFragments = 4;
  args.wordSize = 8;
  auto ec = ErasureCodeFactory::createErasureCode(args);
  ASSERT_NE(ec, nullptr);

  std::set<uint32_t> fragmentsToReconstruct{1, 2};
  std::set<uint32_t> fragmentsToInclude{0, 5};
  std::set<uint32_t> fragmentsToExclude{8};
  auto fragmentsNeededRes = ec->fragmentsNeeded(fragmentsToReconstruct, fragmentsToInclude, fragmentsToExclude);
  ASSERT_OK(fragmentsNeededRes);
  auto fragmentsNeeded = fragmentsNeededRes.value();

  ASSERT_EQ(args.dataFragments, fragmentsNeeded.size());
  ASSERT_EQ(args.dataFragments, std::set<uint32_t>(fragmentsNeeded.begin(), fragmentsNeeded.end()).size());

  for (auto fragIdx : fragmentsNeeded) {
    ASSERT_GE(fragIdx, 0);
    ASSERT_LT(fragIdx, args.dataFragments + args.parityFragments);
    for (auto reconstructIdx : fragmentsToReconstruct) {
      ASSERT_NE(fragIdx, reconstructIdx);
    }
    for (auto excludeIdx : fragmentsToExclude) {
      ASSERT_NE(fragIdx, excludeIdx);
    }
  }

  for (auto includeIdx : fragmentsToInclude) {
    bool found = false;
    for (auto fragIdx : fragmentsNeeded) {
      if (fragIdx == includeIdx) found = true;
    }
    ASSERT_TRUE(found);
  }
}

TEST(TestErasureCoding, FillZero) {
  EncodingArgs args;
  args.encodingType = EncodingType::ISA_L_RS_CAUCHY;
  args.dataFragments = 8;
  args.parityFragments = 3;
  args.wordSize = 8;
  auto ec = ErasureCodeFactory::createErasureCode(args);
  ASSERT_NE(ec, nullptr);

  for (size_t k = 1; k < 2 * args.dataFragments * args.dataFragments; k++) {
    auto data = generateRandomData(k);
    auto encodeRes = ec->encode(data);
    ASSERT_OK(encodeRes);
    auto fragLength = (k + args.dataFragments - 1) / args.dataFragments;
    auto totalLength = fragLength * args.dataFragments;
    for (size_t idx = k; idx < totalLength; idx++) {
      ASSERT_EQ((*encodeRes)->getRef(k / fragLength).data[k % fragLength], 0);
    }
  }
}

TEST(TestErasureCoding, CreateUnknownEncodingType) {
  EncodingArgs args;
  args.encodingType = static_cast<EncodingType>(0xff);
  args.dataFragments = 8;
  args.parityFragments = 3;
  args.wordSize = 8;
  ASSERT_EQ(ErasureCodeFactory::createErasureCode(args), nullptr);
}

TEST(TestErasureCoding, CachedFactoryConcurrentCreate) {
  // Regression test: concurrent first-use of the same EncodingArgs must yield a
  // single shared instance. The old double-checked cache created duplicate
  // liberasurecode instances and destroyed the losers right after use, racing
  // with concurrent descriptor lookups (observed as EBACKENDNOTAVAIL -204).
  EncodingArgs args;
  args.encodingType = EncodingType::ISA_L_RS_CAUCHY;
  args.dataFragments = 8;
  args.parityFragments = 3;
  args.wordSize = 8;

  constexpr size_t kThreads = 8;
  std::atomic<size_t> ready{0};
  std::vector<storage::client::blob::IErasureCodePtr> results(kThreads);
  std::vector<Result<int>> alignSizes(kThreads, 0);
  std::vector<std::thread> threads;
  for (size_t i = 0; i < kThreads; i++) {
    threads.emplace_back([&, i] {
      ready.fetch_add(1);
      while (ready.load() < kThreads) {
      }
      results[i] = storage::client::blob::ErasureCodeFactory::createErasureCode(args);
      if (results[i]) {
        alignSizes[i] = results[i]->getAlignSize();
      }
    });
  }
  for (auto &t : threads) {
    t.join();
  }

  for (size_t i = 0; i < kThreads; i++) {
    ASSERT_NE(results[i], nullptr);
    ASSERT_EQ(results[i], results[0]);
    ASSERT_OK(alignSizes[i]);
  }
}

}  // namespace

// ============================================================================
// Tests verifying IsalErasureCodeHelper produces bit-identical results to
// the old liberasurecode path (ErasureCode via ErasureCodeFactory).
// ============================================================================

TEST(TestIsalHelper, EncodeParityMatchesLiberasurecode) {
  // Test both ISA-L encoding types with various (k, m) and data lengths.
  // Covers: length=1 (minimum), non-aligned lengths, length < k, length == k,
  // length not divisible by k, and large multi-fragment data.
  std::vector<EncodingType> types{EncodingType::ISA_L_RS_VAND, EncodingType::ISA_L_RS_CAUCHY};
  struct Params {
    uint32_t k, m;
    std::vector<uint64_t> lengths;
  };
  std::vector<Params> paramSets{
      {2, 1, {1, 2, 3, 5, 255, 256, 257, 4_KB, 64_KB + 7}},
      {4, 2, {1, 3, 4, 7, 128, 1024, 512_KB, 3 * 512_KB + 13}},
      {8, 4, {1, 7, 8, 9, 15, 16, 17, 63, 64, 65, 1_KB - 1, 1_KB, 1_KB + 1}},
      {1, 1, {1, 100, 4_KB}},         // k=1 edge case
      {3, 3, {1, 2, 3, 4, 100}},      // k==m
      {6, 2, {5, 6, 7, 11, 12, 13}},  // length close to k boundary
  };

  for (auto type : types) {
    for (auto &params : paramSets) {
      uint32_t k = params.k, m = params.m;
      for (auto dataLength : params.lengths) {
        EncodingArgs args;
        args.encodingType = type;
        args.dataFragments = k;
        args.parityFragments = m;
        args.wordSize = 8;

        auto data = generateRandomData(dataLength);
        uint32_t fragmentLen = (dataLength + k - 1) / k;

        // --- Old path: liberasurecode ---
        auto ec = ErasureCodeFactory::createErasureCode(args);
        ASSERT_NE(ec, nullptr);

        auto dataCopyOld = data;
        dataCopyOld.resize(fragmentLen * k, 0);
        auto encodeRes = ec->encode(dataCopyOld);
        ASSERT_OK(encodeRes);

        std::vector<std::vector<uint8_t>> oldParity(m);
        for (uint32_t i = 0; i < m; i++) {
          auto ref = (*encodeRes)->getRef(k + i);
          ASSERT_EQ(ref.data.size(), fragmentLen);
          oldParity[i].assign(ref.data.begin(), ref.data.end());
        }

        // --- New path: IsalErasureCodeHelper ---
        auto helperRes = IsalErasureCodeHelper::create(type, k, m);
        ASSERT_OK(helperRes);

        std::vector<uint8_t> buffer(fragmentLen * (k + m), 0);
        std::memcpy(buffer.data(), data.data(), dataLength);
        auto encResult = helperRes->encode(buffer.data(), dataLength, buffer.data() + fragmentLen * k);
        ASSERT_OK(encResult);

        // Compare parity: must be bit-identical.
        for (uint32_t i = 0; i < m; i++) {
          for (uint32_t j = 0; j < fragmentLen; j++) {
            ASSERT_EQ(buffer[fragmentLen * (k + i) + j], oldParity[i][j])
                << "Parity mismatch: type=" << (int)type << " k=" << k << " m=" << m << " len=" << dataLength
                << " parity=" << i << " offset=" << j;
          }
        }

        // --- New path with non-contiguous parity buffers (blob::encodeFragments) ---
        std::vector<const uint8_t *> dataPtrs;
        for (uint32_t i = 0; i < k; i++) {
          dataPtrs.push_back(buffer.data() + fragmentLen * i);
        }
        std::vector<std::vector<uint8_t>> scatteredParity(
            m,
            std::vector<uint8_t>(fragmentLen, static_cast<uint8_t>(0xFF)));
        std::vector<uint8_t *> parityPtrs;
        for (auto &parity : scatteredParity) {
          parityPtrs.push_back(parity.data());
        }
        ASSERT_OK(helperRes->encode(fragmentLen, dataPtrs.data(), parityPtrs.data()));
        for (uint32_t i = 0; i < m; i++) {
          ASSERT_EQ(scatteredParity[i], oldParity[i])
              << "Scattered parity mismatch: type=" << static_cast<int>(type) << " k=" << k << " m=" << m
              << " len=" << dataLength << " parity=" << i;
        }
      }
    }
  }
}

TEST(TestIsalHelper, ReconstructMatchesLiberasurecode) {
  // Test reconstruct of every possible missing fragment with various (k, m) and data lengths.
  std::vector<EncodingType> types{EncodingType::ISA_L_RS_VAND, EncodingType::ISA_L_RS_CAUCHY};
  struct Params {
    uint32_t k, m;
    uint64_t dataLength;
  };
  std::vector<Params> paramSets{
      {2, 1, 100},
      {4, 2, 4_KB * 4},
      {8, 4, 1_KB * 8},
      {1, 1, 256},
      {3, 3, 99},  // length not divisible by k
      {6, 2, 6 * 512 + 5},
  };

  for (auto type : types) {
    for (auto &params : paramSets) {
      uint32_t k = params.k, m = params.m;
      uint64_t dataLength = params.dataLength;
      uint32_t fragmentLen = (dataLength + k - 1) / k;
      uint32_t total = k + m;

      EncodingArgs args;
      args.encodingType = type;
      args.dataFragments = k;
      args.parityFragments = m;
      args.wordSize = 8;

      auto data = generateRandomData(dataLength);

      // Encode with IsalErasureCodeHelper.
      auto helperRes = IsalErasureCodeHelper::getOrCreate(type, k, m);
      ASSERT_OK(helperRes);
      auto &helper = *helperRes;

      std::vector<uint8_t> buffer(fragmentLen * total, 0);
      std::memcpy(buffer.data(), data.data(), dataLength);
      ASSERT_OK(helper->encode(buffer.data(), dataLength, buffer.data() + fragmentLen * k));

      // Encode with liberasurecode for reference.
      auto ec = ErasureCodeFactory::createErasureCode(args);
      ASSERT_NE(ec, nullptr);
      auto dataCopyOld = data;
      dataCopyOld.resize(fragmentLen * k, 0);
      auto encodeRes = ec->encode(dataCopyOld);
      ASSERT_OK(encodeRes);

      // For each possible missing fragment, reconstruct with both methods.
      for (uint32_t missing = 0; missing < total; missing++) {
        std::vector<const uint8_t *> ptrs;
        std::vector<uint32_t> indices;
        std::vector<FragmentRef> oldRefs;
        for (uint32_t i = 0; i < total; i++) {
          if (i == missing) continue;
          ptrs.push_back(buffer.data() + i * fragmentLen);
          indices.push_back(i);
          oldRefs.push_back((*encodeRes)->getRef(i));
        }

        // New path.
        std::vector<uint8_t> newOutput(fragmentLen, 0);
        ASSERT_OK(
            helper->reconstruct(missing, ptrs.data(), indices.data(), ptrs.size(), fragmentLen, newOutput.data()));

        // Old path.
        auto oldRecResult = ec->reconstruct(missing, oldRefs);
        ASSERT_OK(oldRecResult);
        auto oldRef = (*oldRecResult)->getRef();

        // Compare: must be bit-identical.
        ASSERT_EQ(oldRef.data.size(), fragmentLen);
        for (uint32_t j = 0; j < fragmentLen; j++) {
          ASSERT_EQ(newOutput[j], oldRef.data[j])
              << "Reconstruct mismatch: type=" << (int)type << " k=" << k << " m=" << m << " len=" << dataLength
              << " missing=" << missing << " offset=" << j;
        }
      }
    }
  }
}

TEST(TestIsalHelper, ReconstructAllCombinations) {
  // Exhaustive test: for small k+m, try all C(k+m, k) combinations of available fragments.
  std::vector<EncodingType> types{EncodingType::ISA_L_RS_VAND, EncodingType::ISA_L_RS_CAUCHY};
  struct Params {
    uint32_t k, m;
    uint64_t dataLength;
  };
  std::vector<Params> paramSets{
      {4, 2, 4_KB},
      {3, 3, 99},          // length not divisible by k, k==m
      {2, 2, 7},           // small data, multiple parity
      {5, 3, 5 * 64 + 3},  // non-aligned
  };

  for (auto type : types) {
    for (auto &params : paramSets) {
      uint32_t k = params.k, m = params.m;
      uint32_t total = k + m;
      uint64_t dataLength = params.dataLength;
      uint32_t fragmentLen = (dataLength + k - 1) / k;

      auto helperRes = IsalErasureCodeHelper::getOrCreate(type, k, m);
      ASSERT_OK(helperRes);
      auto &helper = *helperRes;

      auto data = generateRandomData(dataLength);
      std::vector<uint8_t> buffer(fragmentLen * total, 0);
      std::memcpy(buffer.data(), data.data(), dataLength);
      ASSERT_OK(helper->encode(buffer.data(), dataLength, buffer.data() + fragmentLen * k));

      // Try every subset of size k.
      for (uint32_t set = 0; set < (1u << total); set++) {
        if ((uint32_t)std::popcount(set) != k) continue;

        std::vector<const uint8_t *> ptrs;
        std::vector<uint32_t> indices;
        for (uint32_t i = 0; i < total; i++) {
          if (set & (1u << i)) {
            ptrs.push_back(buffer.data() + i * fragmentLen);
            indices.push_back(i);
          }
        }

        for (uint32_t i = 0; i < total; i++) {
          if (set & (1u << i)) continue;

          std::vector<uint8_t> output(fragmentLen, 0);
          ASSERT_OK(helper->reconstruct(i, ptrs.data(), indices.data(), ptrs.size(), fragmentLen, output.data()));

          for (uint32_t j = 0; j < fragmentLen; j++) {
            ASSERT_EQ(output[j], buffer[i * fragmentLen + j])
                << "type=" << (int)type << " k=" << k << " m=" << m << " set=0x" << std::hex << set << " missing=" << i
                << " offset=" << j;
          }
        }
      }
    }
  }
}

TEST(TestIsalHelper, ReconstructBatchAllCombinations) {
  std::vector<EncodingType> types{EncodingType::ISA_L_RS_VAND, EncodingType::ISA_L_RS_CAUCHY};
  struct Params {
    uint32_t k, m;
    uint64_t dataLength;
  };
  std::vector<Params> paramSets{
      {4, 2, 4_KB + 3},
      {6, 3, 6 * 512 + 7},
      {10, 2, 10 * 4096 + 13},
  };

  for (auto type : types) {
    for (auto &params : paramSets) {
      const uint32_t k = params.k, m = params.m, total = k + m;
      const uint32_t fragmentLen = (params.dataLength + k - 1) / k;
      auto helperRes = IsalErasureCodeHelper::getOrCreate(type, k, m);
      ASSERT_OK(helperRes);
      auto &helper = *helperRes;

      auto data = generateRandomData(params.dataLength);
      std::vector<uint8_t> buffer(static_cast<size_t>(fragmentLen) * total, 0);
      std::memcpy(buffer.data(), data.data(), params.dataLength);
      ASSERT_OK(helper->encode(buffer.data(), params.dataLength, buffer.data() + static_cast<size_t>(fragmentLen) * k));

      // Test reconstructing ALL m missing fragments simultaneously for multiple erasure patterns.
      std::vector<std::vector<uint32_t>> missingPatterns;
      if (m >= 2) {
        missingPatterns.push_back({0, 1});
        missingPatterns.push_back({0, k});
        missingPatterns.push_back({k - 1, k + m - 1});
      }
      if (m >= 3) {
        missingPatterns.push_back({0, 2, k + 1});
      }
      for (const auto &targets : missingPatterns) {
        std::set<uint32_t> missSet(targets.begin(), targets.end());
        std::vector<const uint8_t *> availPtrs;
        std::vector<uint32_t> availIdx;
        for (uint32_t i = 0; i < total; i++) {
          if (!missSet.contains(i)) {
            availPtrs.push_back(buffer.data() + static_cast<size_t>(i) * fragmentLen);
            availIdx.push_back(i);
          }
        }
        std::vector<std::vector<uint8_t>> outs(targets.size(), std::vector<uint8_t>(fragmentLen, 0xCC));
        std::vector<uint8_t *> outPtrs;
        for (auto &v : outs) outPtrs.push_back(v.data());

        ASSERT_OK(helper->reconstructBatch(targets.data(),
                                           static_cast<uint32_t>(targets.size()),
                                           availPtrs.data(),
                                           availIdx.data(),
                                           static_cast<uint32_t>(availPtrs.size()),
                                           fragmentLen,
                                           outPtrs.data()));
        for (size_t t = 0; t < targets.size(); t++) {
          const uint8_t *expected = buffer.data() + static_cast<size_t>(targets[t]) * fragmentLen;
          ASSERT_EQ(std::memcmp(outs[t].data(), expected, fragmentLen), 0)
              << "Batch mismatch type=" << (int)type << " k=" << k << " m=" << m << " target=" << targets[t];
        }
      }
    }
  }
}

TEST(TestIsalHelper, GfMulAddSliceAndCoefficientsMatchReconstruct) {
  const uint32_t k = 10, m = 2, total = k + m;
  auto helperRes = IsalErasureCodeHelper::getOrCreate(EncodingType::ISA_L_RS_CAUCHY, k, m);
  ASSERT_OK(helperRes);
  auto &helper = *helperRes;

  // Verify gfMulAddSlice across edge lengths (odd, unaligned, AVX2 boundary, large) and multi-target!
  const std::vector<uint32_t> testLengths{0, 1, 2, 3, 7, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 4096, 65536};
  const std::vector<uint32_t> targets{0, 11};  // 1 data + 1 parity simultaneously
  const std::vector<uint32_t> sources{1, 2, 3, 4, 5, 6, 7, 8, 9, 10};

  std::vector<uint8_t> coeffs(targets.size() * k, 0);
  ASSERT_OK(helper->computeRecoveryCoefficients(targets.data(),
                                                static_cast<uint32_t>(targets.size()),
                                                sources.data(),
                                                k,
                                                coeffs.data()));

  for (uint32_t fragLen : testLengths) {
    if (fragLen == 0) {
      std::vector<uint8_t> dummy(1, 0);
      uint8_t *outs[2] = {dummy.data(), dummy.data()};
      uint8_t c[2] = {3, 7};
      ASSERT_OK(IsalErasureCodeHelper::gfMulAddSlice(dummy.data(), 0, c, 2, outs, true));
      continue;
    }
    auto data = generateRandomData(static_cast<uint64_t>(fragLen) * k);
    std::vector<uint8_t> buf(static_cast<size_t>(fragLen) * total, 0);
    std::memcpy(buf.data(), data.data(), data.size());
    ASSERT_OK(helper->encode(buf.data(), data.size(), buf.data() + static_cast<size_t>(fragLen) * k));

    // Accumulate target[0] and target[1] sequentially via gfMulAddSlice (simulating an ECPipe/PPR combine tree).
    std::vector<uint8_t> acc0(fragLen, 0x55), acc1(fragLen, 0xAA);
    uint8_t *accPtrs[2] = {acc0.data(), acc1.data()};
    for (uint32_t i = 0; i < k; i++) {
      uint8_t nodeCoeffs[2] = {coeffs[0 * k + i], coeffs[1 * k + i]};
      const uint8_t *srcPtr = buf.data() + static_cast<size_t>(sources[i]) * fragLen;
      ASSERT_OK(IsalErasureCodeHelper::gfMulAddSlice(srcPtr, fragLen, nodeCoeffs, 2, accPtrs, /*overwrite=*/(i == 0)));
    }
    ASSERT_EQ(std::memcmp(acc0.data(), buf.data() + static_cast<size_t>(targets[0]) * fragLen, fragLen), 0)
        << "gfMulAddSlice mismatch on target 0, len=" << fragLen;
    ASSERT_EQ(std::memcmp(acc1.data(), buf.data() + static_cast<size_t>(targets[1]) * fragLen, fragLen), 0)
        << "gfMulAddSlice mismatch on target 1, len=" << fragLen;
  }
}

}  // namespace hf3fs::tests
