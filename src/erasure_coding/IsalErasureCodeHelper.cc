#include "IsalErasureCodeHelper.h"

#include <cstring>
#include <folly/Synchronized.h>
#include <folly/container/F14Map.h>
#include <isa-l/erasure_code.h>
#include <vector>

namespace hf3fs::erasure_coding {

namespace {

struct CacheKey {
  EncodingType type;
  uint32_t k;
  uint32_t m;
  bool operator==(const CacheKey &o) const { return type == o.type && k == o.k && m == o.m; }
};

struct CacheKeyHash {
  size_t operator()(const CacheKey &key) const {
    return std::hash<int>()(static_cast<int>(key.type)) ^ (std::hash<uint32_t>()(key.k) << 8) ^
           (std::hash<uint32_t>()(key.m) << 16);
  }
};

auto &instanceCache() {
  static folly::Synchronized<folly::F14FastMap<CacheKey, std::shared_ptr<IsalErasureCodeHelper>, CacheKeyHash>> cache;
  return cache;
}

}  // namespace

IsalErasureCodeHelper::IsalErasureCodeHelper(EncodingType type, uint32_t k, uint32_t m)
    : type_(type),
      k_(k),
      m_(m) {}

IsalErasureCodeHelper::IsalErasureCodeHelper(IsalErasureCodeHelper &&other) noexcept
    : type_(other.type_),
      k_(other.k_),
      m_(other.m_),
      encodeMatrix_(std::move(other.encodeMatrix_)),
      encodeTables_(std::move(other.encodeTables_)) {}

IsalErasureCodeHelper &IsalErasureCodeHelper::operator=(IsalErasureCodeHelper &&other) noexcept {
  if (this != &other) {
    type_ = other.type_;
    k_ = other.k_;
    m_ = other.m_;
    encodeMatrix_ = std::move(other.encodeMatrix_);
    encodeTables_ = std::move(other.encodeTables_);
  }
  return *this;
}

Result<Void> IsalErasureCodeHelper::init() {
  int total = k_ + m_;

  encodeMatrix_ = std::make_unique<unsigned char[]>(total * k_);

  switch (type_) {
    case EncodingType::ISA_L_RS_VAND:
      gf_gen_rs_matrix(encodeMatrix_.get(), total, k_);
      break;
    case EncodingType::ISA_L_RS_CAUCHY:
      gf_gen_cauchy1_matrix(encodeMatrix_.get(), total, k_);
      break;
    default:
      return makeError(StatusCode::kInvalidArg,
                       fmt::format("IsalErasureCodeHelper: unsupported encoding type {}", static_cast<int>(type_)));
  }

  encodeTables_ = std::make_unique<unsigned char[]>(k_ * m_ * 32);
  ec_init_tables(k_, m_, &encodeMatrix_[k_ * k_], encodeTables_.get());

  return Void{};
}

Result<IsalErasureCodeHelper> IsalErasureCodeHelper::create(EncodingType type, uint32_t k, uint32_t m) {
  if (k == 0) {
    return makeError(StatusCode::kInvalidArg, "k must be > 0");
  }
  if (m == 0) {
    return makeError(StatusCode::kInvalidArg, "m must be > 0");
  }
  if (static_cast<uint64_t>(k) + m > 256) {
    return makeError(StatusCode::kInvalidArg, fmt::format("k + m must be <= 256, got {}", k + m));
  }

  IsalErasureCodeHelper helper(type, k, m);
  RETURN_ON_ERROR(helper.init());
  return helper;
}

Result<std::shared_ptr<IsalErasureCodeHelper>> IsalErasureCodeHelper::getOrCreate(EncodingType type,
                                                                                  uint32_t k,
                                                                                  uint32_t m) {
  CacheKey key{type, k, m};

  // Fast path: check if already cached.
  {
    auto locked = instanceCache().rlock();
    auto it = locked->find(key);
    if (it != locked->end()) {
      return it->second;
    }
  }

  // Slow path: create and cache.
  auto result = create(type, k, m);
  RETURN_ON_ERROR(result);

  auto ptr = std::make_shared<IsalErasureCodeHelper>(std::move(*result));
  auto locked = instanceCache().wlock();
  auto [it, inserted] = locked->emplace(key, ptr);
  return it->second;
}

Result<std::shared_ptr<IsalErasureCodeHelper>> IsalErasureCodeHelper::getOrCreate(const EncodingArgs &args) {
  return getOrCreate(args.encodingType, args.dataFragments, args.parityFragments);
}

Result<Void> IsalErasureCodeHelper::encode(uint8_t *data, uint64_t dataLength, uint8_t *parityOut) {
  if (dataLength == 0) {
    return makeError(StatusCode::kInvalidArg, "dataLength must be > 0");
  }
  if (!data) {
    return makeError(StatusCode::kInvalidArg, "data is nullptr");
  }
  if (!parityOut) {
    return makeError(StatusCode::kInvalidArg, "parityOut is nullptr");
  }

  uint32_t blkSize = calcBlockSize(dataLength, k_);

  // Zero-pad the last data fragment if needed.
  uint64_t totalDataRegion = static_cast<uint64_t>(blkSize) * k_;
  if (totalDataRegion > dataLength) {
    std::memset(data + dataLength, 0, totalDataRegion - dataLength);
  }

  // Build data pointers — point directly into the input buffer.
  const uint8_t *dataPtrs[256];
  for (uint32_t i = 0; i < k_; i++) {
    dataPtrs[i] = data + i * blkSize;
  }

  // Build parity pointers — point directly into the output buffer.
  uint8_t *parityPtrs[256];
  for (uint32_t i = 0; i < m_; i++) {
    parityPtrs[i] = parityOut + i * blkSize;
  }

  return encode(blkSize, dataPtrs, parityPtrs);
}

Result<Void> IsalErasureCodeHelper::encode(uint32_t blockSize,
                                           const uint8_t *const *dataPtrs,
                                           uint8_t *const *parityPtrs) {
  if (blockSize == 0) {
    // empty fragments have empty parity: nothing to encode
    return Void{};
  }
  if (!dataPtrs || !parityPtrs) {
    return makeError(StatusCode::kInvalidArg, "fragment pointers are nullptr");
  }

  // ISA-L only reads the data fragments; its API is not const-qualified.
  ec_encode_data(blockSize,
                 k_,
                 m_,
                 encodeTables_.get(),
                 const_cast<unsigned char **>(dataPtrs),
                 const_cast<unsigned char **>(parityPtrs));

  return Void{};
}

Result<Void> IsalErasureCodeHelper::reconstruct(uint32_t targetIdx,
                                                const uint8_t *const *fragmentPtrs,
                                                const uint32_t *fragmentIndices,
                                                uint32_t numFragments,
                                                uint32_t blockSize,
                                                uint8_t *outputBuffer) {
  return reconstructBatch(&targetIdx, 1, fragmentPtrs, fragmentIndices, numFragments, blockSize, &outputBuffer);
}

Result<Void> IsalErasureCodeHelper::computeRecoveryCoefficients(const uint32_t *targetIndices,
                                                                uint32_t numTargets,
                                                                const uint32_t *sourceIndices,
                                                                uint32_t numSources,
                                                                uint8_t *coeffsOut) const {
  const uint32_t total = k_ + m_;
  if (numTargets == 0) {
    return Void{};
  }
  if (!targetIndices || !sourceIndices || !coeffsOut) {
    return makeError(StatusCode::kInvalidArg, "null pointer in computeRecoveryCoefficients");
  }
  if (numSources != k_) {
    return makeError(StatusCode::kInvalidArg, fmt::format("need exactly {} source indices, got {}", k_, numSources));
  }

  bool seen[256] = {};
  for (uint32_t i = 0; i < k_; i++) {
    if (sourceIndices[i] >= total) {
      return makeError(StatusCode::kInvalidArg, fmt::format("sourceIdx {} >= total {}", sourceIndices[i], total));
    }
    if (seen[sourceIndices[i]]) {
      return makeError(StatusCode::kInvalidArg, fmt::format("duplicate sourceIdx {}", sourceIndices[i]));
    }
    seen[sourceIndices[i]] = true;
  }
  for (uint32_t t = 0; t < numTargets; t++) {
    if (targetIndices[t] >= total) {
      return makeError(StatusCode::kInvalidArg, fmt::format("targetIdx {} >= total {}", targetIndices[t], total));
    }
  }

  constexpr uint32_t kStackMaxK = 32;
  unsigned char decodeStack[kStackMaxK * kStackMaxK];
  unsigned char invertStack[kStackMaxK * kStackMaxK];
  std::vector<unsigned char> decodeHeap;
  std::vector<unsigned char> invertHeap;
  unsigned char *decodeMatrix = decodeStack;
  unsigned char *invertMatrix = invertStack;
  if (k_ > kStackMaxK) {
    decodeHeap.resize(static_cast<size_t>(k_) * k_);
    invertHeap.resize(static_cast<size_t>(k_) * k_);
    decodeMatrix = decodeHeap.data();
    invertMatrix = invertHeap.data();
  }

  for (uint32_t i = 0; i < k_; i++) {
    const uint32_t srcIdx = sourceIndices[i];
    std::memcpy(&decodeMatrix[i * k_], &encodeMatrix_[srcIdx * k_], k_);
  }

  if (gf_invert_matrix(decodeMatrix, invertMatrix, static_cast<int>(k_)) < 0) {
    return makeError(StatusCode::kInvalidArg, "failed to invert decode matrix");
  }

  for (uint32_t t = 0; t < numTargets; t++) {
    const uint32_t targetIdx = targetIndices[t];
    unsigned char *row = &coeffsOut[static_cast<size_t>(t) * k_];
    if (targetIdx < k_) {
      std::memcpy(row, &invertMatrix[targetIdx * k_], k_);
    } else {
      for (uint32_t j = 0; j < k_; j++) {
        unsigned char acc = 0;
        for (uint32_t l = 0; l < k_; l++) {
          acc ^= gf_mul(encodeMatrix_[targetIdx * k_ + l], invertMatrix[l * k_ + j]);
        }
        row[j] = acc;
      }
    }
  }

  return Void{};
}

Result<Void> IsalErasureCodeHelper::reconstructBatch(const uint32_t *targetIndices,
                                                     uint32_t numTargets,
                                                     const uint8_t *const *fragmentPtrs,
                                                     const uint32_t *fragmentIndices,
                                                     uint32_t numFragments,
                                                     uint32_t blockSize,
                                                     uint8_t *const *outputBuffers) {
  const uint32_t total = k_ + m_;
  if (numTargets == 0) {
    return Void{};
  }
  if (!targetIndices || !fragmentPtrs || !fragmentIndices || !outputBuffers) {
    return makeError(StatusCode::kInvalidArg, "null pointer in reconstructBatch");
  }
  if (numFragments < k_) {
    return makeError(StatusCode::kInvalidArg, fmt::format("need at least {} fragments, got {}", k_, numFragments));
  }
  for (uint32_t t = 0; t < numTargets; t++) {
    if (targetIndices[t] >= total) {
      return makeError(StatusCode::kInvalidArg, fmt::format("targetIdx {} >= total {}", targetIndices[t], total));
    }
    if (!outputBuffers[t] && blockSize > 0) {
      return makeError(StatusCode::kInvalidArg, "outputBuffer is nullptr");
    }
  }
  if (blockSize == 0) {
    return Void{};
  }

  const uint8_t *available[256] = {};
  for (uint32_t i = 0; i < numFragments; i++) {
    if (fragmentIndices[i] < total && fragmentPtrs[i] != nullptr) {
      available[fragmentIndices[i]] = fragmentPtrs[i];
    }
  }

  uint32_t missingTargets[256];
  unsigned char *missingOuts[256];
  uint32_t numMissing = 0;
  for (uint32_t t = 0; t < numTargets; t++) {
    const uint32_t idx = targetIndices[t];
    if (available[idx]) {
      if (outputBuffers[t] != available[idx]) {
        std::memcpy(outputBuffers[t], available[idx], blockSize);
      }
    } else {
      missingTargets[numMissing] = idx;
      missingOuts[numMissing] = outputBuffers[t];
      numMissing++;
    }
  }
  if (numMissing == 0) {
    return Void{};
  }

  uint32_t selectedIndices[256];
  const unsigned char *selectedPtrs[256];
  uint32_t numSelected = 0;
  for (uint32_t i = 0; i < total && numSelected < k_; i++) {
    if (available[i]) {
      selectedIndices[numSelected] = i;
      selectedPtrs[numSelected] = available[i];
      numSelected++;
    }
  }
  if (numSelected < k_) {
    return makeError(StatusCode::kInvalidArg,
                     fmt::format("not enough unique fragments: {} available, need {}", numSelected, k_));
  }

  constexpr uint32_t kStackMaxK = 32;
  constexpr uint32_t kStackMaxF = 16;
  unsigned char recoverStack[kStackMaxF * kStackMaxK];
  unsigned char gTblsStack[kStackMaxK * kStackMaxF * 32];
  std::vector<unsigned char> recoverHeap;
  std::vector<unsigned char> gTblsHeap;

  unsigned char *recoverMatrix = recoverStack;
  unsigned char *gTbls = gTblsStack;
  if (k_ > kStackMaxK || numMissing > kStackMaxF) {
    recoverHeap.resize(static_cast<size_t>(numMissing) * k_);
    gTblsHeap.resize(static_cast<size_t>(k_) * numMissing * 32);
    recoverMatrix = recoverHeap.data();
    gTbls = gTblsHeap.data();
  }

  RETURN_ON_ERROR(computeRecoveryCoefficients(missingTargets, numMissing, selectedIndices, k_, recoverMatrix));

  ec_init_tables(static_cast<int>(k_), static_cast<int>(numMissing), recoverMatrix, gTbls);
  ec_encode_data(static_cast<int>(blockSize),
                 static_cast<int>(k_),
                 static_cast<int>(numMissing),
                 gTbls,
                 const_cast<unsigned char **>(selectedPtrs),
                 missingOuts);

  return Void{};
}

Result<Void> IsalErasureCodeHelper::gfMulAddSlice(const uint8_t *src,
                                                  uint32_t len,
                                                  const uint8_t *coeffs,
                                                  uint32_t numTargets,
                                                  uint8_t *const *accOuts,
                                                  bool overwrite) {
  if (len == 0 || numTargets == 0) {
    return Void{};
  }
  if (!src || !coeffs || !accOuts) {
    return makeError(StatusCode::kInvalidArg, "null pointer in gfMulAddSlice");
  }
  for (uint32_t t = 0; t < numTargets; t++) {
    if (!accOuts[t]) {
      return makeError(StatusCode::kInvalidArg, "null output slice in gfMulAddSlice");
    }
  }

  // Build k=1 SIMD multiply lookup tables (32 bytes per target row).
  // ISA-L's ec_encode_data overwrites outputs directly (no memset needed), while
  // ec_encode_data_update always XOR-accumulates into outputs across all lengths.
  constexpr uint32_t kStackMaxTargets = 16;
  unsigned char gTblsStack[kStackMaxTargets * 32];
  std::vector<unsigned char> gTblsHeap;

  unsigned char *gTbls = gTblsStack;
  if (numTargets > kStackMaxTargets) {
    gTblsHeap.resize(static_cast<size_t>(numTargets) * 32);
    gTbls = gTblsHeap.data();
  }

  ec_init_tables(1, static_cast<int>(numTargets), const_cast<unsigned char *>(coeffs), gTbls);
  if (overwrite) {
    unsigned char *srcPtr = const_cast<unsigned char *>(src);
    ec_encode_data(static_cast<int>(len),
                   1,
                   static_cast<int>(numTargets),
                   gTbls,
                   &srcPtr,
                   const_cast<unsigned char **>(accOuts));
  } else {
    ec_encode_data_update(static_cast<int>(len),
                          1,
                          static_cast<int>(numTargets),
                          0,
                          gTbls,
                          const_cast<unsigned char *>(src),
                          const_cast<unsigned char **>(accOuts));
  }
  return Void{};
}

}  // namespace hf3fs::erasure_coding
