#pragma once

#include <cstddef>
#include <cstring>
#include <type_traits>

namespace hf3fs::kv::fdb::detail {

// FDB futures can expose descriptors at byte offsets that do not satisfy
// alignof(T). Copy only the descriptor. Its payload still belongs to the future.
template <typename T>
[[nodiscard]] T loadResultElement(const void *base, size_t index) {
  static_assert(std::is_trivially_copyable_v<T>);
  T value;
  std::memcpy(&value, static_cast<const std::byte *>(base) + index * sizeof(T), sizeof(T));
  return value;
}

}  // namespace hf3fs::kv::fdb::detail
