#include <array>
#include <cstdint>
#include <cstring>
#include <gtest/gtest.h>

#include "fdb/FDB.h"
#include "fdb/ResultArray.h"

namespace hf3fs::kv::fdb {
namespace {

template <typename T, typename Check>
void checkOffsets(T first, T second, Check check) {
  const T entries[] = {first, second};
  alignas(T) std::array<std::byte, sizeof(entries) + alignof(T) - 1> buffer;
  for (size_t offset = 0; offset < alignof(T); ++offset) {
    SCOPED_TRACE(offset);
    auto *base = buffer.data() + offset;
    std::memcpy(base, entries, sizeof(entries));
    for (size_t i = 0; i < 2; ++i) {
      SCOPED_TRACE(i);
      check(detail::loadResultElement<T>(base, i), entries[i]);
    }
  }
}

TEST(TestFDBResultArray, DecodesEachDescriptorAtEveryByteOffset) {
  const uint8_t a[] = {1, 0, 3};
  const uint8_t b[] = {4, 5};
  checkOffsets(FDBKey{a, 3}, FDBKey{b, 2}, [](FDBKey got, FDBKey expected) {
    EXPECT_TRUE(got.key == expected.key);
    EXPECT_EQ(got.key_length, expected.key_length);
  });
  checkOffsets(FDBKeyValue{a, 3, b, 2}, FDBKeyValue{b, 2, a, 3}, [](FDBKeyValue got, FDBKeyValue expected) {
    EXPECT_TRUE(got.key == expected.key);
    EXPECT_EQ(got.key_length, expected.key_length);
    EXPECT_TRUE(got.value == expected.value);
    EXPECT_EQ(got.value_length, expected.value_length);
  });
  checkOffsets(FDBKeyRange{a, 3, b, 2}, FDBKeyRange{b, 2, a, 3}, [](FDBKeyRange got, FDBKeyRange expected) {
    EXPECT_TRUE(got.begin_key == expected.begin_key);
    EXPECT_EQ(got.begin_key_length, expected.begin_key_length);
    EXPECT_TRUE(got.end_key == expected.end_key);
    EXPECT_EQ(got.end_key_length, expected.end_key_length);
  });
  checkOffsets("first", "second", [](const char *got, const char *expected) { EXPECT_EQ(got, expected); });
}

}  // namespace
}  // namespace hf3fs::kv::fdb
