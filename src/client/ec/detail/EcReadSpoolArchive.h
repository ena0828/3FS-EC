#pragma once

#include "EcReadSpoolIO.h"

namespace hf3fs::client::ec::detail {
inline constexpr size_t kReadSpoolArchivePathBytes = 4096;
// Each pathname byte can occupy six JSON bytes. The remaining fields have
// fixed names, UUIDs, bounded decimal integers and a hexadecimal SHA-256.
inline constexpr size_t kReadSpoolMarkerBytes = 6 * kReadSpoolArchivePathBytes + 512;

struct EcReadArchive {
  EcReadReceipt receipt;
  EcFileRunRecord record;
  EcFileRunProgress progress;
};
struct EcReadRetirementMarker {
  EcReadReceipt receipt;
  std::filesystem::path archive;
  storage::EcSha256 digest{};
};
Result<std::string> encodeReadArchive(const EcReadArchive &);
Result<EcReadArchive> decodeReadArchive(std::string_view);
Result<std::string> encodeReadRetirementMarker(const EcReadRetirementMarker &);
Result<EcReadRetirementMarker> decodeReadRetirementMarker(std::string_view);
Result<storage::EcSha256> readArchiveDigest(std::string_view);
Result<EcReadArchive> loadReadArchive(const EcReadRetirementMarker &);
bool sameReadReceipt(const EcReadReceipt &, const EcReadReceipt &);
inline std::string readRetirementMarkerName(uint64_t sequence) { return fmt::format("retire-{:020}.json", sequence); }
}  // namespace hf3fs::client::ec::detail
