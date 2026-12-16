#pragma once

#include "EcCodec.h"

namespace hf3fs::storage::ec_codec_detail {

// XOR one input range into equally sized, disjoint views in target order.
// Repair owns the complete output strings and verifies the input, including
// any padding outside this range, before handing the views to the codec.
Result<Void> accumulate(std::span<const uint16_t> healthy,
                        std::span<const uint16_t> targets,
                        uint16_t helper,
                        std::string_view input,
                        std::span<const std::span<char>> destinations,
                        const EcCodecFormat &format);

}  // namespace hf3fs::storage::ec_codec_detail
