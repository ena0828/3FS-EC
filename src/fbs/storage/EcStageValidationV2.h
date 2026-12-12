#pragma once

#include "fbs/storage/EcStageResultV2.h"

namespace hf3fs::storage {

// Client-side response consistency checks. The caller supplies the capability
// obtained from its trusted Meta path; these checks do not verify its MAC.
Result<Void> validateEcReceiptV2(const EcFragmentReceiptV2 &, const EcFragmentAccessV2 &, const EcGrantClaimsV2 &);
Result<Void> validateEcStageStateV2(const EcStageStateV2 &, const EcFragmentAccessV2 &, const EcGrantClaimsV2 &);
Result<Void> validateEcReadBlockV2(const EcReadBlockResultV2 &, const EcReadBlockV2Req &);
Result<Void> validateEcReadbackV2(const EcReadbackResultV2 &, const EcReadbackV2Req &);
Result<Void> validateEcReadbackRequestV2(const EcReadbackV2Req &);
// Check that the ordered block CRCs describe the declared whole fragment.
// A reader must still authenticate every response and verify its payload.
Result<Void> validateEcReadbackDescriptorV2(const EcFragmentIdentity &, const EcIntegrityDescriptor &);
}  // namespace hf3fs::storage
