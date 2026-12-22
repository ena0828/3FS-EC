#pragma once

#include <new>
#include <utility>

#include "common/kv/IKVEngine.h"
#include "fbs/meta/EcV2Lifecycle.h"
#include "meta/store/EcFileTreeTxnBudget.h"

namespace hf3fs::meta::server::ec_tree_detail {

// One instance per closing source. Each call uses a fresh transaction.
// The callback must only consult the catalog and immutable input, never invoke
// Storage. In particular an unconfirmed commit is not a reason to repeat it.
class SourceEvidenceTransaction {
  using Tx = EcFileTreeTxnBudget;

 public:
  SourceEvidenceTransaction(kv::IKVEngine &engine, Tx::Profile profile)
      : engine_(engine), profile_(profile) {}

  template <typename Fn>
  CoTryTask<EcV2DrainRecord> record(Fn work) {
    bool committing = false;
    try {
      for (;;) {
        auto raw = engine_.createReadWriteTransaction();
        if (!raw) co_return makeError(StatusCode::kIOError, "could not create EC source evidence transaction");
        Tx tx(*raw, profile_, reads_);
        auto result = co_await work(tx);
        if (!result && reads_ == Tx::SourceAccountReads::BoundedSpan && tx.exceededBudget()) {
          // Discard every tentative write. Earlier generations can crowd the
          // span, so use exact points for this and all remaining endpoints.
          reads_ = Tx::SourceAccountReads::Points;
          continue;
        }
        CO_RETURN_ON_ERROR(result);
        committing = true;
        CO_RETURN_ON_ERROR(co_await tx.commit());
        co_return std::move(*result);
      }
    } catch (const std::bad_alloc &) {
      co_return makeError(committing ? TransactionCode::kMaybeCommitted : StatusCode::kNotEnoughMemory);
    } catch (...) {
      co_return makeError(committing ? TransactionCode::kMaybeCommitted : StatusCode::kIOError);
    }
  }

 private:
  kv::IKVEngine &engine_;
  const Tx::Profile profile_;
  Tx::SourceAccountReads reads_ = Tx::SourceAccountReads::BoundedSpan;
};

}  // namespace hf3fs::meta::server::ec_tree_detail
