#include "EcRepairPipeline.h"

#include <algorithm>
#include <atomic>
#include <folly/experimental/coro/Baton.h>
#include <folly/experimental/coro/Collect.h>
#include <mutex>
#include <optional>

#include "client/storage/EcHelperClockExchange.h"
#include "storage/ec_repair/EcClientBlock.h"
#include "storage/ec_repair/EcClientBlockSlot.h"

namespace hf3fs::client::ec {
namespace {
using namespace hf3fs::storage;
using Clock = std::chrono::steady_clock;

Result<Void> active(const EcRepairControl &control) {
  if (control.cancellation.isCancellationRequested()) {
    return makeError(StorageClientCode::kRequestCanceled, "EC repair cancellation requested");
  }
  if (Clock::now() >= control.deadline) return makeError(StorageClientCode::kTimeout, "EC repair deadline reached");
  if (control.helperBootDeadlineMicros &&
      !storage::client::ecHelperClockRemainingMicros(*control.helperBootDeadlineMicros))
    return makeError(StorageClientCode::kTimeout, "EC repair boot deadline reached");
  return Void{};
}

Status unknownMutationException(const Status &cause) noexcept {
  try {
    return Status(StorageCode::kEcSealOutcomeUnknown,
                  fmt::format("repair mutation raised before its outcome was confirmed; retain the fixed allocation. "
                              "Cause: {}",
                              cause),
                  cause);
  } catch (...) {
    // Reporting an allocation failure must not allocate again or lose the
    // unknown-outcome classification. The ordinary path retains its cause.
    return Status(StorageCode::kEcSealOutcomeUnknown);
  }
}
Status unknownMutationException(status_code_t code, std::string_view message) noexcept {
  try {
    return unknownMutationException(Status(code, message));
  } catch (...) {
    return Status(StorageCode::kEcSealOutcomeUnknown);
  }
}

// A worker must reach Window::fail even if its diagnostic cannot be allocated.
// Cancellation alone cannot wake peers waiting on a write or compute baton.
Status repairIoFailure(const char *message) noexcept {
  try {
    return Status(StatusCode::kIOError, message);
  } catch (...) {
    return Status(StatusCode::kIOError);
  }
}

template <typename T, typename MakeTask>
CoTryTask<T> mutationCall(MakeTask makeTask) {
  try {
    // Invoke inside the try as well as awaiting: an implementation may throw
    // either when creating its task or after dispatching the actual mutation.
    co_return co_await makeTask();
  } catch (const StatusException &error) {
    co_return makeError(unknownMutationException(error.get()));
  } catch (const std::bad_alloc &) {
    co_return makeError(unknownMutationException(StatusCode::kNotEnoughMemory, "std::bad_alloc"));
  } catch (const OperationCancelled &) {
    co_return makeError(unknownMutationException(StorageClientCode::kRequestCanceled, "mutation coroutine cancelled"));
  } catch (const std::exception &error) {
    co_return makeError(unknownMutationException(StatusCode::kIOError, error.what()));
  } catch (...) {
    co_return makeError(unknownMutationException(StatusCode::kIOError, "non-standard mutation exception"));
  }
}

// A ticket represents one outstanding target write or one source read.
// All fields except the batons are accessed under Window::mutex. Only the
// first column without two confirmations may issue writes. No later read
// may cross that column's W-wide interval.
struct WriteFirstQueue {
  explicit WriteFirstQueue(uint32_t start)
      : front(start) {}

  struct Work {
    enum Kind { Read, Append, Wait, Done } kind;
    uint32_t block = 0;
    uint8_t part = 0;
    folly::coro::Baton *wake = nullptr;
  };

  uint32_t front;
  uint32_t nextRead = 0;
  uint8_t issued = 0;
  uint8_t confirmed = 0;
  std::array<bool, kEcIntegrityMaxBlocks> ready{};
  std::array<folly::coro::Baton, kEcIntegrityMaxBlocks> computed;
};

struct Window {
  std::shared_ptr<const EcRepairPlan> plan;
  std::shared_ptr<EcRepairTransport> transport;
  EcRepairMode mode;
  EcRepairDelivery delivery;
  EcClientSourceOrder sourceOrder;
  uint32_t firstBlock = 0;
  EcRepairControl control;
  EcRepairObservation *observation = nullptr;
  std::mutex mutex;
  std::unique_ptr<WriteFirstQueue> writes;
  std::optional<Status> error;
  std::array<folly::coro::Baton, kEcIntegrityMaxBlocks + 1> writeTurn;

  bool stopped() {
    std::lock_guard lock(mutex);
    return error.has_value();
  }
  void fail(Status status) {
    {
      std::lock_guard lock(mutex);
      // A later completed write can have an unknown durable outcome even if
      // another block already failed. Preserve that reconciliation requirement.
      if (!error || (status.code() == StorageCode::kEcSealOutcomeUnknown &&
                     error->code() != StorageCode::kEcSealOutcomeUnknown)) {
        error = std::move(status);
      }
    }
    // Wake every potential waiter. They check failure before starting writes;
    // jobs already inside a transport operation are still awaited to completion.
    for (auto &turn : writeTurn) turn.post();
    if (writes) {
      for (auto &ready : writes->computed) ready.post();
    }
  }
};

CoTryTask<void> appendBlock(std::shared_ptr<Window> state,
                             EcRepairBlock block,
                             EcRepairObservation::Scope *readyActor = nullptr) {
  CO_RETURN_ON_ERROR(EcRepairBlockCore::validateComplete(*state->plan, block));
  // BlockFirst already timed the wait in its slot.
  EcRepairObservation::Scope waiting(readyActor ? nullptr : state->observation, EcRepairPoint::OrderedAppendWait);
  co_await state->writeTurn[block.blockIndex];
  for (uint8_t target = 0; target != block.targetCount; ++target) {
    // A sibling can fail while the previous target's append is in flight.
    // Join that mutation, but admit each subsequent target separately.
    if (state->stopped())
      co_return makeError(StorageClientCode::kRequestCanceled, "EC repair stopped before ordered append");
    // fail() also posts every turn. Count only a normal handoff, once per column.
    if (target == 0) {
      waiting.success();
      waiting.finish();
    }
    CO_RETURN_ON_ERROR(active(state->control));
    auto appended = co_await mutationCall<void>([&] {
      return state->transport->append(state->plan,
                                      target,
                                      block.blockIndex,
                                      std::move(block.outputs[target]),
                                      state->control);
    });
    if (!appended) co_return makeError(std::move(appended.error()));
  }
  if (readyActor) {
    readyActor->success();
    readyActor->finish();
  }
  state->writeTurn[block.blockIndex + 1].post();
  co_return Void{};
}

// Check admission when the lazy task actually starts. The owning block keeps
// the window alive until every child in the batch has returned.
CoTryTask<std::string> readBatchSource(Window &state, uint8_t source, uint32_t block) {
  if (state.stopped()) co_return makeError(StorageClientCode::kRequestCanceled, "EC repair stopped before source read");
  CO_RETURN_ON_ERROR(active(state.control));
  co_return co_await state.transport->read(state.plan, source, block, state.control);
}

// At most W workers own one source buffer each. Claim (block, source)
// in block-major order and refill just the worker whose read completed.
// A completed block stays in its slot until its predecessor commits. No
// additional worker or source buffer is reserved for an out-of-order finish.
struct SourceQueue {
  struct Slot : ec_client_detail::BlockSlot {
    std::optional<EcRepairObservation::Scope> actor, waiting;
    std::atomic<bool> firstArrival{false};
  };
  std::array<Slot, kEcIntegrityMaxBlocks> slots;
  std::atomic<uint32_t> next{0};
};

// If a second write is ready while W-1 reads are still in flight, the
// first worker to return takes that write. A sleeping worker waits on a
// one-shot transition. Both signals are also posted on failure.
WriteFirstQueue::Work takeWork(Window &state) {
  using Work = WriteFirstQueue::Work;
  auto &q = *state.writes;
  const auto &input = state.plan->input();
  const uint32_t sources = input.sources.size();
  std::lock_guard lock(state.mutex);
  if (state.error || q.front == state.plan->blockCount()) return {Work::Done};
  if (q.ready[q.front] && q.issued < input.targetCount) return {Work::Append, q.front, q.issued++};
  const uint32_t block = state.firstBlock + q.nextRead / sources;
  if (block < state.plan->blockCount() && block < q.front + input.maxBlocksInFlight) {
    return {Work::Read, block, static_cast<uint8_t>(q.nextRead++ % sources)};
  }
  auto &wake = q.ready[q.front] ? state.writeTurn[q.front + 1] : q.computed[q.front];
  return {Work::Wait, 0, 0, &wake};
}

CoTryTask<void> writeTarget(Window &state, SourceQueue::Slot &slot, uint32_t block, uint8_t target) {
  // The two callers move disjoint strings. No one touches the complete
  // packet after ready is published, including during duplicate recovery.
  if (target == 0) {
    slot.waiting->success();
    slot.waiting->finish();
  }
  if (state.stopped()) co_return Void{};
  CO_RETURN_ON_ERROR(active(state.control));
  auto result = co_await mutationCall<void>([&] {
    return state.transport->append(state.plan, target, block, std::move(slot.block->outputs[target]), state.control);
  });
  if (!result) {
    state.fail(std::move(result.error()));
    co_return Void{};
  }
  {
    std::lock_guard lock(state.mutex);
    auto &q = *state.writes;
    if (state.error || ++q.confirmed != state.plan->input().targetCount) co_return Void{};
    slot.actor->success();
    slot.actor->finish();
    ++q.front;
    q.issued = q.confirmed = 0;
  }
  state.writeTurn[block + 1].post();
  co_return Void{};
}

CoTryTask<void> readBlockFirst(const std::shared_ptr<Window> &state, SourceQueue &queue) {
  const uint32_t width = state->plan->input().maxBlocksInFlight;
  const uint32_t sources = state->plan->input().sources.size();
  while (!state->stopped()) {
    uint32_t index;
    uint8_t source;
    if (state->writes) {
      const auto work = takeWork(*state);
      if (work.kind == WriteFirstQueue::Work::Done) break;
      if (work.kind == WriteFirstQueue::Work::Wait) {
        co_await *work.wake;
        continue;
      }
      if (work.kind == WriteFirstQueue::Work::Append) {
        CO_RETURN_ON_ERROR(co_await writeTarget(*state, queue.slots[work.block], work.block, work.part));
        continue;
      }
      index = work.block;
      source = work.part;
    } else {
      const auto ticket = queue.next.fetch_add(1, std::memory_order_relaxed);
      index = state->firstBlock + ticket / sources;
      if (index >= state->plan->blockCount()) break;
      source = ticket % sources;
      // Do not start block b until b-W has committed both target appends.
      // The baton also wakes on failure. Check the shared result before I/O.
      if (index >= state->firstBlock + width) co_await state->writeTurn[index + 1 - width];
    }
    if (state->stopped()) break;
    CO_RETURN_ON_ERROR(active(state->control));
    auto &slot = queue.slots[index];
    {
      std::lock_guard lock(slot.mutex);
      if (!slot.actor) {
        slot.actor.emplace(state->observation, EcRepairPoint::BlockActor);
        slot.block = EcRepairBlockCore::begin(*state->plan, index);
      }
      if (!slot.block) co_return makeError(slot.block.error());
    }
    bool complete;
    {
      auto bytes = co_await readBatchSource(*state, source, index);
      CO_RETURN_ON_ERROR(bytes);
      if (state->stopped()) break;
      CO_RETURN_ON_ERROR(active(state->control));
      // The advance spans source verification and the serialized update.
      // Use its count snapshot: a later worker can already own the block.
      EcRepairObservation::Scope compute(state->observation, EcRepairPoint::ClientBlockAdvance);
      auto count = slot.accumulate(*state->plan, index, source, *bytes);
      CO_RETURN_ON_ERROR(count);
      compute.success();
      if (*count == 1 && state->observation) state->observation->noteClientFirstValidatedSource(source);
      complete = *count == sources;
    }
    if (!complete) continue;
    slot.waiting.emplace(state->observation, EcRepairPoint::OrderedAppendWait);
    if (state->writes) {
      CO_RETURN_ON_ERROR(EcRepairBlockCore::validateComplete(*state->plan, *slot.block));
      {
        std::lock_guard lock(state->mutex);
        state->writes->ready[index] = true;
      }
      state->writes->computed[index].post();
      continue;
    }
    // Two events arrive once each after the first block: the last contribution
    // for b and the successful append of b-1. The first publishes its work
    // and resumes reading. Only the second can append b and signal b+1.
    // A failed append never signals its successor, even when fail() wakes
    // all admission waiters. The confirmed prefix has no running predecessor.
    for (uint32_t b = index; b < state->plan->blockCount(); ++b) {
      auto &next = queue.slots[b];
      if (b != state->firstBlock && !next.firstArrival.exchange(true, std::memory_order_acq_rel)) break;
      next.waiting->success();
      next.waiting->finish();
      auto appended = co_await appendBlock(state, std::move(*next.block), &*next.actor);
      // A bare unknown outcome must reach fail() without formatting or
      // dropping an attached cause, even after another worker has failed.
      if (!appended) co_return makeError(std::move(appended.error()));
    }
  }
  co_return Void{};
}

CoTryTask<void> oneBlock(std::shared_ptr<Window> state, uint32_t blockIndex) {
  if (state->stopped()) co_return Void{};
  CO_RETURN_ON_ERROR(active(state->control));
  EcRepairObservation::Scope actor(state->observation, EcRepairPoint::BlockActor);
  if (state->delivery == EcRepairDelivery::HelperDirect) {
    // Target persistent prefixes and Engine::append arbitrate block order.
    // Holding the client writeTurn here would serialize the whole helper chain.
    auto completed = co_await mutationCall<void>([&] {
      return state->transport->helperDirectBlock(state->plan, blockIndex, state->control);
    });
    if (completed) actor.success();
    co_return completed;
  }
  // A returning helper owns its seed. Do not keep a second, unused set
  // of zero-filled targets alive for the full duration of the chain.
  const bool helper = state->mode == EcRepairMode::HelperChain;
  auto block = helper ? co_await state->transport->helperBlock(state->plan, blockIndex, state->control)
                      : EcRepairBlockCore::begin(*state->plan, blockIndex);
  CO_RETURN_ON_ERROR(block);
  if (helper) {
    if (block->blockIndex != blockIndex)
      co_return makeError(StatusCode::kDataCorruption, "helper returned another block");
  } else {
    // A full block window admits one source per actor. A shorter stripe
    // shares unused slots across its fixed actors.
    // Their quotas sum to the window, bounding both reads and retained source
    // payloads to W blocks; a completed batch drops its payloads before refill.
    const uint32_t blocks = state->plan->blockCount() - state->firstBlock;
    const uint32_t window = state->plan->input().maxBlocksInFlight;
    const uint32_t relative = blockIndex - state->firstBlock;
    const uint8_t quota = blocks < window ? window / blocks + (relative < window % blocks) : 1;
    const auto sources = state->plan->input().sources.size();
    // Distribute starting plan positions across active blocks. A source's
    // slot in the plan, bound endpoint and code coefficient stay together.
    const bool stagger = state->sourceOrder == EcClientSourceOrder::Staggered && blocks >= window && window >= 3;
    const uint8_t start = stagger ? (blockIndex % window) * sources / window : 0;
    const auto consume = [&](uint8_t step, uint8_t source, Result<std::string> &bytes) -> Result<Void> {
      RETURN_ON_ERROR(bytes);
      EcRepairObservation::Scope compute(state->observation, EcRepairPoint::ClientBlockAdvance);
      block = start ? advanceClientBlock(*state->plan, start, step, std::move(*block), *bytes)
                    : EcRepairBlockCore::advance(*state->plan, step, std::move(*block), *bytes);
      if (block) compute.success();
      RETURN_ON_ERROR(block);
      if (step == 0 && state->observation) state->observation->noteClientFirstValidatedSource(source);
      return Void{};
    };
    for (uint8_t first = 0; first < sources; first += quota) {
      if (state->stopped()) co_return Void{};
      CO_RETURN_ON_ERROR(active(state->control));
      const auto count = std::min<size_t>(quota, sources - first);
      if (count == 1) {
        const uint8_t source = (start + first) % sources;
        auto bytes = co_await state->transport->read(state->plan, source, blockIndex, state->control);
        CO_RETURN_ON_ERROR(consume(first, source, bytes));
        continue;
      }
      std::vector<CoTryTask<std::string>> reads;
      reads.reserve(count);
      for (size_t offset = 0; offset != count; ++offset)
        reads.push_back(readBatchSource(*state, first + offset, blockIndex));
      // Read errors and exceptions occupy their original source slots. Join
      // the entire batch before propagating either or advancing the packet.
      auto results = co_await folly::coro::collectAllTryRange(std::move(reads));
      for (size_t offset = 0; offset != count; ++offset) {
        if (offset != 0) {
          if (state->stopped()) co_return Void{};
          CO_RETURN_ON_ERROR(active(state->control));
        }
        const uint8_t source = first + offset;
        CO_RETURN_ON_ERROR(consume(source, source, results[offset].value()));
      }
    }
  }
  CO_RETURN_ON_ERROR(active(state->control));
  auto appended = co_await appendBlock(state, std::move(*block));
  if (appended) actor.success();
  co_return appended;
}

CoTask<void> ownedWorker(std::shared_ptr<Window> state, uint32_t index, SourceQueue *queue) {
  try {
    auto work = queue ? readBlockFirst(state, *queue) : oneBlock(state, index);
    auto result = co_await std::move(work);
    if (!result) state->fail(std::move(result.error()));
  } catch (const std::bad_alloc &) {
    state->fail(Status(StatusCode::kNotEnoughMemory));
  } catch (const std::exception &) {
    state->fail(repairIoFailure("EC repair child raised an exception"));
  } catch (...) {
    state->fail(repairIoFailure("EC repair child raised an unknown exception"));
  }
}

CoTryTask<void> central(std::shared_ptr<Window> state) {
  std::array<std::string, 10> data;
  std::array<EcCodecShardView, 10> views;
  for (uint8_t source = 0; source != 10; ++source) {
    data[source].reserve(state->plan->shardBytes());
    const auto &fragment = state->plan->input().sources[source];
    for (uint32_t block = 0; block != state->plan->blockCount(); ++block) {
      CO_RETURN_ON_ERROR(active(state->control));
      auto bytes = co_await state->transport->read(state->plan, source, block, state->control);
      CO_RETURN_ON_ERROR(bytes);
      CO_RETURN_ON_ERROR(verifyEcIntegrityBlock(fragment.identity, fragment.integrity, block, *bytes));
      data[source].append(*bytes);
    }
    views[source] = {fragment.identity.shard, data[source]};
  }
  CO_RETURN_ON_ERROR(active(state->control));
  auto recovered = [&] {
    EcRepairObservation::Scope compute(state->observation, EcRepairPoint::CentralCodecRecover);
    auto value = EcCodec::recover(views, state->plan->input().logicalLength, state->plan->shardBytes());
    if (value) compute.success();
    return value;
  }();
  CO_RETURN_ON_ERROR(recovered);
  for (uint32_t index = 0; index != state->plan->blockCount(); ++index) {
    CO_RETURN_ON_ERROR(active(state->control));
    auto block = EcRepairBlockCore::begin(*state->plan, index);
    CO_RETURN_ON_ERROR(block);
    block->nextHelper = 10;
    block->contributorMask = 1023;
    for (size_t target = 0; target != block->targetCount; ++target) {
      const auto shard = state->plan->targets()[target];
      const auto length = block->outputs[target].size();
      block->outputs[target].assign((*recovered)[shard], size_t(index) * kEcIntegrityBlockBytes, length);
    }
    auto appended = co_await appendBlock(state, std::move(*block));
    if (!appended) co_return makeError(std::move(appended.error()));
  }
  co_return Void{};
}

CoTryTask<EcRepairSealed> runOwned(std::shared_ptr<const EcRepairPlan> plan,
                                   std::shared_ptr<EcRepairTransport> transport,
                                   EcRepairMode mode,
                                   EcRepairControl control,
                                   EcRepairObservation *observation,
                                   EcRepairDelivery delivery,
                                   EcClientSourceOrder sourceOrder,
                                   EcClientAppendPolicy appendPolicy) {
  try {
    if (!plan || !transport ||
        (appendPolicy != EcClientAppendPolicy::Sequential &&
         (appendPolicy != EcClientAppendPolicy::WriteFirst || sourceOrder != EcClientSourceOrder::BlockFirst)) ||
        !validClientSourceOrder(sourceOrder, mode == EcRepairMode::ClientPipeline) ||
        (mode != EcRepairMode::CentralSerial && mode != EcRepairMode::ClientPipeline &&
         mode != EcRepairMode::HelperChain) ||
        (delivery != EcRepairDelivery::ClientAppend && delivery != EcRepairDelivery::HelperDirect) ||
        (delivery == EcRepairDelivery::HelperDirect && mode != EcRepairMode::HelperChain)) {
      co_return makeError(StatusCode::kInvalidArg, "EC repair requires a plan, transport and explicit strategy");
    }
    CO_RETURN_ON_ERROR(active(control));
    if (mode == EcRepairMode::HelperChain && !transport->supportsHelperChain()) {
      co_return makeError(StatusCode::kNotImplemented, "transport has no authenticated native helper chain");
    }
    if (delivery == EcRepairDelivery::HelperDirect && !transport->supportsHelperDirect()) {
      co_return makeError(StatusCode::kNotImplemented, "transport has no authorized native helper direct delivery");
    }
    auto state = std::make_shared<Window>();
    state->plan = std::move(plan);
    state->transport = std::move(transport);
    state->mode = mode;
    state->delivery = delivery;
    state->sourceOrder = sourceOrder;
    state->control = control;
    state->observation = observation;
    for (uint8_t target = 0; target != state->plan->input().targetCount; ++target) {
      CO_RETURN_ON_ERROR(active(control));
      auto begun = co_await mutationCall<void>([&] { return state->transport->begin(state->plan, target, control); });
      if (!begun) co_return makeError(std::move(begun.error()));
    }
    if (mode == EcRepairMode::ClientPipeline) {
      state->firstBlock = state->transport->clientResumeBlock();
      if (state->firstBlock > state->plan->blockCount())
        co_return makeError(StorageCode::kEcSealOutcomeUnknown, "repair prefix exceeds the fixed plan");
    }
    state->writeTurn[state->firstBlock].post();
    if (mode == EcRepairMode::CentralSerial) {
      auto completed = co_await central(state);
      if (!completed) co_return makeError(std::move(completed.error()));
    } else if (state->firstBlock < state->plan->blockCount()) {
      const auto width = state->plan->input().maxBlocksInFlight;
      auto queue = sourceOrder == EcClientSourceOrder::BlockFirst ? std::make_unique<SourceQueue>() : nullptr;
      if (appendPolicy == EcClientAppendPolicy::WriteFirst && width >= 2 && state->plan->input().targetCount == 2)
        state->writes = std::make_unique<WriteFirstQueue>(state->firstBlock);
      const uint32_t count = queue ? width : state->plan->blockCount() - state->firstBlock;
      std::vector<CoTask<void>> tasks;
      tasks.reserve(count);
      for (uint32_t i = 0; i < count; ++i)
        tasks.push_back(ownedWorker(state, state->firstBlock + i, queue.get()));
      // collectAllWindowed joins all started children; no task returns early on
      // another task's failure. Payload allocation happens only inside its slot.
      co_await folly::coro::collectAllWindowed(std::move(tasks), width);
      if (state->error) co_return makeError(std::move(*state->error));
    }
    EcRepairSealed result;
    result.mode = mode;
    result.delivery = delivery;
    result.planDigest = state->plan->digest();
    result.targetCount = state->plan->input().targetCount;
    result.blocks = state->plan->blockCount();
    for (uint8_t target = 0; target != result.targetCount; ++target) {
      CO_RETURN_ON_ERROR(active(control));
      auto receipt = co_await mutationCall<EcFragmentReceiptV2>(
          [&] { return state->transport->seal(state->plan, target, control); });
      if (!receipt) co_return makeError(std::move(receipt.error()));
      const auto &expected = state->plan->input().targets[target];
      if (receipt->version != kEcGrantVersionV2 || !serde::equals(receipt->identity, expected.identity) ||
          receipt->operationId != expected.operationId || receipt->engineUuid != expected.endpoint.engineUuid ||
          receipt->targetIncarnation != expected.endpoint.targetIncarnation ||
          receipt->vChainId.chainId != expected.endpoint.chainId || receipt->targetId != expected.endpoint.targetId ||
          receipt->length != expected.integrity.wholeLength || receipt->crc32c != expected.integrity.wholeCrc32c ||
          receipt->integrityRoot != expected.integrity.root) {
        co_return makeError(StatusCode::kDataCorruption, "repair seal receipt differs from fixed replacement");
      }
      result.receipts[target] = std::move(*receipt);
    }
    CO_RETURN_ON_ERROR(active(control));
    co_return result;
  } catch (const std::bad_alloc &) {
    co_return makeError(StatusCode::kNotEnoughMemory);
  } catch (const std::exception &) {
    co_return makeError(repairIoFailure("EC repair raised an exception; retain stages for reconciliation"));
  } catch (...) {
    co_return makeError(repairIoFailure("EC repair raised an unknown exception; retain stages"));
  }
}

CoTryTask<EcRepairSealed> runJoined(CoTryTask<EcRepairSealed> work, folly::CPUThreadPoolExecutor &executor) {
  // Ignore ambient cancellation only for ownership/join. The explicit token
  // and fixed deadline still stop admission of new operations.
  co_return co_await folly::coro::co_withCancellation(CancellationToken{}, std::move(work).scheduleOn(&executor));
}
}  // namespace

CoTryTask<EcRepairSealed> EcRepairPipeline::run(std::shared_ptr<const storage::EcRepairPlan> plan,
                                                std::shared_ptr<EcRepairTransport> transport,
                                                EcRepairMode mode,
                                                EcRepairControl control,
                                                folly::CPUThreadPoolExecutor &executor,
                                                EcRepairObservation *observation,
                                                EcRepairDelivery delivery) {
  return run(std::move(plan), std::move(transport), mode, control, executor, observation, delivery,
             EcClientSourceOrder::Plan);
}

CoTryTask<EcRepairSealed> EcRepairPipeline::run(std::shared_ptr<const storage::EcRepairPlan> plan,
                                                std::shared_ptr<EcRepairTransport> transport,
                                                EcRepairMode mode,
                                                EcRepairControl control,
                                                folly::CPUThreadPoolExecutor &executor,
                                                EcRepairObservation *observation,
                                                EcRepairDelivery delivery,
                                                EcClientSourceOrder sourceOrder) {
  return run(std::move(plan), std::move(transport), mode, control, executor, observation, delivery, sourceOrder,
             EcClientAppendPolicy::Sequential);
}

CoTryTask<EcRepairSealed> EcRepairPipeline::run(std::shared_ptr<const storage::EcRepairPlan> plan,
                                                std::shared_ptr<EcRepairTransport> transport,
                                                EcRepairMode mode,
                                                EcRepairControl control,
                                                folly::CPUThreadPoolExecutor &executor,
                                                EcRepairObservation *observation,
                                                EcRepairDelivery delivery,
                                                EcClientSourceOrder sourceOrder,
                                                EcClientAppendPolicy appendPolicy) {
  // This entry is eager. Capture once before enqueueing work or returning a
  // lazy task: a later block may start after the entire system was suspended.
  // Legacy sends must also charge time suspended before a later block is
  // launched. They project the remaining interval onto their own wire field.
  if (mode == EcRepairMode::HelperChain && transport) {
    const auto bootDeadline = storage::client::ecHelperOriginBootDeadline(control.deadline);
    control.helperBootDeadlineMicros = std::min(bootDeadline, control.helperBootDeadlineMicros.value_or(bootDeadline));
  }
  return runJoined(
      runOwned(std::move(plan), std::move(transport), mode, control, observation, delivery, sourceOrder, appendPolicy),
      executor);
}

}  // namespace hf3fs::client::ec
