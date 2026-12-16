#include "common/net/Waiter.h"

namespace hf3fs::net {

static int64_t nowMS() {
  using namespace std::chrono;
  return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}

Waiter &Waiter::instance() {
  static Waiter w;
  return w;
}

Waiter::Waiter() {
  thread_ = std::jthread(&Waiter::run, this);
  folly::setThreadName(thread_.get_id(), "Timer");
}

Waiter::~Waiter() {
  stop_.store(true, std::memory_order_relaxed);
  {
    std::unique_lock lock(mutex_);
    nearestRunTime_ = 0;
  }
  cond_.notify_one();
  thread_ = std::jthread{};
}

bool Waiter::TaskShard::schedule(uint64_t uuid, int64_t runTime) {
  std::unique_lock lock(mutex_);
  tasks_.emplace_back(Task{uuid, runTime});
  if (runTime < nearestRunTime_) {
    nearestRunTime_ = runTime;
    return true;
  }
  return false;
}

void Waiter::TaskShard::exchangeTasks(std::vector<Task> &out) {
  std::unique_lock lock(mutex_);
  if (!tasks_.empty()) {
    out.swap(tasks_);
    nearestRunTime_ = std::numeric_limits<int64_t>::max();
  }
}

void Waiter::clearPendingRequestsOnTransportFailure(Transport *tr) {
  // Removing a UUID transfers its only completion to this thread. A posted
  // coroutine may immediately re-enter this shard or destroy its Item.
  // Keep teardown allocation-free even if many requests share the connection.
  std::array<Item *, 64> pending;
  for (size_t shard = 0; shard < kShardsSize; ++shard) {
    bool more;
    do {
      size_t count = 0;
      more = shards_.withLockAt(
          [&](Map &map) {
            auto it = map.begin();
            while (it != map.end() && count < pending.size()) {
              if (it->second.transport.get() == tr) {
                pending[count++] = &it->second;
                it = map.erase(it);
              } else {
                ++it;
              }
            }
            return it != map.end();
          },
          shard);
      for (size_t i = 0; i < count; ++i) error(pending[i], Status(RPCCode::kTimeout));
    } while (more);
  }
}

status_code_t Waiter::firstWriteStatus(size_t uuid, FirstWriteCheck check) {
  auto budget = shards_.withLock([&](Map &map) -> std::shared_ptr<const FirstWriteBudget> {
    auto it = map.find(uuid);
    if (it == map.end()) return {};
    return it->second.firstWrite;
  }, uuid);
  if (!budget) return RPCCode::kSendFailed;
  // Only the value snapshot survives unlock. A response, timeout or teardown
  // can already have destroyed the Item by the time we sample the clocks.
  auto left = budget->remaining();
  if (!left) return left.error().code();
  if (*left <= Duration::zero()) return RPCCode::kTimeout;
  return shards_.withLock(
      [&](Map &map) -> status_code_t {
        auto it = map.find(uuid);
        if (it == map.end()) return RPCCode::kSendFailed;
        auto &item = it->second;
        if (std::chrono::steady_clock::now() >= item.sendBy) return RPCCode::kTimeout;
        if (check == FirstWriteCheck::Socket) item.admittedToSocket = true;
        return StatusCode::kOK;
      },
      uuid);
}

void Waiter::schedule(uint64_t uuid, std::chrono::milliseconds timeout) {
  scheduleMillis(uuid, nowMS() + timeout.count());
}

void Waiter::scheduleAt(uint64_t uuid, std::chrono::steady_clock::time_point deadline) {
  // The timer compares whole ticks. Round the absolute instant once so
  // a fraction of a millisecond cannot expire in the preceding tick.
  scheduleMillis(uuid, std::chrono::ceil<std::chrono::milliseconds>(deadline.time_since_epoch()).count());
}

void Waiter::scheduleMillis(uint64_t uuid, int64_t runTime) {
  auto idx = std::hash<std::thread::id>{}(std::this_thread::get_id()) % taskShards_.size();
  auto earlier = taskShards_[idx].schedule(uuid, runTime);
  if (earlier) {
    std::unique_lock lock(mutex_);
    if (runTime < nearestRunTime_) {
      nearestRunTime_ = runTime;
      lock.unlock();
      cond_.notify_one();
    }
  }
}

void Waiter::run() {
  std::vector<Task> tasks;
  tasks.reserve(4096);

  while (!stop_.load(std::memory_order_relaxed)) {
    {
      std::unique_lock lock(mutex_);
      nearestRunTime_ = std::numeric_limits<int64_t>::max();
    }

    for (auto &shard : taskShards_) {
      reserved_.clear();
      if (reserved_.capacity() > 1_MB) {
        reserved_.shrink_to_fit();
      }
      shard.exchangeTasks(reserved_);

      for (auto &task : reserved_) {
        if (Waiter::instance().contains(task.uuid)) {
          tasks.push_back(task);
          std::push_heap(tasks.begin(), tasks.end());
        }
      }
    }

    bool pullAgain = false;
    while (!tasks.empty()) {
      Task task1 = tasks.front();
      if (task1.runTime > nowMS()) {
        break;
      }

      {
        std::unique_lock lock(mutex_);
        if (task1.runTime > nearestRunTime_) {
          pullAgain = true;
          break;
        }
      }

      std::pop_heap(tasks.begin(), tasks.end());
      tasks.pop_back();
      Waiter::instance().timeout(task1.uuid);
    }
    if (pullAgain) {
      continue;
    }

    int64_t nextRunTime = std::numeric_limits<int64_t>::max();
    if (!tasks.empty()) {
      nextRunTime = tasks.front().runTime;
    }

    {
      std::unique_lock lock(mutex_);
      if (nextRunTime > nearestRunTime_) {
        continue;
      } else {
        nearestRunTime_ = nextRunTime;
      }

      if (nextRunTime == std::numeric_limits<int64_t>::max()) {
        cond_.wait(lock);
      } else {
        auto now = nowMS();
        if (nextRunTime > now) {
          cond_.wait_for(lock, std::chrono::milliseconds(nextRunTime - now));
        }
      }
    }
  }
}

}  // namespace hf3fs::net
