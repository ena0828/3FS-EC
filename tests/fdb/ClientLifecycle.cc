// Functional C API lifecycle acceptance for an owned, healthy FDB 7.3.77 cluster.
// Usage: lifecycle_probe MODE free|lose /absolute/path/to/owned/fdb.cluster
// MODE: shared, reset, cancel, destroy, future_cancel. One process per case.
// Match the earlier probe's API level; all compared libraries must be 7.3.77.
// Build/run under the existing strict ASan/UBSan/LSan recipe, without suppressions.
// No network fault injection, delayed server replies, or post-stop API work.
#define FDB_API_VERSION 710
#include <foundationdb/fdb_c.h>

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <link.h>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

// Retain the existing positive-control symbol and post-join worker lifetime.
extern "C" [[gnu::noinline]] void edge_postjoin_113(bool lose, int* released) {
  void* p = std::malloc(113);
  if (!p) return;
  asm volatile("" : : "r"(p) : "memory");
  if (!lose) std::free(p);
  *released = lose ? 0 : 113;
}

namespace {
constexpr int kTransactionCancelled = 1025;
constexpr int kOperationCancelled = 1101;
void require(bool ok, const std::string& what) {
  if (!ok) throw std::runtime_error(what);
}
void check(fdb_error_t rc, const char* what) {
  if (rc) throw std::runtime_error(std::string(what) + " rc=" + std::to_string(rc) + " " + fdb_get_error(rc));
}
const uint8_t* bytes(const std::string& s) { return reinterpret_cast<const uint8_t*>(s.data()); }
int length(const std::string& s) { return static_cast<int>(s.size()); }
struct DbDel { void operator()(FDBDatabase* p) const { if (p) fdb_database_destroy(p); } };
struct TxDel { void operator()(FDBTransaction* p) const { if (p) fdb_transaction_destroy(p); } };
struct FutureDel { void operator()(FDBFuture* p) const { if (p) fdb_future_destroy(p); } };
using Db = std::unique_ptr<FDBDatabase, DbDel>;
using Tx = std::unique_ptr<FDBTransaction, TxDel>;
using RawFuture = std::unique_ptr<FDBFuture, FutureDel>;

struct Callback {
  std::string name;
  std::atomic<int> calls{0};
  std::atomic<int> rc{-1};
  std::mutex mutex;
  std::condition_variable cv;
  bool done = false;
};
void onReady(FDBFuture* future, void* parameter) {
  auto& c = *static_cast<Callback*>(parameter);
  c.calls.fetch_add(1, std::memory_order_relaxed);
  c.rc.store(fdb_future_get_error(future), std::memory_order_release);
  {
    std::lock_guard<std::mutex> lock(c.mutex);
    c.done = true;
  }
  c.cv.notify_all();
}
struct Future {
  RawFuture raw;
  Callback* callback;
};
struct Harness {
  // Never erase these before the network thread has returned, even on failure.
  std::vector<std::unique_ptr<Callback>> callbacks;
  Future track(FDBFuture* raw, const std::string& name) {
    std::fprintf(stderr, "LIFECYCLE_TRACK name=%s\n", name.c_str());
    RawFuture owner(raw);
    require(raw != nullptr, "null future: " + name);
    auto cb = std::make_unique<Callback>();
    cb->name = name;
    auto* state = cb.get();
    callbacks.push_back(std::move(cb));
    check(fdb_future_set_callback(raw, onReady, state), "set_callback");
    return {std::move(owner), state};
  }
  int wait(Future& f) {
    std::fprintf(stderr, "LIFECYCLE_WAIT name=%s\n", f.callback->name.c_str());
    check(fdb_future_block_until_ready(f.raw.get()), "block_until_ready");
    const int rc = fdb_future_get_error(f.raw.get());
    auto& cb = *f.callback;
    std::unique_lock<std::mutex> lock(cb.mutex);
    require(cb.cv.wait_for(lock, std::chrono::seconds(10), [&] { return cb.done; }), "callback deadline: " + cb.name);
    require(cb.calls.load() == 1 && cb.rc.load() == rc, "callback count/error: " + cb.name);
    std::fprintf(stderr, "LIFECYCLE_READY name=%s rc=%d\n", cb.name.c_str(), rc);
    return rc;
  }
  void success(Future& f) { check(wait(f), f.callback->name.c_str()); }
};

void configure(FDBTransaction* tx) {
  // The parameter is documented as an eight-byte little-endian integer.
  const std::array<uint8_t, 8> timeout{{0x10, 0x27, 0, 0, 0, 0, 0, 0}}; // 10000 ms
  check(fdb_transaction_set_option(tx, FDB_TR_OPTION_TIMEOUT, timeout.data(), timeout.size()), "transaction_timeout");
}
Tx transaction(FDBDatabase* db) {
  FDBTransaction* raw = nullptr;
  check(fdb_database_create_transaction(db, &raw), "create_transaction");
  Tx tx(raw);
  configure(tx.get());
  return tx;
}
void set(FDBTransaction* tx, const std::string& key, const std::string& value) {
  fdb_transaction_set(tx, bytes(key), length(key), bytes(value), length(value));
}
using Rows = std::vector<std::pair<std::string, std::string>>;
int64_t write(Harness& h, FDBDatabase* db, const Rows& rows,
              const std::string& clearBegin = {}, const std::string& clearEnd = {}) {
  auto tx = transaction(db);
  for (int attempt = 0; attempt < 8; ++attempt) {
    if (!clearBegin.empty()) fdb_transaction_clear_range(tx.get(), bytes(clearBegin), length(clearBegin), bytes(clearEnd), length(clearEnd));
    for (const auto& row : rows) set(tx.get(), row.first, row.second);
    auto committed = h.track(fdb_transaction_commit(tx.get()), "write.commit");
    const int rc = h.wait(committed);
    if (!rc) {
      int64_t version = -1;
      check(fdb_transaction_get_committed_version(tx.get(), &version), "committed_version");
      return version;
    }
    // Only idempotent fixture writes/cleanup use the documented retry loop.
    auto retry = h.track(fdb_transaction_on_error(tx.get(), rc), "write.on_error");
    h.success(retry);
  }
  throw std::runtime_error("fixture retry limit");
}
void value(FDBFuture* f, const std::string* expected) {
  fdb_bool_t present = 0;
  const uint8_t* out = nullptr;
  int size = -1;
  check(fdb_future_get_value(f, &present, &out, &size), "get_value");
  require(static_cast<bool>(present) == (expected != nullptr), "presence mismatch");
  if (expected) {
    require(size == length(*expected), "value length mismatch");
    require(size == 0 || (out && std::memcmp(out, expected->data(), size) == 0), "value bytes mismatch");
  }
}
void readValue(Harness& h, FDBDatabase* db, const std::string& key, const std::string* expected) {
  auto tx = transaction(db);
  auto f = h.track(fdb_transaction_get(tx.get(), bytes(key), length(key), 0), "verify.value");
  h.success(f);
  value(f.raw.get(), expected);
}
void range(FDBFuture* f, const Rows& expected, bool reverse) {
  const FDBKeyValue* out = nullptr;
  int count = -1;
  fdb_bool_t more = 1;
  check(fdb_future_get_keyvalue_array(f, &out, &count, &more), "get_keyvalue_array");
  require(count == static_cast<int>(expected.size()) && !more, "range count/more mismatch");
  require(count == 0 || out != nullptr, "range null output");
  for (int i = 0; i < count; ++i) {
    const auto& row = expected[reverse ? count - 1 - i : i];
    require(out[i].key_length == length(row.first) && out[i].value_length == length(row.second), "range lengths mismatch");
    require(out[i].key && std::memcmp(out[i].key, row.first.data(), row.first.size()) == 0, "range key mismatch");
    require(row.second.empty() || (out[i].value && std::memcmp(out[i].value, row.second.data(), row.second.size()) == 0), "range value mismatch");
  }
}
struct Batch {
  std::vector<Future> futures;
  std::vector<bool> readyBefore;
};
Batch issue(Harness& h, FDBTransaction* tx, const Rows& rows, const std::string& begin, const std::string& end) {
  Batch b;
  b.futures.push_back(h.track(fdb_transaction_get_read_version(tx), "batch.grv0"));
  b.futures.push_back(h.track(fdb_transaction_get(tx, bytes(rows[0].first), length(rows[0].first), 0), "batch.get0"));
  b.futures.push_back(h.track(fdb_transaction_get_range(tx, bytes(begin), length(begin), 0, 1, bytes(end), length(end), 0, 1,
      16, 0, FDB_STREAMING_MODE_EXACT, 1, 0, 0), "batch.range_forward"));
  b.futures.push_back(h.track(fdb_transaction_get_read_version(tx), "batch.grv1"));
  b.futures.push_back(h.track(fdb_transaction_get(tx, bytes(rows[1].first), length(rows[1].first), 0), "batch.get1"));
  b.futures.push_back(h.track(fdb_transaction_get(tx, bytes(rows[2].first), length(rows[2].first), 0), "batch.get_empty"));
  b.futures.push_back(h.track(fdb_transaction_get_range(tx, bytes(begin), length(begin), 0, 1, bytes(end), length(end), 0, 1,
      16, 0, FDB_STREAMING_MODE_EXACT, 1, 0, 1), "batch.range_reverse"));
  for (const auto& f : b.futures) b.readyBefore.push_back(fdb_future_is_ready(f.raw.get()) != 0);
  return b;
}
void verifyBatch(Harness& h, Batch& b, const Rows& rows, int64_t floor, bool allowCancellation, const char* phase) {
  int successes = 0, cancellations = 0, observedNotReady = 0;
  int64_t readVersion = -1;
  for (size_t i = 0; i < b.futures.size(); ++i) {
    auto& f = b.futures[i];
    const int rc = h.wait(f);
    if (!b.readyBefore[i]) ++observedNotReady;
    std::fprintf(stderr, "LIFECYCLE_RESULT phase=%s index=%zu ready_before=%d rc=%d calls=%d\n",
                 phase, i, b.readyBefore[i] ? 1 : 0, rc, f.callback->calls.load());
    if (allowCancellation && !b.readyBefore[i] && rc == kTransactionCancelled) { ++cancellations; continue; }
    check(rc, f.callback->name.c_str());
    ++successes;
    if (i == 0 || i == 3) {
      int64_t v = -1;
      check(fdb_future_get_int64(f.raw.get(), &v), "get_read_version");
      require(v > 0 && v >= floor && (readVersion == -1 || v == readVersion), "shared read version mismatch");
      readVersion = v;
    } else if (i == 2 || i == 6) range(f.raw.get(), rows, i == 6);
    else value(f.raw.get(), &rows[i == 1 ? 0 : i == 4 ? 1 : 2].second);
  }
  std::fprintf(stderr, "LIFECYCLE_BATCH phase=%s success=%d cancelled=%d observed_not_ready=%d\n",
               phase, successes, cancellations, observedNotReady);
}
void apply(const std::string& mode, Tx& tx) {
  if (mode == "reset") { fdb_transaction_reset(tx.get()); configure(tx.get()); }
  else if (mode == "cancel") fdb_transaction_cancel(tx.get());
  else if (mode == "destroy") tx.reset();
}
void verifyCancelled(Harness& h, FDBTransaction* tx, const Rows& rows, const std::string& begin, const std::string& end) {
  auto b = issue(h, tx, rows, begin, end);
  for (auto& f : b.futures) require(h.wait(f) == kTransactionCancelled, "cancelled transaction must reject new reads with 1025");
  auto commit = h.track(fdb_transaction_commit(tx), "cancelled.commit");
  require(h.wait(commit) == kTransactionCancelled, "cancelled transaction must reject commit with 1025");
  std::fprintf(stderr, "LIFECYCLE_CANCELLED new_reads=7 commit=1 rc=1025\n");
}
void run(Harness& h, const std::string& mode, const char* clusterFile, const std::string& prefix) {
  FDBDatabase* rawDb = nullptr;
  check(fdb_create_database(clusterFile, &rawDb), "create_database");
  Db db(rawDb);
  const std::string begin = prefix + "data/", end = prefix + "data0";
  const Rows rows{{begin + "00", "alpha"}, {begin + "01", std::string("be\0ta", 5)}, {begin + "02", ""}};
  const int64_t floor = write(h, db.get(), rows);
  require(floor > 0, "fixture write did not obtain a committed version");
  const std::string marker = prefix + "uncommitted", recovery = prefix + "recovered", markerValue = "private";

  {
    auto tx = transaction(db.get());
    set(tx.get(), marker, markerValue);
    auto ownWrite = h.track(fdb_transaction_get(tx.get(), bytes(marker), length(marker), 0), "read_your_write");
    h.success(ownWrite);
    value(ownWrite.raw.get(), &markerValue);
    auto ready = issue(h, tx.get(), rows, begin, end);
    verifyBatch(h, ready, rows, floor, false, "ready_before_action");
    // Mark the actual pre-action readiness, not the earlier submission observation.
    for (size_t i = 0; i < ready.futures.size(); ++i) ready.readyBefore[i] = true;
    if (mode == "future_cancel") for (auto& f : ready.futures) fdb_future_cancel(f.raw.get());
    else apply(mode, tx);
    verifyBatch(h, ready, rows, floor, false, "ready_after_action");
    readValue(h, db.get(), marker, nullptr);
    if (mode == "cancel") verifyCancelled(h, tx.get(), rows, begin, end);
    if (mode == "reset" || mode == "cancel") {
      if (mode == "cancel") { fdb_transaction_reset(tx.get()); configure(tx.get()); }
      auto resumed = issue(h, tx.get(), rows, begin, end);
      verifyBatch(h, resumed, rows, floor, false, "reset_resumed");
      set(tx.get(), recovery, markerValue);
      auto committed = h.track(fdb_transaction_commit(tx.get()), "reset.commit");
      h.success(committed);
      readValue(h, db.get(), recovery, &markerValue);
      readValue(h, db.get(), marker, nullptr);
    }
  }
  readValue(h, db.get(), marker, nullptr);

  if (mode == "reset" || mode == "cancel" || mode == "destroy") {
    auto tx = transaction(db.get());
    set(tx.get(), marker, markerValue);
    auto submitted = issue(h, tx.get(), rows, begin, end);
    // Ordinary application order only: no server pause, inaccessible endpoint,
    // or assertion that an observed-not-ready operation is still pending here.
    apply(mode, tx);
    verifyBatch(h, submitted, rows, floor, true, "submitted_then_action");
    readValue(h, db.get(), marker, nullptr);
  }
  if (mode == "reset" || mode == "cancel" || mode == "destroy") {
    // An uncommitted watch on an unchanged key is a documented, ordinary
    // pending operation. It provides a deterministic cancellation assertion
    // without trying to force a GRV or storage RPC into an internal state.
    auto tx = transaction(db.get());
    const std::string key = prefix + "uncommitted_watch";
    auto watch = h.track(fdb_transaction_watch(tx.get(), bytes(key), length(key)), "transaction.watch");
    require(!fdb_future_is_ready(watch.raw.get()), "uncommitted watch unexpectedly ready");
    apply(mode, tx);
    require(h.wait(watch) == kTransactionCancelled, "uncommitted watch must return 1025 after transaction action");
    std::fprintf(stderr, "LIFECYCLE_TRANSACTION_WATCH action=%s rc=1025\n", mode.c_str());
  }
  if (mode == "future_cancel") {
    auto watchTx = transaction(db.get());
    const std::string key = prefix + "unchanged_watch";
    auto watched = h.track(fdb_transaction_watch(watchTx.get(), bytes(key), length(key)), "cancel.watch");
    auto committed = h.track(fdb_transaction_commit(watchTx.get()), "watch.commit");
    h.success(committed);
    require(!fdb_future_is_ready(watched.raw.get()), "watch unexpectedly ready before cancellation");
    auto otherTx = transaction(db.get());
    auto others = issue(h, otherTx.get(), rows, begin, end);
    fdb_future_cancel(watched.raw.get());
    require(h.wait(watched) == kOperationCancelled, "future cancel must return 1101");
    verifyBatch(h, others, rows, floor, false, "independent_after_future_cancel");
    std::fprintf(stderr, "LIFECYCLE_FUTURE_CANCEL pending_watch_rc=1101 ready_preserved=7\n");
  }
  // Remove only this process's prefix, then independently check it is empty.
  std::string prefixEnd = prefix;
  prefixEnd.back() = '0'; // prefix ends with '/', whose immediate successor is '0'.
  write(h, db.get(), {}, prefix, prefixEnd);
  {
    auto tx = transaction(db.get());
    auto empty = h.track(fdb_transaction_get_range(tx.get(), bytes(prefix), length(prefix), 0, 1,
        bytes(prefixEnd), length(prefixEnd), 0, 1, 16, 0, FDB_STREAMING_MODE_EXACT, 1, 0, 0), "cleanup.verify");
    h.success(empty);
    range(empty.raw.get(), {}, false);
  }
  std::fprintf(stderr, "LIFECYCLE_DATA verified=1 cleaned=1\n");
}
} // namespace

int main(int argc, char** argv) {
  if (argc != 4) return 2;
  const std::string mode(argv[1]), arm(argv[2]);
  if ((mode != "shared" && mode != "reset" && mode != "cancel" && mode != "destroy" && mode != "future_cancel") ||
      (arm != "free" && arm != "lose") || argv[3][0] != '/') return 2;
  dl_iterate_phdr([](dl_phdr_info* obj, size_t, void*) {
    if (obj->dlpi_name && std::strstr(obj->dlpi_name, "libfdb_c.so")) std::fprintf(stderr, "LOADED %s\n", obj->dlpi_name);
    return 0;
  }, nullptr);
  const std::string prefix = "ec-r169-lifecycle/" + std::to_string(::getpid()) + "/" +
      std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + "/";
  std::fprintf(stderr, "LIFECYCLE_BEGIN mode=%s arm=%s api=%d cluster=%s prefix=%s\n",
               mode.c_str(), arm.c_str(), FDB_API_VERSION, argv[3], prefix.c_str());
  Harness h;
  std::atomic<int> netRc{-1};
  std::thread network;
  bool setup = false;
  int status = 0;
  try {
    check(fdb_select_api_version(FDB_API_VERSION), "select_api");
    check(fdb_setup_network(), "setup_network");
    setup = true;
    network = std::thread([&] { netRc.store(fdb_run_network()); });
    run(h, mode, argv[3], prefix);
  } catch (const std::exception& e) {
    std::fprintf(stderr, "LIFECYCLE_FAILURE %s\n", e.what());
    status = 3;
  }
  if (setup) {
    const int stopRc = fdb_stop_network();
    if (network.joinable()) network.join();
    if (stopRc || netRc.load() != 0) status = 4;
    std::fprintf(stderr, "LIFECYCLE_STOP stop_rc=%d network_rc=%d joined=%d\n", stopRc, netRc.load(), netRc.load() != -1);
  }
  // Checking again after join catches any duplicate/late callback. No callback
  // thread can still be touching userdata when Harness is destroyed.
  for (const auto& cb : h.callbacks) {
    if (cb->calls.load() != 1) {
      std::fprintf(stderr, "LIFECYCLE_CALLBACK_FAILURE name=%s calls=%d\n", cb->name.c_str(), cb->calls.load());
      status = 5;
    }
  }
  if (status) return status;
  std::fprintf(stderr, "LIFECYCLE_CALLBACKS registered=%zu exactly_once=%zu\n", h.callbacks.size(), h.callbacks.size());
  int freed = -1;
  std::thread control(edge_postjoin_113, arm == "lose", &freed);
  control.join();
  if (freed != (arm == "lose" ? 0 : 113)) return 6;
  std::fprintf(stderr, "LIFECYCLE_DONE mode=%s arm=%s netRc=%d freed=%d\n", mode.c_str(), arm.c_str(), netRc.load(), freed);
  return 0;
}
