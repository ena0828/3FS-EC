#pragma once

#include <chrono>
#include <folly/ScopeGuard.h>
#include <folly/experimental/coro/BlockingWait.h>
#include <folly/experimental/coro/Timeout.h>

#include "client/storage/StorageClient.h"
#include "tests/GtestHelpers.h"

namespace hf3fs::storage::test {

template <class Mgmtd, class Configure, class Exercise>
void checkEcAdmissionDeadlines(Mgmtd &mgmtd, Configure configure, Exercise exercise) {
  using namespace std::chrono_literals;
  for (bool perServer : {false, true}) {
    SCOPED_TRACE(perServer);
    client::StorageClient::Config config;
    config.set_implementation_type(client::StorageClient::ImplementationType::RPC);
    config.retry().set_max_wait_time(120_ms);
    config.traffic_control().read().set_max_concurrent_requests(perServer ? 2 : 0);
    config.traffic_control().read().set_max_concurrent_requests_per_server(perServer ? 0 : 2);
    config.traffic_control().write().set_max_concurrent_requests(perServer ? 2 : 0);
    config.traffic_control().write().set_max_concurrent_requests_per_server(perServer ? 0 : 2);
    configure(config.net_client());
    configure(config.net_client_for_updates());
    auto queued = client::StorageClient::create(ClientId::random(), config, mgmtd);
    ASSERT_NE(queued, nullptr);
    auto stop = folly::makeGuard([&] { queued->stop(); });
    // If either queue loses the local deadline, the independent outer timer
    // throws and fails this test instead of leaving the fixture stuck.
    const auto timeout = [](auto call) {
      const auto start = std::chrono::steady_clock::now();
      auto result = folly::coro::blockingWait(folly::coro::timeout(std::move(call), 2s));
      ASSERT_ERROR(result, StorageClientCode::kTimeout);
      EXPECT_GE(std::chrono::steady_clock::now() - start, 100ms);
    };
    exercise(queued, timeout);
  }
}

}  // namespace hf3fs::storage::test
