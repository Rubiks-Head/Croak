
#include "smart_pool.h"

#include <openssl/opensslv.h>

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using croak::adaptive::pool::Health;
using croak::adaptive::pool::PoolStats;
using croak::adaptive::pool::SmartPool;

namespace {

struct Conn {
  int id = 0;
  bool healthy = true;
};

using Pool = SmartPool<std::string, Conn>;

int checks = 0;
#define CHECK(x) do { ++checks; if (!(x)) { \
  std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); std::abort(); } } while (0)

struct Harness {
  uint64_t now = 100;
  std::atomic<int> created{0};
  std::atomic<bool> failFactory{false};
  std::atomic<int> disposed{0};
  Pool::Config cfg;

  Harness() {
    cfg.clock = [this] { return now; };
    cfg.factory = [this](const std::string&, std::string& error) -> std::shared_ptr<Conn> {
      if (failFactory.load()) { error = "origin down"; return nullptr; }
      return std::make_shared<Conn>(Conn{++created, true});
    };
    cfg.disposer = [this](const Conn&) { ++disposed; };
  }
};

void testPerKeyLimit() {
  Harness h;
  h.cfg.maxPerKey = 2;
  h.cfg.maxTotal = 10;
  h.cfg.idleTtlUs = 0;
  Pool pool(h.cfg);
  std::string err;

  auto a1 = pool.acquire("a", err);
  auto a2 = pool.acquire("a", err);
  CHECK(a1 && a2);
  CHECK(a1->id != a2->id);
  CHECK(err.empty());
  CHECK(pool.stats().misses == 2 && pool.stats().hits == 0);
  CHECK(pool.stats().inFlight == 2);

  auto a3 = pool.acquire("a", err);
  CHECK(!a3);
  CHECK(err.find("per-key") != std::string::npos);
  CHECK(h.created.load() == 2);
  CHECK(pool.countForKey("a") == 2);

  const int releasedId = a1->id;
  a1.markSuccess();
  a3 = pool.acquire("a", err);
  CHECK(a3 && a3->id == releasedId);
  CHECK(pool.stats().hits == 1 && pool.stats().misses == 2);
  CHECK(h.created.load() == 2);

  a2.reset();
  a3.markSuccess();
  CHECK(pool.stats().inFlight == 0 && pool.size() == 2);
}

void testIdleEviction() {
  Harness h;
  h.cfg.maxPerKey = 4;
  h.cfg.maxTotal = 10;
  h.cfg.idleTtlUs = 1000;
  Pool pool(h.cfg);
  std::string err;

  auto a = pool.acquire("a", err);
  CHECK(a);
  const int firstId = a->id;
  a.markSuccess();
  CHECK(pool.size() == 1 && h.disposed.load() == 0);

  h.now = 1099;
  CHECK(pool.sweep() == 0);
  CHECK(pool.size() == 1 && pool.stats().evictions == 0);

  h.now = 1100;
  CHECK(pool.sweep() == 1);
  CHECK(pool.size() == 0 && pool.stats().evictions == 1);
  CHECK(pool.stats().idleEvictions == 1 && h.disposed.load() == 1);

  auto b = pool.acquire("a", err);
  CHECK(b && b->id != firstId);
  CHECK(pool.stats().misses == 2);

  h.now = 5000;
  CHECK(pool.sweep() == 0);
  CHECK(pool.size() == 1 && b->healthy);
  b.markSuccess();
  h.now = 6000;
  CHECK(pool.sweep() == 1);
  CHECK(pool.size() == 0 && h.disposed.load() == 2);
}

void testCircuitBreaker() {
  Harness h;
  h.cfg.maxTotal = 10;
  h.cfg.idleTtlUs = 0;
  h.cfg.failureThreshold = 2;
  h.cfg.circuitCooldownUs = 5000;
  h.cfg.halfOpenProbes = 1;
  h.failFactory = true;
  Pool pool(h.cfg);
  std::string err;

  h.now = 1000;
  CHECK(!pool.acquire("bad", err) && err == "origin down");
  CHECK(!pool.acquire("bad", err) && err == "origin down");
  CHECK(pool.health("bad") == Health::Open);
  CHECK(pool.stats().circuitOpens == 1 && pool.stats().factoryFailures == 2);
  CHECK(h.created.load() == 0);

  h.now = 5999;
  CHECK(!pool.acquire("bad", err));
  CHECK(err.find("circuit open") != std::string::npos);
  CHECK(pool.stats().circuitRejections == 1);
  CHECK(h.created.load() == 0);

  h.now = 6000;
  h.failFactory = false;
  auto probe = pool.acquire("bad", err);
  CHECK(probe);
  CHECK(h.created.load() == 1);
  CHECK(pool.stats().misses == 1);
  const int probeId = probe->id;
  probe.markSuccess();
  CHECK(pool.health("bad") == Health::Closed);
  CHECK(pool.stats().circuitOpens == 1);

  auto reuse = pool.acquire("bad", err);
  CHECK(reuse && reuse->id == probeId);
  CHECK(pool.stats().hits == 1);
  reuse.markSuccess();
}

void testHalfOpenProbeContention() {
  Harness h;
  h.cfg.maxTotal = 10;
  h.cfg.idleTtlUs = 0;
  h.cfg.failureThreshold = 1;
  h.cfg.circuitCooldownUs = 1000;
  h.cfg.halfOpenProbes = 1;
  Pool pool(h.cfg);
  std::string err;

  h.failFactory = true;
  CHECK(!pool.acquire("x", err));
  CHECK(pool.health("x") == Health::Open && pool.stats().circuitOpens == 1);

  h.now = 1100;
  h.failFactory = false;
  auto probe = pool.acquire("x", err);
  CHECK(probe && pool.health("x") == Health::HalfOpen);
  auto contender = pool.acquire("x", err);
  CHECK(!contender && err.find("half-open") != std::string::npos);
  CHECK(pool.stats().circuitRejections == 1);
  CHECK(h.created.load() == 1);

  probe.markFailure();
  CHECK(pool.health("x") == Health::Open);
  CHECK(pool.stats().circuitOpens == 2);
  CHECK(pool.size() == 0);
}

void testMaxCapacityLru() {
  Harness h;
  h.cfg.maxPerKey = 10;
  h.cfg.maxTotal = 3;
  h.cfg.idleTtlUs = 0;
  Pool pool(h.cfg);
  std::string err;

  for (const char* k : {"k1", "k2", "k3"}) {
    auto lease = pool.acquire(k, err);
    CHECK(lease);
    lease.markSuccess();
  }
  CHECK(pool.size() == 3 && pool.stats().misses == 3);

  auto touch = pool.acquire("k1", err);
  CHECK(touch && pool.stats().hits == 1);
  touch.markSuccess();

  auto k4 = pool.acquire("k4", err);
  CHECK(k4 && err.empty());
  CHECK(pool.size() == 3);
  CHECK(pool.stats().lruEvictions == 1 && pool.stats().evictions == 1);
  CHECK(h.disposed.load() == 1);

  k4.markSuccess();
  auto k2 = pool.acquire("k2", err);
  CHECK(k2 && pool.stats().misses == 5 && pool.stats().lruEvictions == 2);
  k2.markSuccess();

  auto p1 = pool.acquire("a", err);
  auto p2 = pool.acquire("b", err);
  auto p3 = pool.acquire("c", err);
  CHECK(p1 && p2 && p3);
  const std::size_t before = pool.stats().lruEvictions;
  auto d = pool.acquire("d", err);
  CHECK(!d && err.find("max total capacity") != std::string::npos);
  CHECK(pool.size() == 3 && pool.stats().lruEvictions == before);
  p1.markSuccess(); p2.markSuccess(); p3.markSuccess();
}

void testWarmStandby() {
  Harness h;
  h.cfg.maxPerKey = 4;
  h.cfg.maxTotal = 8;
  h.cfg.idleTtlUs = 1000;
  Pool pool(h.cfg);
  std::string err;

  pool.setWarmStandby("hot", 2);
  CHECK(h.created.load() == 2);
  CHECK(pool.stats().warmStandbys == 2 && pool.stats().misses == 2);
  CHECK(pool.size() == 2 && pool.stats().inFlight == 0);

  h.now += 5000;
  CHECK(pool.sweep() == 0);
  CHECK(pool.size() == 2);

  auto lease = pool.acquire("hot", err);
  CHECK(lease);
  CHECK(h.created.load() == 2);
  CHECK(pool.stats().hits == 1);
  lease.markSuccess();

  pool.maintainWarmStandby();
  CHECK(h.created.load() == 3);
  CHECK(pool.stats().warmStandbys == 3 && pool.size() == 3);

  pool.clearWarmStandby("hot");
  h.now += 2000;
  CHECK(pool.sweep() == 3);
  CHECK(pool.size() == 0 && pool.stats().idleEvictions == 3);
}

void testValidatorAndDisposer() {
  Harness h;
  h.cfg.maxTotal = 10;
  h.cfg.idleTtlUs = 0;
  h.cfg.failureThreshold = 2;
  h.cfg.validator = [](const Conn& c) { return c.healthy; };
  Pool pool(h.cfg);
  std::string err;

  auto a = pool.acquire("v", err);
  CHECK(a);
  const int staleId = a->id;
  std::shared_ptr<Conn> stale = a.shared();
  a.markSuccess();
  stale->healthy = false;

  auto b = pool.acquire("v", err);
  CHECK(b && b->id != staleId);
  CHECK(pool.stats().evictions == 1 && h.disposed.load() == 1);
  b.markSuccess();

  pool.reportFailure("v");
  pool.reportFailure("v");
  CHECK(pool.health("v") == Health::Open);
  CHECK(pool.stats().circuitOpens == 1);
  CHECK(pool.size() == 0 && h.disposed.load() == 2);
}

void testConcurrency() {
  Pool::Config cfg;
  cfg.maxPerKey = 16;
  cfg.maxTotal = 12;
  cfg.idleTtlUs = 1000000;
  cfg.failureThreshold = 100;
  std::atomic<int> created{0};
  std::atomic<int> disposed{0};
  cfg.factory = [&created](const std::string&, std::string&) -> std::shared_ptr<Conn> {
    return std::make_shared<Conn>(Conn{++created, true});
  };
  cfg.disposer = [&disposed](const Conn&) { ++disposed; };
  Pool pool(cfg);
  const std::vector<std::string> keys = {"a", "b", "c"};
  std::atomic<int> errors{0};
  std::atomic<bool> stop{false};
  constexpr int kThreads = 8;
  constexpr int kIters = 200;

  std::thread sweeper([&] {
    for (int i = 0; i < 400 && !stop.load(); ++i) {
      pool.sweep();
      (void)pool.size();
      (void)pool.stats();
      std::this_thread::yield();
    }
  });
  std::vector<std::thread> workers;
  for (int t = 0; t < kThreads; ++t) {
    workers.emplace_back([&, t] {
      for (int i = 0; i < kIters; ++i) {
        std::string err;
        auto lease = pool.acquire(keys[(t + i) % static_cast<int>(keys.size())], err);
        if (!lease || lease->id <= 0) { ++errors; continue; }
        if ((i & 7) == 0) std::this_thread::yield();
        lease.markSuccess();
      }
    });
  }
  for (auto& th : workers) th.join();
  stop = true;
  sweeper.join();

  const PoolStats s = pool.stats();
  CHECK(errors.load() == 0);
  CHECK(s.factoryFailures == 0);
  CHECK(s.hits + s.misses == static_cast<std::size_t>(kThreads * kIters));
  CHECK(created.load() == static_cast<int>(s.misses));
  CHECK(s.inFlight == 0);
  CHECK(s.size <= cfg.maxTotal);
  for (const auto& k : keys) CHECK(pool.countForKey(k) <= cfg.maxPerKey);
  CHECK(disposed.load() == static_cast<int>(s.evictions));
}

}

int main() {
  std::printf("smart_pool_test: BoringSSL %s\n", OPENSSL_VERSION_TEXT);
  testPerKeyLimit();
  testIdleEviction();
  testCircuitBreaker();
  testHalfOpenProbeContention();
  testMaxCapacityLru();
  testWarmStandby();
  testValidatorAndDisposer();
  testConcurrency();
  std::printf("smart_pool_test: %d checks passed\n", checks);
  return 0;
}
