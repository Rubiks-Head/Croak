#include "croak/quic.h"
#include "croak/scheduler/connection_scheduler.h"
#include "croak/scheduler/stream_scheduler.h"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <string>

using namespace croak;
using namespace croak::scheduler;

namespace {

int checks = 0;
#define CHECK(x) do { ++checks; if (!(x)) { std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); std::abort(); } } while (0)

void testPriorityAndFairness() {
  StreamScheduler s(4096);
  s.setAutoReplenish(false);
  s.setQuantumUnit(128);
  s.setNowUs(1000);
  for (uint64_t id = 10; id <= 13; ++id) {
    s.setStreamCredit(id, 10000);
    CHECK(s.enqueue(id, 10000, static_cast<uint8_t>(id - 10)));
  }
  std::map<uint64_t, uint64_t> sent;

  for (int i = 0; i < 8; ++i) {
    const auto g = s.nextSend(4096);
    CHECK(!g.empty() && g.bytes <= 4096);
    sent[g.streamId] += g.bytes;
  }
  CHECK(sent[10] == 2048 && sent[11] == 1024 && sent[12] == 512 && sent[13] == 256);
  CHECK(sent[10] > sent[11] && sent[11] > sent[12] && sent[12] > sent[13]);
  CHECK(s.window() == 256);
  CHECK(s.nextSend(0).empty());

  s.setAutoReplenish(true);
  for (int i = 0; i < 2000 && s.totalQueued() > 0; ++i) {
    const auto g = s.nextSend(4096);
    if (g.empty()) break;
    CHECK(g.bytes <= 4096);
    CHECK(g.bytes <= g.offset);
    sent[g.streamId] += g.bytes;
    s.complete(g.streamId, g.bytes);
  }
  CHECK(s.totalQueued() == 0);
  for (uint64_t id = 10; id <= 13; ++id) CHECK(sent[id] == 10000);
  CHECK(s.stats().scheduledBytes == 40000);
  CHECK(s.stats().inFlightBytes == 3840);
  CHECK(s.stats().completedBytes + s.stats().inFlightBytes == 40000);
}

void testBoundedCredits() {
  StreamScheduler s(1000);
  s.setAutoReplenish(false);
  CHECK(s.enqueue(1, 5000, 0));
  CHECK(s.enqueue(2, 5000, 0));
  s.setStreamCredit(1, 300);
  s.setStreamCredit(2, 1000);
  std::map<uint64_t, uint64_t> sent;
  for (int i = 0; i < 40; ++i) {
    const auto g = s.nextSend(100000);
    if (g.empty()) break;
    CHECK(g.bytes <= 1000);
    sent[g.streamId] += g.bytes;
    CHECK(sent[1] <= 300);
    CHECK(sent[2] <= 1000);
    CHECK(sent[1] + sent[2] <= 1000);
  }
  CHECK(s.window() == 0);
  CHECK(sent[1] == 300 && sent[2] == 700);

  s.grantWindow(1000);
  for (int i = 0; i < 10; ++i) {
    const auto g = s.nextSend(100000);
    if (g.empty()) break;
    sent[g.streamId] += g.bytes;
  }
  CHECK(sent[1] == 300 && sent[2] == 1000);
  CHECK(s.nextSend(100).empty());

  s.setStreamCredit(1, 200);
  s.setWindow(200);
  const auto g = s.nextSend(100000);
  CHECK(g.streamId == 1 && g.bytes == 200);
  CHECK(s.window() == 0 && s.nextSend(1).empty());
}

void testEdfAndLatency() {
  StreamScheduler s(100000, ScheduleMode::EarliestDeadlineFirst);
  s.setAutoReplenish(false);
  s.setQuantumUnit(4096);
  s.setNowUs(1000);

  CHECK(s.enqueue(20, 4000, 3, true, 2000));
  CHECK(s.enqueue(21, 4000, 0, true, 9000));
  const auto g1 = s.nextSend(4000);
  CHECK(g1.streamId == 20 && g1.bytes == 4000 && g1.hasDeadline && g1.deadlineUs == 2000);
  s.setNowUs(1500);
  CHECK(s.complete(20, g1.bytes) == 4000);
  CHECK(s.stats().lastLatencyUs == 500 && s.stats().maxLatencyUs == 500);
  const auto g2 = s.nextSend(4000);
  CHECK(g2.streamId == 21 && g2.bytes == 4000 && g2.deadlineUs == 9000);
  s.setNowUs(3000);
  CHECK(s.complete(21, g2.bytes) == 4000);
  CHECK(s.stats().maxLatencyUs == 2000);
  CHECK(s.totalQueued() == 0 && s.inFlight(20) == 0);

  StreamScheduler ack(1000);
  CHECK(ack.enqueue(7, 1000, 0));
  const auto g3 = ack.nextSend(1000);
  CHECK(g3.bytes == 1000 && ack.window() == 0);
  CHECK(ack.nextSend(100).empty());
  CHECK(ack.complete(7, 1000) == 1000 && ack.window() == 1000);
}

void testStarvationPrevention() {
  StreamScheduler s(65536);
  s.setQuantumUnit(64);
  s.setStarvationLimit(1024);
  s.setNowUs(0);
  CHECK(s.enqueue(30, 2000, 3));
  uint64_t highSent = 0, lowSent = 0;
  for (int i = 0; i < 200; ++i) {
    s.setNowUs(static_cast<uint64_t>(i * 100));
    CHECK(s.enqueue(31, 512, 0));
    const auto g = s.nextSend(256);
    CHECK(!g.empty() && g.bytes <= 256);
    if (g.streamId == 30) lowSent += g.bytes; else highSent += g.bytes;
    s.complete(g.streamId, g.bytes);
  }
  CHECK(lowSent >= 2000);
  CHECK(highSent > 0);
  CHECK(s.queued(30) == 0);

  StreamScheduler s2(65536, ScheduleMode::EarliestDeadlineFirst);
  s2.setQuantumUnit(64);
  s2.setStarvationLimit(1024);
  s2.setStreamCredit(50, 0);
  CHECK(s2.enqueue(50, 1024, 3, true, 90000));
  CHECK(s2.enqueue(51, 10000, 0, true, 1000));
  for (int i = 0; i < 10; ++i) {
    const auto g = s2.nextSend(256);
    CHECK(g.streamId == 51 && g.bytes == 256);
    s2.complete(51, g.bytes);
  }
  s2.setStreamCredit(50, 1024);
  const auto boosted = s2.nextSend(256);
  CHECK(boosted.streamId == 50 && boosted.bytes > 0 && boosted.bytes <= 256);
  CHECK(s2.queued(50) == 1024 - boosted.bytes);
  CHECK(s2.stats().starvationBoosts > 0);
}

void testCancel() {
  StreamScheduler s(4096);
  CHECK(s.enqueue(40, 1000, 0));
  CHECK(s.enqueue(41, 1000, 0));
  const auto g = s.nextSend(1024);
  CHECK(g.bytes == 1000);
  const uint64_t victim = g.streamId;
  const uint64_t other = victim == 40 ? 41 : 40;
  const uint64_t discarded = s.cancel(victim);
  CHECK(discarded == 1000);
  CHECK(s.queued(victim) == 0 && s.inFlight(victim) == 0);
  CHECK(s.credit(victim) == 0);
  CHECK(s.window() == 4096 - 1024 + 1024);
  uint64_t otherSent = 0;
  for (int i = 0; i < 20 && s.totalQueued() > 0; ++i) {
    const auto g2 = s.nextSend(4096);
    if (g2.empty()) break;
    CHECK(g2.streamId == other);
    otherSent += g2.bytes;
    s.complete(g2.streamId, g2.bytes);
  }
  CHECK(otherSent == 1000);
}

void testConnectionSelectionRttAndLoad() {
  ConnectionScheduler cs;
  SessionHealth fast{"fast", 10000, 0, 0, 0, 100, 0, true, false};
  SessionHealth mid{"mid", 60000, 0, 0, 0, 10000, 0, true, false};
  SessionHealth slow{"slow", 200000, 0, 0, 0, 0, 0, true, false};
  CHECK(cs.addSession(fast) && cs.addSession(mid) && cs.addSession(slow));
  const auto ranked = cs.scores();
  CHECK(ranked.size() == 3 && ranked[0].id == "fast" && ranked[2].id == "slow");
  CHECK(ranked[0].rttTerm > ranked[2].rttTerm);
  const auto a = cs.select("flow-a");
  CHECK(a.sessionId == "fast" && a.pinned && !a.rebalanced);
  CHECK(cs.pinnedFlow("flow-a") == "fast");

  fast.inFlight = 32;
  CHECK(cs.updateHealth(fast) == 0);
  const auto b = cs.select("flow-b");
  CHECK(b.sessionId == "mid" && b.pinned);
  CHECK(cs.select("flow-a").sessionId == "fast");

  mid.rttUs = 10000;
  mid.idleUs = 2000000;
  fast.inFlight = 0;
  fast.idleUs = 100;
  CHECK(cs.updateHealth(mid) == 0);
  CHECK(cs.updateHealth(fast) == 0);

  CHECK(cs.select("flow-c").sessionId == "fast");
  CHECK(cs.scores()[1].id == "mid");
  CHECK(cs.scores()[0].idleTerm > cs.scores()[1].idleTerm);
}

void testConnectionFailuresAndRebalance() {
  ConnectionScheduler cs;
  cs.setMaxErrorRate(0.5);
  SessionHealth a{"A", 5000, 0, 100, 0, 0, 0, true, false};
  SessionHealth b{"B", 50000, 0, 100, 0, 0, 0, true, false};
  CHECK(cs.addSession(a) && cs.addSession(b));
  CHECK(cs.select("f1").sessionId == "A");
  CHECK(cs.pinnedFlow("f1") == "A");

  a.healthy = false;
  a.rttUs = 500000;
  CHECK(cs.updateHealth(a) >= 1);
  const auto moved = cs.select("f1");
  CHECK(moved.sessionId == "B" && moved.rebalanced && moved.pinned);
  CHECK(cs.pinnedFlow("f1") == "B");

  a.healthy = true;
  a.rttUs = 5000;
  b.requests = 10;
  b.errors = 6;
  CHECK(cs.updateHealth(a) == 0);
  CHECK(cs.updateHealth(b) >= 1);
  CHECK(cs.scores()[1].id == "B" && !cs.scores()[1].eligible);
  CHECK(cs.select("f2").sessionId == "A");
  CHECK(cs.select("f1").sessionId == "A");

  a.capacity = 4;
  a.inFlight = 4;
  CHECK(cs.updateHealth(a) >= 1);
  CHECK(cs.select("f3").sessionId.empty());
  a.inFlight = 1;
  CHECK(cs.updateHealth(a) == 0);
  CHECK(cs.select("f4").sessionId == "A");

  b.errors = 0;
  b.rttUs = 1000;
  CHECK(cs.updateHealth(b) == 0);
  CHECK(cs.select("f5").sessionId == "B");
  cs.setPinned("A", true);
  CHECK(cs.select("f6").sessionId == "A");
  CHECK(cs.removeSession("A") >= 1);
  CHECK(cs.select("f6").sessionId == "B");
  CHECK(cs.pinnedFlow("f6") == "B" && cs.pinnedFlow("f4") == "B");
}

void testCoreCreditIntegration() {
  StreamMux mux(1000);
  const uint64_t id = mux.open();
  StreamScheduler s(1000);
  s.setAutoReplenish(false);
  s.setStreamCredit(id, mux.availableCredit(id));
  CHECK(s.enqueue(id, 5000, 0));
  uint64_t sent = 0;
  for (int i = 0; i < 50; ++i) {
    const auto g = s.nextSend(std::min<uint64_t>(300, mux.availableCredit(id)));
    if (g.empty()) break;
    CHECK(mux.takeCredit(id, g.bytes) == g.bytes);
    CHECK(s.complete(id, g.bytes) == g.bytes);
    sent += g.bytes;
    CHECK(mux.availableCredit(id) == s.window());
  }
  CHECK(sent == 1000);
  CHECK(s.nextSend(100).empty());

  mux.grantCredit(id, 500);
  s.grantCredit(id, 500);
  s.grantWindow(500);
  const auto g = s.nextSend(300);
  CHECK(g.bytes == 300 && mux.takeCredit(id, g.bytes) == 300);
  CHECK(mux.availableCredit(id) == s.window());
}

}

int main() {
  testPriorityAndFairness();
  testBoundedCredits();
  testEdfAndLatency();
  testStarvationPrevention();
  testCancel();
  testConnectionSelectionRttAndLoad();
  testConnectionFailuresAndRebalance();
  testCoreCreditIntegration();
  std::printf("scheduler_test: %d checks passed\n", checks);
  return 0;
}
