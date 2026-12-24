#include "bandwidth/bandwidth_allocator.h"
#include "bandwidth/bbr_congestion_control.h"
#include "sim_link.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

using namespace croak::adaptive::bandwidth;

namespace {

int checks = 0;
#define CHECK(x) do { ++checks; if (!(x)) { \
  std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); std::abort(); } } while (0)

void testBbrStateMachine() {
  sim::LinkConfig cfg;
  cfg.bandwidthBytesPerSec = 8000000;
  cfg.rttUs = 160000;
  cfg.lossPercent = 0;
  cfg.queueBytes = 3 * (cfg.bandwidthBytesPerSec * cfg.rttUs / 1000000ULL) / 2;
  cfg.durationUs = 4000000;
  sim::BbrAdapter cc(cfg.mss);
  cc.cc().setProbeRttIntervalUs(1500000);
  cc.cc().setProbeRttDurationUs(200000);
  bool sawDrain = false, sawProbeBw = false, sawProbeRtt = false;
  uint64_t peakBw = 0;
  BbrState prev = cc.cc().state();
  const auto observer = [&](uint64_t nowUs, const sim::CcAdapter& c) {
    (void)c;
    peakBw = std::max(peakBw, cc.cc().bandwidthBytesPerSec());
    const BbrState s = cc.cc().state();
    if (s != prev) {
      prev = s;
      std::printf("  t=%.3f s state=%d bw=%.3f MB/s cwnd=%llu\n",
                  nowUs / 1e6, (int)s, cc.cc().bandwidthBytesPerSec() / 1e6,
                  (unsigned long long)cc.cc().cwnd());
    }
    if (s == BbrState::Drain) sawDrain = true;
    if (s == BbrState::ProbeBw) sawProbeBw = true;
    if (s == BbrState::ProbeRtt) sawProbeRtt = true;
  };
  sim::LinkSimulator(cfg).run(cc, true, observer);
  const uint64_t bw = cc.cc().bandwidthBytesPerSec();
  const uint64_t pacing = cc.cc().pacingRateBytesPerSec();
  const uint64_t cwnd = cc.cc().cwnd();
  const uint64_t minRtt = cc.cc().minRttUs();
  std::printf("[BBR state machine] peak_bw=%.3f MB/s final bw=%.3f MB/s "
              "pacing=%.3f MB/s cwnd=%llu minRTT=%llu us "
              "states: Drain=%d ProbeBw=%d ProbeRtt=%d runs=%llu\n",
              peakBw / 1e6, bw / 1e6, pacing / 1e6, (unsigned long long)cwnd,
              (unsigned long long)minRtt, sawDrain, sawProbeBw, sawProbeRtt,
              (unsigned long long)cc.cc().probeRttCount());
  CHECK(sawDrain);
  CHECK(sawProbeBw);
  CHECK(sawProbeRtt);
  CHECK(cc.cc().probeRttCount() >= 1);
  CHECK(minRtt >= 160000 && minRtt <= 161000);
  CHECK(peakBw >= 7200000 && peakBw <= 9000000);
  CHECK(bw >= 3500000 && bw <= 9000000);
  CHECK(pacing >= 2500000 && pacing <= 11000000);
  CHECK(cwnd >= 1000000 && cwnd <= 3400000);
}

void testBbrLossAndTimeout() {
  BbrCongestionControl cc(1200, 160000);
  for (uint64_t pn = 1; pn <= 10; ++pn) cc.onPacketSent(pn, pn * 150, 1200);
  std::vector<uint64_t> lostPns;
  uint64_t lostBytes = 0;
  for (uint64_t pn : {1ULL, 2ULL, 6ULL, 7ULL, 8ULL, 9ULL, 10ULL}) {
    const uint64_t now = pn * 150 + 160000;
    const AckOutcome out = cc.onAck(AckInfo{now, 1200, 160000, pn, 0});
    lostBytes += out.lostBytes;
    lostPns.insert(lostPns.end(), out.lostPns.begin(), out.lostPns.end());
  }
  CHECK(lostPns.size() == 3 && lostPns[0] == 3 && lostPns[1] == 4 &&
        lostPns[2] == 5);
  CHECK(lostBytes == 3600);
  CHECK(cc.lostBytesTotal() == 3600);
  CHECK(cc.lostPacketsTotal() == 3);
  CHECK(cc.bytesInFlight() == 0);

  cc.setInitialBandwidthBytesPerSec(8000000);
  const uint64_t bwBefore = cc.bandwidthBytesPerSec();
  const uint64_t now = 10 * 150 + 160000;
  cc.onTimeout(now + 100000);
  CHECK(cc.bandwidthBytesPerSec() < bwBefore);
  CHECK(cc.cwnd() <= 4 * 1200);
  cc.onTimeout(now + 300000);
  CHECK(cc.state() == BbrState::ProbeRtt);
  CHECK(cc.timeoutCount() == 2);
  std::printf("[BBR loss/timeout] lost=%llu pkts (%llu B), bw %llu -> %llu B/s, "
              "state=%d\n", (unsigned long long)lostPns.size(),
              (unsigned long long)lostBytes, (unsigned long long)bwBefore,
              (unsigned long long)cc.bandwidthBytesPerSec(), (int)cc.state());
}

void testBbrVsReno() {
  sim::LinkConfig cfg;
  cfg.bandwidthBytesPerSec = 8000000;
  cfg.rttUs = 160000;
  cfg.lossPercent = 2;
  cfg.mss = 1200;
  cfg.durationUs = 5000000;

  sim::BbrAdapter bbr(cfg.mss);
  sim::RenoAdapter reno(cfg.mss);
  const sim::SimResult rb = sim::LinkSimulator(cfg).run(bbr);
  const sim::SimResult rr = sim::LinkSimulator(cfg).run(reno);
  const double gain = rb.steadyGoodputBytes /
                      static_cast<double>(std::max<uint64_t>(1, rr.steadyGoodputBytes));

  std::printf("[2%% loss, 160ms RTT, 64Mbps, 5s] BBR: goodput=%.3f MB, "
              "steady=%.3f MB/s (util=%.1f%%), cwnd=%llu, minRTT=%llu us, "
              "wire=%.3f MB, retrans=%llu, timeouts=%llu\n",
              rb.goodputBytes / 1e6,
              rb.steadyGoodputBytes / 1e6 / (cfg.durationUs / 2e6),
              rb.utilization * 100.0, (unsigned long long)rb.finalCwnd,
              (unsigned long long)rb.finalMinRttUs, rb.wireBytes / 1e6,
              (unsigned long long)rb.retransmits, (unsigned long long)rb.timeouts);
  std::printf("[2%% loss, 160ms RTT, 64Mbps, 5s] Reno: goodput=%.3f MB, "
              "steady=%.3f MB/s (util=%.1f%%), cwnd=%llu, minRTT=%llu us, "
              "wire=%.3f MB, retrans=%llu, timeouts=%llu\n",
              rr.goodputBytes / 1e6,
              rr.steadyGoodputBytes / 1e6 / (cfg.durationUs / 2e6),
              rr.utilization * 100.0, (unsigned long long)rr.finalCwnd,
              (unsigned long long)rr.finalMinRttUs, rr.wireBytes / 1e6,
              (unsigned long long)rr.retransmits, (unsigned long long)rr.timeouts);
  std::printf("[BBR vs Reno] steady-state throughput ratio = %.2fx\n", gain);

  CHECK(rb.utilization > 0.70);
  CHECK(rb.steadyGoodputBytes > 5 * rr.steadyGoodputBytes);
  CHECK(rr.finalCwnd < rb.finalCwnd / 8);
}

void testAllocatorFairness() {
  BandwidthAllocator alloc(1000000);
  {
    std::vector<StreamSpec> s = {{1, 1, 0, 1000000}, {2, 1, 0, 1000000},
                                 {3, 1, 0, 1000000}, {4, 1, 0, 0, false}};
    const auto a = alloc.allocate(s);
    CHECK(a[0].rateBytesPerSec == 333334 && a[1].rateBytesPerSec == 333333 &&
          a[2].rateBytesPerSec == 333333);
    CHECK(a[3].rateBytesPerSec == 0);
    CHECK(a[0].burstBytes <= alloc.burstCap());
  }
  {
    std::vector<StreamSpec> s = {{1, 1, 0, 1000000}, {2, 2, 0, 1000000},
                                 {3, 3, 0, 1000000}};
    const auto a = alloc.allocate(s);
    CHECK(a[0].rateBytesPerSec == 166667 && a[1].rateBytesPerSec == 333333 &&
          a[2].rateBytesPerSec == 500000);
    CHECK(a[0].rateBytesPerSec + a[1].rateBytesPerSec + a[2].rateBytesPerSec ==
          alloc.capacity());
  }
  {
    std::vector<StreamSpec> s = {{1, 1, 0, 100000}, {2, 1, 0, 1000000},
                                 {3, 3, 0, 1000000}};
    const auto a = alloc.allocate(s);
    CHECK(a[0].rateBytesPerSec == 100000);
    CHECK(a[1].rateBytesPerSec == 225000);
    CHECK(a[2].rateBytesPerSec == 675000);
  }
  {
    std::vector<StreamSpec> s = {{1, 10, 250000, 1000000},
                                 {2, 1, 100000, 1000000},
                                 {3, 1, 100000, 1000000}};
    const auto a = alloc.allocate(s);
    CHECK(a[0].rateBytesPerSec >= 250000);
    CHECK(a[1].rateBytesPerSec >= 100000);
    CHECK(a[2].rateBytesPerSec >= 100000);
    CHECK(a[0].rateBytesPerSec + a[1].rateBytesPerSec + a[2].rateBytesPerSec ==
          alloc.capacity());
    CHECK(a[0].rateBytesPerSec * a[1].rateBytesPerSec > 0);
  }
  {
    BandwidthAllocator small(200000);
    std::vector<StreamSpec> s = {{1, 10, 150000, 1000000},
                                 {2, 1, 150000, 1000000}};
    const auto a = small.allocate(s);
    CHECK(a[0].rateBytesPerSec == 100000 && a[1].rateBytesPerSec == 100000);
  }
  std::printf("[Allocator] fairness/weight/min-guarantee checks passed\n");
}

void testAllocatorBurstCap() {
  BandwidthAllocator alloc(1000000, 50000);
  std::vector<StreamSpec> s = {{1, 1, 0, 1000000}, {2, 1, 0, 1000000}};
  const auto a = alloc.allocate(s);
  CHECK(a[0].rateBytesPerSec == 500000);
  CHECK(a[0].burstBytes == 50000);
  alloc.applyAllocations(a, 0);
  CHECK(alloc.availableBytes(1, 0) == 50000);
  CHECK(alloc.consume(1, 50000, 0));
  CHECK(!alloc.consume(1, 1, 0));
  CHECK(alloc.availableBytes(1, 10000) == 5000);
  CHECK(alloc.consume(1, 5000, 10000));
  CHECK(alloc.availableBytes(1, 100000000) == 50000);
  CHECK(!alloc.consume(99, 1, 0));
  std::printf("[Allocator] token-bucket burst cap checks passed\n");
}

}

int main() {
  std::setvbuf(stdout, nullptr, _IONBF, 0);
  testBbrStateMachine();
  testBbrLossAndTimeout();
  testBbrVsReno();
  testAllocatorFairness();
  testAllocatorBurstCap();
  std::printf("bandwidth_test: %d checks passed\n", checks);
  return 0;
}
