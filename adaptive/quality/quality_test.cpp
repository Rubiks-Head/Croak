#include "quality_monitor.h"

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <string>
#include <vector>

using namespace croak::adaptive;

namespace {

int checks = 0;
#define CHECK(x)                                                            \
  do {                                                                      \
    ++checks;                                                               \
    if (!(x)) {                                                             \
      std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x);             \
      std::abort();                                                         \
    }                                                                       \
  } while (0)

constexpr uint64_t kStepUs = 10000;

std::vector<NetworkSample> syntheticStream(const char* kind, std::size_t n) {
  std::vector<NetworkSample> out;
  out.reserve(n);
  for (std::size_t i = 0; i < n; ++i) {
    if (std::string(kind) == "clean_lan") {
      out.emplace_back(1200, 0.0, 80, 200000000, 0);
    } else if (std::string(kind) == "lossy_5pct") {
      out.emplace_back(25000 + (i % 2 ? 1000 : 0), 0.05, 2000, 20000000, 0);
    } else if (std::string(kind) == "high_jitter") {
      out.emplace_back(60000 + (i % 2 ? 80000 : 0), 0.0, 80000, 15000000, 0);
    } else {
      out.emplace_back(300000 + i * 2000, 0.12, 80000, 150000, 0);
    }
  }
  return out;
}

QualityDecision runStream(QualityMonitor& m,
                          const std::vector<NetworkSample>& samples,
                          uint64_t& t, bool explicitTs) {
  for (const auto& s : samples) {
    t += kStepUs;
    m.addSample(NetworkSample(s.rttUs, s.lossRate, s.jitterUs,
                              s.throughputBps, explicitTs ? t : 0));
    CHECK(m.score() >= 0 && m.score() <= 100);
  }
  return m.decision();
}

void testScoreOrdering() {
  CHECK(static_cast<int>(Quality::Excellent) <
        static_cast<int>(Quality::Good));
  CHECK(static_cast<int>(Quality::Good) < static_cast<int>(Quality::Fair));
  CHECK(static_cast<int>(Quality::Fair) < static_cast<int>(Quality::Poor));
  CHECK(static_cast<int>(Quality::Poor) <
        static_cast<int>(Quality::Critical));

  uint64_t t = 1000;
  QualityMonitor clean([&]() { return t; });
  QualityMonitor lossy([&]() { return t; });
  QualityMonitor jitter([&]() { return t; });
  QualityMonitor congested([&]() { return t; });

  const auto dClean = runStream(clean, syntheticStream("clean_lan", 60), t, true);
  const auto dLossy = runStream(lossy, syntheticStream("lossy_5pct", 60), t, true);
  const auto dJitter = runStream(jitter, syntheticStream("high_jitter", 60), t, true);
  const auto dCong = runStream(congested, syntheticStream("congested", 60), t, true);

  std::printf("  clean_lan=%d(%s) lossy_5pct=%d(%s) high_jitter=%d(%s) congested=%d(%s)\n",
              dClean.score, qualityName(dClean.quality),
              dLossy.score, qualityName(dLossy.quality),
              dJitter.score, qualityName(dJitter.quality),
              dCong.score, qualityName(dCong.quality));

  CHECK(dClean.score > dJitter.score);
  CHECK(dJitter.score > dLossy.score);
  CHECK(dLossy.score > dCong.score);
  CHECK(dClean.quality == Quality::Excellent);
  CHECK(dClean.score == 100);
  CHECK(dJitter.quality == Quality::Good);
  CHECK(dLossy.quality == Quality::Good);
  CHECK(dCong.quality == Quality::Critical);
  CHECK(dClean.trend == Trend::Stable);
  CHECK(dJitter.trend == Trend::Stable);
  CHECK(dLossy.trend == Trend::Stable);
  CHECK(dCong.trend == Trend::Stable);
  CHECK(dClean.sampleCount == 60 && dCong.sampleCount == 60);
}

void testEwmaStability() {
  uint64_t t = 1000;
  QualityMonitor m([&]() { return t; });
  const auto feed = [&](uint64_t rtt, int n) {
    for (int i = 0; i < n; ++i) {
      t += kStepUs;
      m.addSample(NetworkSample(rtt, 0.0, 0, 100000000, t));
    }
  };

  feed(1000, 10);
  CHECK(m.smoothedRttUs() == 1000);
  CHECK(m.rttvarUs() > 0 && m.rttvarUs() <= 500);
  CHECK(m.minRttUs() == 1000);
  CHECK(m.smoothedJitterUs() == 0);

  t += kStepUs;
  m.addSample(NetworkSample(50000, 0.0, 0, 100000000, t));
  CHECK(m.smoothedRttUs() == 7125);
  CHECK(m.smoothedJitterUs() == static_cast<uint64_t>(49000.0 / 16.0 + 0.5));

  uint64_t prev = m.smoothedRttUs();
  for (int i = 1; i < 40; ++i) {
    t += kStepUs;
    m.addSample(NetworkSample(50000, 0.0, 0, 100000000, t));
    CHECK(m.smoothedRttUs() >= prev);
    CHECK(m.smoothedRttUs() <= 50000);
    prev = m.smoothedRttUs();
  }
  CHECK(std::fabs(static_cast<double>(m.smoothedRttUs()) - 50000.0) < 500.0);
  CHECK(m.smoothedJitterUs() > 100 && m.smoothedJitterUs() < 500);

  prev = m.smoothedRttUs();
  for (int i = 0; i < 60; ++i) {
    t += kStepUs;
    m.addSample(NetworkSample(1000, 0.0, 0, 100000000, t));
    CHECK(m.smoothedRttUs() <= prev);
    CHECK(m.smoothedRttUs() >= 1000);
    prev = m.smoothedRttUs();
  }
  CHECK(m.smoothedRttUs() < 1100);
  CHECK(m.minRttUs() == 1000);
  CHECK(m.smoothedJitterUs() < 100);

  m.reset();
  CHECK(m.sampleCount() == 0 && m.score() == 100);
  CHECK(m.quality() == Quality::Excellent && m.trend() == Trend::Stable);
  CHECK(m.suggestions() == Suggestion::None);
}

void testLossWindowEwma() {
  uint64_t t = 1000;
  QualityMonitor::Config cfg;
  cfg.lossWindowUs = 100000;
  cfg.lossWindowSamples = 32;
  QualityMonitor m([&]() { return t; }, cfg);

  for (int i = 0; i < 12; ++i) {
    t += kStepUs;
    m.addSample(NetworkSample(5000, 0.30, 0, 100000000, t));
  }
  CHECK(m.smoothedLossRate() > 0.25 && m.smoothedLossRate() <= 0.30);
  const double before = m.smoothedLossRate();
  for (int i = 0; i < 12; ++i) {
    t += kStepUs;
    m.addSample(NetworkSample(5000, 0.0, 0, 100000000, t));
    CHECK(m.smoothedLossRate() <= before + 1e-9);
  }
  CHECK(m.smoothedLossRate() == 0.0);

  uint64_t t2 = 1000;
  QualityMonitor::Config smallCfg;
  smallCfg.lossWindowSamples = 4;
  smallCfg.lossWindowUs = 10000000;
  QualityMonitor bounded([&]() { return t2; }, smallCfg);
  for (int i = 0; i < 4; ++i) {
    t2 += kStepUs;
    bounded.addSample(NetworkSample(5000, 1.0, 0, 100000000, t2));
  }
  CHECK(std::fabs(bounded.smoothedLossRate() - 0.68359375) < 1e-6);
  for (int i = 0; i < 4; ++i) {
    t2 += kStepUs;
    bounded.addSample(NetworkSample(5000, 0.0, 0, 100000000, t2));
  }
  CHECK(bounded.smoothedLossRate() == 0.0);
}

void testTrendDetection() {
  uint64_t t = 1000;
  QualityMonitor m([&]() { return t; });
  const auto clean = syntheticStream("clean_lan", 20);
  const auto bad = syntheticStream("congested", 20);

  runStream(m, clean, t, true);
  CHECK(m.trend() == Trend::Stable);

  for (int i = 0; i < 6; ++i) {
    t += kStepUs;
    m.addSample(NetworkSample(bad[i].rttUs, bad[i].lossRate, bad[i].jitterUs,
                              bad[i].throughputBps, t));
  }
  CHECK(m.trend() == Trend::Degrading);
  CHECK(m.score() < 60);

  for (int i = 0; i < 8; ++i) {
    t += kStepUs;
    m.addSample(NetworkSample(clean[i].rttUs, clean[i].lossRate,
                              clean[i].jitterUs, clean[i].throughputBps, t));
  }
  CHECK(m.trend() == Trend::Improving);

  runStream(m, clean, t, true);
  CHECK(m.trend() == Trend::Stable);
  CHECK(m.score() >= 95);
}

void testSuggestions() {
  uint64_t t = 1000;
  QualityMonitor clean([&]() { return t; });
  QualityMonitor lossy([&]() { return t; });
  QualityMonitor bad([&]() { return t; });

  runStream(clean, syntheticStream("clean_lan", 40), t, true);
  runStream(lossy, syntheticStream("lossy_5pct", 40), t, true);
  runStream(bad, syntheticStream("congested", 40), t, true);

  CHECK(clean.suggestions(ProtocolVersion::H3) == Suggestion::None);
  CHECK(hasSuggestion(lossy.suggestions(ProtocolVersion::H3),
                      Suggestion::EnableRetries));
  CHECK(hasSuggestion(lossy.suggestions(ProtocolVersion::H3),
                      Suggestion::ReduceWindow));
  CHECK(!hasSuggestion(lossy.suggestions(ProtocolVersion::H3),
                       Suggestion::DowngradeH2ToH1));

  const auto h3 = bad.suggestions(ProtocolVersion::H3);
  CHECK(hasSuggestion(h3, Suggestion::DowngradeH3ToH2));
  CHECK(hasSuggestion(h3, Suggestion::DowngradeH2ToH1));
  CHECK(hasSuggestion(h3, Suggestion::ReduceWindow));
  CHECK(hasSuggestion(h3, Suggestion::EnableRetries));

  const auto h2 = bad.decision(ProtocolVersion::H2);
  CHECK(!hasSuggestion(h2.suggestions, Suggestion::DowngradeH3ToH2));
  CHECK(hasSuggestion(h2.suggestions, Suggestion::DowngradeH2ToH1));
  CHECK(h2.quality == Quality::Critical);

  const auto h1 = bad.suggestions(ProtocolVersion::H1);
  CHECK(!hasSuggestion(h1, Suggestion::DowngradeH3ToH2));
  CHECK(!hasSuggestion(h1, Suggestion::DowngradeH2ToH1));
  CHECK(hasSuggestion(h1, Suggestion::EnableRetries));
}

void testDeterministicClock() {
  uint64_t t1 = 1000;
  uint64_t t2 = 9000000;
  QualityMonitor a([&]() { return t1; });
  QualityMonitor b([&]() { return t2; });

  CHECK(a.nowUs() == 1000);
  CHECK(b.nowUs() == 9000000);

  const auto stream = syntheticStream("lossy_5pct", 60);
  const auto da = runStream(a, stream, t1, false);
  const auto db = runStream(b, stream, t2, false);
  CHECK(da.score == db.score && da.quality == db.quality);
  CHECK(da.trend == db.trend && da.suggestions == db.suggestions);
  CHECK(da.smoothedRttUs == db.smoothedRttUs);
  CHECK(da.smoothedJitterUs == db.smoothedJitterUs);
  CHECK(da.smoothedLossRate == db.smoothedLossRate);
  CHECK(da.bandwidthBps == db.bandwidthBps);
  CHECK(da.minRttUs == db.minRttUs && da.sampleCount == db.sampleCount);

  uint64_t tc = 1000;
  QualityMonitor c([&]() { return tc; });
  const auto dc = runStream(c, stream, tc, true);
  CHECK(da.score == dc.score && da.trend == dc.trend);
  CHECK(da.smoothedLossRate == dc.smoothedLossRate);
}

}

int main() {
  std::printf("quality_test: croak::adaptive network quality monitoring\n");
  testScoreOrdering();
  testEwmaStability();
  testLossWindowEwma();
  testTrendDetection();
  testSuggestions();
  testDeterministicClock();
  std::printf("PASS quality_test (%d checks)\n", checks);
  return 0;
}
