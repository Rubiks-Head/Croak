#include "quality_monitor.h"

#include <algorithm>
#include <chrono>
#include <cmath>

namespace croak {
namespace adaptive {

namespace {

double clamp01(double v) {
  if (v < 0.0) return 0.0;
  if (v > 1.0) return 1.0;
  return v;
}

double normalizePenalty(double value, double good, double bad) {
  if (bad <= good) return value > good ? 1.0 : 0.0;
  return clamp01((value - good) / (bad - good));
}

uint64_t steadyNowUs() {
  using Clock = std::chrono::steady_clock;
  const auto d = Clock::now().time_since_epoch();
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(d).count());
}

int scoreToQuality(int score) {
  if (score >= 90) return static_cast<int>(Quality::Excellent);
  if (score >= 75) return static_cast<int>(Quality::Good);
  if (score >= 55) return static_cast<int>(Quality::Fair);
  if (score >= 35) return static_cast<int>(Quality::Poor);
  return static_cast<int>(Quality::Critical);
}

}

QualityMonitor::QualityMonitor(Clock clock)
    : QualityMonitor(std::move(clock), Config()) {}

QualityMonitor::QualityMonitor(Clock clock, Config config)
    : clock_(std::move(clock)), cfg_(config) {}

uint64_t QualityMonitor::nowUs() const {
  return clock_ ? clock_() : steadyNowUs();
}

void QualityMonitor::reset() {
  sampleCount_ = 0;
  lastTimestampUs_ = 0;
  lastRttUs_ = 0;
  hasSample_ = false;
  smoothedRttUs_ = 0.0;
  rttvarUs_ = 0.0;
  minRttUs_ = 0;
  jitterUs_ = 0.0;
  bandwidthBps_ = 0.0;
  smoothedLoss_ = 0.0;
  lossWindow_.clear();
  scoreWindow_.clear();
  score_ = 100;
  quality_ = Quality::Excellent;
  trend_ = Trend::Stable;
}

void QualityMonitor::addSample(const NetworkSample& sample) {
  const uint64_t rawTs = sample.timestampUs ? sample.timestampUs : nowUs();
  const uint64_t ts =
      (hasSample_ && rawTs < lastTimestampUs_) ? lastTimestampUs_ : rawTs;

  const double rtt = static_cast<double>(sample.rttUs);
  if (!hasSample_) {
    hasSample_ = true;
    minRttUs_ = sample.rttUs;
    smoothedRttUs_ = rtt;
    rttvarUs_ = rtt / 2.0;
    jitterUs_ = static_cast<double>(sample.jitterUs);
  } else {
    const double rttAlpha = clamp01(cfg_.rttAlpha);
    const double delta = rtt - smoothedRttUs_;
    smoothedRttUs_ += rttAlpha * delta;
    rttvarUs_ += 0.25 * (std::fabs(delta) - rttvarUs_);
    minRttUs_ = std::min(minRttUs_, sample.rttUs);

    const double rttDelta = static_cast<double>(
        sample.rttUs >= lastRttUs_ ? sample.rttUs - lastRttUs_
                                   : lastRttUs_ - sample.rttUs);
    const double obs = std::max(rttDelta, static_cast<double>(sample.jitterUs));
    jitterUs_ += clamp01(cfg_.jitterAlpha) * (obs - jitterUs_);
  }
  lastRttUs_ = sample.rttUs;

  if (sample.throughputBps > 0) {
    const double bw = static_cast<double>(sample.throughputBps);
    bandwidthBps_ = (bandwidthBps_ == 0.0)
                        ? bw
                        : bandwidthBps_ +
                              clamp01(cfg_.bandwidthAlpha) * (bw - bandwidthBps_);
  }

  lossWindow_.push_back({ts, clamp01(sample.lossRate)});
  while (lossWindow_.size() > 1 &&
         (lossWindow_.size() > cfg_.lossWindowSamples ||
          ts >= lossWindow_.front().ts + cfg_.lossWindowUs)) {
    lossWindow_.pop_front();
  }
  smoothedLoss_ = lossWindowEwma();

  lastTimestampUs_ = ts;
  ++sampleCount_;
  recompute(ts);
}

double QualityMonitor::lossWindowEwma() const {
  const double alpha = clamp01(cfg_.lossAlpha);
  double ewma = 0.0;
  for (const LossObs& obs : lossWindow_) {
    ewma = (1.0 - alpha) * ewma + alpha * obs.rate;
  }
  return clamp01(ewma);
}

void QualityMonitor::recompute(uint64_t ts) {
  const double rttPen = normalizePenalty(
      smoothedRttUs_, static_cast<double>(cfg_.rttGoodUs),
      static_cast<double>(cfg_.rttBadUs));
  const double jitterPen = normalizePenalty(
      jitterUs_, static_cast<double>(cfg_.jitterGoodUs),
      static_cast<double>(cfg_.jitterBadUs));
  const double lossPen =
      clamp01(smoothedLoss_ / std::max(cfg_.lossCritical, 1e-6));
  const double bwPen =
      (bandwidthBps_ > 0.0)
          ? 1.0 - normalizePenalty(bandwidthBps_,
                                   static_cast<double>(cfg_.throughputBadBps),
                                   static_cast<double>(cfg_.throughputGoodBps))
          : 0.0;

  const double penalty = std::min(
      1.0, 0.45 * lossPen + 0.20 * rttPen + 0.20 * jitterPen + 0.15 * bwPen);
  const double raw = 100.0 * (1.0 - penalty);
  score_ = static_cast<int>(std::lround(std::min(100.0, std::max(0.0, raw))));
  quality_ = static_cast<Quality>(scoreToQuality(score_));
  updateTrend(ts);
}

void QualityMonitor::updateTrend(uint64_t ts) {
  scoreWindow_.push_back({ts, score_});
  while (scoreWindow_.size() > 1 &&
         (scoreWindow_.size() > cfg_.trendWindowSamples ||
          ts >= scoreWindow_.front().ts + cfg_.trendWindowUs)) {
    scoreWindow_.pop_front();
  }
  if (scoreWindow_.size() < 4) {
    trend_ = Trend::Stable;
    return;
  }
  const std::size_t half = scoreWindow_.size() / 2;
  double first = 0.0, second = 0.0;
  for (std::size_t i = 0; i < half; ++i) first += scoreWindow_[i].score;
  for (std::size_t i = half; i < scoreWindow_.size(); ++i) {
    second += scoreWindow_[i].score;
  }
  first /= static_cast<double>(half);
  second /= static_cast<double>(scoreWindow_.size() - half);
  const double diff = second - first;
  if (diff > cfg_.trendThreshold) {
    trend_ = Trend::Improving;
  } else if (diff < -static_cast<double>(cfg_.trendThreshold)) {
    trend_ = Trend::Degrading;
  } else {
    trend_ = Trend::Stable;
  }
}

Suggestion QualityMonitor::suggestions(ProtocolVersion current) const {
  if (sampleCount_ == 0) return Suggestion::None;
  Suggestion out = Suggestion::None;
  const int cur = static_cast<int>(current);
  const bool degraded = score_ < cfg_.downgradeScore;
  const bool severe = score_ < cfg_.severeScore;
  const bool lossy = smoothedLoss_ >= cfg_.retryLossThreshold;
  const bool jittery = jitterUs_ >= cfg_.jitterGoodUs * 8.0;
  const bool slow = smoothedRttUs_ >= cfg_.rttGoodUs * 5.0;

  if (degraded && cur >= static_cast<int>(ProtocolVersion::H3) &&
      (lossy || jittery || slow || trend_ == Trend::Degrading)) {
    out = out | Suggestion::DowngradeH3ToH2;
  }
  if (severe && cur >= static_cast<int>(ProtocolVersion::H2) &&
      (smoothedLoss_ >= 0.03 || slow || trend_ == Trend::Degrading)) {
    out = out | Suggestion::DowngradeH2ToH1;
  }
  if (smoothedLoss_ >= 0.02 ||
      (degraded && (trend_ == Trend::Degrading ||
                    (bandwidthBps_ > 0.0 &&
                     bandwidthBps_ < cfg_.throughputGoodBps)))) {
    out = out | Suggestion::ReduceWindow;
  }
  if (lossy) out = out | Suggestion::EnableRetries;
  return out;
}

QualityDecision QualityMonitor::decision(ProtocolVersion current) const {
  QualityDecision d;
  d.quality = quality_;
  d.score = score_;
  d.trend = trend_;
  d.suggestions = suggestions(current);
  d.smoothedRttUs = smoothedRttUs();
  d.smoothedJitterUs = smoothedJitterUs();
  d.smoothedLossRate = smoothedLoss_;
  d.bandwidthBps = bandwidthBps();
  d.minRttUs = minRttUs_;
  d.sampleCount = sampleCount_;
  return d;
}

uint64_t QualityMonitor::rttvarUs() const {
  return static_cast<uint64_t>(std::llround(std::max(0.0, rttvarUs_)));
}

uint64_t QualityMonitor::smoothedJitterUs() const {
  return static_cast<uint64_t>(std::llround(std::max(0.0, jitterUs_)));
}

uint64_t QualityMonitor::bandwidthBps() const {
  return static_cast<uint64_t>(std::llround(std::max(0.0, bandwidthBps_)));
}

}
}
