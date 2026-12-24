#pragma once

#include "network_sample.h"

#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>

namespace croak {
namespace adaptive {

struct QualityDecision {
  Quality quality = Quality::Excellent;
  int score = 100;
  Trend trend = Trend::Stable;
  Suggestion suggestions = Suggestion::None;
  uint64_t smoothedRttUs = 0;
  uint64_t smoothedJitterUs = 0;
  double smoothedLossRate = 0.0;
  uint64_t bandwidthBps = 0;
  uint64_t minRttUs = 0;
  std::size_t sampleCount = 0;
};

class QualityMonitor {
 public:
  struct Config {
    double rttAlpha = 0.125;
    double jitterAlpha = 1.0 / 16.0;
    double lossAlpha = 0.25;
    double bandwidthAlpha = 0.20;
    uint64_t lossWindowUs = 1000000;
    std::size_t lossWindowSamples = 64;
    uint64_t trendWindowUs = 2000000;
    std::size_t trendWindowSamples = 16;
    int trendThreshold = 3;
    uint64_t rttGoodUs = 20000;
    uint64_t rttBadUs = 400000;
    uint64_t jitterGoodUs = 2000;
    uint64_t jitterBadUs = 100000;
    uint64_t throughputGoodBps = 10000000;
    uint64_t throughputBadBps = 200000;
    double lossCritical = 0.10;
    int downgradeScore = 75;
    int severeScore = 55;
    double retryLossThreshold = 0.01;
  };

  using Clock = std::function<uint64_t()>;

  explicit QualityMonitor(Clock clock = nullptr);
  QualityMonitor(Clock clock, Config config);

  void addSample(const NetworkSample& sample);
  void reset();

  uint64_t nowUs() const;
  uint64_t smoothedRttUs() const { return smoothedRttUs_; }
  uint64_t rttvarUs() const;
  uint64_t smoothedJitterUs() const;
  double smoothedLossRate() const { return smoothedLoss_; }
  uint64_t bandwidthBps() const;
  uint64_t minRttUs() const { return minRttUs_; }
  int score() const { return score_; }
  Quality quality() const { return quality_; }
  Trend trend() const { return trend_; }
  Suggestion suggestions(ProtocolVersion current = ProtocolVersion::H3) const;
  QualityDecision decision(ProtocolVersion current = ProtocolVersion::H3) const;
  std::size_t sampleCount() const { return sampleCount_; }

 private:
  struct LossObs {
    uint64_t ts;
    double rate;
  };
  struct ScoreObs {
    uint64_t ts;
    int score;
  };

  void recompute(uint64_t ts);
  double lossWindowEwma() const;
  void updateTrend(uint64_t ts);

  Clock clock_;
  Config cfg_;
  std::size_t sampleCount_ = 0;
  uint64_t lastTimestampUs_ = 0;
  uint64_t lastRttUs_ = 0;
  bool hasSample_ = false;

  double smoothedRttUs_ = 0.0;
  double rttvarUs_ = 0.0;
  uint64_t minRttUs_ = 0;
  double jitterUs_ = 0.0;
  double bandwidthBps_ = 0.0;
  double smoothedLoss_ = 0.0;

  std::deque<LossObs> lossWindow_;
  std::deque<ScoreObs> scoreWindow_;

  int score_ = 100;
  Quality quality_ = Quality::Excellent;
  Trend trend_ = Trend::Stable;
};

}
}
