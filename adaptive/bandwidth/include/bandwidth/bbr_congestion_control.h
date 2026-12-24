#pragma once

#include <cstdint>
#include <deque>
#include <unordered_map>
#include <vector>

namespace croak {
namespace adaptive {
namespace bandwidth {

enum class BbrState : uint8_t { Startup, Drain, ProbeBw, ProbeRtt };

struct AckInfo {
  uint64_t nowUs = 0;
  uint64_t ackedBytes = 0;
  uint64_t rttUs = 0;
  uint64_t largestAckedPn = 0;
  uint64_t ackDelayUs = 0;
};

struct AckOutcome {
  uint64_t lostBytes = 0;
  uint64_t lostPackets = 0;
  std::vector<uint64_t> lostPns;
};

class BbrCongestionControl {
 public:
  static constexpr uint64_t kMssDefault = 1200;
  static constexpr double kStartupGain = 2.885;
  static constexpr double kDrainGain = 1.0 / kStartupGain;
  static constexpr double kCwndGain = 2.0;
  static constexpr uint64_t kProbeRttDurationUs = 200000;
  static constexpr uint64_t kProbeRttIntervalUs = 10000000;
  static constexpr uint64_t kMinRttWindowUs = 10000000;
  static constexpr uint8_t kProbeBwGainCount = 8;
  static constexpr double kProbeBwGains[kProbeBwGainCount] =
      {1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0};
  static constexpr uint64_t kPacketThreshold = 3;
  static constexpr uint64_t kTimeThresholdNum = 9;
  static constexpr uint64_t kTimeThresholdDen = 8;
  static constexpr uint64_t kGranularityUs = 1000;
  static constexpr uint64_t kBwWindowRounds = 6;

  explicit BbrCongestionControl(uint64_t maxDatagramSize = kMssDefault,
                                uint64_t initialRttUs = 333000);

  void onPacketSent(uint64_t pn, uint64_t nowUs, uint64_t size, bool inFlight = true);
  AckOutcome onAck(const AckInfo& ack);
  AckOutcome onAck(uint64_t nowUs, uint64_t ackedBytes, uint64_t rttUs,
                   uint64_t largestAckedPn = 0);
  void onTimeout(uint64_t nowUs);

  bool canSend(uint64_t bytes) const;
  uint64_t nextSendUs(uint64_t nowUs, uint64_t size) const;
  uint64_t pacingDelayUs(uint64_t size) const;

  uint64_t cwnd() const { return cwnd_; }
  uint64_t bytesInFlight() const { return bytesInFlight_; }
  uint64_t minRttUs() const { return minRttUs_; }
  uint64_t smoothedRttUs() const { return smoothedRttUs_; }
  uint64_t bandwidthBytesPerSec() const { return bandwidth_; }
  uint64_t pacingRateBytesPerSec() const { return pacingRate_; }
  BbrState state() const { return state_; }
  uint64_t lostBytesTotal() const { return lostBytesTotal_; }
  uint64_t lostPacketsTotal() const { return lostPacketsTotal_; }
  uint64_t timeoutCount() const { return timeouts_; }
  uint64_t probeRttCount() const { return probeRttCount_; }
  double lossRate() const { return lossRate_; }

  void setProbeRttIntervalUs(uint64_t v);
  void setProbeRttDurationUs(uint64_t v) { probeRttDurationUs_ = v; }
  void setInitialBandwidthBytesPerSec(uint64_t v);

 private:
  struct SentPacket {
    uint64_t sentUs = 0;
    uint64_t size = 0;
    bool inFlight = false;
  };
  struct RateSample {
    uint64_t timeUs = 0;
    uint64_t rateBytesPerSec = 0;
  };

  double pacingGain() const;
  void updatePacingAndCwnd();
  void updateDeliveryRate(uint64_t nowUs, uint64_t ackedBytes);
  void updateMinRtt(uint64_t nowUs, uint64_t rttUs, uint64_t ackDelayUs);
  AckOutcome detectLoss(uint64_t nowUs, uint64_t largestAckedPn);
  void setState(BbrState next, uint64_t nowUs);
  void enterProbeRtt(uint64_t nowUs);
  void updateStateMachine(uint64_t nowUs, const AckOutcome& outcome);
  uint64_t bdpBytes() const;

  uint64_t mss_;
  uint64_t minCwnd_;
  uint64_t cwnd_;
  uint64_t bytesInFlight_ = 0;

  uint64_t minRttUs_;
  uint64_t smoothedRttUs_;
  uint64_t minRttTimeUs_ = 0;
  uint64_t probeRttIntervalUs_ = kProbeRttIntervalUs;
  uint64_t probeRttDurationUs_ = kProbeRttDurationUs;
  uint64_t nextProbeRttUs_ = kProbeRttIntervalUs;

  uint64_t bandwidth_ = 0;
  uint64_t pacingRate_ = 0;
  uint64_t delivered_ = 0;
  uint64_t pendingAckedBytes_ = 0;
  uint64_t lastAckUs_ = 0;
  uint64_t lastBwSampleUs_ = 0;
  uint64_t windowMaxRate_ = 0;
  std::deque<RateSample> rateWindow_;
  std::deque<RateSample> bwWindow_;

  BbrState state_ = BbrState::Startup;
  uint64_t startupRoundBw_ = 0;
  uint64_t startupCheckUs_ = 0;
  uint64_t bwAtProbeRtt_ = 0;
  uint8_t startupRoundsNoGrowth_ = 0;
  uint8_t probeCycle_ = 0;
  uint64_t probeCycleStartUs_ = 0;
  uint64_t probeRttStartUs_ = 0;
  bool probeRttDone_ = false;
  uint64_t probeRttCount_ = 0;

  uint64_t pacingClockUs_ = 0;
  uint64_t largestAckedPn_ = 0;
  uint64_t lostBytesTotal_ = 0;
  uint64_t lostPacketsTotal_ = 0;
  uint64_t timeouts_ = 0;
  uint8_t consecutiveHighLoss_ = 0;
  double lossRate_ = 0.0;
  std::unordered_map<uint64_t, SentPacket> sent_;
  std::deque<uint64_t> sentOrder_;
};

}
}
}
