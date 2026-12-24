#include "bandwidth/bbr_congestion_control.h"

#include <algorithm>
#include <cmath>
#include <limits>

namespace croak {
namespace adaptive {
namespace bandwidth {

namespace {

uint64_t rateFromBytes(uint64_t bytes, uint64_t intervalUs) {
  if (intervalUs == 0 || bytes == 0) return 0;
  const double r = static_cast<double>(bytes) * 1000000.0 /
                   static_cast<double>(intervalUs);
  return r >= static_cast<double>(std::numeric_limits<uint64_t>::max())
             ? std::numeric_limits<uint64_t>::max()
             : static_cast<uint64_t>(r);
}

uint64_t usPerBytes(uint64_t bytes, uint64_t rateBytesPerSec) {
  if (bytes == 0 || rateBytesPerSec == 0) return 0;
  const double us = static_cast<double>(bytes) * 1000000.0 /
                    static_cast<double>(rateBytesPerSec);
  if (us >= static_cast<double>(std::numeric_limits<uint64_t>::max())) {
    return std::numeric_limits<uint64_t>::max();
  }

  return std::max<uint64_t>(1, static_cast<uint64_t>(us));
}

}

BbrCongestionControl::BbrCongestionControl(uint64_t maxDatagramSize,
                                           uint64_t initialRttUs)
    : mss_(maxDatagramSize ? maxDatagramSize : kMssDefault),
      minCwnd_(2 * (maxDatagramSize ? maxDatagramSize : kMssDefault)),
      cwnd_(std::min<uint64_t>(10 * (maxDatagramSize ? maxDatagramSize : kMssDefault),
                               std::max<uint64_t>(14720, 2 * (maxDatagramSize
                                   ? maxDatagramSize : kMssDefault)))),
      minRttUs_(initialRttUs ? initialRttUs : 333000),
      smoothedRttUs_(initialRttUs ? initialRttUs : 333000) {
  const uint64_t initialRate = rateFromBytes(cwnd_, minRttUs_);
  pacingRate_ = static_cast<uint64_t>(kStartupGain * initialRate);
  startupRoundBw_ = initialRate;
  startupCheckUs_ = 0;
  nextProbeRttUs_ = probeRttIntervalUs_;
}

void BbrCongestionControl::setProbeRttIntervalUs(uint64_t v) {
  probeRttIntervalUs_ = v;
  nextProbeRttUs_ = std::min(nextProbeRttUs_, v);
}

void BbrCongestionControl::setInitialBandwidthBytesPerSec(uint64_t v) {
  bandwidth_ = std::max(bandwidth_, v);
  windowMaxRate_ = std::max(windowMaxRate_, v);
  startupRoundBw_ = std::max(startupRoundBw_, v);
  updatePacingAndCwnd();
}

uint64_t BbrCongestionControl::bdpBytes() const {
  return bandwidth_ * minRttUs_ / 1000000ULL;
}

double BbrCongestionControl::pacingGain() const {
  switch (state_) {
    case BbrState::Startup: return kStartupGain;
    case BbrState::Drain:   return kDrainGain;
    case BbrState::ProbeBw: return kProbeBwGains[probeCycle_ % kProbeBwGainCount];
    case BbrState::ProbeRtt: return 0.5;
  }
  return 1.0;
}

void BbrCongestionControl::updatePacingAndCwnd() {
  const double gain = pacingGain();
  pacingRate_ = static_cast<uint64_t>(std::max(1.0, gain * static_cast<double>(bandwidth_)));
  const uint64_t target = static_cast<uint64_t>(
      kCwndGain * static_cast<double>(bandwidth_) *
      static_cast<double>(minRttUs_) / 1000000.0);
  cwnd_ = std::max(minCwnd_, target + mss_);
  if (state_ == BbrState::ProbeRtt) {
    cwnd_ = std::min(cwnd_, 4 * mss_);
  }
}

void BbrCongestionControl::onPacketSent(uint64_t pn, uint64_t nowUs,
                                        uint64_t size, bool inFlight) {
  if (inFlight) bytesInFlight_ += size;
  sent_[pn] = SentPacket{nowUs, size, inFlight};
  sentOrder_.push_back(pn);
  largestAckedPn_ = std::max(largestAckedPn_, pn);
  const uint64_t delay = usPerBytes(size, pacingRate_);
  pacingClockUs_ = std::max(pacingClockUs_, nowUs) + delay;
}

uint64_t BbrCongestionControl::pacingDelayUs(uint64_t size) const {
  return usPerBytes(size, pacingRate_);
}

uint64_t BbrCongestionControl::nextSendUs(uint64_t nowUs, uint64_t size) const {
  (void)size;
  return std::max(nowUs, pacingClockUs_);
}

bool BbrCongestionControl::canSend(uint64_t bytes) const {
  return bytes <= (cwnd_ > bytesInFlight_ ? cwnd_ - bytesInFlight_ : 0);
}

void BbrCongestionControl::updateMinRtt(uint64_t nowUs, uint64_t rttUs,
                                        uint64_t ackDelayUs) {
  const uint64_t adjusted = rttUs > ackDelayUs ? rttUs - ackDelayUs : rttUs;
  if (adjusted >= kGranularityUs) {

    const bool windowValid = nowUs >= minRttTimeUs_ &&
                             nowUs - minRttTimeUs_ <= kMinRttWindowUs;
    if (state_ == BbrState::ProbeRtt || windowValid) {
      minRttUs_ = std::min(minRttUs_, adjusted);
    }
    if (state_ == BbrState::ProbeRtt) minRttTimeUs_ = nowUs;
  }
  smoothedRttUs_ = smoothedRttUs_ ? (7 * smoothedRttUs_ + adjusted) / 8 : adjusted;
}

void BbrCongestionControl::updateDeliveryRate(uint64_t nowUs, uint64_t ackedBytes) {
  if (ackedBytes == 0) return;
  delivered_ += ackedBytes;
  pendingAckedBytes_ += ackedBytes;

  if (lastAckUs_ == 0) lastAckUs_ = nowUs > minRttUs_ ? nowUs - minRttUs_ : 0;
  if (nowUs <= lastAckUs_) return;
  const uint64_t interval = nowUs - lastAckUs_;
  const uint64_t instant = std::min<uint64_t>(
      rateFromBytes(pendingAckedBytes_, interval), 10000000000ULL);
  pendingAckedBytes_ = 0;
  lastAckUs_ = nowUs;

  const uint64_t windowUs = std::max(minRttUs_, kGranularityUs);
  rateWindow_.push_back(RateSample{nowUs, instant});
  while (rateWindow_.size() > 1 &&
         (nowUs > rateWindow_.front().timeUs &&
          nowUs - rateWindow_.front().timeUs > windowUs)) {
    rateWindow_.pop_front();
  }
  windowMaxRate_ = 0;
  for (const auto& s : rateWindow_) {
    windowMaxRate_ = std::max(windowMaxRate_, s.rateBytesPerSec);
  }

  if (nowUs >= lastBwSampleUs_ + std::max<uint64_t>(minRttUs_, kGranularityUs)) {
    lastBwSampleUs_ = nowUs;
    bwWindow_.push_back(RateSample{nowUs, windowMaxRate_});
    while (bwWindow_.size() > kBwWindowRounds ||
           (nowUs > bwWindow_.front().timeUs &&
            nowUs - bwWindow_.front().timeUs > kBwWindowRounds * windowUs)) {
      bwWindow_.pop_front();
    }
  }
  if (state_ == BbrState::Startup || state_ == BbrState::Drain) {
    bandwidth_ = std::max(bandwidth_, windowMaxRate_);
  } else {
    uint64_t lo = windowMaxRate_;
    for (const auto& s : bwWindow_) lo = std::min(lo, s.rateBytesPerSec);
    bandwidth_ = std::max<uint64_t>(1, lo);
  }
}

AckOutcome BbrCongestionControl::detectLoss(uint64_t nowUs, uint64_t largestAckedPn) {
  AckOutcome out;
  const uint64_t base = std::max(minRttUs_, smoothedRttUs_);
  const uint64_t timeThreshold = std::max(
      kTimeThresholdNum * base / kTimeThresholdDen, kGranularityUs);

  while (!sentOrder_.empty()) {
    const uint64_t pn = sentOrder_.front();
    auto it = sent_.find(pn);
    if (it == sent_.end()) { sentOrder_.pop_front(); continue; }
    const SentPacket& p = it->second;
    if (!p.inFlight) {
      sent_.erase(it);
      sentOrder_.pop_front();
      continue;
    }
    if (largestAckedPn != 0 && pn > largestAckedPn) break;
    const bool byPackets = largestAckedPn != 0 &&
                           largestAckedPn - pn >= kPacketThreshold;
    const bool byTime = nowUs >= p.sentUs && nowUs - p.sentUs >= timeThreshold;
    if (!byPackets && !byTime) break;
    bytesInFlight_ -= p.size;
    out.lostBytes += p.size;
    ++out.lostPackets;
    out.lostPns.push_back(pn);
    sent_.erase(it);
    sentOrder_.pop_front();
  }
  lostBytesTotal_ += out.lostBytes;
  lostPacketsTotal_ += out.lostPackets;
  return out;
}

void BbrCongestionControl::setState(BbrState next, uint64_t nowUs) {
  if (state_ == next) return;
  state_ = next;
  probeCycleStartUs_ = nowUs;
  startupCheckUs_ = nowUs;
  startupRoundsNoGrowth_ = 0;
  startupRoundBw_ = bandwidth_;
  if (next == BbrState::ProbeBw) probeCycle_ = 0;
  updatePacingAndCwnd();
}

void BbrCongestionControl::enterProbeRtt(uint64_t nowUs) {
  bwAtProbeRtt_ = bandwidth_;
  probeRttStartUs_ = nowUs;
  probeRttDone_ = false;
  ++probeRttCount_;
  setState(BbrState::ProbeRtt, nowUs);
}

void BbrCongestionControl::updateStateMachine(uint64_t nowUs,
                                              const AckOutcome& outcome) {
  const uint64_t rttRound = std::max(minRttUs_, kGranularityUs);
  if (state_ != BbrState::ProbeRtt && nowUs >= nextProbeRttUs_) {
    enterProbeRtt(nowUs);
    return;
  }
  switch (state_) {
    case BbrState::Startup: {
      if (nowUs < startupCheckUs_ + rttRound) break;
      startupCheckUs_ = nowUs;
      if (bandwidth_ * 100 < startupRoundBw_ * 125) {
        ++startupRoundsNoGrowth_;
        if (startupRoundsNoGrowth_ >= 3) setState(BbrState::Drain, nowUs);
      } else {
        startupRoundBw_ = bandwidth_;
        startupRoundsNoGrowth_ = 0;
      }
      break;
    }
    case BbrState::Drain: {
      if (bytesInFlight_ <= bdpBytes() ||
          nowUs >= probeCycleStartUs_ + rttRound) {
        setState(BbrState::ProbeBw, nowUs);
      }
      break;
    }
    case BbrState::ProbeBw: {
      if (probeCycle_ == 0 && outcome.lostPackets > 0) {
        probeCycle_ = 1;
        probeCycleStartUs_ = nowUs;
      } else if (nowUs >= probeCycleStartUs_ + rttRound) {
        probeCycle_ = (probeCycle_ + 1) % kProbeBwGainCount;
        probeCycleStartUs_ = nowUs;
      }
      break;
    }
    case BbrState::ProbeRtt: {
      if (!probeRttDone_ && nowUs >= probeRttStartUs_ + probeRttDurationUs_ &&
          bytesInFlight_ <= 4 * mss_) {
        probeRttDone_ = true;
        minRttUs_ = std::max<uint64_t>(kGranularityUs,
                                       std::min(minRttUs_, smoothedRttUs_));
        minRttTimeUs_ = nowUs;
        nextProbeRttUs_ = nowUs + probeRttIntervalUs_;
      }
      if (probeRttDone_) {
        if (bandwidth_ * 100 > bwAtProbeRtt_ * 125) {
          setState(BbrState::Startup, nowUs);
        } else {
          setState(BbrState::ProbeBw, nowUs);
        }
      }
      break;
    }
  }
}

AckOutcome BbrCongestionControl::onAck(uint64_t nowUs, uint64_t ackedBytes,
                                       uint64_t rttUs, uint64_t largestAckedPn) {
  return onAck(AckInfo{nowUs, ackedBytes, rttUs, largestAckedPn, 0});
}

AckOutcome BbrCongestionControl::onAck(const AckInfo& ack) {
  if (ack.largestAckedPn > largestAckedPn_) largestAckedPn_ = ack.largestAckedPn;
  auto ackIt = sent_.find(ack.largestAckedPn);
  uint64_t sampleRtt = ack.rttUs;
  if (sampleRtt == 0 && ackIt != sent_.end() && ack.nowUs >= ackIt->second.sentUs) {
    sampleRtt = ack.nowUs - ackIt->second.sentUs;
  }
  if (ackIt != sent_.end()) {
    if (ackIt->second.inFlight) bytesInFlight_ -= ackIt->second.size;
    ackIt->second.inFlight = false;
  }
  if (sampleRtt > 0) updateMinRtt(ack.nowUs, sampleRtt, ack.ackDelayUs);

  updateDeliveryRate(ack.nowUs, ack.ackedBytes);
  const AckOutcome outcome = detectLoss(ack.nowUs, ack.largestAckedPn);
  const uint64_t total = ack.ackedBytes + outcome.lostBytes;
  const double instLoss = total ? static_cast<double>(outcome.lostBytes) /
                                      static_cast<double>(total)
                                : 0.0;
  lossRate_ = 0.8 * lossRate_ + 0.2 * instLoss;
  consecutiveHighLoss_ = lossRate_ > 0.35 ? consecutiveHighLoss_ + 1 : 0;
  if (consecutiveHighLoss_ >= 3) {

    bandwidth_ = std::max<uint64_t>(1, bandwidth_ * 4 / 5);
    consecutiveHighLoss_ = 0;
    if (state_ != BbrState::ProbeRtt) enterProbeRtt(ack.nowUs);
  }
  updateStateMachine(ack.nowUs, outcome);
  updatePacingAndCwnd();
  return outcome;
}

void BbrCongestionControl::onTimeout(uint64_t nowUs) {
  ++timeouts_;
  bandwidth_ = std::max<uint64_t>(1, bandwidth_ * 7 / 10);
  lossRate_ = std::max(lossRate_, 0.5);
  pacingClockUs_ = nowUs;
  rateWindow_.clear();
  windowMaxRate_ = bandwidth_;
  if (timeouts_ >= 2 || state_ == BbrState::ProbeRtt) {
    enterProbeRtt(nowUs);
  } else {
    setState(BbrState::ProbeBw, nowUs);
    probeCycle_ = 2;
    updatePacingAndCwnd();
  }

  cwnd_ = std::max(minCwnd_, std::min(cwnd_, 4 * mss_));
  bytesInFlight_ = std::min(bytesInFlight_, cwnd_);
}

}
}
}
