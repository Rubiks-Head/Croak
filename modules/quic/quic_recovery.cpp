#include "quic_packet.h"
#include "croak/quic.h"
#include <algorithm>
#include <cstdlib>
#include <limits>

namespace croak {
namespace quicpkt {

namespace {

size_t idxOf(Space s) { return static_cast<size_t>(s); }

uint64_t absDiff(uint64_t a, uint64_t b) { return a > b ? a - b : b - a; }

struct InclusiveRange {
  uint64_t smallest;
  uint64_t largest;
};

std::vector<InclusiveRange> expandAckRanges(const AckFrame& f) {
  std::vector<InclusiveRange> ranges;
  uint64_t cur = f.largestAcked;
  const uint64_t low = cur >= f.firstAckRange ? cur - f.firstAckRange : 0;
  ranges.push_back({low, cur});
  if (cur <= f.firstAckRange) return ranges;
  cur -= f.firstAckRange + 1;
  for (const auto& r : f.additionalRanges) {
    if (cur < r.gap || cur - r.gap == 0) break;
    cur -= r.gap + 1;
    const uint64_t end = cur;
    const uint64_t start = end >= r.range ? end - r.range : 0;
    ranges.push_back({start, end});
    if (end <= r.range) break;
    cur = end - r.range - 1;
  }
  return ranges;
}

bool covers(const std::vector<InclusiveRange>& ranges, uint64_t pn) {
  for (const auto& r : ranges) {
    if (pn >= r.smallest && pn <= r.largest) return true;
    if (pn > r.largest) break;
  }
  return false;
}

}

bool encodeAckFrame(const AckFrame& f, Bytes& out) {
  out.clear();
  out.push_back(0x02);
  append(out, writeVarint(f.largestAcked));
  append(out, writeVarint(f.ackDelayUs));
  append(out, writeVarint(f.additionalRanges.size()));
  append(out, writeVarint(f.firstAckRange));
  for (const auto& r : f.additionalRanges) {
    append(out, writeVarint(r.gap));
    append(out, writeVarint(r.range));
  }
  return true;
}

bool decodeAckFrame(View frame, AckFrame& out, size_t* consumed) {
  if (consumed) *consumed = 0;
  if (frame.empty() || (frame[0] != 0x02 && frame[0] != 0x03)) return false;
  size_t pos = 1, used = 0;
  uint64_t count = 0;
  if (!readVarint(frame.sub(pos), out.largestAcked, used)) return false;
  pos += used;
  if (!readVarint(frame.sub(pos), out.ackDelayUs, used)) return false;
  pos += used;
  if (!readVarint(frame.sub(pos), count, used)) return false;
  pos += used;
  if (!readVarint(frame.sub(pos), out.firstAckRange, used)) return false;
  pos += used;
  if (count > frame.size - pos) return false;
  out.additionalRanges.clear();
  for (uint64_t i = 0; i < count; ++i) {
    AckRange r;
    if (!readVarint(frame.sub(pos), r.gap, used)) return false;
    pos += used;
    if (!readVarint(frame.sub(pos), r.range, used)) return false;
    pos += used;
    out.additionalRanges.push_back(r);
  }
  if (frame[0] == 0x03) {
    for (int i = 0; i < 3; ++i) {
      uint64_t ecn = 0;
      if (!readVarint(frame.sub(pos), ecn, used)) return false;
      pos += used;
    }
  }
  if (consumed) *consumed = pos;
  return pos <= frame.size;
}

bool decodeAckFrameExact(View frame, AckFrame& out) {
  size_t consumed = 0;
  return decodeAckFrame(frame, out, &consumed) && consumed == frame.size;
}

Recovery::Recovery(uint64_t maxDatagramSize, uint64_t initialRttUs,
                   uint64_t maxAckDelayUs)
    : maxDatagramSize_(maxDatagramSize ? maxDatagramSize : 1200),
      maxAckDelayUs_(maxAckDelayUs),
      latestRttUs_(initialRttUs),
      smoothedRttUs_(initialRttUs),
      rttvarUs_(initialRttUs / 2),
      minRttUs_(initialRttUs),
      cwnd_(std::min<uint64_t>(10 * (maxDatagramSize ? maxDatagramSize : 1200),
                               std::max<uint64_t>(14720, 2 * (maxDatagramSize ? maxDatagramSize : 1200)))),
      ssthresh_(std::numeric_limits<uint64_t>::max()),
      minCwnd_(2 * (maxDatagramSize ? maxDatagramSize : 1200)) {}

bool Recovery::canSend(uint64_t bytes, bool ptoProbe) const {
  return ptoProbe || bytes <= (cwnd_ > bytesInFlight_ ? cwnd_ - bytesInFlight_ : 0);
}

void Recovery::onRttSample(uint64_t rttUs, uint64_t ackDelayUs,
                           bool handshakeConfirmed) {
  latestRttUs_ = rttUs;
  if (!hasSample_) {
    hasSample_ = true;
    minRttUs_ = rttUs;
    smoothedRttUs_ = rttUs;
    rttvarUs_ = rttUs / 2;
    return;
  }

  const uint64_t delay = handshakeConfirmed ? std::min(ackDelayUs, maxAckDelayUs_)
                                            : ackDelayUs;
  const uint64_t adjusted = rttUs > minRttUs_ + delay ? rttUs - delay : minRttUs_;
  minRttUs_ = std::min(minRttUs_, rttUs);
  smoothedRttUs_ = (7 * smoothedRttUs_ + adjusted) / 8;
  rttvarUs_ = (3 * rttvarUs_ + absDiff(smoothedRttUs_, adjusted)) / 4;
}

uint64_t Recovery::ptoUs(Space space) const {
  if (!hasSample_) {
    const uint64_t factor = uint64_t{1} << std::min<uint64_t>(ptoCount_, 24);
    return std::min(3 * kInitialRttUs * factor, uint64_t{1} << 50);
  }

  const uint64_t ackDelay =
      (space == Space::Initial || space == Space::Handshake) ? 0 : maxAckDelayUs_;
  uint64_t base = smoothedRttUs_ + std::max(4 * rttvarUs_, kGranularityUs) + ackDelay;
  base = std::max(base, kGranularityUs);
  const uint64_t factor = uint64_t{1} << std::min<uint64_t>(ptoCount_, 24);
  return std::min(base * factor, uint64_t{1} << 50);
}

void Recovery::updatePtoArm(uint64_t nowUs) {
  ptoArmed_ = false;
  ptoDeadlineUs_ = 0;
  (void)nowUs;
  for (size_t i = 0; i < 3; ++i) {
    if (i == idxOf(Space::Application) && !handshakeConfirmed_) continue;
    if (!hasLastAckEliciting_[i]) continue;
    bool hasUnacked = false;
    for (const auto& kv : sent_[static_cast<Space>(i)]) {
      if (kv.second.ackEliciting) { hasUnacked = true; break; }
    }
    if (!hasUnacked) continue;
    const uint64_t deadline = lastAckElicitingUs_[i] + ptoUs(static_cast<Space>(i));
    if (!ptoArmed_ || deadline < ptoDeadlineUs_) {
      ptoDeadlineUs_ = deadline;
      ptoArmed_ = true;
    }
  }
}

bool Recovery::ptoArmed() const { return ptoArmed_; }
bool Recovery::ptoExpired(uint64_t nowUs) const {
  return ptoArmed_ && nowUs >= ptoDeadlineUs_;
}

void Recovery::onPacketSent(uint64_t pn, uint64_t nowUs, uint64_t size,
                            bool ackEliciting, bool inFlight, Space space,
                            View frames) {
  SentPacket p;
  p.pn = pn;
  p.timeSentUs = nowUs;
  p.size = size;
  p.ackEliciting = ackEliciting;
  p.inFlight = inFlight;
  p.frames.assign(frames.data, frames.data + frames.size);
  auto& map = sent_[space];
  const auto prev = map.find(pn);
  if (prev != map.end() && prev->second.inFlight && bytesInFlight_ >= prev->second.size)
    bytesInFlight_ -= prev->second.size;
  map[pn] = std::move(p);
  if (inFlight) bytesInFlight_ += size;
  if (ackEliciting) {
    lastAckElicitingUs_[idxOf(space)] = nowUs;
    hasLastAckEliciting_[idxOf(space)] = true;
  }
  ++largestSentOrder_;
  updatePtoArm(nowUs);
}

void Recovery::exitRecoveryIfDone(uint64_t sentTimeUs) {
  if (!recoveryActive_ || sentTimeUs <= recoveryEndSentTimeUs_) return;
  recoveryActive_ = false;
  ccState_ = cwnd_ < ssthresh_ ? CcState::SlowStart : CcState::CongestionAvoidance;
}

void Recovery::onCongestionEvent(uint64_t nowUs) {
  (void)nowUs;
  if (recoveryActive_) return;
  ssthresh_ = std::max(cwnd_ / 2, minCwnd_);
  cwnd_ = ssthresh_;
  ccState_ = CcState::Recovery;
  recoveryActive_ = true;
}

void Recovery::enterPersistentCongestion() {

  cwnd_ = minCwnd_;
  ssthresh_ = minCwnd_;
  ccState_ = CcState::SlowStart;
  recoveryActive_ = false;
  if (hasSample_) minRttUs_ = smoothedRttUs_;
  ptoCount_ = 0;
}

uint64_t Recovery::ackedBytes(Space space, const AckFrame& ack) const {
  const auto ranges = expandAckRanges(ack);
  uint64_t total = 0;
  auto it = sent_.find(space);
  if (it == sent_.end()) return 0;
  for (const auto& kv : it->second) {
    if (kv.second.inFlight && covers(ranges, kv.first)) total += kv.second.size;
  }
  return total;
}

void Recovery::onAckReceived(const AckFrame& ack, Space space, uint64_t nowUs,
                             std::vector<LossEvent>& lost,
                             bool handshakeConfirmed) {
  const size_t si = idxOf(space);
  const auto ranges = expandAckRanges(ack);
  std::vector<uint64_t> newlyAcked;
  bool largestNew = false, anyAckEliciting = false;
  uint64_t largestNewSentUs = 0;
  auto it = sent_.find(space);
  if (it != sent_.end()) {
    for (const auto& kv : it->second) {
      if (!covers(ranges, kv.first)) continue;
      newlyAcked.push_back(kv.first);
      if (kv.second.ackEliciting) anyAckEliciting = true;
      if (kv.first == ack.largestAcked) {
        largestNew = true;
        largestNewSentUs = kv.second.timeSentUs;
      }
      if (kv.second.timeSentUs > largestNewSentUs) {
        largestNewSentUs = kv.second.timeSentUs;
      }
    }
  }

  if (largestNew && anyAckEliciting && nowUs >= largestNewSentUs) {
    onRttSample(nowUs - largestNewSentUs, ack.ackDelayUs, handshakeConfirmed);
    if (space != Space::Initial || handshakeConfirmed) ptoCount_ = 0;
  }
  if (ack.largestAcked > largestAcked_[si] || !hasAcked_[si]) {
    largestAcked_[si] = ack.largestAcked;
    hasAcked_[si] = true;
  }

  const uint64_t bytes = ackedBytes(space, ack);
  exitRecoveryIfDone(largestNewSentUs);
  if (ccState_ == CcState::SlowStart) {
    cwnd_ += bytes;
  } else if (ccState_ == CcState::CongestionAvoidance && cwnd_ > 0) {
    cwnd_ += maxDatagramSize_ * bytes / cwnd_;
  }
  cwnd_ = std::max(cwnd_, minCwnd_);

  const uint64_t timeThreshold =
      std::max((kTimeThresholdNum * std::max(smoothedRttUs_, latestRttUs_)) /
                   kTimeThresholdDen,
               kGranularityUs);
  uint64_t firstLostUs = 0, lastLostUs = 0;
  if (it != sent_.end()) {
    for (auto kv = it->second.begin(); kv != it->second.end();) {
      const SentPacket& p = kv->second;
      if (covers(ranges, p.pn)) { ++kv; continue; }
      const bool byPackets =
          hasAcked_[si] && p.pn < largestAcked_[si] &&
          largestAcked_[si] - p.pn >= kPacketThreshold;
      const bool byTime =
          hasAcked_[si] && p.pn < largestAcked_[si] &&
          nowUs >= p.timeSentUs && nowUs - p.timeSentUs >= timeThreshold;
      if (byPackets || byTime) {
        if (p.inFlight) bytesInFlight_ -= p.size;
        if (p.ackEliciting) {
          LossEvent ev;
          ev.pn = p.pn;
          ev.space = space;
          ev.frames = p.frames;
          lost.push_back(std::move(ev));
          if (firstLostUs == 0 || p.timeSentUs < firstLostUs) firstLostUs = p.timeSentUs;
          if (p.timeSentUs > lastLostUs) lastLostUs = p.timeSentUs;
        }
        kv = it->second.erase(kv);
      } else {
        ++kv;
      }
    }
  }
  if (!lost.empty()) onCongestionEvent(nowUs);

  if (firstLostUs != 0 && lastLostUs > firstLostUs) {
    const uint64_t duration =
        (smoothedRttUs_ + std::max(4 * rttvarUs_, kGranularityUs) + maxAckDelayUs_) *
        kPersistentCongestionThreshold;
    if (lastLostUs - firstLostUs >= duration) {
      bool ackedInSpan = false;
      for (uint64_t pn : newlyAcked) {
        const auto f = sent_[space].find(pn);

        if (f != sent_[space].end() &&
            f->second.timeSentUs >= firstLostUs &&
            f->second.timeSentUs <= lastLostUs) {
          ackedInSpan = true;
          break;
        }
      }
      if (!ackedInSpan) enterPersistentCongestion();
    }
  }

  if (it != sent_.end()) {
    for (uint64_t pn : newlyAcked) {
      auto f = it->second.find(pn);
      if (f != it->second.end()) {
        if (f->second.inFlight) bytesInFlight_ -= f->second.size;
        it->second.erase(f);
      }
    }
  }
  updatePtoArm(nowUs);
}

void Recovery::onPtoTimeout(uint64_t nowUs, std::vector<LossEvent>& probes) {

  ++ptoCount_;
  for (size_t i = 0; i < 3; ++i) {
    if (i == idxOf(Space::Application) && !handshakeConfirmed_) continue;
    const Space s = static_cast<Space>(i);
    auto it = sent_.find(s);
    if (it == sent_.end() || it->second.empty()) continue;
    for (auto kv = it->second.rbegin(); kv != it->second.rend(); ++kv) {
      if (kv->second.ackEliciting) {
        LossEvent ev;
        ev.pn = kv->first;
        ev.space = s;
        ev.frames = kv->second.frames;
        probes.push_back(std::move(ev));
        lastAckElicitingUs_[i] = nowUs;
        hasLastAckEliciting_[i] = true;
        break;
      }
    }
  }
  if (probes.empty()) {

    ptoArmed_ = false;
    return;
  }
  updatePtoArm(nowUs);
}

void Recovery::discardSpace(Space space) {
  auto it = sent_.find(space);
  if (it != sent_.end()) {
    for (const auto& kv : it->second) {
      if (kv.second.inFlight) bytesInFlight_ -= kv.second.size;
    }
    sent_.erase(it);
  }
  const size_t si = idxOf(space);
  lastAckElicitingUs_[si] = 0;
  hasLastAckEliciting_[si] = false;
  largestAcked_[si] = 0;
  hasAcked_[si] = false;
  ptoCount_ = 0;
  updatePtoArm(0);
}

}
}
