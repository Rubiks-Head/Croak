#pragma once

#include "bandwidth/bbr_congestion_control.h"
#include "quic_packet.h"

#include <algorithm>
#include <cstdint>
#include <functional>
#include <limits>
#include <map>
#include <queue>
#include <set>
#include <vector>

namespace croak {
namespace adaptive {
namespace bandwidth {
namespace sim {

struct LinkConfig {
  uint64_t bandwidthBytesPerSec = 8000000;
  uint64_t rttUs = 160000;
  uint64_t queueBytes = 0;
  uint64_t lossPercent = 2;
  uint64_t mss = 1200;
  uint64_t durationUs = 5000000;
  uint64_t seed = 0xC70A5;
};

struct SimResult {
  uint64_t goodputBytes = 0;
  uint64_t steadyGoodputBytes = 0;
  uint64_t wireBytes = 0;
  uint64_t deliveredPackets = 0;
  uint64_t lostPackets = 0;
  uint64_t retransmits = 0;
  uint64_t timeouts = 0;
  uint64_t finalCwnd = 0;
  uint64_t finalRateBytesPerSec = 0;
  uint64_t finalMinRttUs = 0;
  double utilization = 0.0;
};

struct CcAdapter {
  virtual ~CcAdapter() = default;
  virtual void onPacketSent(uint64_t pn, uint64_t nowUs, uint64_t size) = 0;
  virtual std::vector<uint64_t> onAck(uint64_t nowUs, uint64_t size,
                                      uint64_t rttUs, uint64_t pn) = 0;
  virtual std::vector<uint64_t> onTimeout(uint64_t nowUs) = 0;
  virtual bool canSend(uint64_t size) const = 0;
  virtual uint64_t nextSendUs(uint64_t nowUs, uint64_t size) const = 0;
  virtual uint64_t pacingDelayUs(uint64_t size) const = 0;
  virtual uint64_t cwnd() const = 0;
  virtual uint64_t bytesInFlight() const = 0;
  virtual uint64_t rateBytesPerSec() const = 0;
  virtual uint64_t minRttUs() const = 0;
  virtual uint64_t timeouts() const = 0;
};

class BbrAdapter : public CcAdapter {
 public:
  explicit BbrAdapter(uint64_t mss) : cc_(mss) {
    cc_.setProbeRttIntervalUs(20000000);
  }
  BbrCongestionControl& cc() { return cc_; }
  void onPacketSent(uint64_t pn, uint64_t nowUs, uint64_t size) override {
    cc_.onPacketSent(pn, nowUs, size);
  }
  std::vector<uint64_t> onAck(uint64_t nowUs, uint64_t size, uint64_t rttUs,
                              uint64_t pn) override {
    return cc_.onAck(AckInfo{nowUs, size, rttUs, pn, 0}).lostPns;
  }
  std::vector<uint64_t> onTimeout(uint64_t nowUs) override {
    cc_.onTimeout(nowUs);
    return {};
  }
  bool canSend(uint64_t size) const override { return cc_.canSend(size); }
  uint64_t nextSendUs(uint64_t nowUs, uint64_t size) const override {
    return cc_.nextSendUs(nowUs, size);
  }
  uint64_t pacingDelayUs(uint64_t size) const override {
    return cc_.pacingDelayUs(size);
  }
  uint64_t cwnd() const override { return cc_.cwnd(); }
  uint64_t bytesInFlight() const override { return cc_.bytesInFlight(); }
  uint64_t rateBytesPerSec() const override { return cc_.bandwidthBytesPerSec(); }
  uint64_t minRttUs() const override { return cc_.minRttUs(); }
  uint64_t timeouts() const override { return cc_.timeoutCount(); }

 private:
  BbrCongestionControl cc_;
};

class RenoAdapter : public CcAdapter {
 public:
  explicit RenoAdapter(uint64_t mss) : reno_(mss, 333000, 25000) {
    reno_.setHandshakeConfirmed(true);
  }
  quicpkt::Recovery& recovery() { return reno_; }
  void onPacketSent(uint64_t pn, uint64_t nowUs, uint64_t size) override {
    reno_.onPacketSent(pn, nowUs, size, true, true,
                       quicpkt::Space::Application, View{});
  }
  std::vector<uint64_t> onAck(uint64_t nowUs, uint64_t size, uint64_t,
                              uint64_t pn) override {
    (void)size;
    quicpkt::AckFrame ack;
    ack.largestAcked = pn;
    ack.ackDelayUs = 0;
    ack.firstAckRange = 0;
    std::vector<quicpkt::LossEvent> lost;
    reno_.onAckReceived(ack, quicpkt::Space::Application, nowUs, lost, true);
    std::vector<uint64_t> pns;
    for (const auto& ev : lost) pns.push_back(ev.pn);
    return pns;
  }
  std::vector<uint64_t> onTimeout(uint64_t nowUs) override {
    std::vector<quicpkt::LossEvent> probes;
    reno_.onPtoTimeout(nowUs, probes);
    std::vector<uint64_t> pns;
    for (const auto& ev : probes) pns.push_back(ev.pn);
    return pns;
  }
  bool canSend(uint64_t size) const override { return reno_.canSend(size); }
  uint64_t nextSendUs(uint64_t, uint64_t) const override { return 0; }
  uint64_t pacingDelayUs(uint64_t) const override { return 0; }
  uint64_t cwnd() const override { return reno_.cwnd(); }
  uint64_t bytesInFlight() const override { return reno_.bytesInFlight(); }
  uint64_t rateBytesPerSec() const override {
    return reno_.cwnd() * 1000000ULL / std::max<uint64_t>(1, reno_.smoothedRttUs());
  }
  uint64_t minRttUs() const override { return reno_.minRttUs(); }
  uint64_t timeouts() const override { return reno_.ptoCount(); }

 private:
  quicpkt::Recovery reno_;
};

class LinkSimulator {
 public:
  explicit LinkSimulator(const LinkConfig& cfg) : cfg_(cfg) {
    bdp_ = cfg_.bandwidthBytesPerSec * cfg_.rttUs / 1000000ULL;
    queueCap_ = cfg_.queueBytes ? cfg_.queueBytes : 3 * bdp_ / 2;
    oneWayUs_ = cfg_.rttUs / 2;
  }

  SimResult run(CcAdapter& cc, bool timeoutEnabled = true,
                const std::function<void(uint64_t, const CcAdapter&)>& observer = {}) {
    std::priority_queue<Event, std::vector<Event>, EventLess> q;
    uint64_t order = 0;
    push(q, Event{0, order++, Event::kPump, 0, 0, 0, 0, false});
    bool timedOut = false;
    uint64_t nextPtoUs = 0;

    while (!q.empty()) {
      const Event e = q.top();
      q.pop();
      if (e.timeUs > cfg_.durationUs) break;
      if (observer) observer(e.timeUs, cc);
      switch (e.kind) {
        case Event::kPump: {
          if (e.timeUs == pendingPumpUs_) {
            pendingPumpUs_ = std::numeric_limits<uint64_t>::max();
          }
          if (timeoutEnabled && !timedOut && cc.bytesInFlight() > 0 &&
              nextPtoUs != 0 && e.timeUs >= nextPtoUs) {
            timedOut = true;
            ++result_.timeouts;
            const auto retrans = cc.onTimeout(e.timeUs);
            for (uint64_t pn : retrans) retransmit(q, cc, e.timeUs, pn, order);
            if (retrans.empty()) retransmitOldest(q, cc, e.timeUs, order);
            nextPtoUs = e.timeUs + 2 * cfg_.rttUs;
          }
          pump(q, cc, e.timeUs, order);
          break;
        }
        case Event::kDataArrive: {
          if (!deliveredIds_.count(e.dataId)) {
            deliveredIds_.insert(e.dataId);
            result_.goodputBytes += e.size;
            if (e.timeUs >= cfg_.durationUs / 2) result_.steadyGoodputBytes += e.size;
            ++result_.deliveredPackets;
          }
          const uint64_t ackAt = e.timeUs + oneWayUs_;
          push(q, Event{ackAt, order++, Event::kAckArrive, e.pn, e.size,
                        e.sentUs, e.dataId, e.retransmit});
          break;
        }
        case Event::kAckArrive: {
          timedOut = false;
          nextPtoUs = e.timeUs + cfg_.rttUs + cfg_.rttUs / 2;
          const uint64_t rtt = e.timeUs >= e.sentUs ? e.timeUs - e.sentUs : 1;
          const auto lost = cc.onAck(e.timeUs, e.size, rtt, e.pn);
          for (uint64_t pn : lost) retransmit(q, cc, e.timeUs, pn, order);
          pump(q, cc, e.timeUs, order);
          break;
        }
      }
    }
    result_.finalCwnd = cc.cwnd();
    result_.finalRateBytesPerSec = cc.rateBytesPerSec();
    result_.finalMinRttUs = cc.minRttUs();
    const double steadyRate =
        static_cast<double>(result_.steadyGoodputBytes) * 1000000.0 /
        static_cast<double>(std::max<uint64_t>(1, cfg_.durationUs / 2));
    result_.utilization = steadyRate / static_cast<double>(cfg_.bandwidthBytesPerSec);
    return result_;
  }

 private:
  struct Event {
    enum Kind : uint8_t { kPump, kDataArrive, kAckArrive };
    uint64_t timeUs;
    uint64_t order;
    Kind kind;
    uint64_t pn;
    uint64_t size;
    uint64_t sentUs;
    uint64_t dataId;
    bool retransmit;
  };
  struct EventLess {
    bool operator()(const Event& a, const Event& b) const {
      if (a.timeUs != b.timeUs) return a.timeUs > b.timeUs;
      return a.order > b.order;
    }
  };

  static void push(std::priority_queue<Event, std::vector<Event>, EventLess>& q,
                   Event e) { q.push(e); }

  bool randomLoss(uint64_t pn) const {
    uint64_t h = (pn ^ cfg_.seed) * 0x9E3779B97F4A7C15ULL;
    h ^= h >> 30;
    h *= 0xBF58476D1CE4E5B9ULL;
    h ^= h >> 27;
    return h % 100 < cfg_.lossPercent;
  }

  void enqueueWire(std::priority_queue<Event, std::vector<Event>, EventLess>& q,
                   CcAdapter& cc, uint64_t nowUs, uint64_t dataId,
                   uint64_t size, bool retransmit, uint64_t& order) {
    const uint64_t pn = ++nextPn_;
    pnToDataId_[pn] = dataId;
    if (retransmit) ++result_.retransmits;
    const uint64_t txStart = std::max(nowUs, linkFreeUs_);
    const uint64_t backlog = linkFreeUs_ > nowUs
        ? (linkFreeUs_ - nowUs) * cfg_.bandwidthBytesPerSec / 1000000ULL : 0;
    if (backlog + size > queueCap_) {
      ++result_.lostPackets;
      return;
    }
    const uint64_t txEnd = txStart + size * 1000000ULL / cfg_.bandwidthBytesPerSec;
    linkFreeUs_ = txEnd;
    result_.wireBytes += size;
    cc.onPacketSent(pn, nowUs, size);
    if (randomLoss(pn)) {
      ++result_.lostPackets;
      return;
    }
    push(q, Event{txEnd + oneWayUs_, order++, Event::kDataArrive, pn, size,
                  nowUs, dataId, retransmit});
  }

  void retransmit(std::priority_queue<Event, std::vector<Event>, EventLess>& q,
                  CcAdapter& cc, uint64_t nowUs, uint64_t pn, uint64_t& order) {
    auto it = pnToDataId_.find(pn);
    if (it == pnToDataId_.end() || deliveredIds_.count(it->second)) return;
    enqueueWire(q, cc, nowUs, it->second, cfg_.mss, true, order);
  }

  void retransmitOldest(std::priority_queue<Event, std::vector<Event>, EventLess>& q,
                        CcAdapter& cc, uint64_t nowUs, uint64_t& order) {
    if (pnToDataId_.empty()) return;
    auto it = pnToDataId_.begin();
    if (!deliveredIds_.count(it->second)) {
      enqueueWire(q, cc, nowUs, it->second, cfg_.mss, true, order);
    }
  }

  void pump(std::priority_queue<Event, std::vector<Event>, EventLess>& q,
            CcAdapter& cc, uint64_t nowUs, uint64_t& order) {
    uint64_t guard = 0;
    while (cc.canSend(cfg_.mss) && cc.nextSendUs(nowUs, cfg_.mss) <= nowUs &&
           guard++ < 64) {
      const uint64_t dataId = ++nextDataId_;
      enqueueWire(q, cc, nowUs, dataId, cfg_.mss, false, order);
      if (cc.pacingDelayUs(cfg_.mss) > 0 &&
          cc.nextSendUs(nowUs, cfg_.mss) > nowUs) break;
    }
    if (cc.canSend(cfg_.mss)) {
      const uint64_t t = cc.nextSendUs(nowUs, cfg_.mss);

      if (t > nowUs && t < pendingPumpUs_) {
        push(q, Event{t, order++, Event::kPump, 0, 0, 0, 0, false});
        pendingPumpUs_ = t;
      }
    }
  }

  LinkConfig cfg_;
  SimResult result_;
  uint64_t bdp_ = 0, queueCap_ = 0, oneWayUs_ = 0;
  uint64_t nextPn_ = 0, nextDataId_ = 0, linkFreeUs_ = 0;
  uint64_t pendingPumpUs_ = std::numeric_limits<uint64_t>::max();
  std::map<uint64_t, uint64_t> pnToDataId_;
  std::set<uint64_t> deliveredIds_;
};

}
}
}
}
