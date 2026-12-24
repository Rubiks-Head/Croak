#include "croak/scheduler/stream_scheduler.h"

#include <algorithm>
#include <limits>

namespace croak {
namespace scheduler {

StreamScheduler::StreamScheduler(uint64_t windowBytes, ScheduleMode mode)
    : mode_(mode), window_(windowBytes) {}

void StreamScheduler::setMode(ScheduleMode mode) {
  std::lock_guard<std::mutex> lk(mu_);
  mode_ = mode;
}

ScheduleMode StreamScheduler::mode() const {
  std::lock_guard<std::mutex> lk(mu_);
  return mode_;
}

void StreamScheduler::setWeights(std::array<uint64_t, kPriorityCount> weights) {
  std::lock_guard<std::mutex> lk(mu_);
  for (size_t i = 0; i < kPriorityCount; ++i) weights_[i] = std::min<uint64_t>(weights[i], 4096);
}

void StreamScheduler::setQuantumUnit(uint64_t unit) {
  std::lock_guard<std::mutex> lk(mu_);
  quantumUnit_ = std::max<uint64_t>(1, std::min<uint64_t>(unit, 1 << 20));
}

void StreamScheduler::setStarvationLimit(uint64_t bytes) {
  std::lock_guard<std::mutex> lk(mu_);
  starvationLimit_ = bytes;
}

void StreamScheduler::setAutoReplenish(bool on) {
  std::lock_guard<std::mutex> lk(mu_);
  autoReplenish_ = on;
}

void StreamScheduler::setNowUs(uint64_t nowUs) {
  std::lock_guard<std::mutex> lk(mu_);
  nowUs_ = nowUs;
}

uint64_t StreamScheduler::nowUs() const {
  std::lock_guard<std::mutex> lk(mu_);
  return nowUs_;
}

void StreamScheduler::setWindow(uint64_t bytes) {
  std::lock_guard<std::mutex> lk(mu_);
  window_ = bytes;
}

void StreamScheduler::grantWindow(uint64_t bytes) {
  std::lock_guard<std::mutex> lk(mu_);
  window_ = std::min<uint64_t>(window_ + bytes, UINT64_MAX - bytes);
}

uint64_t StreamScheduler::window() const {
  std::lock_guard<std::mutex> lk(mu_);
  return window_;
}

uint64_t StreamScheduler::quantum(uint8_t priority) const {
  const size_t p = std::min<size_t>(priority, kPriorityCount - 1);
  return std::max<uint64_t>(1, quantumUnit_ * weights_[p]);
}

bool StreamScheduler::eligible(const Stream& s) const {
  return s.queuedBytes > 0 && s.credit > 0;
}

void StreamScheduler::activate(uint64_t id) {
  if (std::find(order_.begin(), order_.end(), id) == order_.end()) order_.push_back(id);
}

void StreamScheduler::eraseFromOrder(uint64_t id) {
  auto it = std::find(order_.begin(), order_.end(), id);
  if (it == order_.end()) return;
  const size_t pos = static_cast<size_t>(it - order_.begin());
  order_.erase(it);
  if (order_.empty()) { cursor_ = 0; return; }
  if (cursor_ > pos) --cursor_;
  else if (cursor_ == pos) cursor_ %= order_.size();
  if (cursor_ >= order_.size()) cursor_ = 0;
}

bool StreamScheduler::enqueue(uint64_t streamId, uint64_t bytes, uint8_t priority,
                              bool hasDeadline, uint64_t deadlineUs) {
  if (bytes == 0) return false;
  std::lock_guard<std::mutex> lk(mu_);
  auto res = streams_.emplace(streamId, Stream{});
  if (res.second) res.first->second.credit = defaultCredit_;
  auto& s = res.first->second;
  s.priority = std::min<uint8_t>(priority, kBackgroundPriority);
  s.queuedBytes += bytes;
  s.pending.push_back({bytes, nowUs_, hasDeadline, deadlineUs});
  activate(streamId);
  return true;
}

void StreamScheduler::setStreamCredit(uint64_t streamId, uint64_t bytes) {
  std::lock_guard<std::mutex> lk(mu_);
  streams_[streamId].credit = bytes;
}

void StreamScheduler::grantCredit(uint64_t streamId, uint64_t bytes) {
  std::lock_guard<std::mutex> lk(mu_);
  auto& s = streams_[streamId];
  s.credit = std::min<uint64_t>(s.credit + bytes, UINT64_MAX - bytes);
}

uint64_t StreamScheduler::credit(uint64_t streamId) const {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = streams_.find(streamId);
  return it == streams_.end() ? 0 : it->second.credit;
}

bool StreamScheduler::pickDrr(uint64_t& out) {
  if (order_.empty()) return false;
  const size_t n = order_.size();
  for (size_t i = 0; i < n; ++i) {
    const size_t idx = (cursor_ + i) % n;
    const uint64_t id = order_[idx];
    const Stream& s = streams_[id];
    if (!eligible(s)) continue;
    cursor_ = (idx + 1) % n;
    out = id;
    return true;
  }
  return false;
}

bool StreamScheduler::pickEdf(uint64_t& out) {
  if (order_.empty()) return false;

  bool aged = false;
  for (uint64_t id : order_) {
    const Stream& s = streams_[id];
    if (eligible(s) && s.bytesSinceService >= starvationLimit_) { aged = true; break; }
  }
  bool found = false;
  uint64_t best = 0, bestDeadline = 0, bestWait = 0;
  uint8_t bestPriority = kBackgroundPriority;
  size_t bestIdx = 0;
  const size_t n = order_.size();
  for (size_t i = 0; i < n; ++i) {
    const size_t idx = (cursor_ + i) % n;
    const uint64_t id = order_[idx];
    const Stream& s = streams_[id];
    if (!eligible(s)) continue;
    if (aged && s.bytesSinceService < starvationLimit_) continue;
    const uint64_t deadline = s.pending.front().hasDeadline
                                  ? s.pending.front().deadlineUs
                                  : std::numeric_limits<uint64_t>::max();
    const bool better = aged
        ? (s.bytesSinceService > bestWait ||
           (s.bytesSinceService == bestWait && deadline < bestDeadline))
        : (deadline < bestDeadline ||
           (deadline == bestDeadline &&
            (s.bytesSinceService > bestWait ||
             (s.bytesSinceService == bestWait && s.priority < bestPriority))));
    if (!found || better) {
      found = true;
      best = id;
      bestDeadline = deadline;
      bestWait = s.bytesSinceService;
      bestPriority = s.priority;
      bestIdx = idx;
    }
  }
  if (!found) return false;
  cursor_ = (bestIdx + 1) % n;
  out = best;
  return true;
}

uint64_t StreamScheduler::dispatch(uint64_t id, uint64_t budget, SendGrant& out) {
  Stream& s = streams_[id];
  if (s.pending.empty()) return 0;
  const Chunk head = s.pending.front();
  const uint64_t n = std::min({budget, s.deficit, s.credit, head.bytes});
  if (n == 0) return 0;
  s.pending.pop_front();
  if (head.bytes > n) {
    Chunk rem = head;
    rem.bytes -= n;
    s.pending.push_front(rem);
  }
  s.queuedBytes -= n;
  s.inFlightBytes += n;
  s.offset += n;
  s.deficit -= n;
  s.credit -= n;
  window_ -= n;
  scheduledBytes_ += n;
  s.bytesSinceService = 0;
  s.inflight.push_back({n, head.enqueuedAtUs, head.hasDeadline, head.deadlineUs});
  out = {id, n, s.offset, s.priority, head.hasDeadline, head.deadlineUs};
  return n;
}

SendGrant StreamScheduler::nextSend(uint64_t maxBytes) {
  std::lock_guard<std::mutex> lk(mu_);
  SendGrant grant;
  uint64_t budget = std::min(maxBytes, window_);
  if (budget == 0 || order_.empty()) return grant;

  uint64_t id = 0;
  const bool picked = mode_ == ScheduleMode::EarliestDeadlineFirst ? pickEdf(id) : pickDrr(id);
  if (!picked) return grant;

  Stream& chosen = streams_[id];
  const uint64_t q = quantum(chosen.priority);
  const uint64_t cap = q * 8;
  chosen.deficit = std::min(chosen.deficit + q, cap);
  if (chosen.bytesSinceService >= starvationLimit_) {
    chosen.deficit = std::min(chosen.deficit + q * 2, cap);
    ++starvationBoosts_;
  }
  const uint64_t n = dispatch(id, budget, grant);
  if (n == 0) return grant;
  for (auto& kv : streams_) {
    if (kv.first != id && kv.second.queuedBytes > 0) kv.second.bytesSinceService += n;
  }
  if (streams_[id].pending.empty()) eraseFromOrder(id);
  return grant;
}

uint64_t StreamScheduler::complete(uint64_t streamId, uint64_t bytes) {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = streams_.find(streamId);
  if (it == streams_.end()) return 0;
  Stream& s = it->second;
  const uint64_t total = std::min(bytes, s.inFlightBytes);
  uint64_t left = total;
  while (left > 0 && !s.inflight.empty()) {
    Chunk& c = s.inflight.front();
    const uint64_t n = std::min(left, c.bytes);
    c.bytes -= n;
    left -= n;
    if (c.bytes == 0) {
      if (nowUs_ >= c.enqueuedAtUs) {
        const uint64_t latency = nowUs_ - c.enqueuedAtUs;
        lastLatencyUs_ = latency;
        maxLatencyUs_ = std::max(maxLatencyUs_, latency);
      }
      s.inflight.pop_front();
    }
  }
  s.inFlightBytes -= total;
  completedBytes_ += total;
  if (autoReplenish_) window_ += total;
  return total;
}

uint64_t StreamScheduler::cancel(uint64_t streamId) {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = streams_.find(streamId);
  if (it == streams_.end()) return 0;
  const uint64_t discarded = it->second.queuedBytes + it->second.inFlightBytes;
  cancelledBytes_ += discarded;

  if (autoReplenish_) window_ += it->second.inFlightBytes;
  streams_.erase(it);
  eraseFromOrder(streamId);
  return discarded;
}

uint64_t StreamScheduler::queued(uint64_t streamId) const {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = streams_.find(streamId);
  return it == streams_.end() ? 0 : it->second.queuedBytes;
}

uint64_t StreamScheduler::inFlight(uint64_t streamId) const {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = streams_.find(streamId);
  return it == streams_.end() ? 0 : it->second.inFlightBytes;
}

uint64_t StreamScheduler::totalQueued() const {
  std::lock_guard<std::mutex> lk(mu_);
  uint64_t total = 0;
  for (const auto& kv : streams_) total += kv.second.queuedBytes;
  return total;
}

StreamStats StreamScheduler::stats() const {
  std::lock_guard<std::mutex> lk(mu_);
  StreamStats st;
  st.scheduledBytes = scheduledBytes_;
  st.completedBytes = completedBytes_;
  st.cancelledBytes = cancelledBytes_;
  st.starvationBoosts = starvationBoosts_;
  st.maxLatencyUs = maxLatencyUs_;
  st.lastLatencyUs = lastLatencyUs_;
  st.activeStreams = order_.size();
  for (const auto& kv : streams_) {
    st.queuedBytes += kv.second.queuedBytes;
    st.inFlightBytes += kv.second.inFlightBytes;
  }
  return st;
}

}
}
