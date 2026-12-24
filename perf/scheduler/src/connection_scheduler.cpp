#include "croak/scheduler/connection_scheduler.h"

#include <algorithm>

namespace croak {
namespace scheduler {

ConnectionScheduler::ConnectionScheduler(ScoreWeights weights) : weights_(weights) {}

bool ConnectionScheduler::addSession(const SessionHealth& h) {
  if (h.id.empty()) return false;
  std::lock_guard<std::mutex> lk(mu_);
  if (!sessions_.emplace(h.id, h).second) return false;
  rebalanceLocked(nullptr);
  return true;
}

size_t ConnectionScheduler::updateHealth(const SessionHealth& h) {
  if (h.id.empty()) return 0;
  std::lock_guard<std::mutex> lk(mu_);
  auto it = sessions_.find(h.id);
  if (it == sessions_.end()) {
    sessions_.emplace(h.id, h);
  } else {
    it->second = h;
  }
  return rebalanceLocked(nullptr);
}

size_t ConnectionScheduler::removeSession(const std::string& id) {
  std::lock_guard<std::mutex> lk(mu_);
  if (sessions_.erase(id) == 0) return 0;
  return rebalanceLocked(nullptr);
}

void ConnectionScheduler::setWeights(ScoreWeights w) {
  std::lock_guard<std::mutex> lk(mu_);
  weights_ = w;
  rebalanceLocked(nullptr);
}

void ConnectionScheduler::setScales(uint64_t rttScaleUs, double loadScale,
                                    uint64_t idleScaleUs) {
  std::lock_guard<std::mutex> lk(mu_);
  rttScaleUs_ = std::max<uint64_t>(1, rttScaleUs);
  loadScale_ = std::max(1e-3, loadScale);
  idleScaleUs_ = std::max<uint64_t>(1, idleScaleUs);
  rebalanceLocked(nullptr);
}

void ConnectionScheduler::setMaxErrorRate(double rate) {
  std::lock_guard<std::mutex> lk(mu_);
  maxErrorRate_ = std::max(0.0, std::min(1.0, rate));
  rebalanceLocked(nullptr);
}

void ConnectionScheduler::setRebalanceDelta(double delta) {
  std::lock_guard<std::mutex> lk(mu_);
  rebalanceDelta_ = std::max(0.0, delta);
}

void ConnectionScheduler::setAutoPinFlows(bool on) {
  std::lock_guard<std::mutex> lk(mu_);
  autoPinFlows_ = on;
}

void ConnectionScheduler::setPinned(const std::string& id, bool pinned) {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = sessions_.find(id);
  if (it == sessions_.end()) return;
  it->second.pinned = pinned;
  rebalanceLocked(nullptr);
}

void ConnectionScheduler::pinFlow(const std::string& flowKey, const std::string& sessionId) {
  if (flowKey.empty()) return;
  std::lock_guard<std::mutex> lk(mu_);
  if (sessionId.empty()) {
    pins_.erase(flowKey);
    pinRebalanced_.erase(flowKey);
    return;
  }
  auto it = sessions_.find(sessionId);
  if (it == sessions_.end() || !eligible(it->second)) return;
  pins_[flowKey] = sessionId;
  pinRebalanced_[flowKey] = false;
}

bool ConnectionScheduler::unpinFlow(const std::string& flowKey) {
  std::lock_guard<std::mutex> lk(mu_);
  pinRebalanced_.erase(flowKey);
  return pins_.erase(flowKey) == 1;
}

void ConnectionScheduler::clearPins() {
  std::lock_guard<std::mutex> lk(mu_);
  pins_.clear();
  pinRebalanced_.clear();
}

bool ConnectionScheduler::eligible(const SessionHealth& h) const {
  if (!h.healthy || h.id.empty()) return false;
  if (h.capacity != 0 && h.inFlight >= h.capacity) return false;
  const double rate = h.requests > 0
                          ? std::min(1.0, static_cast<double>(h.errors) / h.requests)
                          : (h.errors > 0 ? 1.0 : 0.0);
  return rate < maxErrorRate_;
}

SessionScore ConnectionScheduler::score(const SessionHealth& h) const {
  SessionScore s;
  s.id = h.id;
  s.pinned = h.pinned;
  if (!eligible(h)) return s;
  const double rate = h.requests > 0
                          ? std::min(1.0, static_cast<double>(h.errors) / h.requests)
                          : (h.errors > 0 ? 1.0 : 0.0);
  s.rttTerm = 100.0 / (1.0 + static_cast<double>(h.rttUs) / rttScaleUs_);
  s.loadTerm = 100.0 / (1.0 + static_cast<double>(h.inFlight) / loadScale_);
  s.errorTerm = 100.0 / (1.0 + 5.0 * rate);
  s.idleTerm = 100.0 / (1.0 + static_cast<double>(h.idleUs) / idleScaleUs_);
  s.score = weights_.rtt * s.rttTerm + weights_.load * s.loadTerm +
            weights_.error * s.errorTerm + weights_.idle * s.idleTerm;
  s.eligible = true;
  return s;
}

std::string ConnectionScheduler::bestSession(double* scoreOut) const {
  bool anyAdminPin = false;
  for (const auto& kv : sessions_) {
    if (kv.second.pinned && eligible(kv.second)) { anyAdminPin = true; break; }
  }
  std::string best;
  double bestScore = -1.0;
  for (const auto& kv : sessions_) {
    if (!eligible(kv.second)) continue;
    if (anyAdminPin && !kv.second.pinned) continue;
    const double sc = score(kv.second).score;
    if (sc > bestScore) { bestScore = sc; best = kv.first; }
  }
  if (scoreOut) *scoreOut = bestScore < 0.0 ? 0.0 : bestScore;
  return best;
}

size_t ConnectionScheduler::rebalanceLocked(std::vector<std::string>* moved) {
  std::vector<std::string> local;
  if (!moved) moved = &local;
  bool anyAdminPin = false;
  for (const auto& kv : sessions_) {
    if (kv.second.pinned && eligible(kv.second)) { anyAdminPin = true; break; }
  }
  double bestScore = 0.0;
  const std::string best = bestSession(&bestScore);
  for (auto it = pins_.begin(); it != pins_.end();) {
    const auto sit = sessions_.find(it->second);
    const bool invalid = best.empty() || sit == sessions_.end() || !eligible(sit->second);
    const double curScore = sit == sessions_.end() ? 0.0 : score(sit->second).score;
    const bool stale = !invalid && !sit->second.pinned &&
                       (anyAdminPin || bestScore - curScore > rebalanceDelta_);
    if (!invalid && !stale) { ++it; continue; }
    moved->push_back(it->first);
    if (best.empty()) {
      pinRebalanced_.erase(it->first);
      it = pins_.erase(it);
    } else {
      it->second = best;
      pinRebalanced_[it->first] = true;
      ++it;
    }
  }
  rebalanceCount_ += moved->size();
  return moved->size();
}

Selection ConnectionScheduler::select(const std::string& flowKey) {
  std::lock_guard<std::mutex> lk(mu_);
  std::vector<std::string> moved;
  rebalanceLocked(&moved);
  double bestScore = 0.0;
  const std::string best = bestSession(&bestScore);
  Selection sel;
  if (best.empty()) { pinRebalanced_.clear(); return sel; }
  if (!flowKey.empty()) {
    auto it = pins_.find(flowKey);
    if (it != pins_.end()) {
      sel.sessionId = it->second;
      sel.score = score(sessions_.at(it->second)).score;
      sel.pinned = true;
      sel.rebalanced = pinRebalanced_[flowKey];
      pinRebalanced_[flowKey] = false;
      return sel;
    }
    if (autoPinFlows_) {
      pins_[flowKey] = best;
      pinRebalanced_[flowKey] = false;
    }
  }
  sel.rebalanced = !moved.empty();
  sel.sessionId = best;
  sel.score = bestScore;
  sel.pinned = !flowKey.empty() && autoPinFlows_;
  return sel;
}

std::vector<SessionScore> ConnectionScheduler::scores() const {
  std::lock_guard<std::mutex> lk(mu_);
  std::vector<SessionScore> out;
  out.reserve(sessions_.size());
  for (const auto& kv : sessions_) out.push_back(score(kv.second));
  std::sort(out.begin(), out.end(), [](const SessionScore& a, const SessionScore& b) {
    return a.score != b.score ? a.score > b.score : a.id < b.id;
  });
  return out;
}

size_t ConnectionScheduler::rebalance() {
  std::lock_guard<std::mutex> lk(mu_);
  return rebalanceLocked(nullptr);
}

size_t ConnectionScheduler::pinnedFlowCount() const {
  std::lock_guard<std::mutex> lk(mu_);
  return pins_.size();
}

std::string ConnectionScheduler::pinnedFlow(const std::string& flowKey) const {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = pins_.find(flowKey);
  return it == pins_.end() ? std::string() : it->second;
}

size_t ConnectionScheduler::sessionCount() const {
  std::lock_guard<std::mutex> lk(mu_);
  return sessions_.size();
}

}
}
