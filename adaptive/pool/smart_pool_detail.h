#pragma once

#include "smart_pool.h"

#include <algorithm>
#include <utility>

namespace croak {
namespace adaptive {
namespace pool {

template <typename K, typename V>
SmartPool<K, V>::Lease::Lease(Lease&& other) noexcept
    : pool_(other.pool_), key_(std::move(other.key_)), id_(other.id_),
      value_(std::move(other.value_)), active_(other.active_) {
  other.active_ = false;
}

template <typename K, typename V>
typename SmartPool<K, V>::Lease& SmartPool<K, V>::Lease::operator=(Lease&& other) noexcept {
  if (this != &other) reset();
  pool_ = other.pool_;
  key_ = std::move(other.key_);
  id_ = other.id_;
  value_ = std::move(other.value_);
  active_ = other.active_;
  other.active_ = false;
  return *this;
}

template <typename K, typename V>
SmartPool<K, V>::Lease::~Lease() { reset(); }

template <typename K, typename V>
void SmartPool<K, V>::Lease::finish_(bool ok) {
  if (!active_) return;
  active_ = false;
  auto* p = pool_;
  auto key = key_;
  const uint64_t id = id_;
  auto value = value_;
  pool_ = nullptr;
  id_ = 0;
  value_.reset();
  p->releaseLease_(key, id, ok, value);
}

template <typename K, typename V>
void SmartPool<K, V>::Lease::reset() { finish_(true); }

template <typename K, typename V>
void SmartPool<K, V>::Lease::markSuccess() { finish_(true); }

template <typename K, typename V>
void SmartPool<K, V>::Lease::markFailure() { finish_(false); }

template <typename K, typename V>
SmartPool<K, V>::Lease::Lease(SmartPool* pool, K key, uint64_t id, std::shared_ptr<V> value)
    : pool_(pool), key_(std::move(key)), id_(id), value_(std::move(value)), active_(true) {}

template <typename K, typename V>
SmartPool<K, V>::SmartPool(Config config) : cfg_(std::move(config)) {}

template <typename K, typename V>
SmartPool<K, V>::~SmartPool() { clear(); }

template <typename K, typename V>
std::string& SmartPool<K, V>::ignoredError() {
  static std::string s;
  return s;
}

template <typename K, typename V>
uint64_t SmartPool<K, V>::nowUs() const {
  if (cfg_.clock) return cfg_.clock();
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now().time_since_epoch()).count());
}

template <typename K, typename V>
void SmartPool<K, V>::dispose_(const std::vector<std::shared_ptr<V>>& trash) const {
  if (!cfg_.disposer) return;
  for (const auto& v : trash) if (v) cfg_.disposer(*v);
}

template <typename K, typename V>
typename SmartPool<K, V>::KeyState& SmartPool<K, V>::stateLocked(const K& key) {
  return keyStates_[key];
}

template <typename K, typename V>
std::size_t SmartPool<K, V>::countForKeyLocked(const K& key) const {
  auto it = byKey_.find(key);
  return it == byKey_.end() ? 0 : it->second.size();
}

template <typename K, typename V>
std::size_t SmartPool<K, V>::countStandbyLocked(const K& key) const {
  auto it = byKey_.find(key);
  if (it == byKey_.end()) return 0;
  std::size_t n = 0;
  for (const auto& e : it->second) if (e->standby) ++n;
  return n;
}

template <typename K, typename V>
void SmartPool<K, V>::eraseEntryLocked(const EntryPtr& e, std::vector<std::shared_ptr<V>>* trash) {

  trash->push_back(e->value);
  auto kit = byKey_.find(e->key);
  if (kit != byKey_.end()) {
    auto& vec = kit->second;
    vec.erase(std::remove(vec.begin(), vec.end(), e), vec.end());
    if (vec.empty()) byKey_.erase(kit);
  }
  ++stats_.evictions;
}

template <typename K, typename V>
std::size_t SmartPool<K, V>::sweepLocked(uint64_t now, std::vector<std::shared_ptr<V>>* trash) {
  if (cfg_.idleTtlUs == 0) return 0;
  std::size_t removed = 0;
  for (auto it = byId_.begin(); it != byId_.end();) {
    const EntryPtr& e = it->second;
    const bool expired = e->inFlight == 0 && !e->standby && !e->probe &&
                         (now >= e->lastUsedUs && now - e->lastUsedUs >= cfg_.idleTtlUs);
    if (expired) {
      eraseEntryLocked(e, trash);
      ++stats_.idleEvictions;
      ++removed;
      it = byId_.erase(it);
    } else {
      ++it;
    }
  }
  return removed;
}

template <typename K, typename V>
std::shared_ptr<V> SmartPool<K, V>::evictLruLocked(std::vector<std::shared_ptr<V>>* trash) {
  EntryPtr victim;
  for (const auto& kv : byId_) {
    const EntryPtr& e = kv.second;
    if (e->inFlight != 0 || e->probe) continue;
    if (!victim || e->seq < victim->seq) victim = e;
  }
  if (!victim) return nullptr;
  std::shared_ptr<V> val = victim->value;
  eraseEntryLocked(victim, trash);
  byId_.erase(victim->id);
  ++stats_.lruEvictions;
  return val;
}

template <typename K, typename V>
typename SmartPool<K, V>::EntryPtr SmartPool<K, V>::findIdleLocked(
    const K& key, uint64_t now, std::vector<std::shared_ptr<V>>* trash) {
  auto it = byKey_.find(key);
  if (it == byKey_.end()) return nullptr;
  const std::vector<EntryPtr> snapshot = it->second;
  EntryPtr standby;
  for (const EntryPtr& e : snapshot) {
    const bool expired = e->inFlight == 0 && !e->standby && cfg_.idleTtlUs > 0 &&
                         now >= e->lastUsedUs && now - e->lastUsedUs >= cfg_.idleTtlUs;
    const bool invalid = e->inFlight == 0 && cfg_.validator && !cfg_.validator(*e->value);
    if (expired || invalid) {
      eraseEntryLocked(e, trash);
      byId_.erase(e->id);
      if (expired) ++stats_.idleEvictions;
      continue;
    }
    if (e->inFlight == 0 && !e->probe) {
      if (e->standby) { if (!standby) standby = e; }
      else return e;
    }
  }
  if (standby && byId_.count(standby->id)) { standby->standby = false; return standby; }
  return nullptr;
}

template <typename K, typename V>
void SmartPool<K, V>::evictIdleForKeyLocked(const K& key,
                                           std::vector<std::shared_ptr<V>>* trash) {
  auto it = byKey_.find(key);
  if (it == byKey_.end()) return;
  const std::vector<EntryPtr> snapshot = it->second;
  for (const EntryPtr& e : snapshot) {
    if (e->inFlight == 0 && byId_.count(e->id)) {
      eraseEntryLocked(e, trash);
      byId_.erase(e->id);
    }
  }
}

template <typename K, typename V>
bool SmartPool<K, V>::reserveSlotLocked(const K& key, KeyState& ks, bool probe,
                                        std::vector<std::shared_ptr<V>>* trash,
                                        std::string& error) {
  if (cfg_.maxPerKey > 0 && countForKeyLocked(key) + ks.creating >= cfg_.maxPerKey) {
    error = "smart_pool: per-key connection limit";
    return false;
  }
  while (cfg_.maxTotal > 0 && byId_.size() + creatingTotal_ >= cfg_.maxTotal) {
    if (!evictLruLocked(trash)) {
      error = "smart_pool: max total capacity reached";
      return false;
    }
  }
  ++creatingTotal_;
  ++ks.creating;
  if (probe) ++ks.probesInFlight;
  return true;
}

template <typename K, typename V>
void SmartPool<K, V>::releaseReservationLocked(KeyState& ks) {
  if (creatingTotal_ > 0) --creatingTotal_;
  if (ks.creating > 0) --ks.creating;
}

template <typename K, typename V>
typename SmartPool<K, V>::EntryPtr SmartPool<K, V>::commitEntryLocked(
    const K& key, KeyState& ks, std::shared_ptr<V> value, bool probe,
    bool standby, bool leased, uint64_t now) {
  if (standby && ks.warmTarget > 0 && countStandbyLocked(key) >= ks.warmTarget) standby = false;
  auto e = std::make_shared<Entry>();
  e->key = key;
  e->value = std::move(value);
  e->id = nextId_++;
  e->lastUsedUs = now;
  e->seq = ++seq_;
  e->inFlight = leased ? 1 : 0;
  e->probe = probe;
  e->standby = standby;
  byId_[e->id] = e;
  byKey_[key].push_back(e);
  return e;
}

template <typename K, typename V>
typename SmartPool<K, V>::Lease SmartPool<K, V>::makeLeaseLocked(const K& key, const EntryPtr& e) {
  return Lease(this, key, e->id, e->value);
}

template <typename K, typename V>
void SmartPool<K, V>::onFailureLocked(const K& key, KeyState& ks, uint64_t now,
                                      std::vector<std::shared_ptr<V>>* trash) {
  if (ks.health == Health::Closed) {
    if (++ks.failures >= cfg_.failureThreshold) {
      ks.health = Health::Open;
      ks.openedAtUs = now;
      ks.probesInFlight = 0;
      ks.halfOpenSuccesses = 0;
      ++stats_.circuitOpens;
      evictIdleForKeyLocked(key, trash);
    }
  } else if (ks.health == Health::HalfOpen) {
    ks.health = Health::Open;
    ks.openedAtUs = now;
    ks.probesInFlight = 0;
    ks.halfOpenSuccesses = 0;
    ++stats_.circuitOpens;
    evictIdleForKeyLocked(key, trash);
  }
}

template <typename K, typename V>
void SmartPool<K, V>::onSuccessLocked(KeyState& ks, bool wasProbe) {
  if (ks.health == Health::HalfOpen) {
    if (wasProbe && ++ks.halfOpenSuccesses >= cfg_.halfOpenProbes) {
      ks.health = Health::Closed;
      ks.failures = 0;
      ks.probesInFlight = 0;
    }
  } else if (ks.health == Health::Closed) {
    ks.failures = 0;
  }
}

template <typename K, typename V>
void SmartPool<K, V>::releaseLease_(const K& key, uint64_t id, bool ok,
                                    const std::shared_ptr<V>& value) {
  (void)value;
  std::vector<std::shared_ptr<V>> trash;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = byId_.find(id);
    if (it == byId_.end()) return;
    EntryPtr e = it->second;
    const uint64_t now = nowUs();
    if (e->inFlight > 0) --e->inFlight;
    e->lastUsedUs = now;
    e->seq = ++seq_;
    const bool invalid = cfg_.validator && !cfg_.validator(*e->value);
    if (!ok || invalid) {
      const bool wasProbe = e->probe;
      eraseEntryLocked(e, &trash);
      byId_.erase(e->id);
      KeyState& ks = stateLocked(key);
      if (wasProbe && ks.probesInFlight > 0) --ks.probesInFlight;
      onFailureLocked(key, ks, now, &trash);
    } else {
      KeyState& ks = stateLocked(key);
      const bool wasProbe = e->probe;
      if (wasProbe) {
        e->probe = false;
        if (ks.probesInFlight > 0) --ks.probesInFlight;
      }
      onSuccessLocked(ks, wasProbe);
    }
  }
  dispose_(trash);
}

}
}
}
