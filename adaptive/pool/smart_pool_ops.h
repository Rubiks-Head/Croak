#pragma once

#include "smart_pool.h"

namespace croak {
namespace adaptive {
namespace pool {

template <typename K, typename V>
typename SmartPool<K, V>::Lease SmartPool<K, V>::acquire(const K& key, std::string& error) {
  error.clear();
  if (!cfg_.factory) { error = "smart_pool: factory not configured"; return {}; }
  std::vector<std::shared_ptr<V>> trash;
  bool reserved = false;
  bool probe = false;
  Lease out;
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (closed_) {
      error = "smart_pool: closed";
    } else {
      const uint64_t now = nowUs();
      sweepLocked(now, &trash);
      KeyState& ks = stateLocked(key);
      bool allowed = true;
      if (ks.health == Health::Open) {
        if (now < ks.openedAtUs || now - ks.openedAtUs < cfg_.circuitCooldownUs) {
          ++stats_.circuitRejections;
          error = "smart_pool: circuit open";
          allowed = false;
        } else {
          ks.health = Health::HalfOpen;
          ks.probesInFlight = 0;
          ks.halfOpenSuccesses = 0;
        }
      }
      probe = ks.health == Health::HalfOpen;
      if (allowed && probe && ks.probesInFlight >= cfg_.halfOpenProbes) {
        ++stats_.circuitRejections;
        error = "smart_pool: half-open probe in flight";
        allowed = false;
      }
      EntryPtr idle;
      if (allowed && !probe) idle = findIdleLocked(key, now, &trash);
      if (allowed && idle) {
        idle->inFlight = 1;
        idle->standby = false;
        idle->lastUsedUs = now;
        idle->seq = ++seq_;
        ++stats_.hits;
        out = makeLeaseLocked(key, idle);
      } else if (allowed) {
        reserved = reserveSlotLocked(key, ks, probe, &trash, error);
      }
    }
  }
  dispose_(trash);
  if (out || !reserved) return out;

  std::string ferr;
  std::shared_ptr<V> created = cfg_.factory(key, ferr);
  std::vector<std::shared_ptr<V>> failTrash;
  {
    std::lock_guard<std::mutex> lk(mu_);
    KeyState& ks = stateLocked(key);
    releaseReservationLocked(ks);
    if (!created) {
      if (probe && ks.probesInFlight > 0) --ks.probesInFlight;
      ++stats_.factoryFailures;
      onFailureLocked(key, ks, nowUs(), &failTrash);
      error = ferr.empty() ? "smart_pool: factory failed" : ferr;
    } else {
      EntryPtr e = commitEntryLocked(key, ks, std::move(created), probe, false, true, nowUs());
      ++stats_.misses;
      out = makeLeaseLocked(key, e);
    }
  }
  dispose_(failTrash);
  return out;
}

template <typename K, typename V>
std::size_t SmartPool<K, V>::preWarm(const K& key, std::size_t count, std::string& error) {
  error.clear();
  std::size_t made = 0;
  for (std::size_t i = 0; i < count; ++i) {
    std::vector<std::shared_ptr<V>> trash;
    bool reserved = false;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (closed_) { error = "smart_pool: closed"; break; }
      const uint64_t now = nowUs();
      sweepLocked(now, &trash);
      KeyState& ks = stateLocked(key);
      if (ks.health != Health::Closed) {
        error = "smart_pool: circuit prevents pre-warm";
        break;
      }
      reserved = reserveSlotLocked(key, ks, false, &trash, error);
    }
    dispose_(trash);
    if (!reserved) break;
    std::string ferr;
    std::shared_ptr<V> created = cfg_.factory(key, ferr);
    const bool ok = created != nullptr;
    std::vector<std::shared_ptr<V>> failTrash;
    {
      std::lock_guard<std::mutex> lk(mu_);
      KeyState& ks = stateLocked(key);
      releaseReservationLocked(ks);
      if (!ok) {
        ++stats_.factoryFailures;
        onFailureLocked(key, ks, nowUs(), &failTrash);
        error = ferr.empty() ? "smart_pool: pre-warm failed" : ferr;
      } else {
        commitEntryLocked(key, ks, std::move(created), false, true, false, nowUs());
        ++stats_.misses;
        ++stats_.warmStandbys;
        ++made;
      }
    }
    dispose_(failTrash);
    if (!ok) break;
  }
  return made;
}

template <typename K, typename V>
void SmartPool<K, V>::setWarmStandby(const K& key, std::size_t target) {
  {
    std::lock_guard<std::mutex> lk(mu_);
    stateLocked(key).warmTarget = target;
  }
  if (target > 0) maintainWarmStandby();
}

template <typename K, typename V>
void SmartPool<K, V>::clearWarmStandby(const K& key) {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = keyStates_.find(key);
  if (it != keyStates_.end()) it->second.warmTarget = 0;
  auto kit = byKey_.find(key);
  if (kit != byKey_.end()) {
    for (const auto& e : kit->second) e->standby = false;
  }
}

template <typename K, typename V>
void SmartPool<K, V>::maintainWarmStandby() {
  std::vector<K> keys;
  {
    std::lock_guard<std::mutex> lk(mu_);
    for (const auto& kv : keyStates_) if (kv.second.warmTarget > 0) keys.push_back(kv.first);
  }
  for (const K& key : keys) {
    std::size_t need = 0;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (closed_) return;
      KeyState& ks = stateLocked(key);
      if (ks.health != Health::Closed) continue;
      const std::size_t have = countStandbyLocked(key);
      need = ks.warmTarget > have ? ks.warmTarget - have : 0;
    }
    if (need > 0) preWarm(key, need);
  }
}

template <typename K, typename V>
void SmartPool<K, V>::reportFailure(const K& key) {
  std::vector<std::shared_ptr<V>> trash;
  {
    std::lock_guard<std::mutex> lk(mu_);
    onFailureLocked(key, stateLocked(key), nowUs(), &trash);
  }
  dispose_(trash);
}

template <typename K, typename V>
void SmartPool<K, V>::reportSuccess(const K& key) {
  std::lock_guard<std::mutex> lk(mu_);
  KeyState& ks = stateLocked(key);
  if (ks.health == Health::Closed) ks.failures = 0;
}

template <typename K, typename V>
std::size_t SmartPool<K, V>::sweep(uint64_t atUs) {
  std::vector<std::shared_ptr<V>> trash;
  std::size_t removed = 0;
  {
    std::lock_guard<std::mutex> lk(mu_);
    removed = sweepLocked(atUs ? atUs : nowUs(), &trash);
  }
  dispose_(trash);
  return removed;
}

template <typename K, typename V>
void SmartPool<K, V>::clear() {
  std::vector<std::shared_ptr<V>> trash;
  {
    std::lock_guard<std::mutex> lk(mu_);
    for (const auto& kv : byId_) trash.push_back(kv.second->value);
    byId_.clear();
    byKey_.clear();
    keyStates_.clear();
  }
  dispose_(trash);
}

template <typename K, typename V>
void SmartPool<K, V>::close() {
  {
    std::lock_guard<std::mutex> lk(mu_);
    closed_ = true;
  }
  clear();
}

template <typename K, typename V>
Health SmartPool<K, V>::health(const K& key) const {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = keyStates_.find(key);
  return it == keyStates_.end() ? Health::Closed : it->second.health;
}

template <typename K, typename V>
PoolStats SmartPool<K, V>::stats() const {
  std::lock_guard<std::mutex> lk(mu_);
  PoolStats s = stats_;
  s.size = byId_.size();
  for (const auto& kv : byId_) if (kv.second->inFlight > 0) s.inFlight += kv.second->inFlight;
  s.keys = byKey_.size();
  return s;
}

template <typename K, typename V>
std::size_t SmartPool<K, V>::size() const {
  std::lock_guard<std::mutex> lk(mu_);
  return byId_.size();
}

template <typename K, typename V>
std::size_t SmartPool<K, V>::countForKey(const K& key) const {
  std::lock_guard<std::mutex> lk(mu_);
  return countForKeyLocked(key);
}

}
}
}
