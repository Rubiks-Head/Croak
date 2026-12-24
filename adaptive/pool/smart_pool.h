#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace croak {
namespace adaptive {
namespace pool {

enum class Health { Closed, Open, HalfOpen };

struct PoolStats {
  std::size_t hits = 0;
  std::size_t misses = 0;
  std::size_t evictions = 0;
  std::size_t idleEvictions = 0;
  std::size_t lruEvictions = 0;
  std::size_t circuitOpens = 0;
  std::size_t circuitRejections = 0;
  std::size_t factoryFailures = 0;
  std::size_t warmStandbys = 0;
  std::size_t size = 0;
  std::size_t inFlight = 0;
  std::size_t keys = 0;
};

template <typename K, typename V>
class SmartPool {
 public:
  using Clock = std::function<uint64_t()>;
  using Factory = std::function<std::shared_ptr<V>(const K&, std::string&)>;
  using Validator = std::function<bool(const V&)>;
  using Disposer = std::function<void(const V&)>;

  struct Config {
    std::size_t maxPerKey = 4;
    std::size_t maxTotal = 64;
    uint64_t idleTtlUs = 30 * 1000 * 1000;
    uint64_t circuitCooldownUs = 5 * 1000 * 1000;
    std::size_t failureThreshold = 3;
    std::size_t halfOpenProbes = 1;
    Clock clock;
    Factory factory;
    Validator validator;
    Disposer disposer;
  };

  class Lease {
   public:
    Lease() = default;
    Lease(const Lease&) = delete;
    Lease& operator=(const Lease&) = delete;
    Lease(Lease&& other) noexcept;
    Lease& operator=(Lease&& other) noexcept;
    ~Lease();

    void reset();
    void markSuccess();
    void markFailure();

    V* operator->() const { return value_.get(); }
    V& operator*() const { return *value_; }
    const std::shared_ptr<V>& shared() const { return value_; }
    explicit operator bool() const { return active_ && value_ != nullptr; }

   private:
    friend class SmartPool;
    Lease(SmartPool* pool, K key, uint64_t id, std::shared_ptr<V> value);
    void finish_(bool ok);

    SmartPool* pool_ = nullptr;
    K key_{};
    uint64_t id_ = 0;
    std::shared_ptr<V> value_;
    bool active_ = false;
  };

  explicit SmartPool(Config config = {});
  ~SmartPool();
  SmartPool(const SmartPool&) = delete;
  SmartPool& operator=(const SmartPool&) = delete;

  Lease acquire(const K& key, std::string& error);
  std::size_t preWarm(const K& key, std::size_t count, std::string& error = ignoredError());
  void setWarmStandby(const K& key, std::size_t target);
  void clearWarmStandby(const K& key);
  void maintainWarmStandby();

  void reportFailure(const K& key);
  void reportSuccess(const K& key);
  std::size_t sweep(uint64_t atUs = 0);
  void clear();
  void close();

  Health health(const K& key) const;
  PoolStats stats() const;
  std::size_t size() const;
  std::size_t countForKey(const K& key) const;

 private:
  struct Entry {
    K key;
    std::shared_ptr<V> value;
    uint64_t id = 0;
    uint64_t lastUsedUs = 0;
    uint64_t seq = 0;
    std::size_t inFlight = 0;
    bool probe = false;
    bool standby = false;
  };
  using EntryPtr = std::shared_ptr<Entry>;

  struct KeyState {
    Health health = Health::Closed;
    uint64_t openedAtUs = 0;
    std::size_t failures = 0;
    std::size_t probesInFlight = 0;
    std::size_t halfOpenSuccesses = 0;
    std::size_t creating = 0;
    std::size_t warmTarget = 0;
  };

  static std::string& ignoredError();
  uint64_t nowUs() const;
  void dispose_(const std::vector<std::shared_ptr<V>>& trash) const;
  KeyState& stateLocked(const K& key);
  std::size_t countForKeyLocked(const K& key) const;
  std::size_t countStandbyLocked(const K& key) const;
  void eraseEntryLocked(const EntryPtr& e, std::vector<std::shared_ptr<V>>* trash);
  std::size_t sweepLocked(uint64_t now, std::vector<std::shared_ptr<V>>* trash);
  std::shared_ptr<V> evictLruLocked(std::vector<std::shared_ptr<V>>* trash);
  EntryPtr findIdleLocked(const K& key, uint64_t now, std::vector<std::shared_ptr<V>>* trash);
  void evictIdleForKeyLocked(const K& key, std::vector<std::shared_ptr<V>>* trash);
  bool reserveSlotLocked(const K& key, KeyState& ks, bool probe,
                         std::vector<std::shared_ptr<V>>* trash, std::string& error);
  void releaseReservationLocked(KeyState& ks);
  EntryPtr commitEntryLocked(const K& key, KeyState& ks, std::shared_ptr<V> value,
                             bool probe, bool standby, bool leased, uint64_t now);
  Lease makeLeaseLocked(const K& key, const EntryPtr& e);
  void onFailureLocked(const K& key, KeyState& ks, uint64_t now,
                       std::vector<std::shared_ptr<V>>* trash);
  void onSuccessLocked(KeyState& ks, bool wasProbe);
  void releaseLease_(const K& key, uint64_t id, bool ok, const std::shared_ptr<V>& value);

  Config cfg_;
  mutable std::mutex mu_;
  std::map<K, KeyState> keyStates_;
  std::map<K, std::vector<EntryPtr>> byKey_;
  std::unordered_map<uint64_t, EntryPtr> byId_;
  PoolStats stats_;
  uint64_t seq_ = 0;
  uint64_t nextId_ = 1;
  std::size_t creatingTotal_ = 0;
  bool closed_ = false;
};

}
}
}

#include "smart_pool_detail.h"
#include "smart_pool_ops.h"
