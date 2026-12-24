#pragma once

#include "croak/buffer.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace croak {
namespace buffers {

using Clock = std::chrono::steady_clock;

struct BufferPolicy {
  size_t initialCapacity = 4 * 1024;
  size_t minCapacity = 1024;
  size_t ceiling = 1u << 20;
  double ewmaAlpha = 0.25;
  double ewmaDownAlpha = 0.0625;
  double ewmaHorizon = 2.0;
  double growFactor = 1.75;
  double shrinkFactor = 0.5;
  double growAtUtilization = 0.75;
  double shrinkBelowUtilization = 0.25;
  double hysteresis = 0.25;
  uint32_t cooldownMs = 20;
  size_t minSamples = 3;
};

struct BufferStats {
  size_t capacity = 0;
  size_t used = 0;
  size_t peakMemory = 0;
  size_t peakUsed = 0;
  double ewmaChunk = 0;
  uint64_t observations = 0;
  uint64_t grows = 0;
  uint64_t shrinks = 0;
  uint64_t resizes = 0;
  uint64_t ceilingRejections = 0;
};

class AdaptiveBuffer {
 public:
  using RelocateFn = void (*)(void* ctx, const uint8_t* oldData, size_t oldCap,
                              uint8_t* newData, size_t newCap);

  explicit AdaptiveBuffer(BufferPolicy policy = {}) : policy_(normalize(policy)) {
    const size_t cap = clamp(policy_.initialCapacity, policy_.minCapacity, policy_.ceiling);
    storage_.resize(cap);
    capacity_ = cap;
    peakMemory_ = cap;
    lastResize_ = Clock::now();
    lastTouch_ = lastResize_;
  }

  void setRelocate(RelocateFn fn, void* ctx) {
    relocate_ = fn;
    relocateCtx_ = ctx;
  }

  size_t observeChunk(size_t bytes) {
    ++observations_;
    ++samplesSinceResize_;
    const double sample = static_cast<double>(bytes);
    if (observations_ == 1) {
      ewma_ = sample;
    } else {
      const double a = sample > ewma_ ? policy_.ewmaAlpha : policy_.ewmaDownAlpha;
      ewma_ = a * sample + (1.0 - a) * ewma_;
    }
    return ewmaTarget();
  }

  double ewmaChunk() const { return ewma_; }
  size_t ewmaTarget() const {
    if (observations_ == 0) return capacity_;
    const double raw = ewma_ * policy_.ewmaHorizon;
    const size_t want = raw >= static_cast<double>(policy_.ceiling)
                            ? policy_.ceiling
                            : static_cast<size_t>(std::ceil(raw));
    return clamp(want, policy_.minCapacity, policy_.ceiling);
  }

  bool reserveFor(size_t nextHint) {
    touch();
    if (nextHint) observeChunk(nextHint);
    const size_t demand = satAdd(used_, nextHint);
    const size_t base = ewmaTarget();
    if (demand > capacity_) {
      if (demand > policy_.ceiling) {
        ++ceilingRejections_;
        return false;
      }
      size_t next = capacity_;
      while (next < demand && next < policy_.ceiling) {
        const size_t stepped = clamp(static_cast<size_t>(std::ceil(
                                         static_cast<double>(next) * policy_.growFactor)),
                                     policy_.minCapacity, policy_.ceiling);
        next = stepped > next ? stepped : next + 1;
      }
      next = std::max(next, std::min(base, policy_.ceiling));
      if (next < demand) next = demand;
      resize(next);
      ++grows_;
      return true;
    }

    const size_t minStep = static_cast<size_t>(
        std::ceil(static_cast<double>(capacity_) * (1.0 + policy_.hysteresis)));
    if (demand > static_cast<size_t>(policy_.growAtUtilization * capacity_) &&
        minStep <= policy_.ceiling && base >= minStep && capacity_ < policy_.ceiling) {
      resize(std::max({std::min(base, policy_.ceiling), minStep, demand}));
      ++grows_;
      return true;
    }
    maybeShrink(demand, base);
    return true;
  }

  size_t releaseIdle(uint32_t idleMs) {
    const auto now = Clock::now();
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - lastTouch_);
    if (elapsed.count() < static_cast<int64_t>(idleMs)) return 0;
    const size_t floor = std::max(policy_.minCapacity, used_);
    if (capacity_ <= floor) return 0;

    const size_t before = capacity_;
    resize(floor);
    touch();
    return before - capacity_;
  }

  bool append(View v) {
    if (!reserveFor(v.size)) return false;
    if (v.size) std::memcpy(storage_.data() + used_, v.data, v.size);
    used_ += v.size;
    recordPeakUsed();
    touch();
    return true;
  }

  size_t consume(size_t n) {
    const size_t taken = std::min(n, used_);
    if (taken && taken < used_) {
      std::memmove(storage_.data(), storage_.data() + taken, used_ - taken);
    }
    used_ -= taken;
    touch();
    return taken;
  }

  void clear() {
    used_ = 0;
    touch();
  }

  View view() const { return {storage_.data(), used_}; }
  uint8_t* rawMutable() { return storage_.data(); }
  const uint8_t* raw() const { return storage_.data(); }

  size_t capacity() const { return capacity_; }
  size_t size() const { return used_; }
  size_t ceiling() const { return policy_.ceiling; }
  size_t peakMemory() const { return peakMemory_; }
  size_t peakUsed() const { return peakUsed_; }
  size_t freeSpace() const { return capacity_ - used_; }
  bool backpressure() const { return capacity_ >= policy_.ceiling && used_ >= capacity_; }
  uint64_t growCount() const { return grows_; }
  uint64_t shrinkCount() const { return shrinks_; }
  uint64_t resizeCount() const { return resizes_; }
  uint64_t ceilingRejections() const { return ceilingRejections_; }
  uint64_t observations() const { return observations_; }

  void setUsed(size_t n, bool updateIdleClock = true) {
    used_ = std::min(n, capacity_);
    recordPeakUsed();
    if (updateIdleClock) touch();
  }

  void touch() { lastTouch_ = Clock::now(); }

  BufferStats stats() const {
    return {capacity_, used_, peakMemory_, peakUsed_, ewma_, observations_,
            grows_, shrinks_, resizes_, ceilingRejections_};
  }

 private:
  static BufferPolicy normalize(BufferPolicy p) {
    p.minCapacity = std::max<size_t>(p.minCapacity, 1);
    p.ceiling = std::max(p.ceiling, p.minCapacity);
    p.initialCapacity = clamp(p.initialCapacity, p.minCapacity, p.ceiling);
    p.ewmaAlpha = std::min(1.0, std::max(0.01, p.ewmaAlpha));
    p.ewmaDownAlpha = std::min(p.ewmaAlpha, std::max(0.005, p.ewmaDownAlpha));
    p.ewmaHorizon = std::max(0.0, p.ewmaHorizon);
    p.growFactor = std::max(1.0 + p.hysteresis, p.growFactor);
    p.shrinkFactor = std::min(1.0 - p.hysteresis, p.shrinkFactor);
    return p;
  }

  static size_t clamp(size_t v, size_t lo, size_t hi) {
    return v < lo ? lo : (v > hi ? hi : v);
  }

  static size_t satAdd(size_t a, size_t b) {
    return a > SIZE_MAX - b ? SIZE_MAX : a + b;
  }

  void recordPeakUsed() {
    if (used_ > peakUsed_) peakUsed_ = used_;
  }

  void maybeShrink(size_t demand, size_t base) {
    if (observations_ < policy_.minSamples || samplesSinceResize_ < policy_.minSamples) return;
    if (capacity_ <= policy_.minCapacity) return;
    if (static_cast<double>(used_) >= policy_.shrinkBelowUtilization * capacity_) return;
    if (demand > base && base > policy_.minCapacity) return;
    const size_t target = std::max({policy_.minCapacity, demand, base});
    if (static_cast<double>(target) >
        static_cast<double>(capacity_) * (1.0 - policy_.hysteresis)) {
      return;
    }
    const auto now = Clock::now();
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - lastResize_);
    if (elapsed.count() < static_cast<int64_t>(policy_.cooldownMs)) return;
    size_t stepped = static_cast<size_t>(std::floor(
        static_cast<double>(capacity_) * policy_.shrinkFactor));
    stepped = std::max(stepped, target);
    if (static_cast<double>(stepped) >
        static_cast<double>(capacity_) * (1.0 - policy_.hysteresis)) {
      return;
    }
    resize(stepped);
    ++shrinks_;
  }

  void resize(size_t newCap) {
    newCap = clamp(newCap, policy_.minCapacity, policy_.ceiling);
    if (newCap == capacity_) return;
    Bytes next(newCap);
    if (relocate_) {
      relocate_(relocateCtx_, storage_.data(), storage_.size(), next.data(), newCap);
    } else if (used_) {
      std::memcpy(next.data(), storage_.data(), std::min({used_, storage_.size(), newCap}));
    }
    storage_.swap(next);
    capacity_ = newCap;
    if (used_ > capacity_) used_ = capacity_;
    ++resizes_;
    ++samplesSinceResize_;
    if (capacity_ > peakMemory_) peakMemory_ = capacity_;
    lastResize_ = Clock::now();
  }

  BufferPolicy policy_;
  Bytes storage_;
  size_t capacity_ = 0;
  size_t used_ = 0;
  size_t peakMemory_ = 0;
  size_t peakUsed_ = 0;
  double ewma_ = 0.0;
  uint64_t observations_ = 0;
  uint64_t grows_ = 0;
  uint64_t shrinks_ = 0;
  uint64_t resizes_ = 0;
  uint64_t ceilingRejections_ = 0;
  size_t samplesSinceResize_ = 0;
  Clock::time_point lastResize_;
  Clock::time_point lastTouch_;
  RelocateFn relocate_ = nullptr;
  void* relocateCtx_ = nullptr;
};

}
}
