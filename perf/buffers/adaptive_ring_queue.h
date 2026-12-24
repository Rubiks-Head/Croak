#pragma once

#include "adaptive_buffer.h"
#include "croak/buffer.h"

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <mutex>

namespace croak {
namespace buffers {

struct RingAccounting {
  size_t capacityBytes = 0;
  size_t queuedBytes = 0;
  size_t freeBytes = 0;
  size_t peakMemoryBytes = 0;
  size_t peakQueuedBytes = 0;
  uint64_t bytesPushed = 0;
  uint64_t bytesPopped = 0;
  uint64_t backpressureEvents = 0;
  uint64_t grows = 0;
  uint64_t shrinks = 0;
  uint64_t resizes = 0;
};

class AdaptiveRingQueue {
 public:
  explicit AdaptiveRingQueue(BufferPolicy policy = {})
      : storage_(policy), capacity_(storage_.capacity()) {
    storage_.setRelocate(&AdaptiveRingQueue::relocate, this);
  }

  bool push(View data) {
    std::lock_guard<std::mutex> lk(mu_);
    if (closed_ || data.empty()) return false;
    if (data.size > storage_.ceiling()) {
      ++backpressureEvents_;
      return false;
    }
    storage_.setUsed(size_);
    if (!storage_.reserveFor(data.size)) {
      ++backpressureEvents_;
      return false;
    }
    syncCapacity();
    writeLinear(data);
    size_ += data.size;
    bytesPushed_ += data.size;
    if (size_ > peakQueued_) peakQueued_ = size_;
    storage_.setUsed(size_);
    cvConsume_.notify_all();
    return true;
  }

  bool pushBlocking(View data, uint32_t timeoutMs = 0) {
    if (data.size > storage_.ceiling()) return false;
    std::unique_lock<std::mutex> lk(mu_);
    for (;;) {
      if (closed_) return false;
      const size_t headroom = (capacity_ - size_) + (storage_.ceiling() - capacity_);
      if (data.size <= headroom) {
        if (pushLocked(data)) {
          cvConsume_.notify_all();
          return true;
        }
        if (closed_) return false;
      }
      ++backpressureEvents_;
      auto roomAvailable = [&] {
        return closed_ || data.size <= (capacity_ - size_) + (storage_.ceiling() - capacity_);
      };
      if (timeoutMs == 0) {
        cvSpace_.wait(lk, roomAvailable);
      } else {
        if (!cvSpace_.wait_for(lk, std::chrono::milliseconds(timeoutMs), roomAvailable)) {
          return false;
        }
      }
    }
  }

  View peek(size_t max = SIZE_MAX) const {
    std::lock_guard<std::mutex> lk(mu_);
    return peekLocked(max);
  }

  View pop(size_t max = SIZE_MAX) {
    std::lock_guard<std::mutex> lk(mu_);
    const View v = peekLocked(max);
    if (v.empty()) return {};
    advanceHead(v.size);
    bytesPopped_ += v.size;
    storage_.setUsed(size_);
    cvSpace_.notify_all();
    return v;
  }

  Bytes popCopy(size_t max = SIZE_MAX) {
    std::lock_guard<std::mutex> lk(mu_);
    const View v = peekLocked(max);
    Bytes out;
    if (v.empty()) return out;
    out.assign(v.data, v.data + v.size);
    advanceHead(v.size);
    bytesPopped_ += v.size;
    storage_.setUsed(size_);
    cvSpace_.notify_all();
    return out;
  }

  size_t popTo(uint8_t* dst, size_t max) {
    std::lock_guard<std::mutex> lk(mu_);
    const size_t taken = std::min({max, size_, capacity_ - head_});
    if (taken) std::memcpy(dst, storage_.raw() + head_, taken);
    if (taken) {
      advanceHead(taken);
      bytesPopped_ += taken;
      storage_.setUsed(size_);
      cvSpace_.notify_all();
    }
    return taken;
  }

  size_t releaseIdle(uint32_t idleMs) {
    std::lock_guard<std::mutex> lk(mu_);
    const size_t before = capacity_;
    storage_.setUsed(size_, false);
    const size_t freed = storage_.releaseIdle(idleMs);
    syncCapacity();
    return freed ? before - capacity_ : 0;
  }

  void close() {
    {
      std::lock_guard<std::mutex> lk(mu_);
      closed_ = true;
    }
    cvSpace_.notify_all();
    cvConsume_.notify_all();
  }

  bool closed() const {
    std::lock_guard<std::mutex> lk(mu_);
    return closed_;
  }
  bool empty() const {
    std::lock_guard<std::mutex> lk(mu_);
    return size_ == 0;
  }
  size_t size() const {
    std::lock_guard<std::mutex> lk(mu_);
    return size_;
  }
  size_t capacity() const {
    std::lock_guard<std::mutex> lk(mu_);
    return capacity_;
  }
  size_t ceiling() const { return storage_.ceiling(); }
  size_t freeSpace() const {
    std::lock_guard<std::mutex> lk(mu_);
    return capacity_ - size_;
  }

  bool backpressure() const {
    std::lock_guard<std::mutex> lk(mu_);
    return capacity_ >= storage_.ceiling() && size_ >= capacity_;
  }

  bool wouldBackpressure(size_t bytes) const {
    std::lock_guard<std::mutex> lk(mu_);
    return bytes > storage_.ceiling() || bytes > capacity_ - size_ + (storage_.ceiling() - capacity_);
  }

  size_t peakMemory() const { return storage_.peakMemory(); }
  size_t peakQueued() const {
    std::lock_guard<std::mutex> lk(mu_);
    return peakQueued_;
  }
  double ewmaChunk() const { return storage_.ewmaChunk(); }
  uint64_t backpressureEvents() const {
    std::lock_guard<std::mutex> lk(mu_);
    return backpressureEvents_;
  }

  RingAccounting accounting() const {
    std::lock_guard<std::mutex> lk(mu_);
    const BufferStats s = storage_.stats();
    return {capacity_, size_, capacity_ - size_, s.peakMemory, peakQueued_,
            bytesPushed_, bytesPopped_, backpressureEvents_,
            s.grows, s.shrinks, s.resizes};
  }

 private:
  static void relocate(void* ctx, const uint8_t* oldData, size_t oldCap,
                       uint8_t* newData, size_t newCap) {
    auto* self = static_cast<AdaptiveRingQueue*>(ctx);
    const size_t first = std::min(self->size_, oldCap - self->head_);
    if (first) std::memcpy(newData, oldData + self->head_, first);
    const size_t rest = self->size_ - first;
    if (rest) std::memcpy(newData + first, oldData, std::min(rest, newCap - first));
    self->head_ = 0;
  }

  bool pushLocked(View data) {
    if (closed_ || data.empty()) return false;
    if (data.size > storage_.ceiling()) {
      ++backpressureEvents_;
      return false;
    }
    storage_.setUsed(size_);
    if (!storage_.reserveFor(data.size)) {
      ++backpressureEvents_;
      return false;
    }
    syncCapacity();
    writeLinear(data);
    size_ += data.size;
    bytesPushed_ += data.size;
    if (size_ > peakQueued_) peakQueued_ = size_;
    storage_.setUsed(size_);
    return true;
  }

  void advanceHead(size_t taken) {
    size_ -= taken;
    head_ = size_ ? (head_ + taken) % capacity_ : 0;
  }

  void syncCapacity() {
    const size_t nowCap = storage_.capacity();
    if (nowCap != capacity_) {
      capacity_ = nowCap;
      head_ = head_ % capacity_;
      if (size_ > capacity_) size_ = capacity_;
    }
  }

  void writeLinear(View data) {
    const size_t tail = (head_ + size_) % capacity_;
    const size_t first = std::min(data.size, capacity_ - tail);
    std::memcpy(storage_.rawMutable() + tail, data.data, first);
    if (data.size > first) {
      std::memcpy(storage_.rawMutable(), data.data + first, data.size - first);
    }
  }

  View peekLocked(size_t max) const {
    const size_t n = std::min(max, size_);
    if (!n) return {};
    const size_t contiguous = std::min(n, capacity_ - head_);
    return {storage_.raw() + head_, contiguous};
  }

  mutable std::mutex mu_;
  std::condition_variable cvSpace_;
  std::condition_variable cvConsume_;
  AdaptiveBuffer storage_;
  size_t capacity_ = 1;
  size_t head_ = 0;
  size_t size_ = 0;
  size_t peakQueued_ = 0;
  uint64_t bytesPushed_ = 0;
  uint64_t bytesPopped_ = 0;
  uint64_t backpressureEvents_ = 0;
  bool closed_ = false;
};

}
}
