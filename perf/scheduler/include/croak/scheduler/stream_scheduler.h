#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <mutex>
#include <vector>

namespace croak {
namespace scheduler {

constexpr uint8_t kPriorityCount = 4;
constexpr uint8_t kBackgroundPriority = 3;

enum class ScheduleMode {
  DeficitRoundRobin,
  EarliestDeadlineFirst,
};

struct StreamStats {
  uint64_t queuedBytes = 0;
  uint64_t inFlightBytes = 0;
  uint64_t scheduledBytes = 0;
  uint64_t completedBytes = 0;
  uint64_t cancelledBytes = 0;
  uint64_t starvationBoosts = 0;
  uint64_t maxLatencyUs = 0;
  uint64_t lastLatencyUs = 0;
  size_t activeStreams = 0;
};

struct SendGrant {
  uint64_t streamId = 0;
  uint64_t bytes = 0;
  uint64_t offset = 0;
  uint8_t priority = kBackgroundPriority;
  bool hasDeadline = false;
  uint64_t deadlineUs = 0;

  bool empty() const { return bytes == 0; }
};

class StreamScheduler {
 public:
  explicit StreamScheduler(uint64_t windowBytes = 65536,
                           ScheduleMode mode = ScheduleMode::DeficitRoundRobin);

  void setMode(ScheduleMode mode);
  ScheduleMode mode() const;
  void setWeights(std::array<uint64_t, kPriorityCount> weights);
  void setQuantumUnit(uint64_t unit);
  void setStarvationLimit(uint64_t bytes);
  void setAutoReplenish(bool on);
  void setNowUs(uint64_t nowUs);
  uint64_t nowUs() const;

  void setWindow(uint64_t bytes);
  void grantWindow(uint64_t bytes);
  uint64_t window() const;

  bool enqueue(uint64_t streamId, uint64_t bytes,
               uint8_t priority = kBackgroundPriority,
               bool hasDeadline = false, uint64_t deadlineUs = 0);
  void setStreamCredit(uint64_t streamId, uint64_t bytes);
  void grantCredit(uint64_t streamId, uint64_t bytes);
  uint64_t credit(uint64_t streamId) const;

  SendGrant nextSend(uint64_t maxBytes);
  uint64_t complete(uint64_t streamId, uint64_t bytes);
  uint64_t cancel(uint64_t streamId);

  uint64_t queued(uint64_t streamId) const;
  uint64_t inFlight(uint64_t streamId) const;
  uint64_t totalQueued() const;
  StreamStats stats() const;

 private:
  struct Chunk {
    uint64_t bytes = 0;
    uint64_t enqueuedAtUs = 0;
    bool hasDeadline = false;
    uint64_t deadlineUs = 0;
  };
  struct Stream {
    uint8_t priority = kBackgroundPriority;
    uint64_t credit = 0;
    uint64_t deficit = 0;
    uint64_t offset = 0;
    uint64_t queuedBytes = 0;
    uint64_t inFlightBytes = 0;
    uint64_t bytesSinceService = 0;
    std::deque<Chunk> pending;
    std::deque<Chunk> inflight;
  };

  uint64_t quantum(uint8_t priority) const;
  bool eligible(const Stream& s) const;
  void activate(uint64_t id);
  void eraseFromOrder(uint64_t id);
  bool pickDrr(uint64_t& out);
  bool pickEdf(uint64_t& out);
  uint64_t dispatch(uint64_t id, uint64_t budget, SendGrant& out);

  mutable std::mutex mu_;
  ScheduleMode mode_;
  std::array<uint64_t, kPriorityCount> weights_ = {{8, 4, 2, 1}};
  uint64_t quantumUnit_ = 256;
  uint64_t starvationLimit_ = 32768;
  bool autoReplenish_ = true;
  uint64_t nowUs_ = 0;
  uint64_t window_ = 0;
  uint64_t defaultCredit_ = UINT64_MAX / 4;
  uint64_t scheduledBytes_ = 0;
  uint64_t completedBytes_ = 0;
  uint64_t cancelledBytes_ = 0;
  uint64_t starvationBoosts_ = 0;
  uint64_t maxLatencyUs_ = 0;
  uint64_t lastLatencyUs_ = 0;
  std::vector<uint64_t> order_;
  size_t cursor_ = 0;
  std::map<uint64_t, Stream> streams_;
};

}
}
