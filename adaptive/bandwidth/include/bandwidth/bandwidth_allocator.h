#pragma once

#include <cstdint>
#include <map>
#include <vector>

namespace croak {
namespace adaptive {
namespace bandwidth {

struct StreamSpec {
  uint64_t id = 0;
  uint64_t weight = 1;
  uint64_t minBytesPerSec = 0;
  uint64_t demandBytesPerSec = 0;
  bool active = true;
};

struct StreamAllocation {
  uint64_t id = 0;
  uint64_t rateBytesPerSec = 0;
  uint64_t burstBytes = 0;
};

class BandwidthAllocator {
 public:
  static constexpr uint64_t kDefaultBurstDurationUs = 100000;

  explicit BandwidthAllocator(uint64_t capacityBytesPerSec,
                              uint64_t burstCapBytes = 0);

  void setCapacity(uint64_t capacityBytesPerSec);
  void setBurstCap(uint64_t burstCapBytes);
  uint64_t capacity() const { return capacityBytesPerSec_; }
  uint64_t burstCap() const { return burstCapBytes_; }

  std::vector<StreamAllocation> allocate(const std::vector<StreamSpec>& streams) const;

  void applyAllocations(const std::vector<StreamAllocation>& allocs, uint64_t nowUs);
  uint64_t availableBytes(uint64_t id, uint64_t nowUs) const;
  bool consume(uint64_t id, uint64_t bytes, uint64_t nowUs);
  void resetBuckets();

 private:
  struct Bucket {
    uint64_t tokens = 0;
    uint64_t lastUs = 0;
    uint64_t cap = 0;
    uint64_t rateBytesPerSec = 0;
  };

  uint64_t refill(uint64_t id, uint64_t nowUs) const;

  uint64_t capacityBytesPerSec_;
  uint64_t burstCapBytes_;
  std::map<uint64_t, Bucket> buckets_;
};

}
}
}
