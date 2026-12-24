#include "bandwidth/bandwidth_allocator.h"

#include <algorithm>
#include <cmath>
#include <limits>
#include <set>

namespace croak {
namespace adaptive {
namespace bandwidth {

namespace {

uint64_t capBurst(uint64_t rateBytesPerSec, uint64_t capBytes) {
  if (rateBytesPerSec == 0) return 0;
  const double b = static_cast<double>(rateBytesPerSec) *
                   static_cast<double>(BandwidthAllocator::kDefaultBurstDurationUs) /
                   1000000.0;
  const uint64_t computed = std::max<uint64_t>(1, static_cast<uint64_t>(b));
  return std::max<uint64_t>(1, std::min(computed, capBytes));
}

}

BandwidthAllocator::BandwidthAllocator(uint64_t capacityBytesPerSec,
                                       uint64_t burstCapBytes)
    : capacityBytesPerSec_(capacityBytesPerSec),
      burstCapBytes_(burstCapBytes ? burstCapBytes
                                   : capacityBytesPerSec *
                                         kDefaultBurstDurationUs / 1000000ULL) {}

void BandwidthAllocator::setCapacity(uint64_t capacityBytesPerSec) {
  capacityBytesPerSec_ = capacityBytesPerSec;
  if (burstCapBytes_ == 0 ||
      burstCapBytes_ == capacityBytesPerSec_ * kDefaultBurstDurationUs / 1000000ULL) {
    burstCapBytes_ = capacityBytesPerSec * kDefaultBurstDurationUs / 1000000ULL;
  }
}

void BandwidthAllocator::setBurstCap(uint64_t burstCapBytes) {
  burstCapBytes_ = burstCapBytes ? burstCapBytes
                                 : capacityBytesPerSec_ * kDefaultBurstDurationUs /
                                       1000000ULL;
}

std::vector<StreamAllocation> BandwidthAllocator::allocate(
    const std::vector<StreamSpec>& streams) const {
  std::vector<StreamAllocation> out(streams.size());
  for (size_t i = 0; i < streams.size(); ++i) {
    out[i].id = streams[i].id;
  }
  if (capacityBytesPerSec_ == 0) return out;

  struct Entry {
    size_t index;
    uint64_t weight;
    uint64_t demand;
    uint64_t grant;
    bool unsaturated;
  };
  std::vector<Entry> e;
  e.reserve(streams.size());
  uint64_t guaranteeSum = 0;
  for (size_t i = 0; i < streams.size(); ++i) {
    const StreamSpec& s = streams[i];
    if (!s.active || s.demandBytesPerSec == 0) continue;
    const uint64_t g = std::min(s.minBytesPerSec, s.demandBytesPerSec);
    guaranteeSum += g;
    e.push_back(Entry{i, std::max<uint64_t>(1, s.weight), s.demandBytesPerSec, g,
                      s.demandBytesPerSec > g});
  }
  if (e.empty()) return out;

  if (guaranteeSum > capacityBytesPerSec_) {
    uint64_t assigned = 0;
    for (size_t i = 0; i < e.size(); ++i) {
      const uint64_t scaled = guaranteeSum
          ? static_cast<uint64_t>(static_cast<double>(e[i].grant) *
                                  static_cast<double>(capacityBytesPerSec_) /
                                  static_cast<double>(guaranteeSum))
          : 0;
      e[i].grant = scaled;
      e[i].unsaturated = e[i].demand > scaled;
      assigned += scaled;
    }
    for (size_t i = 0; i < e.size() && assigned < capacityBytesPerSec_; ++i) {
      if (e[i].unsaturated) { ++e[i].grant; ++assigned; }
    }
    for (const auto& x : e) out[x.index].rateBytesPerSec = x.grant;
    for (auto& a : out) a.burstBytes = capBurst(a.rateBytesPerSec, burstCapBytes_);
    return out;
  }

  uint64_t remaining = capacityBytesPerSec_ - guaranteeSum;
  std::vector<size_t> active;
  for (size_t i = 0; i < e.size(); ++i) {
    if (e[i].unsaturated) active.push_back(i);
  }

  while (remaining > 0 && !active.empty()) {
    uint64_t totalWeight = 0;
    for (size_t k : active) totalWeight += e[k].weight;
    std::vector<size_t> next;
    bool saturatedAny = false;
    for (size_t k : active) {
      const uint64_t unsatisfied = e[k].demand - e[k].grant;
      const bool fits = static_cast<double>(unsatisfied) *
                            static_cast<double>(totalWeight) <=
                        static_cast<double>(remaining) *
                            static_cast<double>(e[k].weight);
      if (fits) {
        e[k].grant = e[k].demand;
        e[k].unsaturated = false;
        remaining -= unsatisfied;
        saturatedAny = true;
      } else {
        next.push_back(k);
      }
    }
    if (!saturatedAny) break;
    active.swap(next);
  }
  if (remaining > 0 && !active.empty()) {
    uint64_t totalWeight = 0;
    for (size_t k : active) totalWeight += e[k].weight;
    uint64_t assigned = 0;
    std::vector<std::pair<double, size_t>> remainders;
    for (size_t k : active) {
      const double exact = static_cast<double>(remaining) *
                           static_cast<double>(e[k].weight) /
                           static_cast<double>(totalWeight);
      const uint64_t part = std::min<uint64_t>(
          static_cast<uint64_t>(exact), e[k].demand - e[k].grant);
      e[k].grant += part;
      assigned += part;
      remainders.push_back({exact - static_cast<double>(part), k});
    }
    std::sort(remainders.begin(), remainders.end(),
              [](const std::pair<double, size_t>& a,
                 const std::pair<double, size_t>& b) { return a.first > b.first; });
    uint64_t leftover = remaining - assigned;
    for (const auto& r : remainders) {
      if (leftover == 0) break;
      if (e[r.second].grant < e[r.second].demand) {
        ++e[r.second].grant;
        --leftover;
      }
    }
  }

  for (const auto& x : e) out[x.index].rateBytesPerSec = x.grant;
  for (auto& a : out) a.burstBytes = capBurst(a.rateBytesPerSec, burstCapBytes_);
  return out;
}

uint64_t BandwidthAllocator::refill(uint64_t id, uint64_t nowUs) const {
  auto it = buckets_.find(id);
  if (it == buckets_.end()) return 0;
  const Bucket& b = it->second;
  uint64_t tokens = b.tokens;
  if (nowUs > b.lastUs) {
    const double added = static_cast<double>(b.rateBytesPerSec) *
                         static_cast<double>(nowUs - b.lastUs) / 1000000.0;
    const uint64_t inc = added >=
        static_cast<double>(std::numeric_limits<uint64_t>::max() - tokens)
            ? std::numeric_limits<uint64_t>::max() - tokens
            : static_cast<uint64_t>(added);
    tokens = std::min(b.cap, tokens + inc);
  }
  return tokens;
}

void BandwidthAllocator::applyAllocations(
    const std::vector<StreamAllocation>& allocs, uint64_t nowUs) {
  std::set<uint64_t> present;
  for (const auto& a : allocs) {
    present.insert(a.id);
    const bool fresh = buckets_.find(a.id) == buckets_.end();
    auto& b = buckets_[a.id];
    const uint64_t carried = fresh ? a.burstBytes : refill(a.id, nowUs);
    b.cap = a.burstBytes;
    b.rateBytesPerSec = a.rateBytesPerSec;
    b.lastUs = nowUs;
    b.tokens = std::min(carried, b.cap);
  }
  for (auto it = buckets_.begin(); it != buckets_.end();) {
    it = present.count(it->first) ? std::next(it) : buckets_.erase(it);
  }
}

uint64_t BandwidthAllocator::availableBytes(uint64_t id, uint64_t nowUs) const {
  return refill(id, nowUs);
}

bool BandwidthAllocator::consume(uint64_t id, uint64_t bytes, uint64_t nowUs) {
  auto it = buckets_.find(id);
  if (it == buckets_.end()) return false;
  const uint64_t tokens = refill(id, nowUs);
  if (bytes > tokens) return false;
  it->second.tokens = tokens - bytes;
  it->second.lastUs = nowUs;
  return true;
}

void BandwidthAllocator::resetBuckets() { buckets_.clear(); }

}
}
}
