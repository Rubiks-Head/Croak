#pragma once

#include <cstdint>

namespace croak {
namespace adaptive {

struct NetworkSample {
  uint64_t rttUs = 0;
  double lossRate = 0.0;
  uint64_t jitterUs = 0;
  uint64_t throughputBps = 0;
  uint64_t timestampUs = 0;

  NetworkSample() = default;
  NetworkSample(uint64_t rtt, double loss, uint64_t jitter,
                uint64_t throughput, uint64_t ts)
      : rttUs(rtt),
        lossRate(loss),
        jitterUs(jitter),
        throughputBps(throughput),
        timestampUs(ts) {}
};

enum class Quality { Excellent, Good, Fair, Poor, Critical };

enum class Trend { Improving, Stable, Degrading };

enum class ProtocolVersion { H1 = 1, H2 = 2, H3 = 3 };

enum class Suggestion : uint32_t {
  None = 0,
  DowngradeH3ToH2 = 1u << 0,
  DowngradeH2ToH1 = 1u << 1,
  ReduceWindow = 1u << 2,
  EnableRetries = 1u << 3,
};

inline Suggestion operator|(Suggestion a, Suggestion b) {
  return static_cast<Suggestion>(static_cast<uint32_t>(a) |
                                 static_cast<uint32_t>(b));
}

inline bool hasSuggestion(Suggestion mask, Suggestion bit) {
  return (static_cast<uint32_t>(mask) & static_cast<uint32_t>(bit)) != 0;
}

inline const char* qualityName(Quality q) {
  switch (q) {
    case Quality::Excellent: return "excellent";
    case Quality::Good: return "good";
    case Quality::Fair: return "fair";
    case Quality::Poor: return "poor";
    case Quality::Critical: return "critical";
  }
  return "unknown";
}

}
}
