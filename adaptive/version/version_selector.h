#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <string>

namespace croak {
namespace adaptive {
namespace version {

enum class Version { H3 = 0, H2 = 1, H1 = 2 };
constexpr int kVersionCount = 3;

const char* versionName(Version v);
std::string versionFromAlpn(const std::string& alpn);

enum class Event {
  HandshakeSuccess,
  HandshakeFailure,
  AlpnFailure,
  RequestSuccess,
  RequestFailure,
  GoAway,
  UnexpectedClose,
};

struct Config {
  uint64_t cooldownMs = 30000;
  uint64_t maxCooldownMs = 300000;
  uint64_t h1HoldMs = 60000;
  uint32_t latencyBudgetMs = 400;
  double successWeight = 0.45;
  double latencyWeight = 0.20;
  double qualityWeight = 0.35;
  double switchMargin = 0.12;
  double fallbackScore = 0.85;
};

struct Decision {
  Version version = Version::H3;
  std::string alpn;
  std::string quicAlpn;
  std::string tcpAlpn;
  bool probing = false;
  bool sticky = false;
  std::string reason;
};

struct AlpnPlan {
  std::string all;
  std::string quic;
  std::string tcp;
  bool allowH3 = false;
  bool allowH2 = false;
};

AlpnPlan buildAlpnPlan(bool allowH3, bool allowH2, bool forceH1 = false);

struct VersionHealth {
  uint64_t attempts = 0;
  uint64_t successes = 0;
  uint64_t failures = 0;
  uint64_t alpnFailures = 0;
  uint64_t goaways = 0;
  uint64_t closes = 0;
  double handshakeMs = 0.0;
  double quality = 1.0;
  uint64_t cooldownUntil = 0;
  bool pendingProbe = false;
  uint32_t backoff = 1;
};

struct OriginHealth {
  std::string origin;
  VersionHealth versions[kVersionCount];
  Version sticky = Version::H3;
  bool hasSticky = false;
  uint64_t forcedH1Until = 0;
};

class VersionSelector {
 public:
  explicit VersionSelector(Config cfg = {}, std::function<uint64_t()> clock = nullptr);

  Decision select(const std::string& origin, uint64_t nowMs = 0);
  std::string alpnList(const std::string& origin, uint64_t nowMs = 0);

  void observeAlpn(const std::string& origin, const std::string& selectedAlpn,
                   bool ok, uint32_t latencyMs = 0, uint64_t nowMs = 0);

  void recordSuccess(const std::string& origin, Version v,
                     uint32_t handshakeMs = 0, uint64_t nowMs = 0);
  void recordFailure(const std::string& origin, Version v, uint64_t nowMs = 0);
  void recordAlpnFailure(const std::string& origin, Version v, uint64_t nowMs = 0);

  void recordGoAway(const std::string& origin, Version v, uint64_t nowMs = 0);
  void recordClose(const std::string& origin, Version v, uint64_t nowMs = 0);
  void recordEvent(const std::string& origin, Version v, Event e,
                   uint32_t latencyMs = 0, uint64_t nowMs = 0);

  void recordQuality(const std::string& origin, double score);
  void recordQuality(const std::string& origin, Version v, double score);

  OriginHealth health(const std::string& origin) const;
  double score(const OriginHealth& h, Version v, uint64_t nowMs = 0) const;
  uint64_t cooldownRemaining(const OriginHealth& h, Version v,
                             uint64_t nowMs = 0) const;
  void reset(const std::string& origin);
  void resetAll();
  size_t originCount() const;

 private:
  uint64_t now(uint64_t nowMs) const;
  void applyFailure(OriginHealth& h, Version v, Event e, uint64_t t);
  OriginHealth& state(const std::string& origin);
  const OriginHealth& find(const std::string& origin) const;
  static double clamp01(double x);

  mutable std::mutex mu_;
  Config cfg_;
  std::function<uint64_t()> clock_;
  std::map<std::string, OriginHealth> origins_;
};

}
}
}
