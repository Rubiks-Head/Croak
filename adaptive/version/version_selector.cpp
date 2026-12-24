#include "version_selector.h"

#include <algorithm>
#include <chrono>

namespace croak {
namespace adaptive {
namespace version {

const char* versionName(Version v) {
  switch (v) {
    case Version::H3: return "h3";
    case Version::H2: return "h2";
    case Version::H1: return "http/1.1";
  }
  return "unknown";
}

std::string versionFromAlpn(const std::string& alpn) {
  if (alpn == "h3") return "h3";
  if (alpn == "h2") return "h2";
  if (alpn == "http/1.1") return "http/1.1";
  return "";
}

AlpnPlan buildAlpnPlan(bool allowH3, bool allowH2, bool forceH1) {
  AlpnPlan p;
  if (forceH1) {
    p.all = "http/1.1";
    p.tcp = "http/1.1";
    return p;
  }
  p.allowH3 = allowH3;
  p.allowH2 = allowH2;
  p.quic = allowH3 ? "h3" : "";
  p.tcp = allowH2 ? "h2,http/1.1" : "http/1.1";
  if (allowH3) p.all = allowH2 ? "h3,h2,http/1.1" : "h3,http/1.1";
  else p.all = p.tcp;
  return p;
}

namespace {
size_t idx(Version v) { return static_cast<size_t>(v); }

constexpr double kQualityAffinity[kVersionCount] = {1.0, 0.82, 0.65};
}

VersionSelector::VersionSelector(Config cfg, std::function<uint64_t()> clock)
    : cfg_(cfg), clock_(std::move(clock)) {
  if (!clock_) {
    clock_ = [] {
      return static_cast<uint64_t>(
          std::chrono::duration_cast<std::chrono::milliseconds>(
              std::chrono::steady_clock::now().time_since_epoch()).count());
    };
  }
}

uint64_t VersionSelector::now(uint64_t nowMs) const {
  return nowMs ? nowMs : clock_();
}

double VersionSelector::clamp01(double x) {
  return std::max(0.0, std::min(1.0, x));
}

OriginHealth& VersionSelector::state(const std::string& origin) {
  auto it = origins_.find(origin);
  if (it == origins_.end()) {
    OriginHealth h;
    h.origin = origin;
    it = origins_.emplace(origin, std::move(h)).first;
  }
  return it->second;
}

const OriginHealth& VersionSelector::find(const std::string& origin) const {
  static const OriginHealth kEmpty{};
  auto it = origins_.find(origin);
  return it == origins_.end() ? kEmpty : it->second;
}

uint64_t VersionSelector::cooldownRemaining(const OriginHealth& h, Version v,
                                            uint64_t nowMs) const {
  const uint64_t until = h.versions[idx(v)].cooldownUntil;
  const uint64_t t = now(nowMs);
  return until > t ? until - t : 0;
}

double VersionSelector::score(const OriginHealth& h, Version v,
                              uint64_t nowMs) const {
  (void)nowMs;
  const VersionHealth& s = h.versions[idx(v)];

  const double rate = (s.successes + 2.0 * cfg_.fallbackScore) /
                      static_cast<double>(s.attempts + 2);
  const double latency = s.handshakeMs > 0.0
      ? clamp01(1.0 - s.handshakeMs / static_cast<double>(cfg_.latencyBudgetMs))
      : 0.70;
  const double penalty = std::min(1.0,
      s.goaways * 0.45 + s.closes * 0.25 +
      s.alpnFailures * 0.25 + s.failures * 0.10);
  return clamp01(cfg_.successWeight * rate + cfg_.latencyWeight * latency +
                 cfg_.qualityWeight * clamp01(s.quality) *
                     kQualityAffinity[idx(v)] - penalty);
}

Decision VersionSelector::select(const std::string& origin, uint64_t nowMs) {
  std::lock_guard<std::mutex> lk(mu_);
  OriginHealth& h = state(origin);
  const uint64_t t = now(nowMs);
  const bool forceH1 = h.forcedH1Until > t;
  const bool allowH3 = !forceH1 && cooldownRemaining(h, Version::H3, t) == 0;
  const bool allowH2 = !forceH1 && cooldownRemaining(h, Version::H2, t) == 0;
  const AlpnPlan plan = buildAlpnPlan(allowH3, allowH2, forceH1);

  Decision d;
  d.alpn = plan.all;
  d.quicAlpn = plan.quic;
  d.tcpAlpn = plan.tcp;
  const auto allowed = [&](Version v) {
    if (v == Version::H3) return allowH3;
    if (v == Version::H2) return allowH2;
    return !forceH1;
  };

  if (forceH1) {
    d.version = Version::H1;
    d.reason = "h1-fallback-after-goaway";
    h.sticky = Version::H1;
    h.hasSticky = true;
    return d;
  }

  for (int i = 0; i < static_cast<int>(Version::H1); ++i) {
    const Version v = static_cast<Version>(i);
    if (allowed(v) && h.versions[idx(v)].pendingProbe) {
      d.version = v;
      d.probing = true;
      d.reason = "cooldown-reprobe";
      return d;
    }
  }

  if (h.hasSticky && allowed(h.sticky) &&
      cooldownRemaining(h, h.sticky, t) == 0) {
    const double base = score(h, h.sticky, t);
    bool keep = true;
    for (int i = 0; i < static_cast<int>(h.sticky); ++i) {
      const Version c = static_cast<Version>(i);
      if (allowed(c) && cooldownRemaining(h, c, t) == 0 &&
          score(h, c, t) > base + cfg_.switchMargin) {
        keep = false;
        break;
      }
    }
    if (keep) {
      d.version = h.sticky;
      d.sticky = true;
      d.reason = "sticky";
      return d;
    }
  }

  Version best = Version::H1;
  double bestScore = -1.0;
  bool any = false;
  for (int i = 0; i < kVersionCount; ++i) {
    const Version v = static_cast<Version>(i);
    if (!allowed(v) || cooldownRemaining(h, v, t) != 0) continue;
    const double s = score(h, v, t);
    if (!any || s > bestScore + 1e-9) {
      best = v;
      bestScore = s;
      any = true;
    }
  }
  d.version = any ? best : Version::H1;
  d.reason = any ? "best-score" : "all-versions-in-cooldown";
  h.sticky = d.version;
  h.hasSticky = true;
  return d;
}

std::string VersionSelector::alpnList(const std::string& origin,
                                      uint64_t nowMs) {
  return select(origin, nowMs).alpn;
}

void VersionSelector::applyFailure(OriginHealth& h, Version v, Event e,
                                   uint64_t t) {
  VersionHealth& s = h.versions[idx(v)];
  s.attempts++;
  s.failures++;
  if (e == Event::AlpnFailure) s.alpnFailures++;
  if (e == Event::GoAway) s.goaways++;
  if (e == Event::UnexpectedClose) s.closes++;
  s.pendingProbe = true;
  s.backoff = std::min(4u, s.backoff * 2);
  const uint64_t cd = std::min(cfg_.cooldownMs * s.backoff, cfg_.maxCooldownMs);
  s.cooldownUntil = t + cd;
  if (e == Event::GoAway) {

    h.forcedH1Until = t + cfg_.h1HoldMs;
    h.sticky = Version::H1;
    h.hasSticky = true;
  }
}

void VersionSelector::recordSuccess(const std::string& origin, Version v,
                                    uint32_t handshakeMs, uint64_t nowMs) {
  std::lock_guard<std::mutex> lk(mu_);
  OriginHealth& h = state(origin);
  (void)now(nowMs);
  VersionHealth& s = h.versions[idx(v)];
  const double quality = s.quality;
  if (s.pendingProbe) {

    s = VersionHealth{};
    s.quality = quality;
  }
  s.attempts++;
  s.successes++;
  s.cooldownUntil = 0;
  s.pendingProbe = false;
  s.backoff = 1;
  if (handshakeMs > 0) {
    s.handshakeMs = s.handshakeMs > 0.0
        ? 0.6 * s.handshakeMs + 0.4 * handshakeMs
        : static_cast<double>(handshakeMs);
  }
  if (v != Version::H1) h.forcedH1Until = 0;
  h.sticky = v;
  h.hasSticky = true;
}

void VersionSelector::recordEvent(const std::string& origin, Version v,
                                  Event e, uint32_t latencyMs,
                                  uint64_t nowMs) {
  const uint64_t t = now(nowMs);
  if (e == Event::HandshakeSuccess || e == Event::RequestSuccess) {
    recordSuccess(origin, v, latencyMs, t);
    return;
  }
  std::lock_guard<std::mutex> lk(mu_);
  applyFailure(state(origin), v, e, t);
}

void VersionSelector::recordFailure(const std::string& origin, Version v,
                                    uint64_t nowMs) {
  recordEvent(origin, v, Event::HandshakeFailure, 0, nowMs);
}

void VersionSelector::recordAlpnFailure(const std::string& origin, Version v,
                                        uint64_t nowMs) {
  recordEvent(origin, v, Event::AlpnFailure, 0, nowMs);
}

void VersionSelector::recordGoAway(const std::string& origin, Version v,
                                   uint64_t nowMs) {
  recordEvent(origin, v, Event::GoAway, 0, nowMs);
}

void VersionSelector::recordClose(const std::string& origin, Version v,
                                  uint64_t nowMs) {
  recordEvent(origin, v, Event::UnexpectedClose, 0, nowMs);
}

void VersionSelector::observeAlpn(const std::string& origin,
                                  const std::string& selectedAlpn, bool ok,
                                  uint32_t latencyMs, uint64_t nowMs) {
  const std::string v = versionFromAlpn(selectedAlpn);
  if (v == "h3") {
    recordEvent(origin, Version::H3,
                ok ? Event::HandshakeSuccess : Event::AlpnFailure,
                latencyMs, nowMs);
  } else if (v == "h2") {
    recordEvent(origin, Version::H2,
                ok ? Event::HandshakeSuccess : Event::AlpnFailure,
                latencyMs, nowMs);
  } else if (v == "http/1.1") {
    recordEvent(origin, Version::H1,
                ok ? Event::HandshakeSuccess : Event::RequestFailure,
                latencyMs, nowMs);
  } else {
    Decision d = select(origin, nowMs);
    recordEvent(origin, d.version, Event::AlpnFailure, latencyMs, nowMs);
  }
}

void VersionSelector::recordQuality(const std::string& origin, double score) {
  std::lock_guard<std::mutex> lk(mu_);
  OriginHealth& h = state(origin);
  for (int i = 0; i < kVersionCount; ++i) {
    h.versions[i].quality = clamp01(score);
  }
}

void VersionSelector::recordQuality(const std::string& origin, Version v,
                                    double score) {
  std::lock_guard<std::mutex> lk(mu_);
  state(origin).versions[idx(v)].quality = clamp01(score);
}

OriginHealth VersionSelector::health(const std::string& origin) const {
  std::lock_guard<std::mutex> lk(mu_);
  return find(origin);
}

void VersionSelector::reset(const std::string& origin) {
  std::lock_guard<std::mutex> lk(mu_);
  origins_.erase(origin);
}

void VersionSelector::resetAll() {
  std::lock_guard<std::mutex> lk(mu_);
  origins_.clear();
}

size_t VersionSelector::originCount() const {
  std::lock_guard<std::mutex> lk(mu_);
  return origins_.size();
}

}
}
}
