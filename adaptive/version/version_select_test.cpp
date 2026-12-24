
#include "version_selector.h"

#include <iostream>
#include <string>

using croak::adaptive::version::AlpnPlan;
using croak::adaptive::version::Config;
using croak::adaptive::version::Decision;
using croak::adaptive::version::Event;
using croak::adaptive::version::Version;
using croak::adaptive::version::VersionSelector;
using croak::adaptive::version::buildAlpnPlan;
using croak::adaptive::version::versionFromAlpn;
using croak::adaptive::version::versionName;

static int gChecks = 0;
static int gFailed = 0;
#define CHECK(expr) do {                                              \
    ++gChecks;                                                        \
    if (!(expr)) {                                                    \
      ++gFailed;                                                      \
      std::cout << "FAIL line " << __LINE__ << ": " #expr << "\n";    \
    }                                                                 \
  } while (0)

static void testAlpnPlanBuilder() {
  AlpnPlan full = buildAlpnPlan(true, true);
  CHECK(full.all == "h3,h2,http/1.1");
  CHECK(full.quic == "h3");
  CHECK(full.tcp == "h2,http/1.1");

  AlpnPlan noH3 = buildAlpnPlan(false, true);
  CHECK(noH3.all == "h2,http/1.1");
  CHECK(noH3.quic.empty());
  CHECK(noH3.tcp == "h2,http/1.1");

  AlpnPlan noH2 = buildAlpnPlan(true, false);
  CHECK(noH2.all == "h3,http/1.1");
  CHECK(noH2.quic == "h3");
  CHECK(noH2.tcp == "http/1.1");

  AlpnPlan h1 = buildAlpnPlan(true, true, true);
  CHECK(h1.all == "http/1.1");
  CHECK(h1.quic.empty());
  CHECK(h1.tcp == "http/1.1");

  CHECK(std::string(versionName(Version::H3)) == "h3");
  CHECK(std::string(versionName(Version::H2)) == "h2");
  CHECK(std::string(versionName(Version::H1)) == "http/1.1");
  CHECK(versionFromAlpn("h3") == "h3");
  CHECK(versionFromAlpn("h2") == "h2");
  CHECK(versionFromAlpn("http/1.1") == "http/1.1");
  CHECK(versionFromAlpn("").empty());
}

static void testHealthySelectsH3() {
  uint64_t t = 1000;
  VersionSelector sel({}, [&] { return t; });
  const std::string origin = "https://healthy.example";

  Decision d = sel.select(origin, t);
  CHECK(d.version == Version::H3);
  CHECK(d.alpn == "h3,h2,http/1.1");
  CHECK(d.quicAlpn == "h3");
  CHECK(d.tcpAlpn == "h2,http/1.1");
  CHECK(!d.probing);
  CHECK(sel.alpnList(origin, t) == "h3,h2,http/1.1");

  sel.recordSuccess(origin, Version::H3, 40, t);
  d = sel.select(origin, t);
  CHECK(d.version == Version::H3);
  CHECK(d.sticky);
  CHECK(sel.health(origin).versions[0].successes == 1);
  CHECK(sel.health(origin).versions[0].handshakeMs == 40.0);
}

static void testH3AlpnFailureDegradesToH2() {
  uint64_t t = 1000;
  VersionSelector sel({}, [&] { return t; });
  const std::string origin = "https://alpn.example";

  sel.recordSuccess(origin, Version::H3, 35, t);
  CHECK(sel.select(origin, t).version == Version::H3);

  sel.recordAlpnFailure(origin, Version::H3, t);
  CHECK(sel.cooldownRemaining(sel.health(origin), Version::H3, t) == 60000);
  Decision d = sel.select(origin, t);
  CHECK(d.version == Version::H2);
  CHECK(d.alpn == "h2,http/1.1");
  CHECK(d.quicAlpn.empty());
  CHECK(d.tcpAlpn == "h2,http/1.1");
  CHECK(!d.probing);

  sel.recordSuccess(origin, Version::H2, 55, t);
  d = sel.select(origin, t);
  CHECK(d.version == Version::H2);
  CHECK(d.sticky);
  CHECK(sel.health(origin).versions[0].alpnFailures == 1);
}

static void testGoAwayForcesH1() {
  uint64_t t = 1000;
  VersionSelector sel({}, [&] { return t; });
  const std::string origin = "https://goaway.example";

  sel.recordSuccess(origin, Version::H2, 60, t);
  CHECK(sel.select(origin, t).version == Version::H2);

  sel.recordGoAway(origin, Version::H2, t);
  CHECK(sel.health(origin).forcedH1Until == t + 60000);
  Decision d = sel.select(origin, t);
  CHECK(d.version == Version::H1);
  CHECK(d.alpn == "http/1.1");
  CHECK(d.quicAlpn.empty());
  CHECK(d.tcpAlpn == "http/1.1");
  CHECK(d.reason == "h1-fallback-after-goaway");

  const std::string h3Origin = "https://h3-goaway.example";
  sel.recordGoAway(h3Origin, Version::H3, t);
  d = sel.select(h3Origin, t);
  CHECK(d.version == Version::H1);
  CHECK(d.alpn == "http/1.1");
  CHECK(sel.health(h3Origin).forcedH1Until > t);

  t += 60001;
  d = sel.select(origin, t);
  CHECK(d.version == Version::H2);
  CHECK(d.probing);
  CHECK(d.alpn == "h3,h2,http/1.1");
  CHECK(d.quicAlpn == "h3");
  sel.recordSuccess(origin, Version::H2, 50, t);
  CHECK(sel.select(origin, t).version == Version::H2);

  const std::string closeOrigin = "https://close.example";
  sel.recordClose(closeOrigin, Version::H2, t);
  CHECK(sel.cooldownRemaining(sel.health(closeOrigin), Version::H2, t) > 0);
  CHECK(sel.health(closeOrigin).forcedH1Until == 0);
  d = sel.select(closeOrigin, t);
  CHECK(d.version == Version::H3);
  CHECK(d.alpn == "h3,http/1.1");
  CHECK(d.tcpAlpn == "http/1.1");
}

static void testCooldownReprobeAndRepromotion() {
  uint64_t t = 1000;
  VersionSelector sel({}, [&] { return t; });
  const std::string origin = "https://probe.example";

  sel.recordAlpnFailure(origin, Version::H3, t);
  CHECK(sel.select(origin, t).version == Version::H2);
  sel.recordSuccess(origin, Version::H2, 70, t);

  t += 60000;
  Decision d = sel.select(origin, t);
  CHECK(d.version == Version::H3);
  CHECK(d.probing);
  CHECK(d.reason == "cooldown-reprobe");
  CHECK(d.alpn == "h3,h2,http/1.1");

  sel.recordSuccess(origin, Version::H3, 30, t);
  CHECK(sel.health(origin).versions[0].pendingProbe == false);
  d = sel.select(origin, t);
  CHECK(d.version == Version::H3);
  CHECK(!d.probing);
  CHECK(d.sticky);
  CHECK(d.quicAlpn == "h3");

  const std::string flapping = "https://flapping.example";
  sel.recordAlpnFailure(flapping, Version::H3, 1000);
  CHECK(sel.select(flapping, 1000).version == Version::H2);
  t = 61000;
  CHECK(sel.select(flapping, t).probing);
  sel.recordAlpnFailure(flapping, Version::H3, t);
  CHECK(sel.cooldownRemaining(sel.health(flapping), Version::H3, t) == 120000);
  d = sel.select(flapping, t);
  CHECK(d.version == Version::H2);
  CHECK(!d.probing);
}

static void testStickyAndHysteresis() {
  uint64_t t = 1000;
  Config cfg;
  cfg.switchMargin = 0.05;
  VersionSelector sel(cfg, [&] { return t; });
  const std::string origin = "https://sticky.example";

  sel.recordSuccess(origin, Version::H2, 60, t);
  sel.recordQuality(origin, Version::H2, 0.95);

  CHECK(sel.score(sel.health(origin), Version::H3, t) >
        sel.score(sel.health(origin), Version::H2, t));
  Decision d = sel.select(origin, t);
  CHECK(d.version == Version::H2);
  CHECK(d.sticky);
  CHECK(d.reason == "sticky");

  sel.recordQuality(origin, Version::H2, 0.60);
  d = sel.select(origin, t);
  CHECK(d.version == Version::H3);
  CHECK(!d.sticky);
  CHECK(sel.select(origin, t).sticky);
}

static void testQualityAndLatencyScoring() {
  uint64_t t = 1000;
  VersionSelector sel({}, [&] { return t; });
  const std::string origin = "https://quality.example";

  const double neutral = sel.score(sel.health(origin), Version::H3, t);
  sel.recordSuccess(origin, Version::H3, 40, t);
  const double fast = sel.score(sel.health(origin), Version::H3, t);
  CHECK(fast > neutral);

  sel.recordSuccess(origin, Version::H3, 380, t);
  const double slow = sel.score(sel.health(origin), Version::H3, t);
  CHECK(slow < fast);

  sel.recordQuality(origin, 0.2);
  CHECK(sel.score(sel.health(origin), Version::H3, t) < slow);
  CHECK(sel.health(origin).versions[0].quality == 0.2);

  sel.recordQuality(origin, 1.0);
  sel.recordGoAway(origin, Version::H3, t);
  CHECK(sel.score(sel.health(origin), Version::H3, t) < slow);
  CHECK(sel.health(origin).versions[0].goaways == 1);
}

static void testMultiOriginIsolation() {
  uint64_t t = 1000;
  VersionSelector sel({}, [&] { return t; });
  const std::string a = "https://a.example";
  const std::string b = "https://b.example";

  sel.recordAlpnFailure(a, Version::H3, t);
  sel.recordGoAway(a, Version::H2, t);
  CHECK(sel.select(a, t).version == Version::H1);
  CHECK(sel.select(b, t).version == Version::H3);
  CHECK(sel.select(b, t).alpn == "h3,h2,http/1.1");

  sel.recordQuality(a, 0.1);
  CHECK(sel.health(b).versions[0].quality == 1.0);
  CHECK(sel.health(a).versions[0].alpnFailures == 1);
  CHECK(sel.health(b).versions[0].alpnFailures == 0);
  CHECK(sel.originCount() == 2);

  sel.reset(a);
  CHECK(sel.originCount() == 1);
  CHECK(sel.select(a, t).version == Version::H3);
  CHECK(sel.select(b, t).version == Version::H3);
  sel.resetAll();
  CHECK(sel.originCount() == 0);
}

static void testObserveAlpn() {
  uint64_t t = 1000;
  VersionSelector sel({}, [&] { return t; });
  const std::string origin = "https://observe.example";

  sel.observeAlpn(origin, "h3", false, 0, t);
  CHECK(sel.select(origin, t).version == Version::H2);
  sel.observeAlpn(origin, "h2", true, 50, t);
  CHECK(sel.select(origin, t).version == Version::H2);
  CHECK(sel.health(origin).versions[1].successes == 1);
  sel.recordEvent(origin, Version::H2, Event::UnexpectedClose, 0, t);
  CHECK(sel.cooldownRemaining(sel.health(origin), Version::H2, t) > 0);
}

int main() {
  testAlpnPlanBuilder();
  testHealthySelectsH3();
  testH3AlpnFailureDegradesToH2();
  testGoAwayForcesH1();
  testCooldownReprobeAndRepromotion();
  testStickyAndHysteresis();
  testQualityAndLatencyScoring();
  testMultiOriginIsolation();
  testObserveAlpn();
  std::cout << "RESULT " << (gChecks - gFailed) << "/" << gChecks
            << " checks passed\n";
  return gFailed ? 1 : 0;
}
