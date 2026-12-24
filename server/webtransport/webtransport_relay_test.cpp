
#include "detail/net/udp_listener.h"
#include "detail/net/udp.h"
#include "detail/testsupport/test_server.h"
#include "h3_client.h"
#include "quic_tls_driver.h"
#include "webtransport_relay.h"
#include "croak/quic.h"
#include <algorithm>
#include <chrono>
#include <cstring>
#include <functional>
#include <iostream>
#include <map>
#include <string>
#include <vector>

namespace {

using croak::Bytes;
using croak::View;
using croak::relay::GtFrame;
using croak::relay::Op;
using croak::webtransport::WebTransportRelay;
using croak::webtransport::WebTransportOptions;

int checks = 0, failures = 0;
void check(bool ok, const std::string& name, const std::string& detail = "") {
  ++checks;
  if (!ok) ++failures;
  std::cout << (ok ? "PASS " : "FAIL ") << name << (detail.empty() ? "" : " (" + detail + ")")
            << "\n";
}

Bytes clientTransportParams() {
  Bytes p = croak::quic_driver::makeDefaultTransportParams(16u << 20, 100, 100);
  croak::append(p, croak::writeVarint(0x20));
  croak::append(p, croak::writeVarint(1200));
  return p;
}

bool isCgtOp(uint8_t op) { return op >= 0x01 && op <= 0x0b; }

struct Client {
  croak::quic_driver::UdpQuicIO io{croak::quic_driver::Role::Client};
  std::map<uint64_t, Bytes> inbound;
  std::map<uint64_t, uint64_t> settings;
  std::vector<GtFrame> frames;
  Bytes connectHeaders;
  Bytes controlRecords;
  uint64_t controlPrefixLen = 0;
  size_t controlParsed = 0;
  std::string lastError;

  bool connect(WebTransportRelay& relay, std::string& err) {
    croak::quic_driver::QuicTlsConfig cfg;
    cfg.host = "localhost";
    cfg.alpn = "h3";
    cfg.verify = false;
    cfg.transportParams = clientTransportParams();
    if (!io.bindLoopback(err)) return false;
    if (!io.setPeer("127.0.0.1", relay.port(), err)) return false;
    if (!io.startClient(cfg, err)) return false;
    return io.driver().handshake(err);
  }

  void pumpOnce() {
    std::string err;
    io.pump(10, err);
    if (!err.empty()) lastError = err;
    uint8_t buf[8192];
    std::vector<uint64_t> ids = {0, 2, 4, 3, 7, 11};
    for (uint64_t id : io.driver().peerStreams()) ids.push_back(id);
    for (uint64_t id : ids) {
      for (;;) {
        const int n = io.recv(id, buf, sizeof(buf));
        if (n > 0) croak::append(inbound[id], View(buf, static_cast<size_t>(n)));
        else break;
      }
    }
  }

  void pumpFor(const std::function<bool()>& done, uint32_t maxMs = 6000) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(maxMs);
    while (!done() && std::chrono::steady_clock::now() < deadline) pumpOnce();
  }

  void parseSettings() {
    for (const auto& kv : inbound) {
      const Bytes& b = kv.second;
      if (b.size() < 2 || b[0] != croak::h3::kStreamTypeControl) continue;
      size_t pos = 1;
      while (pos < b.size()) {
        croak::H3Frame type{};
        View payload;
        size_t used = 0;
        if (!croak::decodeH3Frame(View(b).sub(pos), type, payload, used)) break;
        pos += used;
        if (type != croak::H3Frame::Settings) continue;
        size_t p = 0;
        while (p < payload.size) {
          uint64_t id = 0, val = 0, u = 0;
          if (!croak::readVarint(payload.sub(p), id, u)) break;
          p += u;
          if (!croak::readVarint(payload.sub(p), val, u)) break;
          p += u;
          settings[id] = val;
        }
      }
    }
  }

  void parseConnectResponse() {
    croak::H3Frame type{};
    View payload;
    size_t used = 0;
    if (croak::decodeH3Frame(View(inbound[0]), type, payload, used) &&
        type == croak::H3Frame::Headers) {
      connectHeaders.assign(payload.data, payload.data + payload.size);
    }
  }

  void parseControlRecords() {
    const size_t startOff = std::max<size_t>(controlPrefixLen, controlParsed);
    if (inbound[4].size() <= startOff) return;
    Bytes recs(inbound[4].begin() + startOff, inbound[4].end());
    size_t pos = 0;
    while (pos < recs.size()) {
      uint64_t len = 0, u = 0;
      if (!croak::readVarint(View(recs).sub(pos), len, u)) break;
      const size_t start = pos + u;
      if (len > recs.size() - start) break;
      GtFrame f;
      if (croak::relay::decodeGtFrame(View(recs).sub(start, static_cast<size_t>(len)), f) &&
          isCgtOp(f.op)) {
        frames.push_back(std::move(f));
      }
      pos = start + static_cast<size_t>(len);
    }
    controlParsed = startOff + pos;
    controlRecords.assign(recs.begin() + pos, recs.end());
  }

  void sendRecord(uint64_t streamId, uint8_t op, uint32_t id, View payload = {}) {
    Bytes frame;
    croak::relay::encodeGtFrame(op, id, payload, frame);
    Bytes rec = croak::writeVarint(frame.size());
    croak::append(rec, View(frame));
    io.send(streamId, View(rec), false);
    io.driver().flush(lastError);
  }

  void openControlStream() {
    Bytes prefix = croak::writeVarint(0x41);
    croak::append(prefix, croak::writeVarint(0));
    const size_t before = inbound[4].size();
    io.send(4, View(prefix), false);
    controlPrefixLen = before;
    io.driver().flush(lastError);
  }
};

bool startH3Handshake(Client& c, WebTransportRelay& relay, std::string& err) {
  if (!c.connect(relay, err)) return false;
  Bytes settings;
  const std::pair<uint64_t, uint64_t> vals[] = {
      {0x01, 0}, {0x06, 65536}, {0x08, 1}, {0x2a9a, 1}, {0x33, 1},
  };
  for (const auto& kv : vals) {
    croak::append(settings, croak::writeVarint(kv.first));
    croak::append(settings, croak::writeVarint(kv.second));
  }
  Bytes ctrl = croak::writeVarint(croak::h3::kStreamTypeControl);
  croak::append(ctrl, croak::encodeH3Frame(croak::H3Frame::Settings, View(settings)));
  const std::vector<croak::H3Header> connect = {
      {":method", "CONNECT"},
      {":protocol", "webtransport"},
      {":scheme", "https"},
      {":authority", "127.0.0.1:" + std::to_string(relay.port())},
      {":path", "/gtp"},
      {"origin", "http://127.0.0.1:8090"},
      {"sec-webtransport-http3-draft02", "1"},
  };
  croak::h3::qpack::Encoder qenc(0);
  Bytes headers = croak::encodeH3Frame(
      croak::H3Frame::Headers, View(qenc.encodeFieldSection(connect, 0)));
  if (!c.io.send(2, View(ctrl), false) ||
      !c.io.send(6, View(croak::writeVarint(0x02)), false) ||
      !c.io.send(10, View(croak::writeVarint(0x03)), false) ||
      !c.io.send(0, View(headers), false) ||
      !c.io.driver().flush(err)) {
    return false;
  }
  c.pumpFor([&] {
    c.parseSettings();
    c.parseConnectResponse();
    return c.settings.count(0x2a9a) && !c.connectHeaders.empty();
  });
  return true;
}

}

int runWebTransportRelayTest(int, char**) {
  std::cout << "Croak WebTransport/QUIC relay deterministic test\n";
  std::string err;
  croak::relay::testsupport::UpstreamTestServer upstream(false, false);
  if (!upstream.start(err)) { check(false, "upstream HTTP/1.1 start", err); return 1; }
  WebTransportOptions opts;
  opts.port = 0;
  WebTransportRelay relay(opts);
  if (!relay.start(err)) { check(false, "WebTransportRelay start", err); return 1; }

  Client c;
  const bool handshake = startH3Handshake(c, relay, err);
  check(handshake, "QUIC v1 + TLS 1.3 + ALPN h3 + H3 extended CONNECT", err);
  check(c.io.driver().alpn() == "h3", "ALPN negotiated h3");
  check(c.settings.count(0x2a9a) && c.settings[0x2a9a] > 0,
        "H3 SETTINGS_WEBTRANSPORT_MAX_SESSIONS 0x2a9a",
        "value=" + std::to_string(c.settings[0x2a9a]));
  check(c.settings.count(0x2a9b) && c.settings[0x2a9b] >= 1200,
        "H3 SETTINGS_WEBTRANSPORT_MAX_DATAGRAM_SIZE 0x2a9b",
        "value=" + std::to_string(c.settings[0x2a9b]));

  c.pumpFor([&] {
    c.parseControlRecords();
    c.parseConnectResponse();
    return !c.connectHeaders.empty();
  }, 3000);
  std::vector<croak::H3Header> resp;
  bool blocked = false, ack = false;
  const bool hdrOk = croak::h3::qpack::Decoder(4096).decodeFieldSection(
      View(c.connectHeaders), resp, blocked, ack, err);
  std::string status, sessionId;
  for (const auto& h : resp) {
    if (h.name == ":status") status = h.value;
    if (h.name == "sec-webtransport-session-id") sessionId = h.value;
  }
  check(hdrOk && status == "200", "extended CONNECT 200", status);
  check(!sessionId.empty(), "WebTransport-Session-ID header", sessionId);
  check(relay.stats().extendedConnectOk, "relay accepted /gtp WebTransport session");

  c.openControlStream();
  const std::string openJson =
      "{\"method\":\"GET\",\"url\":\"" + upstream.baseUrl() +
      "/get\",\"headers\":[[\"x-croak-wt\",\"1\"]],"
      "\"croak\":{\"h3\":\"AAAA\",\"qpack\":\"AAAA\",\"window\":\"AQAAAAQ\"}}";
  c.sendRecord(4, uint8_t(Op::HttpOpen), 1, croak::relay::strView(openJson.c_str()));
  c.sendRecord(4, uint8_t(Op::Credit), 1, View(croak::relay::encodeCredit(262144)));
  c.sendRecord(4, uint8_t(Op::End), 1);

  c.pumpFor([&] {
    c.parseControlRecords();
    return std::any_of(c.frames.begin(), c.frames.end(), [](const GtFrame& f) {
      return f.id == 1 && f.op == uint8_t(Op::End);
    });
  }, 8000);

  uint16_t httpStatus = 0;
  bool gotCredit = false, gotEnd = false;
  Bytes body;
  for (const auto& f : c.frames) {
    if (f.op == uint8_t(Op::Credit) && f.id == 1 && f.payload.size() == 4) {
      if (croak::relay::decodeCredit(View(f.payload)) == 262144) gotCredit = true;
    } else if (f.op == uint8_t(Op::HttpHead) && f.id == 1) {
      croak::relay::Json j;
      std::string jerr;
      if (croak::relay::jsonParse(View(f.payload), j, jerr)) {
        const croak::relay::Json* st = j.find("status");
        if (st) httpStatus = static_cast<uint16_t>(st->integer());
      }
    } else if (f.op == uint8_t(Op::Data) && f.id == 1) {
      croak::append(body, View(f.payload));
    } else if (f.op == uint8_t(Op::End) && f.id == 1) {
      gotEnd = true;
    }
  }
  check(gotCredit, "initial S->C byte credit 262144 on HTTPOpen");
  check(httpStatus == 200, "HTTP GET 200 through Croak egress", std::to_string(httpStatus));
  check(body.size() == 40960, "exact body length (40960 bytes)", std::to_string(body.size()));
  bool exact = body.size() == 40960;
  for (size_t i = 0; exact && i < body.size(); ++i) if (body[i] != 'G') exact = false;
  check(exact && gotEnd, "exact body bytes + Op::End");

  const size_t beforeAbort = c.frames.size();
  const std::string slowJson =
      "{\"method\":\"GET\",\"url\":\"" + upstream.baseUrl() +
      "/slow\",\"headers\":[]}";
  c.sendRecord(4, uint8_t(Op::HttpOpen), 2, croak::relay::strView(slowJson.c_str()));
  c.sendRecord(4, uint8_t(Op::Credit), 2, View(croak::relay::encodeCredit(4096)));
  c.sendRecord(4, uint8_t(Op::End), 2);
  c.pumpFor([&] {
    c.parseControlRecords();
    size_t sent = 0;
    for (const auto& f : c.frames) {
      if (f.id == 2 && f.op == uint8_t(Op::Data)) sent += f.payload.size();
    }
    return sent >= 4096;
  }, 8000);
  size_t slowBytes = 0;
  for (const auto& f : c.frames) {
    if (f.id == 2 && f.op == uint8_t(Op::Data)) slowBytes += f.payload.size();
  }
  check(slowBytes == 4096, "byte credit caps S->C DATA before replenishment",
        std::to_string(slowBytes));

  c.sendRecord(4, uint8_t(Op::Abort), 2);
  c.pumpFor([&] { c.parseControlRecords(); return false; }, 400);
  size_t afterAbortBytes = 0;
  for (size_t i = beforeAbort; i < c.frames.size(); ++i) {
    if (c.frames[i].id == 2 && c.frames[i].op == uint8_t(Op::Data)) {
      afterAbortBytes += c.frames[i].payload.size();
    }
  }
  check(afterAbortBytes == 4096, "Op::Abort cancels upstream stream promptly",
        std::to_string(afterAbortBytes));
  check(relay.stats().controlFrames > 0 && relay.stats().datagrams == 0,
        "CGT/1 frames carried on control stream without duplicate datagrams");
  check(relay.stats().lastError.empty(), "relay no fatal errors", relay.stats().lastError);

  relay.stop();
  upstream.stop();
  std::cout << "RESULT: " << (checks - failures) << "/" << checks << " checks passed\n";
  return failures ? 1 : 0;
}
