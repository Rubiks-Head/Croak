
#include "curl_parity.h"
#include "detail/net/common.h"
#include "detail/sessions/sessions.h"
#include "detail/testsupport/ws/ws_peer.h"
#include "detail/ws/ws.h"
#include "detail/ws/ws_client.h"
#include "relay.h"

#include <chrono>
#include <cstdio>
#include <functional>
#include <iostream>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

using namespace croak;
using namespace croak::relay;
using Clock = std::chrono::steady_clock;

namespace {

int g_checks = 0;
int g_failures = 0;

void check(bool ok, const std::string& label) {
  ++g_checks;
  if (!ok) {
    ++g_failures;
    std::cerr << "FAIL [" << g_checks << "] " << label << "\n";
  } else {
    std::cout << "PASS [" << g_checks << "] " << label << "\n";
  }
}

std::string str(View v) {
  return v.size ? std::string(reinterpret_cast<const char*>(v.data), v.size) : std::string();
}
std::string jstr(const std::string& s) { return jsonStringify(Json::string(s)); }
bool hasInjectedLine(const std::string& wire) {
  return wire.find("Host: evil") != std::string::npos ||
         wire.find("X-Evil:") != std::string::npos ||
         wire.find("X-Inject:") != std::string::npos;
}

class RawTcpProbe {
 public:
  void setResponder(std::function<std::string(const std::string&)> fn) { responder_ = std::move(fn); }
  bool start(std::string& err) {
    if (!listener_.listen("127.0.0.1", 0, port_, err)) return false;
    stop_ = false;
    worker_ = std::thread([this] { loop(); });
    return true;
  }
  void stop() {
    stop_ = true;
    listener_.close();
    if (worker_.joinable()) worker_.join();
  }
  uint16_t port() const { return port_; }
  std::string captured() const {
    std::lock_guard<std::mutex> lk(mu_);
    return captured_;
  }

 private:
  void loop() {
    while (!stop_) {
      const intptr_t fd = listener_.acceptOne(100);
      if (fd < 0) continue;
      SocketTransport s;
      s.adopt(fd);
      s.setTimeouts(250);
      std::string data;
      uint8_t buf[4096];
      while (!stop_ && data.find("\r\n\r\n") == std::string::npos) {
        const int n = s.recv(buf, sizeof(buf));
        if (n <= 0) break;
        data.append(reinterpret_cast<const char*>(buf), static_cast<size_t>(n));
      }
      {
        std::lock_guard<std::mutex> lk(mu_);
        captured_ += data;
      }
      if (responder_) {
        const std::string reply = responder_(data);
        if (!reply.empty()) s.send(View(reinterpret_cast<const uint8_t*>(reply.data()), reply.size()));
      }
      s.close();
    }
  }
  SocketTransport listener_;
  uint16_t port_ = 0;
  std::atomic<bool> stop_{true};
  std::function<std::string(const std::string&)> responder_;
  mutable std::mutex mu_;
  std::string captured_;
  std::thread worker_;
};

bool cleanWire(const std::string& wire) {
  size_t lines = 0;
  for (size_t i = 0; i < wire.size(); ++i) {
    if (wire[i] == '\n') ++lines;
  }
  return !hasInjectedLine(wire) && lines <= 12;
}

void testSharedValidator() {
  const std::string nul = std::string("X\0Y", 3);
  check(isValidHeaderName(strView("X-Test")) &&
        isValidHeaderName(strView("!#$%&'*+-.^_`|~0123")),
        "shared: RFC 9110 token names accepted");
  check(!isValidHeaderName({}) && !isValidHeaderName(strView("Bad Name")) &&
        !isValidHeaderName(strView("Bad:Name")) && !isValidHeaderName(strView("X\r\nY")) &&
        !isValidHeaderName(strView("X\tY")) && !isValidHeaderName(viewOf(nul)) &&
        !isValidHeaderName(strView("X(Y)")) && !isValidHeaderName(strView("X/Y")),
        "shared: invalid token names rejected (CRLF/SP/CTL/separators)");
  check(isValidHeaderValue({}) && isValidHeaderValue(strView("  value \t")) &&
        isValidHeaderValue(strView("a\tb")),
        "shared: valid field values with OWS/HTAB accepted");
  check(!isValidHeaderValue(strView("1\r\nHost: evil")) &&
        !isValidHeaderValue(strView("1\nHost: evil")) &&
        !isValidHeaderValue(strView("1\r\n Host: evil")) &&
        !isValidHeaderValue(viewOf(std::string("1\0Host: evil", 12))) &&
        !isValidHeaderValue(strView("1\x01")) && !isValidHeaderValue(strView("1\x0b")) &&
        !isValidHeaderValue(strView("1\x0c")) && !isValidHeaderValue(strView("1\x7f")) &&
        !isValidHeaderValue(strView("1\x80")),
        "shared: CR/LF/NUL/CTL/obs-fold/non-ASCII values rejected");
  Headers in{{"X-Test", "  ok\t"}, {"Accept", "*/*"}}, out;
  check(sanitizeHeaders(in, out) && out.size() == 2 && out[0].first == "X-Test" &&
        out[0].second == "ok" && out[1].second == "*/*" &&
        !sanitizeHeaders({{" X-Test ", "ok"}}, out),
        "shared: sanitizeHeaders trims value OWS, rejects padded names");
  check(!sanitizeHeaders({{"X-Ok", "1"}, {"X-Evil\r\nHost: evil", "1"}}, out) && out.empty() &&
        !sanitizeHeaders({{"X-Ok", "1"}, {"X-Inject", "1\r\nHost: evil"}}, out) && out.empty(),
        "shared: sanitizeHeaders rejects whole list (no silent strip)");
  check(isSafeUriBytes(strView("/a%20b?q=x%20y")) &&
        !isSafeUriBytes(strView("/a%0d%0aHost:%20evil")) &&
        !isSafeUriBytes(strView("/a%0A")) && !isSafeUriBytes(strView("/a%00")) &&
        !isSafeUriBytes(strView("/a\r\nHost: evil")) &&
        !isSafeUriBytes(viewOf(std::string("/a\0b", 4))) &&
        !isSafeUriBytes(strView("/a\\b")) && !isSafeUriBytes(strView("/a b")),
        "shared: URI safety rejects controls, encoded controls, spaces, backslash");
}

void testUrlParsers() {
  const std::vector<std::string> bad = {
      "http://127.0.0.1:1/ok?q=1%0d%0aHost:%20evil",
      "http://127.0.0.1:1/ok\r\nHost: evil",
      "http://127.0.0.1:1/ok?q=\r\nX-Inject: 1",
      "http://127.0.0.1:1/#frag\r\nHost: evil",
      std::string("http://127.0.0.1:1/ok\0Host: evil", 32),
      "http://evil\r\nHost: victim/",
      "http://127.0.0.1:1/a\\b",
      "ws://127.0.0.1:1/ws?q=%0d%0aHost:%20evil",
      "wss://127.0.0.1:1/ws\r\nHost: evil",
  };
  client::UrlParts p;
  UrlSpec u;
  for (size_t i = 0; i < bad.size(); ++i) {
    check(!client::parseUrl(bad[i], p) && !relay::parseTargetUrl(bad[i], u),
          "parseUrl/parseTargetUrl reject payload #" + std::to_string(i + 1));
  }
  check(client::parseUrl("HTTP://User:Pass@Example.COM:8443/a/b?q=1#frag", p) &&
        p.host == "example.com" && p.port == 8443 && p.path == "/a/b" && p.query == "q=1",
        "parseUrl: benign URL still parses");
  check(client::parseUrl("http://example.com/a%20b?q=x%20y", p) && p.path == "/a%20b",
        "parseUrl: percent-encoded space still allowed");
  check(client::resolveLocation("http://example.com/", "/a\r\nHost: evil").empty(),
        "resolveLocation rejects CRLF in location");
}

void testJsonHeaderDecode() {
  auto run = [](const std::string& rawJson, const std::string& label) {
    Json j;
    std::string err;
    Headers out;
    const bool parsed = jsonParse(viewOf(rawJson), j, err);
    const bool ok = parsed && !headersFromJson(j.find("h"), out) &&
                    headersFromJson(j.find("h")).empty() && out.empty();
    check(ok, label);
  };
  run("{\"h\":[[\"X-Inject\",\"1\\r\\nHost: evil\"]]}", "json header decode: \\r\\n value");
  run("{\"h\":[[\"X-Evil\\r\\nHost: evil\",\"1\"]]}", "json header decode: \\r\\n name");
  run("{\"h\":[[\"X-Inject\",\"1\\u000aHost: evil\"]]}", "json header decode: \\u000a value");
  run("{\"h\":[[\"X-Inject\",\"1\\u000d\\u000aHost: evil\"]]}", "json header decode: \\u000d\\u000a");
  run("{\"h\":[[\"X-Inject\",\"1\\u0000Host: evil\"]]}", "json header decode: \\u0000 NUL");
  run("{\"h\":[[\"X-Inject\",\"1\\r\\n Host: evil\"]]}", "json header decode: obs-fold");
  run("{\"h\":[[\"Bad Name\",\"1\"]]}", "json header decode: invalid token name");
  run("{\"h\":[[\"X-Ok\",\"1\"],[\"X-Inject\",\"1\\nX: 2\"]]}",
      "json header decode: rejects mixed valid/invalid list");

  Json j;
  std::string err;
  Headers out;
  check(jsonParse(strView("{\"h\":[[\"X-Test\",\"  ok\\t\"],[\"Accept\",\"*/*\"]]}"), j, err) &&
        headersFromJson(j.find("h"), out) && out.size() == 2 &&
        out[0].first == "X-Test" && out[0].second == "ok",
        "json header decode: benign headers accepted and OWS trimmed");
}

void testSerializeH1() {
  const std::string nul = std::string("1\0Host: evil", 12);
  UrlSpec u{"http", "127.0.0.1", 80, "/ok", "q=1", "127.0.0.1:80"};
  UpstreamRequest req;
  req.method = "GET";
  req.headers = {{"X-Test", "ok"}};

  const Bytes good = serializeH1(u, req);
  const std::string goodText = str(View(good));
  check(!good.empty() && goodText.find("GET /ok?q=1 HTTP/1.1\r\nHost: 127.0.0.1:80\r\n") == 0 &&
        goodText.find("X-Test: ok\r\n") != std::string::npos && cleanWire(goodText),
        "serializeH1: benign request serialized cleanly");

  auto expectReject = [&](const std::string& label, auto&& mutate) {
    UrlSpec tu = u;
    UpstreamRequest tr = req;
    mutate(tu, tr);
    const Bytes wire = serializeH1(tu, tr);
    check(wire.empty() && cleanWire(str(View(wire))), label);
  };
  expectReject("serializeH1: reject CRLF method", [](UrlSpec&, UpstreamRequest& r) { r.method = "GET\r\nHost: evil"; });
  expectReject("serializeH1: reject NUL method", [](UrlSpec&, UpstreamRequest& r) { r.method = std::string("G\0ET", 3); });
  expectReject("serializeH1: reject CRLF path", [](UrlSpec& x, UpstreamRequest&) { x.path = "/ok\r\nHost: evil"; });
  expectReject("serializeH1: reject encoded CRLF query", [](UrlSpec& x, UpstreamRequest&) { x.query = "q=1%0d%0aHost: evil"; });
  expectReject("serializeH1: reject CRLF authority", [](UrlSpec& x, UpstreamRequest&) { x.authority = "127.0.0.1\r\nHost: evil"; });
  expectReject("serializeH1: reject CRLF header name", [&](UrlSpec&, UpstreamRequest& r) { r.headers = {{"X-Evil\r\nHost: evil", "1"}}; });
  expectReject("serializeH1: reject CRLF header value", [&](UrlSpec&, UpstreamRequest& r) { r.headers = {{"X-Inject", "1\r\nHost: evil"}}; });
  expectReject("serializeH1: reject NUL header value", [&](UrlSpec&, UpstreamRequest& r) { r.headers = {{"X-Inject", nul}}; });
  expectReject("serializeH1: reject obs-fold header value", [&](UrlSpec&, UpstreamRequest& r) { r.headers = {{"X-Inject", "1\r\n Host: evil"}}; });
  expectReject("serializeH1: reject invalid token header name", [&](UrlSpec&, UpstreamRequest& r) { r.headers = {{"Bad Name", "1"}}; });
  expectReject("serializeH1: reject invalid hop header name", [&](UrlSpec&, UpstreamRequest& r) { r.headers = {{"Host\r\nX-Inject", "1"}}; });
}

void testWsClientHandshakeEmit() {
  const SharedTls tls(TlsConfig{});
  struct Case {
    std::string url;
    WsClientOptions opts;
    std::string label;
  };
  std::vector<Case> cases;
  auto add = [&](std::string url, WsClientOptions opts, std::string label) {
    cases.push_back({std::move(url), std::move(opts), std::move(label)});
  };
  WsClientOptions base;
  base.protocols = {"echo-proto"};
  base.headers = {{"X-Test", "ok"}};
  add("ws://127.0.0.1:9/ws?q=1%0d%0aHost:%20evil", base, "WsClient: encoded CRLF in query");
  add("ws://127.0.0.1:9/ws\r\nHost: evil", base, "WsClient: raw CRLF in path");
  add("ws://127.0.0.1:9/#f\r\nHost: evil", base, "WsClient: CRLF in fragment");
  add("ws://evil\r\nHost: victim/ws", base, "WsClient: CRLF in host");
  {
    auto o = base; o.protocols = {"p\r\nHost: evil"};
    add("ws://127.0.0.1:9/ws", o, "WsClient: CRLF in subprotocol");
  }
  {
    auto o = base; o.headers = {{"X-Evil\r\nHost: evil", "1"}};
    add("ws://127.0.0.1:9/ws", o, "WsClient: CRLF in header name");
  }
  {
    auto o = base; o.headers = {{"X-Inject", "1\r\nHost: evil"}};
    add("ws://127.0.0.1:9/ws", o, "WsClient: CRLF in header value");
  }
  {
    auto o = base; o.headers = {{"X-Inject", std::string("1\0Host: evil", 12)}};
    add("ws://127.0.0.1:9/ws", o, "WsClient: NUL in header value");
  }
  {
    auto o = base; o.headers = {{"Sec-WebSocket-Key", "spoof"}};
    add("ws://127.0.0.1:9/ws", o, "WsClient: mixed-case forbidden upgrade header");
  }

  for (const auto& c : cases) {
    RawTcpProbe probe;
    std::string perr;
    if (!probe.start(perr)) { check(false, "WsClient probe start: " + perr); return; }
    WsClient client(tls);
    std::string err;
    const bool ok = client.connect(c.url, c.opts, err);
    client.close();
    probe.stop();
    const std::string wire = probe.captured();
    check(!ok && err.empty() == false && cleanWire(wire), c.label + " (" + err + ")");
  }

  RawTcpProbe probe;
  probe.setResponder([](const std::string& req) -> std::string {
    const size_t k = req.find("Sec-WebSocket-Key: ");
    if (k == std::string::npos) return {};
    const size_t e = req.find("\r\n", k);
    const std::string key = req.substr(k + 19, e - (k + 19));
    return "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
           "Sec-WebSocket-Accept: " + wsAcceptKey(key) + "\r\n\r\n";
  });
  std::string perr;
  if (probe.start(perr)) {
    WsClient client(tls);
    WsClientOptions opts;
    opts.protocols = {"echo-proto"};
    opts.headers = {{"X-Test", "ok"}};
    std::string err;
    const std::string url = "ws://127.0.0.1:" + std::to_string(probe.port()) + "/ws";
    const bool ok = client.connect(url, opts, err);
    client.close();
    probe.stop();
    const std::string wire = probe.captured();
    check(ok && wire.find("GET /ws HTTP/1.1\r\n") == 0 &&
          wire.find("Sec-WebSocket-Protocol: echo-proto\r\n") != std::string::npos &&
          wire.find("X-Test: ok\r\n") != std::string::npos && cleanWire(wire),
          "WsClient: benign handshake emitted and 101 accepted (" + err + ")");
  } else {
    check(false, "WsClient positive probe start: " + perr);
  }
}

bool sendHttpOpen(testsupport::WsPeer& peer, uint32_t id, const std::string& rawJson, std::string& outcome,
                  std::string& errText) {
  Json j;
  std::string jerr;
  if (!jsonParse(viewOf(rawJson), j, jerr)) { errText = jerr; return false; }
  Bytes frame;
  encodeGtFrame(uint8_t(Op::HttpOpen), id, viewOf(rawJson), frame);
  if (!peer.send(0x2, View(frame))) { errText = "send HttpOpen failed"; return false; }
  Bytes endFrame;
  encodeGtFrame(uint8_t(Op::End), id, {}, endFrame);
  if (!peer.send(0x2, View(endFrame))) { errText = "send End failed"; return false; }
  const auto deadline = Clock::now() + std::chrono::milliseconds(2000);
  while (Clock::now() < deadline) {
    WsMessage m;
    if (!peer.recv(m)) { errText = "peer read failed"; return false; }
    GtFrame f;
    if (!decodeGtFrame(View(m.payload), f) || f.id != id) continue;
    const Op op = static_cast<Op>(f.op);
    if (op == Op::Error) {
      outcome = "error";
      Json e;
      if (jsonParse(View(f.payload), e, jerr)) errText = e.find("message") ? e.find("message")->text() : "";
      return true;
    }
    if (op == Op::HttpHead) { outcome = "head"; return true; }
  }
  errText = "timeout";
  return false;
}

void testRelayHttpOpenIngest() {
  RawTcpProbe upstream;
  upstream.setResponder([](const std::string&) -> std::string {
    return "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
  });
  std::string perr;
  if (!upstream.start(perr)) { check(false, "relay upstream probe start: " + perr); return; }
  const std::string base = "http://127.0.0.1:" + std::to_string(upstream.port());

  RelayOptions ro;
  ro.host = "127.0.0.1";
  ro.port = 0;
  ro.path = "/gtp";
  CroakRelay relay(ro);
  std::string rerr;
  if (!relay.start(rerr)) { check(false, "relay start: " + rerr); upstream.stop(); return; }
  testsupport::WsPeer peer;
  std::string werr;
  if (!peer.connect(relay.endpoint(), werr)) {
    check(false, "relay WsPeer connect: " + werr);
    relay.stop(); upstream.stop(); return;
  }

  struct Case { std::string json; std::string label; };
  std::vector<Case> cases;
  auto desc = [&](const std::string& method, const std::string& url,
                  const std::string& headersJsonStr,
                  const std::string& origin = "", const std::string& referrer = "") {
    std::string s = "{\"method\":" + jstr(method) + ",\"url\":" + jstr(url) +
                    ",\"headers\":" + headersJsonStr;
    if (!origin.empty()) s += ",\"origin\":" + jstr(origin);
    if (!referrer.empty()) s += ",\"referrer\":" + jstr(referrer);
    return s + "}";
  };
  const std::string okHeaders = "[[\"X-Test\",\"ok\"]]";
  cases.push_back({desc("GET\r\nHost: evil", base + "/ok", okHeaders), "HTTPOpen: CRLF method"});
  cases.push_back({desc("GET", base + "/ok?q=1%0d%0aHost:%20evil", okHeaders), "HTTPOpen: encoded CRLF in URL"});
  cases.push_back({desc("GET", base + "/ok\r\nHost: evil", okHeaders), "HTTPOpen: raw CRLF in URL"});
  cases.push_back({desc("GET", base + "/ok", "[[\"X-Evil\\r\\nHost: evil\",\"1\"]]"), "HTTPOpen: CRLF header name"});
  cases.push_back({desc("GET", base + "/ok", "[[\"X-Inject\",\"1\\r\\nHost: evil\"]]"), "HTTPOpen: CRLF header value"});
  cases.push_back({desc("GET", base + "/ok", "[[\"X-Inject\",\"1\\u000aHost: evil\"]]"), "HTTPOpen: \\u000a header value"});
  cases.push_back({desc("GET", base + "/ok", "[[\"X-Inject\",\"1\\u0000Host: evil\"]]"), "HTTPOpen: NUL header value"});
  cases.push_back({desc("GET", base + "/ok", "[[\"X-Inject\",\"1\\r\\n Host: evil\"]]"), "HTTPOpen: obs-fold header"});
  cases.push_back({desc("GET", base + "/ok", "[[\"Bad Name\",\"1\"]]"), "HTTPOpen: invalid token name"});
  cases.push_back({desc("GET", base + "/ok", okHeaders, "https://good\r\nHost: evil"), "HTTPOpen: CRLF origin"});
  cases.push_back({desc("GET", base + "/ok", okHeaders, "", "https://good\r\nHost: evil"), "HTTPOpen: CRLF referrer"});

  for (size_t i = 0; i < cases.size(); ++i) {
    std::string outcome, errText;
    const bool sent = sendHttpOpen(peer, static_cast<uint32_t>(1000 + i), cases[i].json, outcome, errText);
    const std::string wire = upstream.captured();
    check(sent && outcome == "error" && cleanWire(wire),
          cases[i].label + " -> " + outcome + " (" + errText + ")");
  }

  std::string outcome, errText;
  const bool sent = sendHttpOpen(peer, 2000,
      desc("GET", base + "/ok", okHeaders, "https://example.test", "https://example.test/"),
      outcome, errText);
  const std::string wire = upstream.captured();
  check(sent && outcome == "head" && wire.find("GET /ok HTTP/1.1\r\n") == 0 &&
        wire.find("Host: 127.0.0.1:" + std::to_string(upstream.port()) + "\r\n") != std::string::npos &&
        wire.find("Origin: https://example.test\r\n") != std::string::npos &&
        cleanWire(wire),
        "HTTPOpen: benign request still reaches upstream cleanly -> " + outcome + " (" + errText + ")");

  peer.close();
  relay.stop();
  upstream.stop();
}

}

int main() {
  testSharedValidator();
  testUrlParsers();
  testJsonHeaderDecode();
  testSerializeH1();
  testWsClientHandshakeEmit();
  testRelayHttpOpenIngest();
  std::cout << "C01 RESULT " << (g_checks - g_failures) << "/" << g_checks << " checks passed\n";
  return g_failures == 0 ? 0 : 1;
}
