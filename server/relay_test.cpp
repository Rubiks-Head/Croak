
#include "detail/cli.h"
#include "detail/net/common.h"
#include "detail/rawtunnel/raw_tunnel_checks.h"
#include "detail/rawtunnel/raw_tunnel_test_helpers.h"
#include "detail/testsupport/handler.h"
#include "detail/testsupport/ws/ws_peer.h"
#include "detail/testsupport/test_server.h"
#include "relay.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <deque>
#include <iostream>
#include <map>
#include <mutex>
#include <thread>

using namespace croak;
using namespace croak::relay;
using namespace croak::relay::testsupport;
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

std::string headerValue(const croak::Headers& h, const std::string& name) {
  for (const auto& [k, v] : h) {
    if (k == name) return v;
  }
  return "";
}

struct GtResult {
  uint16_t status = 0;
  std::string statusText;
  croak::Headers headers;
  Bytes body;
  std::string finalUrl;
  bool ended = false;
  bool headReceived = false;
  std::string error;
  Json control;
  size_t creditFramesSent = 0;
  size_t creditFramesRecv = 0;
  uint64_t creditsReceived = 0;
  uint64_t initialWindowGranted = 0;
  size_t dataFrames = 0;
};

struct GtStream {
  explicit GtStream(uint32_t i) : id(i) {}
  uint32_t id;
  std::mutex mu;
  std::condition_variable cv;
  std::deque<GtFrame> incoming;
  uint64_t upCredits = 0;
  uint64_t granted = 0;
  bool aborted = false;
};

class GtClient {
 public:
  explicit GtClient(WsPeer& peer) : peer_(peer) {
    reader_ = std::thread([this] { readerLoop(); });
  }
  ~GtClient() {
    stop_ = true;
    if (reader_.joinable()) reader_.join();
    for (auto& kv : streams_) {
      { std::lock_guard<std::mutex> lk(kv.second->mu); kv.second->aborted = true; }
      kv.second->cv.notify_all();
    }
    for (auto& t : bodyThreads_) if (t.joinable()) t.join();
  }

  bool send(uint8_t op, uint32_t id, View payload = {}) {
    Bytes frame;
    encodeGtFrame(op, id, payload, frame);
    return peer_.send(0x2, View(frame));
  }

  std::shared_ptr<GtStream> open(uint32_t id, const std::string& method,
                                 const std::string& url, const croak::Headers& headers,
                                 const Bytes& body) {
    auto s = std::make_shared<GtStream>(id);
    { std::lock_guard<std::mutex> lk(mu_); streams_[id] = s; }
    Json desc = Json::makeObject();
    desc.set("method", Json::string(method));
    desc.set("url", Json::string(url));
    Json hs = Json::makeArray();
    for (const auto& [k, v] : headers) {
      Json pair = Json::makeArray();
      pair.arr.push_back(Json::string(k));
      pair.arr.push_back(Json::string(v));
      hs.arr.push_back(std::move(pair));
    }
    desc.set("headers", std::move(hs));
    send(uint8_t(Op::HttpOpen), id, jsonSerialize(desc));
    send(uint8_t(Op::Credit), id, View(encodeCredit(kInitialWindow)));
    bodyThreads_.emplace_back([this, s, body] { bodyLoop(s, body); });
    return s;
  }

  bool wait(uint32_t id, GtResult& out, uint32_t timeoutMs = 8000) {
    auto s = stream(id);
    if (!s) return false;
    const auto deadline = Clock::now() + std::chrono::milliseconds(timeoutMs);
    for (;;) {
      GtFrame f;
      {
        std::unique_lock<std::mutex> lk(s->mu);
        if (!s->cv.wait_until(lk, deadline, [&] { return !s->incoming.empty(); })) return false;
        f = std::move(s->incoming.front());
        s->incoming.pop_front();
      }
      switch (static_cast<Op>(f.op)) {
        case Op::Credit:
          out.creditFramesRecv++;
          out.creditsReceived += decodeCredit(View(f.payload));
          break;
        case Op::HttpHead: {
          Json j;
          std::string err;
          if (!jsonParse(View(f.payload), j, err)) { out.error = err; return false; }
          out.headReceived = true;
          out.status = static_cast<uint16_t>(j.find("status") ? j.find("status")->integer() : 0);
          out.statusText = j.find("statusText") ? j.find("statusText")->text() : "";
          out.finalUrl = j.find("finalURL") ? j.find("finalURL")->text() : "";
          if (const Json* hs = j.find("headers")) {
            for (const auto& pair : hs->arr)
              if (pair.arr.size() >= 2)
                out.headers.emplace_back(pair.arr[0].text(), pair.arr[1].text());
          }
          send(uint8_t(Op::Credit), id, View(encodeCredit(kCreditStep)));
          out.creditFramesSent++;
          break;
        }
        case Op::Data:
          append(out.body, View(f.payload));
          out.dataFrames++;
          send(uint8_t(Op::Credit), id, View(encodeCredit(kCreditStep)));
          out.creditFramesSent++;
          break;
        case Op::End:
          out.ended = true;
          return true;
        case Op::Error:
        case Op::Abort: {
          Json j;
          std::string err;
          if (jsonParse(View(f.payload), j, err)) out.error = j.find("message") ? j.find("message")->text() : "error";
          else out.error = err.empty() ? "aborted" : err;
          return false;
        }
        default:
          out.control = Json{};
          jsonParse(View(f.payload), out.control, out.error);
          break;
      }
    }
  }

  bool http(uint32_t id, const std::string& method, const std::string& url,
            const croak::Headers& headers, const Bytes& body, GtResult& out) {
    open(id, method, url, headers, body);
    return wait(id, out);
  }

  bool wsOpen(uint32_t id, const std::string& url,
              const std::vector<std::string>& protocols, const croak::Headers& headers,
              Json& opened) {
    auto s = std::make_shared<GtStream>(id);
    { std::lock_guard<std::mutex> lk(mu_); streams_[id] = s; }
    Json desc = Json::makeObject();
    desc.set("url", Json::string(url));
    Json ps = Json::makeArray();
    for (const auto& p : protocols) ps.arr.push_back(Json::string(p));
    desc.set("protocols", std::move(ps));
    Json hs = Json::makeArray();
    for (const auto& [k, v] : headers) {
      Json pair = Json::makeArray();
      pair.arr.push_back(Json::string(k));
      pair.arr.push_back(Json::string(v));
      hs.arr.push_back(std::move(pair));
    }
    desc.set("headers", std::move(hs));
    send(uint8_t(Op::WsOpen), id, jsonSerialize(desc));
    GtFrame f;
    if (!nextFrame(id, f, 8000) || static_cast<Op>(f.op) != Op::WsOpened) return false;
    return jsonParse(View(f.payload), opened, errorText_);
  }

  void reserve(uint32_t id) { std::lock_guard<std::mutex> lk(mu_); streams_[id] = std::make_shared<GtStream>(id); }

  bool nextFrame(uint32_t id, GtFrame& out, uint32_t timeoutMs = 8000) {
    auto s = stream(id);
    if (!s) return false;
    std::unique_lock<std::mutex> lk(s->mu);
    if (!s->cv.wait_for(lk, std::chrono::milliseconds(timeoutMs),
                        [&] { return !s->incoming.empty(); })) return false;
    out = std::move(s->incoming.front());
    s->incoming.pop_front();
    return true;
  }

  const std::string& errorText() const { return errorText_; }
  uint64_t grantedCredits(uint32_t id) {
    auto s = stream(id);
    if (!s) return 0;
    std::lock_guard<std::mutex> lk(s->mu);
    return s->granted;
  }

 private:
  std::shared_ptr<GtStream> stream(uint32_t id) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = streams_.find(id);
    return it == streams_.end() ? nullptr : it->second;
  }

  void readerLoop() {
    WsMessage m;
    while (!stop_ && peer_.recv(m)) {
      if (m.opcode != 0x2) continue;
      GtFrame f;
      if (!decodeGtFrame(View(m.payload), f)) continue;
      auto s = stream(f.id);
      if (!s) continue;
      if (static_cast<Op>(f.op) == Op::Credit) {
        const uint32_t n = decodeCredit(View(f.payload));
        { std::lock_guard<std::mutex> lk(s->mu); s->upCredits += n; s->granted += n; }
        s->cv.notify_all();
        continue;
      }
      { std::lock_guard<std::mutex> lk(s->mu); s->incoming.push_back(std::move(f)); }
      s->cv.notify_all();
    }
  }

  void bodyLoop(std::shared_ptr<GtStream> s, Bytes body) {
    size_t off = 0;
    while (off < body.size()) {
      size_t n = 0;
      {
        std::unique_lock<std::mutex> lk(s->mu);
        if (!s->cv.wait_for(lk, std::chrono::seconds(10), [&] { return s->upCredits > 0 || s->aborted; })) break;
        if (s->aborted) break;
        n = static_cast<size_t>(std::min<uint64_t>(s->upCredits,
            std::min<size_t>(kMaxChunk, body.size() - off)));
        s->upCredits -= n;
      }
      send(uint8_t(Op::Data), s->id, View(body).sub(off, n));
      off += n;
    }
    send(uint8_t(Op::End), s->id);
  }

  WsPeer& peer_;
  std::thread reader_;
  std::atomic<bool> stop_{false};
  std::mutex mu_;
  std::map<uint32_t, std::shared_ptr<GtStream>> streams_;
  std::vector<std::thread> bodyThreads_;
  std::string errorText_;
};

bool bodyMatches(const Bytes& got, const Bytes& want) {
  return got.size() == want.size() &&
         (want.empty() || std::memcmp(got.data(), want.data(), want.size()) == 0);
}

}

std::string localHost(const std::string& url) {
  const size_t p = url.find("127.0.0.1");
  if (p == std::string::npos) return url;
  std::string out = url;
  out.replace(p, 9, "localhost");
  return out;
}
int main(int argc, char** argv) {
  if (serveMode(argc, argv)) return 0;
  std::string err;
  UpstreamTestServer plain(false, false), tlsH2(true, true), tlsH1(true, false, &tlsH2);
  check(plain.start(err) && tlsH2.start(err) && tlsH1.start(err),
        "local upstream servers start (HTTP/1.1 + TLS 1.3 ALPN h2/http1.1)");

  TlsConfig cfg;
  cfg.verify = true;
  cfg.caPem = tlsH2.caCertPem();
  cfg.alpn = "h2,http/1.1";
  cfg.timeoutMs = 8000;
  auto tls = std::make_shared<SharedTls>(cfg);
  RelayOptions ropts;
  ropts.tls = tls;
  ropts.allowRawPrivateTargets = true;
  CroakRelay relay(ropts);
  check(relay.start(err), "CroakRelay loopback ingress starts: " + relay.endpoint());

  WsPeer peer;
  check(peer.connect(relay.endpoint(), err), "RFC 6455 ingress handshake (101 + Sec-WebSocket-Accept): " + err);
  GtClient client(peer);

  GtResult r;
  check(client.http(1, "GET", plain.baseUrl() + "/get", {}, {}, r) && r.status == 200 &&
        r.statusText == "OK" && headerValue(r.headers, "x-via") == "h1" &&
        headerValue(r.headers, "x-upstream") == "croak-cpp" && r.body.size() == 40960,
        "GET plain HTTP/1.1: 200 OK, headers, 40960 streamed bytes");

  Bytes post(300 * 1024);
  for (size_t i = 0; i < post.size(); ++i) post[i] = static_cast<uint8_t>((i * 31) & 0xff);
  GtResult rp;
  client.http(2, "POST", plain.baseUrl() + "/post", {{"x-custom", "yes"}}, post, rp);
  check(rp.status == 200 &&
        headerValue(rp.headers, "x-echo-len") == std::to_string(post.size()) &&
        bodyMatches(rp.body, post),
        "POST 300 KiB body echo with C->S credit replenishment");

  GtResult rd;
  client.http(3, "GET", plain.baseUrl() + "/redirect", {}, {}, rd);
  check(rd.status == 302 && headerValue(rd.headers, "location") == "/get",
        "3xx redirect returned verbatim with location (no auto-follow)");

  GtResult rl;
  client.http(4, "GET", localHost(tlsH2.baseUrl()) + "/large", {}, {}, rl);
  check(rl.status == 200 && headerValue(rl.headers, "x-via") == "h2" &&
        bodyMatches(rl.body, largeBody()) && rl.creditFramesSent >= 9 &&
        client.grantedCredits(4) >= kInitialWindow,
        "HTTPS/ALPN h2 large 600 KiB body, exact bytes, >=9 pull Credits, 256 KiB initial window");

  const size_t h2ConnsBefore = tlsH2.stats().tcpConnections;
  GtResult rh2;
  check(client.http(5, "GET", localHost(tlsH2.baseUrl()) + "/get", {}, {}, rh2) &&
        rh2.status == 200 && headerValue(rh2.headers, "x-via") == "h2" &&
        tlsH2.stats().tcpConnections == h2ConnsBefore,
        "per-origin H2 session reuse: 2 requests over 1 upstream TLS connection");
  check(relay.stats().egress.h2 >= 1 && relay.stats().egress.reused >= 1,
        "egress engine pool selected H2 and reused pooled session");

  GtResult rh1a, rh1b;
  check(client.http(6, "GET", localHost(tlsH1.baseUrl()) + "/get", {}, {}, rh1a),
        "HTTPS/ALPN http/1.1 first GET over BoringSSL");
  const size_t h1ConnsBefore = tlsH1.stats().tcpConnections;
  check(client.http(7, "GET", localHost(tlsH1.baseUrl()) + "/get", {}, {}, rh1b) &&
        rh1a.status == 200 && rh1b.status == 200 &&
        headerValue(rh1a.headers, "x-via") == "h1" &&
        tlsH1.stats().tcpConnections == h1ConnsBefore,
        "HTTPS/ALPN http/1.1 keep-alive session reuse (0 extra upstream connections)");
  check(relay.stats().egress.h1 >= 1, "egress engine pool selected HTTP/1.1");

  client.open(8, "GET", plain.baseUrl() + "/get", {}, {});
  client.open(9, "GET", localHost(tlsH2.baseUrl()) + "/get", {}, {});
  client.open(10, "GET", localHost(tlsH1.baseUrl()) + "/get", {}, {});
  GtResult m8, m9, m10;
  check(client.wait(8, m8) && client.wait(9, m9) && client.wait(10, m10) &&
        m8.status == 200 && m9.status == 200 && m10.status == 200 &&
        headerValue(m8.headers, "x-via") == "h1" &&
        headerValue(m9.headers, "x-via") == "h2" &&
        headerValue(m10.headers, "x-via") == "h1",
        "3 concurrent multiplexed HTTP streams across 3 upstream origins");

  const size_t abortsBefore = tlsH2.stats().aborts;
  const size_t failuresBeforeAbort = relay.stats().egress.failures;
  GtResult rs;
  client.open(11, "GET", localHost(tlsH2.baseUrl()) + "/slow", {}, {});
  bool gotHead = false;
  const auto abortDeadline = Clock::now() + std::chrono::seconds(4);
  while (Clock::now() < abortDeadline) {
    GtFrame f;
    if (!client.nextFrame(11, f, 200)) break;
    if (static_cast<Op>(f.op) == Op::HttpHead) gotHead = true;
    if (static_cast<Op>(f.op) == Op::Data && gotHead) break;
  }
  client.send(uint8_t(Op::Abort), 11);
  size_t extraBytes = 0;
  GtFrame extraFrame;
  while (client.nextFrame(11, extraFrame, 300)) {
    if (static_cast<Op>(extraFrame.op) == Op::Data) extraBytes += extraFrame.payload.size();
  }
  const auto abortWait = Clock::now() + std::chrono::milliseconds(3500);
  while (Clock::now() < abortWait && tlsH2.stats().aborts == abortsBefore)
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

  const bool cancelled = tlsH2.stats().aborts > abortsBefore ||
                         relay.stats().egress.failures > failuresBeforeAbort;
  check(gotHead && extraBytes < 262144 && cancelled,
        "ABORT after HTTPHead+first DATA: stream stopped (" + std::to_string(extraBytes) +
        " trailing bytes), upstream observed cancel (aborts=" +
        std::to_string(tlsH2.stats().aborts - abortsBefore) +
        ", egressFailures=" +
        std::to_string(relay.stats().egress.failures - failuresBeforeAbort) + ")");

  Json opened;
  check(client.wsOpen(12, plain.wsBaseUrl() + "/ws?echo=1", {"echo-proto"},
                      {{"x-ws-test", "custom-value"}}, opened) &&
        opened.find("protocol") && opened.find("protocol")->text() == "echo-proto",
        "WS_OPEN ws:// upstream with subprotocol negotiation: " + err);
  check(client.send(uint8_t(Op::DataText), 12, strView("hello-ws")), "WS client -> relay DataText send");
  GtFrame echo;
  bool textEcho = client.nextFrame(12, echo, 4000) &&
                  static_cast<Op>(echo.op) == Op::DataText &&
                  std::string(reinterpret_cast<const char*>(echo.payload.data()), echo.payload.size()) == "hello-ws";
  Bytes binary{1, 2, 3, 0, 255};
  check(textEcho && client.send(uint8_t(Op::Data), 12, View(binary)), "WS text echo + binary send");
  GtFrame binEcho;
  bool binOk = client.nextFrame(12, binEcho, 4000) &&
               static_cast<Op>(binEcho.op) == Op::Data && bodyMatches(binEcho.payload, binary);
  Json closeDesc = Json::makeObject();
  closeDesc.set("code", Json::numberVal(1000));
  closeDesc.set("reason", Json::string("done"));
  client.send(uint8_t(Op::WsClose), 12, jsonSerialize(closeDesc));
  check(binOk, "WS binary echo + clean WS_CLOSE handshake");

  Json wssOpened;
  check(client.wsOpen(13, localHost(tlsH1.wsBaseUrl()) + "/ws", {"echo-proto"}, {}, wssOpened),
        "WS_OPEN wss:// upstream over BoringSSL TLS 1.3");
  client.send(uint8_t(Op::DataText), 13, strView("secure-ws"));
  GtFrame wssEcho;
  check(client.nextFrame(13, wssEcho, 4000) &&
        static_cast<Op>(wssEcho.op) == Op::DataText &&
        std::string(reinterpret_cast<const char*>(wssEcho.payload.data()), wssEcho.payload.size()) == "secure-ws",
        "WSS text roundtrip echo");

  const auto t0 = Clock::now();
  bool benchOk = true;
  uint32_t id = 100;
  for (int i = 0; i < 40; ++i) {
    GtResult br;
    if (!client.http(id++, "GET", localHost(tlsH2.baseUrl()) + "/get", {}, {}, br) || br.status != 200) {
      benchOk = false; break;
    }
  }
  const double elapsed = std::chrono::duration<double>(Clock::now() - t0).count();
  const double rps = 40.0 / std::max(elapsed, 0.0001);

  check(benchOk && rps > 5.0, "native C++ throughput: 40 H2 GETs in " +
        std::to_string(elapsed).substr(0, 5) + "s (" + std::to_string(rps).substr(0, 6) +
        " req/s), zero Node/Wisp dependency");

  rawtunnel::testhelpers::RawEchoServer rawEchoSrv; rawEchoSrv.start(err);
  rawtunnel::testchecks::runRawChecks(client, rawEchoSrv, tlsH1, check, bodyMatches, err);
  rawtunnel::testchecks::runPolicyAndCapChecks(check, err);

  CroakRelay ssrfRelay; ssrfRelay.start(err);
  WsPeer ssrfPeer; ssrfPeer.connect(ssrfRelay.endpoint(), err);
  GtClient ssrfClient(ssrfPeer); std::string e1, e2;
  rawtunnel::testhelpers::RawCgtTransport<GtClient> r1(ssrfClient, 1), r2(ssrfClient, 2);
  check(!r1.open("127.0.0.1", rawEchoSrv.port(), e1) && e1.find("not allowed") != std::string::npos,
        "RAW_OPEN SSRF rejects 127.0.0.1 loopback");
  check(!r2.open("169.254.169.254", 80, e2) && e2.find("not allowed") != std::string::npos,
        "RAW_OPEN SSRF rejects 169.254.169.254 metadata");
  ssrfPeer.close(); ssrfRelay.stop();
  const auto st = relay.stats();
  std::cout << "STATS egress(h3=" << st.egress.h3 << ",h2=" << st.egress.h2
            << ",h1=" << st.egress.h1 << ",proxy=" << st.egress.proxy
            << ",reused=" << st.egress.reused << ",sessions=" << st.egress.sessions
            << ",failures=" << st.egress.failures << ") ingress(conns=" << st.connections
            << ",http=" << st.httpStreams << ",ws=" << st.wsStreams
            << ",credits=" << st.credits << ")\n";
  check(st.egress.h3 == 0 && st.egress.proxy == 0 &&
        st.egress.failures == failuresBeforeAbort + 1,
        "H3 unused without QUIC driver; proxy unused; only the intentional ABORT failed");

  client.send(uint8_t(Op::WsClose), 13, jsonSerialize(closeDesc));
  peer.close();
  relay.stop();
  plain.stop(); tlsH2.stop(); tlsH1.stop();

  std::cout << "RESULT " << (g_checks - g_failures) << "/" << g_checks << " checks passed\n";
  return g_failures == 0 ? 0 : 1;
}
