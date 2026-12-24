
#include "detail/h3driver/h3_driver.h"
#include "detail/h3driver/test/origin.h"
#include "detail/net/common.h"
#include "detail/testsupport/test_server.h"
#include "detail/testsupport/ws/ws_peer.h"
#include "relay.h"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <iostream>
#include <map>
#include <mutex>
#include <thread>

using namespace croak;
using namespace croak::relay;
using namespace croak::relay::testsupport;
using Clock = std::chrono::steady_clock;

namespace {

int gChecks = 0, gFailures = 0;
void check(bool ok, const std::string& label) {
  ++gChecks;
  if (!ok) ++gFailures;
  std::cout << (ok ? "PASS [" : "FAIL [") << gChecks << "] " << label << "\n";
}

struct Result {
  uint16_t status = 0;
  Bytes body;
  bool ended = false;
  size_t creditFramesSent = 0;
  std::string error;
};

struct Stream {
  explicit Stream(uint32_t i) : id(i) {}
  uint32_t id;
  std::mutex mu;
  std::condition_variable cv;
  std::deque<GtFrame> incoming;
  uint64_t upCredits = 0;
  bool aborted = false;
};

class CgtClient {
 public:
  explicit CgtClient(WsPeer& peer) : peer_(peer) {
    reader_ = std::thread([this] { readerLoop(); });
  }
  ~CgtClient() {
    stop_ = true;
    if (reader_.joinable()) reader_.join();
    for (auto& kv : streams_) {
      { std::lock_guard<std::mutex> lk(kv.second->mu); kv.second->aborted = true; }
      kv.second->cv.notify_all();
    }
    for (auto& t : bodyThreads_) if (t.joinable()) t.join();
  }

  bool send(uint8_t op, uint32_t id, View payload = {}) {
    Bytes f;
    encodeGtFrame(op, id, payload, f);
    return peer_.send(0x2, View(f));
  }

  std::shared_ptr<Stream> open(uint32_t id, const std::string& method,
                               const std::string& url, const Bytes& body = {}) {
    auto s = std::make_shared<Stream>(id);
    { std::lock_guard<std::mutex> lk(mu_); streams_[id] = s; }
    Json desc = Json::makeObject();
    desc.set("method", Json::string(method));
    desc.set("url", Json::string(url));
    desc.set("headers", Json::makeArray());
    send(uint8_t(Op::HttpOpen), id, jsonSerialize(desc));
    send(uint8_t(Op::Credit), id, View(encodeCredit(kInitialWindow)));
    bodyThreads_.emplace_back([this, s, body] { bodyLoop(s, body); });
    return s;
  }

  bool nextFrame(uint32_t id, GtFrame& out, uint32_t timeoutMs = 6000) {
    auto s = stream(id);
    if (!s) return false;
    std::unique_lock<std::mutex> lk(s->mu);
    if (!s->cv.wait_for(lk, std::chrono::milliseconds(timeoutMs),
                        [&] { return !s->incoming.empty(); })) return false;
    out = std::move(s->incoming.front());
    s->incoming.pop_front();
    return true;
  }

  bool wait(uint32_t id, Result& out, uint32_t timeoutMs = 8000) {
    const auto deadline = Clock::now() + std::chrono::milliseconds(timeoutMs);
    for (;;) {
      const auto remain = std::chrono::duration_cast<std::chrono::milliseconds>(
                              deadline - Clock::now()).count();
      if (remain <= 0) return false;
      GtFrame f;
      if (!nextFrame(id, f, static_cast<uint32_t>(remain))) return false;
      switch (static_cast<Op>(f.op)) {
        case Op::Credit: break;
        case Op::HttpHead: {
          Json j;
          std::string err;
          if (!jsonParse(View(f.payload), j, err)) { out.error = err; return false; }
          out.status = static_cast<uint16_t>(j.find("status") ? j.find("status")->integer() : 0);
          send(uint8_t(Op::Credit), id, View(encodeCredit(kCreditStep)));
          out.creditFramesSent++;
          break;
        }
        case Op::Data:
          append(out.body, View(f.payload));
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
          if (jsonParse(View(f.payload), j, err))
            out.error = j.find("message") ? j.find("message")->text() : "error";
          return false;
        }
        default: break;
      }
    }
  }

 private:
  std::shared_ptr<Stream> stream(uint32_t id) {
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
        { std::lock_guard<std::mutex> lk(s->mu); s->upCredits += n; }
        s->cv.notify_all();
        continue;
      }
      { std::lock_guard<std::mutex> lk(s->mu); s->incoming.push_back(std::move(f)); }
      s->cv.notify_all();
    }
  }
  void bodyLoop(std::shared_ptr<Stream> s, Bytes body) {
    size_t off = 0;
    while (off < body.size()) {
      size_t n = 0;
      {
        std::unique_lock<std::mutex> lk(s->mu);
        if (!s->cv.wait_for(lk, std::chrono::seconds(5),
                            [&] { return s->upCredits > 0 || s->aborted; })) break;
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
  std::map<uint32_t, std::shared_ptr<Stream>> streams_;
  std::vector<std::thread> bodyThreads_;
};

bool bodyMatches(const Bytes& got, const Bytes& want) {
  return got.size() == want.size() &&
         (want.empty() || std::memcmp(got.data(), want.data(), want.size()) == 0);
}

struct H3Case {
  h3driver::test::LocalH3Origin origin;
  std::shared_ptr<SharedTls> tls;
  std::unique_ptr<CroakRelay> relay;
  WsPeer peer;
  std::unique_ptr<CgtClient> client;
  std::string error;

  bool setup() {
    if (!origin.start(error)) return false;
    TlsConfig cfg;
    cfg.verify = true;
    cfg.caPem = origin.caPem();
    cfg.alpn = "h2,http/1.1";
    cfg.timeoutMs = 8000;
    tls = std::make_shared<SharedTls>(cfg);
    RelayOptions ropts;
    ropts.tls = tls;
    ropts.h3Driver = h3driver::makeH3Driver(*tls);
    relay = std::make_unique<CroakRelay>(ropts);
    if (!relay->start(error)) return false;
    if (!peer.connect(relay->endpoint(), error)) return false;
    client = std::make_unique<CgtClient>(peer);
    return true;
  }
  std::string base() const {
    return "https://localhost:" + std::to_string(origin.port());
  }
  void teardown() {
    peer.close();
    client.reset();
    if (relay) relay->stop();
    origin.stop();
  }
};

}

int main() {
  std::cout << std::unitbuf;
  std::string err;

  {
    H3Case c;
    check(c.setup(), "H3 case 1 setup (local CA-signed QUIC/H3 origin + relay): " + c.error);
    const std::string want = "GET OK /h3-hello0123456789abcdef";
    c.client->open(1, "GET", c.base() + "/h3-hello");
    Result r;
    const bool ok = c.client->wait(1, r) && r.status == 200 && r.ended &&
                    std::string(r.body.begin(), r.body.end()) == want &&
                    r.creditFramesSent >= 2;
    check(ok, "H3 GET: 200 OK, exact body bytes, >=2 CGT credit frames");
    const auto st = c.relay->stats();
    check(st.egress.h3 >= 1 && st.egress.h2 == 0 && st.egress.h1 == 0 &&
          st.egress.proxy == 0,
          "egress(h3>=1,h2=0,h1=0,proxy=0) on H3 request");
    c.teardown();
  }

  {
    H3Case c;
    check(c.setup(), "H3 case 2 setup");
    Bytes post(400);
    for (size_t i = 0; i < post.size(); ++i)
      post[i] = static_cast<uint8_t>((i * 17 + 3) & 0xff);
    c.client->open(1, "POST", c.base() + "/echo", post);
    Result r;
    const bool ok = c.client->wait(1, r) && r.status == 200 && r.ended &&
                    bodyMatches(r.body, post) && r.creditFramesSent >= 2;
    check(ok, "H3 POST: exact 400-byte binary echo, C->S credits");
    c.teardown();
  }

  {
    H3Case c;
    check(c.setup(), "H3 case 3 setup");
    Bytes want(400);
    for (size_t i = 0; i < want.size(); ++i)
      want[i] = static_cast<uint8_t>((i * 31 + 7) & 0xff);
    c.client->open(1, "GET", c.base() + "/large");
    Result r;
    const bool ok = c.client->wait(1, r) && r.status == 200 && r.ended &&
                    bodyMatches(r.body, want) && r.creditFramesSent >= 2;
    check(ok, "H3 /large: exact body bytes, S->C credit frames");
    c.teardown();
  }

  {
    H3Case c;
    check(c.setup(), "H3 case 4 setup");
    c.client->open(1, "GET", c.base() + "/slow");
    const auto poolDeadline = Clock::now() + std::chrono::seconds(5);
    while (Clock::now() < poolDeadline &&
           (c.relay->stats().egress.h3 == 0 || c.origin.requests().empty()))
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    c.client->send(uint8_t(Op::Abort), 1);
    size_t extraBytes = 0;
    GtFrame extraFrame;
    while (c.client->nextFrame(1, extraFrame, 200))
      if (static_cast<Op>(extraFrame.op) == Op::Data) extraBytes += extraFrame.payload.size();
    const auto abortWait = Clock::now() + std::chrono::milliseconds(1500);
    while (Clock::now() < abortWait && c.origin.aborts() == 0)
      std::this_thread::sleep_for(std::chrono::milliseconds(20));
    check(extraBytes < 4096 && c.origin.aborts() >= 1,
          "H3 ABORT while in-flight: " + std::to_string(extraBytes) +
          " trailing bytes, origin observed close=" + std::to_string(c.origin.aborts()));
    c.teardown();
  }

  {
    UpstreamTestServer tlsH2(true, true);
    check(tlsH2.start(err), "local TCP TLS 1.3 ALPN h2 origin starts");
    TlsConfig cfg;
    cfg.verify = true;
    cfg.caPem = tlsH2.caCertPem();
    cfg.alpn = "h2,http/1.1";
    cfg.timeoutMs = 8000;
    auto tls = std::make_shared<SharedTls>(cfg);
    RelayOptions ropts;
    ropts.tls = tls;
    ropts.h3Driver = h3driver::makeH3Driver(*tls);
    CroakRelay relay(ropts);
    check(relay.start(err), "fallback relay starts");
    WsPeer peer;
    check(peer.connect(relay.endpoint(), err), "fallback ingress connects");
    CgtClient client(peer);
    client.open(1, "GET", "https://localhost:" + std::to_string(tlsH2.port()) + "/get");
    Result r;
    const bool ok = client.wait(1, r, 10000) && r.status == 200 && r.body.size() == 40960;
    check(ok, "QUIC handshake failure falls back to HTTP/2 (40960 exact bytes)");
    const auto st = relay.stats();
    check(st.egress.h3 == 0 && st.egress.h2 >= 1 && st.egress.h1 == 0,
          "fallback telemetry: egress(h3=0,h2>=1,h1=0)");
    peer.close();
    relay.stop();
    tlsH2.stop();
  }

  {
    h3driver::test::LocalH3Origin origin;
    check(origin.start(err), "untrusted-CA origin starts");
    TlsConfig badCfg;
    badCfg.verify = true;
    badCfg.alpn = "h2,http/1.1";
    badCfg.timeoutMs = 2500;
    auto badTls = std::make_shared<SharedTls>(badCfg);
    RelayOptions badOpts;
    badOpts.tls = badTls;
    badOpts.h3Driver = h3driver::makeH3Driver(*badTls);
    CroakRelay badRelay(badOpts);
    check(badRelay.start(err), "untrusted-CA relay starts");
    WsPeer badPeer;
    check(badPeer.connect(badRelay.endpoint(), err), "untrusted-CA ingress connects");
    CgtClient badClient(badPeer);
    badClient.open(1, "GET", "https://localhost:" + std::to_string(origin.port()) + "/h3-hello");
    Result badResult;
    check(!badClient.wait(1, badResult, 6000) && badRelay.stats().egress.h3 == 0,
          "H3 rejects untrusted origin certificate (OS roots), h3Count stays 0");
    badPeer.close();
    badRelay.stop();
    origin.stop();
  }

  std::cout << "RESULT " << (gChecks - gFailures) << "/" << gChecks << " checks passed\n";
  return gFailures == 0 ? 0 : 1;
}
