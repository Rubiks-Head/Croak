#include "relay.h"

#include "detail/h3driver/h3_driver.h"
#include "detail/rawtunnel/raw_tunnel.h"
#include "detail/tunnel/tunnel.h"
#include "detail/ws/ws.h"
#include "perf/frame_stack.h"
#include "perf/thread_reaper.h"
#include <algorithm>
#include <condition_variable>
#include <deque>
#include <iostream>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <vector>

namespace croak {
namespace relay {
namespace {

struct HttpStream {
  explicit HttpStream(uint32_t i) : id(i) {}
  uint32_t id;
  std::string url;
  std::mutex mu;
  std::condition_variable cv;
  uint64_t credits = 0;
  Bytes reqBody;
  bool bodyDone = false;
  bool aborted = false;
  bool headReady = false;
  bool egressDone = false;
  bool pullCreditGate = false;
  size_t outBytes = 0;
  UpstreamHead head;
  std::deque<std::pair<Bytes, bool>> out;
  std::atomic<bool> cancelled{false};
};

constexpr size_t kMaxHttpOutBytes = 2 * 1024 * 1024;
constexpr size_t kMaxHttpRequestBody = 16 * 1024 * 1024;
constexpr size_t kMaxWsOutbound = 8 * 1024 * 1024;
constexpr size_t kMaxIngressThreads = 64;

rawtunnel::RawPolicy makeRawPolicy(bool allowRawPrivate) {
  return rawtunnel::RawPolicy{allowRawPrivate, allowRawPrivate};
}

}

class RelayConnection final : public std::enable_shared_from_this<RelayConnection> {
 public:
  RelayConnection(std::unique_ptr<SocketTransport> sock, CroakRelay& relay,
                  EgressPool& egress, const SharedTls& tls, bool allowRawPrivate)
      : sock_(std::move(sock)), relay_(relay), egress_(egress), tls_(tls),
        ws_(std::make_unique<WsFraming>(*sock_, false)),
        raw_(makeRawPolicy(allowRawPrivate),
             [this](uint8_t op, uint32_t id, View p) { return sendGt(op, id, p); }, reaper_) {}
  ~RelayConnection() { shutdown(); }

  bool serve(const std::string& path) {
    perf::boostCurrentThread();
    WsHandshakeInfo info;
    std::string err;
    if (!wsAcceptHandshake(*sock_, path, info, err)) return false;
    sock_->setTimeouts(30000);
    WsMessage msg;
    for (;;) {
      if (!ws_->readFrame(msg)) break;
      if (msg.opcode == 0x8) break;
      if (msg.opcode != 0x2) continue;
      GtFrame f;
      if (!decodeGtFrame(View(msg.payload), f)) { sendGt(uint8_t(Op::Error), 0, jsonSerialize(errorJson("CGT: truncated frame"))); continue; }
      dispatch(f);
    }
    shutdown();
    return true;
  }

  void shutdown() {
    { std::lock_guard<std::mutex> lk(shutdownMu_);
      if (shutdownDone_) return;
      shutdownDone_ = true; closing_ = true;
      sock_->shutdown(); ws_->close(); }
    std::vector<std::shared_ptr<HttpStream>> hs;
    std::vector<std::shared_ptr<RelayWsStream>> ws;
    { std::lock_guard<std::mutex> lk(mu_);
      for (auto& kv : httpStreams_) hs.push_back(kv.second);
      for (auto& kv : wsStreams_) ws.push_back(kv.second);
      httpStreams_.clear(); wsStreams_.clear(); }
    for (auto& s : hs) {
      { std::lock_guard<std::mutex> lk(s->mu); s->aborted = true; s->cancelled = true; }
      s->cv.notify_all(); egress_.cancelOrigin(s->url);
    }
    for (auto& s : ws) {
      { std::lock_guard<std::mutex> lk(s->mu); s->aborted = true; }
      s->cv.notify_all();
    }
    raw_.closeAll(); reaper_.reapAll();
  }

 private:
  bool sendGt(uint8_t op, uint32_t id, View payload = {}) {
    if (closing_.load(std::memory_order_relaxed)) return false;
    uint8_t stack[320];
    Bytes fallback;
    return ws_->writeFrame(0x2, perf::encodeGtInto(op, id, payload, stack, fallback));
  }

  void dispatch(const GtFrame& f) {
    reaper_.maintain();
    std::shared_ptr<HttpStream> hs;
    std::shared_ptr<RelayWsStream> ws;
    {
      std::lock_guard<std::mutex> lk(mu_);
      auto hi = httpStreams_.find(f.id);
      if (hi != httpStreams_.end()) hs = hi->second;
      auto wi = wsStreams_.find(f.id);
      if (wi != wsStreams_.end()) ws = wi->second;
    }
    switch (static_cast<Op>(f.op)) {
      case Op::RawOpen: {
        if (hs || ws || raw_.has(f.id)) return;
        raw_.open(f.id, View(f.payload));
        break;
      }
      case Op::HttpOpen: {
        if (hs || ws || raw_.has(f.id)) return;
        auto s = std::make_shared<HttpStream>(f.id);
        Json desc;
        std::string derr;
        const bool descValid = jsonParse(View(f.payload), desc, derr);
        s->pullCreditGate = descValid && desc.find("croak") != nullptr;
        if (descValid) {
          if (const Json* u = desc.find("url")) s->url = u->text();
        }
        { std::lock_guard<std::mutex> lk(mu_); httpStreams_[f.id] = s; }
        relay_.httpStreams_++;
        uint8_t credit[4];
        sendGt(uint8_t(Op::Credit), f.id, perf::encodeCreditInto(kInitialWindow, credit));
        reaper_.launch([this, s, desc = std::move(desc), descValid] {
          handleHttp(s, std::move(desc), descValid);
        });
        break;
      }
      case Op::Credit:
        if (hs) {
          { std::lock_guard<std::mutex> lk(hs->mu);
            if (!hs->pullCreditGate || hs->headReady) hs->credits += decodeCredit(View(f.payload)); }
          hs->cv.notify_all(); relay_.credits_++;
        } else raw_.onCredit(f.id, decodeCredit(View(f.payload)));
        break;
      case Op::Data:
        if (hs) {
          bool overflow = false;
          { std::lock_guard<std::mutex> lk(hs->mu);
            if (f.payload.size() > kMaxHttpRequestBody - hs->reqBody.size()) overflow = true;
            else append(hs->reqBody, View(f.payload)); }
          if (overflow) { abortHttp(f.id, hs, "CGT: HTTP request body overflow"); break; }
          hs->cv.notify_all();
        } else if (ws) {
          if (!appendWs(ws, 0x2, f.payload)) abortWs(f.id, ws, "CGT: WS outbound overflow");
        } else raw_.onData(f.id, View(f.payload));
        break;
      case Op::DataText:
        if (ws && !appendWs(ws, 0x1, f.payload)) abortWs(f.id, ws, "CGT: WS outbound overflow");
        break;
      case Op::End:
        if (hs) {
          { std::lock_guard<std::mutex> lk(hs->mu); hs->bodyDone = true; }
          hs->cv.notify_all();
        }
        break;
      case Op::WsOpen: {
        if (hs || ws || raw_.has(f.id)) return;
        auto s = std::make_shared<RelayWsStream>(f.id, std::string(reinterpret_cast<const char*>(f.payload.data()), f.payload.size()));
        { std::lock_guard<std::mutex> lk(mu_); wsStreams_[f.id] = s; }
        relay_.wsStreams_++;
        reaper_.launch([this, s] { handleWs(s); });
        break;
      }
      case Op::WsClose:
        if (ws) {
          Json j;
          std::string err;
          if (jsonParse(View(f.payload), j, err)) {
            { std::lock_guard<std::mutex> lk(ws->mu); ws->closeSent = true;
              ws->closeCode = static_cast<uint16_t>(j.find("code") ? j.find("code")->integer(1000) : 1000);
              const Json* r = j.find("reason"); ws->closeReason = r ? r->text() : ""; }
            ws->cv.notify_all();
          }
        }
        break;
      case Op::Abort:
        if (hs) {
          { std::lock_guard<std::mutex> lk(hs->mu); hs->aborted = true; hs->cancelled = true; }
          hs->cv.notify_all(); egress_.cancelOrigin(hs->url); eraseHttp(f.id);
        } else if (ws) {
          { std::lock_guard<std::mutex> lk(ws->mu); ws->aborted = true; }
          ws->cv.notify_all(); eraseWs(f.id);
        } else raw_.onAbort(f.id);
        break;
      default: break;
    }
  }

  void abortHttp(uint32_t id, const std::shared_ptr<HttpStream>& hs, const char* msg) {
    { std::lock_guard<std::mutex> lk(hs->mu); hs->aborted = true; hs->cancelled = true; }
    hs->cv.notify_all(); egress_.cancelOrigin(hs->url); eraseHttp(id);
    sendGt(uint8_t(Op::Error), id, jsonSerialize(errorJson(msg)));
  }

  bool appendWs(const std::shared_ptr<RelayWsStream>& ws, uint8_t opcode, const Bytes& payload) {
    { std::lock_guard<std::mutex> lk(ws->mu);
      size_t queued = 0;
      for (const auto& m : ws->outbound) queued += m.payload.size();
      if (queued > kMaxWsOutbound || payload.size() > kMaxWsOutbound - queued) return false;
      ws->outbound.push_back(WsMessage{opcode, payload}); }
    ws->cv.notify_all(); return true;
  }

  void abortWs(uint32_t id, const std::shared_ptr<RelayWsStream>& ws, const char* msg) {
    { std::lock_guard<std::mutex> lk(ws->mu); ws->aborted = true; }
    ws->cv.notify_all(); eraseWs(id);
    sendGt(uint8_t(Op::Error), id, jsonSerialize(errorJson(msg)));
  }

  void failHttp(uint32_t id, const char* msg) {
    sendGt(uint8_t(Op::Error), id, jsonSerialize(errorJson(msg))); eraseHttp(id);
  }

  void eraseHttp(uint32_t id) {
    std::lock_guard<std::mutex> lk(mu_); httpStreams_.erase(id);
  }
  void eraseWs(uint32_t id) {
    std::lock_guard<std::mutex> lk(mu_); wsStreams_.erase(id);
  }

  void handleHttp(const std::shared_ptr<HttpStream>& s, Json desc, bool descValid) {
    if (!descValid) { failHttp(s->id, "CGT: invalid HTTPOpen JSON"); return; }
    auto req = std::make_shared<UpstreamRequest>();
    req->method = desc.find("method") ? desc.find("method")->text("GET") : "GET";
    req->url = desc.find("url") ? desc.find("url")->text() : "";

    const Json* headersNode = desc.find("headers");
    croak::Headers safeHeaders;
    if (!isValidHeaderName(viewOf(req->method)) ||
        !isSafeUrl(viewOf(req->url)) ||
        (headersNode && !headersFromJson(headersNode, safeHeaders))) {
      failHttp(s->id, "CGT: invalid HTTPOpen request"); return;
    }
    req->headers = std::move(safeHeaders);
    if (const Json* origin = desc.find("origin")) {
      if (!isValidHeaderValue(viewOf(origin->text()))) {
        failHttp(s->id, "CGT: invalid HTTPOpen origin"); return;
      }
      if (!origin->text().empty()) req->headers.emplace_back("Origin", trimOws(origin->text()));
    }
    if (const Json* ref = desc.find("referrer")) {
      if (!isValidHeaderValue(viewOf(ref->text()))) {
        failHttp(s->id, "CGT: invalid HTTPOpen referrer"); return;
      }
      if (!ref->text().empty()) req->headers.emplace_back("Referer", trimOws(ref->text()));
    }
    req->cancelled = std::make_shared<std::atomic<bool>>(false);
    s->url = req->url;

    Bytes body;
    for (;;) {
      Bytes fresh;
      bool done = false;
      { std::unique_lock<std::mutex> lk(s->mu);
        s->cv.wait(lk, [&] { return !s->reqBody.empty() || s->bodyDone || s->aborted; });
        if (s->aborted) { eraseHttp(s->id); return; }
        fresh.swap(s->reqBody); done = s->bodyDone; }
      if (!fresh.empty()) {
        append(body, View(fresh));
        uint8_t credit[4];
        sendGt(uint8_t(Op::Credit), s->id, perf::encodeCreditInto(kCreditStep, credit));
      }
      if (done) break;
    }
    req->body = std::move(body);
    req->sink = [s](const UpstreamHead& head, View chunk, bool final) -> bool {
      { std::unique_lock<std::mutex> lk(s->mu);
        s->cv.wait(lk, [&] { return s->outBytes < kMaxHttpOutBytes || s->aborted; });
        if (s->aborted) return false;
        if (!s->headReady) { s->head = head; s->headReady = true; }
        if (!chunk.empty() || final) {
          Bytes copy(chunk.data, chunk.data + chunk.size);
          s->outBytes += copy.size(); s->out.emplace_back(std::move(copy), final);
        } }
      s->cv.notify_all(); return true;
    };

    std::string egressErr;
    std::atomic<bool> egressFinished{false};
    std::mutex egressMu;
    std::condition_variable egressCv;
    auto waitEgress = [&] {
      std::unique_lock<std::mutex> lk(egressMu);
      egressCv.wait(lk, [&] { return egressFinished.load(std::memory_order_acquire); });
    };
    auto runEgress = [&] {
      egress_.request(*req, egressErr);
      { std::lock_guard<std::mutex> lk(s->mu); s->egressDone = true; }
      s->cv.notify_all();
      { std::lock_guard<std::mutex> lk(egressMu);
        egressFinished.store(true, std::memory_order_release); }
      egressCv.notify_all();
    };
    if (!reaper_.launch(runEgress)) runEgress();
    auto finishEgress = [&] {
      { std::lock_guard<std::mutex> lk(s->mu); s->aborted = true; s->cancelled = true; }
      s->cv.notify_all(); egress_.cancelOrigin(req->url); waitEgress();
    };
    UpstreamHead headCopy;
    { std::unique_lock<std::mutex> lk(s->mu);
      s->cv.wait(lk, [&] { return s->headReady || s->egressDone || s->aborted; });
      if (s->aborted || closing_) { lk.unlock(); finishEgress(); eraseHttp(s->id); return; }
      if (!s->headReady) {
        lk.unlock(); finishEgress();
        sendGt(uint8_t(Op::Error), s->id, jsonSerialize(errorJson(egressErr.empty() ? "relay: no response head" : egressErr)));
        eraseHttp(s->id); return;
      }
      headCopy = s->head;
    }

    Headers responseHeaders;
    responseHeaders.reserve(headCopy.headers.size());
    for (const auto& [name, value] : headCopy.headers)
      if (!isHopResponseHeader(name)) responseHeaders.emplace_back(name, value);

    Json head = Json::makeObject();
    head.set("status", Json::numberVal(headCopy.status));
    head.set("statusText", Json::string(headCopy.statusText));
    head.set("headers", headersJson(responseHeaders));
    head.set("finalURL", Json::string(req->url));
    head.set("redirected", Json::boolVal(false));
    if (!sendGt(uint8_t(Op::HttpHead), s->id, jsonSerialize(head))) {
      finishEgress(); eraseHttp(s->id); return;
    }

    for (;;) {
      Bytes chunk;
      bool final = false;
      { std::unique_lock<std::mutex> lk(s->mu);
        s->cv.wait(lk, [&] { return !s->out.empty() || s->aborted || s->egressDone; });
        if (s->aborted || (s->out.empty() && s->egressDone)) break;
        auto item = std::move(s->out.front());
        s->out.pop_front(); s->outBytes -= item.first.size();
        chunk = std::move(item.first); final = item.second; }
      s->cv.notify_one();
      size_t off = 0;
      while (off < chunk.size()) {
        size_t n = 0;
        { std::unique_lock<std::mutex> lk(s->mu);
          s->cv.wait(lk, [&] { return s->credits > 0 || s->aborted; });
          if (s->aborted) break;
          n = static_cast<size_t>(std::min<uint64_t>(s->credits,
              std::min<size_t>(kMaxChunk, chunk.size() - off)));
          s->credits -= n; }
        if (!n) break;
        if (!sendGt(uint8_t(Op::Data), s->id, View(chunk).sub(off, n))) { off = chunk.size(); break; }
        off += n;
      }
      if (off < chunk.size() || s->aborted) break;
      if (final) {
        sendGt(uint8_t(Op::End), s->id);
        if (s->pullCreditGate) sendGt(uint8_t(Op::Data), s->id);
        break;
      }
    }
    if (!s->aborted && !closing_ && !egressErr.empty())
      sendGt(uint8_t(Op::Error), s->id, jsonSerialize(errorJson(egressErr)));
    waitEgress();
    eraseHttp(s->id);
  }

  void handleWs(const std::shared_ptr<RelayWsStream>& s) {
    serveWsTunnel(*s, tls_,
                  [this](uint8_t op, uint32_t id, View payload) { return sendGt(op, id, payload); },
                  [this](uint32_t id) { eraseWs(id); });
  }

  std::unique_ptr<SocketTransport> sock_;
  CroakRelay& relay_;
  EgressPool& egress_;
  const SharedTls& tls_;
  std::unique_ptr<WsFraming> ws_;
  std::atomic<bool> closing_{false};
  std::mutex shutdownMu_;
  bool shutdownDone_ = false;
  std::mutex mu_;
  std::unordered_map<uint32_t, std::shared_ptr<HttpStream>> httpStreams_;
  std::unordered_map<uint32_t, std::shared_ptr<RelayWsStream>> wsStreams_;
  perf::ThreadReaper reaper_;
  rawtunnel::RawTunnelManager raw_;
};

CroakRelay::CroakRelay(const RelayOptions& opts)
    : opts_(opts),
      tls_(opts.tls ? opts.tls : std::make_shared<SharedTls>(TlsConfig{})),
      egress_(std::make_unique<EgressPool>(
          tls_, opts_.h3Driver ? opts_.h3Driver : h3driver::makeH3Driver(*tls_),
          opts_.allowH2c)) {}

CroakRelay::~CroakRelay() { stop(); }

bool CroakRelay::start(std::string& error) {
  if (!listener_.listen(opts_.host, opts_.port, port_, error)) return false;
  stopping_ = false;
  acceptThread_ = std::thread([this] { acceptLoop(); });
  return true;
}

void CroakRelay::stop() {
  stopping_ = true;
  listener_.close();
  if (acceptThread_.joinable()) acceptThread_.join();
  std::vector<std::shared_ptr<RelayConnection>> copy;
  std::vector<std::shared_ptr<IngressThread>> threads;
  { std::lock_guard<std::mutex> lk(mu_);
    copy.swap(conns_); threads.swap(ingressThreads_);
    activeConns_.store(0, std::memory_order_release); }
  for (auto& c : copy) c->shutdown();
  for (auto& t : threads) if (t->thread.joinable()) t->thread.join();
  egress_->close();
}

std::string CroakRelay::endpoint() const {
  return "ws://" + opts_.host + ":" + std::to_string(port_) + opts_.path;
}

RelayStats CroakRelay::stats() const {
  RelayStats st;
  st.egress = egress_->stats();
  st.connections = totalConns_; st.activeConnections = activeConns_.load(std::memory_order_acquire);
  st.httpStreams = httpStreams_; st.wsStreams = wsStreams_; st.credits = credits_;
  return st;
}

void CroakRelay::dropConnection(RelayConnection* conn) {
  std::lock_guard<std::mutex> lk(mu_);
  for (auto it = conns_.begin(); it != conns_.end(); ++it) {
    if (it->get() == conn) {
      conns_.erase(it);
      if (activeConns_.load(std::memory_order_relaxed)) activeConns_.fetch_sub(1);
      break;
    }
  }
}

void CroakRelay::acceptLoop() {
  perf::boostCurrentThread();
  while (!stopping_) {
    const intptr_t fd = listener_.acceptOne(100);
    if (fd < 0) continue;
    auto sock = std::make_unique<SocketTransport>();
    sock->adopt(fd); sock->setTimeouts(30000);
    auto conn = std::make_shared<RelayConnection>(std::move(sock), *this, *egress_, *tls_,
                                                   opts_.allowRawPrivateTargets);
    std::vector<std::shared_ptr<IngressThread>> finished;
    bool launched = false;
    { std::lock_guard<std::mutex> lk(mu_);
      for (auto it = ingressThreads_.begin(); it != ingressThreads_.end();) {
        if ((*it)->done.load(std::memory_order_acquire)) {
          finished.push_back(std::move(*it)); it = ingressThreads_.erase(it);
        } else ++it;
      }
      size_t live = 0;
      for (const auto& t : ingressThreads_)
        if (!t->done.load(std::memory_order_acquire)) ++live;
      if (!stopping_ && live < kMaxIngressThreads) {
        conns_.push_back(conn); activeConns_.fetch_add(1); totalConns_++;
        auto entry = std::make_shared<IngressThread>();
        entry->thread = std::thread([this, conn, entry] {
          try { conn->serve(opts_.path); }
          catch (const std::exception& e) {
            std::cerr << "relay: ingress connection error: " << e.what() << "\n";
          }
          dropConnection(conn.get()); conn->shutdown();
          entry->done.store(true, std::memory_order_release);
        });
        ingressThreads_.push_back(std::move(entry));
        launched = true;
      }
    }
    for (auto& f : finished) if (f->thread.joinable()) f->thread.join();
    if (!launched) conn->shutdown();
  }
}

}
}
