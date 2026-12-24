#include "webtransport_relay.h"
#include "detail/cert/cert.h"
#include "detail/cgt/cgt_session.h"
#include "detail/h3/h3_server.h"
#include "detail/h3/quic_frames_wt.h"
#include "detail/net/udp_listener.h"
#include "quic_tls_driver.h"
#include <openssl/rand.h>
#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <iostream>
#include <map>
#include <set>
#include <utility>

namespace croak {
namespace webtransport {

using croak::quic_driver::QuicTlsDriver;
using croak::quic_driver::Role;
using croak::relay::base64;

static Bytes randomCid(size_t n) {
  Bytes out(n);
  RAND_bytes(out.data(), static_cast<int>(n));
  return out;
}

static Bytes serverTransportParams(View initialDcid) {
  Bytes p;
  const auto addV = [&](uint64_t id, uint64_t val) {
    append(p, writeVarint(id));
    append(p, writeVarint(val));
  };
  const auto addB = [&](uint64_t id, View val) {
    append(p, writeVarint(id));
    append(p, writeVarint(val.size));
    append(p, val);
  };
  addB(0x00, initialDcid);
  addB(0x0f, initialDcid);
  addV(0x02, 60000);
  addV(0x03, 1200);
  addV(0x04, 16u << 20);
  addV(0x05, 4u << 20);
  addV(0x06, 4u << 20);
  addV(0x07, 4u << 20);
  addV(0x08, 100);
  addV(0x09, 100);
  addV(0x20, 1200);
  addB(0x17f7586d2cb570, {});
  return p;
}

class UdpChannel final : public quic_driver::PacketTransport {
 public:
  UdpChannel(detail::UdpListener& udp, const sockaddr_in& peer)
      : udp_(udp), peer_(peer) {}
  bool sendDatagram(View data) override { return udp_.sendTo(peer_, data); }
  bool recvDatagram(Bytes& out, uint32_t timeoutMs) override {
    std::unique_lock<std::mutex> lk(mu_);
    if (!cv_.wait_for(lk, std::chrono::milliseconds(timeoutMs),
                      [&] { return !in_.empty() || closed_; })) {
      return false;
    }
    if (in_.empty()) return false;
    out = std::move(in_.front());
    in_.pop_front();
    return true;
  }
  void push(Bytes dg) {
    { std::lock_guard<std::mutex> lk(mu_); if (closed_) return; in_.push_back(std::move(dg)); }
    cv_.notify_one();
  }
  void shutdown() {
    { std::lock_guard<std::mutex> lk(mu_); closed_ = true; in_.clear(); }
    cv_.notify_all();
  }

 private:
  detail::UdpListener& udp_;
  sockaddr_in peer_{};
  std::mutex mu_;
  std::condition_variable cv_;
  std::deque<Bytes> in_;
  bool closed_ = false;
};

class QuicConnection final : public std::enable_shared_from_this<QuicConnection> {
 public:
  QuicConnection(WebTransportRelay& relay, detail::UdpListener& udp, SSL_CTX* ctx,
                 Bytes initialDcid, Bytes clientScid, Bytes serverScid,
                 const sockaddr_in& peer)
      : relay_(relay),
        channel_(std::make_shared<UdpChannel>(udp, peer)),
        driver_(*channel_, Role::Server),
        initialDcid_(std::move(initialDcid)),
        clientScid_(std::move(clientScid)),
        serverScid_(std::move(serverScid)) {
    std::string err;
    driver_.initServer(ctx, serverScid_, serverTransportParams(View(initialDcid_)), err);
    h3_ = std::make_unique<detail::H3Server>(detail::H3ServerCallbacks{
        [this](int64_t sid, View data, bool fin) { return queueSend(sid, data, fin); },
        [this](const std::string& path, const std::vector<H3Header>& hdrs) {
          onConnect(path, hdrs);
        },
        [this](const relay::GtFrame& f) { onCgtFrame(f); },
        [this](size_t n) { onDatagramSize(n); },
    });
  }
  ~QuicConnection() { stop(); }

  void start() { thread_ = std::thread([self = shared_from_this()] { self->run(); }); }
  void stop() {
    stopping_ = true;
    channel_->shutdown();
    if (thread_.joinable()) thread_.join();
  }
  void deliver(Bytes dg) { channel_->push(std::move(dg)); }
  const Bytes& serverScid() const { return serverScid_; }
  bool dead() const {
    return !driverClosed_.load(std::memory_order_acquire) ? stopping_.load() : true;
  }

 private:
  bool syncClosed() {
    const bool c = driver_.isClosed();
    driverClosed_.store(c, std::memory_order_release);
    return c;
  }

  bool closedDriver() const {
    return driverClosed_.load(std::memory_order_acquire);
  }

  bool queueSend(int64_t sid, View data, bool fin) {
    std::lock_guard<std::mutex> lk(driverMu_);
    if (sid < 0) {
      auto it = uniStreams_.find(sid);
      if (it == uniStreams_.end()) {
        it = uniStreams_.emplace(sid, driver_.openUnidirectional()).first;
      }
      sid = static_cast<int64_t>(it->second);
    }
    size_t off = 0;
    do {
      size_t take = std::min<size_t>(900, data.size - off);
      bool last = fin && (off + take >= data.size);
      Bytes chunk(data.data + off, data.data + off + take);
      outbound_.push_back(OutItem{static_cast<uint64_t>(sid), std::move(chunk), last});
      off += take;
    } while (off < data.size);
    cv_.notify_one();
    return true;
  }

  void drainOutbound() {
    std::deque<OutItem> batch;
    {
      std::lock_guard<std::mutex> lk(driverMu_);
      batch.swap(outbound_);
    }
    if (batch.empty()) return;
    std::string err;
    {
      std::lock_guard<std::mutex> lk(driverMu_);
      for (auto& item : batch) {
        driver_.sendStream(item.id, View(item.data), item.fin);
      }
      driver_.flush(err);
      syncClosed();
    }
    if (!err.empty()) relay_.setError("QUIC flush: " + err);
  }

  void onConnect(const std::string& path, const std::vector<H3Header>& hdrs) {
    const auto& want = relay_.opts_.path;
    if (!want.empty() && path != want && path != (want + "/")) {
      relay_.setError("WT extended CONNECT rejected path " + path);
      return;
    }
    if (!session_) {
      session_ = std::make_shared<detail::CgtSession>(
          *relay_.egress_, *relay_.tls_,
          [this](View record) { return queueSend(controlStreamId(), record, false); },
          detail::CgtSession::Hooks{
              [this] { relay_.httpStreams_++; },
              [this] { relay_.wsStreams_++; },
              [this] {},
              [this] {},
          });
    }
    Bytes sidBytes(16);
    RAND_bytes(sidBytes.data(), 16);
    h3_->sendConnectResponse(h3_->connectStreamId(), base64(sidBytes.data(), sidBytes.size()));
    relay_.sessions_++;
    relay_.onExtendedConnect();
  }

  void onCgtFrame(const relay::GtFrame& f) {
    relay_.controlFrames_++;
    if (session_) session_->dispatch(f);
  }
  void onDatagramSize(size_t n) { (void)n; relay_.datagrams_++; }
  int64_t controlStreamId() const { return static_cast<int64_t>(h3_->controlStreamId()); }

  void pumpStreams() {
    uint8_t buf[8192];
    std::vector<uint64_t> ids;
    {
      std::lock_guard<std::mutex> lk(driverMu_);
      ids = driver_.peerStreams();
    }
    for (uint64_t id : ids) {
      for (;;) {
        int n = 0;
        {
          std::lock_guard<std::mutex> lk(driverMu_);
          n = driver_.recvStream(id, buf, sizeof(buf));
        }
        if (n > 0) {
          h3_->onStreamData(id, View(buf, static_cast<size_t>(n)), false);
          lastActivity_ = std::chrono::steady_clock::now();
        } else if (n == 0) {
          if (finHandled_.insert(id).second) h3_->onStreamData(id, {}, true);
          break;
        } else {
          finHandled_.insert(id);
          break;
        }
      }
    }
  }

  void run() {
    std::string err;
    std::function<void(View)> dgSink = [this](View dg) { h3_->onDatagramFrame(dg); };
    bool hsOk = false;
    {
      detail::DatagramSinkScope scope(dgSink);
      std::lock_guard<std::mutex> lk(driverMu_);
      hsOk = driver_.handshake(err);
      syncClosed();
    }
    if (!hsOk) {
      relay_.setError("QUIC handshake: " + err);
      channel_->shutdown();
      return;
    }
    if (!h3_->sendSettings(err)) relay_.setError("H3 settings: " + err);
    relay_.onSettingsSent();
    drainOutbound();
    lastActivity_ = std::chrono::steady_clock::now();
    while (!stopping_ && !closedDriver()) {
      drainOutbound();
      bool pumpOk = false;
      {
        detail::DatagramSinkScope scope(dgSink);
        std::lock_guard<std::mutex> lk(driverMu_);
        pumpOk = driver_.pump(10, err);
        syncClosed();
      }
      if (!pumpOk) {
        relay_.setError("QUIC pump: " + err);
        break;
      }
      pumpStreams();
      drainOutbound();
      if (std::chrono::steady_clock::now() - lastActivity_ > std::chrono::seconds(180)) break;
    }
    if (session_) session_->shutdown();
    channel_->shutdown();
  }

  struct OutItem {
    uint64_t id;
    Bytes data;
    bool fin;
  };

  WebTransportRelay& relay_;
  std::shared_ptr<UdpChannel> channel_;
  QuicTlsDriver driver_;
  Bytes initialDcid_, clientScid_, serverScid_;
  std::unique_ptr<detail::H3Server> h3_;
  std::shared_ptr<detail::CgtSession> session_;
  mutable std::mutex driverMu_;
  std::condition_variable cv_;
  std::deque<OutItem> outbound_;
  std::map<int64_t, uint64_t> uniStreams_;
  std::set<uint64_t> finHandled_;
  std::chrono::steady_clock::time_point lastActivity_ = std::chrono::steady_clock::now();
  std::atomic<bool> stopping_{false};
  std::atomic<bool> driverClosed_{false};
  std::thread thread_;
};

static std::string cidKey(View cid) {
  return std::string(reinterpret_cast<const char*>(cid.data), cid.size);
}

static bool extractDcid(View pkt, Bytes& dcid, bool& isInitial, Bytes& clientScid) {
  isInitial = false;
  clientScid.clear();
  if (pkt.size < 7 || (pkt[0] & 0x80) == 0) {
    if (pkt.size < 9) return false;
    dcid.assign(pkt.data + 1, pkt.data + 9);
    return true;
  }
  const uint8_t type = (pkt[0] >> 4) & 0x03;
  if (type == static_cast<uint8_t>(quicpkt::PacketType::Initial)) {
    isInitial = quic_driver::detail::parseInitialCids(pkt, dcid, clientScid);
    return isInitial;
  }
  const size_t len = pkt[5];
  if (len > 20 || 6 + len > pkt.size) return false;
  dcid.assign(pkt.data + 6, pkt.data + 6 + len);
  return true;
}

WebTransportRelay::WebTransportRelay(const WebTransportOptions& opts)
    : opts_(opts),
      tls_(opts.tls ? opts.tls : std::make_shared<relay::SharedTls>(relay::TlsConfig{})) {
  if (!opts.verifyEgress) {
    relay::TlsConfig cfg;
    cfg.verify = false;
    tls_ = std::make_shared<relay::SharedTls>(cfg);
  }
  egress_ = std::make_unique<relay::EgressPool>(tls_);
}

WebTransportRelay::~WebTransportRelay() { stop(); }

bool WebTransportRelay::start(std::string& error) {
  std::string certErr;
  serverCtx_ = detail::makeWebTransportServerCtx("h3", opts_.certPemPath, certErr);
  if (!serverCtx_) { error = certErr; return false; }
  udp_ = std::make_unique<detail::UdpListener>();
  if (!udp_->bind(opts_.host, opts_.port, port_, error)) {
    SSL_CTX_free(serverCtx_);
    serverCtx_ = nullptr;
    return false;
  }
  stopping_ = false;
  dispatchThread_ = std::thread([this] { dispatchLoop(); });
  return true;
}

void WebTransportRelay::stop() {
  stopping_ = true;
  std::vector<std::shared_ptr<QuicConnection>> copy;
  {
    std::lock_guard<std::mutex> lk(mu_);
    copy.swap(conns_);
  }
  for (auto& c : copy) c->stop();
  activeConns_.store(0, std::memory_order_release);
  if (dispatchThread_.joinable()) dispatchThread_.join();
  if (udp_) udp_->close();
  if (serverCtx_) { SSL_CTX_free(serverCtx_); serverCtx_ = nullptr; }
  egress_->close();
}

std::string WebTransportRelay::endpoint() const {
  return "https://" + opts_.host + ":" + std::to_string(port_) + opts_.path;
}

void WebTransportRelay::setError(const std::string& error) {
  std::lock_guard<std::mutex> lk(mu_);
  lastError_ = error;
  std::cerr << "wt: " << error << "\n";
}
void WebTransportRelay::onSettingsSent() { settingsSent_ = true; }
void WebTransportRelay::onExtendedConnect() { extendedConnectOk_ = true; }

WebTransportStats WebTransportRelay::stats() const {
  WebTransportStats st;
  st.egress = egress_->stats();
  st.connections = totalConns_;
  st.activeConnections = activeConns_.load(std::memory_order_acquire);
  st.sessions = sessions_;
  st.httpStreams = httpStreams_;
  st.wsStreams = wsStreams_;
  st.controlFrames = controlFrames_;
  st.datagrams = datagrams_;
  st.settingsSent = settingsSent_.load();
  st.extendedConnectOk = extendedConnectOk_.load();
  std::lock_guard<std::mutex> lk(mu_);
  st.lastError = lastError_;
  return st;
}

void WebTransportRelay::dispatchLoop() {
  std::map<std::string, std::shared_ptr<QuicConnection>> byCid;
  auto lastSweep = std::chrono::steady_clock::now();
  Bytes dg;
  sockaddr_in peer{};
  while (!stopping_) {
    if (!udp_->recvFrom(dg, peer, 20)) {
      const auto now = std::chrono::steady_clock::now();
      if (now - lastSweep > std::chrono::seconds(5)) {
        lastSweep = now;
        for (auto it = byCid.begin(); it != byCid.end();) {
          if (it->second->dead()) it = byCid.erase(it);
          else ++it;
        }
        std::vector<std::shared_ptr<QuicConnection>> live;
        {
          std::lock_guard<std::mutex> lk(mu_);
          for (auto& c : conns_) if (!c->dead()) live.push_back(c);
          conns_.swap(live);
          activeConns_.store(live.size(), std::memory_order_release);
        }
      }
      continue;
    }
    std::vector<View> packets;
    if (!quic_driver::detail::splitDatagram(View(dg), packets)) continue;
    Bytes dcid, clientScid;
    bool isInitial = false;
    if (!extractDcid(packets[0], dcid, isInitial, clientScid)) continue;
    const std::string key = cidKey(View(dcid));
    auto it = byCid.find(key);
    std::shared_ptr<QuicConnection> conn;
    if (it != byCid.end()) {
      conn = it->second;
    } else if (isInitial) {
      const Bytes serverScid = randomCid(8);
      conn = std::make_shared<QuicConnection>(*this, *udp_, serverCtx_, dcid,
                                              clientScid, serverScid, peer);
      {
        std::lock_guard<std::mutex> lk(mu_);
        conns_.push_back(conn);
        activeConns_.fetch_add(1, std::memory_order_acq_rel);
      }
      totalConns_++;
      byCid[cidKey(View(dcid))] = conn;
      byCid[cidKey(View(clientScid))] = conn;
      byCid[cidKey(View(serverScid))] = conn;
      conn->start();
    } else {
      continue;
    }
    conn->deliver(std::move(dg));
  }
}

}
}
