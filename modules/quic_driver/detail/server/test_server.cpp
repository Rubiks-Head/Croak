#include "test_server.h"
#include "detail/tls/tls_setup.h"
#include "detail/net/udp.h"
#include "croak/quic.h"
#include <openssl/ssl.h>
#include <chrono>
#include <cstring>

namespace croak {
namespace quic_driver {
namespace detail {

TestQuicH3Server::~TestQuicH3Server() { stop(); }

bool TestQuicH3Server::start(std::string& error) {
  stop_ = false;
  thread_ = std::thread([this] { run(); });
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
  while (!started_.load() && std::chrono::steady_clock::now() < deadline) {
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
  }
  if (!started_.load()) {
    stop();
    error = "QUIC test server failed to start";
    return false;
  }
  return true;
}

void TestQuicH3Server::stop() {
  stop_ = true;
  if (thread_.joinable()) thread_.join();
}

std::string TestQuicH3Server::alpn() const {
  std::lock_guard<std::mutex> lock(mu_);
  return alpn_;
}
uint64_t TestQuicH3Server::packetsSent() const {
  std::lock_guard<std::mutex> lock(mu_);
  return packetsSent_;
}
uint64_t TestQuicH3Server::packetsReceived() const {
  std::lock_guard<std::mutex> lock(mu_);
  return packetsReceived_;
}
uint64_t TestQuicH3Server::retransmits() const {
  std::lock_guard<std::mutex> lock(mu_);
  return retransmits_;
}
uint64_t TestQuicH3Server::closeCode() const {
  std::lock_guard<std::mutex> lock(mu_);
  return closeCode_;
}
std::vector<H3ServerRequest> TestQuicH3Server::requests() const {
  std::lock_guard<std::mutex> lock(mu_);
  return requests_;
}

void TestQuicH3Server::run() {
  std::string error;
  SSL_CTX* ctx = makeLoopbackServerCtx("h3", error);
  if (!ctx) {
    std::lock_guard<std::mutex> lock(mu_);
    alpn_ = "ctx error: " + error;
    started_ = true;
    return;
  }
  UdpQuicIO io(Role::Server);
  io_ = &io;
  const bool ok = io.bindLoopback(error) &&
                  io.startServer(ctx, {}, makeDefaultTransportParams(), error);
  if (ok) port_.store(io.localPort());
  started_ = true;
  if (!ok) {
    io_ = nullptr;
    SSL_CTX_free(ctx);
    std::lock_guard<std::mutex> lock(mu_);
    alpn_ = "init error: " + error;
    return;
  }

  if (!io.driver().handshake(error)) {
    std::lock_guard<std::mutex> lock(mu_);
    alpn_ = "handshake error: " + error;
    io_ = nullptr;
    SSL_CTX_free(ctx);
    return;
  }
  {
    std::lock_guard<std::mutex> lock(mu_);
    alpn_ = io.driver().alpn();
    paramsReceived_ = !io.driver().peerTransportParams().empty();
  }
  handshakeDone_ = true;
  const bool settingsOk = sendServerSettings(error);

  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(12);
  while (settingsOk && !stop_.load() && !io.isClosed() &&
         std::chrono::steady_clock::now() < deadline) {
    if (!io.pump(10, error)) break;
    if (!handleH3(error)) break;
    {
      std::lock_guard<std::mutex> lock(mu_);
      packetsSent_ = io.driver().packetsSent();
      packetsReceived_ = io.driver().packetsReceived();
      retransmits_ = io.driver().retransmits();
      closeCode_ = io.driver().closeCode();
    }
  }
  {
    std::lock_guard<std::mutex> lock(mu_);
    packetsSent_ = io.driver().packetsSent();
    packetsReceived_ = io.driver().packetsReceived();
    retransmits_ = io.driver().retransmits();
    closeCode_ = io.driver().closeCode();
  }
  io_ = nullptr;
  SSL_CTX_free(ctx);
}

bool TestQuicH3Server::sendServerSettings(std::string& error) {

  Bytes settings;
  append(settings, writeVarint(h3::kSettingHeaderTableSize));
  append(settings, writeVarint(0));
  append(settings, writeVarint(h3::kSettingMaxFieldSectionSize));
  append(settings, writeVarint(65536));
  append(settings, writeVarint(h3::kSettingEnableConnectProtocol));
  append(settings, writeVarint(1));
  Bytes ctrl = writeVarint(h3::kStreamTypeControl);
  append(ctrl, encodeH3Frame(H3Frame::Settings, View(settings)));
  const bool ok =
      io_->send(io_->openUnidirectional(), View(ctrl), false) &&
      io_->send(io_->openUnidirectional(),
                View(writeVarint(h3::kStreamTypeQpackEncoder)), false) &&
      io_->send(io_->openUnidirectional(),
                View(writeVarint(h3::kStreamTypeQpackDecoder)), false) &&
      io_->driver().flush(error);
  if (!ok && error.empty()) error = "server SETTINGS send failed";
  return ok;
}

bool TestQuicH3Server::respond(uint64_t streamId, const H3ServerRequest& req,
                               std::string& error) {
  const std::string body =
      req.method == "POST"
          ? std::string("POST OK ") +
                std::string(req.body.begin(), req.body.end())
          : "GET OK " + req.path;
  const std::vector<H3Header> headers = {
      {":status", "200"}, {"content-type", "text/plain"},
  };
  Bytes payload = encodeH3Frame(H3Frame::Headers,
                                encodeQpackHeaders(headers));
  append(payload, encodeH3Frame(H3Frame::Data,
                                View(reinterpret_cast<const uint8_t*>(body.data()),
                                     body.size())));
  if (!io_->send(streamId, View(payload), true) || !io_->driver().flush(error)) {
    if (error.empty()) error = "H3 response send failed";
    return false;
  }
  return true;
}

bool TestQuicH3Server::handleH3(std::string& error) {

  for (uint64_t id : io_->driver().peerStreams()) knownStreams_.insert(id);
  uint8_t buf[8192];
  for (uint64_t id : knownStreams_) {
    bool fin = false;
    for (;;) {
      const int n = io_->recv(id, buf, sizeof(buf));
      if (n > 0) {
        append(inbound_[id], View(buf, static_cast<size_t>(n)));
      } else if (n == 0) {
        fin = true;
        break;
      } else {
        break;
      }
    }
    const bool uni = (id & 0x2) != 0;
    if (uni) {
      if (handledUni_.count(id) || inbound_[id].empty()) continue;
      const uint64_t type = inbound_[id][0];
      if (type == h3::kStreamTypeControl || type == h3::kStreamTypeQpackEncoder ||
          type == h3::kStreamTypeQpackDecoder) {
        handledUni_.insert(id);
        if (type != h3::kStreamTypeControl) continue;
        size_t pos = 1;
        while (pos < inbound_[id].size()) {
          H3Frame type{};
          View payload;
          size_t used = 0;
          if (!decodeH3Frame(View(inbound_[id]).sub(pos), type, payload, used)) break;
          pos += used;
          if (type == H3Frame::Settings) settingsReceived_ = true;
        }
      }
      continue;
    }
    if (!fin || responded_.count(id)) continue;
    H3ServerRequest req;
    req.streamId = id;
    size_t pos = 0;
    while (pos < inbound_[id].size()) {
      H3Frame ftype{};
      View payload;
      size_t used = 0;
      if (!decodeH3Frame(View(inbound_[id]).sub(pos), ftype, payload, used)) break;
      pos += used;
      if (ftype == H3Frame::Headers) {
        std::vector<H3Header> hdrs;
        if (!decodeQpackHeaders(payload, hdrs)) {
          error = "failed to decode QPACK request headers";
          return false;
        }
        for (const auto& h : hdrs) {
          if (h.name == ":method") req.method = h.value;
          else if (h.name == ":path") req.path = h.value;
          else if (h.name == ":authority") req.authority = h.value;
        }
      } else if (ftype == H3Frame::Data) {
        append(req.body, payload);
      }
    }
    if (req.method.empty()) {
      error = "missing :method in HTTP/3 request";
      return false;
    }
    {
      std::lock_guard<std::mutex> lock(mu_);
      requests_.push_back(req);
    }
    if (!respond(id, req, error)) return false;
    responded_.insert(id);
  }
  return true;
}

}
}
}
