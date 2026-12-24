#include "plugins/detail/builtins/builtin_spec.h"
#include "plugins/detail/core/internal.h"
#include <openssl/ssl.h>

namespace croak {
namespace plugins {
namespace {

using detail::PluginBase;

class BoringTlsPlugin final : public PluginBase {
 public:
  std::string name() const override { return detail::kBoringTlsName; }
  uint32_t version() const override { return detail::kBoringTlsVersion; }
  uint64_t capabilities() const override { return detail::kBoringTlsCaps; }
  std::vector<std::string> dependencies() const override { return {}; }
  std::string description() const override {
    return "Upstream BoringSSL TLS 1.2/1.3 + HTTP/1.1 engine";
  }
  std::unique_ptr<croak::TlsSession> makeTlsSession(croak::ByteTransport& t) override {
    return detail::makeBoringTlsSession(t);
  }
  std::unique_ptr<HttpSession> makeHttpSession(croak::ByteTransport& t) override {
    return detail::makeBoringHttpSession(t);
  }
  bool healthCheck(std::string& reason) const override {
    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) { reason = "SSL_CTX_new failed"; return false; }
    SSL_CTX_free(ctx);
    reason = "BoringSSL ready";
    return true;
  }
};

class Cgt1WsPlugin final : public PluginBase {
 public:
  std::string name() const override { return detail::kCgt1WsName; }
  uint32_t version() const override { return detail::kCgt1WsVersion; }
  uint64_t capabilities() const override { return detail::kCgt1WsCaps; }
  std::vector<std::string> dependencies() const override { return {}; }
  std::string description() const override {
    return "CGT/1 WebSocket varint-framed byte transport";
  }
  std::unique_ptr<croak::ByteTransport> makeByteTransport(
      const PluginContext&, croak::ByteTransport& up) override {
    return detail::makeCgt1Transport(up);
  }
  bool healthCheck(std::string& reason) const override {
    for (uint64_t v : {0ull, 63ull, 64ull, 16384ull}) {
      const croak::Bytes b = croak::writeVarint(v);
      uint64_t got = 0;
      size_t used = 0;
      if (b.empty() || !croak::readVarint(View(b), got, used) || got != v || used != b.size()) {
        reason = "CGT/1 varint codec failed";
        return false;
      }
    }
    reason = "CGT/1 varint frames ready";
    return true;
  }
};

class QuicH3Plugin final : public PluginBase {
 public:
  std::string name() const override { return detail::kQuicH3Name; }
  uint32_t version() const override { return detail::kQuicH3Version; }
  uint64_t capabilities() const override { return detail::kQuicH3Caps; }
  std::vector<std::string> dependencies() const override {
    return {detail::kBoringTlsName};
  }
  std::string description() const override {
    return "QUIC v1 TLS handshake (SSL_QUIC_METHOD) + H3 frames";
  }
  std::unique_ptr<croak::TlsSession> makeTlsSession(croak::ByteTransport& t) override {
    return detail::makeQuicTlsSession(t);
  }
  std::unique_ptr<HttpSession> makeHttpSession(croak::ByteTransport& t) override {
    return detail::makeH3HttpSession(t);
  }
  bool healthCheck(std::string& reason) const override {
    const croak::Bytes frame = croak::encodeH3Frame(croak::H3Frame::Settings, {});
    croak::H3Frame type;
    View payload;
    size_t used = 0;
    if (!croak::decodeH3Frame(View(frame), type, payload, used) ||
        type != croak::H3Frame::Settings || used != frame.size()) {
      reason = "H3 frame codec failed";
      return false;
    }
    reason = "QUIC/H3 codec ready";
    return true;
  }
};

class WebTransportRelayPlugin final : public PluginBase {
 public:
  std::string name() const override { return detail::kWebTransportRelayName; }
  uint32_t version() const override { return detail::kWebTransportRelayVersion; }
  uint64_t capabilities() const override { return detail::kWebTransportRelayCaps; }
  std::vector<std::string> dependencies() const override {
    return {detail::kQuicH3Name, detail::kCgt1WsName};
  }
  std::string description() const override {
    return "WebTransport relay bridging WS/CGT1 and QUIC/H3";
  }
  std::unique_ptr<croak::ByteTransport> makeByteTransport(
      const PluginContext&, croak::ByteTransport& up) override {
    return detail::makeWtRelayTransport(up);
  }
  bool healthCheck(std::string& reason) const override {
    for (uint64_t id : {0x2a9aull, 0x2a9bull}) {
      const croak::Bytes b = croak::writeVarint(id);
      uint64_t got = 0;
      size_t used = 0;
      if (b.empty() || !croak::readVarint(View(b), got, used) || got != id) {
        reason = "WebTransport settings varint failed";
        return false;
      }
    }
    reason = "WebTransport relay ready";
    return true;
  }
};

}

std::unique_ptr<TransportPlugin> makeBoringTlsPlugin() {
  return std::make_unique<BoringTlsPlugin>();
}
std::unique_ptr<TransportPlugin> makeCgt1WsPlugin() {
  return std::make_unique<Cgt1WsPlugin>();
}
std::unique_ptr<TransportPlugin> makeQuicH3Plugin() {
  return std::make_unique<QuicH3Plugin>();
}
std::unique_ptr<TransportPlugin> makeWebTransportRelayPlugin() {
  return std::make_unique<WebTransportRelayPlugin>();
}

}
}
