#include "plugins/detail/core/internal.h"
#include <cstdlib>
#include <string>
#include <vector>

namespace croak {
namespace plugins {
namespace detail {
namespace {

class QuicTlsSession final : public croak::TlsSession {
 public:
  explicit QuicTlsSession(croak::ByteTransport& transport)
      : inner_(makeBoringTlsSession(transport)) {}

  bool handshake(const croak::TlsOptions& opts) override {
    croak::TlsOptions quicOpts = opts;
    if (quicOpts.alpn.empty() || quicOpts.alpn.find("h3") == std::string::npos) {
      quicOpts.alpn = "h3";
    }
    if (!inner_->handshake(quicOpts)) return false;
    return inner_->enableQuic(params_);
  }
  bool write(View data) override { return inner_->write(data); }
  int read(uint8_t* dst, size_t max) override { return inner_->read(dst, max); }
  std::string alpn() const override { return inner_->alpn(); }
  std::string lastError() const override { return inner_->lastError(); }
  bool enableQuic(const std::vector<uint8_t>& transportParams) override {
    params_ = transportParams;
    return inner_->enableQuic(transportParams);
  }
  bool quicKeys(uint8_t level, croak::QuicKeySet& out) const override {
    return inner_->quicKeys(level, out);
  }

 private:
  std::unique_ptr<croak::TlsSession> inner_;
  std::vector<uint8_t> params_;
};

class BoringHttpSession final : public HttpSession {
 public:
  explicit BoringHttpSession(croak::ByteTransport& transport) : engine_(transport) {}

  bool connect(const croak::TlsOptions& opts, std::string& error) override {
    return engine_.connectTls(opts, error);
  }
  croak::EngineResult request(const croak::HttpRequest& req) override {
    return engine_.request(req);
  }
  std::string protocol() const override {
    return engine_.alpn().empty() ? "http/1.1" : engine_.alpn();
  }

 private:
  croak::CroakEngine engine_;
};

class H3HttpSession final : public HttpSession {
 public:
  explicit H3HttpSession(std::unique_ptr<croak::TlsSession> tls) : tls_(std::move(tls)) {}

  bool connect(const croak::TlsOptions& opts, std::string& error) override {
    croak::TlsOptions h3 = opts;
    if (h3.alpn.empty() || h3.alpn.find("h3") == std::string::npos) h3.alpn = "h3";
    if (!tls_->handshake(h3)) { error = tls_->lastError(); return false; }
    const croak::Bytes settings = croak::encodeH3Frame(croak::H3Frame::Settings, {});
    if (!tls_->write(View(settings))) { error = tls_->lastError(); return false; }
    return true;
  }

  croak::EngineResult request(const croak::HttpRequest& req) override {
    croak::EngineResult out;
    std::vector<croak::H3Header> hdrs = {
        {":method", req.method}, {":scheme", req.scheme},
        {":authority", req.host}, {":path", req.path},
    };
    for (const auto& h : req.headers) hdrs.emplace_back(h.first, h.second);
    croak::Bytes wire = croak::encodeH3Frame(croak::H3Frame::Headers,
                                             croak::encodeQpackHeaders(hdrs));
    if (!req.body.empty()) {
      append(wire, viewOf(croak::encodeH3Frame(croak::H3Frame::Data, req.body)));
    }
    if (!tls_->write(View(wire))) { out.error = tls_->lastError(); return out; }

    uint8_t buf[8192];
    bool gotData = false;
    while (!gotData) {
      const int n = tls_->read(buf, sizeof(buf));
      if (n < 0) { out.error = tls_->lastError().empty() ? "h3: read error" : tls_->lastError(); return out; }
      if (n == 0) break;
      append(in_, View(buf, static_cast<size_t>(n)));
      size_t pos = 0;
      while (pos < in_.size()) {
        croak::H3Frame type;
        View payload;
        size_t used = 0;
        if (!croak::decodeH3Frame(View(in_).sub(pos), type, payload, used)) break;
        pos += used;
        if (type == croak::H3Frame::Headers) {
          std::vector<croak::H3Header> respHdrs;
          if (croak::decodeQpackHeaders(payload, respHdrs)) {
            for (const auto& h : respHdrs) {
              if (h.name == ":status") {
                out.status = static_cast<uint16_t>(std::atoi(h.value.c_str()));
              }
            }
          }
        } else if (type == croak::H3Frame::Data) {
          append(out.body, payload);
          gotData = true;
        }
      }
      in_.erase(in_.begin(), in_.begin() + static_cast<ptrdiff_t>(pos));
    }
    if (out.status == 0 && !out.body.empty()) out.status = 200;
    return out;
  }

  std::string protocol() const override { return "h3"; }

 private:
  static View viewOf(const croak::Bytes& b) { return View(b); }
  std::unique_ptr<croak::TlsSession> tls_;
  croak::Bytes in_;
};

}

std::unique_ptr<croak::TlsSession> makeBoringTlsSession(croak::ByteTransport& transport) {
  return croak::makeBoringSslSession(transport);
}

std::unique_ptr<croak::TlsSession> makeQuicTlsSession(croak::ByteTransport& transport) {
  return std::make_unique<QuicTlsSession>(transport);
}

std::unique_ptr<HttpSession> makeBoringHttpSession(croak::ByteTransport& transport) {
  return std::make_unique<BoringHttpSession>(transport);
}

std::unique_ptr<HttpSession> makeH3HttpSession(std::unique_ptr<croak::TlsSession> tls) {
  return std::make_unique<H3HttpSession>(std::move(tls));
}

}
}
}
