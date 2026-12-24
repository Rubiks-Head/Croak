#pragma once
#include "croak/http.h"
#include "croak/quic.h"
#include "croak/tls.h"
#include <cstdint>
#include <memory>
#include <string>

namespace croak {

struct EngineResult {
  uint16_t status = 0;
  Headers headers;
  Bytes body;
  std::string error;
  bool ok() const { return error.empty() && status != 0; }
};

class CroakEngine {
 public:
  explicit CroakEngine(ByteTransport& transport);
  ~CroakEngine();

  bool connectTls(const TlsOptions& opts, std::string& error);
  bool enableQuic(const Bytes& transportParams, std::string& error);
  std::string alpn() const;

  EngineResult request(const HttpRequest& req);

  bool quicKeys(uint8_t level, Bytes& readKey, Bytes& readIv, Bytes& readHp,
                Bytes& writeKey, Bytes& writeIv, Bytes& writeHp) const;

 private:
  std::unique_ptr<TlsSession> tls_;
};

class TcpTransport final : public ByteTransport {
 public:
  TcpTransport();
  ~TcpTransport() override;
  TcpTransport(const TcpTransport&) = delete;
  TcpTransport& operator=(const TcpTransport&) = delete;

  bool connect(const char* host, uint16_t port, std::string& error);
  bool send(View data) override;
  int recv(uint8_t* dst, size_t max) override;

 private:
  intptr_t fd_ = -1;
};

}
