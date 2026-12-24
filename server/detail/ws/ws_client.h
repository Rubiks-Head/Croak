#pragma once

#include "detail/net/common.h"
#include "detail/ws/ws.h"
#include <openssl/ssl.h>
#include <memory>
#include <string>
#include <vector>

namespace croak {
namespace relay {

struct WsClientOptions {
  std::vector<std::string> protocols;
  croak::Headers headers;
  uint32_t timeoutMs = 10000;
};

class SslByteTransport final : public croak::ByteTransport {
 public:
  explicit SslByteTransport(SSL* ssl) : ssl_(ssl) {}
  bool send(View data) override;
  int recv(uint8_t* dst, size_t max) override;

 private:
  SSL* ssl_;
};

class WsClient {
 public:
  explicit WsClient(const SharedTls& tls);
  ~WsClient();
  WsClient(const WsClient&) = delete;
  WsClient& operator=(const WsClient&) = delete;

  bool connect(const std::string& url, const WsClientOptions& opts, std::string& error);
  bool read(WsMessage& out);
  bool write(uint8_t opcode, View payload);
  bool sendClose(uint16_t code = 1000, const std::string& reason = "");
  void close(uint16_t code = 1000, const std::string& reason = "");
  void abort();
  bool closed() const { return !framing_ || framing_->closed(); }
  const std::string& protocol() const { return protocol_; }
  const std::string& extensions() const { return extensions_; }

 private:
  const SharedTls& tls_;
  SocketTransport sock_;
  SSL* ssl_ = nullptr;
  std::unique_ptr<SslByteTransport> sslTransport_;
  std::unique_ptr<WsFraming> framing_;
  std::string protocol_;
  std::string extensions_;
};

}
}
