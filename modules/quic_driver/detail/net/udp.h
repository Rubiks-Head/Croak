#pragma once

#include "h3_client.h"
#include "quic_tls_driver.h"
#include <cstdint>
#include <string>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

namespace croak {
namespace quic_driver {

class UdpQuicIO final : public PacketTransport, public h3::H3StreamIO {
 public:
  explicit UdpQuicIO(Role role = Role::Client);
  ~UdpQuicIO() override;
  UdpQuicIO(const UdpQuicIO&) = delete;
  UdpQuicIO& operator=(const UdpQuicIO&) = delete;

  bool bindLoopback(std::string& error);
  bool setPeer(const std::string& host, uint16_t port, std::string& error);
  uint16_t localPort() const { return localPort_; }

  bool startClient(const QuicTlsConfig& cfg, std::string& error);
  bool startServer(SSL_CTX* ctx, const Bytes& scid, const Bytes& params,
                   std::string& error);

  bool sendDatagram(View data) override;
  bool recvDatagram(Bytes& out, uint32_t timeoutMs) override;

  uint64_t openUnidirectional() override;
  uint64_t openBidirectional() override;
  uint64_t acceptPeerStream() override;
  bool send(uint64_t id, View data, bool fin) override;
  int recv(uint64_t id, uint8_t* dst, size_t max) override;
  void reset(uint64_t id, uint64_t errorCode) override;
  void closeConnection(uint64_t errorCode) override;
  bool isClosed() const override;

  QuicTlsDriver& driver() { return driver_; }
  const QuicTlsDriver& driver() const { return driver_; }
  bool pump(uint32_t timeoutMs, std::string& error) {
    return driver_.pump(timeoutMs, error);
  }

 private:
  intptr_t fd_ = -1;
  uint16_t localPort_ = 0;
  bool peerKnown_ = false;
  sockaddr_in peer_{};
  QuicTlsDriver driver_;
};

class QuicH3Client {
 public:
  QuicH3Client(const std::string& host, uint16_t port,
               const QuicTlsConfig& cfg = {});
  ~QuicH3Client() = default;

  bool connect(std::string& error);
  bool request(const h3::H3Request& req, h3::H3Response& out, std::string& error);
  bool pump(uint32_t timeoutMs, std::string& error);
  void close();

  const QuicTlsDriver& driver() const { return io_.driver(); }
  h3::H3ClientSession& session() { return h3_; }

 private:
  UdpQuicIO io_;
  h3::H3ClientSession h3_;
  std::string host_;
  uint16_t port_;
  QuicTlsConfig cfg_;
  bool connected_ = false;
};

}
}
