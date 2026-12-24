#include "udp.h"
#include <algorithm>
#include <chrono>
#include <cstring>

#ifdef _WIN32
namespace {
struct WsaInit {
  WsaInit() { WSADATA d; WSAStartup(MAKEWORD(2, 2), &d); }
};
WsaInit gWsa;
using SocketFd = SOCKET;
constexpr SocketFd kInvalidFd = INVALID_SOCKET;
inline void closeFd(SocketFd fd) { closesocket(fd); }
}
#else
#include <unistd.h>
namespace {
using SocketFd = int;
constexpr SocketFd kInvalidFd = -1;
inline void closeFd(SocketFd fd) { ::close(fd); }
}
#endif

namespace croak {
namespace quic_driver {
namespace {

uint64_t nowMs() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

bool waitReadable(intptr_t fd, uint32_t timeoutMs) {
  fd_set set;
  FD_ZERO(&set);
  FD_SET(static_cast<SocketFd>(fd), &set);
  timeval tv{};
  tv.tv_sec = static_cast<long>(timeoutMs / 1000);
  tv.tv_usec = static_cast<long>((timeoutMs % 1000) * 1000);
  const int n = ::select(static_cast<int>(fd) + 1, &set, nullptr, nullptr, &tv);
  return n > 0 && FD_ISSET(static_cast<SocketFd>(fd), &set);
}

}

UdpQuicIO::UdpQuicIO(Role role) : driver_(*this, role) {}

UdpQuicIO::~UdpQuicIO() {
  if (fd_ != -1) closeFd(static_cast<SocketFd>(fd_));
}

bool UdpQuicIO::bindLoopback(std::string& error) {
  fd_ = static_cast<intptr_t>(::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
  if (fd_ == static_cast<intptr_t>(kInvalidFd)) {
    error = "UDP socket creation failed";
    return false;
  }
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  if (::bind(static_cast<SocketFd>(fd_), reinterpret_cast<sockaddr*>(&addr),
             sizeof(addr)) != 0) {
    error = "UDP bind failed";
    return false;
  }
  socklen_t len = sizeof(addr);
  if (::getsockname(static_cast<SocketFd>(fd_), reinterpret_cast<sockaddr*>(&addr),
                    &len) != 0) {
    error = "UDP getsockname failed";
    return false;
  }
  localPort_ = ntohs(addr.sin_port);
  return true;
}

bool UdpQuicIO::setPeer(const std::string& host, uint16_t port, std::string& error) {
  peer_ = {};
  peer_.sin_family = AF_INET;
  peer_.sin_port = htons(port);
  if (::inet_pton(AF_INET, host.c_str(), &peer_.sin_addr) != 1) {
    error = "invalid IPv4 peer address: " + host;
    return false;
  }
  peerKnown_ = true;
  return true;
}

bool UdpQuicIO::startClient(const QuicTlsConfig& cfg, std::string& error) {
  return driver_.initClient(cfg, error);
}

bool UdpQuicIO::startServer(SSL_CTX* ctx, const Bytes& scid, const Bytes& params,
                            std::string& error) {
  return driver_.initServer(ctx, scid, params, error);
}

bool UdpQuicIO::sendDatagram(View data) {
  if (fd_ == -1 || !peerKnown_) return false;
  return ::sendto(static_cast<SocketFd>(fd_),
                  reinterpret_cast<const char*>(data.data),
                  static_cast<int>(data.size), 0,
                  reinterpret_cast<const sockaddr*>(&peer_),
                  sizeof(peer_)) == static_cast<int>(data.size);
}

bool UdpQuicIO::recvDatagram(Bytes& out, uint32_t timeoutMs) {
  if (fd_ == -1 || !waitReadable(fd_, timeoutMs)) return false;
  uint8_t buf[65536];
  sockaddr_in from{};
  socklen_t fromLen = sizeof(from);
  const int n = ::recvfrom(static_cast<SocketFd>(fd_),
                           reinterpret_cast<char*>(buf), sizeof(buf), 0,
                           reinterpret_cast<sockaddr*>(&from), &fromLen);
  if (n <= 0) return false;
  if (!peerKnown_) {
    peer_ = from;
    peerKnown_ = true;
  }
  out.assign(buf, buf + n);
  return true;
}

uint64_t UdpQuicIO::openUnidirectional() { return driver_.openUnidirectional(); }
uint64_t UdpQuicIO::openBidirectional() { return driver_.openBidirectional(); }
uint64_t UdpQuicIO::acceptPeerStream() { return driver_.acceptPeerStream(); }
bool UdpQuicIO::send(uint64_t id, View data, bool fin) {
  return driver_.sendStream(id, data, fin);
}
int UdpQuicIO::recv(uint64_t id, uint8_t* dst, size_t max) {
  return driver_.recvStream(id, dst, max);
}
void UdpQuicIO::reset(uint64_t id, uint64_t code) { driver_.resetStream(id, code); }
void UdpQuicIO::closeConnection(uint64_t code) { driver_.closeConnection(code); }
bool UdpQuicIO::isClosed() const { return driver_.isClosed(); }

QuicH3Client::QuicH3Client(const std::string& host, uint16_t port,
                           const QuicTlsConfig& cfg)
    : h3_(io_), host_(host), port_(port), cfg_(cfg) {
  cfg_.host = host;
}

bool QuicH3Client::connect(std::string& error) {
  if (!io_.bindLoopback(error)) return false;
  if (!io_.setPeer(host_, port_, error)) return false;
  if (!io_.startClient(cfg_, error)) return false;
  if (!io_.driver().handshake(error)) return false;
  if (!h3_.start(error)) return false;
  connected_ = true;
  return io_.driver().flush(error);
}

bool QuicH3Client::pump(uint32_t timeoutMs, std::string& error) {
  if (!connected_) { error = "client not connected"; return false; }
  if (!h3_.pump(error)) return false;
  if (!io_.pump(timeoutMs, error)) return false;
  return io_.driver().flush(error);
}

bool QuicH3Client::request(const h3::H3Request& req, h3::H3Response& out,
                           std::string& error) {
  if (!connected_) { error = "client not connected"; return false; }
  const uint64_t id = h3_.submit(req, error);
  if (id == h3::kInvalidStreamId) return false;
  if (!io_.driver().flush(error)) return false;
  const uint64_t deadline = nowMs() + 4000;
  while (nowMs() < deadline) {
    if (h3_.takeResponse(id, out)) return true;
    if (!pump(10, error)) return false;
  }
  error = "HTTP/3 request timed out";
  return false;
}

void QuicH3Client::close() {
  if (!connected_) return;
  h3_.close(h3::H3_NO_ERROR);
  std::string err;
  io_.pump(30, err);
  connected_ = false;
}

}
}
