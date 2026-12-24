#include "udp_listener.h"
#include <algorithm>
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
namespace webtransport {
namespace detail {

UdpListener::UdpListener() = default;

UdpListener::~UdpListener() { close(); }

void UdpListener::close() {
  if (fd_ != -1) {
    closeFd(static_cast<SocketFd>(fd_));
    fd_ = -1;
  }
}

bool UdpListener::bind(const std::string& host, uint16_t port,
                       uint16_t& boundPort, std::string& error) {
  close();
  fd_ = static_cast<intptr_t>(::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
  if (fd_ == static_cast<intptr_t>(kInvalidFd)) {
    error = "UDP socket creation failed";
    return false;
  }
  int yes = 1;
  setsockopt(static_cast<SocketFd>(fd_), SOL_SOCKET, SO_REUSEADDR,
             reinterpret_cast<const char*>(&yes), sizeof(yes));
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  if (::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1) {
    error = "invalid UDP bind address: " + host;
    close();
    return false;
  }
  if (::bind(static_cast<SocketFd>(fd_), reinterpret_cast<sockaddr*>(&addr),
             sizeof(addr)) != 0) {
    error = "UDP bind failed on " + host + ":" + std::to_string(port);
    close();
    return false;
  }
  socklen_t len = sizeof(addr);
  if (::getsockname(static_cast<SocketFd>(fd_),
                    reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
    error = "UDP getsockname failed";
    close();
    return false;
  }
  boundPort = ntohs(addr.sin_port);
  return true;
}

bool UdpListener::sendTo(const sockaddr_in& peer, View data) {
  if (fd_ == -1) return false;
  return ::sendto(static_cast<SocketFd>(fd_),
                  reinterpret_cast<const char*>(data.data),
                  static_cast<int>(data.size), 0,
                  reinterpret_cast<const sockaddr*>(&peer),
                  sizeof(peer)) == static_cast<int>(data.size);
}

bool UdpListener::recvFrom(Bytes& out, sockaddr_in& peer, uint32_t waitMs) {
  if (fd_ == -1) return false;
  fd_set set;
  FD_ZERO(&set);
  FD_SET(static_cast<SocketFd>(fd_), &set);
  timeval tv{};
  tv.tv_sec = static_cast<long>(waitMs / 1000);
  tv.tv_usec = static_cast<long>((waitMs % 1000) * 1000);
  const int n = ::select(static_cast<int>(fd_) + 1, &set, nullptr, nullptr, &tv);
  if (n <= 0 || !FD_ISSET(static_cast<SocketFd>(fd_), &set)) return false;
  uint8_t buf[65536];
  socklen_t fromLen = sizeof(peer);
  const int got = ::recvfrom(static_cast<SocketFd>(fd_),
                             reinterpret_cast<char*>(buf), sizeof(buf), 0,
                             reinterpret_cast<sockaddr*>(&peer), &fromLen);
  if (got <= 0) return false;
  out.assign(buf, buf + got);
  return true;
}

}
}
}
