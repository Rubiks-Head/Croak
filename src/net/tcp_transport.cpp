#include "croak/engine.h"
#include <cstring>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
using croak_sock_t = SOCKET;
constexpr croak_sock_t kInvalidSocket = INVALID_SOCKET;
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>
using croak_sock_t = int;
constexpr croak_sock_t kInvalidSocket = -1;
#endif

namespace croak {
namespace {
struct WsaInit {
  WsaInit() {
#ifdef _WIN32
    WSADATA d;
    WSAStartup(MAKEWORD(2, 2), &d);
#endif
  }
  ~WsaInit() {
#ifdef _WIN32
    WSACleanup();
#endif
  }
};
WsaInit g_wsa;
}

TcpTransport::TcpTransport() = default;

TcpTransport::~TcpTransport() {
  if (fd_ != kInvalidSocket) {
#ifdef _WIN32
    closesocket(static_cast<SOCKET>(fd_));
#else
    close(static_cast<int>(fd_));
#endif
  }
}

bool TcpTransport::connect(const char* host, uint16_t port, std::string& error) {
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* res = nullptr;
  const std::string portStr = std::to_string(port);
  if (getaddrinfo(host, portStr.c_str(), &hints, &res) != 0) {
    error = "croak: DNS resolution failed";
    return false;
  }
  for (addrinfo* ai = res; ai; ai = ai->ai_next) {
    const croak_sock_t s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (s == kInvalidSocket) continue;
    if (::connect(s, ai->ai_addr, static_cast<int>(ai->ai_addrlen)) == 0) {
      fd_ = s;
      freeaddrinfo(res);
      return true;
    }
#ifdef _WIN32
    closesocket(s);
#else
    close(s);
#endif
  }
  freeaddrinfo(res);
  error = "croak: TCP connect failed";
  return false;
}

bool TcpTransport::send(View data) {
  if (fd_ == kInvalidSocket) return false;
  size_t off = 0;
  while (off < data.size) {
    const int n = ::send(static_cast<croak_sock_t>(fd_),
                         reinterpret_cast<const char*>(data.data + off),
                         static_cast<int>(data.size - off), 0);
    if (n <= 0) return false;
    off += static_cast<size_t>(n);
  }
  return true;
}

int TcpTransport::recv(uint8_t* dst, size_t max) {
  if (fd_ == kInvalidSocket) return -1;
  const int n = ::recv(static_cast<croak_sock_t>(fd_), reinterpret_cast<char*>(dst),
                       static_cast<int>(max > INT32_MAX ? INT32_MAX : max), 0);
  return n;
}

}
