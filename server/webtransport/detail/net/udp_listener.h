#pragma once

#include "croak/buffer.h"

#include <openssl/ssl.h>
#include <cstdint>
#include <string>
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

namespace croak {
namespace webtransport {
namespace detail {

class UdpListener {
 public:
  UdpListener();
  ~UdpListener();
  UdpListener(const UdpListener&) = delete;
  UdpListener& operator=(const UdpListener&) = delete;

  bool bind(const std::string& host, uint16_t port, uint16_t& boundPort,
            std::string& error);
  void close();
  bool sendTo(const sockaddr_in& peer, View data);
  bool recvFrom(Bytes& out, sockaddr_in& peer, uint32_t waitMs);
  bool valid() const { return fd_ != -1; }

 private:
  intptr_t fd_ = -1;
};

}
}
}
