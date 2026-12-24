#include "detail/net/transport.h"
#include "detail/base/util.h"
#include <cstdlib>
#include <cstring>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
using sock_t = SOCKET;
constexpr sock_t kBadSocket = INVALID_SOCKET;
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
using sock_t = int;
constexpr sock_t kBadSocket = -1;
#endif

namespace croak {
namespace client {
namespace {

struct WsaGuard {
  WsaGuard() {
#ifdef _WIN32
    WSADATA d;
    WSAStartup(MAKEWORD(2, 2), &d);
#endif
  }
};
WsaGuard g_wsa;

#ifdef _WIN32
bool wouldBlock(int e) { return e == WSAEWOULDBLOCK || e == WSAETIMEDOUT; }
void closeSock(sock_t s) { closesocket(s); }
#else
bool wouldBlock(int e) { return e == EAGAIN || e == EWOULDBLOCK || e == EINPROGRESS; }
void closeSock(sock_t s) { close(s); }
#endif

class TimedTcpTransport final : public ClientTransport {
 public:
  ~TimedTcpTransport() override {
    if (fd_ != kBadSocket) closeSock(fd_);
  }

  bool connect(const std::string& host, uint16_t port, uint32_t timeoutMs, std::string& error) {
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    const std::string portStr = std::to_string(port);
#ifdef _WIN32
    if (getaddrinfo(host.c_str(), portStr.c_str(), &hints, &res) != 0) {
#else
    if (getaddrinfo(host.c_str(), portStr.c_str(), &hints, &res) != 0) {
#endif
      error = "croak client: DNS resolution failed for " + host;
      return false;
    }
    const uint32_t ms = timeoutMs ? timeoutMs : 10000;
    for (addrinfo* ai = res; ai; ai = ai->ai_next) {
      const sock_t s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
      if (s == kBadSocket) continue;
#ifdef _WIN32
      u_long nb = 1;
      ioctlsocket(s, FIONBIO, &nb);
#else
      int flags = fcntl(s, F_GETFL, 0);
      if (flags >= 0) fcntl(s, F_SETFL, flags | O_NONBLOCK);
#endif
      int rc = ::connect(s, ai->ai_addr, static_cast<int>(ai->ai_addrlen));
      if (rc != 0) {
        const int err = lastErr();
        if (wouldBlock(err)) {
          fd_set wfds;
          FD_ZERO(&wfds);
          FD_SET(s, &wfds);
          timeval tv{static_cast<long>(ms / 1000), static_cast<long>((ms % 1000) * 1000)};
          rc = select(static_cast<int>(s) + 1, nullptr, &wfds, nullptr, &tv);
          if (rc > 0) {
            int soErr = 0;
            socklen_t len = sizeof(soErr);
            getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soErr), &len);
            rc = soErr == 0 ? 0 : -1;
          } else {
            rc = -1;
          }
        }
      }
      if (rc != 0) {
        closeSock(s);
        continue;
      }
#ifdef _WIN32
      u_long blocking = 0;
      ioctlsocket(s, FIONBIO, &blocking);
      DWORD t = ms;
      setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&t), sizeof(t));
      setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&t), sizeof(t));
#else
      int flags = fcntl(s, F_GETFL, 0);
      if (flags >= 0) fcntl(s, F_SETFL, flags & ~O_NONBLOCK);
      timeval tv{static_cast<long>(ms / 1000), static_cast<long>((ms % 1000) * 1000)};
      setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
      setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
      fd_ = s;
      freeaddrinfo(res);
      return true;
    }
    freeaddrinfo(res);
    error = "croak client: TCP connect failed for " + host + ":" + std::to_string(port);
    return false;
  }

  bool send(View data) override {
    size_t off = 0;
    while (off < data.size) {
      const int n = static_cast<int>(::send(fd_, reinterpret_cast<const char*>(data.data + off),
                                            static_cast<int>(data.size - off), 0));
      if (n <= 0) {
        timedOut_ = wouldBlock(lastErr());
        return false;
      }
      off += static_cast<size_t>(n);
    }
    return true;
  }

  int recv(uint8_t* dst, size_t max) override {
    const int n = static_cast<int>(::recv(fd_, reinterpret_cast<char*>(dst),
                                          static_cast<int>(max > INT32_MAX ? INT32_MAX : max), 0));
    if (n < 0 && wouldBlock(lastErr())) timedOut_ = true;
    return n;
  }

  bool timedOut() const override { return timedOut_; }

 private:
  static int lastErr() {
#ifdef _WIN32
    return WSAGetLastError();
#else
    return errno;
#endif
  }
  sock_t fd_ = kBadSocket;
  bool timedOut_ = false;
};

class PrefixTransport final : public ClientTransport {
 public:
  PrefixTransport(std::unique_ptr<ClientTransport> base, const Bytes& prefix)
      : base_(std::move(base)), prefix_(prefix) {}

  bool send(View data) override { return base_->send(data); }

  int recv(uint8_t* dst, size_t max) override {
    if (!prefix_.empty()) {
      const size_t take = prefix_.size() < max ? prefix_.size() : max;
      std::memcpy(dst, prefix_.data(), take);
      prefix_.erase(prefix_.begin(), prefix_.begin() + static_cast<ptrdiff_t>(take));
      return static_cast<int>(take);
    }
    return base_->recv(dst, max);
  }

  bool timedOut() const override { return base_->timedOut(); }

 private:
  std::unique_ptr<ClientTransport> base_;
  Bytes prefix_;
};

class CoreTcpAdapter final : public ClientTransport {
 public:
  bool connect(const std::string& host, uint16_t port, std::string& error) {
    return core_.connect(host.c_str(), port, error);
  }
  bool send(View data) override { return core_.send(data); }
  int recv(uint8_t* dst, size_t max) override { return core_.recv(dst, max); }

 private:
  croak::TcpTransport core_;
};

}

std::unique_ptr<ClientTransport> makeDefaultTransport(const std::string& host, uint16_t port,
                                                      uint32_t timeoutMs, std::string& error) {
  if (timeoutMs == 0) {
    auto core = std::make_unique<CoreTcpAdapter>();
    if (!core->connect(host, port, error)) return nullptr;
    return core;
  }
  auto t = std::make_unique<TimedTcpTransport>();
  if (!t->connect(host, port, timeoutMs, error)) return nullptr;
  return t;
}

namespace detail {

std::unique_ptr<ClientTransport> wrapPrefix(std::unique_ptr<ClientTransport> base,
                                            const Bytes& prefix) {
  if (prefix.empty()) return base;
  return std::make_unique<PrefixTransport>(std::move(base), prefix);
}

bool sendAll(croak::ByteTransport& t, croak::View data) { return t.send(data); }

std::string timeoutError(uint32_t timeoutMs) {
  return "croak client: timeout after " + std::to_string(timeoutMs) + " ms";
}

bool isTimeout(const croak::ByteTransport& t) {
  const auto* ct = dynamic_cast<const ClientTransport*>(&t);
  return ct && ct->timedOut();
}

bool exchangeHttp(croak::ByteTransport& t, const croak::HttpRequest& req, uint32_t timeoutMs,
                  croak::HttpResponse& out, std::string& error) {
  const Bytes wire = serializeRequest(req);
  if (!sendAll(t, View(wire))) {
    error = isTimeout(t) ? timeoutError(timeoutMs) : "croak client: send failed";
    return false;
  }
  croak::HttpResponseParser parser;
  uint8_t buf[16384];
  for (;;) {
    const int n = t.recv(buf, sizeof(buf));
    if (n <= 0) {
      if (parser.done() || (n == 0 && parser.finish() == HttpStatus::Ok)) break;
      error = isTimeout(t) ? timeoutError(timeoutMs) : "croak client: unexpected EOF";
      return false;
    }
    const HttpStatus s = parser.feed(View(buf, static_cast<size_t>(n)), out);
    if (s == HttpStatus::Error) {
      error = "croak client: invalid HTTP/1.1 response";
      return false;
    }
    if (s == HttpStatus::Ok) break;
  }
  return true;
}

bool readConnectHead(croak::ByteTransport& t, uint16_t& status, Headers& headers,
                     Bytes& leftover, std::string& error) {
  Bytes raw;
  uint8_t buf[4096];
  size_t headEnd = SIZE_MAX;
  for (;;) {
    const int n = t.recv(buf, sizeof(buf));
    if (n <= 0) {
      error = isTimeout(t) ? "croak client: timeout" : "croak client: CONNECT EOF";
      return false;
    }
    raw.insert(raw.end(), buf, buf + n);
    for (size_t i = 0; i + 3 < raw.size(); ++i) {
      if (raw[i] == '\r' && raw[i + 1] == '\n' && raw[i + 2] == '\r' && raw[i + 3] == '\n') {
        headEnd = i + 4;
        break;
      }
    }
    if (headEnd != SIZE_MAX) break;
    if (raw.size() > 65536) { error = "croak client: CONNECT head too large"; return false; }
  }
  const std::string head(reinterpret_cast<const char*>(raw.data()), headEnd);
  const size_t lineEnd = head.find("\r\n");
  if (lineEnd == std::string::npos || head.compare(0, 7, "HTTP/1.") != 0 ||
      head.size() < 12) {
    error = "croak client: invalid CONNECT response";
    return false;
  }
  status = static_cast<uint16_t>(std::strtol(head.c_str() + 9, nullptr, 10));
  size_t pos = lineEnd + 2;
  for (;;) {
    const size_t end = head.find("\r\n", pos);
    if (end == std::string::npos || end == pos) break;
    const std::string line = head.substr(pos, end - pos);
    const size_t colon = line.find(':');
    if (colon != std::string::npos) {
      headers.emplace_back(detail::trim(line.substr(0, colon)), detail::trim(line.substr(colon + 1)));
    }
    pos = end + 2;
  }
  leftover.assign(raw.begin() + static_cast<ptrdiff_t>(headEnd), raw.end());
  return true;
}

}
}
}
