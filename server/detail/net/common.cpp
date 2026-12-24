#include "detail/net/common.h"
#include "detail/net/doh.h"

#include "curl_parity.h"
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <algorithm>
#include <cctype>
#include <climits>
#include <cstdlib>
#include <cstring>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
using sock_t = SOCKET;
constexpr sock_t kBadSock = INVALID_SOCKET;
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
using sock_t = int;
constexpr sock_t kBadSock = -1;
#endif

namespace croak {
namespace relay {
namespace {

struct WsaInit {
  WsaInit() {
#ifdef _WIN32
    WSADATA d;
    WSAStartup(MAKEWORD(2, 2), &d);
#endif
  }
};
WsaInit g_wsa;

int lastSocketError() {
#ifdef _WIN32
  return WSAGetLastError();
#else
  return errno;
#endif
}

void closeSocket(intptr_t fd) {
  if (fd == -1) return;
#ifdef _WIN32
  closesocket(static_cast<sock_t>(fd));
#else
  ::close(static_cast<int>(fd));
#endif
}

void enableTcpNoDelay(sock_t s) {
  int one = 1;
  setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof(one));
}

int bioWrite(BIO* bio, const char* data, int len) {
  auto* t = static_cast<croak::ByteTransport*>(BIO_get_data(bio));
  if (!t || len <= 0) return 0;
  return t->send(View(reinterpret_cast<const uint8_t*>(data), static_cast<size_t>(len))) ? len : -1;
}

int bioRead(BIO* bio, char* data, int len) {
  auto* t = static_cast<croak::ByteTransport*>(BIO_get_data(bio));
  if (!t || len <= 0) return 0;
  BIO_clear_retry_flags(bio);
  const int n = t->recv(reinterpret_cast<uint8_t*>(data), static_cast<size_t>(len));
  if (n < 0) return -1;
  if (n == 0) { BIO_set_retry_read(bio); return -1; }
  return n;
}

long bioCtrl(BIO*, int cmd, long, void*) { return cmd == BIO_CTRL_FLUSH ? 1 : 0; }
int bioCreate(BIO*) { return 1; }
int bioDestroy(BIO*) { return 1; }

}

Bytes alpnWire(const std::string& list) {
  Bytes wire;
  for (size_t i = 0; i < list.size();) {
    const size_t comma = list.find(',', i);
    const std::string proto = list.substr(i, comma == std::string::npos ? comma : comma - i);
    if (!proto.empty() && proto.size() < 256) {
      wire.push_back(static_cast<uint8_t>(proto.size()));
      append(wire, proto.c_str());
    }
    if (comma == std::string::npos) break;
    i = comma + 1;
  }
  return wire;
}

BIO_METHOD* transportBioMethod() {
  static BIO_METHOD* m = [] {
    BIO_METHOD* method = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "croak_relay_bio");
    BIO_meth_set_write(method, bioWrite);
    BIO_meth_set_read(method, bioRead);
    BIO_meth_set_ctrl(method, bioCtrl);
    BIO_meth_set_create(method, bioCreate);
    BIO_meth_set_destroy(method, bioDestroy);
    return method;
  }();
  return m;
}

bool encodeGtFrame(uint8_t op, uint32_t id, View payload, Bytes& out) {
  out.resize(5 + payload.size);
  out[0] = op;
  out[1] = static_cast<uint8_t>(id >> 24);
  out[2] = static_cast<uint8_t>(id >> 16);
  out[3] = static_cast<uint8_t>(id >> 8);
  out[4] = static_cast<uint8_t>(id);
  if (payload.size) std::memcpy(out.data() + 5, payload.data, payload.size);
  return true;
}

bool decodeGtFrame(View in, GtFrame& out) {
  if (in.size < 5) return false;
  out.op = in[0];
  out.id = (uint32_t(in[1]) << 24) | (uint32_t(in[2]) << 16) |
           (uint32_t(in[3]) << 8) | in[4];
  out.payload.assign(in.data + 5, in.data + in.size);
  return true;
}
Bytes encodeCredit(uint32_t bytes) {
  return {static_cast<uint8_t>(bytes >> 24), static_cast<uint8_t>(bytes >> 16),
          static_cast<uint8_t>(bytes >> 8), static_cast<uint8_t>(bytes)};
}

uint32_t decodeCredit(View payload) {
  if (payload.size != 4) return 0;
  return (uint32_t(payload[0]) << 24) | (uint32_t(payload[1]) << 16) |
         (uint32_t(payload[2]) << 8) | payload[3];
}

bool parseTargetUrl(const std::string& url, UrlSpec& out) {
  client::UrlParts p;
  std::string normalized = url;
  const size_t sep = normalized.find("://");
  if (sep == std::string::npos) return false;
  std::string scheme = normalized.substr(0, sep);
  for (char& c : scheme) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  if (scheme == "ws") normalized.replace(0, sep, "http");
  else if (scheme == "wss") normalized.replace(0, sep, "https");
  else if (scheme != "http" && scheme != "https") return false;
  if (!client::parseUrl(normalized, p)) return false;
  out.scheme = scheme;
  out.host = p.host;
  out.port = p.port;
  out.path = p.path;
  out.query = p.query;
  out.authority = p.authority;
  return true;
}

bool isHopHeader(const std::string& name) {
  static const char* kHop[] = {
      "host", "connection", "keep-alive", "transfer-encoding", "upgrade",
      "proxy-connection", "te", "trailer", "content-length"};
  for (const char* h : kHop) {
    if (name.size() == std::strlen(h)) {
      bool eq = true;
      for (size_t i = 0; i < name.size(); ++i)
        eq &= std::tolower(static_cast<unsigned char>(name[i])) ==
              std::tolower(static_cast<unsigned char>(h[i]));
      if (eq) return true;
    }
  }
  return false;
}

bool isHopResponseHeader(const std::string& name) {
  static const char* kHop[] = {
      "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
      "te", "trailer", "transfer-encoding", "upgrade"};
  for (const char* h : kHop) {
    if (name.size() == std::strlen(h)) {
      bool eq = true;
      for (size_t i = 0; i < name.size(); ++i)
        eq &= std::tolower(static_cast<unsigned char>(name[i])) ==
              std::tolower(static_cast<unsigned char>(h[i]));
      if (eq) return true;
    }
  }
  return false;
}

std::string statusText(uint16_t status) {
  switch (status) {
    case 200: return "OK";
    case 201: return "Created";
    case 204: return "No Content";
    case 206: return "Partial Content";
    case 301: return "Moved Permanently";
    case 302: return "Found";
    case 303: return "See Other";
    case 304: return "Not Modified";
    case 307: return "Temporary Redirect";
    case 308: return "Permanent Redirect";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 426: return "Upgrade Required";
    case 500: return "Internal Server Error";
    case 502: return "Bad Gateway";
    case 503: return "Service Unavailable";
    default: return "";
  }
}

std::string base64(const uint8_t* data, size_t len) {
  std::string out((len + 2) / 3 * 4, '\0');
  if (len) EVP_EncodeBlock(reinterpret_cast<uint8_t*>(&out[0]), data, static_cast<int>(len));
  return out;
}

bool randomBytes(uint8_t* dst, size_t len) {
  return RAND_bytes(dst, static_cast<int>(len)) == 1;
}

SocketTransport::SocketTransport() = default;
SocketTransport::~SocketTransport() { close(); }

intptr_t SocketTransport::beginOp() {
  std::lock_guard<std::mutex> lk(fdMu_);
  const intptr_t fd = fd_.load(std::memory_order_acquire);
  if (fd != -1) ++activeOps_;
  return fd;
}

void SocketTransport::endOp() {
  {
    std::lock_guard<std::mutex> lk(fdMu_);
    if (activeOps_) --activeOps_;
  }
  fdCv_.notify_all();
}

SocketTransport::FdGuard::FdGuard(SocketTransport& o) : owner(o), fd(o.beginOp()) {}
SocketTransport::FdGuard::~FdGuard() { if (fd != -1) owner.endOp(); }

void SocketTransport::close() {
  intptr_t fd;
  {
    std::unique_lock<std::mutex> lk(fdMu_);
    fd = fd_.exchange(-1, std::memory_order_acq_rel);
    fdCv_.wait(lk, [&] { return activeOps_ == 0; });
  }
  closeSocket(fd);
}

void SocketTransport::shutdown() {
  FdGuard g(*this);
  if (g.fd == -1) return;
#ifdef _WIN32
  ::shutdown(static_cast<sock_t>(g.fd), SD_BOTH);
#else
  ::shutdown(static_cast<int>(g.fd), SHUT_RDWR);
#endif
}

bool SocketTransport::listen(const std::string& host, uint16_t port, uint16_t& boundPort,
                             std::string& error) {
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_flags = AI_PASSIVE;
  addrinfo* res = nullptr;
  if (getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res) != 0) {
    error = "relay: listen DNS failed for " + host;
    return false;
  }
  for (addrinfo* ai = res; ai; ai = ai->ai_next) {
    const sock_t s = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (s == kBadSock) continue;
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&one), sizeof(one));
    if (::bind(s, ai->ai_addr, static_cast<int>(ai->ai_addrlen)) != 0 ||
        ::listen(s, 64) != 0) {
#ifdef _WIN32
      closesocket(s);
#else
      ::close(s);
#endif
      continue;
    }
    sockaddr_storage addr{};
    socklen_t len = sizeof(addr);
    if (getsockname(s, reinterpret_cast<sockaddr*>(&addr), &len) == 0) {
      if (addr.ss_family == AF_INET)
        boundPort = ntohs(reinterpret_cast<sockaddr_in*>(&addr)->sin_port);
      else
        boundPort = ntohs(reinterpret_cast<sockaddr_in6*>(&addr)->sin6_port);
    }
    close();
    { std::lock_guard<std::mutex> lk(fdMu_); fd_.store(s, std::memory_order_release); }
    freeaddrinfo(res);
    return true;
  }
  freeaddrinfo(res);
  error = "relay: bind failed on " + host + ":" + std::to_string(port);
  return false;
}

intptr_t SocketTransport::acceptOne(uint32_t waitMs) {
  FdGuard g(*this);
  if (g.fd == -1) return -1;
#ifdef _WIN32
  WSAPOLLFD pfd{static_cast<SOCKET>(g.fd), POLLIN, 0};
  const int rc = WSAPoll(&pfd, 1, static_cast<INT>(waitMs));
  const bool ready = rc > 0 && (pfd.revents & (POLLIN | POLLERR | POLLHUP)) != 0;
#else
  pollfd pfd{static_cast<int>(g.fd), POLLIN, 0};
  const int rc = ::poll(&pfd, 1, static_cast<int>(waitMs));
  const bool ready = rc > 0 && (pfd.revents & (POLLIN | POLLERR | POLLHUP)) != 0;
#endif
  if (!ready) return -1;
  const sock_t s = ::accept(static_cast<sock_t>(g.fd), nullptr, nullptr);
  if (s == kBadSock) return -1;
  enableTcpNoDelay(s);
#ifdef _WIN32
  u_long blocking = 0;
  ioctlsocket(s, FIONBIO, &blocking);
#else
  const int flags = fcntl(s, F_GETFL, 0);
  if (flags >= 0) fcntl(s, F_SETFL, flags & ~O_NONBLOCK);
#endif
  return s;
}

void SocketTransport::adopt(intptr_t fd) {
  close();
  if (fd == -1) return;
  { std::lock_guard<std::mutex> lk(fdMu_); fd_.store(fd, std::memory_order_release); }
  enableTcpNoDelay(static_cast<sock_t>(fd));
}

void SocketTransport::setTimeouts(uint32_t ms) {
  FdGuard g(*this);
  if (g.fd == -1) return;
#ifdef _WIN32
  DWORD t = ms;
  setsockopt(static_cast<sock_t>(g.fd), SOL_SOCKET, SO_RCVTIMEO,
             reinterpret_cast<const char*>(&t), sizeof(t));
  setsockopt(static_cast<sock_t>(g.fd), SOL_SOCKET, SO_SNDTIMEO,
             reinterpret_cast<const char*>(&t), sizeof(t));
#else
  timeval tv{static_cast<long>(ms / 1000), static_cast<long>((ms % 1000) * 1000)};
  setsockopt(static_cast<int>(g.fd), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  setsockopt(static_cast<int>(g.fd), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
}

bool SocketTransport::connect(const std::string& host, uint16_t port, uint32_t timeoutMs,
                              std::string& error) {
  addrinfo* res = resolveHost(host, port, error);
  if (!res) return false;
  const uint32_t ms = timeoutMs ? timeoutMs : 10000;

  for (int pass = 0; pass < 2; ++pass) {
    for (addrinfo* ai = res; ai; ai = ai->ai_next) {
      if ((pass == 0) != (ai->ai_family == AF_INET)) continue;
#ifdef _WIN32
      const sock_t s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (s == INVALID_SOCKET) continue;
    u_long nb = 1;
    ioctlsocket(s, FIONBIO, &nb);
#else
    const int s = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (s < 0) continue;
    const int flags = fcntl(s, F_GETFL, 0);
    if (flags >= 0) fcntl(s, F_SETFL, flags | O_NONBLOCK);
#endif
    int rc = ::connect(s, ai->ai_addr, static_cast<int>(ai->ai_addrlen));
    if (rc != 0) {
      const int err = lastSocketError();
#ifdef _WIN32
      if (err == WSAEWOULDBLOCK || err == WSAEINPROGRESS) {
#else
      if (err == EAGAIN || err == EWOULDBLOCK || err == EINPROGRESS) {
#endif
#ifdef _WIN32
        WSAPOLLFD pfd{s, POLLOUT, 0};
        const int prc = WSAPoll(&pfd, 1, static_cast<INT>(ms));
#else
        pollfd pfd{static_cast<int>(s), POLLOUT, 0};
        const int prc = ::poll(&pfd, 1, static_cast<int>(ms));
#endif
        if (prc > 0) {
          int soErr = 0;
          socklen_t len = sizeof(soErr);
          getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soErr), &len);
          rc = soErr == 0 ? 0 : -1;
        } else rc = -1;
      }
    }
    if (rc != 0) {
#ifdef _WIN32
      closesocket(s);
#else
      ::close(s);
#endif
      continue;
    }
#ifdef _WIN32
    u_long blocking = 0;
    ioctlsocket(s, FIONBIO, &blocking);
#else
    const int flags = fcntl(s, F_GETFL, 0);
    if (flags >= 0) fcntl(s, F_SETFL, flags & ~O_NONBLOCK);
#endif
      enableTcpNoDelay(s);
      close();
      { std::lock_guard<std::mutex> lk(fdMu_); fd_.store(s, std::memory_order_release); }
      setTimeouts(ms);
      freeaddrinfo(res);
      return true;
    }
  }
  freeaddrinfo(res);
  error = "relay: TCP connect failed for " + host + ":" + std::to_string(port);
  return false;
}

bool SocketTransport::send(View data) {
  FdGuard g(*this);
  if (g.fd == -1) return false;
  size_t off = 0;
  while (off < data.size) {
    const int n = static_cast<int>(::send(static_cast<sock_t>(g.fd),
                                          reinterpret_cast<const char*>(data.data + off),
                                          static_cast<int>(data.size - off), 0));
    if (n <= 0) return false;
    off += static_cast<size_t>(n);
  }
  return true;
}

int SocketTransport::recv(uint8_t* dst, size_t max) {
  FdGuard g(*this);
  if (g.fd == -1) return -1;
  return static_cast<int>(::recv(static_cast<sock_t>(g.fd), reinterpret_cast<char*>(dst),
                                 static_cast<int>(max > INT32_MAX ? INT32_MAX : max), 0));
}

void ByteQueue::push(const uint8_t* data, size_t len) {
  bool overflow = false;
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (closed_) return;
    if (len > 8u * 1024u * 1024u || buf_.size() > 8u * 1024u * 1024u - len) overflow = true;
    else buf_.insert(buf_.end(), data, data + len);
    if (overflow) closed_ = true;
  }
  if (overflow) cv_.notify_all();
  else cv_.notify_one();
}

void ByteQueue::close() {
  { std::lock_guard<std::mutex> lk(mu_); closed_ = true; }
  cv_.notify_all();
}

size_t ByteQueue::read(uint8_t* dst, size_t max) {
  std::unique_lock<std::mutex> lk(mu_);
  cv_.wait(lk, [&] { return !buf_.empty() || closed_; });
  if (buf_.empty()) return 0;
  const size_t n = max < buf_.size() ? max : buf_.size();

  std::copy_n(buf_.begin(), n, dst);
  buf_.erase(buf_.begin(), buf_.begin() + static_cast<ptrdiff_t>(n));
  return n;
}

bool ByteQueue::empty() const {
  std::lock_guard<std::mutex> lk(mu_);
  return buf_.empty() && !closed_;
}
}
}
