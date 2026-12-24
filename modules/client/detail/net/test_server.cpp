#include "detail/net/test_server.h"
#include "detail/base/util.h"
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <thread>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
using sock_t = SOCKET;
constexpr sock_t kBad = INVALID_SOCKET;
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
using sock_t = int;
constexpr sock_t kBad = -1;
#endif

namespace croak {
namespace client {
namespace test {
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
void closeFd(sock_t s) { closesocket(s); }
#else
void closeFd(int s) { close(s); }
#endif

bool setTimeouts(sock_t s, uint32_t ms) {
#ifdef _WIN32
  DWORD t = ms;
  return setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&t), sizeof(t)) == 0 &&
         setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&t), sizeof(t)) == 0;
#else
  timeval tv{static_cast<long>(ms / 1000), static_cast<long>((ms % 1000) * 1000)};
  return setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0 &&
         setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) == 0;
#endif
}

EVP_PKEY* makeKey() {
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
  if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0 ||
      EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048) <= 0) return nullptr;
  EVP_PKEY* key = nullptr;
  const bool ok = EVP_PKEY_keygen(ctx, &key) == 1;
  EVP_PKEY_CTX_free(ctx);
  return ok ? key : nullptr;
}

X509* makeCert(EVP_PKEY* key) {
  X509* cert = X509_new();
  ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
  X509_gmtime_adj(X509_get_notBefore(cert), 0);
  X509_gmtime_adj(X509_get_notAfter(cert), 3600);
  X509_set_pubkey(cert, key);
  auto* subj = X509_get_subject_name(cert);
  X509_NAME_add_entry_by_txt(subj, "CN", MBSTRING_ASC,
                             reinterpret_cast<const unsigned char*>("localhost"), -1, -1, 0);
  X509_set_issuer_name(cert, subj);
  if (X509_sign(cert, key, EVP_sha256()) <= 0) { X509_free(cert); return nullptr; }
  return cert;
}

int alpnSelect(SSL*, const unsigned char** out, unsigned char* outlen,
               const unsigned char* in, unsigned inlen, void*) {
  for (unsigned i = 0; i < inlen;) {
    const unsigned n = in[i];
    if (i + 1 + n <= inlen && n == 8 && std::memcmp(in + i + 1, "http/1.1", 8) == 0) {
      *out = in + i + 1;
      *outlen = static_cast<unsigned char>(n);
      return SSL_TLSEXT_ERR_OK;
    }
    i += 1 + n;
  }
  return SSL_TLSEXT_ERR_NOACK;
}

}

Conn::~Conn() {
  if (ssl_) SSL_free(static_cast<SSL*>(ssl_));
  if (fd_ != -1) closeFd(static_cast<sock_t>(fd_));
}

bool Conn::openSocket(intptr_t fd) {
  fd_ = fd;
  setTimeouts(static_cast<sock_t>(fd), 5000);
  return true;
}

bool Conn::openTls(intptr_t fd, void* sslCtx) {
  if (!openSocket(fd)) return false;
  SSL* ssl = SSL_new(static_cast<SSL_CTX*>(sslCtx));
  if (!ssl || SSL_set_fd(ssl, static_cast<int>(fd)) != 1 || SSL_accept(ssl) != 1) {
    if (ssl) SSL_free(ssl);
    ssl_ = nullptr;
    return false;
  }
  ssl_ = ssl;
  return true;
}

bool Conn::send(croak::View data) {
  size_t off = 0;
  while (off < data.size) {
    int n = 0;
    if (ssl_) {
      n = SSL_write(static_cast<SSL*>(ssl_), data.data + off, static_cast<int>(data.size - off));
    } else {
      n = static_cast<int>(::send(static_cast<sock_t>(fd_),
                                  reinterpret_cast<const char*>(data.data + off),
                                  static_cast<int>(data.size - off), 0));
    }
    if (n <= 0) return false;
    off += static_cast<size_t>(n);
  }
  return true;
}

int Conn::recv(uint8_t* dst, size_t max) {
  if (ssl_) return SSL_read(static_cast<SSL*>(ssl_), dst, static_cast<int>(max));
  return static_cast<int>(::recv(static_cast<sock_t>(fd_), reinterpret_cast<char*>(dst),
                                 static_cast<int>(max), 0));
}

void Conn::setResponseTimeoutMs(uint32_t ms) { setTimeouts(static_cast<sock_t>(fd_), ms); }

bool Conn::readHead(std::string& head, std::string& leftover) {
  std::string buf;
  uint8_t tmp[4096];
  for (;;) {
    const int n = recv(tmp, sizeof(tmp));
    if (n <= 0) return false;
    buf.append(reinterpret_cast<const char*>(tmp), static_cast<size_t>(n));
    const size_t end = buf.find("\r\n\r\n");
    if (end != std::string::npos) {
      head_ = buf.substr(0, end + 2);
      leftover = buf.substr(end + 4);
      leftover_ = leftover;
      head = head_;
      return true;
    }
    if (buf.size() > 65536) return false;
  }
}

bool Conn::readExact(size_t n, Bytes& out) {
  body_.clear();
  if (n == 0) return true;
  if (!leftover_.empty()) {
    const size_t take = leftover_.size() < n ? leftover_.size() : n;
    body_.assign(leftover_.begin(), leftover_.begin() + static_cast<ptrdiff_t>(take));
    leftover_.erase(0, take);
  }
  uint8_t tmp[4096];
  while (body_.size() < n) {
    const size_t want = n - body_.size();
    const int got = recv(tmp, want < sizeof(tmp) ? want : sizeof(tmp));
    if (got <= 0) return false;
    body_.insert(body_.end(), tmp, tmp + got);
  }
  out = body_;
  return true;
}

std::string Conn::requestLine() const {
  const size_t end = head_.find("\r\n");
  return end == std::string::npos ? head_ : head_.substr(0, end);
}

std::string Conn::header(const std::string& name) const {
  size_t pos = head_.find("\r\n");
  if (pos == std::string::npos) return {};
  pos += 2;
  for (;;) {
    const size_t end = head_.find("\r\n", pos);
    if (end == std::string::npos || end == pos) return {};
    const std::string line = head_.substr(pos, end - pos);
    const size_t colon = line.find(':');
    if (colon != std::string::npos && detail::iequals(detail::trim(line.substr(0, colon)), name))
      return detail::trim(line.substr(colon + 1));
    pos = end + 2;
  }
}

LoopbackServer::LoopbackServer(Handler handler) : handler_(std::move(handler)) {}

LoopbackServer::~LoopbackServer() { stop(); }

bool LoopbackServer::start() {
  fd_ = static_cast<intptr_t>(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
  if (fd_ == -1) return false;
  int one = 1;
  setsockopt(static_cast<sock_t>(fd_), SOL_SOCKET, SO_REUSEADDR,
             reinterpret_cast<const char*>(&one), sizeof(one));
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  if (::bind(static_cast<sock_t>(fd_), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0)
    return false;
  socklen_t alen = sizeof(addr);
  if (getsockname(static_cast<sock_t>(fd_), reinterpret_cast<sockaddr*>(&addr), &alen) != 0)
    return false;
  port_ = ntohs(addr.sin_port);
  if (::listen(static_cast<sock_t>(fd_), 32) != 0) return false;
  acceptThread_ = std::thread([this] { acceptLoop(); });
  return true;
}

void LoopbackServer::acceptLoop() {
  while (!shutdown.load()) {
    sockaddr_in ca{};
    socklen_t clen = sizeof(ca);
#ifdef _WIN32
    const SOCKET c = accept(static_cast<SOCKET>(fd_), reinterpret_cast<sockaddr*>(&ca),
                            reinterpret_cast<int*>(&clen));
    if (c == INVALID_SOCKET) break;
#else
    const int c = accept(static_cast<int>(fd_), reinterpret_cast<sockaddr*>(&ca), &clen);
    if (c < 0) break;
#endif
    workers_.emplace_back([this, c] {
      Conn conn;
      conn.openSocket(static_cast<intptr_t>(c));
      handler_(conn);
    });
  }
}

void LoopbackServer::stop() {
  shutdown.store(true);
  if (fd_ != -1) {
    closeFd(static_cast<sock_t>(fd_));
    fd_ = -1;
  }
  if (acceptThread_.joinable()) acceptThread_.join();
  for (auto& w : workers_) {
    if (w.joinable()) w.join();
  }
  workers_.clear();
}

std::string LoopbackServer::url(const std::string& path) const {
  return "http://127.0.0.1:" + std::to_string(port_) + path;
}

void* makeTlsServerContext() {
  EVP_PKEY* key = makeKey();
  X509* cert = key ? makeCert(key) : nullptr;
  SSL_CTX* ctx = cert ? SSL_CTX_new(TLS_server_method()) : nullptr;
  if (ctx) {
    if (SSL_CTX_use_certificate(ctx, cert) == 1 && SSL_CTX_use_PrivateKey(ctx, key) == 1) {
      SSL_CTX_set_alpn_select_cb(ctx, alpnSelect, nullptr);
    } else {
      SSL_CTX_free(ctx);
      ctx = nullptr;
    }
  }
  if (cert) X509_free(cert);
  if (key) EVP_PKEY_free(key);
  return ctx;
}

void freeTlsServerContext(void* ctx) {
  if (ctx) SSL_CTX_free(static_cast<SSL_CTX*>(ctx));
}

void runConnectProxy(Conn& conn, const std::string& head,
                     const std::string& expectedProxyAuth,
                     std::atomic<bool>& stopFlag) {
  const size_t space = head.find(' ');
  if (head.compare(0, 7, "CONNECT") != 0 || space == std::string::npos) return;
  const size_t end = head.find(' ', space + 1);
  const std::string authority = head.substr(space + 1, end - space - 1);
  if (!expectedProxyAuth.empty() && conn.header("Proxy-Authorization") != expectedProxyAuth) {
    const char* deny = "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n";
    conn.send(croak::View(reinterpret_cast<const uint8_t*>(deny), std::strlen(deny)));
    return;
  }
  const size_t colon = authority.rfind(':');
  if (colon == std::string::npos) return;
  const std::string host = authority.substr(0, colon);
  const std::string portStr = authority.substr(colon + 1);
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* res = nullptr;
  if (getaddrinfo(host.c_str(), portStr.c_str(), &hints, &res) != 0) return;
  sock_t upstream = kBad;
  for (addrinfo* ai = res; ai; ai = ai->ai_next) {
    upstream = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (upstream != kBad && ::connect(upstream, ai->ai_addr, static_cast<int>(ai->ai_addrlen)) == 0)
      break;
    if (upstream != kBad) { closeFd(upstream); upstream = kBad; }
  }
  freeaddrinfo(res);
  if (upstream == kBad) {
    const char* bad = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n";
    conn.send(croak::View(reinterpret_cast<const uint8_t*>(bad), std::strlen(bad)));
    return;
  }
  setTimeouts(upstream, 1000);
  const char* ok = "HTTP/1.1 200 Connection established\r\n\r\n";
  conn.send(croak::View(reinterpret_cast<const uint8_t*>(ok), std::strlen(ok)));
  uint8_t buf[8192];
  for (int idle = 0; idle < 10 && !stopFlag.load();) {
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(static_cast<sock_t>(conn.rawFd()), &rfds);
    FD_SET(upstream, &rfds);
    timeval tv{0, 200000};
    const int n = select(static_cast<int>(std::max(static_cast<sock_t>(conn.rawFd()), upstream)) + 1,
                         &rfds, nullptr, nullptr, &tv);
    if (n <= 0) { ++idle; continue; }
    idle = 0;
    if (FD_ISSET(static_cast<sock_t>(conn.rawFd()), &rfds)) {
      const int got = static_cast<int>(::recv(static_cast<sock_t>(conn.rawFd()),
                                              reinterpret_cast<char*>(buf), sizeof(buf), 0));
      if (got <= 0) break;
      size_t off = 0;
      while (off < static_cast<size_t>(got))
        off += static_cast<size_t>(::send(upstream, reinterpret_cast<const char*>(buf + off),
                                          static_cast<int>(static_cast<size_t>(got) - off), 0));
    }
    if (FD_ISSET(upstream, &rfds)) {
      const int got = static_cast<int>(::recv(upstream, reinterpret_cast<char*>(buf), sizeof(buf), 0));
      if (got <= 0) break;
      conn.send(croak::View(buf, static_cast<size_t>(got)));
    }
  }
  closeFd(upstream);
}

}
}
}
