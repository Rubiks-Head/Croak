#pragma once
#include "../fastconnect.h"
#include <openssl/bio.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
using SOCKET = int;
#endif

namespace croak {
namespace fastconnect {
namespace detail {

#ifdef _WIN32
inline constexpr SOCKET kInvalidSocket = INVALID_SOCKET;
inline constexpr int kSocketError = SOCKET_ERROR;
#else
inline constexpr SOCKET kInvalidSocket = -1;
inline constexpr int kSocketError = -1;
#endif

inline std::string sslErrorString() {
  char buf[256] = {};
  ERR_error_string_n(ERR_get_error(), buf, sizeof(buf));
  return buf;
}

inline bool socketInit() {
#ifdef _WIN32
  static bool ok = [] {
    WSADATA wsa;
    return WSAStartup(MAKEWORD(2, 2), &wsa) == 0;
  }();
  return ok;
#else
  return true;
#endif
}

inline void socketClose(SOCKET s) {
#ifdef _WIN32
  closesocket(s);
#else
  close(s);
#endif
}

struct SocketTransport final : ByteTransport {
  explicit SocketTransport(SOCKET s) : sock(s) {}
  bool send(View data) override {
    size_t off = 0;
    while (off < data.size) {
      const int n = ::send(sock, reinterpret_cast<const char*>(data.data + off),
                           static_cast<int>(data.size - off), 0);
      if (n <= 0) return false;
      off += static_cast<size_t>(n);
    }
    return true;
  }
  int recv(uint8_t* dst, size_t max) override {
    const int n = ::recv(sock, reinterpret_cast<char*>(dst), static_cast<int>(max), 0);
    if (n >= 0) return n;
#ifdef _WIN32
    return WSAGetLastError() == WSAEWOULDBLOCK ? -2 : -1;
#else
    return (errno == EAGAIN || errno == EWOULDBLOCK) ? -2 : -1;
#endif
  }
  SOCKET sock;
};

inline bool setNonBlocking(SOCKET s) {
#ifdef _WIN32
  u_long mode = 1;
  return ioctlsocket(s, FIONBIO, &mode) == 0;
#else
  const int flags = fcntl(s, F_GETFL, 0);
  return flags >= 0 && fcntl(s, F_SETFL, flags | O_NONBLOCK) == 0;
#endif
}

inline bool waitReadable(SOCKET s, int timeoutMs = 5000) {
  fd_set fds;
  FD_ZERO(&fds);
  FD_SET(s, &fds);
  timeval tv{timeoutMs / 1000, (timeoutMs % 1000) * 1000};
#ifdef _WIN32
  return ::select(0, &fds, nullptr, nullptr, &tv) > 0;
#else
  return ::select(static_cast<int>(s) + 1, &fds, nullptr, nullptr, &tv) > 0;
#endif
}

inline int alpnSelectCb(SSL*, const unsigned char** out, unsigned char* outlen,
                        const unsigned char* in, unsigned int inlen, void*) {
  for (const char* proto : {"h2", "http/1.1"}) {
    const size_t n = std::strlen(proto);
    for (unsigned i = 0; i < inlen;) {
      const unsigned len = in[i];
      if (len == 0 || i + 1 + len > inlen) break;
      if (len == n && std::memcmp(in + i + 1, proto, n) == 0) {
        *out = in + i + 1;
        *outlen = static_cast<unsigned char>(len);
        return SSL_TLSEXT_ERR_OK;
      }
      i += 1 + len;
    }
  }
  return SSL_TLSEXT_ERR_NOACK;
}

inline std::string makeLoopbackCert(EVP_PKEY** outKey, X509** outCert) {
  EC_KEY* ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
  if (!ec) return {};
  EVP_PKEY* key = EVP_PKEY_new();
  if (!key || EC_KEY_generate_key(ec) != 1 || EVP_PKEY_set1_EC_KEY(key, ec) != 1) {
    EC_KEY_free(ec);
    EVP_PKEY_free(key);
    return {};
  }
  EC_KEY_free(ec);

  X509* cert = X509_new();
  if (!cert) { EVP_PKEY_free(key); return {}; }
  X509_set_version(cert, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
  X509_gmtime_adj(X509_get_notBefore(cert), -3600);
  X509_gmtime_adj(X509_get_notAfter(cert), 86400);
  X509_set_pubkey(cert, key);
  X509_NAME* name = X509_get_subject_name(cert);
  X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                             reinterpret_cast<const unsigned char*>("localhost"), -1, -1, 0);
  X509_set_issuer_name(cert, name);

  X509V3_CTX v3;
  X509V3_set_ctx_nodb(&v3);
  X509V3_set_ctx(&v3, cert, cert, nullptr, nullptr, 0);
  struct Ext {
    int nid;
    const char* value;
  };
  const Ext exts[] = {
      {NID_basic_constraints, "critical,CA:TRUE"},
      {NID_key_usage, "critical,digitalSignature,keyCertSign"},
      {NID_subject_alt_name, "DNS:localhost,IP:127.0.0.1"},
  };
  for (const auto& e : exts) {
    X509_EXTENSION* ext = X509V3_EXT_nconf_nid(nullptr, &v3, e.nid, e.value);
    if (!ext || X509_add_ext(cert, ext, -1) != 1) {
      if (ext) X509_EXTENSION_free(ext);
      X509_free(cert);
      EVP_PKEY_free(key);
      return {};
    }
    X509_EXTENSION_free(ext);
  }
  if (X509_sign(cert, key, EVP_sha256()) <= 0) {
    X509_free(cert);
    EVP_PKEY_free(key);
    return {};
  }
  BIO* mem = BIO_new(BIO_s_mem());
  PEM_write_bio_X509(mem, cert);
  char* data = nullptr;
  const long len = BIO_get_mem_data(mem, &data);
  std::string pem(data, len > 0 ? static_cast<size_t>(len) : 0);
  BIO_free(mem);
  *outKey = key;
  *outCert = cert;
  return pem;
}

struct LoopbackServer {
  SessionTicketStore* store = nullptr;
  CallbackBinding binding;
  SSL_CTX* ctx = nullptr;
  X509* cert = nullptr;
  SOCKET listenSock = kInvalidSocket;
  uint16_t port = 0;
  bool enableEarlyData = true;
  std::atomic<int> connections{0};
  std::atomic<int> resumedConnections{0};
  std::atomic<int> earlyDataConnections{0};
  std::atomic<int> earlyDataPolicyViolations{0};
  std::mutex mu;
  std::vector<std::string> requestLog;
  std::string lastError;
  std::thread thread;

  bool start(EVP_PKEY* key, X509* serverCert, uint16_t bindPort = 0) {
    if (!socketInit()) return false;
    cert = serverCert;
    ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return false;
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_num_tickets(ctx, 1);
    SSL_CTX_set_alpn_select_cb(ctx, &alpnSelectCb, nullptr);
    if (enableEarlyData) SSL_CTX_set_early_data_enabled(ctx, 1);
    if (store) store->installServerCallbacks(ctx, binding);
    if (SSL_CTX_use_certificate(ctx, cert) != 1 ||
        SSL_CTX_use_PrivateKey(ctx, key) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
      return false;
    }

    listenSock = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listenSock == kInvalidSocket) return false;
    int one = 1;
    setsockopt(listenSock, SOL_SOCKET, SO_REUSEADDR,
               reinterpret_cast<const char*>(&one), sizeof(one));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(bindPort);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::bind(listenSock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == kSocketError ||
        ::listen(listenSock, 8) == kSocketError) {
      socketClose(listenSock);
      listenSock = kInvalidSocket;
      return false;
    }
    socklen_t len = sizeof(addr);
    if (::getsockname(listenSock, reinterpret_cast<sockaddr*>(&addr), &len) != 0) return false;
    port = ntohs(addr.sin_port);
    thread = std::thread([this] { serveLoop(); });
    return true;
  }

  void stop() {
    if (listenSock != kInvalidSocket) {
      socketClose(listenSock);
      listenSock = kInvalidSocket;
    }
    if (thread.joinable()) thread.join();
    if (ctx) { SSL_CTX_free(ctx); ctx = nullptr; }

  }

 private:
  void serveLoop() {
    while (listenSock != kInvalidSocket) {
      SOCKET client = ::accept(listenSock, nullptr, nullptr);
      if (client == kInvalidSocket) break;
      serveOne(client);
      socketClose(client);
    }
  }

  bool serveOne(SOCKET sock) {
    setNonBlocking(sock);
    SocketTransport transport(sock);
    BioState st{&transport, nullptr, true};
    BIO* bio = makeTransportBio(&st);
    SSL* ssl = SSL_new(ctx);
    if (!bio || !ssl) {
      if (bio) BIO_free(bio);
      if (ssl) SSL_free(ssl);
      return false;
    }
    SSL_set_bio(ssl, bio, bio);
    if (store) SSL_set_app_data(ssl, &binding);

    auto pump = [&](const std::function<int()>& op, int& ret, bool waitOnWant) {
      for (int i = 0; i < 64; ++i) {
        ERR_clear_error();
        ret = op();
        if (ret > 0) return true;
        const int e = SSL_get_error(ssl, ret);
        if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) {
          if (!waitOnWant) return true;
          if (!waitReadable(sock, 5000)) return false;
          continue;
        }
        return true;
      }
      return false;
    };

    int ret = -1;
    if (!pump([&] { return SSL_accept(ssl); }, ret, true) || ret != 1) {
      std::lock_guard<std::mutex> lk(mu);
      lastError = "server SSL_accept: " + sslErrorString();
      SSL_free(ssl);
      return false;
    }
    ++connections;
    if (SSL_session_reused(ssl) == 1) ++resumedConnections;
    const bool early = SSL_early_data_accepted(ssl) == 1;
    if (early) ++earlyDataConnections;

    std::string request;
    char buf[4096];
    int n = -1;
    for (int i = 0; i < 64; ++i) {
      if (!pump([&] { return SSL_read(ssl, buf, sizeof(buf)); }, n, true) || n <= 0) break;
      request.append(buf, static_cast<size_t>(n));
      if (request.find("\r\n\r\n") != std::string::npos) break;
    }
    if (early) {
      const size_t sp = request.find(' ');
      const std::string method = sp == std::string::npos ? "" : request.substr(0, sp);
      if (method != "GET" && method != "HEAD") ++earlyDataPolicyViolations;
    }

    for (int i = 0; i < 16 && SSL_in_init(ssl); ++i) {
      ERR_clear_error();
      n = SSL_read(ssl, buf, sizeof(buf));
      if (n > 0) {
        request.append(buf, static_cast<size_t>(n));
        continue;
      }
      const int e = SSL_get_error(ssl, n);
      if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) {
        if (!SSL_in_init(ssl)) break;
        if (!waitReadable(sock, 5000)) break;
        continue;
      }
      break;
    }
    if (SSL_in_init(ssl)) pump([&] { return SSL_do_handshake(ssl); }, ret, true);

    const std::string body = "FASTCONNECT-OK";
    const std::string response = "HTTP/1.1 200 OK\r\nContent-Length: " +
                                 std::to_string(body.size()) +
                                 "\r\nConnection: close\r\n\r\n" + body;
    int wrote = -1;
    pump([&] { return SSL_write(ssl, response.data(), static_cast<int>(response.size())); },
         wrote, true);
    int shut = -1;
    pump([&] { return SSL_shutdown(ssl); }, shut, false);
    {
      std::lock_guard<std::mutex> lk(mu);
      std::string first = request.substr(0, request.find("\r\n"));
      if (first.empty()) first = "<empty>";
      requestLog.push_back("early=" + std::to_string(early) +
                           " resumed=" + std::to_string(SSL_session_reused(ssl)) +
                           " in_init=" + std::to_string(SSL_in_init(ssl)) +
                           " wrote=" + std::to_string(wrote) +
                           " shutdown=" + std::to_string(shut) +
                           " req='" + first + "'");
    }
    SSL_free(ssl);
    return true;
  }
};

}
}
}
