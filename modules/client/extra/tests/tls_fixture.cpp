#include "tests/tls_fixture.h"
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <cstring>

#ifdef _WIN32
#include <ws2tcpip.h>
void closeSock(sock_t s) { closesocket(s); }
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
void closeSock(sock_t s) { close(s); }
#endif

namespace croak {
namespace client {
namespace ext {
namespace test_fixture {

int TlsTestServer::alpnSelect(SSL*, const unsigned char** out, unsigned char* outlen,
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

bool TlsTestServer::start() {
#ifdef _WIN32
  WSADATA d;
  WSAStartup(MAKEWORD(2, 2), &d);
#endif
  EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
  if (!pctx || EVP_PKEY_keygen_init(pctx) <= 0 ||
      EVP_PKEY_CTX_set_rsa_keygen_bits(pctx, 2048) <= 0 || EVP_PKEY_keygen(pctx, &key) <= 0)
    return false;
  EVP_PKEY_CTX_free(pctx);
  cert = X509_new();
  X509_set_version(cert, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
  X509_gmtime_adj(X509_get_notBefore(cert), -60);
  X509_gmtime_adj(X509_get_notAfter(cert), 3600);
  X509_set_pubkey(cert, key);
  X509_NAME* name = X509_get_subject_name(cert);
  X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                             reinterpret_cast<const unsigned char*>("localhost"), -1, -1, 0);
  X509_set_issuer_name(cert, name);
  X509V3_CTX v3;
  X509V3_set_ctx_nodb(&v3);
  X509V3_set_ctx(&v3, cert, cert, nullptr, nullptr, 0);
  X509_EXTENSION* san = X509V3_EXT_nconf_nid(nullptr, &v3, NID_subject_alt_name,
                                             "DNS:localhost,IP:127.0.0.1");
  if (!san) return false;
  X509_add_ext(cert, san, -1);
  X509_EXTENSION_free(san);
  if (X509_sign(cert, key, EVP_sha256()) <= 0) return false;
  BIO* bio = BIO_new(BIO_s_mem());
  PEM_write_bio_X509(bio, cert);
  char* pem = nullptr;
  const long len = BIO_get_mem_data(bio, &pem);
  certPem.assign(pem, static_cast<size_t>(len));
  BIO_free(bio);
  pin = spkiPinSha256(cert);

  serverCtx = SSL_CTX_new(TLS_server_method());
  if (!serverCtx || SSL_CTX_use_certificate(serverCtx, cert) != 1 ||
      SSL_CTX_use_PrivateKey(serverCtx, key) != 1) return false;
  SSL_CTX_set_alpn_select_cb(serverCtx, alpnSelect, nullptr);
  SSL_CTX_set_num_tickets(serverCtx, 1);

  listenFd = static_cast<sock_t>(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
  if (listenFd == kBadSock) return false;
  int one = 1;
  setsockopt(listenFd, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&one), sizeof(one));
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  if (::bind(listenFd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) return false;
  socklen_t alen = sizeof(addr);
  if (getsockname(listenFd, reinterpret_cast<sockaddr*>(&addr), &alen) != 0) return false;
  port = ntohs(addr.sin_port);
  if (::listen(listenFd, 16) != 0) return false;
  worker = std::thread([this] { serve(); });
  return true;
}

void TlsTestServer::serve() {
  static const char* kResp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK";
  for (int i = 0; i < 8 && !stop.load(); ++i) {
    sock_t c = accept(listenFd, nullptr, nullptr);
    if (c == kBadSock) break;
    SSL* ssl = SSL_new(serverCtx);
    if (!ssl || SSL_set_fd(ssl, static_cast<int>(c)) != 1 || SSL_accept(ssl) != 1) {
      if (ssl) SSL_free(ssl);
      closeSock(c);
      continue;
    }
    char req[1024];
    const int got = SSL_read(ssl, req, sizeof(req));
    if (got > 0) SSL_write(ssl, kResp, static_cast<int>(std::strlen(kResp)));
    SSL_shutdown(ssl);
    SSL_free(ssl);
    closeSock(c);
  }
}

TlsTestServer::~TlsTestServer() {
  stop.store(true);
  if (listenFd != kBadSock) { closeSock(listenFd); listenFd = kBadSock; }
  if (worker.joinable()) worker.join();
  if (serverCtx) SSL_CTX_free(serverCtx);
  if (cert) X509_free(cert);
  if (key) EVP_PKEY_free(key);
}

bool exchange(TlsExtSession& s, const std::string& req, std::string& resp) {
  const Bytes out(req.begin(), req.end());
  if (!s.write(out)) return false;
  uint8_t buf[512];
  const int n = s.read(buf, sizeof(buf));
  if (n <= 0) return false;
  resp.assign(reinterpret_cast<const char*>(buf), static_cast<size_t>(n));
  return resp.find("200 OK") != std::string::npos;
}

}
}
}
}
