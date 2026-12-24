
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include "pqtls.h"
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

using namespace croak;
using namespace croak::pqtls;

namespace {

int checks = 0;
#define CHECK(x) do { ++checks; if (!(x)) { std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); std::abort(); } } while (0)

std::string sslError() {
  char buf[256] = {};
  ERR_error_string_n(ERR_get_error(), buf, sizeof(buf));
  return buf;
}

std::string hexBytes(View v) {
  static const char* kHex = "0123456789abcdef";
  std::string s;
  for (size_t i = 0; i < v.size; ++i) {
    if (i) s += ' ';
    s += kHex[v[i] >> 4];
    s += kHex[v[i] & 0x0f];
  }
  return s;
}

std::string groupsToString(const std::vector<uint16_t>& g) {
  std::string s;
  char buf[16];
  for (uint16_t id : g) {
    if (!s.empty()) s += ' ';
    std::snprintf(buf, sizeof(buf), "0x%04x", id);
    s += buf;
  }
  return s;
}

void setTimeouts(SOCKET fd) {
  DWORD ms = 10000;
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&ms), sizeof(ms));
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&ms), sizeof(ms));
}

struct BioState {
  SOCKET fd = INVALID_SOCKET;
  Bytes* captured = nullptr;
  Bytes partial;
};

int bioWrite(BIO* bio, const char* data, int len) {
  auto* st = static_cast<BioState*>(BIO_get_data(bio));
  if (!st || len <= 0) return 0;
  if (st->captured && st->captured->empty()) {
    st->partial.insert(st->partial.end(),
                       reinterpret_cast<const uint8_t*>(data),
                       reinterpret_cast<const uint8_t*>(data) + len);
    if (st->partial.size() >= 5) {
      const size_t recLen = 5 + (size_t(st->partial[3]) << 8) + st->partial[4];
      if (st->partial.size() >= recLen) {
        st->captured->assign(st->partial.begin(), st->partial.begin() + recLen);
      }
    }
  }
  int sent = 0;
  while (sent < len) {
    const int n = ::send(st->fd, data + sent, len - sent, 0);
    if (n <= 0) return -1;
    sent += n;
  }
  return len;
}

int bioRead(BIO* bio, char* data, int len) {
  auto* st = static_cast<BioState*>(BIO_get_data(bio));
  if (!st || len <= 0) return 0;
  BIO_clear_retry_flags(bio);
  const int n = ::recv(st->fd, data, len, 0);
  if (n < 0) return -1;
  if (n == 0) { BIO_set_retry_read(bio); return -1; }
  return n;
}

long bioCtrl(BIO*, int cmd, long, void*) { return cmd == BIO_CTRL_FLUSH ? 1 : 0; }
int bioCreate(BIO*) { return 1; }
int bioDestroy(BIO*) { return 1; }

BIO_METHOD* bioMethod() {
  static BIO_METHOD* m = [] {
    BIO_METHOD* method = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "pqtls_loopback");
    BIO_meth_set_write(method, bioWrite);
    BIO_meth_set_read(method, bioRead);
    BIO_meth_set_ctrl(method, bioCtrl);
    BIO_meth_set_create(method, bioCreate);
    BIO_meth_set_destroy(method, bioDestroy);
    return method;
  }();
  return m;
}

BIO* makeBio(SOCKET fd, Bytes* captured) {
  BIO* bio = BIO_new(bioMethod());
  auto* st = new BioState{fd, captured, {}};
  BIO_set_data(bio, st);
  BIO_set_init(bio, 1);
  return bio;
}

void freeBioState(BIO* bio) {
  delete static_cast<BioState*>(BIO_get_data(bio));
  BIO_set_data(bio, nullptr);
}

void makeSelfSignedCert(EVP_PKEY** outKey, X509** outCert) {
  EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
  CHECK(pctx && EVP_PKEY_keygen_init(pctx) == 1);
  CHECK(EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1) == 1);
  EVP_PKEY* key = nullptr;
  CHECK(EVP_PKEY_keygen(pctx, &key) == 1);
  EVP_PKEY_CTX_free(pctx);

  X509* cert = X509_new();
  CHECK(cert != nullptr);
  CHECK(X509_set_version(cert, 2) == 1);
  CHECK(ASN1_INTEGER_set_int64(X509_get_serialNumber(cert), 1) == 1);
  CHECK(X509_gmtime_adj(X509_getm_notBefore(cert), -60) != nullptr);
  CHECK(X509_gmtime_adj(X509_getm_notAfter(cert), 3600) != nullptr);
  X509_NAME* name = X509_get_subject_name(cert);
  CHECK(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                   reinterpret_cast<const unsigned char*>("localhost"),
                                   -1, -1, 0) == 1);
  CHECK(X509_set_issuer_name(cert, name) == 1);
  CHECK(X509_set_pubkey(cert, key) == 1);

  static const uint8_t kSanDer[] = {0x30, 0x0b, 0x82, 0x09, 'l', 'o', 'c',
                                    'a', 'l', 'h', 'o', 's', 't'};
  ASN1_OCTET_STRING* sanData = ASN1_OCTET_STRING_new();
  CHECK(sanData && ASN1_OCTET_STRING_set(sanData, kSanDer, sizeof(kSanDer)) == 1);
  X509_EXTENSION* san = X509_EXTENSION_create_by_NID(nullptr, NID_subject_alt_name,
                                                     0, sanData);
  ASN1_OCTET_STRING_free(sanData);
  CHECK(san && X509_add_ext(cert, san, -1) == 1);
  X509_EXTENSION_free(san);
  CHECK(X509_sign(cert, key, EVP_sha256()) > 0);
  *outKey = key;
  *outCert = cert;
}

const unsigned char kClientAlpn[] = {2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
const unsigned char kServerAlpn[] = {2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'};

int alpnSelect(SSL*, const unsigned char** out, unsigned char* outlen,
               const unsigned char* in, unsigned int inlen, void*) {
  uint8_t* chosen = nullptr;
  uint8_t chosenLen = 0;
  if (SSL_select_next_proto(&chosen, &chosenLen, in, inlen, kServerAlpn,
                            sizeof(kServerAlpn)) != OPENSSL_NPN_NEGOTIATED) {
    return SSL_TLSEXT_ERR_NOACK;
  }
  *out = chosen;
  *outlen = chosenLen;
  return SSL_TLSEXT_ERR_OK;
}

struct HandshakeResult {
  bool ok = false;
  std::string error;
  Bytes clientHello;
  std::vector<uint16_t> wireGroups;
  std::vector<uint16_t> wireKeyShares;
  std::vector<size_t> wireKeyShareSizes;
  std::vector<uint16_t> sslGroups;
  uint16_t negotiatedGroup = 0;
  std::string alpn;
  std::string version;
};

struct Certs {
  EVP_PKEY* key = nullptr;
  X509* cert = nullptr;
  ~Certs() { X509_free(cert); EVP_PKEY_free(key); }
};

HandshakeResult runHandshake(PqPolicy clientPolicy, PqPolicy serverPolicy, const Certs& certs) {
  HandshakeResult res;
  SOCKET listener = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  CHECK(listener != INVALID_SOCKET);
  setTimeouts(listener);
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  CHECK(::bind(listener, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
  int addrLen = sizeof(addr);
  CHECK(::getsockname(listener, reinterpret_cast<sockaddr*>(&addr), &addrLen) == 0);
  CHECK(::listen(listener, 1) == 0);

  SSL_CTX* sctx = SSL_CTX_new(TLS_server_method());
  SSL_CTX* cctx = SSL_CTX_new(TLS_client_method());
  CHECK(sctx && cctx);
  SSL_CTX_set_min_proto_version(sctx, TLS1_3_VERSION);
  SSL_CTX_set_max_proto_version(sctx, TLS1_3_VERSION);
  SSL_CTX_set_min_proto_version(cctx, TLS1_3_VERSION);
  SSL_CTX_set_max_proto_version(cctx, TLS1_3_VERSION);
  CHECK(SSL_CTX_use_certificate(sctx, certs.cert) == 1);
  CHECK(SSL_CTX_use_PrivateKey(sctx, certs.key) == 1);
  SSL_CTX_set_alpn_select_cb(sctx, alpnSelect, nullptr);
  CHECK(X509_STORE_add_cert(SSL_CTX_get_cert_store(cctx), certs.cert) == 1);
  SSL_CTX_set_verify(cctx, SSL_VERIFY_PEER, nullptr);
  CHECK(configurePqGroups(cctx, clientPolicy));
  CHECK(configurePqGroups(sctx, serverPolicy));

  struct ServerOut { bool ok = false; std::string error; uint16_t group = 0; std::string alpn; };
  ServerOut sout;
  std::thread server([&] {
    SOCKET accepted = ::accept(listener, nullptr, nullptr);
    if (accepted == INVALID_SOCKET) { sout.error = "accept failed"; return; }
    setTimeouts(accepted);
    BIO* bio = makeBio(accepted, nullptr);
    SSL* ssl = SSL_new(sctx);
    SSL_set_bio(ssl, bio, bio);
    ERR_clear_error();
    if (SSL_accept(ssl) == 1) {
      sout.ok = true;
      sout.group = SSL_get_group_id(ssl);
      const unsigned char* sel = nullptr;
      unsigned selLen = 0;
      SSL_get0_alpn_selected(ssl, &sel, &selLen);
      sout.alpn.assign(reinterpret_cast<const char*>(sel), selLen);
    } else {
      sout.error = sslError();
    }
    SSL_free(ssl);
    freeBioState(bio);
    ::closesocket(accepted);
  });

  SOCKET client = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  CHECK(client != INVALID_SOCKET);
  setTimeouts(client);
  CHECK(::connect(client, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
  SSL* cssl = SSL_new(cctx);
  BIO* cbio = makeBio(client, &res.clientHello);
  SSL_set_bio(cssl, cbio, cbio);
  CHECK(SSL_set_tlsext_host_name(cssl, "localhost") == 1);
  CHECK(SSL_set1_host(cssl, "localhost") == 1);
  CHECK(SSL_set_alpn_protos(cssl, kClientAlpn, sizeof(kClientAlpn)) == 0);
  res.sslGroups = clientHelloGroups(cssl);
  ERR_clear_error();
  if (SSL_connect(cssl) == 1) {
    res.ok = true;
    res.version = SSL_get_version(cssl);
    res.negotiatedGroup = SSL_get_group_id(cssl);
    const unsigned char* sel = nullptr;
    unsigned selLen = 0;
    SSL_get0_alpn_selected(cssl, &sel, &selLen);
    res.alpn.assign(reinterpret_cast<const char*>(sel), selLen);
  } else {
    res.error = sslError();
  }
  server.join();
  CHECK(sout.ok);
  CHECK(res.negotiatedGroup == sout.group);
  CHECK(res.alpn == sout.alpn);

  SSL_free(cssl);
  freeBioState(cbio);
  ::closesocket(client);
  ::closesocket(listener);
  SSL_CTX_free(cctx);
  SSL_CTX_free(sctx);

  if (!res.clientHello.empty()) {
    const bool parsed = parseClientHello(View(res.clientHello), res.wireGroups,
                                         res.wireKeyShares, &res.wireKeyShareSizes);
    if (!parsed) {
      std::fprintf(stderr, "FAIL: could not parse captured ClientHello (%zu bytes): %s\n",
                   res.clientHello.size(),
                   hexBytes(View(res.clientHello).sub(0, 128)).c_str());
      std::abort();
    }
  }
  return res;
}

void printResult(const char* label, const HandshakeResult& r) {
  std::printf("[%s] ok=%d tls=%s negotiated_group=0x%04x alpn=%s\n",
              label, r.ok ? 1 : 0, r.version.c_str(), r.negotiatedGroup,
              r.alpn.c_str());
  std::printf("  ClientHello record (%zu bytes), first 128B: %s\n", r.clientHello.size(),
              hexBytes(View(r.clientHello).sub(0, 128)).c_str());
  std::printf("  wire supported_groups: %s\n", groupsToString(r.wireGroups).c_str());
  std::printf("  wire key_share groups: %s (pub sizes:", groupsToString(r.wireKeyShares).c_str());
  for (size_t n : r.wireKeyShareSizes) std::printf(" %zu", n);
  std::printf(")\n");
  if (!r.error.empty()) std::printf("  error: %s\n", r.error.c_str());
}

bool contains(const std::vector<uint16_t>& v, uint16_t x) {
  return std::find(v.begin(), v.end(), x) != v.end();
}

bool containsSize(const std::vector<size_t>& v, size_t x) {
  return std::find(v.begin(), v.end(), x) != v.end();
}

}

int main() {
  WSADATA wsa{};
  CHECK(::WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
  Certs certs;
  makeSelfSignedCert(&certs.key, &certs.cert);

  std::printf("BoringSSL pqGroupsSupported=%d MLKEM768_group=0x%04x "
              "X25519MLKEM768_keyshare=%zuB QUIC_min_initial=%zuB\n",
              pqGroupsSupported() ? 1 : 0, kGroupX25519MLKEM768,
              kX25519MLKEM768KeyShareBytes, kQuicMinInitialDatagramBytes);
  std::printf("X-Wing policy supported=%d (HPKE KEM id 0x%04x)\n",
              policySupported(PqPolicy::HybridX25519XWing) ? 1 : 0, kXwingHpkeKemId);
  CHECK(pqGroupsSupported());
  CHECK(SSL_get_group_name(kGroupX25519MLKEM768) &&
        std::strcmp(SSL_get_group_name(kGroupX25519MLKEM768), "X25519MLKEM768") == 0);

  {
    HandshakeResult r = runHandshake(PqPolicy::HybridX25519MLKEM768,
                                     PqPolicy::HybridX25519MLKEM768, certs);
    printResult("HybridX25519MLKEM768", r);
    CHECK(r.ok);
    CHECK(r.version == "TLSv1.3");
    CHECK(r.alpn == "h2");
    CHECK(r.negotiatedGroup == kGroupX25519MLKEM768);
    CHECK(!r.clientHello.empty() && r.clientHello[0] == 0x16 && r.clientHello[5] == 0x01);
    CHECK(contains(r.wireGroups, 0x11ec));
    CHECK(contains(r.wireKeyShares, 0x11ec));
    CHECK(containsSize(r.wireKeyShareSizes, kX25519MLKEM768KeyShareBytes));
    CHECK(r.sslGroups == r.wireGroups);
    CHECK(clientHelloGroups(View(r.clientHello)) == r.wireGroups);
  }

  {
    HandshakeResult r = runHandshake(PqPolicy::ClassicOnly, PqPolicy::ClassicOnly, certs);
    printResult("ClassicOnly", r);
    CHECK(r.ok);
    CHECK(r.version == "TLSv1.3");
    CHECK(r.alpn == "h2");
    CHECK(!contains(r.wireGroups, 0x11ec));
    CHECK(!contains(r.wireKeyShares, 0x11ec));
    CHECK(r.negotiatedGroup != 0x11ec);
    CHECK(r.sslGroups == r.wireGroups);
    CHECK(contains(r.wireGroups, kGroupX25519));
  }

  {
    HandshakeResult r = runHandshake(PqPolicy::Auto, PqPolicy::Auto, certs);
    printResult("Auto", r);
    CHECK(r.ok);
    CHECK(contains(r.wireGroups, 0x11ec));
    CHECK(r.negotiatedGroup == kGroupX25519MLKEM768);
  }

  {
    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    CHECK(ctx != nullptr);
    CHECK(configurePqGroups(ctx, PqPolicy::ClassicOnly));
    SSL* initial = SSL_new(ctx);
    const auto before = clientHelloGroups(initial);
    SSL_free(initial);
    CHECK(!policySupported(PqPolicy::HybridX25519XWing));
    CHECK(groupListForPolicy(PqPolicy::HybridX25519XWing) == nullptr);
    CHECK(!configurePqGroups(ctx, PqPolicy::HybridX25519XWing));
    CHECK(!configurePqGroups(nullptr, PqPolicy::HybridX25519MLKEM768));
    SSL* probe = SSL_new(ctx);
    CHECK(clientHelloGroups(probe) == before);
    SSL_free(probe);
    SSL_CTX_free(ctx);
  }

  std::printf("PASS: %d checks\n", checks);
  ::WSACleanup();
  return 0;
}
