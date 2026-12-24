#include "croak/engine.h"
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <atomic>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

using namespace croak;

namespace {

int checks = 0;
#define CHECK(x) do { ++checks; if (!(x)) { std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); std::abort(); } } while (0)

void testHttp() {
  HttpRequest req{"GET", "https", "example.com", "/hello?a=1", {{"x-test", "1"}, {"host", "spoof"}}};
  const Bytes wire = serializeRequest(req);
  const std::string s(reinterpret_cast<const char*>(wire.data()), wire.size());
  CHECK(s.find("GET /hello?a=1 HTTP/1.1\r\n") == 0);
  CHECK(s.find("Host: example.com\r\n") != std::string::npos);
  CHECK(s.find("host: spoof") == std::string::npos);
  CHECK(s.find("x-test: 1\r\n") != std::string::npos);

  HttpResponseParser p;
  HttpResponse r;
  const char* head = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-A: b\r\n\r\nhello";
  CHECK(p.feed(View(reinterpret_cast<const uint8_t*>(head), 16), r) == HttpStatus::NeedMore);
  CHECK(p.feed(View(reinterpret_cast<const uint8_t*>(head) + 16, std::strlen(head) - 16), r) == HttpStatus::Ok);
  CHECK(r.status == 200 && r.statusText == "OK");
  CHECK(r.body.size() == 5 && std::memcmp(r.body.data(), "hello", 5) == 0);
  CHECK(r.headers.size() == 2 && r.headers[1].first == "X-A" && r.headers[1].second == "b");

  HttpResponseParser p2;
  HttpResponse r2;
  const char* chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
  CHECK(p2.feed(View(reinterpret_cast<const uint8_t*>(chunked), 3), r2) == HttpStatus::NeedMore);
  CHECK(p2.feed(View(reinterpret_cast<const uint8_t*>(chunked) + 3, std::strlen(chunked) - 3), r2) == HttpStatus::Ok);
  CHECK(std::string(r2.body.begin(), r2.body.end()) == "hello world");

  HttpResponseParser tp;
  HttpResponse tr;
  const char* trailers = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                         "5\r\nhello\r\n0\r\nX-Checksum: sha256=abc\r\nX-Trailer:  42  \r\n\r\n";
  CHECK(tp.feed(View(reinterpret_cast<const uint8_t*>(trailers), 84), tr) == HttpStatus::NeedMore);
  CHECK(!tp.done() && tr.headers.size() == 2 && tr.headers[1].first == "X-Checksum" &&
        tr.headers[1].second == "sha256=abc");
  CHECK(tp.feed(View(reinterpret_cast<const uint8_t*>(trailers) + 84, std::strlen(trailers) - 84), tr) == HttpStatus::Ok);
  CHECK(tp.done() && std::string(tr.body.begin(), tr.body.end()) == "hello");
  CHECK(tr.headers.size() == 3 && tr.headers[2].first == "X-Trailer" &&
        tr.headers[2].second == "42");

  HttpResponseParser tp2;
  HttpResponse tr2;
  const char* trailers2 = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                          "5\r\nhello\r\n0\r\nX-Checksum: deadbeef\r\n\r\n";
  CHECK(tp2.feed(View(reinterpret_cast<const uint8_t*>(trailers2), std::strlen(trailers2)), tr2) == HttpStatus::Ok);
  CHECK(tp2.done() && tr2.headers.size() == 2 && tr2.headers[1].first == "X-Checksum" &&
        tr2.headers[1].second == "deadbeef" && std::string(tr2.body.begin(), tr2.body.end()) == "hello");

  HttpResponseParser bp;
  HttpResponse br;
  const char* badTrailer = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                           "0\r\nnot-a-field-line\r\n\r\n";
  CHECK(bp.feed(View(reinterpret_cast<const uint8_t*>(badTrailer), std::strlen(badTrailer)), br) == HttpStatus::Error);
}

void testQuicAndH3() {
  const uint64_t vals[] = {0, 63, 64, 16383, 16384, 1073741823, 1073741824,
                           (uint64_t{1} << 30) - 1, (uint64_t{1} << 62) - 1};
  for (uint64_t v : vals) {
    const Bytes b = writeVarint(v);
    uint64_t out = 0; size_t used = 0;
    CHECK(readVarint(View(b), out, used));
    CHECK(out == v && used == b.size());
  }
  CHECK(writeVarint(UINT64_MAX).empty());
  const uint8_t payload[] = {1, 2, 3, 4, 5};
  const Bytes sf = encodeStreamFrame(4, 0, View(payload, sizeof(payload)), true);
  QuicStreamFrame dec;
  CHECK(decodeStreamFrame(View(sf), dec));
  CHECK(dec.streamId == 4 && dec.fin && dec.data.size == 5);

  const Bytes h3 = encodeH3Frame(H3Frame::Data, View(payload, sizeof(payload)));
  H3Frame type; View p; size_t used = 0;
  CHECK(decodeH3Frame(View(h3), type, p, used));
  CHECK(type == H3Frame::Data && p.size == 5 && used == h3.size());

  std::vector<H3Header> hdrs = {
      {":method", "GET"}, {":scheme", "https"},
      {":authority", "example.com"}, {":path", "/index.html"},
      {"x-croak", "yes"},
  };
  const Bytes block = encodeQpackHeaders(hdrs);
  std::vector<H3Header> got;
  CHECK(decodeQpackHeaders(View(block), got));
  CHECK(got.size() == hdrs.size());
  for (size_t i = 0; i < hdrs.size(); ++i) {
    CHECK(got[i].name == hdrs[i].name && got[i].value == hdrs[i].value);
  }

  const std::vector<H3Header> staticHi = {
      {":path", "/"}, {"content-length", "0"}, {"authorization", ""},
      {"x-frame-options", "sameorigin"},
  };
  std::vector<H3Header> gotHi;
  CHECK(decodeQpackHeaders(View(encodeQpackHeaders(staticHi)), gotHi));
  CHECK(gotHi.size() == staticHi.size());
  for (size_t i = 0; i < staticHi.size(); ++i) {
    CHECK(gotHi[i].name == staticHi[i].name && gotHi[i].value == staticHi[i].value);
  }

  StreamMux mux(256 * 1024);
  const uint64_t id = mux.open();
  CHECK(mux.availableCredit(id) == 256 * 1024);
  CHECK(mux.takeCredit(id, 100000) == 100000);
  CHECK(mux.availableCredit(id) == 256 * 1024 - 100000);
  mux.grantCredit(id, 65536);
  CHECK(mux.availableCredit(id) == 256 * 1024 - 100000 + 65536);
  CHECK(mux.pushInbound(id, View(payload, sizeof(payload))));
  Bytes popped;
  CHECK(mux.popInbound(id, popped));
  CHECK(popped.size() == sizeof(payload));
  CHECK(mux.close(id) && !mux.has(id));
}

EVP_PKEY* makeKey() {
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
  if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048) <= 0) return nullptr;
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
  const bool ok = X509_sign(cert, key, EVP_sha256()) > 0;
  if (!ok) { X509_free(cert); return nullptr; }
  return cert;
}

int alpnSelect(SSL*, const unsigned char** out, unsigned char* outlen,
               const unsigned char* in, unsigned inlen, void*) {
  for (unsigned i = 0; i < inlen;) {
    const unsigned n = in[i];
    if (i + 1 + n <= inlen && n == 2 && std::memcmp(in + i + 1, "h2", 2) == 0) {
      *out = reinterpret_cast<const unsigned char*>("h2");
      *outlen = 2;
      return SSL_TLSEXT_ERR_OK;
    }
    i += 1 + n;
  }
  return SSL_TLSEXT_ERR_NOACK;
}

void testTlsLoopback() {
  EVP_PKEY* key = makeKey();
  CHECK(key != nullptr);
  X509* cert = makeCert(key);
  CHECK(cert != nullptr);

  SSL_CTX* sctx = SSL_CTX_new(TLS_server_method());
  CHECK(sctx != nullptr);
  CHECK(SSL_CTX_use_certificate(sctx, cert) == 1);
  CHECK(SSL_CTX_use_PrivateKey(sctx, key) == 1);
  SSL_CTX_set_alpn_select_cb(sctx, alpnSelect, nullptr);

#ifdef _WIN32
  SOCKET srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  CHECK(srv != INVALID_SOCKET);
#else
  int srv = socket(AF_INET, SOCK_STREAM, 0);
  CHECK(srv >= 0);
#endif
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  CHECK(::bind(srv, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
  socklen_t alen = sizeof(addr);
  CHECK(getsockname(srv, reinterpret_cast<sockaddr*>(&addr), &alen) == 0);
  CHECK(::listen(srv, 1) == 0);
  const uint16_t port = ntohs(addr.sin_port);

  std::atomic<bool> ok{false};
  std::thread server([&] {
    sockaddr_in ca{}; socklen_t clen = sizeof(ca);
#ifdef _WIN32
    SOCKET c = accept(srv, reinterpret_cast<sockaddr*>(&ca), reinterpret_cast<int*>(&clen));
    if (c == INVALID_SOCKET) return;
#else
    int c = accept(srv, reinterpret_cast<sockaddr*>(&ca), &clen);
    if (c < 0) return;
#endif
    SSL* ssl = SSL_new(sctx);
    if (SSL_set_fd(ssl, static_cast<int>(c)) == 1 && SSL_accept(ssl) == 1) {
      char buf[4096];
      const int n = SSL_read(ssl, buf, sizeof(buf));
      if (n > 0) {
        const char* resp = "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\ncroak-tls";
        SSL_write(ssl, resp, static_cast<int>(std::strlen(resp)));
        ok = true;
      }
    }
    SSL_free(ssl);
#ifdef _WIN32
    closesocket(c);
#else
    close(c);
#endif
  });

  TcpTransport tcp;
  std::string err;
  CHECK(tcp.connect("127.0.0.1", port, err));
  CroakEngine engine(tcp);
  TlsOptions opts;
  opts.host = "localhost";
  opts.alpn = "h2,http/1.1";
  opts.verify = false;
  const bool tlsOk = engine.connectTls(opts, err);
  if (!tlsOk) std::fprintf(stderr, "TLS error: %s\n", err.c_str());
  CHECK(tlsOk);
  CHECK(engine.alpn() == "h2");

  HttpRequest req{"GET", "https", "localhost", "/", {}};
  const EngineResult r = engine.request(req);
  CHECK(r.ok());
  CHECK(r.status == 200);
  CHECK(std::string(r.body.begin(), r.body.end()) == "croak-tls");
  server.join();
  CHECK(ok.load());

  SSL_CTX_free(sctx);
  X509_free(cert);
  EVP_PKEY_free(key);
#ifdef _WIN32
  closesocket(srv);
#else
  close(srv);
#endif
}

}

int main() {
  testHttp();
  testQuicAndH3();
  testTlsLoopback();
  std::printf("croak_test: %d checks passed\n", checks);
  return 0;
}
