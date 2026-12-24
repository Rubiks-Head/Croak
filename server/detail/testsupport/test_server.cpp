#include "detail/testsupport/test_server.h"

#include "detail/testsupport/h2/h2_server.h"
#include "detail/testsupport/handler.h"
#include "detail/ws/ws.h"
#include "detail/ws/ws_client.h"
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <thread>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <errno.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace croak {
namespace relay {
namespace testsupport {
namespace {

std::string lower(std::string s) {
  for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}
std::string trim(const std::string& s) {
  size_t a = 0, b = s.size();
  while (a < b && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
  while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
  return s.substr(a, b - a);
}

struct HttpReq {
  std::string method, target;
  std::map<std::string, std::string> headers;
  Bytes body;
};

bool readHttpRequest(croak::ByteTransport& wire, Bytes& buf, HttpReq& out) {
  for (;;) {
    size_t end = SIZE_MAX;
    for (size_t i = 0; i + 3 < buf.size(); ++i) {
      if (buf[i] == '\r' && buf[i + 1] == '\n' &&
          buf[i + 2] == '\r' && buf[i + 3] == '\n') { end = i + 4; break; }
    }
    if (end != SIZE_MAX) {
      const std::string head(reinterpret_cast<const char*>(buf.data()), end);
      const size_t le = head.find("\r\n");
      if (le == std::string::npos) return false;
      const std::string first = head.substr(0, le);
      const size_t p1 = first.find(' '), p2 = first.find(' ', p1 + 1);
      if (p1 == std::string::npos || p2 == std::string::npos) return false;
      out.method = first.substr(0, p1);
      out.target = first.substr(p1 + 1, p2 - p1 - 1);
      for (size_t pos = le + 2; pos < head.size();) {
        const size_t e = head.find("\r\n", pos);
        if (e == std::string::npos || e == pos) break;
        const std::string line = head.substr(pos, e - pos);
        const size_t colon = line.find(':');
        if (colon != std::string::npos)
          out.headers[lower(trim(line.substr(0, colon)))] = trim(line.substr(colon + 1));
        pos = e + 2;
      }
      size_t len = 0;
      auto cl = out.headers.find("content-length");
      if (cl != out.headers.end()) len = static_cast<size_t>(std::strtoul(cl->second.c_str(), nullptr, 10));
      out.body.assign(buf.begin() + static_cast<ptrdiff_t>(end), buf.end());
      while (out.body.size() < len) {
        uint8_t chunk[16384];
        const int n = wire.recv(chunk, sizeof(chunk));
        if (n <= 0) return false;
        append(out.body, View(chunk, static_cast<size_t>(n)));
      }
      out.body.resize(len);
      const size_t bufferedBody = std::min(len, buf.size() - end);
      buf.erase(buf.begin(), buf.begin() + static_cast<ptrdiff_t>(end + bufferedBody));
      return true;
    }
    if (buf.size() > (1u << 20)) return false;
    uint8_t chunk[4096];
    const int n = wire.recv(chunk, sizeof(chunk));
    if (n <= 0) return false;
    append(buf, View(chunk, static_cast<size_t>(n)));
  }
}

bool sendAll(croak::ByteTransport& w, View data) { return w.send(data); }

void serveUpstreamWs(croak::ByteTransport& wire, const HttpReq& req, UpstreamStats& stats) {
  stats.wsConnections++;
  auto key = req.headers.find("sec-websocket-key");
  std::string response =
      "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n";
  if (key != req.headers.end())
    response += "Sec-WebSocket-Accept: " + wsAcceptKey(key->second) + "\r\n";
  auto proto = req.headers.find("sec-websocket-protocol");
  if (proto != req.headers.end() && proto->second.find("echo-proto") != std::string::npos) {
    response += "Sec-WebSocket-Protocol: echo-proto\r\n";
  }
  auto custom = req.headers.find("x-ws-test");
  if (custom != req.headers.end()) response += "X-WS-Echo: " + custom->second + "\r\n";
  response += "\r\n";
  if (!sendAll(wire, View(reinterpret_cast<const uint8_t*>(response.data()), response.size()))) return;
  WsFraming framing(wire, false);
  WsMessage msg;
  while (framing.readFrame(msg)) {
    if (msg.opcode == 0x8) { framing.writeFrame(0x8, View(msg.payload)); break; }
    if (msg.opcode == 0x1 || msg.opcode == 0x2) framing.writeFrame(msg.opcode, View(msg.payload));
  }
}

void serveH1(croak::ByteTransport& wire, intptr_t fd, TestHandler& ctx) {
  Bytes buffered;
  for (;;) {
    HttpReq req;
    if (!readHttpRequest(wire, buffered, req)) return;
    auto upgrade = req.headers.find("upgrade");
    if (upgrade != req.headers.end() && lower(upgrade->second).find("websocket") != std::string::npos) {
      serveUpstreamWs(wire, req, ctx.stats);
      return;
    }
    const size_t q = req.target.find('?');
    UrlSpec u{ctx.useH2 ? "https" : "http", "localhost", 80, req.target.substr(0, q),
              q == std::string::npos ? "" : req.target.substr(q + 1), "localhost"};
    croak::Headers hdrs(req.headers.begin(), req.headers.end());
    TestResponse resp = handleTestRequest(req.method, u, hdrs, req.body, ctx);
    std::string head = "HTTP/1.1 " + std::to_string(resp.status) + " " + statusText(resp.status) + "\r\n";
    for (const auto& [k, v] : resp.headers) head += k + ": " + v + "\r\n";
    head += "Content-Length: " + std::to_string(resp.body.size()) + "\r\nConnection: keep-alive\r\n\r\n";
    if (!sendAll(wire, View(reinterpret_cast<const uint8_t*>(head.data()), head.size()))) return;
    if (u.path == "/slow") {
      if (!sendAll(wire, View(resp.body).sub(0, 16384))) return;
      if (peerClosed(fd, 2000)) { ctx.stats.aborts++; return; }
      if (!sendAll(wire, View(resp.body).sub(16384))) return;
    } else if (!sendAll(wire, View(resp.body))) return;
  }
}

int alpnSelect(SSL*, const unsigned char** out, unsigned char* outlen,
               const unsigned char* in, unsigned inlen, void* arg) {
  const bool preferH2 = *static_cast<bool*>(arg);
  const std::string offered(reinterpret_cast<const char*>(in), inlen);
  bool h2 = false, h1 = false;
  for (size_t i = 0; i < offered.size();) {
    const uint8_t n = static_cast<uint8_t>(offered[i]);
    if (i + 1 + n > offered.size()) break;
    const std::string proto = offered.substr(i + 1, n);
    if (proto == "h2") h2 = true;
    if (proto == "http/1.1") h1 = true;
    i += 1 + n;
  }
  static const char kH2[] = "h2";
  static const char kH1[] = "http/1.1";
  if (preferH2 && h2) { *out = reinterpret_cast<const unsigned char*>(kH2); *outlen = 2; return SSL_TLSEXT_ERR_OK; }
  if (h1) { *out = reinterpret_cast<const unsigned char*>(kH1); *outlen = 8; return SSL_TLSEXT_ERR_OK; }
  return SSL_TLSEXT_ERR_NOACK;
}

bool makeCert(EVP_PKEY*& key, X509*& cert, std::string& pem) {
  EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
  if (!pctx || EVP_PKEY_keygen_init(pctx) != 1 ||
      EVP_PKEY_CTX_set_rsa_keygen_bits(pctx, 2048) != 1 ||
      EVP_PKEY_keygen(pctx, &key) != 1) {
    EVP_PKEY_CTX_free(pctx);
    return false;
  }
  EVP_PKEY_CTX_free(pctx);
  cert = X509_new();
  X509_set_version(cert, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
  X509_gmtime_adj(X509_getm_notBefore(cert), -3600);
  X509_gmtime_adj(X509_getm_notAfter(cert), 86400 * 365);
  X509_set_pubkey(cert, key);
  auto* subject = X509_get_subject_name(cert);
  X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC,
                             reinterpret_cast<const unsigned char*>("127.0.0.1"), -1, -1, 0);
  X509_set_issuer_name(cert, subject);

  static const uint8_t kSanDer[] = {
      0x30, 0x11, 0x82, 0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't',
      0x87, 0x04, 127, 0, 0, 1};
  ASN1_OCTET_STRING* san = ASN1_OCTET_STRING_new();
  ASN1_OCTET_STRING_set(san, kSanDer, sizeof(kSanDer));
  X509_EXTENSION* ext = X509_EXTENSION_create_by_NID(nullptr, NID_subject_alt_name, 0, san);
  if (ext) { X509_add_ext(cert, ext, -1); X509_EXTENSION_free(ext); }
  ASN1_OCTET_STRING_free(san);
  if (X509_sign(cert, key, EVP_sha256()) <= 0) return false;
  BIO* mem = BIO_new(BIO_s_mem());
  PEM_write_bio_X509(mem, cert);
  char* data = nullptr;
  const long len = BIO_get_mem_data(mem, &data);
  pem.assign(data, static_cast<size_t>(len));
  BIO_free(mem);
  return true;
}

}

bool peerClosed(intptr_t fd, int waitMs) {
  if (fd == -1) return true;
  fd_set rfds;
  FD_ZERO(&rfds);
  FD_SET(static_cast<SOCKET>(fd), &rfds);
  timeval tv{static_cast<long>(waitMs / 1000), static_cast<long>((waitMs % 1000) * 1000)};
  if (select(static_cast<int>(fd) + 1, &rfds, nullptr, nullptr, &tv) <= 0) return false;
  char probe;
  const int n = static_cast<int>(::recv(static_cast<SOCKET>(fd), &probe, 1, MSG_PEEK));
  return n <= 0;
}

UpstreamTestServer::UpstreamTestServer(bool tls, bool preferH2,
                                       const UpstreamTestServer* shareCertWith)
    : tls_(tls), preferH2_(preferH2), shareCertWith_(shareCertWith) {}

UpstreamTestServer::~UpstreamTestServer() { stop(); }

bool UpstreamTestServer::start(std::string& error) {
  if (tls_) {
    if (shareCertWith_) {
      key_ = shareCertWith_->key_; EVP_PKEY_up_ref(key_);
      cert_ = shareCertWith_->cert_; X509_up_ref(cert_);
      caPem_ = shareCertWith_->caPem_;
    } else if (!makeCert(key_, cert_, caPem_)) {
      error = "test server: cert generation failed";
      return false;
    }
    ctx_ = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set_min_proto_version(ctx_, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx_, TLS1_3_VERSION);
    if (SSL_CTX_use_certificate(ctx_, cert_) != 1 ||
        SSL_CTX_use_PrivateKey(ctx_, key_) != 1) {
      error = "test server: failed to load cert";
      return false;
    }
    SSL_CTX_set_alpn_select_cb(ctx_, alpnSelect, &preferH2_);
  }
  if (!listener_.listen("127.0.0.1", 0, port_, error)) return false;
  stopping_ = false;
  acceptThread_ = std::thread([this] { acceptLoop(); });
  return true;
}

void UpstreamTestServer::stop() {
  stopping_ = true;
  listener_.close();
  if (acceptThread_.joinable()) acceptThread_.join();
  if (ctx_) { SSL_CTX_free(ctx_); ctx_ = nullptr; }
  if (cert_) { X509_free(cert_); cert_ = nullptr; }
  if (key_) { EVP_PKEY_free(key_); key_ = nullptr; }
}

std::string UpstreamTestServer::baseUrl() const {
  return std::string(tls_ ? "https://" : "http://") + "127.0.0.1:" + std::to_string(port_);
}
std::string UpstreamTestServer::wsBaseUrl() const {
  return std::string(tls_ ? "wss://" : "ws://") + "127.0.0.1:" + std::to_string(port_);
}

void UpstreamTestServer::acceptLoop() {
  while (!stopping_) {
    const intptr_t fd = listener_.acceptOne(100);
    if (fd < 0) continue;
    stats_.tcpConnections++;
    std::thread([this, fd] { serveOne(fd); }).detach();
  }
}

void UpstreamTestServer::serveOne(intptr_t fd) {
  SocketTransport raw;
  raw.adopt(fd);
  raw.setTimeouts(10000);
  TestHandler ctx{stats_, false, "h1"};
  if (!tls_) { serveH1(raw, fd, ctx); return; }
  SSL* ssl = SSL_new(ctx_);
  if (!ssl) return;
  SSL_set_fd(ssl, static_cast<int>(fd));
  if (SSL_accept(ssl) != 1) { SSL_free(ssl); return; }
  const unsigned char* alpn = nullptr;
  unsigned alpnLen = 0;
  SSL_get0_alpn_selected(ssl, &alpn, &alpnLen);
  const std::string proto(reinterpret_cast<const char*>(alpn), alpnLen);
  SslByteTransport tlsWire(ssl);
  if (proto == "h2") {
    ctx.useH2 = true;
    ctx.via = "h2";
    h2::serveH2(tlsWire, fd, ctx);
  } else {
    serveH1(tlsWire, fd, ctx);
  }
  SSL_free(ssl);
}

}
}
}
