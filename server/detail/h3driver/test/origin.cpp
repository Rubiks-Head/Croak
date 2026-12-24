#include "detail/h3driver/test/origin.h"

#include "croak/quic.h"
#include "detail/net/common.h"
#include "detail/net/udp.h"
#include "quic_tls_driver.h"
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <algorithm>
#include <chrono>
#include <cstring>
#include <deque>
#include <set>

#ifdef X509_NAME
#undef X509_NAME
#endif

namespace croak {
namespace relay {
namespace h3driver {
namespace test {
namespace {

uint64_t nowMs() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

std::string sslError() {
  char buf[256] = {};
  ERR_error_string_n(ERR_get_error(), buf, sizeof(buf));
  return buf;
}

EVP_PKEY* makeEcKey() {
  EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
  EVP_PKEY* key = nullptr;
  if (!pctx || EVP_PKEY_keygen_init(pctx) <= 0 ||
      EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1) <= 0 ||
      EVP_PKEY_keygen(pctx, &key) != 1) {
    if (pctx) EVP_PKEY_CTX_free(pctx);
    return nullptr;
  }
  EVP_PKEY_CTX_free(pctx);
  return key;
}

bool addExt(X509* cert, X509V3_CTX* ctx, int nid, const char* value) {
  X509_EXTENSION* ext = X509V3_EXT_nconf_nid(nullptr, ctx, nid,
                                            const_cast<char*>(value));
  if (!ext) return false;
  const bool ok = X509_add_ext(cert, ext, -1) == 1;
  X509_EXTENSION_free(ext);
  return ok;
}

int selectH3(SSL*, const unsigned char** out, unsigned char* outlen,
             const unsigned char* in, unsigned inlen, void*) {
  for (unsigned i = 0; i < inlen;) {
    if (i + 3 <= inlen && in[i] == 2 && std::memcmp(in + i + 1, "h3", 2) == 0) {
      *out = in + i + 1;
      *outlen = 2;
      return SSL_TLSEXT_ERR_OK;
    }
    i += 1 + in[i];
  }
  return SSL_TLSEXT_ERR_NOACK;
}

Bytes h3Headers(const std::vector<H3Header>& fields) {
  return encodeH3Frame(H3Frame::Headers, encodeQpackHeaders(fields));
}

struct Pending {
  uint64_t streamId = 0;
  Bytes bytes;
  bool fin = false;
  uint64_t dueMs = 0;
};

bool enqueueResponse(const H3OriginRequest& req, uint64_t nowMs,
                     std::deque<Pending>& out) {
  static const char* kPattern = "0123456789abcdefghijklmnopqrstuvwxyz";
  const std::vector<H3Header> head = {
      {":status", "200"}, {"content-type", "application/octet-stream"},
  };
  Bytes headBytes = h3Headers(head);
  const auto pushChunks = [&](const Bytes& body, uint64_t dueMs, uint64_t gapMs) {
    for (size_t off = 0; off < body.size() || (off == 0 && body.empty());) {
      const size_t n = std::min<size_t>(700, body.size() - off);
      Bytes chunk;
      if (off == 0) append(chunk, View(headBytes));
      append(chunk, encodeH3Frame(H3Frame::Data, View(body).sub(off, n)));
      const bool last = off + n >= body.size();
      out.push_back(Pending{req.streamId, std::move(chunk), last, dueMs});
      off += n;
      dueMs += gapMs;
      if (body.empty()) break;
    }
  };

  if (req.path == "/slow") {
    Bytes single;
    append(single, View(headBytes));
    append(single, encodeH3Frame(H3Frame::Data, View(reinterpret_cast<const uint8_t*>("START"), 5)));
    out.push_back(Pending{req.streamId, std::move(single), true, nowMs});
    return true;
  }
  if (req.path == "/large") {
    Bytes large(400);
    for (size_t i = 0; i < large.size(); ++i)
      large[i] = static_cast<uint8_t>((i * 31 + 7) & 0xff);
    pushChunks(large, nowMs, 0);
    return true;
  }
  if (req.method == "POST") {
    pushChunks(req.body, nowMs, 0);
    return true;
  }
  const std::string text = "GET OK " + req.path;
  Bytes body(text.begin(), text.end());
  for (size_t i = 0; i < 16; ++i) body.push_back(static_cast<uint8_t>(kPattern[i]));
  pushChunks(body, nowMs, 0);
  return true;
}

bool handleInbound(quic_driver::UdpQuicIO& io, uint64_t nowMs,
                   std::set<uint64_t>& known, std::set<uint64_t>& handledUni,
                   std::set<uint64_t>& responded,
                   std::map<uint64_t, Bytes>& inbound,
                   std::deque<Pending>& out,
                   std::vector<H3OriginRequest>& requests,
                   std::atomic<uint64_t>& aborts) {
  for (uint64_t id : io.driver().peerStreams()) known.insert(id);
  uint8_t buf[8192];
  for (uint64_t id : known) {
    bool fin = false;
    bool reset = false;
    for (;;) {
      const int n = io.recv(id, buf, sizeof(buf));
      if (n > 0) append(inbound[id], View(buf, static_cast<size_t>(n)));
      else if (n == 0) { fin = true; break; }
      else if (n == -2) { reset = true; break; }
      else break;
    }
    if ((id & 0x2) != 0) {
      if (handledUni.count(id) || inbound[id].empty()) continue;
      handledUni.insert(id);
      continue;
    }
    if (reset && responded.insert(id).second) aborts++;
    if (!fin || responded.count(id)) continue;
    H3OriginRequest req;
    req.streamId = id;
    size_t pos = 0;
    while (pos < inbound[id].size()) {
      H3Frame type{};
      View payload;
      size_t used = 0;
      if (!decodeH3Frame(View(inbound[id]).sub(pos), type, payload, used)) break;
      pos += used;
      if (type == H3Frame::Headers) {
        std::vector<H3Header> hdrs;
        if (!decodeQpackHeaders(payload, hdrs)) return false;
        for (const auto& h : hdrs) {
          if (h.name == ":method") req.method = h.value;
          else if (h.name == ":path") req.path = h.value;
          else if (h.name == ":authority") req.authority = h.value;
        }
      } else if (type == H3Frame::Data) {
        append(req.body, payload);
      }
    }
    if (req.method.empty()) return false;
    requests.push_back(req);
    if (!enqueueResponse(req, nowMs, out)) return false;
    responded.insert(id);
  }
  return true;
}

}

LocalH3Origin::~LocalH3Origin() {
  stop();
  if (ctx_) SSL_CTX_free(ctx_);
}

bool LocalH3Origin::start(std::string& error) {
  stop_ = false;
  thread_ = std::thread([this] { run(); });
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
  while (!started_.load() && std::chrono::steady_clock::now() < deadline)
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
  if (!started_.load()) {
    stop();
    error = "local H3 origin failed to start";
    return false;
  }
  if (port_.load() == 0) { error = "local H3 origin bind failed"; return false; }
  return true;
}

void LocalH3Origin::stop() {
  stop_ = true;
  if (thread_.joinable()) thread_.join();
}

std::vector<H3OriginRequest> LocalH3Origin::requests() const {
  std::lock_guard<std::mutex> lk(mu_);
  return requests_;
}

bool LocalH3Origin::createCertChain(std::string& error) {
  EVP_PKEY* caKey = makeEcKey();
  EVP_PKEY* leafKey = makeEcKey();
  X509* ca = X509_new();
  X509* leaf = X509_new();
  if (!caKey || !leafKey || !ca || !leaf) {
    error = "H3 test CA keygen failed: " + sslError();
    return false;
  }
  ASN1_INTEGER_set(X509_get_serialNumber(ca), 1);
  X509_gmtime_adj(X509_get_notBefore(ca), -3600);
  X509_gmtime_adj(X509_get_notAfter(ca), 86400);
  X509_set_version(ca, 2);
  X509_set_pubkey(ca, caKey);
  X509_NAME* caName = X509_get_subject_name(ca);
  X509_NAME_add_entry_by_txt(caName, "CN", MBSTRING_ASC,
                             reinterpret_cast<const unsigned char*>("Croak H3 Test CA"),
                             -1, -1, 0);
  X509_set_issuer_name(ca, caName);
  X509V3_CTX v3;
  X509V3_set_ctx_nodb(&v3);
  X509V3_set_ctx(&v3, ca, ca, nullptr, nullptr, 0);
  if (!addExt(ca, &v3, NID_basic_constraints, "critical,CA:TRUE") ||
      X509_sign(ca, caKey, EVP_sha256()) <= 0) {
    error = "H3 test CA sign failed: " + sslError();
    return false;
  }

  ASN1_INTEGER_set(X509_get_serialNumber(leaf), 2);
  X509_gmtime_adj(X509_get_notBefore(leaf), -3600);
  X509_gmtime_adj(X509_get_notAfter(leaf), 86400);
  X509_set_version(leaf, 2);
  X509_set_pubkey(leaf, leafKey);
  X509_NAME* leafName = X509_get_subject_name(leaf);
  X509_NAME_add_entry_by_txt(leafName, "CN", MBSTRING_ASC,
                             reinterpret_cast<const unsigned char*>("localhost"),
                             -1, -1, 0);
  X509_set_issuer_name(leaf, caName);
  X509V3_set_ctx(&v3, ca, leaf, nullptr, nullptr, 0);
  if (!addExt(leaf, &v3, NID_basic_constraints, "CA:FALSE") ||
      !addExt(leaf, &v3, NID_subject_alt_name, "DNS:localhost,IP:127.0.0.1") ||
      X509_sign(leaf, caKey, EVP_sha256()) <= 0) {
    error = "H3 test leaf sign failed: " + sslError();
    return false;
  }

  BIO* bio = BIO_new(BIO_s_mem());
  PEM_write_bio_X509(bio, ca);
  char* data = nullptr;
  const long len = BIO_get_mem_data(bio, &data);
  if (len > 0 && data) caPem_.assign(data, static_cast<size_t>(len));
  BIO_free(bio);

  bool ok = caPem_.size() > 100;
  if (ok) {
    ctx_ = SSL_CTX_new(TLS_server_method());
    ok = ctx_ && SSL_CTX_use_certificate(ctx_, leaf) == 1 &&
         SSL_CTX_use_PrivateKey(ctx_, leafKey) == 1 &&
         SSL_CTX_check_private_key(ctx_) == 1;
    if (ok) {
      SSL_CTX_set_min_proto_version(ctx_, TLS1_3_VERSION);
      SSL_CTX_set_max_proto_version(ctx_, TLS1_3_VERSION);
      SSL_CTX_set_cipher_list(ctx_, "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256");
      SSL_CTX_set_alpn_select_cb(ctx_, selectH3, nullptr);
    }
  }
  X509_free(ca);
  X509_free(leaf);
  EVP_PKEY_free(caKey);
  EVP_PKEY_free(leafKey);
  if (!ok) error = "H3 test certificate chain setup failed";
  return ok;
}

void LocalH3Origin::run() {
  std::string error;
  if (!createCertChain(error)) {
    started_ = true;
    return;
  }
  quic_driver::UdpQuicIO io(quic_driver::Role::Server);
  const bool ok = io.bindLoopback(error) &&
                  io.startServer(ctx_, {}, quic_driver::makeDefaultTransportParams(), error);
  if (ok) port_.store(io.localPort());
  started_ = true;
  if (!ok) return;

  if (!io.driver().handshake(error)) return;
  Bytes settings;
  append(settings, writeVarint(h3::kSettingHeaderTableSize));
  append(settings, writeVarint(0));
  append(settings, writeVarint(h3::kSettingMaxFieldSectionSize));
  append(settings, writeVarint(65536));
  Bytes ctrl = writeVarint(h3::kStreamTypeControl);
  append(ctrl, encodeH3Frame(H3Frame::Settings, View(settings)));
  if (!io.send(io.openUnidirectional(), View(ctrl), false) ||
      !io.send(io.openUnidirectional(),
               View(writeVarint(h3::kStreamTypeQpackEncoder)), false) ||
      !io.send(io.openUnidirectional(),
               View(writeVarint(h3::kStreamTypeQpackDecoder)), false) ||
      !io.driver().flush(error)) {
    return;
  }

  std::set<uint64_t> known, handledUni, responded;
  std::map<uint64_t, Bytes> inbound;
  std::deque<Pending> out;
  const uint64_t deadline = nowMs() + 30000;
  while (!stop_.load() && !io.isClosed() && nowMs() < deadline) {
    std::string err;
    io.pump(8, err);
    if (io.driver().closeCode() != 0 && !closeCounted_.exchange(true)) {
      aborts_++;
      break;
    }
    std::vector<H3OriginRequest> fresh;
    if (!handleInbound(io, nowMs(), known, handledUni, responded,
                       inbound, out, fresh, aborts_)) {
      break;
    }
    {
      std::lock_guard<std::mutex> lk(mu_);
      requests_.insert(requests_.end(), fresh.begin(), fresh.end());
    }
    const uint64_t t = nowMs();
    int budget = 1;
    for (auto it = out.begin(); it != out.end() && budget > 0;) {
      if (it->dueMs > t) { ++it; continue; }
      const uint64_t pkts = io.driver().packetsSent();
      if (!io.send(it->streamId, View(it->bytes), it->fin) ||
          !io.driver().flush(err)) {
        break;
      }
      if (io.driver().packetsSent() == pkts) break;
      it = out.erase(it);
      --budget;
      std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }
  }
}

}
}
}
}
