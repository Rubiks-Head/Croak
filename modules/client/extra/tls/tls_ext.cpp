#include "curl_parity_ext.h"
#include "detail/base/util.h"
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstring>

namespace croak {
namespace client {
namespace ext {
namespace {

struct AppData {
  SessionCache* cache = nullptr;
  std::string cacheKey;
  std::vector<std::string> pins;
  std::string cachedPin;
  Bytes pendingSession;
};

int newSessionCb(SSL* ssl, SSL_SESSION* session) {
  auto* app = static_cast<AppData*>(SSL_get_app_data(ssl));
  if (app && app->cache && session) {
    uint8_t* der = nullptr;
    size_t len = 0;
    if (SSL_SESSION_to_bytes(session, &der, &len) == 1 && der) {
      app->pendingSession.assign(der, der + len);
      OPENSSL_free(der);
    }
  }
  return 0;
}

int bioWrite(BIO* bio, const char* data, int len) {
  auto* t = static_cast<croak::ByteTransport*>(BIO_get_data(bio));
  if (!t || len <= 0) return -1;
  return t->send(croak::View(reinterpret_cast<const uint8_t*>(data), static_cast<size_t>(len)))
             ? len : -1;
}

int bioRead(BIO* bio, char* data, int len) {
  auto* t = static_cast<croak::ByteTransport*>(BIO_get_data(bio));
  if (!t || len <= 0) return -1;
  return t->recv(reinterpret_cast<uint8_t*>(data), static_cast<size_t>(len));
}

long bioCtrl(BIO*, int cmd, long, void*) { return cmd == BIO_CTRL_FLUSH ? 1 : 0; }

const BIO_METHOD* transportBioMethod() {
  static const BIO_METHOD* method = [] {
    BIO_METHOD* m = BIO_meth_new(0, "croak_byte_transport");
    BIO_meth_set_write(m, bioWrite);
    BIO_meth_set_read(m, bioRead);
    BIO_meth_set_ctrl(m, bioCtrl);
    return m;
  }();
  return method;
}

std::string sslError() {
  unsigned long e = ERR_get_error();
  if (e == 0) return "TLS handshake failed";
  char buf[256] = {};
  ERR_error_string_n(e, buf, sizeof(buf));
  return std::string("TLS: ") + buf;
}

Bytes alpnWire(const std::string& alpn) {
  Bytes out;
  size_t i = 0;
  while (i < alpn.size()) {
    const size_t comma = alpn.find(',', i);
    const std::string proto = alpn.substr(i, comma == std::string::npos ? comma : comma - i);
    if (!proto.empty() && proto.size() <= 255) {
      out.push_back(static_cast<uint8_t>(proto.size()));
      out.insert(out.end(), proto.begin(), proto.end());
    }
    if (comma == std::string::npos) break;
    i = comma + 1;
  }
  return out;
}

bool pinMatches(const std::string& observed, const std::vector<std::string>& pins) {
  if (pins.empty()) return true;
  std::string norm = detail::lower(detail::trim(observed));
  if (norm.compare(0, 7, "sha256/") == 0) norm = norm.substr(7);
  for (const auto& pin : pins) {
    std::string want = detail::lower(detail::trim(pin));
    if (want.compare(0, 7, "sha256/") == 0) want = want.substr(7);
    if (!want.empty() && norm == want) return true;
  }
  return false;
}

}

double SessionCache::nowEpoch() {
  return std::chrono::duration<double>(
      std::chrono::system_clock::now().time_since_epoch()).count();
}

std::string SessionCache::key(const std::string& host, uint16_t port) {
  return detail::lower(host) + ":" + std::to_string(port);
}

void SessionCache::prune(double nowSec) {
  if (nowSec == 0) nowSec = nowEpoch();
  for (auto it = entries_.begin(); it != entries_.end();) {
    if (it->second.expiresAt <= static_cast<uint64_t>(std::llround(nowSec))) {
      it = entries_.erase(it);
    } else {
      ++it;
    }
  }
}

bool SessionCache::get(const std::string& key, SessionEntry& out, double nowSec) {
  prune(nowSec);
  const auto it = entries_.find(key);
  if (it == entries_.end()) return false;
  out = it->second;
  return true;
}

void SessionCache::put(const std::string& key, const SessionEntry& entry, double nowSec) {
  if (nowSec == 0) nowSec = nowEpoch();
  prune(nowSec);
  entries_[key] = entry;
  while (entries_.size() > maxEntries_) entries_.erase(entries_.begin());
}

bool SessionCache::remove(const std::string& key) { return entries_.erase(key) > 0; }

std::string spkiPinSha256(X509* cert) {
  if (!cert) return {};
  uint8_t md[EVP_MAX_MD_SIZE];
  unsigned len = 0;
  if (X509_pubkey_digest(cert, EVP_sha256(), md, &len) != 1 || len == 0) return {};
  return detail::base64Encode(std::string(reinterpret_cast<const char*>(md), len));
}

bool loadCaPem(SSL_CTX* ctx, const std::string& caPem, std::string& error) {
  if (!ctx || caPem.empty()) { error = "TLS: empty CA PEM"; return false; }
  BIO* bio = BIO_new_mem_buf(caPem.data(), static_cast<int>(caPem.size()));
  if (!bio) { error = "TLS: BIO allocation failed"; return false; }
  X509_STORE* store = SSL_CTX_get_cert_store(ctx);
  size_t parsed = 0;
  X509* cert = nullptr;
  while ((cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr)) != nullptr) {
    ++parsed;
    if (X509_STORE_add_cert(store, cert) != 1) ERR_clear_error();
    X509_free(cert);
  }
  ERR_clear_error();
  BIO_free(bio);
  if (parsed == 0) { error = "TLS: no PEM certificates found in caPem"; return false; }
  return true;
}

bool verifySpkiPin(X509* cert, const std::vector<std::string>& pins) {
  if (pins.empty()) return true;
  return pinMatches(spkiPinSha256(cert), pins);
}

struct TlsExtSession::Impl {
  SSL_CTX* ctx = nullptr;
  SSL* ssl = nullptr;
  AppData app;
  TlsExtResult result;

  ~Impl() {
    if (ssl) SSL_free(ssl);
    if (ctx) SSL_CTX_free(ctx);
  }

  void commitSession() {
    if (!app.cache || app.pendingSession.empty()) return;
    const double now = SessionCache::nowEpoch();
    SessionEntry next;
    next.session = app.pendingSession;
    next.pin = result.pin;
    const SSL_SESSION* live = ssl ? SSL_get_session(ssl) : nullptr;
    const uint32_t lifetime = live ? SSL_SESSION_get_timeout(live) : 7200;
    next.expiresAt = static_cast<uint64_t>(std::llround(now)) + lifetime;
    app.cache->put(app.cacheKey, next, now);
    app.pendingSession.clear();
  }
};

TlsExtSession::TlsExtSession() : impl_(std::make_unique<Impl>()) {}
TlsExtSession::~TlsExtSession() = default;

bool TlsExtSession::write(const Bytes& data) {
  if (!impl_->ssl || data.empty()) return false;
  size_t off = 0;
  while (off < data.size()) {
    const int n = SSL_write(impl_->ssl, data.data() + off, static_cast<int>(data.size() - off));
    if (n <= 0) return false;
    off += static_cast<size_t>(n);
    impl_->commitSession();
  }
  return true;
}

int TlsExtSession::read(uint8_t* dst, size_t max) {
  if (!impl_->ssl || max == 0) return -1;
  const int n = SSL_read(impl_->ssl, dst, static_cast<int>(max));
  impl_->commitSession();
  return n;
}

const TlsExtResult& TlsExtSession::result() const { return impl_->result; }

std::unique_ptr<TlsExtSession> TlsExtClient::connectSession(croak::ByteTransport& transport,
                                                            const TlsExtOptions& opts,
                                                            TlsExtResult& out) {
  out = TlsExtResult{};
  ERR_clear_error();
  std::unique_ptr<TlsExtSession> session(new TlsExtSession());
  TlsExtSession::Impl& impl = *session->impl_;
  impl.ctx = SSL_CTX_new(TLS_client_method());
  if (!impl.ctx) { out.error = sslError(); return nullptr; }

  if (opts.verify) {
    if (opts.caPem.empty()) {
      SSL_CTX_set_default_verify_paths(impl.ctx);
    } else if (!loadCaPem(impl.ctx, opts.caPem, out.error)) {
      return nullptr;
    }
    SSL_CTX_set_verify(impl.ctx, SSL_VERIFY_PEER, nullptr);
  } else {
    SSL_CTX_set_verify(impl.ctx, SSL_VERIFY_NONE, nullptr);
  }
  SSL_CTX_set_session_cache_mode(impl.ctx, SSL_SESS_CACHE_CLIENT);
  SSL_CTX_sess_set_new_cb(impl.ctx, newSessionCb);

  impl.ssl = SSL_new(impl.ctx);
  BIO* bio = BIO_new(transportBioMethod());
  if (!impl.ssl || !bio) {
    out.error = sslError();
    if (bio) BIO_free(bio);
    return nullptr;
  }
  BIO_set_data(bio, &transport);
  BIO_set_init(bio, 1);
  SSL_set_bio(impl.ssl, bio, bio);

  impl.app.cache = opts.sessionCache;
  impl.app.cacheKey = SessionCache::key(opts.host, opts.port);
  impl.app.pins = opts.spkiPins;
  SSL_set_app_data(impl.ssl, &impl.app);

  if (!opts.host.empty()) SSL_set_tlsext_host_name(impl.ssl, opts.host.c_str());
  if (opts.verify && !opts.host.empty()) SSL_set1_host(impl.ssl, opts.host.c_str());
  const Bytes wire = alpnWire(opts.alpn);
  if (!wire.empty()) SSL_set_alpn_protos(impl.ssl, wire.data(), static_cast<unsigned>(wire.size()));

  if (opts.sessionCache) {
    SessionEntry entry;
    if (opts.sessionCache->get(impl.app.cacheKey, entry)) {
      impl.app.cachedPin = entry.pin;
      SSL_SESSION* cached = SSL_SESSION_from_bytes(entry.session.data(),
                                                   entry.session.size(), impl.ctx);
      if (cached) {
        SSL_set_session(impl.ssl, cached);
        SSL_SESSION_free(cached);
        opts.sessionCache->remove(impl.app.cacheKey);
      }
    }
  }

  bool ok = false;
  if (SSL_connect(impl.ssl) != 1) {
    impl.result.error = sslError();
  } else {
    impl.result.resumed = SSL_session_reused(impl.ssl) == 1;
    X509* cert = SSL_get_peer_certificate(impl.ssl);
    if (cert) {
      impl.result.pin = spkiPinSha256(cert);
      X509_free(cert);
    } else if (impl.result.resumed) {
      impl.result.pin = impl.app.cachedPin;
    }
    if (!pinMatches(impl.result.pin, opts.spkiPins)) {
      impl.result.error = "TLS: SPKI pin mismatch";
    } else {
      const unsigned char* sel = nullptr;
      unsigned selLen = 0;
      SSL_get0_alpn_selected(impl.ssl, &sel, &selLen);
      if (sel && selLen) impl.result.alpn.assign(reinterpret_cast<const char*>(sel), selLen);
      impl.commitSession();
      ok = true;
    }
  }
  out = impl.result;
  return ok ? std::move(session) : nullptr;
}

bool TlsExtClient::connect(croak::ByteTransport& transport, const TlsExtOptions& opts,
                           TlsExtResult& out) {
  auto session = connectSession(transport, opts, out);
  return session != nullptr;
}

}
}
}
