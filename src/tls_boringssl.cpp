#include "croak/tls.h"
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hkdf.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <cstring>
#include <map>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#undef X509_NAME
#endif

namespace croak {

void loadSystemRootCerts(SSL_CTX* ctx) {
#ifdef _WIN32
  HCERTSTORE store = CertOpenSystemStoreW(0, L"ROOT");
  if (!store) return;
  X509_STORE* xs = SSL_CTX_get_cert_store(ctx);
  PCCERT_CONTEXT cc = nullptr;
  while ((cc = CertEnumCertificatesInStore(store, cc)) != nullptr) {
    const unsigned char* der = cc->pbCertEncoded;
    X509* x = d2i_X509(nullptr, &der, static_cast<long>(cc->cbCertEncoded));
    if (x) {
      X509_STORE_add_cert(xs, x);
      X509_free(x);
    }
  }
  CertCloseStore(store, 0);
#else
  SSL_CTX_set_default_verify_paths(ctx);
#endif
}
}

namespace croak {
namespace {

constexpr char kQuicKeyLabel[] = "quic key";
constexpr char kQuicIvLabel[] = "quic iv";
constexpr char kQuicHpLabel[] = "quic hp";

bool hkdfLabel(uint8_t* out, size_t outLen, const uint8_t* secret, size_t secretLen,
               const char* label, size_t len) {
  static const char kPrefix[] = "tls13 ";
  Bytes info;
  append(info, View(reinterpret_cast<const uint8_t*>(kPrefix), sizeof(kPrefix) - 1));
  info.push_back(static_cast<uint8_t>(std::strlen(label)));
  append(info, View(reinterpret_cast<const uint8_t*>(label), std::strlen(label)));
  info.push_back(static_cast<uint8_t>(len));

  return HKDF_expand(out, outLen, EVP_sha256(), secret, secretLen,
                     info.data(), info.size()) == 1;
}

struct QuicKeys {
  Bytes key, iv, hp;
};

bool deriveQuicKeys(const uint8_t* secret, size_t secretLen, QuicKeys& keys) {
  uint8_t buf[32];
  if (!hkdfLabel(buf, 16, secret, secretLen, kQuicKeyLabel, 16)) return false;
  keys.key.assign(buf, buf + 16);
  if (!hkdfLabel(buf, 12, secret, secretLen, kQuicIvLabel, 12)) return false;
  keys.iv.assign(buf, buf + 12);
  if (!hkdfLabel(buf, 16, secret, secretLen, kQuicHpLabel, 16)) return false;
  keys.hp.assign(buf, buf + 16);
  return true;
}

struct QuicHooks {
  SSL* ssl = nullptr;
  Bytes flight;
  std::map<ssl_encryption_level_t, QuicKeys> readKeys, writeKeys;
  bool fatalAlert = false;
};

QuicHooks* hooksOf(SSL* ssl) {
  return static_cast<QuicHooks*>(SSL_get_app_data(ssl));
}

int quicSetSecret(QuicHooks* h, ssl_encryption_level_t level, const uint8_t* secret,
                  size_t len, bool isWrite) {
  if (!h || !deriveQuicKeys(secret, len, isWrite ? h->writeKeys[level] : h->readKeys[level])) {
    return 0;
  }
  return 1;
}

int setReadSecret(SSL* ssl, ssl_encryption_level_t level, const SSL_CIPHER*,
                  const uint8_t* secret, size_t len) {
  return quicSetSecret(hooksOf(ssl), level, secret, len, false);
}
int setWriteSecret(SSL* ssl, ssl_encryption_level_t level, const SSL_CIPHER*,
                   const uint8_t* secret, size_t len) {
  return quicSetSecret(hooksOf(ssl), level, secret, len, true);
}
int addHandshakeData(SSL* ssl, ssl_encryption_level_t, const uint8_t* data, size_t len) {
  auto* h = hooksOf(ssl);
  if (!h) return 0;
  append(h->flight, View(data, len));
  return 1;
}
int flushFlight(SSL*) { return 1; }
int sendAlert(SSL* ssl, ssl_encryption_level_t, uint8_t) {
  auto* h = hooksOf(ssl);
  if (h) h->fatalAlert = true;
  return 1;
}

const SSL_QUIC_METHOD kQuicMethod = {
    setReadSecret, setWriteSecret, addHandshakeData, flushFlight, sendAlert,
};

int bioWrite(BIO* bio, const char* data, int len) {
  auto* t = static_cast<ByteTransport*>(BIO_get_data(bio));
  if (!t || len <= 0) return 0;
  return t->send(View(reinterpret_cast<const uint8_t*>(data), static_cast<size_t>(len)))
             ? len
             : -1;
}
int bioRead(BIO* bio, char* data, int len) {
  auto* t = static_cast<ByteTransport*>(BIO_get_data(bio));
  if (!t || len <= 0) return 0;
  BIO_clear_retry_flags(bio);
  const int n = t->recv(reinterpret_cast<uint8_t*>(data), static_cast<size_t>(len));
  if (n < 0) return -1;
  if (n == 0) {
    BIO_set_retry_read(bio);
    return -1;
  }
  return n;
}
long bioCtrl(BIO*, int cmd, long, void*) {
  return cmd == BIO_CTRL_FLUSH ? 1 : 0;
}
int bioCreate(BIO*) { return 1; }
int bioDestroy(BIO*) { return 1; }

BIO_METHOD* transportBioMethod() {
  static BIO_METHOD* method = [] {
    BIO_METHOD* m = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "croak_transport");
    BIO_meth_set_write(m, bioWrite);
    BIO_meth_set_read(m, bioRead);
    BIO_meth_set_ctrl(m, bioCtrl);
    BIO_meth_set_create(m, bioCreate);
    BIO_meth_set_destroy(m, bioDestroy);
    return m;
  }();
  return method;
}

std::string opensslError() {
  char buf[256] = {};
  ERR_error_string_n(ERR_get_error(), buf, sizeof(buf));
  return buf;
}

class BoringSslSession final : public TlsSession {
 public:
  explicit BoringSslSession(ByteTransport& t) : transport_(t) {}

  ~BoringSslSession() override {
    if (ssl_) SSL_free(ssl_);
    if (ctx_) SSL_CTX_free(ctx_);
    delete hooks_;
  }

  bool handshake(const TlsOptions& opts) override {
    ctx_ = SSL_CTX_new(TLS_client_method());
    if (!ctx_) { error_ = opensslError(); return false; }
    SSL_CTX_set_min_proto_version(ctx_, TLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(ctx_, TLS1_3_VERSION);
    if (opts.verify) {
      SSL_CTX_set_verify(ctx_, SSL_VERIFY_PEER, nullptr);
      if (!opts.caPem.empty()) {
        BIO* mem = BIO_new_mem_buf(opts.caPem.data(), static_cast<int>(opts.caPem.size()));
        X509* cert = PEM_read_bio_X509(mem, nullptr, nullptr, nullptr);
        BIO_free(mem);
        if (!cert || X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx_), cert) != 1) {
          if (cert) X509_free(cert);
          error_ = "croak: failed to load CA PEM";
          return false;
        }
        X509_free(cert);
      } else {
        loadSystemRootCerts(ctx_);
      }
    } else SSL_CTX_set_verify(ctx_, SSL_VERIFY_NONE, nullptr);

    ssl_ = SSL_new(ctx_);
    if (!ssl_) { error_ = opensslError(); return false; }
    if (!opts.host.empty()) {
      SSL_set_tlsext_host_name(ssl_, opts.host.c_str());
      if (opts.verify && SSL_set1_host(ssl_, opts.host.c_str()) != 1) {
        error_ = opensslError();
        return false;
      }
    }
    if (!opts.alpn.empty()) {
      Bytes wire;
      for (size_t i = 0; i < opts.alpn.size();) {
        const size_t comma = opts.alpn.find(',', i);
        const std::string proto = opts.alpn.substr(i, comma == std::string::npos ? comma : comma - i);
        if (!proto.empty()) {
          wire.push_back(static_cast<uint8_t>(proto.size()));
          append(wire, proto.c_str());
        }
        if (comma == std::string::npos) break;
        i = comma + 1;
      }
      if (SSL_set_alpn_protos(ssl_, wire.data(), wire.size()) == 1) {
        error_ = opensslError();
        return false;
      }
    }

    BIO* bio = BIO_new(transportBioMethod());
    BIO_set_data(bio, &transport_);
    BIO_set_init(bio, 1);
    SSL_set_bio(ssl_, bio, bio);
    ERR_clear_error();
    if (SSL_connect(ssl_) != 1) {
      error_ = opensslError();
      return false;
    }
    const unsigned char* selected = nullptr;
    unsigned selectedLen = 0;
    SSL_get0_alpn_selected(ssl_, &selected, &selectedLen);
    alpn_.assign(reinterpret_cast<const char*>(selected), selectedLen);
    return true;
  }

  bool enableQuic(const std::vector<uint8_t>& transportParams) override {
    if (!ssl_) { error_ = "croak: enableQuic before handshake"; return false; }
    hooks_ = new QuicHooks;
    hooks_->ssl = ssl_;
    SSL_set_app_data(ssl_, hooks_);
    if (SSL_set_quic_method(ssl_, &kQuicMethod) != 1 ||
        SSL_set_quic_transport_params(ssl_, transportParams.data(), transportParams.size()) != 1) {
      error_ = opensslError();
      return false;
    }
    return true;
  }

  bool write(View data) override {
    if (!ssl_) return false;
    ERR_clear_error();
    size_t written = 0;
    while (written < data.size) {
      const int n = SSL_write(ssl_, data.data + written, static_cast<int>(data.size - written));
      if (n <= 0) { error_ = opensslError(); return false; }
      written += static_cast<size_t>(n);
    }
    return true;
  }

  int read(uint8_t* dst, size_t max) override {
    if (!ssl_) return -1;
    ERR_clear_error();
    const int n = SSL_read(ssl_, dst, static_cast<int>(max > INT32_MAX ? INT32_MAX : max));
    if (n > 0) return n;
    const int err = SSL_get_error(ssl_, n);
    if (err == SSL_ERROR_ZERO_RETURN) return 0;
    error_ = opensslError();
    return -1;
  }

  bool quicKeys(uint8_t level, QuicKeySet& out) const override {
    if (!hooks_) return false;
    const auto r = hooks_->readKeys.find(static_cast<ssl_encryption_level_t>(level));
    const auto w = hooks_->writeKeys.find(static_cast<ssl_encryption_level_t>(level));
    if (r == hooks_->readKeys.end() || w == hooks_->writeKeys.end()) return false;
    out.readKey = r->second.key; out.readIv = r->second.iv; out.readHp = r->second.hp;
    out.writeKey = w->second.key; out.writeIv = w->second.iv; out.writeHp = w->second.hp;
    return true;
  }

  std::string alpn() const override { return alpn_; }
  std::string lastError() const override { return error_; }

 private:
  ByteTransport& transport_;
  SSL_CTX* ctx_ = nullptr;
  SSL* ssl_ = nullptr;
  QuicHooks* hooks_ = nullptr;
  std::string alpn_;
  std::string error_;
};

}

std::unique_ptr<TlsSession> makeBoringSslSession(ByteTransport& transport) {
  return std::make_unique<BoringSslSession>(transport);
}

}
