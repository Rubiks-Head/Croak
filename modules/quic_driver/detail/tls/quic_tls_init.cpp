#include "quic_tls_driver.h"
#include "detail/tls/tls_setup.h"
#include "croak/quic.h"
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/x509v3.h>
#include <cstring>

namespace croak {
namespace quic_driver {
namespace {

std::string sslError() {
  char buf[256] = {};
  ERR_error_string_n(ERR_get_error(), buf, sizeof(buf));
  return buf;
}

bool randomBytes(Bytes& out, size_t n) {
  out.resize(n);
  return RAND_bytes(out.data(), static_cast<int>(n)) == 1;
}

int selectH3(SSL*, const unsigned char** out, unsigned char* outlen,
             const unsigned char* in, unsigned inlen, void*) {
  for (unsigned i = 0; i < inlen;) {
    if (i + 1 + in[i] <= inlen && in[i] == 2 &&
        std::memcmp(in + i + 1, "h3", 2) == 0) {
      *out = in + i + 1;
      *outlen = 2;
      return SSL_TLSEXT_ERR_OK;
    }
    i += 1 + in[i];
  }
  return SSL_TLSEXT_ERR_NOACK;
}

}

Bytes makeDefaultTransportParams(uint64_t maxData, uint64_t maxStreamsBidi,
                                 uint64_t maxStreamsUni) {
  Bytes out;
  const std::pair<uint64_t, uint64_t> params[] = {
      {0x01, 30000}, {0x03, 1200}, {0x04, maxData},
      {0x05, 65536}, {0x06, 65536}, {0x07, 65536},
      {0x08, maxStreamsBidi}, {0x09, maxStreamsUni},
  };
  for (const auto& p : params) {
    append(out, writeVarint(p.first));
    append(out, writeVarint(p.second));
  }
  return out;
}

bool QuicTlsDriver::initClient(const QuicTlsConfig& cfg, std::string& error) {
  host_ = cfg.host;
  alpn_ = cfg.alpn;
  localParams_ = cfg.transportParams.empty() ? makeDefaultTransportParams()
                                             : cfg.transportParams;
  maxDatagramSize_ = cfg.maxDatagramSize ? cfg.maxDatagramSize : 1200;
  initialDcid_ = cfg.dcid;
  clientScid_ = cfg.scid;
  if (initialDcid_.empty() && !randomBytes(initialDcid_, 8)) {
    fail("RAND_bytes failed", error);
    return false;
  }
  if (clientScid_.empty() && !randomBytes(clientScid_, 8)) {
    fail("RAND_bytes failed", error);
    return false;
  }

  ctx_ = SSL_CTX_new(TLS_client_method());
  ownsCtx_ = true;
  if (!ctx_) { fail(sslError(), error); return false; }
  SSL_CTX_set_min_proto_version(ctx_, TLS1_3_VERSION);
  SSL_CTX_set_max_proto_version(ctx_, TLS1_3_VERSION);
  SSL_CTX_set_cipher_list(ctx_, "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256");
  if (cfg.verify) {
    SSL_CTX_set_verify(ctx_, SSL_VERIFY_PEER, nullptr);
    if (cfg.caPem.empty()) {
      if (SSL_CTX_set_default_verify_paths(ctx_) != 1) { fail(sslError(), error); return false; }
    } else {
      BIO* mem = BIO_new_mem_buf(cfg.caPem.data(), static_cast<int>(cfg.caPem.size()));
      X509* cert = PEM_read_bio_X509(mem, nullptr, nullptr, nullptr);
      BIO_free(mem);
      if (!cert || X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx_), cert) != 1) {
        if (cert) X509_free(cert);
        fail("failed to load CA PEM", error);
        return false;
      }
      X509_free(cert);
    }
  } else {
    SSL_CTX_set_verify(ctx_, SSL_VERIFY_NONE, nullptr);
  }

  ssl_ = SSL_new(ctx_);
  if (!ssl_) { fail(sslError(), error); return false; }
  if (!host_.empty()) {
    SSL_set_tlsext_host_name(ssl_, host_.c_str());
    if (cfg.verify && SSL_set1_host(ssl_, host_.c_str()) != 1) {
      fail(sslError(), error);
      return false;
    }
  }
  Bytes alpnWire;
  append(alpnWire, alpn_.c_str());
  alpnWire.insert(alpnWire.begin(), static_cast<uint8_t>(alpn_.size()));
  if (SSL_set_alpn_protos(ssl_, alpnWire.data(), alpnWire.size()) != 0) {
    fail(sslError(), error);
    return false;
  }
  SSL_set_app_data(ssl_, this);
  if (SSL_set_quic_method(ssl_, quicMethod()) != 1 ||
      SSL_set_quic_transport_params(ssl_, localParams_.data(), localParams_.size()) != 1) {
    fail(sslError(), error);
    return false;
  }
  SSL_set_connect_state(ssl_);

  quicpkt::InitialKeys ik;
  if (!quicpkt::deriveInitialKeys(View(initialDcid_), ik)) {
    fail("initial key derivation failed", error);
    return false;
  }
  lv_[0].readKeys = ik.server;
  lv_[0].writeKeys = ik.client;
  lv_[0].cipher = quicpkt::Cipher::Aes128Gcm;
  lv_[0].hasRead = lv_[0].hasWrite = true;
  inHandshake_ = true;
  ERR_clear_error();
  const int ret = SSL_do_handshake(ssl_);
  if (ret != 1 && SSL_get_error(ssl_, ret) != SSL_ERROR_WANT_READ) {
    fail(sslError(), error);
    return false;
  }
  return true;
}

bool QuicTlsDriver::initServer(SSL_CTX* ctx, const Bytes& scid,
                               const Bytes& transportParams, std::string& error) {
  if (!ctx) { fail("missing server SSL_CTX", error); return false; }
  ctx_ = ctx;
  serverScid_ = scid;
  if (serverScid_.empty() && !randomBytes(serverScid_, 8)) {
    fail("RAND_bytes failed", error);
    return false;
  }
  localParams_ = transportParams.empty() ? makeDefaultTransportParams() : transportParams;
  ssl_ = SSL_new(ctx_);
  if (!ssl_) { fail(sslError(), error); return false; }
  SSL_set_app_data(ssl_, this);
  if (SSL_set_quic_method(ssl_, quicMethod()) != 1 ||
      SSL_set_quic_transport_params(ssl_, localParams_.data(), localParams_.size()) != 1) {
    fail(sslError(), error);
    return false;
  }
  SSL_set_accept_state(ssl_);
  inHandshake_ = true;
  return true;
}

SSL_CTX* detail::makeLoopbackServerCtx(const std::string& alpn, std::string& error) {
  (void)alpn;
  EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
  EVP_PKEY* key = nullptr;
  if (!pctx || EVP_PKEY_keygen_init(pctx) <= 0 ||
      EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1) <= 0 ||
      EVP_PKEY_keygen(pctx, &key) != 1) {
    if (pctx) EVP_PKEY_CTX_free(pctx);
    error = sslError();
    return nullptr;
  }
  EVP_PKEY_CTX_free(pctx);

  X509* cert = X509_new();
  ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
  X509_gmtime_adj(X509_get_notBefore(cert), -3600);
  X509_gmtime_adj(X509_get_notAfter(cert), 3600);
  X509_set_pubkey(cert, key);
  X509_NAME* name = X509_get_subject_name(cert);
  X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                             reinterpret_cast<const unsigned char*>("localhost"),
                             -1, -1, 0);
  X509_set_issuer_name(cert, name);
  if (X509_sign(cert, key, EVP_sha256()) <= 0) {
    X509_free(cert);
    EVP_PKEY_free(key);
    error = sslError();
    return nullptr;
  }

  SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
  if (!ctx || SSL_CTX_use_certificate(ctx, cert) != 1 ||
      SSL_CTX_use_PrivateKey(ctx, key) != 1) {
    error = sslError();
    if (ctx) SSL_CTX_free(ctx);
    X509_free(cert);
    EVP_PKEY_free(key);
    return nullptr;
  }
  X509_free(cert);
  EVP_PKEY_free(key);
  SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
  SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
  SSL_CTX_set_cipher_list(ctx, "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256");
  SSL_CTX_set_alpn_select_cb(ctx, selectH3, nullptr);
  return ctx;
}

}
}
