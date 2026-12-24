#include "detail/net/common.h"
#include "croak/engine.h"

namespace croak {
namespace relay {

SharedTls::SharedTls(const TlsConfig& cfg) : cfg_(cfg) {
  ctx_ = SSL_CTX_new(TLS_client_method());
  if (!ctx_) return;
  SSL_CTX_set_min_proto_version(ctx_, TLS1_2_VERSION);
  SSL_CTX_set_max_proto_version(ctx_, TLS1_3_VERSION);
  if (cfg_.verify) {
    SSL_CTX_set_verify(ctx_, SSL_VERIFY_PEER, nullptr);
    if (!cfg_.caPem.empty()) {
      BIO* mem = BIO_new_mem_buf(cfg_.caPem.data(), static_cast<int>(cfg_.caPem.size()));
      X509* cert = nullptr;
      while ((cert = PEM_read_bio_X509(mem, nullptr, nullptr, nullptr)) != nullptr) {
        X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx_), cert);
        X509_free(cert);
      }
      BIO_free(mem);
    } else {
      croak::loadSystemRootCerts(ctx_);
    }
  } else {
    SSL_CTX_set_verify(ctx_, SSL_VERIFY_NONE, nullptr);
  }
}

SharedTls::~SharedTls() {
  if (ctx_) SSL_CTX_free(ctx_);
}

croak::TlsOptions SharedTls::optionsFor(const std::string& host, const std::string& alpn) const {
  croak::TlsOptions opts;
  opts.host = host;
  opts.alpn = alpn.empty() ? cfg_.alpn : alpn;
  opts.verify = cfg_.verify;
  opts.caPem = cfg_.caPem;
  return opts;
}

SSL* SharedTls::newClientSsl(const std::string& host, croak::ByteTransport& transport) const {
  SSL* ssl = SSL_new(ctx_);
  if (!ssl) return nullptr;
  if (!host.empty()) {
    SSL_set_tlsext_host_name(ssl, host.c_str());
    if (cfg_.verify && SSL_set1_host(ssl, host.c_str()) != 1) {
      SSL_free(ssl);
      return nullptr;
    }
  }
  const Bytes alpn = alpnWire("http/1.1");
  if (!alpn.empty()) SSL_set_alpn_protos(ssl, alpn.data(), alpn.size());
  BIO* bio = BIO_new(transportBioMethod());
  BIO_set_data(bio, &transport);
  BIO_set_init(bio, 1);
  SSL_set_bio(ssl, bio, bio);
  return ssl;
}

}
}
