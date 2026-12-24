#include "cert.h"
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <cstring>

namespace croak {
namespace webtransport {
namespace detail {
namespace {

std::string sslError() {
  char buf[256] = {};
  ERR_error_string_n(ERR_get_error(), buf, sizeof(buf));
  return buf;
}

int selectAlpn(SSL*, const unsigned char** out, unsigned char* outlen,
               const unsigned char* in, unsigned inlen, void* arg) {
  const std::string* want = static_cast<const std::string*>(arg);
  for (unsigned i = 0; i < inlen;) {
    if (i + 1 + in[i] <= inlen && in[i] == want->size() &&
        std::memcmp(in + i + 1, want->data(), want->size()) == 0) {
      *out = in + i + 1;
      *outlen = static_cast<unsigned char>(want->size());
      return SSL_TLSEXT_ERR_OK;
    }
    i += 1 + in[i];
  }
  return SSL_TLSEXT_ERR_NOACK;
}

EVP_PKEY* newP256Key() {
  EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
  EVP_PKEY* key = nullptr;
  const bool ok = pctx && EVP_PKEY_keygen_init(pctx) > 0 &&
                  EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1) > 0 &&
                  EVP_PKEY_keygen(pctx, &key) == 1;
  if (pctx) EVP_PKEY_CTX_free(pctx);
  if (!ok) { if (key) EVP_PKEY_free(key); return nullptr; }
  return key;
}

bool addSan(X509* cert) {
  GENERAL_NAMES* sans = GENERAL_NAMES_new();
  GENERAL_NAME* dns = GENERAL_NAME_new();
  ASN1_IA5STRING* dnsStr = ASN1_IA5STRING_new();
  ASN1_STRING_set(dnsStr, "localhost", -1);
  GENERAL_NAME_set0_value(dns, GEN_DNS, dnsStr);
  sk_GENERAL_NAME_push(sans, dns);
  GENERAL_NAME* ip = GENERAL_NAME_new();
  ASN1_OCTET_STRING* ipStr = ASN1_OCTET_STRING_new();
  const uint8_t loopback[4] = {127, 0, 0, 1};
  ASN1_OCTET_STRING_set(ipStr, loopback, sizeof(loopback));
  GENERAL_NAME_set0_value(ip, GEN_IPADD, ipStr);
  sk_GENERAL_NAME_push(sans, ip);
  const bool ok = X509_add1_ext_i2d(cert, NID_subject_alt_name, sans, 0,
                                    X509V3_ADD_DEFAULT) == 1;
  GENERAL_NAMES_free(sans);
  return ok;
}

X509* makeRoot(EVP_PKEY* key) {
  X509* cert = X509_new();
  X509_set_version(cert, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(cert), 0x47747041);
  X509_gmtime_adj(X509_get_notBefore(cert), -3600);
  X509_gmtime_adj(X509_get_notAfter(cert), 10LL * 365 * 24 * 3600);
  X509_set_pubkey(cert, key);
  X509_NAME* name = X509_get_subject_name(cert);
  X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                             reinterpret_cast<const unsigned char*>("Croak Local WebTransport Root"),
                             -1, -1, 0);
  X509_NAME_add_entry_by_txt(name, "O", MBSTRING_ASC,
                             reinterpret_cast<const unsigned char*>("Croak"),
                             -1, -1, 0);
  X509_set_issuer_name(cert, name);
  BASIC_CONSTRAINTS bc;
  bc.ca = 1;
  bc.pathlen = nullptr;
  X509_add1_ext_i2d(cert, NID_basic_constraints, &bc, 1, X509V3_ADD_DEFAULT);
  ASN1_BIT_STRING* ku = ASN1_BIT_STRING_new();
  ASN1_BIT_STRING_set_bit(ku, 5, 1);
  ASN1_BIT_STRING_set_bit(ku, 6, 1);
  X509_add1_ext_i2d(cert, NID_key_usage, ku, 1, X509V3_ADD_DEFAULT);
  ASN1_BIT_STRING_free(ku);
  if (X509_sign(cert, key, EVP_sha256()) <= 0) {
    X509_free(cert);
    return nullptr;
  }
  return cert;
}

X509* makeLeaf(EVP_PKEY* key, X509* root, EVP_PKEY* rootKey) {
  X509* cert = X509_new();
  X509_set_version(cert, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(cert), 0x47747042);
  X509_gmtime_adj(X509_get_notBefore(cert), -3600);
  X509_gmtime_adj(X509_get_notAfter(cert), 365LL * 24 * 3600);
  X509_set_pubkey(cert, key);
  X509_NAME* name = X509_get_subject_name(cert);
  X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                             reinterpret_cast<const unsigned char*>("localhost"),
                             -1, -1, 0);
  X509_NAME_add_entry_by_txt(name, "O", MBSTRING_ASC,
                             reinterpret_cast<const unsigned char*>("Croak"),
                             -1, -1, 0);
  X509_set_issuer_name(cert, X509_get_subject_name(root));
  addSan(cert);
  BASIC_CONSTRAINTS bc;
  bc.ca = 0;
  bc.pathlen = nullptr;
  X509_add1_ext_i2d(cert, NID_basic_constraints, &bc, 1, X509V3_ADD_DEFAULT);
  ASN1_BIT_STRING* ku = ASN1_BIT_STRING_new();
  ASN1_BIT_STRING_set_bit(ku, 0, 1);
  X509_add1_ext_i2d(cert, NID_key_usage, ku, 1, X509V3_ADD_DEFAULT);
  ASN1_BIT_STRING_free(ku);
  EXTENDED_KEY_USAGE* eku = sk_ASN1_OBJECT_new_null();
  sk_ASN1_OBJECT_push(eku, OBJ_txt2obj("1.3.6.1.5.5.7.3.1", 1));
  X509_add1_ext_i2d(cert, NID_ext_key_usage, eku, 0, X509V3_ADD_DEFAULT);
  sk_ASN1_OBJECT_pop_free(eku, ASN1_OBJECT_free);
  if (X509_sign(cert, rootKey, EVP_sha256()) <= 0) {
    X509_free(cert);
    return nullptr;
  }
  return cert;
}

}

SSL_CTX* makeWebTransportServerCtx(const std::string& alpn,
                                   const std::string& certPath,
                                   std::string& error) {
  SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
  if (!ctx) { error = "SSL_CTX_new: " + sslError(); return nullptr; }
  if (!certPath.empty() &&
      SSL_CTX_use_certificate_chain_file(ctx, certPath.c_str()) == 1 &&
      SSL_CTX_use_PrivateKey_file(ctx, certPath.c_str(), SSL_FILETYPE_PEM) == 1) {
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_cipher_list(ctx, "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256");
    static std::string alpnCopy;
    alpnCopy = alpn;
    SSL_CTX_set_alpn_select_cb(ctx, selectAlpn, &alpnCopy);
    return ctx;
  }
  ERR_clear_error();

  EVP_PKEY* rootKey = newP256Key();
  EVP_PKEY* leafKey = newP256Key();
  X509* root = rootKey ? makeRoot(rootKey) : nullptr;
  X509* leaf = (root && leafKey) ? makeLeaf(leafKey, root, rootKey) : nullptr;
  if (!leaf) {
    error = "cert generation: " + sslError();
    if (root) X509_free(root);
    if (rootKey) EVP_PKEY_free(rootKey);
    if (leafKey) EVP_PKEY_free(leafKey);
    SSL_CTX_free(ctx);
    return nullptr;
  }

  if (!certPath.empty()) {
    BIO* bio = BIO_new_file(certPath.c_str(), "wb");
    if (bio) {
      PEM_write_bio_X509(bio, leaf);
      PEM_write_bio_X509(bio, root);
      PEM_write_bio_PrivateKey(bio, leafKey, nullptr, nullptr, 0, nullptr, nullptr);
      BIO_free(bio);
    }
  }
  const bool ok = SSL_CTX_use_certificate(ctx, leaf) == 1 &&
                  SSL_CTX_use_PrivateKey(ctx, leafKey) == 1;
  X509_free(leaf);
  X509_free(root);
  EVP_PKEY_free(leafKey);
  EVP_PKEY_free(rootKey);
  if (!ok) {
    error = "SSL_CTX cert/key: " + sslError();
    SSL_CTX_free(ctx);
    return nullptr;
  }
  SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
  SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
  SSL_CTX_set_cipher_list(ctx, "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256");
  static std::string alpnCopy;
  alpnCopy = alpn;
  SSL_CTX_set_alpn_select_cb(ctx, selectAlpn, &alpnCopy);
  return ctx;
}

}
}
}
