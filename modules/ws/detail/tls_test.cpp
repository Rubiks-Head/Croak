#include "tls_test.h"

#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <cstring>

namespace croak {
namespace ws {
namespace test {
namespace {

EVP_PKEY* newP256Key() {
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
  EVP_PKEY* key = nullptr;
  const bool ok = ctx && EVP_PKEY_keygen_init(ctx) > 0 &&
                  EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_X9_62_prime256v1) > 0 &&
                  EVP_PKEY_keygen(ctx, &key) == 1;
  if (ctx) EVP_PKEY_CTX_free(ctx);
  if (!ok) { if (key) EVP_PKEY_free(key); return nullptr; }
  return key;
}

X509* makeCert(EVP_PKEY* key, const char* cn, X509* issuer, EVP_PKEY* issuerKey,
               bool isCa) {
  X509* cert = X509_new();
  X509_set_version(cert, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(cert), isCa ? 0x575331 : 0x575332);
  X509_gmtime_adj(X509_get_notBefore(cert), -3600);
  X509_gmtime_adj(X509_get_notAfter(cert), 30LL * 24 * 3600);
  X509_set_pubkey(cert, key);
  X509_NAME* name = X509_get_subject_name(cert);
  X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                             reinterpret_cast<const unsigned char*>(cn), -1, -1, 0);
  X509_set_issuer_name(cert, issuer ? X509_get_subject_name(issuer) : name);
  BASIC_CONSTRAINTS bc{};
  bc.ca = isCa ? 1 : 0;
  X509_add1_ext_i2d(cert, NID_basic_constraints, &bc, 1, X509V3_ADD_DEFAULT);
  if (isCa) {
    ASN1_BIT_STRING* ku = ASN1_BIT_STRING_new();
    ASN1_BIT_STRING_set_bit(ku, 5, 1);
    X509_add1_ext_i2d(cert, NID_key_usage, ku, 1, X509V3_ADD_DEFAULT);
    ASN1_BIT_STRING_free(ku);
  } else {
    GENERAL_NAMES* sans = GENERAL_NAMES_new();
    GENERAL_NAME* dns = GENERAL_NAME_new();
    ASN1_IA5STRING* s = ASN1_IA5STRING_new();
    ASN1_STRING_set(s, "localhost", -1);
    GENERAL_NAME_set0_value(dns, GEN_DNS, s);
    sk_GENERAL_NAME_push(sans, dns);
    X509_add1_ext_i2d(cert, NID_subject_alt_name, sans, 0, X509V3_ADD_DEFAULT);
    GENERAL_NAMES_free(sans);
    EXTENDED_KEY_USAGE* eku = sk_ASN1_OBJECT_new_null();
    sk_ASN1_OBJECT_push(eku, OBJ_txt2obj("1.3.6.1.5.5.7.3.1", 1));
    X509_add1_ext_i2d(cert, NID_ext_key_usage, eku, 0, X509V3_ADD_DEFAULT);
    sk_ASN1_OBJECT_pop_free(eku, ASN1_OBJECT_free);
  }
  if (X509_sign(cert, issuerKey, EVP_sha256()) <= 0) {
    X509_free(cert);
    return nullptr;
  }
  return cert;
}

int bioWrite(BIO* bio, const char* data, int len) {
  auto* t = static_cast<ByteTransport*>(BIO_get_data(bio));
  return (t && len > 0 &&
          t->send(View(reinterpret_cast<const uint8_t*>(data), static_cast<size_t>(len))))
             ? len : -1;
}

int bioRead(BIO* bio, char* data, int len) {
  auto* t = static_cast<ByteTransport*>(BIO_get_data(bio));
  if (!t || len <= 0) return -1;
  BIO_clear_retry_flags(bio);
  const int n = t->recv(reinterpret_cast<uint8_t*>(data), static_cast<size_t>(len));
  if (n < 0) return -1;
  if (n == 0) { BIO_set_retry_read(bio); return -1; }
  return n;
}

long bioCtrl(BIO*, int cmd, long, void*) { return cmd == BIO_CTRL_FLUSH ? 1 : 0; }
int bioCreate(BIO*) { return 1; }
int bioDestroy(BIO*) { return 1; }

BIO_METHOD* transportBioMethod() {
  static BIO_METHOD* method = [] {
    BIO_METHOD* m = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "ws_test_transport");
    BIO_meth_set_write(m, bioWrite);
    BIO_meth_set_read(m, bioRead);
    BIO_meth_set_ctrl(m, bioCtrl);
    BIO_meth_set_create(m, bioCreate);
    BIO_meth_set_destroy(m, bioDestroy);
    return m;
  }();
  return method;
}

}

TestTls::~TestTls() { if (serverCtx) SSL_CTX_free(serverCtx); }

bool makeTestTls(TestTls& out, std::string& err) {
  EVP_PKEY* rootKey = newP256Key();
  EVP_PKEY* leafKey = newP256Key();
  X509* root = rootKey ? makeCert(rootKey, "Croak WS Test Root", nullptr, rootKey, true) : nullptr;
  X509* leaf = (root && leafKey)
                   ? makeCert(leafKey, "localhost", root, rootKey, false) : nullptr;
  if (!leaf) {
    err = "cert generation failed";
    if (root) X509_free(root);
    if (rootKey) EVP_PKEY_free(rootKey);
    if (leafKey) EVP_PKEY_free(leafKey);
    return false;
  }
  BIO* mem = BIO_new(BIO_s_mem());
  PEM_write_bio_X509(mem, root);
  char* pem = nullptr;
  const long n = BIO_get_mem_data(mem, &pem);
  out.caPem.assign(pem, static_cast<size_t>(n));
  BIO_free(mem);

  SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
  const bool ok = ctx && SSL_CTX_use_certificate(ctx, leaf) == 1 &&
                  SSL_CTX_use_PrivateKey(ctx, leafKey) == 1 &&
                  SSL_CTX_check_private_key(ctx) == 1;
  X509_free(leaf);
  X509_free(root);
  EVP_PKEY_free(leafKey);
  EVP_PKEY_free(rootKey);
  if (!ok) {
    err = "server SSL_CTX setup failed";
    if (ctx) SSL_CTX_free(ctx);
    return false;
  }
  SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
  SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
  out.serverCtx = ctx;
  return true;
}

SSL* newServerSsl(SSL_CTX* ctx, ByteTransport& transport) {
  SSL* ssl = SSL_new(ctx);
  if (!ssl) return nullptr;
  BIO* bio = BIO_new(transportBioMethod());
  BIO_set_data(bio, &transport);
  BIO_set_init(bio, 1);
  SSL_set_bio(ssl, bio, bio);
  ERR_clear_error();
  if (SSL_accept(ssl) != 1) {
    SSL_free(ssl);
    return nullptr;
  }
  return ssl;
}

}
}
}
