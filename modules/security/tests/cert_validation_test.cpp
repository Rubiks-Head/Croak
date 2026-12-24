#include "cert_policy.h"

#include <openssl/bio.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

using namespace croak::security;

namespace {

constexpr int64_t kNow = 1700000000;
int checks = 0;
#define CHECK(x) do { ++checks; if (!(x)) { \
  std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); std::abort(); } } while (0)

EVP_PKEY* makeKey() {
  EC_KEY* ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
  EVP_PKEY* key = EVP_PKEY_new();
  if (!ec || !key || EC_KEY_generate_key(ec) != 1 ||
      EVP_PKEY_assign_EC_KEY(key, ec) != 1) {
    EC_KEY_free(ec);
    EVP_PKEY_free(key);
    return nullptr;
  }
  return key;
}

struct CertSpec {
  std::string cn;
  int64_t before = kNow - 3600;
  int64_t after = kNow + 86400 * 30;
  int serial = 1;
  bool isCa = false;
  const EVP_MD* md = EVP_sha256();
  std::vector<std::string> dnsSans;
  std::vector<std::string> ipSans;
};

void addExtDer(X509* cert, int nid, bool critical, const uint8_t* der, int len) {
  ASN1_OCTET_STRING* val = ASN1_OCTET_STRING_new();
  CHECK(val && ASN1_OCTET_STRING_set(val, der, len) == 1);
  X509_EXTENSION* ext = X509_EXTENSION_create_by_NID(nullptr, nid, critical ? 1 : 0, val);
  CHECK(ext && X509_add_ext(cert, ext, -1) == 1);
  X509_EXTENSION_free(ext);
  ASN1_OCTET_STRING_free(val);
}

void addBasicConstraints(X509* cert, bool isCa) {
  BASIC_CONSTRAINTS bc{};
  bc.ca = isCa ? 1 : 0;
  uint8_t* der = nullptr;
  const int len = i2d_BASIC_CONSTRAINTS(&bc, &der);
  CHECK(len > 0);
  addExtDer(cert, NID_basic_constraints, true, der, len);
  OPENSSL_free(der);
}

void addKeyUsage(X509* cert, bool isCa) {
  ASN1_BIT_STRING* ku = ASN1_BIT_STRING_new();
  CHECK(ku != nullptr);

  if (isCa) {
    CHECK(ASN1_BIT_STRING_set_bit(ku, 5, 1) == 1);
    CHECK(ASN1_BIT_STRING_set_bit(ku, 6, 1) == 1);
  } else {
    CHECK(ASN1_BIT_STRING_set_bit(ku, 0, 1) == 1);
  }
  uint8_t* der = nullptr;
  const int len = i2d_ASN1_BIT_STRING(ku, &der);
  ASN1_BIT_STRING_free(ku);
  CHECK(len > 0);
  addExtDer(cert, NID_key_usage, true, der, len);
  OPENSSL_free(der);
}

void addEku(X509* cert) {

  static const uint8_t kServerAuth[] = {
      0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01};
  addExtDer(cert, NID_ext_key_usage, false, kServerAuth, sizeof(kServerAuth));
}

void addSan(X509* cert, const std::vector<std::string>& dns,
            const std::vector<std::string>& ips) {
  GENERAL_NAMES* gens = GENERAL_NAMES_new();
  CHECK(gens != nullptr);
  for (const auto& name : dns) {
    GENERAL_NAME* g = GENERAL_NAME_new();
    ASN1_IA5STRING* s = ASN1_IA5STRING_new();
    CHECK(g && s && ASN1_STRING_set(s, name.data(), static_cast<int>(name.size())) == 1);
    GENERAL_NAME_set0_value(g, GEN_DNS, s);
    CHECK(sk_GENERAL_NAME_push(gens, g) > 0);
  }
  for (const auto& ip : ips) {
    unsigned p[4] = {};
    CHECK(std::sscanf(ip.c_str(), "%u.%u.%u.%u", &p[0], &p[1], &p[2], &p[3]) == 4);
    const uint8_t bytes[4] = {static_cast<uint8_t>(p[0]), static_cast<uint8_t>(p[1]),
                              static_cast<uint8_t>(p[2]), static_cast<uint8_t>(p[3])};
    GENERAL_NAME* g = GENERAL_NAME_new();
    ASN1_OCTET_STRING* o = ASN1_OCTET_STRING_new();
    CHECK(g && o && ASN1_OCTET_STRING_set(o, bytes, sizeof(bytes)) == 1);
    GENERAL_NAME_set0_value(g, GEN_IPADD, o);
    CHECK(sk_GENERAL_NAME_push(gens, g) > 0);
  }
  uint8_t* der = nullptr;
  const int len = i2d_GENERAL_NAMES(gens, &der);
  GENERAL_NAMES_free(gens);
  CHECK(len > 0);
  addExtDer(cert, NID_subject_alt_name, false, der, len);
  OPENSSL_free(der);
}

X509* makeCert(const CertSpec& spec, EVP_PKEY* key, X509* issuer, EVP_PKEY* issuerKey) {
  X509* cert = X509_new();
  CHECK(cert != nullptr);
  CHECK(X509_set_version(cert, 2) == 1);
  CHECK(ASN1_INTEGER_set(X509_get_serialNumber(cert), spec.serial) == 1);
  CHECK(ASN1_TIME_set(X509_get_notBefore(cert), spec.before) != nullptr);
  CHECK(ASN1_TIME_set(X509_get_notAfter(cert), spec.after) != nullptr);
  CHECK(X509_set_pubkey(cert, key) == 1);
  X509_NAME* subject = X509_get_subject_name(cert);
  CHECK(X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC,
      reinterpret_cast<const unsigned char*>(spec.cn.c_str()), -1, -1, 0) == 1);
  X509_set_issuer_name(cert, issuer ? X509_get_subject_name(issuer) : subject);

  addBasicConstraints(cert, spec.isCa);
  addKeyUsage(cert, spec.isCa);
  if (!spec.isCa) addEku(cert);
  if (!spec.dnsSans.empty() || !spec.ipSans.empty()) {
    addSan(cert, spec.dnsSans, spec.ipSans);
  }
  CHECK(X509_sign(cert, issuerKey ? issuerKey : key, spec.md) > 0);
  return cert;
}

std::string toPem(X509* cert) {
  BIO* bio = BIO_new(BIO_s_mem());
  CHECK(bio != nullptr && PEM_write_bio_X509(bio, cert) == 1);
  char* data = nullptr;
  const long len = BIO_get_mem_data(bio, &data);
  std::string pem(data, static_cast<size_t>(len));
  BIO_free(bio);
  return pem;
}

struct Chain {
  EVP_PKEY* rootKey = nullptr;
  EVP_PKEY* interKey = nullptr;
  EVP_PKEY* leafKey = nullptr;
  X509* root = nullptr;
  X509* inter = nullptr;
  X509* leaf = nullptr;
  std::string rootPem;

  Chain() : Chain(CertSpec{"example.test", kNow - 3600, kNow + 86400 * 30, 3,
                           false, EVP_sha256(), {"example.test"}, {"127.0.0.1"}}) {}
  explicit Chain(const CertSpec& leafSpec) {
    rootKey = makeKey(); interKey = makeKey(); leafKey = makeKey();
    CHECK(rootKey && interKey && leafKey);
    root = makeCert({"Croak Test Root", kNow - 86400, kNow + 86400 * 365, 1, true},
                    rootKey, nullptr, nullptr);
    inter = makeCert({"Croak Test Intermediate", kNow - 7200, kNow + 86400 * 180, 2, true},
                     interKey, root, rootKey);
    leaf = makeCert(leafSpec, leafKey, inter, interKey);
    rootPem = toPem(root);
  }
  ~Chain() {
    X509_free(leaf); X509_free(inter); X509_free(root);
    EVP_PKEY_free(leafKey); EVP_PKEY_free(interKey); EVP_PKEY_free(rootKey);
  }
  STACK_OF(X509)* intermediates() const {
    STACK_OF(X509)* sk = sk_X509_new_null();
    X509_up_ref(inter);
    CHECK(sk && sk_X509_push(sk, inter) > 0);
    return sk;
  }
  CertPolicy policy() const {
    CertPolicy p;
    p.caPem = rootPem;
    p.verifyTime = kNow;
    return p;
  }
};

void expectFail(const char* label, X509* leaf, STACK_OF(X509)* chain,
                const CertPolicy& policy, const std::string& host,
                const std::string& needle = "") {
  std::string error;
  const bool ok = validateCertChain(leaf, chain, policy, host, error);
  std::string lowerErr, lowerNeedle;
  for (char c : error) lowerErr.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
  for (char c : needle) lowerNeedle.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
  if (ok || (!needle.empty() && lowerErr.find(lowerNeedle) == std::string::npos)) {
    std::fprintf(stderr, "FAIL %s: ok=%d error=%s (expected '%s')\n",
                 label, ok ? 1 : 0, error.c_str(), needle.c_str());
    std::abort();
  }
  ++checks;
}

void testValidChainAndPins() {
  Chain chain;
  STACK_OF(X509)* untrusted = chain.intermediates();
  CertPolicy p = chain.policy();
  std::string error;
  CHECK(validateCertChain(chain.leaf, untrusted, p, "example.test", error));
  CHECK(validateCertChain(chain.leaf, untrusted, p, "127.0.0.1", error));
  CHECK(error.empty());

  const std::string pin = spkiPinSha256(chain.leaf);
  CHECK(pin.size() == 44 && pin.back() == '=');
  const std::string info = formatCertInfo(chain.leaf);
  CHECK(info.find("subject=CN=example.test") != std::string::npos);
  CHECK(info.find("sigalg=ECDSA-SHA256") != std::string::npos);
  CHECK(info.find(pin) != std::string::npos);
  CHECK(normalizeSigAlgName("sha256WithRSAEncryption") == "RSA-SHA256");
  CHECK(normalizeSigAlgName("ecdsa-with-SHA256") == "ECDSA-SHA256");
  CHECK(signatureAlgorithm(chain.leaf) == "ECDSA-SHA256");

  p.spkiPins = {pin};
  CHECK(validateCertChain(chain.leaf, untrusted, p, "example.test", error));
  p.spkiPins = {"sha256/" + pin.substr(0, pin.size() - 1) + "=="};
  CHECK(validateCertChain(chain.leaf, untrusted, p, "example.test", error));
  p.spkiPins = {"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="};
  expectFail("wrong pin", chain.leaf, untrusted, p, "example.test", "SPKI pin mismatch");
  sk_X509_pop_free(untrusted, X509_free);
}

void testHostnamesWildcardsIdna() {
  Chain chain;
  STACK_OF(X509)* untrusted = chain.intermediates();
  CertPolicy p = chain.policy();
  std::string error;
  expectFail("wrong host", chain.leaf, untrusted, p, "wrong.test", "hostname mismatch");
  expectFail("invalid empty label", chain.leaf, untrusted, p, "a..example.test");
  expectFail("invalid leading hyphen", chain.leaf, untrusted, p, "-a.example.test");
  expectFail("host with wildcard", chain.leaf, untrusted, p, "*.example.test");

  EVP_PKEY* cnKey = makeKey();
  X509* cnLeaf = makeCert({"example.test", kNow - 3600, kNow + 86400, 4, false,
                           EVP_sha256(), {}, {}}, cnKey, chain.inter, chain.interKey);
  expectFail("requireSAN", cnLeaf, untrusted, p, "example.test", "requireSAN");
  CertPolicy noSan = p;
  noSan.requireSAN = false;
  expectFail("never check CN", cnLeaf, nullptr, noSan, "example.test", "hostname mismatch");
  X509_free(cnLeaf);
  EVP_PKEY_free(cnKey);

  EVP_PKEY* wildKey = makeKey();
  X509* wild = makeCert({"*.example.test", kNow - 3600, kNow + 86400, 5, false,
                         EVP_sha256(), {"*.example.test"}, {}},
                        wildKey, chain.inter, chain.interKey);
  CHECK(validateCertChain(wild, untrusted, p, "api.example.test", error));
  expectFail("wildcard too deep", wild, untrusted, p, "a.b.example.test", "hostname mismatch");
  expectFail("wildcard bare apex", wild, untrusted, p, "example.test", "hostname mismatch");
  CertPolicy noWild = p;
  noWild.allowWildcards = false;
  expectFail("wildcards disabled", wild, untrusted, noWild, "api.example.test",
             "hostname mismatch");
  X509_free(wild);
  EVP_PKEY_free(wildKey);

  std::string ascii, idnaErr;
  CHECK(idnaToAsciiHost("b\xc3\xbc" "cher.example.test", ascii, idnaErr));
  CHECK(ascii == "xn--bcher-kva.example.test");
  CHECK(idnaToAsciiHost("b\xe3\x80\x82" "cher.example.test.", ascii, idnaErr));
  CHECK(ascii == "b.cher.example.test");
  EVP_PKEY* idnaKey = makeKey();
  X509* idna = makeCert({"xn--bcher-kva.example.test", kNow - 3600, kNow + 86400, 6,
                         false, EVP_sha256(), {"xn--bcher-kva.example.test"}, {}},
                        idnaKey, chain.inter, chain.interKey);
  CHECK(validateCertChain(idna, untrusted, p, "b\xc3\xbc" "cher.example.test", error));
  X509_free(idna);
  EVP_PKEY_free(idnaKey);
  sk_X509_pop_free(untrusted, X509_free);
}

void testTimeChecks() {
  CertSpec expired = {"example.test", kNow - 7200, kNow - 3600, 3, false,
                      EVP_sha256(), {"example.test"}, {"127.0.0.1"}};
  Chain chain(expired);
  STACK_OF(X509)* untrusted = chain.intermediates();
  CertPolicy p = chain.policy();
  std::string error;
  expectFail("expired leaf", chain.leaf, untrusted, p, "example.test", "expired");
  p.checkNotAfter = false;
  CHECK(validateCertChain(chain.leaf, untrusted, p, "example.test", error));
  p.checkNotAfter = true;

  EVP_PKEY* key = makeKey();
  X509* future = makeCert({"example.test", kNow + 3600, kNow + 7200, 7, false,
                           EVP_sha256(), {"example.test"}, {}},
                          key, chain.inter, chain.interKey);
  expectFail("not yet valid", future, untrusted, p, "example.test", "not yet valid");
  p.checkNotBefore = false;
  CHECK(validateCertChain(future, untrusted, p, "example.test", error));
  X509_free(future);
  EVP_PKEY_free(key);
  sk_X509_pop_free(untrusted, X509_free);
}

void testTrustAndSelfSigned() {
  Chain chain;
  STACK_OF(X509)* untrusted = chain.intermediates();
  std::string error;
  EVP_PKEY* otherKey = makeKey();
  X509* otherRoot = makeCert({"Other Root", kNow - 86400, kNow + 86400 * 365, 99, true},
                             otherKey, nullptr, nullptr);
  CertPolicy wrongCa = chain.policy();
  wrongCa.caPem = toPem(otherRoot);
  expectFail("untrusted root", chain.leaf, untrusted, wrongCa, "example.test");
  CertPolicy noCa = chain.policy();
  noCa.caPem.clear();
  expectFail("system roots only", chain.leaf, untrusted, noCa, "example.test");
  expectFail("missing intermediate", chain.leaf, nullptr, chain.policy(), "example.test");

  EVP_PKEY* ssKey = makeKey();
  X509* selfSigned = makeCert({"example.test", kNow - 3600, kNow + 86400, 42, false,
                               EVP_sha256(), {"example.test"}, {}},
                              ssKey, nullptr, nullptr);
  CertPolicy ssPolicy;
  ssPolicy.verifyTime = kNow;
  ssPolicy.caPem = toPem(selfSigned);
  expectFail("self-signed rejected", selfSigned, nullptr, ssPolicy, "example.test",
             "self-signed leaf");
  ssPolicy.allowSelfSigned = true;
  CHECK(validateCertChain(selfSigned, nullptr, ssPolicy, "example.test", error));

  X509_free(selfSigned); EVP_PKEY_free(ssKey);
  X509_free(otherRoot); EVP_PKEY_free(otherKey);
  sk_X509_pop_free(untrusted, X509_free);
}

void testSigAlgs() {
  Chain chain;
  STACK_OF(X509)* untrusted = chain.intermediates();
  std::string error;

  EVP_PKEY* weakKey = makeKey();
  X509* weak = makeCert({"example.test", kNow - 3600, kNow + 86400, 8, false,
                         EVP_sha1(), {"example.test"}, {}},
                        weakKey, chain.inter, chain.interKey);
  CertPolicy p = chain.policy();
  expectFail("SHA1 leaf", weak, untrusted, p, "example.test", "not allowed");
  X509_free(weak); EVP_PKEY_free(weakKey);

  p = chain.policy();
  p.allowedSigAlgs = {"ECDSA-SHA384", "sha256WithRSAEncryption"};
  expectFail("wrong sigalg allowlist", chain.leaf, untrusted, p, "example.test",
             "not allowed");
  p.allowedSigAlgs = {"ecdsa-with-SHA256"};
  CHECK(validateCertChain(chain.leaf, untrusted, p, "example.test", error));
  sk_X509_pop_free(untrusted, X509_free);
}

bool handshakePair(SSL* client, SSL* server, bool& clientDone, bool& serverDone) {
  clientDone = serverDone = false;
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
  for (int i = 0; i < 64 && !(clientDone && serverDone); ++i) {
    if (!clientDone) {
      const int r = SSL_do_handshake(client);
      if (r == 1) clientDone = true;
      else {
        const int e = SSL_get_error(client, r);
        if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) return false;
      }
    }
    if (!serverDone) {
      const int r = SSL_do_handshake(server);
      if (r == 1) serverDone = true;
      else {
        const int e = SSL_get_error(server, r);
        if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) return false;
      }
    }
  }
  return clientDone && serverDone;
}

SSL_CTX* makeServerCtx(const Chain& chain, int maxVersion = TLS1_3_VERSION) {
  SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
  CHECK(ctx != nullptr);
  CHECK(SSL_CTX_use_certificate(ctx, chain.leaf) == 1);
  CHECK(SSL_CTX_use_PrivateKey(ctx, chain.leafKey) == 1);
  CHECK(SSL_CTX_add1_chain_cert(ctx, chain.inter) == 1);
  CHECK(SSL_CTX_set_max_proto_version(ctx, maxVersion) == 1);
  return ctx;
}

void testIntegration() {
  Chain chain;
  SSL_CTX* sctx = makeServerCtx(chain);
  BIO *sbio = nullptr, *cbio = nullptr;
  CHECK(BIO_new_bio_pair(&sbio, 0, &cbio, 0) == 1);

  SSL_CTX* cctx = SSL_CTX_new(TLS_client_method());
  CHECK(cctx != nullptr);
  CertPolicy policy = chain.policy();
  std::string error;
  CHECK(applyCertPolicy(cctx, policy, &error));
  SSL* client = SSL_new(cctx);
  SSL* server = SSL_new(sctx);
  CHECK(client && server);
  SSL_set_bio(client, cbio, cbio);
  SSL_set_bio(server, sbio, sbio);
  CHECK(SSL_set1_host(client, "example.test") == 1);
  bool cd = false, sd = false;
  CHECK(handshakePair(client, server, cd, sd));
  CHECK(SSL_version(client) >= TLS1_2_VERSION);
  CHECK(verifyPeerCert(client, policy, "example.test", &error));
  error.clear();
  CHECK(!verifyPeerCert(client, policy, "wrong.test", &error));
  CHECK(error.find("hostname mismatch") != std::string::npos);
  SSL_free(client); SSL_free(server); SSL_CTX_free(cctx);

  CHECK(BIO_new_bio_pair(&sbio, 0, &cbio, 0) == 1);
  cctx = SSL_CTX_new(TLS_client_method());
  CertPolicy deferred = policy;
  deferred.verifyPeer = false;
  CHECK(applyCertPolicy(cctx, deferred, &error));
  client = SSL_new(cctx);
  server = SSL_new(sctx);
  CHECK(client && server);
  SSL_set_bio(client, cbio, cbio);
  SSL_set_bio(server, sbio, sbio);
  SSL_set_tlsext_host_name(client, "example.test");
  CHECK(handshakePair(client, server, cd, sd));
  CHECK(verifyPeerCert(client, policy, "example.test", &error));
  CertPolicy badPin = policy;
  badPin.spkiPins = {"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="};
  error.clear();
  CHECK(!verifyPeerCert(client, badPin, "example.test", &error));
  CHECK(error.find("SPKI pin mismatch") != std::string::npos);
  CertPolicy badAlg = policy;
  badAlg.allowedSigAlgs = {"ECDSA-SHA384"};
  error.clear();
  CHECK(!verifyPeerCert(client, badAlg, "example.test", &error));
  CHECK(error.find("not allowed") != std::string::npos);
  SSL_free(client); SSL_free(server); SSL_CTX_free(cctx);

  SSL_CTX* s12 = makeServerCtx(chain, TLS1_2_VERSION);
  CHECK(BIO_new_bio_pair(&sbio, 0, &cbio, 0) == 1);
  cctx = SSL_CTX_new(TLS_client_method());
  CertPolicy tls13 = policy;
  tls13.minVersion = TLS1_3_VERSION;
  CHECK(applyCertPolicy(cctx, tls13, &error));
  client = SSL_new(cctx);
  server = SSL_new(s12);
  SSL_set_bio(client, cbio, cbio);
  SSL_set_bio(server, sbio, sbio);
  CHECK(!handshakePair(client, server, cd, sd));
  CHECK(!cd);
  SSL_free(client); SSL_free(server);
  SSL_CTX_free(cctx); SSL_CTX_free(s12); SSL_CTX_free(sctx);
}

}

int main() {
  testValidChainAndPins();
  testHostnamesWildcardsIdna();
  testTimeChecks();
  testTrustAndSelfSigned();
  testSigAlgs();
  testIntegration();
  std::printf("cert_validation_test: %d checks passed\n", checks);
  return 0;
}
