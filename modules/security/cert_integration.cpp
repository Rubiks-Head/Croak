#include "cert_policy.h"

#include "croak/tls.h"
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <string>

namespace croak {
namespace security {
namespace {

bool fail(std::string* error, const std::string& message) {
  if (error) *error = message;
  return false;
}

}

bool applyCertPolicy(SSL_CTX* ctx, const CertPolicy& policy, std::string* error) {
  if (!ctx) return fail(error, "applyCertPolicy: null SSL_CTX");
  if (policy.minVersion < TLS1_2_VERSION || policy.minVersion > TLS1_3_VERSION) {
    return fail(error, "applyCertPolicy: minVersion must be TLS 1.2 or TLS 1.3");
  }
  if (SSL_CTX_set_min_proto_version(ctx, policy.minVersion) != 1 ||
      SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) != 1) {
    return fail(error, "applyCertPolicy: cannot set TLS version range");
  }
  SSL_CTX_set_verify(ctx, policy.verifyPeer ? SSL_VERIFY_PEER : SSL_VERIFY_NONE, nullptr);
  configureVerifyParam(SSL_CTX_get0_param(ctx), policy, policyVerifyTime(policy),
                       policyNoCheckTime(policy));

  if (!policy.caPem.empty()) {
    X509_STORE* store = X509_STORE_new();
    if (!store) return fail(error, "applyCertPolicy: cannot allocate X509_STORE");
    std::string pemError;
    if (!loadCaPemIntoStore(store, policy.caPem, pemError)) {
      X509_STORE_free(store);
      return fail(error, "applyCertPolicy: " + pemError);
    }
    SSL_CTX_set_cert_store(ctx, store);
  } else if (policy.verifyPeer) {
    croak::loadSystemRootCerts(ctx);
  }
  return true;
}

bool verifyPeerCert(SSL* ssl, const CertPolicy& policy, const std::string& host,
                    std::string* error) {
  if (!ssl) return fail(error, "verifyPeerCert: null SSL");
  if (!policy.verifyPeer) return true;
  if (SSL_version(ssl) < policy.minVersion) {
    return fail(error, "negotiated TLS version is below policy.minVersion");
  }
  std::string ascii;
  std::string idnaError;
  if (!idnaToAsciiHost(host, ascii, idnaError)) return fail(error, idnaError);

  X509_VERIFY_PARAM* param = SSL_get0_param(ssl);
  configureVerifyParam(param, policy, policyVerifyTime(policy), policyNoCheckTime(policy));
  SSL_set_hostflags(ssl, policyHostFlags(policy));
  const bool isIp = isIpLiteral(ascii);
  if (isIp) {
    if (X509_VERIFY_PARAM_set1_ip_asc(param, ascii.c_str()) != 1) {
      return fail(error, "verifyPeerCert: invalid IP '" + ascii + "'");
    }
  } else {
    if (X509_VERIFY_PARAM_set1_host(param, ascii.c_str(), ascii.size()) != 1) {
      return fail(error, "verifyPeerCert: cannot set hostname '" + ascii + "'");
    }
  }

  const long verifyResult = SSL_get_verify_result(ssl);
  if (verifyResult != X509_V_OK) {
    return fail(error, std::string("TLS chain verification failed: ") +
                           X509_verify_cert_error_string(verifyResult));
  }
  X509* leaf = SSL_get_peer_certificate(ssl);
  if (!leaf) return fail(error, "peer did not present a certificate");

  STACK_OF(X509)* intermediates = sk_X509_new_null();
  STACK_OF(X509)* peerChain = SSL_get_peer_cert_chain(ssl);
  if (intermediates && peerChain) {
    for (int i = 0; i < sk_X509_num(peerChain); ++i) {
      X509* c = sk_X509_value(peerChain, i);
      if (X509_cmp(c, leaf) != 0) sk_X509_push(intermediates, c);
    }
  }
  std::string chainError;
  const bool ok = validateCertChain(leaf, intermediates, policy, host, chainError);
  sk_X509_free(intermediates);
  X509_free(leaf);
  if (!ok) return fail(error, chainError);
  return true;
}

}
}
