#include "cert_policy.h"

#include "croak/tls.h"
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <ctime>
#include <set>

namespace croak {
namespace security {
namespace {

bool pinEqual(const std::string& pin, const std::string& observed) {
  std::string a = lowerAscii(trimAscii(pin));
  std::string b = lowerAscii(trimAscii(observed));
  if (a.compare(0, 7, "sha256/") == 0) a = a.substr(7);
  if (b.compare(0, 7, "sha256/") == 0) b = b.substr(7);
  while (!a.empty() && a.back() == '=') a.pop_back();
  while (!b.empty() && b.back() == '=') b.pop_back();
  return !a.empty() && a == b;
}

X509_STORE* makeStore(const CertPolicy& policy, std::string& error) {
  X509_STORE* store = X509_STORE_new();
  if (!store) { error = "cannot allocate X509_STORE"; return nullptr; }
  if (!policy.caPem.empty()) {
    if (!loadCaPemIntoStore(store, policy.caPem, error)) {
      X509_STORE_free(store);
      return nullptr;
    }
    return store;
  }

  SSL_CTX* tmp = SSL_CTX_new(TLS_client_method());
  if (!tmp) {
    X509_STORE_free(store);
    error = "cannot allocate SSL_CTX for system roots";
    return nullptr;
  }
  croak::loadSystemRootCerts(tmp);
  X509_STORE* system = SSL_CTX_get_cert_store(tmp);
  X509_STORE_up_ref(system);
  SSL_CTX_free(tmp);
  X509_STORE_free(store);
  return system;
}

bool isSelfSigned(X509* cert) {
  if (X509_NAME_cmp(X509_get_subject_name(cert), X509_get_issuer_name(cert)) != 0) return false;
  EVP_PKEY* key = X509_get_pubkey(cert);
  if (!key) return false;
  const int ok = X509_verify(cert, key) == 1;
  EVP_PKEY_free(key);
  return ok;
}

bool checkLeafTimes(X509* leaf, const CertPolicy& policy, int64_t now, std::string& error) {
  if (policy.checkNotBefore &&
      X509_cmp_time_posix(X509_get0_notBefore(leaf), now) > 0) {
    error = "certificate is not yet valid (notBefore)";
    return false;
  }
  if (policy.checkNotAfter &&
      X509_cmp_time_posix(X509_get0_notAfter(leaf), now) < 0) {
    error = "certificate has expired (notAfter)";
    return false;
  }
  return true;
}

bool checkLeafHost(X509* leaf, const std::string& asciiHost, const CertPolicy& policy,
                   std::string& error) {
  int critical = -1;
  GENERAL_NAMES* gens = static_cast<GENERAL_NAMES*>(
      X509_get_ext_d2i(leaf, NID_subject_alt_name, &critical, nullptr));
  const bool hasSan = gens != nullptr && sk_GENERAL_NAME_num(gens) > 0;
  GENERAL_NAMES_free(gens);
  if (policy.requireSAN && !hasSan) {
    error = "requireSAN: leaf certificate has no subjectAltName extension";
    return false;
  }
  const unsigned flags = policyHostFlags(policy);
  const int match = isIpLiteral(asciiHost)
                        ? X509_check_ip_asc(leaf, asciiHost.c_str(), flags)
                        : X509_check_host(leaf, asciiHost.c_str(), asciiHost.size(), flags, nullptr);
  if (match != 1) {
    error = "hostname mismatch for '" + asciiHost + "'; " + formatCertInfo(leaf);
    return false;
  }
  return true;
}

bool checkChainSigAlgs(STACK_OF(X509)* chain, const CertPolicy& policy, std::string& error) {
  std::set<std::string> allowed;
  if (policy.allowedSigAlgs.empty()) {
    size_t count = 0;
    const char* const* defaults = defaultAllowedSigAlgs(count);
    allowed.insert(defaults, defaults + count);
  } else {
    for (const auto& name : policy.allowedSigAlgs) {
      const std::string canon = normalizeSigAlgName(name);
      if (!canon.empty()) allowed.insert(canon);
    }
  }
  for (int i = 0; i < sk_X509_num(chain); ++i) {
    X509* cert = sk_X509_value(chain, i);
    const std::string alg = signatureAlgorithm(cert);
    if (!allowed.count(alg)) {
      error = "signature algorithm '" + alg + "' at chain depth " + std::to_string(i) +
              " is not allowed; " + formatCertInfo(cert);
      return false;
    }
  }
  return true;
}

}

bool loadCaPemIntoStore(X509_STORE* store, const std::string& caPem, std::string& error) {
  BIO* bio = BIO_new_mem_buf(caPem.data(), static_cast<int>(caPem.size()));
  if (!bio) { error = "cannot allocate BIO for caPem"; return false; }
  size_t count = 0;
  X509* cert = nullptr;
  while ((cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr)) != nullptr) {
    ++count;
    if (X509_STORE_add_cert(store, cert) != 1) ERR_clear_error();
    X509_free(cert);
  }
  ERR_clear_error();
  BIO_free(bio);
  if (count == 0) { error = "caPem contains no PEM certificates"; return false; }
  return true;
}

int64_t policyVerifyTime(const CertPolicy& policy) {
  return policy.verifyTime ? policy.verifyTime : static_cast<int64_t>(std::time(nullptr));
}

bool policyNoCheckTime(const CertPolicy& policy) {
  return !policy.checkNotBefore || !policy.checkNotAfter;
}

unsigned policyHostFlags(const CertPolicy& policy) {
  unsigned flags = X509_CHECK_FLAG_NEVER_CHECK_SUBJECT;
  if (!policy.allowWildcards) flags |= X509_CHECK_FLAG_NO_WILDCARDS;
  return flags;
}

bool isIpLiteral(const std::string& host) {
  if (host.find(':') != std::string::npos) return true;
  return !host.empty() && host.find_first_not_of("0123456789.") == std::string::npos;
}

void configureVerifyParam(X509_VERIFY_PARAM* param, const CertPolicy& policy, int64_t now,
                          bool noCheckTime) {
  X509_VERIFY_PARAM_set_purpose(param, X509_PURPOSE_SSL_SERVER);
  X509_VERIFY_PARAM_set_depth(param, policy.maxChainDepth);
  X509_VERIFY_PARAM_set_time_posix(param, now);
  X509_VERIFY_PARAM_set_hostflags(param, policyHostFlags(policy));
  unsigned long flags = X509_V_FLAG_PARTIAL_CHAIN;
  if (noCheckTime) flags |= X509_V_FLAG_NO_CHECK_TIME;
  X509_VERIFY_PARAM_set_flags(param, flags);
}

bool validateCertChain(X509* leaf, STACK_OF(X509)* untrusted, const CertPolicy& policy,
                       const std::string& host, std::string& error) {
  error.clear();
  if (!leaf) { error = "missing leaf certificate"; return false; }
  const int64_t now = policyVerifyTime(policy);
  std::string asciiHost;
  if (!idnaToAsciiHost(host, asciiHost, error)) return false;
  if (!checkLeafHost(leaf, asciiHost, policy, error)) return false;

  const bool noCheckTime = policyNoCheckTime(policy);
  X509_STORE* store = makeStore(policy, error);
  if (!store) return false;
  X509_STORE_CTX* vctx = X509_STORE_CTX_new();
  if (!vctx) {
    X509_STORE_free(store);
    error = "cannot allocate X509_STORE_CTX";
    return false;
  }
  bool ok = X509_STORE_CTX_init(vctx, store, leaf, untrusted) == 1;
  if (ok) {
    X509_VERIFY_PARAM* param = X509_STORE_CTX_get0_param(vctx);
    configureVerifyParam(param, policy, now, noCheckTime);
    if (isIpLiteral(asciiHost)) {
      ok = X509_VERIFY_PARAM_set1_ip_asc(param, asciiHost.c_str()) == 1;
      if (!ok) error = "invalid IP address '" + asciiHost + "'";
    } else {
      ok = X509_VERIFY_PARAM_set1_host(param, asciiHost.c_str(), asciiHost.size()) == 1;
      if (!ok) error = "cannot configure hostname check";
    }
  }
  if (ok) {
    ERR_clear_error();
    ok = X509_verify_cert(vctx) == 1;
    if (!ok) {
      error = "certificate verification failed: " +
              std::string(X509_verify_cert_error_string(X509_STORE_CTX_get_error(vctx))) +
              " (depth " + std::to_string(X509_STORE_CTX_get_error_depth(vctx)) + ")";
    }
  }
  STACK_OF(X509)* chain = ok ? X509_STORE_CTX_get0_chain(vctx) : nullptr;
  if (ok && chain && sk_X509_num(chain) > 0) {
    if (noCheckTime) {
      for (int i = 0; i < sk_X509_num(chain); ++i) {
        X509* c = sk_X509_value(chain, i);
        if (policy.checkNotBefore && X509_cmp_time_posix(X509_get0_notBefore(c), now) > 0) {
          ok = false; error = "certificate is not yet valid (notBefore) at depth " +
                              std::to_string(i);
          break;
        }
        if (policy.checkNotAfter && X509_cmp_time_posix(X509_get0_notAfter(c), now) < 0) {
          ok = false; error = "certificate has expired (notAfter) at depth " +
                              std::to_string(i);
          break;
        }
      }
    }
    if (ok) ok = checkChainSigAlgs(chain, policy, error);
    if (ok && !policy.allowSelfSigned && isSelfSigned(leaf)) {
      ok = false;
      error = "self-signed leaf certificate rejected; " + formatCertInfo(leaf);
    }
    if (ok && !policy.spkiPins.empty()) {
      const std::string pin = spkiPinSha256(leaf);
      bool pinned = false;
      for (const auto& want : policy.spkiPins) if (pinEqual(want, pin)) pinned = true;
      if (!pinned) {
        ok = false;
        error = "SPKI pin mismatch; observed sha256/" + pin;
      }
    }
    if (ok && !checkLeafTimes(leaf, policy, now, error)) ok = false;
  } else if (ok) {
    ok = false;
    error = "verified chain is empty";
  }
  X509_STORE_CTX_free(vctx);
  X509_STORE_free(store);
  ERR_clear_error();
  return ok;
}

}
}
