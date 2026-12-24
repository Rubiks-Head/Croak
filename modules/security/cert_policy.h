#pragma once

#include <openssl/base.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <cstdint>
#include <string>
#include <vector>

namespace croak {
namespace security {

struct CertPolicy {
  bool verifyPeer = true;
  int minVersion = TLS1_2_VERSION;

  std::vector<std::string> allowedSigAlgs;
  bool requireSAN = true;
  bool allowWildcards = true;

  std::vector<std::string> spkiPins;

  std::string caPem;
  bool allowSelfSigned = false;
  bool checkNotBefore = true;
  bool checkNotAfter = true;

  int64_t verifyTime = 0;
  int maxChainDepth = 10;
};

std::string signatureAlgorithm(const X509* cert);

std::string normalizeSigAlgName(const std::string& name);

bool idnaToAsciiHost(const std::string& host, std::string& ascii, std::string& error);

std::string spkiPinSha256(const X509* cert);

std::string formatCertInfo(const X509* cert);

bool validateCertChain(X509* leaf, STACK_OF(X509)* untrusted, const CertPolicy& policy,
                       const std::string& host, std::string& error);

bool applyCertPolicy(SSL_CTX* ctx, const CertPolicy& policy, std::string* error = nullptr);

bool verifyPeerCert(SSL* ssl, const CertPolicy& policy, const std::string& host,
                    std::string* error = nullptr);

bool loadCaPemIntoStore(X509_STORE* store, const std::string& caPem, std::string& error);
void configureVerifyParam(X509_VERIFY_PARAM* param, const CertPolicy& policy, int64_t now,
                          bool noCheckTime);
int64_t policyVerifyTime(const CertPolicy& policy);
bool policyNoCheckTime(const CertPolicy& policy);
unsigned policyHostFlags(const CertPolicy& policy);
bool isIpLiteral(const std::string& host);
std::string lowerAscii(std::string s);
std::string trimAscii(const std::string& s);
std::string base64EncodeBlock(const uint8_t* data, size_t len);
const char* const* defaultAllowedSigAlgs(size_t& count);

}
}
