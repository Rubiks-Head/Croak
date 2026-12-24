#include "cert_policy.h"

#include <openssl/base64.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/x509v3.h>
#include <algorithm>
#include <cctype>
#include <cstring>
#include <vector>

namespace croak {
namespace security {
namespace {

const char* kDefaultSigAlgs[] = {
    "RSA-SHA256", "RSA-SHA384", "RSA-SHA512",
    "ECDSA-SHA256", "ECDSA-SHA384", "ECDSA-SHA512",
    "RSA-PSS-SHA256", "RSA-PSS-SHA384", "RSA-PSS-SHA512",
    "ED25519", "ED448",
};

std::string digestName(int nid) {
  switch (nid) {
    case NID_sha256: return "SHA256";
    case NID_sha384: return "SHA384";
    case NID_sha512: return "SHA512";
    default: return {};
  }
}

char punycodeDigit(uint32_t d) {
  return static_cast<char>(d < 26 ? 'a' + d : '0' + (d - 26));
}

uint32_t punycodeAdapt(uint32_t delta, uint32_t numPoints, bool firstTime) {
  delta = firstTime ? delta / 700 : delta / 2;
  delta += delta / numPoints;
  uint32_t k = 0;
  while (delta > ((36 - 1) * 26) / 2) {
    delta /= 36 - 1;
    k += 36;
  }
  return k + ((36 - 1 + 1) * delta) / (delta + 38);
}

bool decodeUtf8(const std::string& s, std::vector<uint32_t>& cps) {
  size_t i = 0;
  while (i < s.size()) {
    const uint8_t b0 = static_cast<uint8_t>(s[i]);
    uint32_t cp = 0;
    size_t extra = 0;
    if (b0 < 0x80) {
      cp = b0;
    } else if ((b0 & 0xe0) == 0xc0) {
      cp = b0 & 0x1f; extra = 1;
    } else if ((b0 & 0xf0) == 0xe0) {
      cp = b0 & 0x0f; extra = 2;
    } else if ((b0 & 0xf8) == 0xf0) {
      cp = b0 & 0x07; extra = 3;
    } else {
      return false;
    }
    if (i + extra >= s.size()) return false;
    for (size_t j = 1; j <= extra; ++j) {
      const uint8_t b = static_cast<uint8_t>(s[i + j]);
      if ((b & 0xc0) != 0x80) return false;
      cp = (cp << 6) | (b & 0x3f);
    }
    if ((extra == 1 && cp < 0x80) || (extra == 2 && cp < 0x800) ||
        (extra == 3 && cp < 0x10000) || cp > 0x10ffff ||
        (cp >= 0xd800 && cp <= 0xdfff)) {
      return false;
    }
    if (cp < 0x20 || cp == 0x7f) return false;
    cps.push_back(cp);
    i += extra + 1;
  }
  return !cps.empty();
}

bool validLdh(const std::string& label) {
  if (label.empty() || label.size() > 63) return false;
  if (label[0] == '-' || label.back() == '-') return false;
  for (char c : label) {
    const unsigned char u = static_cast<unsigned char>(c);
    if (!std::isalnum(u) && c != '-') return false;
  }
  return true;
}

bool punycodeEncodeLabel(const std::string& utf8, std::string& aLabel) {
  std::vector<uint32_t> cps;
  if (!decodeUtf8(utf8, cps)) return false;
  std::string basic;
  for (uint32_t cp : cps) {
    if (cp < 0x80) basic.push_back(static_cast<char>(cp));
  }
  uint32_t n = 128, delta = 0, bias = 72;
  std::string out = basic;
  if (!basic.empty()) out.push_back('-');
  const size_t basicLen = basic.size();
  size_t handled = basicLen;
  while (handled < cps.size()) {
    uint32_t m = 0x10ffff;
    for (uint32_t cp : cps) if (cp >= n && cp < m) m = cp;
    if (m - n > (0xffffffffu - delta) / (handled + 1)) return false;
    delta += (m - n) * static_cast<uint32_t>(handled + 1);
    n = m;
    for (uint32_t cp : cps) {
      if (cp < n) {
        if (++delta == 0) return false;
      } else if (cp == n) {
        uint32_t q = delta;
        for (uint32_t k = 36;; k += 36) {
          const uint32_t t = k <= bias ? 1 : (k >= bias + 26 ? 26 : k - bias);
          if (q < t) break;
          out.push_back(punycodeDigit(t + (q - t) % (36 - t)));
          q = (q - t) / (36 - t);
        }
        out.push_back(punycodeDigit(q));
        bias = punycodeAdapt(delta, static_cast<uint32_t>(handled + 1), basicLen == handled);
        delta = 0;
        ++handled;
      }
    }
    ++delta;
    ++n;
  }
  aLabel = "xn--" + lowerAscii(out);
  return validLdh(aLabel);
}

}

std::string lowerAscii(std::string s) {
  for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

std::string trimAscii(const std::string& s) {
  size_t a = 0, b = s.size();
  while (a < b && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
  while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
  return s.substr(a, b - a);
}

std::string base64EncodeBlock(const uint8_t* data, size_t len) {
  if (len == 0) return {};
  const size_t outLen = ((len + 2) / 3) * 4;
  std::string out(outLen + 1, '\0');
  const size_t written = EVP_EncodeBlock(reinterpret_cast<uint8_t*>(&out[0]), data, len);
  out.resize(written);
  return out;
}

const char* const* defaultAllowedSigAlgs(size_t& count) {
  count = sizeof(kDefaultSigAlgs) / sizeof(kDefaultSigAlgs[0]);
  return kDefaultSigAlgs;
}

std::string normalizeSigAlgName(const std::string& raw) {
  const std::string s = lowerAscii(trimAscii(raw));
  static const struct { const char* from; const char* to; } kAliases[] = {
      {"sha256withrsaencryption", "RSA-SHA256"}, {"rsa-sha256", "RSA-SHA256"},
      {"sha384withrsaencryption", "RSA-SHA384"}, {"rsa-sha384", "RSA-SHA384"},
      {"sha512withrsaencryption", "RSA-SHA512"}, {"rsa-sha512", "RSA-SHA512"},
      {"sha1withrsaencryption", "RSA-SHA1"},     {"rsa-sha1", "RSA-SHA1"},
      {"md5withrsaencryption", "RSA-MD5"},       {"rsa-md5", "RSA-MD5"},
      {"ecdsa-with-sha256", "ECDSA-SHA256"},     {"ecdsa-sha256", "ECDSA-SHA256"},
      {"ecdsa-with-sha384", "ECDSA-SHA384"},     {"ecdsa-sha384", "ECDSA-SHA384"},
      {"ecdsa-with-sha512", "ECDSA-SHA512"},     {"ecdsa-sha512", "ECDSA-SHA512"},
      {"ecdsa-with-sha1", "ECDSA-SHA1"},         {"ecdsa-sha1", "ECDSA-SHA1"},
      {"rsa-pss-sha256", "RSA-PSS-SHA256"},      {"rsassapss-sha256", "RSA-PSS-SHA256"},
      {"rsa-pss-sha384", "RSA-PSS-SHA384"},      {"rsassapss-sha384", "RSA-PSS-SHA384"},
      {"rsa-pss-sha512", "RSA-PSS-SHA512"},      {"rsassapss-sha512", "RSA-PSS-SHA512"},
      {"ed25519", "ED25519"},                    {"ed448", "ED448"},
  };
  for (const auto& a : kAliases) {
    if (s == a.from) return a.to;
  }
  return {};
}

std::string signatureAlgorithm(const X509* cert) {
  if (!cert) return {};
  const ASN1_BIT_STRING* sig = nullptr;
  const X509_ALGOR* alg = nullptr;
  X509_get0_signature(&sig, &alg, cert);
  if (!alg) return {};
  const ASN1_OBJECT* obj = nullptr;
  int ptype = V_ASN1_UNDEF;
  const void* pval = nullptr;
  X509_ALGOR_get0(&obj, &ptype, &pval, alg);
  const int nid = OBJ_obj2nid(obj);
  switch (nid) {
    case NID_sha256WithRSAEncryption: return "RSA-SHA256";
    case NID_sha384WithRSAEncryption: return "RSA-SHA384";
    case NID_sha512WithRSAEncryption: return "RSA-SHA512";
    case NID_sha1WithRSAEncryption: return "RSA-SHA1";
    case NID_md5WithRSAEncryption: return "RSA-MD5";
    case NID_ecdsa_with_SHA256: return "ECDSA-SHA256";
    case NID_ecdsa_with_SHA384: return "ECDSA-SHA384";
    case NID_ecdsa_with_SHA512: return "ECDSA-SHA512";
    case NID_ecdsa_with_SHA1: return "ECDSA-SHA1";
    case NID_ED25519: return "ED25519";
    case NID_ED448: return "ED448";
    case NID_rsassaPss: {
      if (ptype != V_ASN1_SEQUENCE || !pval) return "RSA-PSS-UNSPECIFIED";
      const auto* type = static_cast<const ASN1_TYPE*>(pval);
      if (!type->value.sequence) return "RSA-PSS-UNSPECIFIED";
      const uint8_t* p = type->value.sequence->data;
      RSA_PSS_PARAMS* params = d2i_RSA_PSS_PARAMS(nullptr, &p, type->value.sequence->length);
      if (!params) return "RSA-PSS-UNSPECIFIED";
      const ASN1_OBJECT* hashObj = nullptr;
      X509_ALGOR_get0(&hashObj, nullptr, nullptr, params->hashAlgorithm);
      const std::string digest = hashObj ? digestName(OBJ_obj2nid(hashObj)) : std::string();
      RSA_PSS_PARAMS_free(params);
      return digest.empty() ? "RSA-PSS-UNSUPPORTED" : "RSA-PSS-" + digest;
    }
    default: {
      char buf[128] = {};
      OBJ_obj2txt(buf, sizeof(buf), obj, 0);
      return buf[0] ? buf : "UNKNOWN";
    }
  }
}

bool idnaToAsciiHost(const std::string& host, std::string& ascii, std::string& error) {
  ascii.clear();
  std::string normalized;
  normalized.reserve(host.size());
  for (size_t i = 0; i < host.size();) {
    const unsigned char c = static_cast<unsigned char>(host[i]);
    const unsigned char c1 = i + 1 < host.size()
                                 ? static_cast<unsigned char>(host[i + 1]) : 0;
    const unsigned char c2 = i + 2 < host.size()
                                 ? static_cast<unsigned char>(host[i + 2]) : 0;

    if (c == 0xe3 && c1 == 0x80 && c2 == 0x82) {
      normalized.push_back('.'); i += 3;
    } else if (c == 0xef &&
               ((c1 == 0xbc && c2 == 0x8e) || (c1 == 0xbd && c2 == 0xa1))) {
      normalized.push_back('.'); i += 3;
    } else {
      normalized.push_back(host[i++]);
    }
  }
  while (!normalized.empty() && normalized.back() == '.') normalized.pop_back();
  if (normalized.empty() || normalized.size() > 253) {
    error = "invalid hostname length";
    return false;
  }
  size_t start = 0;
  while (start <= normalized.size()) {
    const size_t dot = normalized.find('.', start);
    const std::string label = normalized.substr(start, dot == std::string::npos ? dot : dot - start);
    bool nonAscii = false;
    for (unsigned char c : label) if (c >= 0x80) nonAscii = true;
    if (!nonAscii) {
      if (!validLdh(lowerAscii(label))) {
        error = "invalid DNS label in hostname '" + host + "'";
        return false;
      }
      ascii += lowerAscii(label);
    } else {
      std::string aLabel;
      if (!punycodeEncodeLabel(label, aLabel)) {
        error = "IDNA conversion failed for hostname '" + host + "'";
        return false;
      }
      ascii += aLabel;
    }
    if (dot == std::string::npos) break;
    ascii.push_back('.');
    start = dot + 1;
  }
  if (ascii.size() > 253) { error = "IDNA hostname too long"; return false; }
  return true;
}

std::string spkiPinSha256(const X509* cert) {
  if (!cert) return {};
  uint8_t md[EVP_MAX_MD_SIZE];
  unsigned len = 0;
  if (X509_pubkey_digest(cert, EVP_sha256(), md, &len) != 1 || len == 0) return {};
  return base64EncodeBlock(md, len);
}

std::string formatCertInfo(const X509* cert) {
  if (!cert) return "<no certificate>";
  BIO* bio = BIO_new(BIO_s_mem());
  if (!bio) return "<out of memory>";
  X509_NAME_print_ex(bio, X509_get_subject_name(cert), 0, XN_FLAG_RFC2253);
  char* subject = nullptr;
  const long slen = BIO_get_mem_data(bio, &subject);
  std::string subj(subject, slen > 0 ? static_cast<size_t>(slen) : 0);
  BIO_free(bio);

  char issuerBuf[256] = {};
  X509_NAME_oneline(X509_get_issuer_name(cert), issuerBuf, sizeof(issuerBuf));
  BIGNUM* bn = ASN1_INTEGER_to_BN(X509_get_serialNumber(const_cast<X509*>(cert)), nullptr);
  char* hex = bn ? BN_bn2hex(bn) : nullptr;
  std::string serial = hex ? hex : "?";
  OPENSSL_free(hex);
  BN_free(bn);

  BIO* t1 = BIO_new(BIO_s_mem());
  BIO* t2 = BIO_new(BIO_s_mem());
  std::string nb = "?", na = "?";
  if (t1 && t2) {
    if (ASN1_TIME_print(t1, X509_get0_notBefore(cert)) == 1) {
      char* p = nullptr; const long n = BIO_get_mem_data(t1, &p);
      if (n > 0) nb.assign(p, static_cast<size_t>(n));
    }
    if (ASN1_TIME_print(t2, X509_get0_notAfter(cert)) == 1) {
      char* p = nullptr; const long n = BIO_get_mem_data(t2, &p);
      if (n > 0) na.assign(p, static_cast<size_t>(n));
    }
  }
  BIO_free(t1);
  BIO_free(t2);
  return "subject=" + subj + " issuer=" + issuerBuf + " serial=" + serial +
         " notBefore=" + nb + " notAfter=" + na +
         " sigalg=" + signatureAlgorithm(cert) + " spki-sha256=" + spkiPinSha256(cert);
}

}
}
