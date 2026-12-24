#include "curl_parity_ext.h"
#include "detail/base/util.h"
#include <openssl/digest.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <map>

namespace croak {
namespace client {
namespace ext {
namespace {

constexpr uint32_t kNegUnicode = 0x00000001;
constexpr uint32_t kNegNtlm = 0x00000200;
constexpr uint32_t kNegOemDomain = 0x00001000;
constexpr uint32_t kNegOemWorkstation = 0x00002000;
constexpr uint32_t kNegAlwaysSign = 0x00008000;
constexpr uint32_t kNegTargetInfo = 0x00800000;
constexpr uint32_t kNegExtSessionSec = 0x00080000;
constexpr uint32_t kNtlmDefaultFlags =
    kNegUnicode | kNegNtlm | kNegAlwaysSign | kNegTargetInfo | kNegExtSessionSec;

void putU16Le(Bytes& b, uint16_t v) {
  b.push_back(static_cast<uint8_t>(v));
  b.push_back(static_cast<uint8_t>(v >> 8));
}
void putU32Le(Bytes& b, uint32_t v) {
  for (int i = 0; i < 4; ++i) b.push_back(static_cast<uint8_t>(v >> (8 * i)));
}
uint16_t getU16Le(const Bytes& b, size_t off) {
  return static_cast<uint16_t>(b[off] | (static_cast<uint16_t>(b[off + 1]) << 8));
}
uint32_t getU32Le(const Bytes& b, size_t off) {
  return static_cast<uint32_t>(b[off]) |
         (static_cast<uint32_t>(b[off + 1]) << 8) |
         (static_cast<uint32_t>(b[off + 2]) << 16) |
         (static_cast<uint32_t>(b[off + 3]) << 24);
}
void putSecBuf(Bytes& b, uint16_t len, uint32_t offset) {
  putU16Le(b, len);
  putU16Le(b, len);
  putU32Le(b, offset);
}
bool secBuf(const Bytes& b, size_t off, std::string& out) {
  if (off + 8 > b.size()) return false;
  const uint16_t len = getU16Le(b, off);
  const uint32_t pos = getU32Le(b, off + 4);
  if (static_cast<size_t>(pos) + len > b.size()) return false;
  out.assign(reinterpret_cast<const char*>(b.data() + pos), len);
  return true;
}

std::string sha256Hex(const void* data, size_t len) {
  uint8_t md[EVP_MAX_MD_SIZE];
  unsigned n = 0;
  if (EVP_Digest(data, len, md, &n, EVP_sha256(), nullptr) != 1 || n == 0) return {};
  static const char* kHex = "0123456789abcdef";
  std::string out;
  out.reserve(n * 2);
  for (unsigned i = 0; i < n; ++i) {
    out.push_back(kHex[md[i] >> 4]);
    out.push_back(kHex[md[i] & 15]);
  }
  return out;
}

using Params = std::map<std::string, std::string>;

Params parseChallengeParams(const std::string& s, size_t from) {
  Params out;
  size_t i = from;
  while (i < s.size()) {
    while (i < s.size() && (std::isspace(static_cast<unsigned char>(s[i])) || s[i] == ',')) ++i;
    const size_t eq = s.find('=', i);
    if (eq == std::string::npos) break;
    const std::string key = detail::lower(detail::trim(s.substr(i, eq - i)));
    i = eq + 1;
    while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i]))) ++i;
    std::string val;
    if (i < s.size() && s[i] == '"') {
      ++i;
      while (i < s.size() && s[i] != '"') {
        if (s[i] == '\\' && i + 1 < s.size()) ++i;
        val.push_back(s[i++]);
      }
      if (i < s.size()) ++i;
    } else {
      const size_t end = s.find(',', i);
      val = detail::trim(s.substr(i, end == std::string::npos ? end : end - i));
      i = end == std::string::npos ? s.size() : end + 1;
    }
    if (!key.empty()) out[key] = val;
  }
  return out;
}

std::string quoted(const std::string& s) {
  std::string out = "\"";
  for (char c : s) {
    if (c == '"' || c == '\\') out.push_back('\\');
    out.push_back(c);
  }
  out.push_back('"');
  return out;
}

Bytes utf16Le(const std::string& ascii, bool upper = false) {
  Bytes out;
  for (char c : ascii) {
    unsigned char u = static_cast<unsigned char>(c);
    if (upper) u = static_cast<unsigned char>(std::toupper(u));
    putU16Le(out, u);
  }
  return out;
}

std::string fromUtf16Le(const std::string& raw) {
  std::string out;
  for (size_t i = 0; i + 1 < raw.size(); i += 2) {
    const uint16_t u = static_cast<uint8_t>(raw[i]) |
                       (static_cast<uint16_t>(static_cast<uint8_t>(raw[i + 1])) << 8);
    if (u < 0x80) out.push_back(static_cast<char>(u));
    else if (u < 0x800) {
      out.push_back(static_cast<char>(0xC0 | (u >> 6)));
      out.push_back(static_cast<char>(0x80 | (u & 0x3F)));
    } else {
      out.push_back(static_cast<char>(0xE0 | (u >> 12)));
      out.push_back(static_cast<char>(0x80 | ((u >> 6) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | (u & 0x3F)));
    }
  }
  return out;
}

Bytes hmacMd5(const Bytes& key, const Bytes& data) {
  uint8_t md[EVP_MAX_MD_SIZE];
  unsigned len = 0;
  if (!HMAC(EVP_md5(), key.data(), static_cast<int>(key.size()),
            data.empty() ? nullptr : data.data(), data.size(), md, &len)) return {};
  return Bytes(md, md + len);
}

Bytes ntowfv2(const std::string& password, const std::string& user, const std::string& domain) {
  const Bytes passUtf16 = utf16Le(password);
  uint8_t md4[EVP_MAX_MD_SIZE];
  unsigned md4Len = 0;
  if (EVP_Digest(passUtf16.data(), passUtf16.size(), md4, &md4Len, EVP_md4(), nullptr) != 1)
    return {};
  Bytes identity = utf16Le(user, true);
  const Bytes dom = utf16Le(domain);
  identity.insert(identity.end(), dom.begin(), dom.end());
  return hmacMd5(Bytes(md4, md4 + md4Len), identity);
}

std::vector<std::string> splitOutsideQuotes(const std::string& s, char sep) {
  std::vector<std::string> out;
  bool quoted = false;
  size_t start = 0;
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '"' && (i == 0 || s[i - 1] != '\\')) quoted = !quoted;
    else if (s[i] == sep && !quoted) {
      out.push_back(detail::trim(s.substr(start, i - start)));
      start = i + 1;
    }
  }
  out.push_back(detail::trim(s.substr(start)));
  return out;
}

bool parseAuthority(const std::string& raw, std::string& host, uint16_t& port) {
  std::string s = detail::trim(raw);
  if (s.empty()) return false;
  if (s.front() == '"' && s.back() == '"' && s.size() >= 2) s = s.substr(1, s.size() - 2);
  s = detail::trim(s);
  if (s.empty()) return false;
  if (s.front() == '[') {
    const size_t close = s.find(']');
    if (close == std::string::npos) return false;
    host = s.substr(1, close - 1);
    const std::string rest = s.substr(close + 1);
    if (rest.empty()) { port = 0; return !host.empty(); }
    if (rest.front() != ':') return false;
    s = rest.substr(1);
  } else {
    const size_t colon = s.find(':');
    if (colon == std::string::npos) { host = s; port = 0; return true; }
    host = s.substr(0, colon);
    s = s.substr(colon + 1);
  }
  if (s.empty()) { port = 0; return !host.empty(); }
  for (char c : s) if (!std::isdigit(static_cast<unsigned char>(c))) return false;
  const long v = std::strtol(s.c_str(), nullptr, 10);
  if (v <= 0 || v > 65535) return false;
  port = static_cast<uint16_t>(v);
  return true;
}

}

bool isTransientStatus(uint16_t status) {
  return status == 429 || status == 502 || status == 503 || status == 504;
}

bool parseRetryAfter(const std::string& value, uint32_t& delayMs, double nowSec) {
  const std::string s = detail::trim(value);
  if (s.empty()) return false;
  if (std::all_of(s.begin(), s.end(), [](char c) { return std::isdigit(static_cast<unsigned char>(c)); })) {
    const double secs = std::strtod(s.c_str(), nullptr);
    if (secs > 86400.0) { delayMs = 86400000u; return true; }
    delayMs = static_cast<uint32_t>(secs * 1000.0);
    return true;
  }
  double epoch = 0;
  if (!detail::parseHttpDate(s, epoch)) return false;
  const double now = nowSec == 0 ? SessionCache::nowEpoch() : nowSec;
  const double wait = std::max(0.0, epoch - now);
  delayMs = static_cast<uint32_t>(std::min(wait, 86400.0) * 1000.0);
  return true;
}

bool shouldRetry(uint16_t status, const Headers& headers, size_t attempt,
                 const RetryPolicy& policy, uint32_t& delayMs, double nowSec) {
  delayMs = 0;
  if (attempt == 0 || attempt >= policy.maxAttempts || !isTransientStatus(status)) return false;
  uint64_t backoff = policy.baseBackoffMs;
  for (size_t i = 1; i < attempt; ++i) {
    backoff = std::min<uint64_t>(backoff * 2, policy.maxBackoffMs);
  }
  uint32_t delay = static_cast<uint32_t>(std::min<uint64_t>(backoff, policy.maxBackoffMs));
  if (policy.honorRetryAfter) {
    for (const auto& ra : detail::headerValues(headers, "Retry-After")) {
      uint32_t parsed = 0;
      if (parseRetryAfter(ra, parsed, nowSec)) { delay = parsed; break; }
    }
  }
  delayMs = delay;
  return true;
}

ClientResponse performWithRetries(const std::function<ClientResponse(size_t)>& attemptFn,
                                  const RetryPolicy& policy, double nowSec) {
  ClientResponse res;
  const size_t maxAttempts = std::max<size_t>(1, policy.maxAttempts);
  for (size_t attempt = 1; attempt <= maxAttempts; ++attempt) {
    res = attemptFn(attempt);
    uint32_t delay = 0;
    if (!shouldRetry(res.status, res.headers, attempt, policy, delay, nowSec)) return res;
    if (policy.onBackoff) policy.onBackoff(delay);
  }
  return res;
}

bool parseAltSvc(const std::string& header, std::vector<AltSvcEntry>& out) {
  for (const auto& item : splitOutsideQuotes(header, ',')) {
    if (item.empty()) continue;
    const size_t eq = item.find('=');
    if (eq == std::string::npos || eq == 0) continue;
    AltSvcEntry e;
    e.protocol = detail::lower(detail::trim(item.substr(0, eq)));
    if (e.protocol.empty()) continue;
    size_t semi = item.find(';', eq + 1);
    std::string authority = detail::trim(item.substr(eq + 1, semi == std::string::npos ? semi : semi - eq - 1));
    if (!parseAuthority(authority, e.host, e.port)) continue;
    while (semi != std::string::npos) {
      const size_t next = item.find(';', semi + 1);
      const std::string param = detail::trim(item.substr(semi + 1, next == std::string::npos ? next : next - semi - 1));
      const size_t peq = param.find('=');
      const std::string key = detail::lower(detail::trim(peq == std::string::npos ? param : param.substr(0, peq)));
      const std::string val = peq == std::string::npos ? "1" : detail::trim(param.substr(peq + 1));
      if (key == "ma" && std::all_of(val.begin(), val.end(),
                                     [](char c) { return std::isdigit(static_cast<unsigned char>(c)); })) {
        e.maxAge = static_cast<uint32_t>(std::min<long>(std::strtol(val.c_str(), nullptr, 10), 0x7fffffff));
      } else if (key == "persist") {
        e.persist = val != "0" && detail::lower(val) != "false";
      }
      semi = next;
    }
    out.push_back(std::move(e));
  }
  return !out.empty();
}

std::string altSvcAuthority(const AltSvcEntry& entry, const std::string& defaultHost,
                            uint16_t defaultPort) {
  const std::string host = entry.host.empty() ? defaultHost : entry.host;
  const uint16_t port = entry.port ? entry.port : defaultPort;
  if (host.empty()) return {};
  std::string out = host.find(':') != std::string::npos ? "[" + host + "]" : host;
  out += ":" + std::to_string(port);
  return out;
}

const AltSvcEntry* selectAltSvc(const std::vector<AltSvcEntry>& entries,
                                const std::vector<std::string>& preference) {
  for (const auto& proto : preference) {
    for (const auto& e : entries) {
      if (detail::lower(proto) == e.protocol && e.maxAge > 0) return &e;
    }
  }
  return nullptr;
}

std::string digestSha256Auth(const std::string& username, const std::string& password,
                             const std::string& challenge, const std::string& method,
                             const std::string& uri, const Bytes& body,
                             const std::string& cnonceOverride) {
  if (!detail::startsWith(detail::trim(challenge), "Digest ")) return {};
  const Params p = parseChallengeParams(challenge, challenge.find(' ') + 1);
  const auto realm = p.find("realm");
  const auto nonce = p.find("nonce");
  if (realm == p.end() || nonce == p.end()) return {};
  const std::string alg = detail::lower(p.count("algorithm") ? p.at("algorithm") : "SHA-256");
  const bool sess = alg == "sha-256-sess";
  if (alg != "sha-256" && !sess) return {};

  std::string cnonce = cnonceOverride;
  if (cnonce.empty()) {
    uint8_t r[8] = {};
    RAND_bytes(r, sizeof(r));
    cnonce = detail::md5Hex(r, sizeof(r)).substr(0, 16);
  }
  const std::string qopList = detail::lower(p.count("qop") ? p.at("qop") : "");
  const bool useAuth = qopList.find("auth") != std::string::npos;
  const bool useAuthInt = !useAuth && qopList.find("auth-int") != std::string::npos;
  const std::string qop = useAuth ? "auth" : (useAuthInt ? "auth-int" : "");

  std::string ha1 = sha256Hex((username + ":" + realm->second + ":" + password).c_str(),
                              username.size() + 1 + realm->second.size() + 1 + password.size());
  if (sess) {
    const std::string in = ha1 + ":" + nonce->second + ":" + cnonce;
    ha1 = sha256Hex(in.data(), in.size());
  }
  std::string ha2Input = method + ":" + uri;
  if (useAuthInt) ha2Input += ":" + sha256Hex(body.data(), body.size());
  const std::string ha2 = sha256Hex(ha2Input.data(), ha2Input.size());

  std::string nc;
  std::string response;
  if (!qop.empty()) {
    nc = "00000001";
    const std::string in = ha1 + ":" + nonce->second + ":" + nc + ":" + cnonce + ":" + qop + ":" + ha2;
    response = sha256Hex(in.data(), in.size());
  } else {
    const std::string in = ha1 + ":" + nonce->second + ":" + ha2;
    response = sha256Hex(in.data(), in.size());
  }
  std::string out = "Digest username=" + quoted(username) +
                    ", realm=" + quoted(realm->second) +
                    ", nonce=" + quoted(nonce->second) +
                    ", uri=" + quoted(uri) +
                    ", algorithm=" + (sess ? "SHA-256-sess" : "SHA-256") +
                    ", response=" + quoted(response);
  if (!qop.empty()) {
    out += ", qop=" + qop + ", nc=" + nc + ", cnonce=" + quoted(cnonce);
  }
  if (p.count("opaque")) out += ", opaque=" + quoted(p.at("opaque"));
  return out;
}

Bytes ntlmType1(const std::string& domain, const std::string& workstation, uint32_t flags) {
  if (flags == 0) flags = kNtlmDefaultFlags;
  std::string dom = detail::lower(domain);
  std::string ws = detail::lower(workstation);
  std::transform(dom.begin(), dom.end(), dom.begin(),
                 [](char c) { return static_cast<char>(std::toupper(static_cast<unsigned char>(c))); });
  std::transform(ws.begin(), ws.end(), ws.begin(),
                 [](char c) { return static_cast<char>(std::toupper(static_cast<unsigned char>(c))); });
  if (!dom.empty()) flags |= kNegOemDomain;
  if (!ws.empty()) flags |= kNegOemWorkstation;
  Bytes out = {'N', 'T', 'L', 'M', 'S', 'S', 'P', 0};
  putU32Le(out, 1);
  putU32Le(out, flags);
  const uint32_t offset = 32;
  putSecBuf(out, static_cast<uint16_t>(dom.size()), offset);
  putSecBuf(out, static_cast<uint16_t>(ws.size()), offset + static_cast<uint32_t>(dom.size()));
  out.insert(out.end(), dom.begin(), dom.end());
  out.insert(out.end(), ws.begin(), ws.end());
  return out;
}

bool parseNtlmType2(const Bytes& msg, NtlmChallenge& out, std::string* error) {
  auto fail = [&](const char* why) {
    if (error) *error = std::string("NTLM Type-2: ") + why;
    return false;
  };
  if (msg.size() < 48) return fail("message too short");
  if (std::memcmp(msg.data(), "NTLMSSP\0", 8) != 0) return fail("bad signature");
  if (getU32Le(msg, 8) != 2) return fail("not a Type-2 message");
  out = NtlmChallenge{};
  out.flags = getU32Le(msg, 20);
  out.serverChallenge.assign(msg.begin() + 24, msg.begin() + 32);
  std::string rawName, rawInfo;
  if (!secBuf(msg, 12, rawName) || !secBuf(msg, 40, rawInfo)) return fail("invalid security buffer");
  const bool unicode = (out.flags & kNegUnicode) != 0;
  out.targetName = unicode ? fromUtf16Le(rawName) : rawName;
  out.targetInfo = rawInfo;
  return true;
}

Bytes ntlmType3(const std::string& username, const std::string& password,
                const std::string& domain, const std::string& workstation,
                const NtlmChallenge& challenge, const Bytes& clientChallenge) {
  Bytes cc = clientChallenge;
  if (cc.size() != 8) cc.assign(8, 'A');
  const Bytes ntlmHash = ntowfv2(password, username, domain);
  if (ntlmHash.empty()) return {};

  const double unixSec = std::chrono::duration<double>(
      std::chrono::system_clock::now().time_since_epoch()).count();
  const uint64_t filetime = static_cast<uint64_t>((unixSec + 11644473600.0) * 10000000.0);
  Bytes blob = {0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
  putU32Le(blob, static_cast<uint32_t>(filetime));
  putU32Le(blob, static_cast<uint32_t>(filetime >> 32));
  blob.insert(blob.end(), cc.begin(), cc.end());
  putU32Le(blob, 0);
  blob.insert(blob.end(), challenge.targetInfo.begin(), challenge.targetInfo.end());
  putU32Le(blob, 0);

  Bytes proofInput = challenge.serverChallenge;
  proofInput.insert(proofInput.end(), blob.begin(), blob.end());
  const Bytes ntProof = hmacMd5(ntlmHash, proofInput);
  Bytes ntResp = ntProof;
  ntResp.insert(ntResp.end(), blob.begin(), blob.end());

  Bytes lmInput = challenge.serverChallenge;
  lmInput.insert(lmInput.end(), cc.begin(), cc.end());
  Bytes lmResp = hmacMd5(ntlmHash, lmInput);
  lmResp.insert(lmResp.end(), cc.begin(), cc.end());

  const Bytes domUtf16 = utf16Le(domain);
  const Bytes userUtf16 = utf16Le(username);
  const Bytes wsUtf16 = utf16Le(workstation);
  Bytes out = {'N', 'T', 'L', 'M', 'S', 'S', 'P', 0};
  putU32Le(out, 3);
  uint32_t offset = 64;
  putSecBuf(out, static_cast<uint16_t>(lmResp.size()), offset); offset += static_cast<uint32_t>(lmResp.size());
  putSecBuf(out, static_cast<uint16_t>(ntResp.size()), offset); offset += static_cast<uint32_t>(ntResp.size());
  putSecBuf(out, static_cast<uint16_t>(domUtf16.size()), offset); offset += static_cast<uint32_t>(domUtf16.size());
  putSecBuf(out, static_cast<uint16_t>(userUtf16.size()), offset); offset += static_cast<uint32_t>(userUtf16.size());
  putSecBuf(out, static_cast<uint16_t>(wsUtf16.size()), offset); offset += static_cast<uint32_t>(wsUtf16.size());
  putSecBuf(out, 0, offset);
  putU32Le(out, kNtlmDefaultFlags);
  out.insert(out.end(), lmResp.begin(), lmResp.end());
  out.insert(out.end(), ntResp.begin(), ntResp.end());
  out.insert(out.end(), domUtf16.begin(), domUtf16.end());
  out.insert(out.end(), userUtf16.begin(), userUtf16.end());
  out.insert(out.end(), wsUtf16.begin(), wsUtf16.end());
  return out;
}

std::string ntlmAuthHeader(const Bytes& type3) {
  return "NTLM " + detail::base64Encode(std::string(type3.begin(), type3.end()));
}

}
}
}
