#include "curl_parity.h"
#include "detail/base/util.h"
#include <openssl/rand.h>
#include <cstdio>
#include <map>

namespace croak {
namespace client {
namespace {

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

std::string cnonceHex() {
  uint8_t r[8] = {};
  RAND_bytes(r, sizeof(r));
  return detail::md5Hex(r, sizeof(r)).substr(0, 16);
}

}

std::string basicAuth(const std::string& user, const std::string& pass) {
  return "Basic " + detail::base64Encode(user + ":" + pass);
}

std::string bearerAuth(const std::string& token) { return "Bearer " + token; }

std::string digestAuth(const AuthCredentials& auth, const std::string& challenge,
                       const std::string& method, const std::string& uri, const Bytes& body) {
  if (!detail::startsWith(detail::trim(challenge), "Digest ")) return {};
  const Params p = parseChallengeParams(challenge, challenge.find(' ') + 1);
  const auto realm = p.find("realm");
  const auto nonce = p.find("nonce");
  if (realm == p.end() || nonce == p.end()) return {};

  const std::string ha1Input = auth.username + ":" + realm->second + ":" + auth.password;
  const std::string ha1 = detail::md5Hex(ha1Input.data(), ha1Input.size());
  const std::string qopList = detail::lower(p.count("qop") ? p.at("qop") : "");
  bool useAuth = qopList.find("auth") != std::string::npos;
  bool useAuthInt = !useAuth && qopList.find("auth-int") != std::string::npos;
  const std::string qop = useAuth ? "auth" : (useAuthInt ? "auth-int" : "");

  std::string ha2Input = method + ":" + uri;
  if (useAuthInt) {
    const std::string bodyHash = detail::md5Hex(body.data(), body.size());
    ha2Input += ":" + bodyHash;
  }
  const std::string ha2 = detail::md5Hex(ha2Input.data(), ha2Input.size());

  std::string response;
  std::string extra;
  if (!qop.empty()) {
    const std::string nc = "00000001";
    const std::string cnonce = cnonceHex();
    const std::string input = ha1 + ":" + nonce->second + ":" + nc + ":" + cnonce + ":" + qop + ":" + ha2;
    response = detail::md5Hex(input.data(), input.size());
    extra = ", qop=" + qop + ", nc=" + nc + ", cnonce=" + quoted(cnonce);
  } else {
    const std::string input = ha1 + ":" + nonce->second + ":" + ha2;
    response = detail::md5Hex(input.data(), input.size());
  }
  std::string out = "Digest username=" + quoted(auth.username) +
                    ", realm=" + quoted(realm->second) +
                    ", nonce=" + quoted(nonce->second) +
                    ", uri=" + quoted(uri) + ", response=" + quoted(response) + extra;
  if (p.count("opaque")) out += ", opaque=" + quoted(p.at("opaque"));
  if (p.count("algorithm")) out += ", algorithm=" + p.at("algorithm");
  return out;
}

}
}
