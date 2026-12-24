#include "curl_parity.h"
#include "detail/base/util.h"
#include <algorithm>
#include <cstdlib>
#include <ctime>

namespace croak {
namespace client {
namespace {

constexpr double kMaxCookieAgeSec = 400.0 * 24.0 * 3600.0;

bool domainMatches(const std::string& host, const std::string& domain) {
  if (host == domain) return true;
  if (host.size() <= domain.size()) return false;
  return host.compare(host.size() - domain.size() - 1, domain.size() + 1, "." + domain) == 0;
}

bool pathMatches(const std::string& reqPath, const std::string& cookiePath) {
  if (reqPath == cookiePath) return true;
  if (reqPath.compare(0, cookiePath.size(), cookiePath) != 0) return false;
  return cookiePath.back() == '/' || reqPath[cookiePath.size()] == '/';
}

std::string defaultPath(const std::string& reqPath) {
  const size_t slash = reqPath.rfind('/');
  if (slash == std::string::npos || slash == 0) return "/";
  return reqPath.substr(0, slash);
}

std::string splitNameValue(const std::string& part, std::string& name, std::string& value) {
  const size_t eq = part.find('=');
  if (eq == std::string::npos) return {};
  name = detail::trim(part.substr(0, eq));
  value = detail::trim(part.substr(eq + 1));
  return name;
}

}

size_t CookieJar::setFromSetCookie(const std::string& setCookie, const std::string& requestHost,
                                   const std::string& requestPath, double nowSec) {
  const double now = nowSec > 0 ? nowSec : detail::nowEpoch();
  prune(now);
  const std::string host = detail::lower(requestHost);
  const std::string reqPath = requestPath.empty() ? "/" : requestPath;

  size_t pos = 0;
  std::vector<std::string> parts;
  while (pos <= setCookie.size()) {
    const size_t semi = setCookie.find(';', pos);
    parts.push_back(setCookie.substr(pos, semi == std::string::npos ? semi : semi - pos));
    if (semi == std::string::npos) break;
    pos = semi + 1;
  }
  if (parts.empty()) return 0;

  Cookie c;
  if (splitNameValue(parts[0], c.name, c.value).empty() || c.name.empty()) return 0;
  c.domain = host;
  c.path = defaultPath(reqPath);
  bool sawDomain = false;

  for (size_t i = 1; i < parts.size(); ++i) {
    std::string attr, val;
    if (parts[i].find('=') == std::string::npos) {
      attr = detail::trim(parts[i]);
    } else {
      splitNameValue(parts[i], attr, val);
    }
    attr = detail::lower(attr);
    if (attr == "domain") {
      sawDomain = true;
      std::string d = detail::lower(val);
      while (!d.empty() && d.front() == '.') d.erase(d.begin());
      if (d.empty() || d.front() == '.' || d.find('/') != std::string::npos) return 0;

      if (d.find('.') == std::string::npos && d != host) return 0;
      if (!domainMatches(host, d)) return 0;
      c.domain = d;
      c.hostOnly = false;
    } else if (attr == "path") {
      if (!val.empty() && val.front() == '/') c.path = val;
    } else if (attr == "secure") {
      c.secure = true;
    } else if (attr == "httponly") {
      c.httpOnly = true;
    } else if (attr == "samesite") {
      const std::string ss = detail::lower(val);
      if (ss == "strict") c.sameSite = 2;
      else if (ss == "lax") c.sameSite = 1;
      else c.sameSite = 0;
    } else if (attr == "max-age") {
      const std::string v = detail::trim(val);
      if (!v.empty() && (v[0] == '-' || std::isdigit(static_cast<unsigned char>(v[0])))) {
        c.hasExpiry = true;
        c.expires = now + static_cast<double>(std::strtol(v.c_str(), nullptr, 10));
      }
    } else if (attr == "expires" && !c.hasExpiry) {
      double exp = 0;
      if (detail::parseHttpDate(val, exp)) {
        c.hasExpiry = true;
        c.expires = exp;
      }
    }
  }
  if (c.name.compare(0, 9, "__Secure-") == 0 && !c.secure) return 0;
  if (c.name.compare(0, 7, "__Host-") == 0 &&
      (!c.secure || sawDomain || c.path != "/")) return 0;
  if (c.hasExpiry) {
    if (c.expires <= now) return 0;
    if (c.expires > now + kMaxCookieAgeSec) c.expires = now + kMaxCookieAgeSec;
  }

  for (Cookie& existing : cookies_) {
    if (existing.name == c.name && existing.domain == c.domain && existing.path == c.path) {
      existing = std::move(c);
      return 1;
    }
  }
  cookies_.push_back(std::move(c));
  return 1;
}

void CookieJar::prune(double nowSec) {
  const double now = nowSec > 0 ? nowSec : detail::nowEpoch();
  cookies_.erase(std::remove_if(cookies_.begin(), cookies_.end(),
                                [now](const Cookie& c) { return c.hasExpiry && c.expires <= now; }),
                 cookies_.end());
}

std::string CookieJar::cookieHeader(const std::string& scheme, const std::string& host,
                                    const std::string& path, bool includeHttpOnly,
                                    double nowSec) const {
  const double now = nowSec > 0 ? nowSec : detail::nowEpoch();
  const bool secure = detail::lower(scheme) == "https";
  const std::string h = detail::lower(host);
  const std::string p = path.empty() ? "/" : path;

  std::vector<const Cookie*> matched;
  for (const Cookie& c : cookies_) {
    if (c.hasExpiry && c.expires <= now) continue;
    if (c.secure && !secure) continue;
    if (c.httpOnly && !includeHttpOnly) continue;
    if (c.hostOnly && h != c.domain) continue;
    if (!domainMatches(h, c.domain)) continue;
    if (!pathMatches(p, c.path)) continue;
    matched.push_back(&c);
  }
  std::stable_sort(matched.begin(), matched.end(), [](const Cookie* a, const Cookie* b) {
    return a->path.size() > b->path.size();
  });
  std::string out;
  for (const Cookie* c : matched) {
    if (!out.empty()) out += "; ";
    out += c->name + "=" + c->value;
  }
  return out;
}

}
}
