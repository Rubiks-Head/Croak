#include "curl_parity.h"
#include "detail/base/util.h"
#include "../../../server/detail/net/common.h"
#include <zlib.h>
#include <algorithm>
#include <cctype>
#include <cstdlib>

namespace croak {
namespace client {
namespace {

std::string removeDotSegments(const std::string& path) {
  const bool leading = !path.empty() && path[0] == '/';
  std::vector<std::string> segs;
  size_t i = leading ? 1 : 0;
  bool lastDot = false;
  while (i <= path.size()) {
    const size_t slash = path.find('/', i);
    const std::string seg = path.substr(i, slash == std::string::npos ? slash : slash - i);
    if (seg == "." || seg == "..") {
      lastDot = true;
      if (seg == ".." && !segs.empty()) segs.pop_back();
    } else if (!seg.empty()) {
      segs.push_back(seg);
      lastDot = false;
    }
    if (slash == std::string::npos) break;
    i = slash + 1;
  }
  std::string out = leading ? "/" : "";
  for (size_t k = 0; k < segs.size(); ++k) {
    if (k) out += '/';
    out += segs[k];
  }
  const bool trailing = lastDot || (!path.empty() && path.back() == '/');
  if (trailing && !segs.empty() && out.back() != '/') out += '/';
  return out.empty() ? "/" : out;
}

std::string authorityOf(const UrlParts& p) {
  std::string a = p.host;
  const uint16_t def = p.scheme == "https" ? 443 : 80;
  if (p.explicitPort && p.port != def) a += ":" + std::to_string(p.port);
  return a;
}

bool inflateStream(const Bytes& in, Bytes& out, int windowBits, std::string& error) {
  z_stream zs{};
  if (inflateInit2(&zs, windowBits) != Z_OK) {
    error = "croak client: inflateInit2 failed";
    return false;
  }
  zs.next_in = const_cast<Bytef*>(in.data());
  zs.avail_in = static_cast<uInt>(in.size());
  uint8_t chunk[16384];
  int ret = Z_OK;
  for (;;) {
    zs.next_out = chunk;
    zs.avail_out = sizeof(chunk);
    ret = inflate(&zs, Z_NO_FLUSH);
    const size_t produced = sizeof(chunk) - zs.avail_out;
    if (produced) out.insert(out.end(), chunk, chunk + produced);
    if (ret == Z_STREAM_END) break;
    if (ret != Z_OK) {
      error = std::string("croak client: inflate failed (") + (zs.msg ? zs.msg : "zlib") + ")";
      inflateEnd(&zs);
      return false;
    }
    if (zs.avail_in == 0 && produced == 0) break;
  }
  inflateEnd(&zs);
  return ret == Z_STREAM_END;
}

}

std::string ClientResponse::header(const std::string& name) const {
  return detail::headerValue(headers, name);
}

Headers ClientResponse::headersNamed(const std::string& name) const {
  Headers out;
  for (const auto& h : headers) {
    if (detail::iequals(h.first, name)) out.push_back(h);
  }
  return out;
}

bool parseUrl(const std::string& raw, UrlParts& out) {
  const std::string s = detail::trim(raw);

  if (!croak::isSafeUriBytes(croak::viewOf(s))) return false;
  const size_t sep = s.find("://");
  if (sep == std::string::npos || sep == 0) return false;
  out = UrlParts{};
  out.scheme = detail::lower(s.substr(0, sep));
  if (!croak::isValidHeaderName(croak::viewOf(out.scheme))) return false;
  if (out.scheme != "http" && out.scheme != "https") return false;

  const size_t authStart = sep + 3;
  size_t end = authStart;
  while (end < s.size() && s[end] != '/' && s[end] != '?' && s[end] != '#') ++end;
  std::string auth = s.substr(authStart, end - authStart);
  const size_t at = auth.rfind('@');
  if (at != std::string::npos) {
    out.userinfo = auth.substr(0, at);
    auth = auth.substr(at + 1);
  }
  std::string portStr;
  if (!auth.empty() && auth.front() == '[') {
    const size_t close = auth.find(']');
    if (close == std::string::npos) return false;
    out.host = auth.substr(1, close - 1);
    if (close + 1 < auth.size()) {
      if (auth[close + 1] != ':') return false;
      portStr = auth.substr(close + 2);
      out.explicitPort = true;
    }
  } else {
    const size_t colon = auth.rfind(':');
    if (colon != std::string::npos) {
      out.host = auth.substr(0, colon);
      portStr = auth.substr(colon + 1);
      out.explicitPort = true;
    } else {
      out.host = auth;
    }
  }
  if (out.host.empty()) return false;
  if (!croak::isValidAuthority(croak::viewOf(auth)) ||
      (at != std::string::npos && !croak::isSafeUriBytes(croak::viewOf(out.userinfo)))) return false;
  out.host = detail::lower(out.host);
  const uint16_t def = out.scheme == "https" ? 443 : 80;
  out.port = def;
  if (out.explicitPort) {
    if (portStr.empty()) return false;
    for (char c : portStr) {
      if (!std::isdigit(static_cast<unsigned char>(c))) return false;
    }
    const long p = std::strtol(portStr.c_str(), nullptr, 10);
    if (p <= 0 || p > 65535) return false;
    out.port = static_cast<uint16_t>(p);
  }
  out.authority = authorityOf(out);
  if (!croak::isValidAuthority(croak::viewOf(out.authority))) return false;

  size_t p = end;
  std::string path;
  while (p < s.size() && s[p] != '?' && s[p] != '#') ++p;
  path = s.substr(end, p - end);
  if (p < s.size() && s[p] == '?') {
    ++p;
    size_t q = p;
    while (q < s.size() && s[q] != '#') ++q;
    out.query = s.substr(p, q - p);
    p = q;
  }
  if (!path.empty() && !croak::isSafeUriBytes(croak::viewOf(path))) return false;
  if (!out.query.empty() && !croak::isSafeUriBytes(croak::viewOf(out.query))) return false;
  out.path = path.empty() ? "/" : removeDotSegments(path);
  return true;
}

std::string resolveLocation(const std::string& baseUrl, const std::string& location) {
  if (!croak::isSafeUriBytes(croak::viewOf(location))) return {};
  UrlParts base;
  if (!parseUrl(baseUrl, base)) return {};
  const size_t hash = location.find('#');
  const std::string loc = hash == std::string::npos ? location : location.substr(0, hash);
  if (loc.empty()) return baseUrl.substr(0, baseUrl.find('#'));

  if (loc.find("://") != std::string::npos) {
    UrlParts abs;
    if (!parseUrl(loc, abs)) return {};
    std::string url = abs.scheme + "://" + abs.authority + abs.path;
    if (!abs.query.empty()) url += "?" + abs.query;
    return url;
  }
  if (loc.size() >= 2 && loc[0] == '/' && loc[1] == '/') {
    UrlParts abs;
    if (!parseUrl(base.scheme + ":" + loc, abs)) return {};
    std::string url = abs.scheme + "://" + abs.authority + abs.path;
    if (!abs.query.empty()) url += "?" + abs.query;
    return url;
  }
  const size_t q = loc.find('?');
  const std::string refPath = q == std::string::npos ? loc : loc.substr(0, q);
  const std::string refQuery = q == std::string::npos ? "" : loc.substr(q);
  if (loc[0] == '/')
    return base.scheme + "://" + base.authority + removeDotSegments(refPath) + refQuery;

  if (refPath.empty()) return base.scheme + "://" + base.authority + base.path + refQuery;
  const size_t slash = base.path.rfind('/');
  const std::string dir = slash == std::string::npos ? "/" : base.path.substr(0, slash + 1);
  return base.scheme + "://" + base.authority + removeDotSegments(dir + refPath) + refQuery;
}

bool decompressBody(const std::string& encoding, const Bytes& in, Bytes& out, std::string& error) {
  const std::string enc = detail::lower(detail::trim(encoding));
  if (enc.empty() || enc == "identity") {
    out = in;
    return true;
  }
  if (enc == "gzip" || enc == "x-gzip") {
    return inflateStream(in, out, 16 + MAX_WBITS, error);
  }
  if (enc == "deflate") {
    std::string ignored;
    Bytes probe;
    if (inflateStream(in, probe, MAX_WBITS, ignored)) {
      out = std::move(probe);
      return true;
    }
    out.clear();
    return inflateStream(in, out, -MAX_WBITS, error);
  }
  error = "croak client: unsupported Content-Encoding '" + encoding + "'";
  return false;
}

void setRange(ClientRequest& req, int64_t start, int64_t end) {
  std::string value = "bytes=";
  if (start < 0) {
    value += std::to_string(start);
  } else {
    value += std::to_string(start) + "-";
    if (end >= start) value += std::to_string(end);
  }
  bool replaced = false;
  for (auto& h : req.headers) {
    if (detail::iequals(h.first, "Range")) { h.second = value; replaced = true; break; }
  }
  if (!replaced) req.headers.emplace_back("Range", value);
}

}
}
