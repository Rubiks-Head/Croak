#include "curl_parity.h"
#include "detail/net/transport.h"
#include "detail/base/util.h"
#ifdef CROAK_WITH_EXT_CODECS
#include "curl_parity_ext.h"
#endif
#include <algorithm>

namespace croak {
namespace client {
namespace {

struct ProxyConfig {
  bool enabled = false;
  std::string host;
  uint16_t port = 80;
  std::string proxyAuth;
};

const char* httpStatusText(uint16_t status) {
  switch (status) {
    case 200: return "OK";
    case 201: return "Created";
    case 204: return "No Content";
    case 206: return "Partial Content";
    case 301: return "Moved Permanently";
    case 302: return "Found";
    case 303: return "See Other";
    case 304: return "Not Modified";
    case 307: return "Temporary Redirect";
    case 308: return "Permanent Redirect";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 407: return "Proxy Authentication Required";
    case 500: return "Internal Server Error";
    case 502: return "Bad Gateway";
    case 503: return "Service Unavailable";
    default: return "";
  }
}

struct ExchangeResult {
  uint16_t status = 0;
  std::string statusText;
  Headers headers;
  Bytes body;
  std::string error;
};

bool isRedirect(uint16_t status) {
  return status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
}

bool parseProxy(const ClientOptions& opts, ProxyConfig& out, std::string& error) {
  if (opts.proxyUrl.empty()) return true;
  UrlParts p;
  if (!parseUrl(opts.proxyUrl, p) || p.scheme != "http") {
    error = "croak client: proxyUrl must be an http:// URL";
    return false;
  }
  out.enabled = true;
  out.host = p.host;
  out.port = p.port;
  std::string user = opts.proxyUsername;
  std::string pass = opts.proxyPassword;
  if (user.empty() && !p.userinfo.empty()) {
    const size_t colon = p.userinfo.find(':');
    user = detail::urlDecode(p.userinfo.substr(0, colon));
    if (colon != std::string::npos) pass = detail::urlDecode(p.userinfo.substr(colon + 1));
  }
  if (!user.empty()) out.proxyAuth = basicAuth(user, pass);
  return true;
}

bool openTransport(const std::string& host, uint16_t port, const ClientOptions& opts,
                   uint32_t timeoutMs, std::unique_ptr<ClientTransport>& out, std::string& error) {
  out = opts.transportFactory ? opts.transportFactory(host, port, timeoutMs, error)
                              : makeDefaultTransport(host, port, timeoutMs, error);
  return out != nullptr && error.empty();
}

std::string connectRequest(const std::string& authority, const std::string& proxyAuth) {
  std::string req = "CONNECT " + authority + " HTTP/1.1\r\nHost: " + authority + "\r\n";
  if (!proxyAuth.empty()) req += "Proxy-Authorization: " + proxyAuth + "\r\n";
  req += "\r\n";
  return req;
}

bool exchangeOnce(const std::string& url, const std::string& method, const Bytes& body,
                  const Headers& headers, const ClientOptions& opts, uint32_t timeoutMs,
                  const ProxyConfig& proxy, ExchangeResult& out) {
  UrlParts target;
  if (!parseUrl(url, target)) {
    out.error = "croak client: invalid URL " + url;
    return false;
  }
  const std::string connHost = proxy.enabled ? proxy.host : target.host;
  const uint16_t connPort = proxy.enabled ? proxy.port : target.port;
  std::unique_ptr<ClientTransport> t;
  if (!openTransport(connHost, connPort, opts, timeoutMs, t, out.error)) {
    if (out.error.empty()) out.error = "croak client: connection failed";
    return false;
  }

  croak::HttpRequest hreq;
  hreq.method = method;
  hreq.scheme = target.scheme;
  hreq.host = target.authority;
  hreq.path = target.path + (target.query.empty() ? "" : "?" + target.query);
  hreq.headers = headers;
  hreq.body = croak::View(body);

  if (proxy.enabled && target.scheme == "https") {
    const std::string authority = target.host + ":" + std::to_string(target.port);
    const std::string connectWire = connectRequest(authority, proxy.proxyAuth);
    const Bytes raw(connectWire.begin(), connectWire.end());
    if (!detail::sendAll(*t, croak::View(raw))) {
      out.error = t->timedOut() ? detail::timeoutError(timeoutMs) : "croak client: CONNECT send failed";
      return false;
    }
    uint16_t status = 0;
    Headers proxyHeaders;
    Bytes leftover;
    if (!detail::readConnectHead(*t, status, proxyHeaders, leftover, out.error)) {
      if (t->timedOut()) out.error = detail::timeoutError(timeoutMs);
      return false;
    }
    if (status != 200) {
      out.status = status;
      out.headers = std::move(proxyHeaders);
      out.error = "croak client: proxy CONNECT rejected with " + std::to_string(status);
      return false;
    }
    t = detail::wrapPrefix(std::move(t), leftover);
  } else if (proxy.enabled) {
    hreq.path = url;
  }

  if (target.scheme == "https") {
    croak::CroakEngine engine(*t);
    croak::TlsOptions topts;
    topts.host = target.host;
    topts.alpn = opts.alpn;
    topts.verify = opts.verifyTls;
    topts.caPem = opts.caPem;
    std::string err;
    if (!engine.connectTls(topts, err)) {
      out.error = t->timedOut() ? detail::timeoutError(timeoutMs) : err;
      return false;
    }
    const croak::EngineResult r = engine.request(hreq);
    if (!r.error.empty()) {
      out.error = t->timedOut() ? detail::timeoutError(timeoutMs) : r.error;
      return false;
    }
    out.status = r.status;
    out.statusText = r.status >= 100 && r.status < 600 ? httpStatusText(r.status) : "";
    out.headers = std::move(r.headers);
    out.body = std::move(r.body);
    return true;
  }

  croak::HttpResponse resp;
  if (!detail::exchangeHttp(*t, hreq, timeoutMs, resp, out.error)) {
    if (t->timedOut()) out.error = detail::timeoutError(timeoutMs);
    return false;
  }
  out.status = resp.status;
  out.statusText = std::move(resp.statusText);
  out.headers = std::move(resp.headers);
  out.body = std::move(resp.body);
  return true;
}

Headers assembleHeaders(const ClientRequest& req, const Headers& baseHeaders,
                        const ClientOptions& opts, const CookieJar& jar,
                        const UrlParts& target, const std::string& upfrontAuth,
                        const std::string& proxyAuth, const std::string& multipartBoundary) {
  Headers h = baseHeaders;
  auto addIfMissing = [&](const char* name, const std::string& value) {
    if (!value.empty() && !detail::hasHeader(h, name)) h.emplace_back(name, value);
  };
  addIfMissing("User-Agent", "croak-client/1.0");
#ifdef CROAK_WITH_EXT_CODECS
  if (opts.decompress) addIfMissing("Accept-Encoding", "gzip, deflate, br, zstd");
#else
  if (opts.decompress) addIfMissing("Accept-Encoding", "gzip, deflate");
#endif
  addIfMissing("Authorization", upfrontAuth);
  addIfMissing("Proxy-Authorization", proxyAuth);
  if (!multipartBoundary.empty()) {
    addIfMissing("Content-Type", multipartContentType(multipartBoundary));
  }
  if (req.sendCookies) {
    std::string cookie = jar.cookieHeader(target.scheme, target.host, target.path);
    if (!req.extraCookies.empty()) {
      if (!cookie.empty()) cookie += "; ";
      cookie += req.extraCookies;
    }
    if (!cookie.empty()) {
      for (auto& hdr : h) {
        if (detail::iequals(hdr.first, "Cookie")) { hdr.second += "; " + cookie; cookie.clear(); break; }
      }
      addIfMissing("Cookie", cookie);
    }
  }
  return h;
}

void eraseHeader(Headers& h, const char* name) {
  h.erase(std::remove_if(h.begin(), h.end(),
                         [&](const Header& x) { return detail::iequals(x.first, name); }),
          h.end());
}

std::string pathQuery(const UrlParts& p) {
  return p.path + (p.query.empty() ? "" : "?" + p.query);
}

}

ClientResponse perform(const ClientRequest& req, const ClientOptions& opts) {
  ClientResponse res;
  UrlParts initial;
  if (!parseUrl(req.url, initial)) {
    res.error = "croak client: invalid URL " + req.url;
    return res;
  }
  ProxyConfig proxy;
  if (!parseProxy(opts, proxy, res.error)) return res;

  CookieJar localJar;
  CookieJar& jar = req.cookieJar ? *req.cookieJar
                                 : (opts.cookieJar ? *opts.cookieJar : localJar);

  std::string method = req.method.empty() ? "GET" : req.method;
  Bytes body = req.body;
  std::string boundary = req.multipartBoundary;
  if (!req.multipart.empty()) {
    if (boundary.empty()) boundary = makeMultipartBoundary();
    body = buildMultipartBody(req.multipart, boundary);
  }
  Headers headers = req.headers;

  std::string upfrontAuth;
  if (req.auth.kind == AuthCredentials::Kind::Basic) {
    upfrontAuth = basicAuth(req.auth.username, req.auth.password);
  } else if (req.auth.kind == AuthCredentials::Kind::Bearer) {
    upfrontAuth = bearerAuth(req.auth.bearerToken);
  }

  const uint32_t timeoutMs = req.timeoutMs ? req.timeoutMs : opts.timeoutMs;
  std::string currentUrl = req.url;
  size_t hops = 0;
  bool digestSent = false;

  for (;;) {
    UrlParts target;
    if (!parseUrl(currentUrl, target)) { res.error = "croak client: invalid redirect URL"; return res; }
    const Headers wireHeaders = assembleHeaders(req, headers, opts, jar, target,
                                                digestSent ? "" : upfrontAuth,
                                                proxy.proxyAuth, boundary);
    ExchangeResult ex;
    if (!exchangeOnce(currentUrl, method, body, wireHeaders, opts, timeoutMs, proxy, ex)) {
      res.error = std::move(ex.error);
      res.finalUrl = currentUrl;
      res.redirectCount = hops;
      return res;
    }
    for (const auto& sc : detail::headerValues(ex.headers, "Set-Cookie")) {
      jar.setFromSetCookie(sc, target.host, target.path);
    }

    if (ex.status == 401 && req.auth.kind == AuthCredentials::Kind::Digest && !digestSent) {
      const std::string challenge = detail::headerValue(ex.headers, "WWW-Authenticate");
      const std::string authHdr = digestAuth(req.auth, challenge, method, pathQuery(target), body);
      if (!authHdr.empty()) {
        digestSent = true;
        eraseHeader(headers, "Authorization");
        headers.emplace_back("Authorization", authHdr);
        continue;
      }
    }

    const bool redirect = opts.followRedirects && isRedirect(ex.status);
    if (!redirect || hops >= opts.maxRedirects) {
      res.status = ex.status;
      res.statusText = ex.statusText;
      res.headers = std::move(ex.headers);
      res.body = std::move(ex.body);
      res.finalUrl = currentUrl;
      res.redirectCount = hops;
      if (redirect && hops >= opts.maxRedirects) {
        res.error = "croak client: redirect limit (" + std::to_string(opts.maxRedirects) + ") exceeded";
        return res;
      }
      if (opts.decompress) {
        const std::string enc = detail::headerValue(res.headers, "Content-Encoding");
        if (!enc.empty() && !detail::iequals(enc, "identity")) {
          Bytes decoded;
          std::string derr;
#ifdef CROAK_WITH_EXT_CODECS
          const bool decOk = ext::decompressExt(enc, res.body, decoded, derr) ||
                             decompressBody(enc, res.body, decoded, derr);
#else
          const bool decOk = decompressBody(enc, res.body, decoded, derr);
#endif
          if (!decOk) {
            res.error = std::move(derr);
            return res;
          }
          res.body = std::move(decoded);
        }
      }
      return res;
    }

    const std::string location = detail::headerValue(ex.headers, "Location");
    res.redirectChain.push_back({ex.status, location});
    if (location.empty()) {
      res.status = ex.status;
      res.headers = std::move(ex.headers);
      res.body = std::move(ex.body);
      res.finalUrl = currentUrl;
      res.redirectCount = hops;
      return res;
    }
    const std::string nextUrl = resolveLocation(currentUrl, location);
    if (nextUrl.empty()) {
      res.error = "croak client: invalid Location " + location;
      res.finalUrl = currentUrl;
      return res;
    }
    ++hops;
    UrlParts next;
    parseUrl(nextUrl, next);
    if (next.host != target.host || next.port != target.port || next.scheme != target.scheme) {
      eraseHeader(headers, "Authorization");
      digestSent = false;
    }

    if (ex.status == 303 && method != "HEAD") {
      method = "GET";
      body.clear();
      eraseHeader(headers, "Content-Type");
      eraseHeader(headers, "Content-Length");
    } else if ((ex.status == 301 || ex.status == 302) && method == "POST") {
      method = "GET";
      body.clear();
      eraseHeader(headers, "Content-Type");
      eraseHeader(headers, "Content-Length");
    }
    currentUrl = nextUrl;
  }
}

}
}
