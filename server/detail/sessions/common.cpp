#include "detail/sessions/sessions.h"

#include <cctype>

namespace croak {
namespace relay {

std::string lower(const std::string& s) {
  std::string out = s;
  for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return out;
}

bool iequals(const std::string& a, const char* b) { return lower(a) == b; }

bool connectOrigin(const std::string& host, uint16_t port, bool https,
                   const std::string& alpnList, uint32_t timeoutMs, const SharedTls& cfg,
                   Connected& out, std::string& error) {
  auto sock = std::make_unique<SocketTransport>();
  if (!sock->connect(host, port, timeoutMs, error)) return false;
  out.sock = std::move(sock);
  out.authority = host + (port == (https ? 443 : 80) ? "" : ":" + std::to_string(port));
  if (!https) return true;
  out.tls = croak::makeBoringSslSession(*out.sock);
  const croak::TlsOptions opts = cfg.optionsFor(host, alpnList);
  if (!out.tls->handshake(opts)) {
    error = out.tls->lastError().empty() ? "relay: TLS handshake failed" : out.tls->lastError();
    return false;
  }
  out.alpn = out.tls->alpn();
  return true;
}

Bytes serializeH1(const UrlSpec& u, const UpstreamRequest& req) {

  if (!isValidHeaderName(viewOf(req.method)) ||
      !isValidRequestTarget(viewOf(u.path)) ||
      (!u.query.empty() && !isSafeUriBytes(viewOf(u.query))) ||
      !isValidAuthority(viewOf(u.authority))) {
    return {};
  }
  Headers headers;
  if (!sanitizeHeaders(req.headers, headers)) return {};

  Bytes wire;
  auto add = [&](const char* s) { append(wire, s); };
  add(req.method.c_str());
  add(" ");
  append(wire, u.path.c_str());
  if (!u.query.empty()) { add("?"); append(wire, u.query.c_str()); }
  add(" HTTP/1.1\r\nHost: ");
  append(wire, u.authority.c_str());
  add("\r\n");
  for (const auto& [name, value] : headers) {
    if (isHopHeader(name) || iequals(name, "content-length")) continue;
    append(wire, name.c_str());
    add(": ");
    append(wire, value.c_str());
    add("\r\n");
  }
  if (!req.body.empty()) {
    add("Content-Length: ");
    add(std::to_string(req.body.size()).c_str());
    add("\r\n");
  }
  add("Connection: keep-alive\r\n\r\n");
  append(wire, req.body);
  return wire;
}

UpstreamHead headOf(const UpstreamResponse& r) {
  UpstreamHead h;
  h.status = r.status;
  h.statusText = r.statusText;
  h.headers = r.headers;
  return h;
}

}
}
