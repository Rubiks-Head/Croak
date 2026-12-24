#include "detail/ws/ws_client.h"

#include <openssl/err.h>
#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>

namespace croak {
namespace relay {
namespace {

std::string lower(std::string s) {
  for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

std::string opensslError() {
  char buf[256] = {};
  ERR_error_string_n(ERR_get_error(), buf, sizeof(buf));
  return buf;
}

bool readByte(croak::ByteTransport& t, uint8_t& b) {
  return t.recv(&b, 1) == 1;
}

bool isForbiddenWsHeaderStrict(const std::string& name) {
  static const char* kForbidden[] = {
      "host", "connection", "keep-alive", "transfer-encoding", "upgrade",
      "proxy-connection", "te", "trailer", "content-length",
      "sec-websocket-key", "sec-websocket-version", "sec-websocket-accept",
      "sec-websocket-protocol", "sec-websocket-extensions"};
  const std::string l = lower(name);
  for (const char* h : kForbidden) if (l == h) return true;
  return false;
}

}

bool SslByteTransport::send(View data) {
  size_t off = 0;
  while (off < data.size) {
    ERR_clear_error();
    const int n = SSL_write(ssl_, data.data + off,
                            static_cast<int>(data.size - off > INT32_MAX ? INT32_MAX : data.size - off));
    if (n <= 0) return false;
    off += static_cast<size_t>(n);
  }
  return true;
}

int SslByteTransport::recv(uint8_t* dst, size_t max) {
  ERR_clear_error();
  const int n = SSL_read(ssl_, dst, static_cast<int>(max > INT32_MAX ? INT32_MAX : max));
  if (n > 0) return n;
  const int err = SSL_get_error(ssl_, n);
  if (err == SSL_ERROR_ZERO_RETURN) return 0;
  return -1;
}

WsClient::WsClient(const SharedTls& tls) : tls_(tls) {}
WsClient::~WsClient() { close(); }

void WsClient::abort() {
  if (framing_) framing_->close();
  sock_.shutdown();
}

bool WsClient::sendClose(uint16_t code, const std::string& reason) {
  if (!framing_ || framing_->closed()) return false;
  Bytes body{static_cast<uint8_t>(code >> 8), static_cast<uint8_t>(code)};
  append(body, reason.c_str());
  return framing_->writeFrame(0x8, View(body));
}

void WsClient::close(uint16_t code, const std::string& reason) {
  if (framing_ && !framing_->closed()) {
    sendClose(code, reason);
    framing_->close();
  }
  sock_.shutdown();
  if (ssl_) { SSL_free(ssl_); ssl_ = nullptr; }
  sslTransport_.reset();
  framing_.reset();
  sock_.close();
}

bool WsClient::connect(const std::string& url, const WsClientOptions& opts, std::string& error) {
  UrlSpec u;
  if (!parseTargetUrl(url, u) || (u.scheme != "ws" && u.scheme != "wss") ||
      !isSafeUrl(viewOf(url)) || !isValidAuthority(viewOf(u.authority)) ||
      !isValidRequestTarget(viewOf(u.path)) ||
      (!u.query.empty() && !isSafeUriBytes(viewOf(u.query)))) {
    error = "WS client: URL must be a safe ws: or wss: URL";
    return false;
  }
  for (const auto& proto : opts.protocols) {
    if (!isValidHeaderName(viewOf(proto))) {
      error = "WS client: invalid subprotocol token";
      return false;
    }
  }
  croak::Headers safeHeaders;
  for (const auto& [name, value] : opts.headers) {
    if (isForbiddenWsHeaderStrict(name)) {
      error = "WS client: forbidden upgrade header";
      return false;
    }
  }
  if (!sanitizeHeaders(opts.headers, safeHeaders)) {
    error = "WS client: invalid request header";
    return false;
  }
  if (!sock_.connect(u.host, u.port, opts.timeoutMs, error)) return false;
  croak::ByteTransport* wire = &sock_;

  if (u.scheme == "wss") {
    ssl_ = tls_.newClientSsl(u.host, sock_);
    if (!ssl_) { error = "WS client: BoringSSL context error"; return false; }
    ERR_clear_error();
    if (SSL_connect(ssl_) != 1) { error = "WS client TLS: " + opensslError(); return false; }
    sslTransport_ = std::make_unique<SslByteTransport>(ssl_);
    wire = sslTransport_.get();
  }

  uint8_t rawKey[16];
  if (!randomBytes(rawKey, sizeof(rawKey))) { error = "WS client: RAND_bytes failed"; return false; }
  const std::string key = base64(rawKey, sizeof(rawKey));
  std::string target = u.path;
  if (!u.query.empty()) target += "?" + u.query;
  std::string req = "GET " + target + " HTTP/1.1\r\n"
                    "Host: " + u.authority + "\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    "Sec-WebSocket-Key: " + key + "\r\n"
                    "Sec-WebSocket-Version: 13\r\n";
  if (!opts.protocols.empty()) {
    req += "Sec-WebSocket-Protocol: ";
    for (size_t i = 0; i < opts.protocols.size(); ++i) {
      if (i) req += ", ";
      req += opts.protocols[i];
    }
    req += "\r\n";
  }
  for (const auto& [name, value] : safeHeaders) {
    req += name + ": " + value + "\r\n";
  }
  req += "\r\n";
  if (!wire->send(View(reinterpret_cast<const uint8_t*>(req.data()), req.size()))) {
    error = "WS client: handshake send failed";
    return false;
  }

  Bytes head;
  uint8_t b = 0;
  size_t headEnd = SIZE_MAX;
  while (head.size() < 65536) {
    if (!readByte(*wire, b)) { error = "WS client: handshake read failed"; return false; }
    head.push_back(b);
    if (head.size() >= 4 && head[head.size() - 4] == '\r' &&
        head[head.size() - 3] == '\n' && head[head.size() - 2] == '\r' && b == '\n') {
      headEnd = head.size();
      break;
    }
  }
  if (headEnd == SIZE_MAX) { error = "WS client: handshake too large"; return false; }
  const std::string text(reinterpret_cast<const char*>(head.data()), headEnd);
  const size_t lineEnd = text.find("\r\n");
  if (lineEnd == std::string::npos || text.compare(0, 12, "HTTP/1.1 101") != 0) {
    error = "WS client: handshake rejected (" + text.substr(0, lineEnd == std::string::npos ? 0 : lineEnd) + ")";
    return false;
  }
  std::map<std::string, std::string> headers;
  for (size_t pos = lineEnd + 2; pos < text.size();) {
    const size_t e = text.find("\r\n", pos);
    if (e == std::string::npos || e == pos) break;
    const std::string line = text.substr(pos, e - pos);
    const size_t colon = line.find(':');
    if (colon == std::string::npos ||
        !isValidHeaderName(viewOf(line.substr(0, colon)))) {
      error = "WS client: invalid 101 response headers";
      return false;
    }
    std::string val = line.substr(colon + 1);
    size_t a = 0, z = val.size();
    while (a < z && std::isspace(static_cast<unsigned char>(val[a]))) ++a;
    while (z > a && std::isspace(static_cast<unsigned char>(val[z - 1]))) --z;
    val = val.substr(a, z - a);
    if (!isValidHeaderValue(viewOf(val))) {
      error = "WS client: invalid 101 response headers";
      return false;
    }
    headers[lower(line.substr(0, colon))] = val;
    pos = e + 2;
  }
  auto upgrade = headers.find("upgrade");
  auto accept = headers.find("sec-websocket-accept");
  if (upgrade == headers.end() || lower(upgrade->second).find("websocket") == std::string::npos ||
      accept == headers.end() || accept->second != wsAcceptKey(key)) {
    error = "WS client: invalid 101 response headers";
    return false;
  }
  protocol_ = headers.count("sec-websocket-protocol") ? headers["sec-websocket-protocol"] : "";
  extensions_ = headers.count("sec-websocket-extensions") ? headers["sec-websocket-extensions"] : "";
  framing_ = std::make_unique<WsFraming>(*wire, true);
  return true;
}

bool WsClient::read(WsMessage& out) { return framing_ && framing_->readFrame(out); }
bool WsClient::write(uint8_t opcode, View payload) {
  return framing_ && framing_->writeFrame(opcode, payload);
}

}
}
