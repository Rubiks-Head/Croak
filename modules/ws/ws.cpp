#include "ws.h"

#include <openssl/rand.h>
#include <openssl/sha.h>
#include <algorithm>
#include <cctype>
#include <cstring>
#include <limits>

namespace croak {
namespace ws {
namespace {

const char* kB64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

std::string lower(std::string s) {
  for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

std::string trim(const std::string& s) {
  size_t a = 0, b = s.size();
  while (a < b && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
  while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
  return s.substr(a, b - a);
}

std::map<std::string, std::string> parseHeaders(View head, size_t& lineEnd, std::string& err) {
  std::map<std::string, std::string> out;
  const std::string text(reinterpret_cast<const char*>(head.data), head.size);
  lineEnd = text.find("\r\n");
  if (lineEnd == std::string::npos) { err = "malformed HTTP line"; return out; }
  for (size_t pos = lineEnd + 2; pos < text.size();) {
    const size_t e = text.find("\r\n", pos);
    if (e == std::string::npos || e == pos) break;
    const std::string line = text.substr(pos, e - pos);
    const size_t colon = line.find(':');
    if (colon != std::string::npos) {
      out[lower(trim(line.substr(0, colon)))] = trim(line.substr(colon + 1));
    }
    pos = e + 2;
  }
  return out;
}

std::string headerOf(const std::map<std::string, std::string>& h, const char* name) {
  const auto it = h.find(name);
  return it == h.end() ? std::string() : it->second;
}

bool parseExtensionParams(const std::string& value, const std::string& token,
                          std::map<std::string, std::string>& params, std::string& err) {
  for (const auto& item : splitList(value)) {
    const size_t semi = item.find(';');
    const std::string name = lower(trim(item.substr(0, semi)));
    if (name != token) continue;
    for (size_t p = semi; p != std::string::npos && p < item.size();) {
      const size_t next = item.find(';', p + 1);
      const std::string part = trim(item.substr(p + 1, next == std::string::npos ? next : next - p - 1));
      if (!part.empty()) {
        const size_t eq = part.find('=');
        const std::string key = lower(trim(part.substr(0, eq)));
        const std::string val = eq == std::string::npos ? "" : trim(part.substr(eq + 1));
        if (!params.emplace(key, val).second) {
          err = "duplicate permessage-deflate parameter: " + key;
          return false;
        }
      }
      p = next;
    }
    return true;
  }
  return false;
}

bool validWindowBits(const std::string& s, int& bits) {
  if (s.empty() || s.size() > 2) return false;
  int v = 0;
  for (char c : s) {
    if (!std::isdigit(static_cast<unsigned char>(c))) return false;
    v = v * 10 + (c - '0');
  }
  if (v < 8 || v > 15) return false;
  bits = v;
  return true;
}

}

const char* errorText(Error e) {
  switch (e) {
    case Error::None: return "none";
    case Error::Io: return "io";
    case Error::Protocol: return "protocol";
    case Error::TooLarge: return "frame too large";
    case Error::BadUtf8: return "invalid utf8";
    case Error::BadCloseCode: return "invalid close code";
    case Error::Handshake: return "handshake";
  }
  return "unknown";
}

std::string base64Encode(View data) {
  std::string out;
  out.reserve(((data.size + 2) / 3) * 4);
  for (size_t i = 0; i < data.size; i += 3) {
    const uint32_t v = (uint32_t(data[i]) << 16) |
                       (i + 1 < data.size ? uint32_t(data[i + 1]) << 8 : 0) |
                       (i + 2 < data.size ? uint32_t(data[i + 2]) : 0);
    out.push_back(kB64[(v >> 18) & 63]);
    out.push_back(kB64[(v >> 12) & 63]);
    out.push_back(i + 1 < data.size ? kB64[(v >> 6) & 63] : '=');
    out.push_back(i + 2 < data.size ? kB64[v & 63] : '=');
  }
  return out;
}

bool base64Decode(const std::string& in, Bytes& out) {
  if (in.size() % 4 != 0) return false;
  out.clear();
  out.reserve(in.size() / 4 * 3);
  for (size_t i = 0; i < in.size(); i += 4) {
    uint32_t v = 0;
    int pad = 0;
    for (int j = 0; j < 4; ++j) {
      const char c = in[i + j];
      if (c == '=') { ++pad; v <<= 6; continue; }
      const char* p = std::strchr(kB64, c);
      if (!p) return false;
      v = (v << 6) | static_cast<uint32_t>(p - kB64);
    }
    if (pad > 2 || (pad && in[i + 2] != '=')) return false;
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xff));
    if (pad < 2) out.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
    if (pad < 1) out.push_back(static_cast<uint8_t>(v & 0xff));
  }
  return true;
}

std::string acceptKey(const std::string& clientKey) {
  const std::string input = clientKey + kAcceptGuid;
  uint8_t digest[SHA_DIGEST_LENGTH];
  SHA1(reinterpret_cast<const uint8_t*>(input.data()), input.size(), digest);
  return base64Encode(View(digest, sizeof(digest)));
}

std::string makeClientKey() {
  uint8_t raw[16];
  if (RAND_bytes(raw, sizeof(raw)) != 1) return "";
  return base64Encode(View(raw, sizeof(raw)));
}

bool validUtf8(View data) {
  size_t i = 0;
  while (i < data.size) {
    const uint8_t c = data[i];
    if (c < 0x80) { ++i; continue; }
    size_t need = 0;
    uint32_t cp = 0;
    if ((c & 0xe0) == 0xc0) { need = 1; cp = c & 0x1f; }
    else if ((c & 0xf0) == 0xe0) { need = 2; cp = c & 0x0f; }
    else if ((c & 0xf8) == 0xf0) { need = 3; cp = c & 0x07; }
    else return false;
    if (i + need >= data.size) return false;
    for (size_t j = 1; j <= need; ++j) {
      const uint8_t b = data[i + j];
      if ((b & 0xc0) != 0x80) return false;
      cp = (cp << 6) | (b & 0x3f);
    }
    if ((need == 1 && cp < 0x80) || (need == 2 && cp < 0x800) ||
        (need == 3 && cp < 0x10000) || cp > 0x10ffff ||
        (cp >= 0xd800 && cp <= 0xdfff)) return false;
    i += need + 1;
  }
  return true;
}

bool validCloseCode(uint16_t code) {
  if (code >= 3000 && code <= 4999) return true;
  if (code >= 1000 && code <= 2999) {
    return code <= 1003 || (code >= 1007 && code <= 1014);
  }
  return false;
}

bool lowerContains(const std::string& haystack, const std::string& needle) {
  return lower(haystack).find(lower(needle)) != std::string::npos;
}

std::vector<std::string> splitList(const std::string& value) {
  std::vector<std::string> out;
  size_t start = 0;
  while (start <= value.size()) {
    const size_t comma = value.find(',', start);
    const std::string part = trim(value.substr(
        start, comma == std::string::npos ? comma : comma - start));
    if (!part.empty()) out.push_back(part);
    if (comma == std::string::npos) break;
    start = comma + 1;
  }
  return out;
}

std::string buildClientHandshake(const std::string& host, const std::string& path,
                                 const HandshakeOptions& opts) {
  const std::string key = opts.key.empty() ? makeClientKey() : opts.key;
  std::string req = "GET " + path + " HTTP/1.1\r\n"
                    "Host: " + host + "\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    "Sec-WebSocket-Key: " + key + "\r\n"
                    "Sec-WebSocket-Version: 13\r\n";
  if (!opts.origin.empty()) req += "Origin: " + opts.origin + "\r\n";
  if (!opts.protocols.empty()) {
    req += "Sec-WebSocket-Protocol: " + joinStrings(opts.protocols, ", ") + "\r\n";
  }
  if (opts.permessageDeflate) {
    req += "Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n";
  }
  for (const auto& [k, v] : opts.extraHeaders) req += k + ": " + v + "\r\n";
  return req + "\r\n";
}

bool parseClientHandshake(View head, HandshakeRequest& out, std::string& err) {
  size_t lineEnd = 0;
  out.headers = parseHeaders(head, lineEnd, err);
  if (!err.empty()) return false;
  const std::string first(reinterpret_cast<const char*>(head.data), lineEnd);
  if (first.compare(0, 4, "GET ") != 0) { err = "expected GET"; return false; }
  const size_t sp = first.find(' ', 4);
  if (sp == std::string::npos || first.compare(sp + 1, 8, "HTTP/1.1") != 0) {
    err = "malformed request line";
    return false;
  }
  out.method = "GET";
  out.target = first.substr(4, sp - 4);
  out.host = headerOf(out.headers, "host");
  out.protocols = splitList(headerOf(out.headers, "sec-websocket-protocol"));
  out.extensions = splitList(headerOf(out.headers, "sec-websocket-extensions"));
  return true;
}

std::string buildServerHandshake(const HandshakeRequest& req, const HandshakeOptions& opts,
                                 HandshakeResponse& resp, std::string& err) {
  constexpr const char* kReject =
      "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
  const std::string key = headerOf(req.headers, "sec-websocket-key");
  Bytes decoded;
  if (req.method != "GET" || !lowerContains(headerOf(req.headers, "upgrade"), "websocket") ||
      !lowerContains(headerOf(req.headers, "connection"), "upgrade") ||
      headerOf(req.headers, "sec-websocket-version") != "13" ||
      !base64Decode(key, decoded) || decoded.size() != 16) {
    err = "invalid upgrade headers";
    return kReject;
  }
  for (const auto& p : opts.protocols) {
    if (std::find(req.protocols.begin(), req.protocols.end(), p) != req.protocols.end()) {
      resp.protocol = p;
      break;
    }
  }
  const std::string extValue = headerOf(req.headers, "sec-websocket-extensions");
  if (opts.permessageDeflate && !extValue.empty()) {
    std::map<std::string, std::string> params;
    std::string perr;
    const bool found = parseExtensionParams(extValue, "permessage-deflate", params, perr);
    if (!perr.empty()) { err = perr; return kReject; }
    if (found) {
      DeflateConfig cfg;
      for (const auto& [k, v] : params) {
        int bits = 0;
        if (k == "server_no_context_takeover" || k == "client_no_context_takeover") {
          if (!v.empty()) { err = "invalid no_context_takeover param"; return kReject; }
        } else if (k == "server_max_window_bits" || k == "client_max_window_bits") {
          int requested = 15;
          if (!v.empty() && !validWindowBits(v, requested)) {
            err = "invalid max_window_bits";
            return kReject;
          }
          bits = requested;
          if (k == "server_max_window_bits") cfg.serverBits = bits;
          else cfg.clientBits = bits;
        } else {
          err = "unknown permessage-deflate param: " + k;
          return kReject;
        }
      }
      resp.extension = "permessage-deflate; server_no_context_takeover; client_no_context_takeover";
      if (params.count("server_max_window_bits")) {
        resp.extension += "; server_max_window_bits=" + std::to_string(cfg.serverBits);
      }
      if (params.count("client_max_window_bits")) {
        resp.extension += "; client_max_window_bits=" + std::to_string(cfg.clientBits);
      }
    }
  }
  resp.status = 101;
  resp.accept = acceptKey(key);
  std::string text = "HTTP/1.1 101 Switching Protocols\r\n"
                     "Upgrade: websocket\r\n"
                     "Connection: Upgrade\r\n"
                     "Sec-WebSocket-Accept: " + resp.accept + "\r\n";
  if (!resp.protocol.empty()) text += "Sec-WebSocket-Protocol: " + resp.protocol + "\r\n";
  if (!resp.extension.empty()) text += "Sec-WebSocket-Extensions: " + resp.extension + "\r\n";
  for (const auto& [k, v] : opts.extraHeaders) text += k + ": " + v + "\r\n";
  return text + "\r\n";
}

bool parseDeflateResponse(const std::string& value, DeflateConfig& cfg, std::string& err) {
  std::map<std::string, std::string> params;
  if (!parseExtensionParams(value, "permessage-deflate", params, err)) {
    if (err.empty() && !value.empty()) err = "unsupported extension";
    return false;
  }
  cfg = DeflateConfig{};
  for (const auto& [k, v] : params) {
    if (k == "server_no_context_takeover") {
      if (!v.empty()) { err = "invalid no_context_takeover"; return false; }
      cfg.serverNoContext = true;
    } else if (k == "client_no_context_takeover") {
      if (!v.empty()) { err = "invalid no_context_takeover"; return false; }
      cfg.clientNoContext = true;
    } else if (k == "server_max_window_bits" || k == "client_max_window_bits") {
      int bits = 15;
      if (!v.empty() && !validWindowBits(v, bits)) {
        err = "invalid max_window_bits";
        return false;
      }
      if (k == "server_max_window_bits") cfg.serverBits = bits;
      else cfg.clientBits = bits;
    } else {
      err = "unknown permessage-deflate param: " + k;
      return false;
    }
  }
  return true;
}

bool parseServerHandshake(View head, const std::string& expectedKey,
                          HandshakeResponse& out, std::string& err) {
  size_t lineEnd = 0;
  const auto h = parseHeaders(head, lineEnd, err);
  if (!err.empty()) return false;
  const std::string status(reinterpret_cast<const char*>(head.data), lineEnd);
  if (status.compare(0, 12, "HTTP/1.1 101") != 0) {
    err = "handshake rejected: " + status;
    return false;
  }
  const std::string accept = headerOf(h, "sec-websocket-accept");
  if (!lowerContains(headerOf(h, "upgrade"), "websocket") ||
      !lowerContains(headerOf(h, "connection"), "upgrade") ||
      accept != acceptKey(expectedKey)) {
    err = "invalid 101 response headers";
    return false;
  }
  out.status = 101;
  out.accept = accept;
  out.protocol = headerOf(h, "sec-websocket-protocol");
  out.extension = headerOf(h, "sec-websocket-extensions");
  out.headers = h;
  return true;
}

int SslTransport::recv(uint8_t* dst, size_t max) {
  ERR_clear_error();
  const int n = SSL_read(ssl_, dst,
                         static_cast<int>(std::min(max, size_t(std::numeric_limits<int>::max()))));
  if (n > 0) return n;
  return SSL_get_error(ssl_, n) == SSL_ERROR_ZERO_RETURN ? 0 : -1;
}

bool SslTransport::send(View data) {
  size_t off = 0;
  while (off < data.size) {
    ERR_clear_error();
    const int chunk = static_cast<int>(
        std::min(data.size - off, size_t(std::numeric_limits<int>::max())));
    const int n = SSL_write(ssl_, data.data + off, chunk);
    if (n <= 0) return false;
    off += static_cast<size_t>(n);
  }
  return true;
}

}
}
