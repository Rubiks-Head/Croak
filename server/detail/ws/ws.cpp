#include "detail/ws/ws.h"

#include <openssl/sha.h>
#include <algorithm>
#include <cctype>
#include <cstring>

namespace croak {
namespace relay {
namespace {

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

bool hasToken(const std::string& header, const char* token) {
  const std::string want = lower(token);
  size_t pos = 0;
  while (pos < header.size()) {
    const size_t comma = header.find(',', pos);
    const std::string part = lower(trim(
        header.substr(pos, comma == std::string::npos ? comma : comma - pos)));
    if (part == want) return true;
    if (comma == std::string::npos) break;
    pos = comma + 1;
  }
  return false;
}

bool validWsKey(const std::string& key) {
  static const char* tbl =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  if (key.size() != 24 || key[22] != '=' || key[23] != '=') return false;
  uint8_t vals[22];
  for (size_t i = 0; i < 22; ++i) {
    const char* p = std::strchr(tbl, key[i]);
    if (!p) return false;
    vals[i] = static_cast<uint8_t>(p - tbl);
  }
  uint8_t decoded[16];
  for (size_t i = 0, o = 0; i < 20; i += 4, o += 3) {
    decoded[o] = static_cast<uint8_t>((vals[i] << 2) | (vals[i + 1] >> 4));
    decoded[o + 1] = static_cast<uint8_t>(((vals[i + 1] & 0x0f) << 4) | (vals[i + 2] >> 2));
    decoded[o + 2] = static_cast<uint8_t>(((vals[i + 2] & 0x03) << 6) | vals[i + 3]);
  }
  decoded[15] = static_cast<uint8_t>((vals[20] << 2) | (vals[21] >> 4));
  (void)decoded;
  return (vals[21] & 0x0f) == 0;
}

}

const char* wsAcceptGuid() { return "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"; }

std::string wsAcceptKey(const std::string& clientKey) {
  const std::string input = clientKey + wsAcceptGuid();
  uint8_t digest[SHA_DIGEST_LENGTH];
  SHA1(reinterpret_cast<const uint8_t*>(input.data()), input.size(), digest);
  return base64(digest, sizeof(digest));
}

bool wsAcceptHandshake(SocketTransport& sock, const std::string& expectedPath,
                       WsHandshakeInfo& info, std::string& error) {
  Bytes head;
  uint8_t chunk[4096];
  size_t end = SIZE_MAX;
  for (;;) {
    const int n = sock.recv(chunk, sizeof(chunk));
    if (n <= 0) { error = "WS: handshake read failed"; return false; }
    head.insert(head.end(), chunk, chunk + n);
    for (size_t i = 0; i + 3 < head.size(); ++i) {
      if (head[i] == '\r' && head[i + 1] == '\n' &&
          head[i + 2] == '\r' && head[i + 3] == '\n') { end = i + 4; break; }
    }
    if (end != SIZE_MAX) break;
    if (head.size() > 65536) { error = "WS: handshake too large"; return false; }
  }
  const std::string text(reinterpret_cast<const char*>(head.data()), end);
  size_t lineEnd = text.find("\r\n");
  if (lineEnd == std::string::npos) { error = "WS: malformed request line"; return false; }
  const std::string first = text.substr(0, lineEnd);
  if (first.compare(0, 4, "GET ") != 0) { error = "WS: expected GET"; return false; }
  size_t pathEnd = first.find(' ', 4);
  if (pathEnd == std::string::npos) { error = "WS: malformed request line"; return false; }
  info.path = first.substr(4, pathEnd - 4);
  const size_t q = info.path.find('?');
  if (q != std::string::npos) info.path.resize(q);
  if (!expectedPath.empty() && info.path != expectedPath) {
    error = "WS: unexpected path " + info.path;
    return false;
  }
  for (size_t pos = lineEnd + 2; pos < text.size();) {
    const size_t e = text.find("\r\n", pos);
    if (e == std::string::npos || e == pos) break;
    const std::string line = text.substr(pos, e - pos);
    const size_t colon = line.find(':');
    if (colon != std::string::npos) {
      info.headers[lower(trim(line.substr(0, colon)))] = trim(line.substr(colon + 1));
    }
    pos = e + 2;
  }
  auto conn = info.headers.find("connection");
  auto upgrade = info.headers.find("upgrade");
  auto key = info.headers.find("sec-websocket-key");
  auto version = info.headers.find("sec-websocket-version");
  if (conn == info.headers.end() || !hasToken(conn->second, "upgrade") ||
      upgrade == info.headers.end() || !hasToken(upgrade->second, "websocket") ||
      key == info.headers.end() || !validWsKey(key->second) ||
      version == info.headers.end() || version->second != "13") {
    error = "WS: invalid upgrade headers";
    return false;
  }
  info.key = key->second;
  const std::string response =
      "HTTP/1.1 101 Switching Protocols\r\n"
      "Upgrade: websocket\r\n"
      "Connection: Upgrade\r\n"
      "Sec-WebSocket-Accept: " + wsAcceptKey(info.key) + "\r\n\r\n";
  if (!sock.send(View(reinterpret_cast<const uint8_t*>(response.data()), response.size()))) {
    error = "WS: failed to write 101 response";
    return false;
  }
  return true;
}

WsFraming::WsFraming(croak::ByteTransport& transport, bool maskOut)
    : transport_(transport), maskOut_(maskOut) {}

bool WsFraming::ensure(size_t need) {
  while (buf_.size() < need) {
    uint8_t tmp[16384];
    const int n = transport_.recv(tmp, sizeof(tmp));
    if (n <= 0) { closed_ = true; return false; }
    buf_.insert(buf_.end(), tmp, tmp + n);
    if (buf_.size() > (kWsMaxFrame + 64) * 2) { closed_ = true; return false; }
  }
  return true;
}

bool WsFraming::writeFrame(uint8_t opcode, View payload) {
  if (closed_.load() || payload.size > kWsMaxFrame) return false;
  std::lock_guard<std::mutex> lk(writeMu_);
  Bytes frame;
  frame.push_back(static_cast<uint8_t>(0x80 | (opcode & 0x0f)));
  const bool mask = maskOut_;
  if (payload.size < 126) {
    frame.push_back(static_cast<uint8_t>((mask ? 0x80 : 0) | payload.size));
  } else if (payload.size <= 65535) {
    frame.push_back(static_cast<uint8_t>((mask ? 0x80 : 0) | 126));
    frame.push_back(static_cast<uint8_t>(payload.size >> 8));
    frame.push_back(static_cast<uint8_t>(payload.size));
  } else {
    frame.push_back(static_cast<uint8_t>((mask ? 0x80 : 0) | 127));
    const uint64_t n = payload.size;
    for (int shift = 56; shift >= 0; shift -= 8)
      frame.push_back(static_cast<uint8_t>(n >> shift));
  }
  if (mask) {
    uint8_t key[4];
    if (!randomBytes(key, sizeof(key))) return false;
    frame.insert(frame.end(), key, key + 4);
    const size_t off = frame.size();
    frame.resize(off + payload.size);
    for (size_t i = 0; i < payload.size; ++i)
      frame[off + i] = payload[i] ^ key[i & 3];
  } else {
    frame.insert(frame.end(), payload.data, payload.data + payload.size);
  }
  return transport_.send(View(frame));
}

bool WsFraming::readFrame(WsMessage& out) {
  if (closed_.load()) return false;
  for (;;) {
    if (!ensure(2)) return false;
    const uint8_t b0 = buf_[0], b1 = buf_[1];
    if ((b0 & 0x70) != 0) { closed_ = true; return false; }
    const bool fin = (b0 & 0x80) != 0;
    const uint8_t opcode = b0 & 0x0f;
    const bool masked = (b1 & 0x80) != 0;
    if (masked == maskOut_) { closed_ = true; return false; }
    const bool control = (opcode & 0x8) != 0;
    if (control && (!fin || (opcode != 0x8 && opcode != 0x9 && opcode != 0xa))) {
      closed_ = true;
      return false;
    }
    uint64_t len = b1 & 0x7f;
    size_t off = 2;
    if (len == 126) {
      if (!ensure(4)) return false;
      len = (uint64_t(buf_[2]) << 8) | buf_[3];
      off = 4;
    } else if (len == 127) {
      if (!ensure(10)) return false;
      len = 0;
      for (int i = 0; i < 8; ++i) len = (len << 8) | buf_[2 + i];
      off = 10;
    }
    if ((control && len > 125) || len > kWsMaxFrame) { closed_ = true; return false; }
    const size_t maskLen = masked ? 4 : 0;
    if (!ensure(off + maskLen + static_cast<size_t>(len))) return false;
    Bytes payload(buf_.begin() + static_cast<ptrdiff_t>(off + maskLen),
                  buf_.begin() + static_cast<ptrdiff_t>(off + maskLen + len));
    if (masked) {
      const uint8_t* key = buf_.data() + off;
      for (size_t i = 0; i < payload.size(); ++i) payload[i] ^= key[i & 3];
    }
    buf_.erase(buf_.begin(), buf_.begin() + static_cast<ptrdiff_t>(off + maskLen + len));

    if (control) {
      if (opcode == 0x8) {
        out.opcode = opcode;
        out.payload = std::move(payload);
        closed_ = true;
        return true;
      }
      if (opcode == 0x9) {
        if (!writeFrame(0xa, View(payload))) { closed_ = true; return false; }
        continue;
      }
      continue;
    }
    if (opcode == 0x0) {
      if (fragmentOpcode_ == 0) { closed_ = true; return false; }
    } else if (opcode == 0x1 || opcode == 0x2) {
      if (fragmentOpcode_ != 0) { closed_ = true; return false; }
      fragmentOpcode_ = opcode;
      fragment_.clear();
    } else {
      closed_ = true;
      return false;
    }
    append(fragment_, View(payload));
    if (fragment_.size() > kWsMaxFrame) { closed_ = true; return false; }
    if (!fin) continue;
    out.opcode = fragmentOpcode_;
    out.payload.clear();
    out.payload.swap(fragment_);
    fragmentOpcode_ = 0;
    return true;
  }
}

void WsFraming::close() { closed_ = true; }

}
}
