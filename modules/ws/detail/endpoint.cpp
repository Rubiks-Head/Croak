#include "../ws.h"

#include <openssl/rand.h>

namespace croak {
namespace ws {

Endpoint::Endpoint(ByteTransport& transport, bool isClient, Config cfg)
    : transport_(transport), isClient_(isClient), cfg_(cfg) {}

Endpoint::~Endpoint() {
  deflateStop(true);
  deflateStop(false);
}

bool Endpoint::ensure(size_t need) {
  while (rx_.size() < need) {
    uint8_t tmp[8192];
    const int n = transport_.recv(tmp, sizeof(tmp));
    if (n <= 0) {
      closed_ = true;
      if (lastError_ == Error::None) lastError_ = Error::Io;
      return false;
    }
    rx_.insert(rx_.end(), tmp, tmp + n);
    if (rx_.size() > cfg_.maxMessageBytes + kMaxHandshake * 2) {
      closed_ = true;
      lastError_ = Error::TooLarge;
      return false;
    }
  }
  return true;
}

bool Endpoint::readHead(Bytes& head, std::string& err) {
  size_t end = SIZE_MAX;
  while (end == SIZE_MAX) {
    if (!ensure(std::min(rx_.size() + 1, kMaxHandshake))) {
      err = "handshake read failed";
      lastError_ = Error::Handshake;
      return false;
    }
    for (size_t i = headConsumed_; i + 3 < rx_.size(); ++i) {
      if (rx_[i] == '\r' && rx_[i + 1] == '\n' && rx_[i + 2] == '\r' && rx_[i + 3] == '\n') {
        end = i + 4;
        break;
      }
    }
    if (rx_.size() >= kMaxHandshake && end == SIZE_MAX) {
      err = "handshake too large";
      lastError_ = Error::Handshake;
      return false;
    }
  }
  head.assign(rx_.begin(), rx_.begin() + static_cast<ptrdiff_t>(end));
  headConsumed_ = end;
  rx_.erase(rx_.begin(), rx_.begin() + static_cast<ptrdiff_t>(end));
  return true;
}

void Endpoint::sendHttp(const std::string& text) {
  transport_.send(View(reinterpret_cast<const uint8_t*>(text.data()), text.size()));
}

void Endpoint::configure(const std::string& protocol, const std::string& extension,
                         const DeflateConfig& deflate) {
  protocol_ = protocol;
  extension_ = extension;
  deflate_ = !extension.empty() && lowerContains(extension, "permessage-deflate");
  if (deflate_) deflateCfg_ = deflate;
}

bool WsClient::handshake(const std::string& host, const std::string& path,
                         const HandshakeOptions& opts, std::string& err) {
  HandshakeOptions o = opts;
  if (o.key.empty()) o.key = makeClientKey();
  if (o.key.empty()) { err = "RAND_bytes failed"; lastError_ = Error::Handshake; return false; }
  sendHttp(buildClientHandshake(host, path, o));
  Bytes head;
  if (!readHead(head, err)) return false;
  HandshakeResponse resp;
  if (!parseServerHandshake(View(head), o.key, resp, err)) {
    lastError_ = Error::Handshake;
    return false;
  }
  DeflateConfig deflate;
  if (!resp.extension.empty() && !parseDeflateResponse(resp.extension, deflate, err)) {
    lastError_ = Error::Handshake;
    return false;
  }
  configure(resp.protocol, resp.extension, deflate);
  return true;
}

bool WsServer::handshake(const std::string& expectedPath,
                         const HandshakeOptions& opts, std::string& err) {
  Bytes head;
  if (!readHead(head, err)) return false;
  HandshakeRequest req;
  if (!parseClientHandshake(View(head), req, err)) { lastError_ = Error::Handshake; return false; }
  std::string path = req.target;
  const size_t q = path.find('?');
  if (q != std::string::npos) path.resize(q);
  if (!expectedPath.empty() && path != expectedPath) {
    err = "unexpected path: " + path;
    sendHttp("HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    lastError_ = Error::Handshake;
    return false;
  }
  HandshakeResponse resp;
  const std::string text = buildServerHandshake(req, opts, resp, err);
  sendHttp(text);
  if (resp.status != 101) { lastError_ = Error::Handshake; return false; }
  DeflateConfig deflate;
  if (!resp.extension.empty()) parseDeflateResponse(resp.extension, deflate, err);
  configure(resp.protocol, resp.extension, deflate);
  return true;
}

bool Endpoint::initZlibStream(bool compressing, int bits) {
  z_stream& s = compressing ? deflateStrm_ : inflateStrm_;
  std::memset(&s, 0, sizeof(s));
  const int rc = compressing
      ? deflateInit2(&s, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -bits, 8, Z_DEFAULT_STRATEGY)
      : inflateInit2(&s, -bits);
  if (rc != Z_OK) return false;
  if (compressing) deflateReady_ = true; else inflateReady_ = true;
  return true;
}

void Endpoint::deflateStop(bool compressing) {
  z_stream& s = compressing ? deflateStrm_ : inflateStrm_;
  if (compressing) {
    if (deflateReady_) deflateEnd(&s);
    deflateReady_ = false;
  } else {
    if (inflateReady_) inflateEnd(&s);
    inflateReady_ = false;
  }
}

bool Endpoint::compress(View data, Bytes& out) {
  if (!deflateReady_ && !initZlibStream(true, isClient_ ? deflateCfg_.clientBits
                                                     : deflateCfg_.serverBits)) return false;
  const size_t limit = cfg_.maxMessageBytes + 256;
  size_t cap = std::max<size_t>(256, deflateBound(&deflateStrm_, static_cast<uLong>(data.size)) + 16);
  cap = std::min(cap, limit);
  out.assign(cap, 0);
  deflateStrm_.next_in = const_cast<Bytef*>(data.data);
  deflateStrm_.avail_in = static_cast<uInt>(data.size);
  size_t produced = 0;
  int rc = Z_OK;
  do {
    deflateStrm_.next_out = out.data() + produced;
    deflateStrm_.avail_out = static_cast<uInt>(out.size() - produced);
    rc = deflate(&deflateStrm_, Z_SYNC_FLUSH);
    produced = out.size() - deflateStrm_.avail_out;
    if (rc != Z_OK) return false;
    if (deflateStrm_.avail_out == 0) {
      if (out.size() >= limit) return false;
      out.resize(std::min(out.size() * 2, limit));
    }
  } while (deflateStrm_.avail_in != 0 || deflateStrm_.avail_out == 0);
  if (produced < 4) return false;
  out.resize(produced - 4);
  if (isClient_ ? deflateCfg_.clientNoContext : deflateCfg_.serverNoContext) deflateStop(true);
  return true;
}

bool Endpoint::decompress(View data, Bytes& out) {
  if (!inflateReady_ && !initZlibStream(false, isClient_ ? deflateCfg_.serverBits
                                                      : deflateCfg_.clientBits)) return false;
  Bytes input;
  input.reserve(data.size + 4);
  append(input, data);
  static const uint8_t tail[4] = {0, 0, 0xff, 0xff};
  append(input, View(tail, 4));
  inflateStrm_.next_in = input.data();
  inflateStrm_.avail_in = static_cast<uInt>(input.size());
  out.assign(std::min<size_t>(cfg_.maxMessageBytes + 256, 4096), 0);
  size_t produced = 0;
  while (inflateStrm_.avail_in != 0) {
    if (produced == out.size()) {
      if (out.size() >= cfg_.maxMessageBytes + 256) return false;
      out.resize(std::min(out.size() * 2, cfg_.maxMessageBytes + 256));
    }
    inflateStrm_.next_out = out.data() + produced;
    inflateStrm_.avail_out = static_cast<uInt>(out.size() - produced);
    const int rc = inflate(&inflateStrm_, Z_NO_FLUSH);
    produced = out.size() - inflateStrm_.avail_out;
    if (rc != Z_OK && rc != Z_STREAM_END) return false;
    if (rc == Z_STREAM_END) break;
  }
  out.resize(produced);
  if (isClient_ ? deflateCfg_.serverNoContext : deflateCfg_.clientNoContext) deflateStop(false);
  return true;
}

bool Endpoint::writeFrame(uint8_t opcode, View payload, bool rsv1, bool fin) {
  if (closed_ || payload.size > cfg_.maxMessageBytes) return false;
  if ((opcode & 0x8) && (!fin || rsv1 || payload.size > kMaxControlPayload)) return false;
  if (!rsv1) return writeRawFrame(opcode, payload, false, fin);
  if (!deflate_) return false;
  Bytes compressed;
  if (!compress(payload, compressed)) return false;
  return writeRawFrame(opcode, View(compressed), true, fin);
}

bool Endpoint::writeRawFrame(uint8_t opcode, View payload, bool rsv1, bool fin) {
  if (closed_ || payload.size > cfg_.maxMessageBytes) return false;
  Bytes frame;
  frame.reserve(payload.size + 14);
  frame.push_back(static_cast<uint8_t>((fin ? 0x80 : 0) | (rsv1 ? 0x40 : 0) | (opcode & 0x0f)));
  const bool mask = isClient_;
  const uint8_t maskBit = mask ? 0x80 : 0;
  if (payload.size < 126) {
    frame.push_back(static_cast<uint8_t>(maskBit | payload.size));
  } else if (payload.size <= 65535) {
    frame.push_back(static_cast<uint8_t>(maskBit | 126));
    frame.push_back(static_cast<uint8_t>(payload.size >> 8));
    frame.push_back(static_cast<uint8_t>(payload.size));
  } else {
    frame.push_back(static_cast<uint8_t>(maskBit | 127));
    const uint64_t n = payload.size;
    for (int s = 56; s >= 0; s -= 8) frame.push_back(static_cast<uint8_t>(n >> s));
  }
  if (mask) {
    uint8_t key[4];
    if (RAND_bytes(key, sizeof(key)) != 1) return false;
    frame.insert(frame.end(), key, key + 4);
    const size_t off = frame.size();
    frame.resize(off + payload.size);
    for (size_t i = 0; i < payload.size; ++i) frame[off + i] = payload[i] ^ key[i & 3];
  } else {
    frame.insert(frame.end(), payload.data, payload.data + payload.size);
  }
  std::lock_guard<std::mutex> lk(writeMu_);
  if (!transport_.send(View(frame))) {
    closed_ = true;
    if (lastError_ == Error::None) lastError_ = Error::Io;
    return false;
  }
  return true;
}

bool Endpoint::sendFrame(uint8_t opcode, View payload) {
  return writeFrame(opcode, payload, false);
}

bool Endpoint::sendText(View data) {
  if (!validUtf8(data)) return false;
  return writeFrame(static_cast<uint8_t>(Opcode::Text), data, deflate_);
}

bool Endpoint::sendBinary(View data) {
  return writeFrame(static_cast<uint8_t>(Opcode::Binary), data, deflate_);
}

bool Endpoint::sendFragmented(uint8_t opcode, View data, size_t chunk) {
  if (closed_ || chunk == 0 || (opcode != 1 && opcode != 2)) return false;
  if (opcode == 1 && !validUtf8(data)) return false;
  Bytes body;
  View src = data;
  if (deflate_) {
    if (!compress(data, body)) return false;
    src = View(body);
  }
  size_t off = 0;
  do {
    const size_t n = std::min(chunk, src.size - off);
    const bool fin = off + n == src.size;
    if (!writeRawFrame(off == 0 ? opcode : static_cast<uint8_t>(Opcode::Continuation),
                       src.sub(off, n), deflate_ && off == 0, fin)) return false;
    off += n;
  } while (off < src.size);
  return true;
}

bool Endpoint::ping(View payload) {
  return payload.size <= kMaxControlPayload &&
         writeFrame(static_cast<uint8_t>(Opcode::Ping), payload, false);
}

bool Endpoint::pong(View payload) {
  return payload.size <= kMaxControlPayload &&
         writeFrame(static_cast<uint8_t>(Opcode::Pong), payload, false);
}

bool Endpoint::sendCloseFrame(uint16_t code, const std::string& reason) {
  if (!validCloseCode(code) || !validUtf8(View(reinterpret_cast<const uint8_t*>(reason.data()),
                                               reason.size())) ||
      reason.size() > kMaxControlPayload - 2) return false;
  if (closeSent_) return true;
  Bytes body{static_cast<uint8_t>(code >> 8), static_cast<uint8_t>(code)};
  append(body, reason.c_str());
  if (!writeFrame(static_cast<uint8_t>(Opcode::Close), View(body), false)) return false;
  closeSent_ = true;
  return true;
}

bool Endpoint::close(uint16_t code, const std::string& reason) {
  const bool ok = sendCloseFrame(code, reason);
  closed_ = true;
  return ok;
}

bool Endpoint::parseHeader(View payload) {
  if (payload.size < 2) { lastError_ = Error::Protocol; return false; }
  const uint16_t code = static_cast<uint16_t>((uint16_t(payload[0]) << 8) | payload[1]);
  if (!validCloseCode(code)) { lastError_ = Error::BadCloseCode; return false; }
  View reason = payload.sub(2);
  if (!validUtf8(reason)) { lastError_ = Error::BadUtf8; return false; }
  return true;
}

bool Endpoint::handleData(uint8_t opcode, bool fin, bool rsv1, View payload, Message& out) {
  if (opcode == static_cast<uint8_t>(Opcode::Continuation)) {
    if (fragmentOpcode_ == 0 || rsv1) { lastError_ = Error::Protocol; return false; }
  } else {
    if (fragmentOpcode_ != 0 || (opcode != 1 && opcode != 2) ||
        (rsv1 && !deflate_)) { lastError_ = Error::Protocol; return false; }
    fragmentOpcode_ = opcode;
    fragmentRsv1_ = rsv1;
    fragment_.clear();
  }
  if (payload.size > cfg_.maxMessageBytes - fragment_.size()) {
    lastError_ = Error::TooLarge;
    return false;
  }
  append(fragment_, payload);
  if (!fin) return false;
  Bytes body = std::move(fragment_);
  fragment_.clear();
  const uint8_t op = fragmentOpcode_;
  const bool compressed = fragmentRsv1_;
  fragmentOpcode_ = 0;
  fragmentRsv1_ = false;
  if (compressed && !decompress(View(body), body)) {
    lastError_ = Error::Protocol;
    return false;
  }
  if (op == 1 && !validUtf8(View(body))) {
    lastError_ = Error::BadUtf8;
    return false;
  }
  out.opcode = op;
  out.payload = std::move(body);
  return true;
}

bool Endpoint::read(Message& out, std::string& err) {
  err.clear();
  if (closed_ && !(closeSent_ && !closeReceived_)) { err = "closed"; return false; }
  for (;;) {
    if (!ensure(2)) { err = "read failed"; return false; }
    const uint8_t b0 = rx_[0], b1 = rx_[1];
    if (b0 & 0x30) {
      closed_ = true;
      lastError_ = Error::Protocol;
      err = "reserved bits set";
      return false;
    }
    const bool fin = (b0 & 0x80) != 0;
    const bool rsv1 = (b0 & 0x40) != 0;
    const uint8_t opcode = b0 & 0x0f;
    const bool masked = (b1 & 0x80) != 0;
    if (masked == isClient_) {
      closed_ = true;
      lastError_ = Error::Protocol;
      err = isClient_ ? "server frame must not be masked" : "client frame must be masked";
      return false;
    }
    uint64_t len = b1 & 0x7f;
    size_t off = 2;
    if (len == 126) {
      if (!ensure(4)) { err = "short 16-bit length"; return false; }
      len = (uint64_t(rx_[2]) << 8) | rx_[3];
      off = 4;
      if (len < 126) { closed_ = true; lastError_ = Error::Protocol; err = "non-minimal length"; return false; }
    } else if (len == 127) {
      if (!ensure(10)) { err = "short 64-bit length"; return false; }
      len = 0;
      for (int i = 0; i < 8; ++i) len = (len << 8) | rx_[2 + i];
      off = 10;
      if ((len & (uint64_t(1) << 63)) != 0 || len < 65536 || len > std::numeric_limits<size_t>::max()) {
        closed_ = true; lastError_ = Error::Protocol; err = "invalid 64-bit length"; return false;
      }
    }
    if (len > cfg_.maxMessageBytes) {
      closed_ = true;
      lastError_ = Error::TooLarge;
      err = "oversized frame";
      return false;
    }
    const size_t maskLen = masked ? 4 : 0;
    if (!ensure(off + maskLen + static_cast<size_t>(len))) { err = "short payload"; return false; }
    Bytes payload(rx_.begin() + static_cast<ptrdiff_t>(off + maskLen),
                  rx_.begin() + static_cast<ptrdiff_t>(off + maskLen + len));
    if (masked) {
      const uint8_t* key = rx_.data() + off;
      for (size_t i = 0; i < payload.size(); ++i) payload[i] ^= key[i & 3];
    }
    rx_.erase(rx_.begin(), rx_.begin() + static_cast<ptrdiff_t>(off + maskLen + len));

    if (opcode & 0x8) {
      if (!fin || len > kMaxControlPayload || rsv1) {
        closed_ = true;
        lastError_ = Error::Protocol;
        err = "invalid control frame";
        return false;
      }
      if (opcode == static_cast<uint8_t>(Opcode::Ping)) {
        if (cfg_.autoPong) pong(View(payload));
        out = Message{opcode, std::move(payload), 0, ""};
        return true;
      }
      if (opcode == static_cast<uint8_t>(Opcode::Pong)) {
        out = Message{opcode, std::move(payload), 0, ""};
        return true;
      }
      if (opcode == static_cast<uint8_t>(Opcode::Close)) {
        if (!parseHeader(View(payload))) {
          err = lastError_ == Error::BadUtf8 ? "invalid close reason utf8" : "invalid close code";
          closed_ = true;
          sendCloseFrame(1002, "protocol error");
          return false;
        }
        const uint16_t code = static_cast<uint16_t>((uint16_t(payload[0]) << 8) | payload[1]);
        const std::string reason(reinterpret_cast<const char*>(payload.data() + 2),
                                 payload.size() - 2);
        if (!closeSent_) sendCloseFrame(code == 1005 || code == 1006 ? 1000 : code, "");
        closeReceived_ = true;
        closed_ = true;
        out = Message{opcode, {}, code, reason};
        return true;
      }
      closed_ = true;
      lastError_ = Error::Protocol;
      err = "unknown control opcode";
      return false;
    }
    const bool complete = handleData(opcode, fin, rsv1, View(payload), out);
    if (!complete && lastError_ != Error::None) {
      err = errorText(lastError_);
      closed_ = true;
      sendCloseFrame(1002, "");
      return false;
    }
    if (complete) return true;
  }
}

}
}
