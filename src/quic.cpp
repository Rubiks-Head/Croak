#include "croak/quic.h"
#include <algorithm>

namespace croak {

bool readVarint(View in, uint64_t& value, size_t& used) {
  if (in.empty()) return false;
  const uint8_t lead = in[0];
  const size_t len = 1u << (lead >> 6);
  if (in.size < len) return false;
  uint64_t v = lead & 0x3f;
  for (size_t i = 1; i < len; ++i) v = (v << 8) | in[i];
  value = v;
  used = len;
  return true;
}

Bytes writeVarint(uint64_t value) {
  constexpr uint64_t kMax = (uint64_t{1} << 62) - 1;
  if (value > kMax) return {};
  Bytes out;
  if (value < 64) {
    out.push_back(static_cast<uint8_t>(value));
  } else if (value < 16384) {
    out.push_back(static_cast<uint8_t>(0x40 | (value >> 8)));
    out.push_back(static_cast<uint8_t>(value));
  } else if (value < 1073741824) {
    out.push_back(static_cast<uint8_t>(0x80 | (value >> 24)));
    out.push_back(static_cast<uint8_t>(value >> 16));
    out.push_back(static_cast<uint8_t>(value >> 8));
    out.push_back(static_cast<uint8_t>(value));
  } else {
    out.push_back(static_cast<uint8_t>(0xc0 | ((value >> 56) & 0x3f)));
    for (int shift = 48; shift >= 0; shift -= 8) {
      out.push_back(static_cast<uint8_t>(value >> shift));
    }
  }
  return out;
}

Bytes encodeStreamFrame(uint64_t streamId, uint64_t offset, View data, bool fin) {
  uint8_t tag = static_cast<uint8_t>(QuicFrame::Stream) | 0x04 ;
  if (offset) tag |= 0x02 ;
  if (fin) tag |= 0x01 ;
  Bytes out{tag};
  append(out, writeVarint(streamId));
  if (offset) append(out, writeVarint(offset));
  append(out, writeVarint(data.size));
  append(out, data);
  return out;
}

bool decodeStreamFrame(View frame, QuicStreamFrame& out) {
  if (frame.empty()) return false;
  const uint8_t tag = frame[0];
  if ((tag & 0xf8) != static_cast<uint8_t>(QuicFrame::Stream)) return false;
  const bool hasOff = (tag & 0x02) != 0;
  const bool hasLen = (tag & 0x04) != 0;
  out.fin = (tag & 0x01) != 0;
  size_t pos = 1, used = 0;
  if (!readVarint(frame.sub(pos), out.streamId, used)) return false;
  pos += used;
  if (hasOff) {
    if (!readVarint(frame.sub(pos), out.offset, used)) return false;
    pos += used;
  } else out.offset = 0;
  if (hasLen) {
    uint64_t len = 0;
    if (!readVarint(frame.sub(pos), len, used)) return false;
    pos += used;
    if (len > frame.size - pos) return false;
    out.data = frame.sub(pos, static_cast<size_t>(len));
  } else out.data = frame.sub(pos);
  return true;
}

Bytes encodeH3Frame(H3Frame type, View payload) {
  Bytes out = writeVarint(static_cast<uint64_t>(type));
  append(out, writeVarint(payload.size));
  append(out, payload);
  return out;
}

bool decodeH3Frame(View in, H3Frame& type, View& payload, size_t& used) {
  uint64_t t = 0, len = 0;
  size_t p = 0, u = 0;
  if (!readVarint(in, t, u)) return false;
  p += u;
  if (!readVarint(in.sub(p), len, u)) return false;
  p += u;
  if (len > in.size - p) return false;
  type = static_cast<H3Frame>(t);
  payload = in.sub(p, static_cast<size_t>(len));
  used = p + static_cast<size_t>(len);
  return true;
}

namespace {
struct StaticEntry {
  const char* name;
  const char* value;
};

const StaticEntry kStatic[] = {
    {":authority", ""}, {":path", "/"}, {"age", "0"},
    {"content-disposition", ""}, {"content-length", "0"}, {"cookie", ""},
    {"date", ""}, {"etag", ""}, {"if-modified-since", ""},
    {"if-none-match", ""}, {"last-modified", ""}, {"link", ""},
    {"location", ""}, {"referer", ""}, {"set-cookie", ""},
    {":method", "CONNECT"}, {":method", "DELETE"}, {":method", "GET"},
    {":method", "HEAD"}, {":method", "OPTIONS"}, {":method", "POST"},
    {":method", "PUT"}, {":scheme", "http"}, {":scheme", "https"},
    {":status", "103"}, {":status", "200"}, {":status", "304"},
    {":status", "404"}, {":status", "503"}, {"accept", "*/*"},
    {"accept", "application/dns-message"},
    {"accept-encoding", "gzip, deflate, br"}, {"accept-ranges", "bytes"},
    {"access-control-allow-headers", "cache-control"},
    {"access-control-allow-headers", "content-type"},
    {"access-control-allow-origin", "*"},
    {"cache-control", "max-age=0"}, {"cache-control", "max-age=2592000"},
    {"cache-control", "max-age=604800"}, {"cache-control", "no-cache"},
    {"cache-control", "no-store"},
    {"cache-control", "public, max-age=31536000"},
    {"content-encoding", "br"}, {"content-encoding", "gzip"},
    {"content-type", "application/dns-message"},
    {"content-type", "application/javascript"},
    {"content-type", "application/json"},
    {"content-type", "application/x-www-form-urlencoded"},
    {"content-type", "image/gif"}, {"content-type", "image/jpeg"},
    {"content-type", "image/png"}, {"content-type", "text/css"},
    {"content-type", "text/html; charset=utf-8"},
    {"content-type", "text/plain"},
    {"content-type", "text/plain;charset=utf-8"}, {"range", "bytes=0-"},
    {"strict-transport-security", "max-age=31536000"},
    {"strict-transport-security", "max-age=31536000; includesubdomains"},
    {"strict-transport-security", "max-age=31536000; includesubdomains; preload"},
    {"vary", "accept-encoding"}, {"vary", "origin"},
    {"x-content-type-options", "nosniff"},
    {"x-xss-protection", "1; mode=block"},
    {":status", "100"}, {":status", "204"}, {":status", "206"},
    {":status", "302"}, {":status", "400"}, {":status", "403"},
    {":status", "421"}, {":status", "425"}, {":status", "500"},
    {"accept-language", ""},
    {"access-control-allow-credentials", "FALSE"},
    {"access-control-allow-credentials", "TRUE"},
    {"access-control-allow-headers", "*"},
    {"access-control-allow-methods", "get"},
    {"access-control-allow-methods", "get, post, options"},
    {"access-control-allow-methods", "options"},
    {"access-control-expose-headers", "content-length"},
    {"access-control-request-headers", "content-type"},
    {"access-control-request-method", "get"},
    {"access-control-request-method", "post"}, {"alt-svc", "clear"},
    {"authorization", ""},
    {"content-security-policy",
     "script-src 'none'; object-src 'none'; base-uri 'none'"},
    {"early-data", "1"}, {"expect-ct", ""}, {"forwarded", ""},
    {"if-range", ""}, {"origin", ""}, {"purpose", "prefetch"},
    {"server", ""}, {"timing-allow-origin", "*"},
    {"upgrade-insecure-requests", "1"}, {"user-agent", ""},
    {"x-forwarded-for", ""}, {"x-frame-options", "deny"},
    {"x-frame-options", "sameorigin"},
};
constexpr size_t kStaticCount = sizeof(kStatic) / sizeof(kStatic[0]);

void appendString(Bytes& out, uint8_t prefixBits, const std::string& s) {
  const uint8_t mask = static_cast<uint8_t>((1u << prefixBits) - 1);
  const size_t base = s.size() >= mask ? mask : s.size();
  out.push_back(static_cast<uint8_t>(base));
  if (s.size() >= mask) append(out, writeVarint(s.size() - mask));
  append(out, s.c_str());
}
}

Bytes encodeQpackHeaders(const std::vector<H3Header>& headers) {
  Bytes out;
  out.push_back(0x00);
  for (const auto& h : headers) {
    uint64_t exact = kStaticCount, nameIdx = kStaticCount;
    for (size_t i = 0; i < kStaticCount; ++i) {
      if (h.name == kStatic[i].name) {
        nameIdx = i;
        if (h.value == kStatic[i].value) { exact = i; break; }
      }
    }
    if (exact < kStaticCount) {
      out.push_back(static_cast<uint8_t>(0x80 | exact));
    } else if (nameIdx < kStaticCount) {

      const uint8_t mask = 0x1f;
      out.push_back(static_cast<uint8_t>(0x40 | (nameIdx < mask ? nameIdx : mask)));
      if (nameIdx >= mask) append(out, writeVarint(nameIdx - mask));
      appendString(out, 7, h.value);
    } else {

      const uint8_t mask = 0x07;
      const size_t n = h.name.size() >= mask ? mask : h.name.size();
      out.push_back(static_cast<uint8_t>(0x20 | n));
      if (h.name.size() >= mask) append(out, writeVarint(h.name.size() - mask));
      append(out, h.name.c_str());
      appendString(out, 7, h.value);
    }
  }
  return out;
}

bool decodeQpackHeaders(View block, std::vector<H3Header>& out) {
  if (block.empty()) return false;
  size_t pos = 1;
  while (pos < block.size) {
    const uint8_t b = block[pos++];
    if (b & 0x80) {
      const unsigned idx = b & 0x7f;
      if (idx >= kStaticCount) return false;
      out.emplace_back(kStatic[idx].name, kStatic[idx].value);
      continue;
    }
    std::string name;
    if (b & 0x40) {
      uint64_t idx = b & 0x1f;
      if (idx == 0x1f) {
        uint64_t extra = 0;
        size_t used = 0;
        if (!readVarint(block.sub(pos), extra, used)) return false;
        idx = 0x1f + extra;
        pos += used;
      }
      if (idx >= kStaticCount) return false;
      name = kStatic[idx].name;
    } else if ((b & 0xe0) == 0x20) {
      uint64_t n = b & 0x07;
      if (n == 7) {
        uint64_t extra = 0;
        size_t used = 0;
        if (!readVarint(block.sub(pos), extra, used)) return false;
        n = 7 + extra;
        pos += used;
      }
      if (n > block.size - pos) return false;
      name.assign(reinterpret_cast<const char*>(block.data + pos), static_cast<size_t>(n));
      pos += static_cast<size_t>(n);
    } else return false;
    if (pos >= block.size) return false;
    uint64_t valLen = block[pos++] & 0x7f;
    if (valLen == 0x7f) {
      uint64_t extra = 0;
      size_t used = 0;
      if (!readVarint(block.sub(pos), extra, used)) return false;
      valLen = 0x7f + extra;
      pos += used;
    }
    if (valLen > block.size - pos) return false;
    std::string value(reinterpret_cast<const char*>(block.data + pos), static_cast<size_t>(valLen));
    pos += static_cast<size_t>(valLen);
    out.emplace_back(std::move(name), std::move(value));
  }
  return true;
}

StreamMux::StreamMux(uint64_t initialWindow) : initialWindow_(initialWindow) {}

uint64_t StreamMux::open() {
  const uint64_t id = nextId_++;
  Stream s;
  s.sendCredit = initialWindow_;
  s.recvWindow = initialWindow_;
  streams_[id] = s;
  return id;
}

bool StreamMux::close(uint64_t streamId) { return streams_.erase(streamId) == 1; }
bool StreamMux::has(uint64_t streamId) const { return streams_.count(streamId) == 1; }

uint64_t StreamMux::availableCredit(uint64_t streamId) const {
  auto it = streams_.find(streamId);
  return it == streams_.end() ? 0 : it->second.sendCredit;
}

uint64_t StreamMux::takeCredit(uint64_t streamId, uint64_t want) {
  auto it = streams_.find(streamId);
  if (it == streams_.end()) return 0;
  const uint64_t n = std::min(want, it->second.sendCredit);
  it->second.sendCredit -= n;
  return n;
}

void StreamMux::grantCredit(uint64_t streamId, uint64_t bytes) {
  auto it = streams_.find(streamId);
  if (it != streams_.end()) it->second.sendCredit += bytes;
}

bool StreamMux::pushInbound(uint64_t streamId, View data) {
  auto it = streams_.find(streamId);
  if (it == streams_.end() || data.size > it->second.recvWindow) return false;
  it->second.recvWindow -= data.size;
  append(it->second.inbound, data);
  return true;
}

bool StreamMux::popInbound(uint64_t streamId, Bytes& out) {
  auto it = streams_.find(streamId);
  if (it == streams_.end() || it->second.inbound.empty()) return false;
  out.clear();
  out.swap(it->second.inbound);
  it->second.recvWindow += out.size();
  return true;
}

}
