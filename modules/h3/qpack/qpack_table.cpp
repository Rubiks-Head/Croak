#include "qpack/qpack.h"
#include "qpack/huffman.h"

namespace croak {
namespace h3 {
namespace qpack {
namespace {

struct StaticEntry {
  const char* name;
  const char* value;
};

constexpr StaticEntry kStatic[] = {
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

bool readTailInt(View in, size_t& pos, uint64_t v, uint64_t& out) {
  unsigned shift = 0;
  while (pos < in.size) {
    if (shift > 56) return false;
    const uint8_t b = in[pos++];
    v += static_cast<uint64_t>(b & 0x7f) << shift;
    if ((b & 0x80) == 0) {
      if (v > (uint64_t{1} << 62) - 1) return false;
      out = v;
      return true;
    }
    shift += 7;
  }
  return false;
}

}

bool readPrefixedInt(View in, unsigned prefixBits, uint64_t& value,
                     size_t& used) {
  if (in.empty() || prefixBits < 1 || prefixBits > 8) return false;
  const uint64_t maxPrefix = (uint64_t{1} << prefixBits) - 1;
  const uint64_t first = in[0] & maxPrefix;
  if (first < maxPrefix) {
    value = first;
    used = 1;
    return true;
  }
  size_t pos = 1;
  uint64_t out = 0;
  if (!readTailInt(in, pos, first, out)) return false;
  value = out;
  used = pos;
  return true;
}

Bytes writePrefixedInt(uint64_t value, unsigned prefixBits,
                       uint8_t prefixByte) {
  if (prefixBits < 1 || prefixBits > 8) return {};
  const uint64_t maxPrefix = (uint64_t{1} << prefixBits) - 1;
  Bytes out;
  if (value < maxPrefix) {
    out.push_back(static_cast<uint8_t>(prefixByte | value));
    return out;
  }
  out.push_back(static_cast<uint8_t>(prefixByte | maxPrefix));
  uint64_t rest = value - maxPrefix;
  while (rest >= 128) {
    out.push_back(static_cast<uint8_t>(0x80 | (rest & 0x7f)));
    rest >>= 7;
  }
  out.push_back(static_cast<uint8_t>(rest));
  return out;
}

bool readString(View in, unsigned totalBits, std::string& out, size_t& used) {
  if (in.empty() || totalBits < 2 || totalBits > 8) return false;
  const unsigned lenBits = totalBits - 1;
  const uint64_t lenMax = (uint64_t{1} << lenBits) - 1;
  const uint8_t huffman = static_cast<uint8_t>(in[0] & (1u << lenBits));
  const uint64_t first = in[0] & lenMax;
  uint64_t len = first;
  size_t pos = 1;
  if (first == lenMax) {
    if (!readTailInt(in, pos, first, len)) return false;
  }
  if (len > in.size - pos) return false;
  const View raw = in.sub(pos, static_cast<size_t>(len));
  pos += static_cast<size_t>(len);
  if (huffman) {
    if (!huffmanDecode(raw, out)) return false;
  } else {
    out.assign(reinterpret_cast<const char*>(raw.data), raw.size);
  }
  used = pos;
  return true;
}

Bytes writeString(const std::string& s, unsigned totalBits,
                  uint8_t prefixByte) {
  if (totalBits < 2 || totalBits > 8) return {};
  Bytes out = writePrefixedInt(s.size(), totalBits - 1, prefixByte);
  append(out, s.c_str());
  return out;
}

size_t staticTableSize() { return kStaticCount; }

H3Header staticEntry(size_t index) {
  if (index >= kStaticCount) return {};
  return H3Header(kStatic[index].name, kStatic[index].value);
}

int findStaticIndex(const H3Header& h) {
  for (size_t i = 0; i < kStaticCount; ++i) {
    if (h.name == kStatic[i].name && h.value == kStatic[i].value) {
      return static_cast<int>(i);
    }
  }
  return -1;
}

int findStaticNameIndex(const std::string& name) {
  for (size_t i = 0; i < kStaticCount; ++i) {
    if (name == kStatic[i].name) return static_cast<int>(i);
  }
  return -1;
}

DynamicTable::DynamicTable(uint64_t capacity) : capacity_(capacity) {}

void DynamicTable::evictTo(uint64_t targetSize) {
  while (size_ > targetSize && !entries_.empty()) {
    size_ -= entries_.front().size();
    entries_.pop_front();
    ++dropCount_;
  }
}

void DynamicTable::setCapacity(uint64_t capacity) {
  capacity_ = capacity;
  evictTo(capacity_);
}

bool DynamicTable::insert(const std::string& name, const std::string& value) {
  const uint64_t entrySize = name.size() + value.size() + 32;
  if (entrySize > capacity_) return false;
  evictTo(capacity_ - entrySize);
  entries_.push_back(DynamicEntry{name, value, insertCount_});
  ++insertCount_;
  size_ += entrySize;
  return true;
}

const DynamicEntry* DynamicTable::atAbsolute(uint64_t abs) const {
  if (abs >= insertCount_ || abs < dropCount_) return nullptr;
  return &entries_[static_cast<size_t>(abs - dropCount_)];
}

const DynamicEntry* DynamicTable::atRelative(uint64_t rel) const {
  if (rel >= entries_.size()) return nullptr;
  return &entries_[entries_.size() - 1 - static_cast<size_t>(rel)];
}

void DynamicTable::clear() {
  entries_.clear();
  size_ = 0;
  insertCount_ = 0;
  dropCount_ = 0;
}

Bytes sectionAcknowledgment(uint64_t streamId) {
  return writePrefixedInt(streamId, 7, 0x80);
}

Bytes streamCancellation(uint64_t streamId) {
  return writePrefixedInt(streamId, 6, 0x40);
}

Bytes insertCountIncrement(uint64_t increment) {
  return writePrefixedInt(increment, 6, 0x00);
}

bool decodeDecoderInstruction(View in, DecoderInstruction& out) {
  if (in.empty()) return false;
  const uint8_t b = in[0];
  size_t used = 0;
  if (b & 0x80) {
    out.kind = DecoderInstruction::Kind::SectionAck;
    if (!readPrefixedInt(in, 7, out.value, used) || used != in.size) {
      return false;
    }
  } else if (b & 0x40) {
    out.kind = DecoderInstruction::Kind::StreamCancel;
    if (!readPrefixedInt(in, 6, out.value, used) || used != in.size) {
      return false;
    }
  } else {
    out.kind = DecoderInstruction::Kind::InsertCountInc;
    if (!readPrefixedInt(in, 6, out.value, used) || used != in.size ||
        out.value == 0) {
      return false;
    }
  }
  return true;
}

}
}
}
