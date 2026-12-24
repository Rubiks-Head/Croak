#include "hpack.h"
#include <algorithm>
#include <cstring>

namespace croak {
namespace h2 {
namespace hpack {
namespace {

struct HuffCode {
  uint32_t code;
  uint8_t bits;
};
constexpr HuffCode kHuffman[257] = {
    {0x1ff8, 13}, {0x7fffd8, 23}, {0xfffffe2, 28},
    {0xfffffe3, 28}, {0xfffffe4, 28}, {0xfffffe5, 28},
    {0xfffffe6, 28}, {0xfffffe7, 28}, {0xfffffe8, 28},
    {0xffffea, 24}, {0x3ffffffc, 30}, {0xfffffe9, 28},
    {0xfffffea, 28}, {0x3ffffffd, 30}, {0xfffffeb, 28},
    {0xfffffec, 28}, {0xfffffed, 28}, {0xfffffee, 28},
    {0xfffffef, 28}, {0xffffff0, 28}, {0xffffff1, 28},
    {0xffffff2, 28}, {0x3ffffffe, 30}, {0xffffff3, 28},
    {0xffffff4, 28}, {0xffffff5, 28}, {0xffffff6, 28},
    {0xffffff7, 28}, {0xffffff8, 28}, {0xffffff9, 28},
    {0xffffffa, 28}, {0xffffffb, 28}, {0x14, 6},
    {0x3f8, 10}, {0x3f9, 10}, {0xffa, 12},
    {0x1ff9, 13}, {0x15, 6}, {0xf8, 8},
    {0x7fa, 11}, {0x3fa, 10}, {0x3fb, 10},
    {0xf9, 8}, {0x7fb, 11}, {0xfa, 8},
    {0x16, 6}, {0x17, 6}, {0x18, 6},
    {0x0, 5}, {0x1, 5}, {0x2, 5},
    {0x19, 6}, {0x1a, 6}, {0x1b, 6},
    {0x1c, 6}, {0x1d, 6}, {0x1e, 6},
    {0x1f, 6}, {0x5c, 7}, {0xfb, 8},
    {0x7ffc, 15}, {0x20, 6}, {0xffb, 12},
    {0x3fc, 10}, {0x1ffa, 13}, {0x21, 6},
    {0x5d, 7}, {0x5e, 7}, {0x5f, 7},
    {0x60, 7}, {0x61, 7}, {0x62, 7},
    {0x63, 7}, {0x64, 7}, {0x65, 7},
    {0x66, 7}, {0x67, 7}, {0x68, 7},
    {0x69, 7}, {0x6a, 7}, {0x6b, 7},
    {0x6c, 7}, {0x6d, 7}, {0x6e, 7},
    {0x6f, 7}, {0x70, 7}, {0x71, 7},
    {0x72, 7}, {0xfc, 8}, {0x73, 7},
    {0xfd, 8}, {0x1ffb, 13}, {0x7fff0, 19},
    {0x1ffc, 13}, {0x3ffc, 14}, {0x22, 6},
    {0x7ffd, 15}, {0x3, 5}, {0x23, 6},
    {0x4, 5}, {0x24, 6}, {0x5, 5},
    {0x25, 6}, {0x26, 6}, {0x27, 6},
    {0x6, 5}, {0x74, 7}, {0x75, 7},
    {0x28, 6}, {0x29, 6}, {0x2a, 6},
    {0x7, 5}, {0x2b, 6}, {0x76, 7},
    {0x2c, 6}, {0x8, 5}, {0x9, 5},
    {0x2d, 6}, {0x77, 7}, {0x78, 7},
    {0x79, 7}, {0x7a, 7}, {0x7b, 7},
    {0x7ffe, 15}, {0x7fc, 11}, {0x3ffd, 14},
    {0x1ffd, 13}, {0xffffffc, 28}, {0xfffe6, 20},
    {0x3fffd2, 22}, {0xfffe7, 20}, {0xfffe8, 20},
    {0x3fffd3, 22}, {0x3fffd4, 22}, {0x3fffd5, 22},
    {0x7fffd9, 23}, {0x3fffd6, 22}, {0x7fffda, 23},
    {0x7fffdb, 23}, {0x7fffdc, 23}, {0x7fffdd, 23},
    {0x7fffde, 23}, {0xffffeb, 24}, {0x7fffdf, 23},
    {0xffffec, 24}, {0xffffed, 24}, {0x3fffd7, 22},
    {0x7fffe0, 23}, {0xffffee, 24}, {0x7fffe1, 23},
    {0x7fffe2, 23}, {0x7fffe3, 23}, {0x7fffe4, 23},
    {0x1fffdc, 21}, {0x3fffd8, 22}, {0x7fffe5, 23},
    {0x3fffd9, 22}, {0x7fffe6, 23}, {0x7fffe7, 23},
    {0xffffef, 24}, {0x3fffda, 22}, {0x1fffdd, 21},
    {0xfffe9, 20}, {0x3fffdb, 22}, {0x3fffdc, 22},
    {0x7fffe8, 23}, {0x7fffe9, 23}, {0x1fffde, 21},
    {0x7fffea, 23}, {0x3fffdd, 22}, {0x3fffde, 22},
    {0xfffff0, 24}, {0x1fffdf, 21}, {0x3fffdf, 22},
    {0x7fffeb, 23}, {0x7fffec, 23}, {0x1fffe0, 21},
    {0x1fffe1, 21}, {0x3fffe0, 22}, {0x1fffe2, 21},
    {0x7fffed, 23}, {0x3fffe1, 22}, {0x7fffee, 23},
    {0x7fffef, 23}, {0xfffea, 20}, {0x3fffe2, 22},
    {0x3fffe3, 22}, {0x3fffe4, 22}, {0x7ffff0, 23},
    {0x3fffe5, 22}, {0x3fffe6, 22}, {0x7ffff1, 23},
    {0x3ffffe0, 26}, {0x3ffffe1, 26}, {0xfffeb, 20},
    {0x7fff1, 19}, {0x3fffe7, 22}, {0x7ffff2, 23},
    {0x3fffe8, 22}, {0x1ffffec, 25}, {0x3ffffe2, 26},
    {0x3ffffe3, 26}, {0x3ffffe4, 26}, {0x7ffffde, 27},
    {0x7ffffdf, 27}, {0x3ffffe5, 26}, {0xfffff1, 24},
    {0x1ffffed, 25}, {0x7fff2, 19}, {0x1fffe3, 21},
    {0x3ffffe6, 26}, {0x7ffffe0, 27}, {0x7ffffe1, 27},
    {0x3ffffe7, 26}, {0x7ffffe2, 27}, {0xfffff2, 24},
    {0x1fffe4, 21}, {0x1fffe5, 21}, {0x3ffffe8, 26},
    {0x3ffffe9, 26}, {0xffffffd, 28}, {0x7ffffe3, 27},
    {0x7ffffe4, 27}, {0x7ffffe5, 27}, {0xfffec, 20},
    {0xfffff3, 24}, {0xfffed, 20}, {0x1fffe6, 21},
    {0x3fffe9, 22}, {0x1fffe7, 21}, {0x1fffe8, 21},
    {0x7ffff3, 23}, {0x3fffea, 22}, {0x3fffeb, 22},
    {0x1ffffee, 25}, {0x1ffffef, 25}, {0xfffff4, 24},
    {0xfffff5, 24}, {0x3ffffea, 26}, {0x7ffff4, 23},
    {0x3ffffeb, 26}, {0x7ffffe6, 27}, {0x3ffffec, 26},
    {0x3ffffed, 26}, {0x7ffffe7, 27}, {0x7ffffe8, 27},
    {0x7ffffe9, 27}, {0x7ffffea, 27}, {0x7ffffeb, 27},
    {0xffffffe, 28}, {0x7ffffec, 27}, {0x7ffffed, 27},
    {0x7ffffee, 27}, {0x7ffffef, 27}, {0x7fffff0, 27},
    {0x3ffffee, 26}, {0x3fffffff, 30},
};

constexpr StaticEntry kStatic[kStaticTableSize] = {
    {":authority", ""}, {":method", "GET"}, {":method", "POST"},
    {":path", "/"}, {":path", "/index.html"}, {":scheme", "http"},
    {":scheme", "https"}, {":status", "200"}, {":status", "204"},
    {":status", "206"}, {":status", "304"}, {":status", "400"},
    {":status", "404"}, {":status", "500"}, {"accept-charset", ""},
    {"accept-encoding", "gzip, deflate"}, {"accept-language", ""},
    {"accept-ranges", ""}, {"accept", ""}, {"access-control-allow-origin", ""},
    {"age", ""}, {"allow", ""}, {"authorization", ""},
    {"cache-control", ""}, {"content-disposition", ""}, {"content-encoding", ""},
    {"content-language", ""}, {"content-length", ""}, {"content-location", ""},
    {"content-range", ""}, {"content-type", ""}, {"cookie", ""},
    {"date", ""}, {"etag", ""}, {"expect", ""},
    {"expires", ""}, {"from", ""}, {"host", ""},
    {"if-match", ""}, {"if-modified-since", ""}, {"if-none-match", ""},
    {"if-range", ""}, {"if-unmodified-since", ""}, {"last-modified", ""},
    {"link", ""}, {"location", ""}, {"max-forwards", ""},
    {"proxy-authenticate", ""}, {"proxy-authorization", ""}, {"range", ""},
    {"referer", ""}, {"refresh", ""}, {"retry-after", ""},
    {"server", ""}, {"set-cookie", ""}, {"strict-transport-security", ""},
    {"transfer-encoding", ""}, {"user-agent", ""}, {"vary", ""},
    {"via", ""}, {"www-authenticate", ""},
};

struct TrieNode {
  int child[2] = {-1, -1};
  int symbol = -1;
};

const std::vector<TrieNode>& huffmanTrie() {
  static const std::vector<TrieNode> trie = [] {
    std::vector<TrieNode> nodes(1);
    for (int sym = 0; sym <= 256; ++sym) {
      int cur = 0;
      for (int bit = kHuffman[sym].bits - 1; bit >= 0; --bit) {
        const int b = (kHuffman[sym].code >> bit) & 1;
        if (nodes[cur].child[b] < 0) {
          nodes[cur].child[b] = static_cast<int>(nodes.size());
          nodes.emplace_back();
        }
        cur = nodes[cur].child[b];
      }
      nodes[cur].symbol = sym;
    }
    return nodes;
  }();
  return trie;
}

bool isSensitive(const std::string& name) {
  return name == "authorization" || name == "proxy-authorization" ||
         name == "cookie" || name == "set-cookie";
}

}

const StaticEntry& staticEntry(size_t index) { return kStatic[index - 1]; }

uint32_t entrySize(const std::string& name, const std::string& value) {
  return static_cast<uint32_t>(name.size() + value.size() + kEntryOverhead);
}

void encodeInt(Bytes& out, uint8_t tag, unsigned prefixBits, uint64_t value) {
  const uint64_t maxPrefix = (1ULL << prefixBits) - 1;
  const uint8_t prefix = static_cast<uint8_t>(tag & ~(0xffu >> (8 - prefixBits)));
  if (value < maxPrefix) {
    out.push_back(static_cast<uint8_t>(prefix | value));
    return;
  }
  out.push_back(static_cast<uint8_t>(prefix | maxPrefix));
  value -= maxPrefix;
  while (value >= 128) {
    out.push_back(static_cast<uint8_t>((value & 0x7f) | 0x80));
    value >>= 7;
  }
  out.push_back(static_cast<uint8_t>(value));
}

bool decodeInt(View& in, unsigned prefixBits, uint64_t& out) {
  if (in.empty()) return false;
  const uint64_t mask = (1ULL << prefixBits) - 1;
  uint64_t value = in[0] & mask;
  in = in.sub(1);
  if (value < mask) {
    out = value;
    return true;
  }
  unsigned shift = 0;
  for (;;) {
    if (in.empty() || shift > 56) return false;
    const uint8_t b = in[0];
    in = in.sub(1);
    const uint64_t add = static_cast<uint64_t>(b & 0x7f) << shift;
    if (add > kMaxInt || value > kMaxInt - add) return false;
    value += add;
    if (!(b & 0x80)) break;
    shift += 7;
  }
  out = value;
  return true;
}

Bytes huffmanEncode(View raw) {
  Bytes out;
  uint64_t acc = 0;
  int bits = 0;
  for (size_t i = 0; i < raw.size; ++i) {
    const HuffCode& h = kHuffman[raw[i]];
    acc = (acc << h.bits) | h.code;
    bits += h.bits;
    while (bits >= 8) {
      bits -= 8;
      out.push_back(static_cast<uint8_t>((acc >> bits) & 0xff));
    }
  }
  if (bits > 0) {
    const uint8_t pad = static_cast<uint8_t>(0xffu >> bits);
    out.push_back(static_cast<uint8_t>((acc & ((1u << bits) - 1)) << (8 - bits)) | pad);
  }
  return out;
}

bool huffmanDecode(View encoded, std::string& out) {
  out.clear();
  const auto& trie = huffmanTrie();
  int node = 0;
  unsigned partialBits = 0;
  uint32_t partial = 0;
  for (size_t i = 0; i < encoded.size; ++i) {
    for (int b = 7; b >= 0; --b) {
      const int bit = (encoded[i] >> b) & 1;
      node = trie[node].child[bit];
      if (node < 0) return false;
      partial = (partial << 1) | static_cast<uint32_t>(bit);
      ++partialBits;
      if (trie[node].symbol >= 0) {
        if (trie[node].symbol == 256) return false;
        out.push_back(static_cast<char>(trie[node].symbol));
        node = 0;
        partial = 0;
        partialBits = 0;
      }
    }
  }

  if (partialBits > 7 || partial != ((1u << partialBits) - 1)) return false;
  return true;
}

Encoder::Encoder(uint32_t maxTableSize, bool huffman)
    : max_(maxTableSize), huffman_(huffman) {}

void Encoder::setMaxTableSize(uint32_t size) {
  max_ = size;
  sizeUpdatePending_ = true;
  while (!dyn_.empty() && dynSize_ > max_) {
    dynSize_ -= entrySize(dyn_.back().first, dyn_.back().second);
    dyn_.pop_back();
  }
}

size_t Encoder::findIndexed(const std::string& name, const std::string& value) const {
  for (size_t i = 1; i <= kStaticTableSize; ++i) {
    const auto& e = staticEntry(i);
    if (name == e.name && value == e.value) return i;
  }
  for (size_t i = 0; i < dyn_.size(); ++i) {
    if (dyn_[i].first == name && dyn_[i].second == value)
      return kStaticTableSize + 1 + i;
  }
  return 0;
}

size_t Encoder::findName(const std::string& name) const {
  for (size_t i = 1; i <= kStaticTableSize; ++i) {
    if (name == staticEntry(i).name) return i;
  }
  for (size_t i = 0; i < dyn_.size(); ++i) {
    if (dyn_[i].first == name) return kStaticTableSize + 1 + i;
  }
  return 0;
}

void Encoder::addDynamic(const std::string& name, const std::string& value) {
  const uint32_t size = entrySize(name, value);
  while (!dyn_.empty() && dynSize_ + size > max_) {
    dynSize_ -= entrySize(dyn_.back().first, dyn_.back().second);
    dyn_.pop_back();
  }
  if (size <= max_) {
    dyn_.emplace_front(name, value);
    dynSize_ += size;
  }
}

void Encoder::encodeString(Bytes& out, View s) const {
  Bytes huff;
  bool useHuff = false;
  if (huffman_ && !s.empty()) {
    huff = huffmanEncode(s);
    useHuff = huff.size() <= s.size;
  }
  const View payload = useHuff ? View(huff) : s;
  encodeInt(out, useHuff ? 0x80 : 0x00, 7, payload.size);
  append(out, payload);
}

Bytes Encoder::encode(const Headers& headers) {
  Bytes out;
  if (sizeUpdatePending_) {
    encodeInt(out, 0x20, 5, max_);
    sizeUpdatePending_ = false;
  }
  for (const auto& [name, value] : headers) {
    const size_t exact = findIndexed(name, value);
    if (exact != 0) {
      encodeInt(out, 0x80, 7, exact);
      continue;
    }
    const size_t nameIdx = isSensitive(name) ? 0 : findName(name);
    if (isSensitive(name)) {
      encodeInt(out, 0x10, 4, 0);
      encodeString(out, viewOf(name));
    } else if (nameIdx != 0) {
      encodeInt(out, 0x40, 6, nameIdx);
    } else {
      encodeInt(out, 0x40, 6, 0);
      encodeString(out, viewOf(name));
    }
    encodeString(out, viewOf(value));
    if (!isSensitive(name)) addDynamic(name, value);
  }
  return out;
}

Decoder::Decoder(uint32_t maxAllowedTableSize)
    : allowed_(maxAllowedTableSize), max_(maxAllowedTableSize) {}

void Decoder::setMaxAllowedTableSize(uint32_t size) {
  allowed_ = size;
  if (max_ > allowed_) updateMaxTableSize(allowed_);
}

bool Decoder::updateMaxTableSize(uint32_t size) {
  if (size > allowed_) return false;
  max_ = size;
  while (!dyn_.empty() && dynSize_ > max_) {
    dynSize_ -= entrySize(dyn_.back().first, dyn_.back().second);
    dyn_.pop_back();
  }
  return true;
}

void Decoder::addDynamic(const std::string& name, const std::string& value) {
  const uint32_t size = entrySize(name, value);
  while (!dyn_.empty() && dynSize_ + size > max_) {
    dynSize_ -= entrySize(dyn_.back().first, dyn_.back().second);
    dyn_.pop_back();
  }
  if (size <= max_) {
    dyn_.emplace_front(name, value);
    dynSize_ += size;
  }
}

bool Decoder::lookup(size_t index, std::string& name, std::string& value) const {
  if (index == 0) return false;
  if (index <= kStaticTableSize) {
    const auto& e = staticEntry(index);
    name = e.name;
    value = e.value;
    return true;
  }
  const size_t d = index - kStaticTableSize - 1;
  if (d >= dyn_.size()) return false;
  name = dyn_[d].first;
  value = dyn_[d].second;
  return true;
}

bool Decoder::decodeString(View& in, std::string& out) const {
  if (in.empty()) return false;
  const bool huff = (in[0] & 0x80) != 0;
  uint64_t len = 0;
  if (!decodeInt(in, 7, len) || len > kMaxString || in.size < len) return false;
  const View raw = in.sub(0, static_cast<size_t>(len));
  in = in.sub(static_cast<size_t>(len));
  if (huff) return huffmanDecode(raw, out);
  out.assign(reinterpret_cast<const char*>(raw.data), raw.size);
  return true;
}

bool Decoder::decode(View block, Headers& out) {
  View in = block;
  while (!in.empty()) {
    const uint8_t b = in[0];
    uint64_t index = 0;
    if (b & 0x80) {
      std::string name, value;
      if (!decodeInt(in, 7, index) || !lookup(static_cast<size_t>(index), name, value))
        return false;
      out.emplace_back(name, value);
    } else if (b & 0x40) {
      if (!decodeInt(in, 6, index)) return false;
      std::string name, value;
      if (index == 0 && !decodeString(in, name)) return false;
      if (index != 0 && !lookup(static_cast<size_t>(index), name, value)) return false;
      if (!decodeString(in, value)) return false;
      out.emplace_back(name, value);
      addDynamic(name, value);
    } else if (b & 0x20) {
      uint64_t size = 0;
      if (!decodeInt(in, 5, size) || size > allowed_ || !updateMaxTableSize(static_cast<uint32_t>(size)))
        return false;
    } else {
      const bool neverIndexed = (b & 0x10) != 0;
      (void)neverIndexed;
      if (!decodeInt(in, 4, index)) return false;
      std::string name, value;
      if (index == 0 && !decodeString(in, name)) return false;
      if (index != 0 && !lookup(static_cast<size_t>(index), name, value)) return false;
      if (!decodeString(in, value)) return false;
      out.emplace_back(name, value);
    }
    if (out.size() > kMaxHeaderFields) return false;
  }
  return true;
}

}
}
}
