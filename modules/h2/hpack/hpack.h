#pragma once
#include "croak/buffer.h"
#include <cstdint>
#include <cstring>
#include <deque>
#include <string>
#include <utility>
#include <vector>

namespace croak {
namespace h2 {
namespace hpack {

using Header = std::pair<std::string, std::string>;
using Headers = std::vector<Header>;

inline View viewOf(const std::string& s) {
  return View(reinterpret_cast<const uint8_t*>(s.data()), s.size());
}
inline View viewOf(const char* s) {
  return View(reinterpret_cast<const uint8_t*>(s), std::strlen(s));
}

constexpr size_t kStaticTableSize = 61;
constexpr uint32_t kDefaultMaxTableSize = 4096;
constexpr uint32_t kEntryOverhead = 32;
constexpr uint64_t kMaxInt = 1ULL << 24;
constexpr uint64_t kMaxString = 1ULL << 20;
constexpr size_t kMaxHeaderFields = 4096;

struct StaticEntry {
  const char* name;
  const char* value;
};

const StaticEntry& staticEntry(size_t index);

void encodeInt(Bytes& out, uint8_t tag, unsigned prefixBits, uint64_t value);
bool decodeInt(View& in, unsigned prefixBits, uint64_t& out);

Bytes huffmanEncode(View raw);
bool huffmanDecode(View encoded, std::string& out);

uint32_t entrySize(const std::string& name, const std::string& value);

class Encoder {
 public:
  explicit Encoder(uint32_t maxTableSize = kDefaultMaxTableSize, bool huffman = true);

  void setMaxTableSize(uint32_t size);
  uint32_t maxTableSize() const { return max_; }
  size_t dynamicSize() const { return dynSize_; }
  size_t dynamicCount() const { return dyn_.size(); }

  Bytes encode(const Headers& headers);

 private:
  void addDynamic(const std::string& name, const std::string& value);
  size_t findIndexed(const std::string& name, const std::string& value) const;
  size_t findName(const std::string& name) const;
  void encodeString(Bytes& out, View s) const;

  uint32_t max_;
  bool sizeUpdatePending_ = false;
  bool huffman_;
  std::deque<Header> dyn_;
  size_t dynSize_ = 0;
};

class Decoder {
 public:
  explicit Decoder(uint32_t maxAllowedTableSize = kDefaultMaxTableSize);

  void setMaxAllowedTableSize(uint32_t size);
  uint32_t maxAllowedTableSize() const { return allowed_; }
  uint32_t maxTableSize() const { return max_; }
  size_t dynamicSize() const { return dynSize_; }
  size_t dynamicCount() const { return dyn_.size(); }

  bool decode(View block, Headers& out);

 private:
  bool updateMaxTableSize(uint32_t size);
  void addDynamic(const std::string& name, const std::string& value);
  bool lookup(size_t index, std::string& name, std::string& value) const;
  bool decodeString(View& in, std::string& out) const;

  uint32_t allowed_;
  uint32_t max_;
  std::deque<Header> dyn_;
  size_t dynSize_ = 0;
};

}
}
}
