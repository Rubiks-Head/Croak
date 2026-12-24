#pragma once
#include "croak/quic.h"
#include <cstddef>
#include <cstdint>
#include <deque>
#include <string>
#include <vector>

namespace croak {
namespace h3 {
namespace qpack {

bool readPrefixedInt(View in, unsigned prefixBits, uint64_t& value, size_t& used);
Bytes writePrefixedInt(uint64_t value, unsigned prefixBits, uint8_t prefixByte);

bool readString(View in, unsigned totalBits, std::string& out, size_t& used);
Bytes writeString(const std::string& s, unsigned totalBits, uint8_t prefixByte);

size_t staticTableSize();
H3Header staticEntry(size_t index);
int findStaticIndex(const H3Header& h);
int findStaticNameIndex(const std::string& name);

struct DynamicEntry {
  std::string name;
  std::string value;
  uint64_t absoluteIndex = 0;
  uint64_t size() const { return name.size() + value.size() + 32; }
};

class DynamicTable {
 public:
  explicit DynamicTable(uint64_t capacity = 0);

  void setCapacity(uint64_t capacity);
  uint64_t capacity() const { return capacity_; }
  uint64_t size() const { return size_; }
  uint64_t insertCount() const { return insertCount_; }
  uint64_t dropCount() const { return dropCount_; }
  uint64_t maxEntries() const { return capacity_ / 32; }

  bool insert(const std::string& name, const std::string& value);
  const DynamicEntry* atAbsolute(uint64_t abs) const;
  const DynamicEntry* atRelative(uint64_t rel) const;
  void clear();

 private:
  void evictTo(uint64_t targetSize);
  std::deque<DynamicEntry> entries_;
  uint64_t capacity_ = 0;
  uint64_t size_ = 0;
  uint64_t insertCount_ = 0;
  uint64_t dropCount_ = 0;
};

class Encoder {
 public:
  explicit Encoder(uint64_t maxTableCapacity = 0);

  uint64_t maxTableCapacity() const { return maxTableCapacity_; }
  DynamicTable& table() { return table_; }
  const DynamicTable& table() const { return table_; }

  Bytes setCapacity(uint64_t capacity);
  Bytes insertStaticName(uint64_t staticIndex, const std::string& value);
  Bytes insertDynamicName(uint64_t relativeIndex, const std::string& value);
  Bytes insertLiteral(const std::string& name, const std::string& value);
  Bytes duplicate(uint64_t relativeIndex);

  bool applyInstruction(View instruction, std::string& error);

  Bytes encodeFieldSection(const std::vector<H3Header>& headers,
                           uint64_t knownReceivedCount) const;

 private:
  uint64_t maxTableCapacity_ = 0;
  DynamicTable table_;
};

class Decoder {
 public:
  explicit Decoder(uint64_t maxTableCapacity = 0);

  uint64_t maxTableCapacity() const { return maxTableCapacity_; }
  uint64_t insertCount() const { return table_.insertCount(); }
  const DynamicTable& table() const { return table_; }

  bool feedEncoderStream(View data, std::string& error);

  bool decodeFieldSection(View block, std::vector<H3Header>& out,
                          bool& blocked, bool& ackRequired,
                          std::string& error) const;

 private:
  uint64_t maxTableCapacity_ = 0;
  DynamicTable table_;
  Bytes pending_;
};

Bytes sectionAcknowledgment(uint64_t streamId);
Bytes streamCancellation(uint64_t streamId);
Bytes insertCountIncrement(uint64_t increment);

struct DecoderInstruction {
  enum class Kind { SectionAck, StreamCancel, InsertCountInc } kind;
  uint64_t value = 0;
};
bool decodeDecoderInstruction(View in, DecoderInstruction& out);

}
}
}
