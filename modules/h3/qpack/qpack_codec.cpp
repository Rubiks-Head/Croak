#include "qpack/qpack.h"

namespace croak {
namespace h3 {
namespace qpack {
namespace {

constexpr uint64_t kMaxInstructionBytes = 65536;

enum class InsnKind { SetCapacity, InsertNameRef, InsertLiteral, Duplicate };

struct Instruction {
  InsnKind kind = InsnKind::Duplicate;
  bool staticRef = false;
  uint64_t index = 0;
  std::string name;
  std::string value;
};

bool applyInsert(DynamicTable& table, const std::string& name,
                 const std::string& value, std::string& error) {
  if (!table.insert(name, value)) {
    error = "QPACK entry exceeds dynamic table capacity";
    return false;
  }
  return true;
}

bool parseInstruction(View in, const DynamicTable& table,
                      uint64_t maxCapacity, Instruction& out, size_t& used,
                      std::string& error) {
  if (in.empty()) return false;
  const uint8_t b = in[0];
  size_t pos = 0;
  if (b & 0x80) {
    out.kind = InsnKind::InsertNameRef;
    out.staticRef = (b & 0x40) != 0;
    if (!readPrefixedInt(in, 6, out.index, pos)) return false;
    if (!readString(in.sub(pos), 8, out.value, used)) return false;
    pos += used;
    if (out.staticRef) {
      if (out.index >= staticTableSize()) {
        error = "invalid static name reference";
        return false;
      }
      out.name = staticEntry(static_cast<size_t>(out.index)).name;
    } else {
      const DynamicEntry* e = table.atRelative(out.index);
      if (!e) {
        error = "invalid dynamic name reference";
        return false;
      }
      out.name = e->name;
    }
    used = pos;
    return true;
  }
  if ((b & 0xc0) == 0x40) {
    out.kind = InsnKind::InsertLiteral;
    if (!readString(in, 6, out.name, pos)) return false;
    if (!readString(in.sub(pos), 8, out.value, used)) return false;
    used = pos + used;
    return true;
  }
  if ((b & 0xe0) == 0x20) {
    out.kind = InsnKind::SetCapacity;
    if (!readPrefixedInt(in, 5, out.index, pos)) return false;
    if (out.index > maxCapacity) {
      error = "dynamic table capacity exceeds peer limit";
      return false;
    }
    used = pos;
    return true;
  }
  if ((b & 0xe0) == 0x00) {
    out.kind = InsnKind::Duplicate;
    if (!readPrefixedInt(in, 5, out.index, pos)) return false;
    used = pos;
    return true;
  }
  return false;
}

bool executeInstruction(DynamicTable& table, const Instruction& insn,
                        std::string& error) {
  switch (insn.kind) {
    case InsnKind::SetCapacity:
      table.setCapacity(insn.index);
      return true;
    case InsnKind::InsertNameRef:
    case InsnKind::InsertLiteral:
      return applyInsert(table, insn.name, insn.value, error);
    case InsnKind::Duplicate: {
      const DynamicEntry* e = table.atRelative(insn.index);
      if (!e) {
        error = "invalid duplicate reference";
        return false;
      }
      const std::string name = e->name;
      const std::string value = e->value;
      return applyInsert(table, name, value, error);
    }
  }
  return false;
}

uint64_t encodeRequiredInsertCount(uint64_t ric, uint64_t maxCapacity) {
  if (ric == 0) return 0;
  const uint64_t maxEntries = maxCapacity / 32;
  if (maxEntries == 0) return 0;
  return (ric % (2 * maxEntries)) + 1;
}

bool decodeRequiredInsertCount(uint64_t encoded, uint64_t insertCount,
                               uint64_t maxCapacity, uint64_t& ric,
                               std::string& error) {
  if (encoded == 0) {
    ric = 0;
    return true;
  }
  const uint64_t maxEntries = maxCapacity / 32;
  if (maxEntries == 0) {
    error = "encoded insert count with zero capacity";
    return false;
  }
  const uint64_t fullRange = 2 * maxEntries;
  if (encoded > fullRange) {
    error = "encoded insert count out of range";
    return false;
  }
  const uint64_t maxValue = insertCount + maxEntries;
  const uint64_t maxWrapped = (maxValue / fullRange) * fullRange;
  ric = maxWrapped + encoded - 1;
  if (ric > maxValue) {
    if (ric <= fullRange) {
      error = "encoded insert count out of range";
      return false;
    }
    ric -= fullRange;
  }
  if (ric == 0) {
    error = "encoded insert count must not decode to zero";
    return false;
  }
  return true;
}

bool findDynamicExact(const DynamicTable& table, uint64_t known,
                      const H3Header& h, uint64_t& rel) {
  if (known == 0) return false;
  const uint64_t base = known;
  for (uint64_t abs = base; abs > 0; --abs) {
    const DynamicEntry* e = table.atAbsolute(abs - 1);
    if (e && e->name == h.name && e->value == h.value) {
      rel = base - 1 - (abs - 1);
      return true;
    }
  }
  return false;
}

bool findDynamicName(const DynamicTable& table, uint64_t known,
                     const std::string& name, uint64_t& rel) {
  if (known == 0) return false;
  const uint64_t base = known;
  for (uint64_t abs = base; abs > 0; --abs) {
    const DynamicEntry* e = table.atAbsolute(abs - 1);
    if (e && e->name == name) {
      rel = base - 1 - (abs - 1);
      return true;
    }
  }
  return false;
}

}

Encoder::Encoder(uint64_t maxTableCapacity)
    : maxTableCapacity_(maxTableCapacity),
      table_(maxTableCapacity < 32 ? 0 : maxTableCapacity) {}

Bytes Encoder::setCapacity(uint64_t capacity) {
  if (capacity > maxTableCapacity_ || capacity > (uint64_t{1} << 62) - 1) {
    return {};
  }
  Bytes out = writePrefixedInt(capacity, 5, 0x20);
  std::string error;
  Instruction insn;
  insn.kind = InsnKind::SetCapacity;
  insn.index = capacity;
  executeInstruction(table_, insn, error);
  return out;
}

Bytes Encoder::insertStaticName(uint64_t staticIndex,
                                const std::string& value) {
  if (staticIndex >= staticTableSize() || table_.capacity() == 0) return {};
  const std::string name = staticEntry(static_cast<size_t>(staticIndex)).name;
  Bytes out = writePrefixedInt(staticIndex, 6, 0xc0);
  append(out, writeString(value, 8, 0));
  std::string error;
  if (!applyInstruction(View(out), error)) return {};
  return out;
}

Bytes Encoder::insertDynamicName(uint64_t relativeIndex,
                                 const std::string& value) {
  if (table_.capacity() == 0) return {};
  const DynamicEntry* e = table_.atRelative(relativeIndex);
  if (!e) return {};
  const std::string name = e->name;
  Bytes out = writePrefixedInt(relativeIndex, 6, 0x80);
  append(out, writeString(value, 8, 0));
  std::string error;
  if (!applyInstruction(View(out), error)) return {};
  return out;
}

Bytes Encoder::insertLiteral(const std::string& name,
                             const std::string& value) {
  if (table_.capacity() == 0) return {};
  Bytes out = writeString(name, 6, 0x40);
  append(out, writeString(value, 8, 0));
  std::string error;
  if (!applyInstruction(View(out), error)) return {};
  return out;
}

Bytes Encoder::duplicate(uint64_t relativeIndex) {
  if (table_.capacity() == 0 || !table_.atRelative(relativeIndex)) return {};
  Bytes out = writePrefixedInt(relativeIndex, 5, 0x00);
  std::string error;
  if (!applyInstruction(View(out), error)) return {};
  return out;
}

bool Encoder::applyInstruction(View instruction, std::string& error) {
  Instruction insn;
  size_t used = 0;
  if (!parseInstruction(instruction, table_, maxTableCapacity_, insn, used,
                        error) ||
      used != instruction.size) {
    if (error.empty()) error = "malformed encoder instruction";
    return false;
  }
  return executeInstruction(table_, insn, error);
}

Bytes Encoder::encodeFieldSection(const std::vector<H3Header>& headers,
                                  uint64_t knownReceivedCount) const {
  const bool dynamic = maxTableCapacity_ >= 32 && table_.capacity() > 0 &&
                       knownReceivedCount <= table_.insertCount();
  const uint64_t ric = dynamic ? knownReceivedCount : 0;
  Bytes out = writePrefixedInt(encodeRequiredInsertCount(ric, maxTableCapacity_),
                               8, 0x00);

  out.push_back(0x00);

  for (const auto& h : headers) {
    uint64_t dynRel = 0;
    if (dynamic && findDynamicExact(table_, ric, h, dynRel)) {
      append(out, writePrefixedInt(dynRel, 6, 0x80));
      continue;
    }
    const int exact = findStaticIndex(h);
    if (exact >= 0) {
      append(out, writePrefixedInt(static_cast<uint64_t>(exact), 6, 0xc0));
      continue;
    }
    if (dynamic && findDynamicName(table_, ric, h.name, dynRel)) {
      append(out, writePrefixedInt(dynRel, 4, 0x40));
      append(out, writeString(h.value, 8, 0));
      continue;
    }
    const int nameIdx = findStaticNameIndex(h.name);
    if (nameIdx >= 0) {
      append(out, writePrefixedInt(static_cast<uint64_t>(nameIdx), 4, 0x50));
      append(out, writeString(h.value, 8, 0));
    } else {
      append(out, writeString(h.name, 4, 0x20));
      append(out, writeString(h.value, 8, 0));
    }
  }
  return out;
}

Decoder::Decoder(uint64_t maxTableCapacity)
    : maxTableCapacity_(maxTableCapacity), table_(0) {}

bool Decoder::feedEncoderStream(View data, std::string& error) {
  if (!data.empty()) append(pending_, data);
  while (!pending_.empty()) {
    Instruction insn;
    size_t used = 0;
    const bool parsed = parseInstruction(View(pending_), table_,
                                         maxTableCapacity_, insn, used, error);
    if (!parsed) {
      if (error.empty() && pending_.size() <= kMaxInstructionBytes) return true;
      if (error.empty()) error = "oversized encoder instruction";
      return false;
    }
    if (used == 0) {
      error = "empty encoder instruction";
      return false;
    }
    if (!executeInstruction(table_, insn, error)) return false;
    pending_.erase(pending_.begin(), pending_.begin() + used);
  }
  return true;
}

bool Decoder::decodeFieldSection(View block, std::vector<H3Header>& out,
                                 bool& blocked, bool& ackRequired,
                                 std::string& error) const {
  out.clear();
  blocked = false;
  ackRequired = false;
  size_t pos = 0, used = 0;
  uint64_t encodedRic = 0, deltaBase = 0, ric = 0;
  if (!readPrefixedInt(block, 8, encodedRic, used)) {
    error = "malformed required insert count";
    return false;
  }
  pos = used;
  if (pos >= block.size) {
    error = "missing delta base";
    return false;
  }
  const bool negative = (block[pos] & 0x80) != 0;
  if (!readPrefixedInt(block.sub(pos), 7, deltaBase, used)) {
    error = "malformed delta base";
    return false;
  }
  pos += used;
  if (!decodeRequiredInsertCount(encodedRic, table_.insertCount(),
                                 maxTableCapacity_, ric, error)) {
    return false;
  }
  if (ric > table_.insertCount()) {
    blocked = true;
    return false;
  }
  uint64_t base = 0;
  if (negative) {
    if (deltaBase >= ric) {
      error = "negative base underflows required insert count";
      return false;
    }
    base = ric - deltaBase - 1;
  } else {
    base = ric + deltaBase;
    if (base < ric) {
      error = "base overflow";
      return false;
    }
  }
  ackRequired = ric != 0;

  while (pos < block.size) {
    const uint8_t b = block[pos++];
    if (b & 0x80) {
      const bool isStatic = (b & 0x40) != 0;
      uint64_t idx = 0;
      if (!readPrefixedInt(block.sub(pos - 1), 6, idx, used)) return false;
      pos = pos - 1 + used;
      if (isStatic) {
        if (idx >= staticTableSize()) {
          error = "invalid static index";
          return false;
        }
        out.push_back(staticEntry(static_cast<size_t>(idx)));
      } else {
        if (idx >= base || base - 1 - idx >= ric ||
            base - 1 - idx >= table_.insertCount()) {
          error = "invalid dynamic relative index";
          return false;
        }
        const DynamicEntry* e = table_.atAbsolute(base - 1 - idx);
        if (!e) {
          error = "dynamic entry evicted";
          return false;
        }
        out.emplace_back(e->name, e->value);
      }
      continue;
    }
    if ((b & 0xf0) == 0x10) {
      uint64_t idx = 0;
      if (!readPrefixedInt(block.sub(pos - 1), 4, idx, used)) return false;
      pos = pos - 1 + used;
      const uint64_t abs = base + idx;
      if (abs < base || abs >= ric || abs >= table_.insertCount()) {
        error = "invalid post-base index";
        return false;
      }
      const DynamicEntry* e = table_.atAbsolute(abs);
      if (!e) {
        error = "dynamic entry evicted";
        return false;
      }
      out.emplace_back(e->name, e->value);
      continue;
    }
    std::string name;
    if ((b & 0xc0) == 0x40) {
      const bool isStatic = (b & 0x10) != 0;
      uint64_t idx = 0;
      if (!readPrefixedInt(block.sub(pos - 1), 4, idx, used)) return false;
      pos = pos - 1 + used;
      if (isStatic) {
        if (idx >= staticTableSize()) {
          error = "invalid static name index";
          return false;
        }
        name = staticEntry(static_cast<size_t>(idx)).name;
      } else {
        if (idx >= base || base - 1 - idx >= ric ||
            base - 1 - idx >= table_.insertCount()) {
          error = "invalid dynamic name reference";
          return false;
        }
        const DynamicEntry* e = table_.atAbsolute(base - 1 - idx);
        if (!e) {
          error = "dynamic entry evicted";
          return false;
        }
        name = e->name;
      }
    } else if ((b & 0xf0) == 0x00) {
      uint64_t idx = 0;
      if (!readPrefixedInt(block.sub(pos - 1), 3, idx, used)) return false;
      pos = pos - 1 + used;
      const uint64_t abs = base + idx;
      if (abs < base || abs >= ric || abs >= table_.insertCount()) {
        error = "invalid post-base name reference";
        return false;
      }
      const DynamicEntry* e = table_.atAbsolute(abs);
      if (!e) {
        error = "dynamic entry evicted";
        return false;
      }
      name = e->name;
    } else if ((b & 0xe0) == 0x20) {
      if (!readString(block.sub(pos - 1), 4, name, used)) return false;
      pos = pos - 1 + used;
    } else {
      error = "unknown QPACK field line";
      return false;
    }
    std::string value;
    if (!readString(block.sub(pos), 8, value, used)) {
      error = "malformed field value";
      return false;
    }
    pos += used;
    out.emplace_back(std::move(name), std::move(value));
  }
  return true;
}

}
}
}
