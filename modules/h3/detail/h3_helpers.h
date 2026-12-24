#pragma once
#include "croak/quic.h"
#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace croak {
namespace h3 {
namespace detail {

constexpr size_t kMaxFramePayload = 16 * 1024 * 1024;
constexpr size_t kRecvChunk = 16384;
constexpr uint64_t kMaxDynamicCapacity = 1 << 20;

inline bool isUnidirectional(uint64_t id) { return (id & 0x2) != 0; }

inline size_t decoderInstructionLength(View in) {
  if (in.empty()) return 0;
  const uint8_t b = in[0];
  const unsigned bits = (b & 0x80) ? 7 : 6;
  const uint8_t mask = static_cast<uint8_t>((1u << bits) - 1);
  if ((b & mask) < mask) return 1;
  size_t pos = 1;
  while (pos < in.size) {
    const uint8_t c = in[pos++];
    if ((c & 0x80) == 0) return pos;
  }
  return 0;
}

inline uint64_t fieldSectionSize(const std::vector<H3Header>& headers) {
  uint64_t sum = 0;
  for (const auto& h : headers) sum += h.name.size() + h.value.size() + 32;
  return sum;
}

inline bool validateFieldNames(const std::vector<H3Header>& headers) {
  for (const auto& h : headers) {
    for (char c : h.name) {
      if (std::isupper(static_cast<unsigned char>(c))) return false;
    }
  }
  return true;
}

}
}
}
