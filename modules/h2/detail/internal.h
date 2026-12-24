#pragma once
#include "croak/buffer.h"
#include <cstdint>

namespace croak {
namespace h2 {
namespace detail {

constexpr uint32_t kMaxFrameSizeLimit = (1u << 24) - 1;
constexpr uint32_t kMaxWindow = 0x7fffffffu;

inline uint32_t readU32(const uint8_t* p) {
  return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
         (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

inline uint16_t readU16(const uint8_t* p) {
  return uint16_t((uint32_t(p[0]) << 8) | p[1]);
}

inline void putU32(Bytes& out, uint32_t v) {
  out.push_back(uint8_t(v >> 24));
  out.push_back(uint8_t(v >> 16));
  out.push_back(uint8_t(v >> 8));
  out.push_back(uint8_t(v));
}

inline std::string str(View v) {
  return std::string(reinterpret_cast<const char*>(v.data), v.size);
}

}
}
}
