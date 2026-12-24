#pragma once

#include "detail/net/common.h"
#include <cstring>

namespace croak {
namespace relay {
namespace perf {

inline View encodeCreditInto(uint32_t bytes, uint8_t (&buf)[4]) {
  buf[0] = static_cast<uint8_t>(bytes >> 24);
  buf[1] = static_cast<uint8_t>(bytes >> 16);
  buf[2] = static_cast<uint8_t>(bytes >> 8);
  buf[3] = static_cast<uint8_t>(bytes);
  return View(buf, 4);
}

template <size_t N>
inline View encodeGtInto(uint8_t op, uint32_t id, View payload,
                         uint8_t (&stack)[N], Bytes& fallback) {
  const size_t n = 5 + payload.size;
  if (n <= N) {
    stack[0] = op;
    stack[1] = static_cast<uint8_t>(id >> 24);
    stack[2] = static_cast<uint8_t>(id >> 16);
    stack[3] = static_cast<uint8_t>(id >> 8);
    stack[4] = static_cast<uint8_t>(id);
    if (payload.size) std::memcpy(stack + 5, payload.data, payload.size);
    return View(stack, n);
  }
  encodeGtFrame(op, id, payload, fallback);
  return View(fallback);
}

}
}
}
