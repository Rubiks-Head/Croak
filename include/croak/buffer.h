#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace croak {

using Bytes = std::vector<uint8_t>;

struct View {
  const uint8_t* data = nullptr;
  size_t size = 0;

  constexpr View() = default;
  constexpr View(const uint8_t* p, size_t n) : data(p), size(n) {}
  View(const Bytes& b) : data(b.data()), size(b.size()) {}

  bool empty() const { return size == 0; }
  uint8_t operator[](size_t i) const { return data[i]; }
  View sub(size_t off, size_t n = SIZE_MAX) const {
    if (off >= size) return {};
    const size_t len = n == SIZE_MAX ? size - off : (n < size - off ? n : size - off);
    return {data + off, len};
  }
  bool equals(const char* s) const {
    const size_t n = std::strlen(s);
    return size == n && std::memcmp(data, s, n) == 0;
  }
};

inline void append(Bytes& out, View v) {
  if (v.size) out.insert(out.end(), v.data, v.data + v.size);
}
inline void append(Bytes& out, const char* s) {
  const size_t n = std::strlen(s);
  out.insert(out.end(), reinterpret_cast<const uint8_t*>(s),
             reinterpret_cast<const uint8_t*>(s) + n);
}

}
