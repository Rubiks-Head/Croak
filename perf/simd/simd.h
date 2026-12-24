#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
  CROAK_SIMD_AUTO = 0,
  CROAK_SIMD_SCALAR = 1,
  CROAK_SIMD_VECTOR = 2,
};

enum {
  CROAK_SIMD_BACKEND_SCALAR = 0,
  CROAK_SIMD_BACKEND_WASM128 = 1,
  CROAK_SIMD_BACKEND_SSE2 = 2,
  CROAK_SIMD_BACKEND_NEON = 3,
};

void* memcpy_fast(void* dst, const void* src, size_t n);

int memcmp_fast(const void* a, const void* b, size_t n);

void xorBuf(uint8_t* buf, const uint8_t* mask, size_t maskLen, size_t n);

uint32_t crc32c_update(uint32_t state, const uint8_t* data, size_t n);
uint32_t crc32c(const uint8_t* data, size_t n);

int croak_simd_available(void);
int croak_simd_backend(void);
const char* croak_simd_backend_name(void);
void croak_simd_set_override(int mode);

int croak_simd_selftest(void);

#ifdef __cplusplus
}

namespace croak {
namespace simd {
inline void* memcpy_fast(void* dst, const void* src, size_t n) {
  return ::memcpy_fast(dst, src, n);
}
inline int memcmp_fast(const void* a, const void* b, size_t n) {
  return ::memcmp_fast(a, b, n);
}
inline void xorBuf(uint8_t* buf, const uint8_t* mask, size_t maskLen, size_t n) {
  ::xorBuf(buf, mask, maskLen, n);
}
inline uint32_t crc32c(const uint8_t* data, size_t n) { return ::crc32c(data, n); }
inline uint32_t crc32c_update(uint32_t state, const uint8_t* data, size_t n) {
  return ::crc32c_update(state, data, n);
}
}
}
#endif
