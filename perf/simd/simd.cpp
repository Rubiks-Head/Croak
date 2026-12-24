#include "simd.h"

#if defined(__wasm_simd128__)
#include <wasm_simd128.h>
#define CROAK_VEC_WASM 1
#define CROAK_COMPILED_SIMD 1
#define CROAK_BACKEND_ID CROAK_SIMD_BACKEND_WASM128
#define CROAK_BACKEND_NAME "wasm-simd128"
using Vec = v128_t;
inline Vec v_set1(uint32_t x) { return wasm_i32x4_splat(static_cast<int32_t>(x)); }
inline Vec v_set4(uint32_t a, uint32_t b, uint32_t c, uint32_t d) {
  return wasm_i32x4_make(static_cast<int32_t>(a), static_cast<int32_t>(b),
                         static_cast<int32_t>(c), static_cast<int32_t>(d));
}
inline Vec v_load(const void* p) { return wasm_v128_load(p); }
inline void v_store(void* p, Vec v) { wasm_v128_store(p, v); }
inline Vec v_xor(Vec a, Vec b) { return wasm_v128_xor(a, b); }
inline Vec v_and(Vec a, Vec b) { return wasm_v128_and(a, b); }
inline Vec v_shr1(Vec a) { return wasm_u32x4_shr(a, 1); }
inline Vec v_eq(Vec a, Vec b) { return wasm_i32x4_eq(a, b); }
inline uint32_t v_diff_mask(Vec a, Vec b) {
  return static_cast<uint32_t>(wasm_i8x16_bitmask(wasm_v128_xor(a, b)));
}
#elif defined(__SSE2__)
#include <emmintrin.h>
#define CROAK_VEC_SSE2 1
#define CROAK_COMPILED_SIMD 1
#define CROAK_BACKEND_ID CROAK_SIMD_BACKEND_SSE2
#define CROAK_BACKEND_NAME "x86-sse2"
using Vec = __m128i;
inline Vec v_set1(uint32_t x) { return _mm_set1_epi32(static_cast<int>(x)); }
inline Vec v_set4(uint32_t a, uint32_t b, uint32_t c, uint32_t d) {
  return _mm_set_epi32(static_cast<int>(d), static_cast<int>(c),
                       static_cast<int>(b), static_cast<int>(a));
}
inline Vec v_load(const void* p) { return _mm_loadu_si128(static_cast<const __m128i*>(p)); }
inline void v_store(void* p, Vec v) { _mm_storeu_si128(static_cast<__m128i*>(p), v); }
inline Vec v_xor(Vec a, Vec b) { return _mm_xor_si128(a, b); }
inline Vec v_and(Vec a, Vec b) { return _mm_and_si128(a, b); }
inline Vec v_shr1(Vec a) { return _mm_srli_epi32(a, 1); }
inline Vec v_eq(Vec a, Vec b) { return _mm_cmpeq_epi32(a, b); }
inline uint32_t v_diff_mask(Vec a, Vec b) {
  return static_cast<uint32_t>(_mm_movemask_epi8(_mm_cmpeq_epi8(a, b)) ^ 0xffff);
}
#elif defined(__ARM_NEON) || defined(__ARM_NEON__)
#include <arm_neon.h>
#define CROAK_VEC_NEON 1
#define CROAK_COMPILED_SIMD 1
#define CROAK_BACKEND_ID CROAK_SIMD_BACKEND_NEON
#define CROAK_BACKEND_NAME "arm-neon"
using Vec = uint32x4_t;
inline Vec v_set1(uint32_t x) { return vdupq_n_u32(x); }
inline Vec v_set4(uint32_t a, uint32_t b, uint32_t c, uint32_t d) {
  const uint32_t w[4] = {a, b, c, d};
  return vld1q_u32(w);
}
inline Vec v_load(const void* p) { return vreinterpretq_u32_u8(vld1q_u8(static_cast<const uint8_t*>(p))); }
inline void v_store(void* p, Vec v) { vst1q_u8(static_cast<uint8_t*>(p), vreinterpretq_u8_u32(v)); }
inline Vec v_xor(Vec a, Vec b) { return veorq_u32(a, b); }
inline Vec v_and(Vec a, Vec b) { return vandq_u32(a, b); }
inline Vec v_shr1(Vec a) { return vshrq_n_u32(a, 1); }
inline Vec v_eq(Vec a, Vec b) { return vceqq_u32(a, b); }
inline uint32_t v_diff_mask(Vec a, Vec b) {
  uint8_t d[16];
  vst1q_u8(d, veorq_u8(vreinterpretq_u8_u32(a), vreinterpretq_u8_u32(b)));
  uint32_t m = 0;
  for (int i = 0; i < 16; ++i) if (d[i]) m |= (1u << i);
  return m;
}
#else
#define CROAK_COMPILED_SIMD 0
#define CROAK_BACKEND_ID CROAK_SIMD_BACKEND_SCALAR
#define CROAK_BACKEND_NAME "scalar"
#endif

namespace {

struct U64 {
  uint64_t v;
} __attribute__((packed, aligned(1)));

inline uint64_t ld64(const void* p) {
  U64 x;
  __builtin_memcpy(&x, p, sizeof(x));
  return x.v;
}
inline void st64(void* p, uint64_t v) {
  U64 x = {v};
  __builtin_memcpy(p, &x, sizeof(x));
}

void* memcpy_scalar(void* dst, const void* src, size_t n) {
  uint8_t* d = static_cast<uint8_t*>(dst);
  const uint8_t* s = static_cast<const uint8_t*>(src);
  while (n >= 8) { st64(d, ld64(s)); d += 8; s += 8; n -= 8; }
  while (n--) *d++ = *s++;
  return dst;
}

int memcmp_scalar(const void* a, const void* b, size_t n) {
  const uint8_t* x = static_cast<const uint8_t*>(a);
  const uint8_t* y = static_cast<const uint8_t*>(b);
  while (n >= 8) {
    const uint64_t u = ld64(x), v = ld64(y);
    if (u != v) {
      for (int i = 0; i < 8; ++i)
        if (x[i] != y[i]) return static_cast<int>(x[i]) - static_cast<int>(y[i]);
    }
    x += 8; y += 8; n -= 8;
  }
  while (n--) {
    if (*x != *y) return static_cast<int>(*x) - static_cast<int>(*y);
    ++x; ++y;
  }
  return 0;
}

void xorBuf_scalar(uint8_t* buf, const uint8_t* mask, size_t maskLen, size_t n) {
  if (!maskLen || !n) return;
  if (maskLen <= 16) {
    uint8_t rep[16];
    for (size_t i = 0; i < 16; ++i) rep[i] = mask[i % maskLen];
    size_t p = 0;
    for (size_t i = 0; i < n; ++i) {
      buf[i] ^= rep[p];
      if (++p == maskLen) p = 0;
    }
  } else {
    for (size_t i = 0; i < n; ++i) buf[i] ^= mask[i % maskLen];
  }
}

constexpr uint32_t kCrcPoly = 0x82F63B78u;
uint32_t g_crcL[256];
uint32_t g_crcPow[4][8][16];
int g_crcReady = 0;

inline uint32_t crc_step(uint32_t c) {
  return (c >> 1) ^ (kCrcPoly & (0u - (c & 1u)));
}
uint32_t crc_apply_L(uint32_t v) {
  for (int i = 0; i < 8; ++i) v = crc_step(v);
  return v;
}
inline uint32_t crc_L(uint32_t v) { return (v >> 8) ^ g_crcL[v & 0xffu]; }
inline uint32_t crc_L4(uint32_t v) {
  return crc_L(crc_L(crc_L(crc_L(v))));
}
inline uint32_t crc_combine(int li, uint32_t v) {
  uint32_t r = 0;
  for (int q = 0; q < 8; ++q)
    r ^= g_crcPow[li][q][(v >> (4 * q)) & 15u];
  return r;
}

void init_crc_tables() {
  if (g_crcReady) return;
  for (uint32_t b = 0; b < 256; ++b) g_crcL[b] = crc_apply_L(b);
  for (int q = 0; q < 8; ++q) {
    for (uint32_t n = 0; n < 16; ++n)
      g_crcPow[0][q][n] = crc_L4(n << (4 * q));
  }
  for (int li = 1; li < 4; ++li) {
    for (int q = 0; q < 8; ++q) {
      for (uint32_t n = 0; n < 16; ++n)
        g_crcPow[li][q][n] = crc_L4(g_crcPow[li - 1][q][n]);
    }
  }
  g_crcReady = 1;
}

uint32_t crc32c_update_scalar(uint32_t state, const uint8_t* p, size_t n) {
  uint32_t c = state;
  while (n--) c = crc_L(c ^ *p++);
  return c;
}

#if CROAK_COMPILED_SIMD

void* memcpy_vector(void* dst, const void* src, size_t n) {
  uint8_t* d = static_cast<uint8_t*>(dst);
  const uint8_t* s = static_cast<const uint8_t*>(src);
  while (n >= 64) {
    v_store(d, v_load(s));
    v_store(d + 16, v_load(s + 16));
    v_store(d + 32, v_load(s + 32));
    v_store(d + 48, v_load(s + 48));
    d += 64; s += 64; n -= 64;
  }
  while (n >= 16) {
    v_store(d, v_load(s));
    d += 16; s += 16; n -= 16;
  }
  while (n >= 8) { st64(d, ld64(s)); d += 8; s += 8; n -= 8; }
  while (n--) *d++ = *s++;
  return dst;
}

int memcmp_vector(const void* a, const void* b, size_t n) {
  const uint8_t* x = static_cast<const uint8_t*>(a);
  const uint8_t* y = static_cast<const uint8_t*>(b);
  size_t i = 0;
  for (; i + 16 <= n; i += 16) {
    const uint32_t m = v_diff_mask(v_load(x + i), v_load(y + i));
    if (m) {
      const size_t k = i + __builtin_ctz(m);
      return static_cast<int>(x[k]) - static_cast<int>(y[k]);
    }
  }
  return memcmp_scalar(x + i, y + i, n - i);
}

void xorBuf_vector(uint8_t* buf, const uint8_t* mask, size_t maskLen, size_t n) {
  if (!maskLen || !n) return;
  if (maskLen > 16) { xorBuf_scalar(buf, mask, maskLen, n); return; }
  size_t g = 16, a = maskLen;
  while (a) { const size_t t = g % a; g = a; a = t; }
  const size_t period = maskLen / g;
  const size_t step = 16 / g;
  uint8_t phases[16][16];
  for (size_t pi = 0; pi < period; ++pi)
    for (size_t k = 0; k < 16; ++k)
      phases[pi][k] = mask[(pi * step + k) % maskLen];
  size_t pi = 0, phase = 0;
  while (n >= 16) {
    v_store(buf, v_xor(v_load(buf), v_load(phases[pi])));
    buf += 16; n -= 16;
    if (++pi == period) pi = 0;
    phase = (phase + 16) % maskLen;
  }
  for (size_t i = 0; i < n; ++i)
    buf[i] ^= mask[(phase + i) % maskLen];
}

uint32_t crc32c_update_vector(uint32_t state, const uint8_t* p, size_t n) {
  uint32_t c = state;
  const Vec poly = v_set1(kCrcPoly), one = v_set1(1u);
  while (n >= 16) {
    uint32_t w[4];
    __builtin_memcpy(w, p, 16);
    Vec acc = v_set4(w[0], w[1], w[2], w[3]);

    for (int k = 0; k < 32; ++k)
      acc = v_xor(v_shr1(acc), v_and(poly, v_eq(v_and(acc, one), one)));
    uint32_t lanes[4];
    v_store(lanes, acc);
    c = crc_combine(3, c) ^ crc_combine(2, lanes[0]) ^
        crc_combine(1, lanes[1]) ^ crc_combine(0, lanes[2]) ^ lanes[3];
    p += 16; n -= 16;
  }
  return crc32c_update_scalar(c, p, n);
}

#endif

struct Ops {
  void* (*cp)(void*, const void*, size_t);
  int (*cmp)(const void*, const void*, size_t);
  void (*xors)(uint8_t*, const uint8_t*, size_t, size_t);
  uint32_t (*crc)(uint32_t, const uint8_t*, size_t);
};

Ops g_ops = {memcpy_scalar, memcmp_scalar, xorBuf_scalar, crc32c_update_scalar};
int g_ready = 0;
int g_override = CROAK_SIMD_AUTO;

int cpu_has_simd() {
#if !CROAK_COMPILED_SIMD
  return 0;
#elif defined(__i386__) || defined(_M_IX86)
  return __builtin_cpu_supports("sse2") != 0;
#else
  return 1;
#endif
}

void ensure_dispatch() {
  if (g_ready) return;
  init_crc_tables();
  if (g_override == CROAK_SIMD_VECTOR && cpu_has_simd()) {
#if CROAK_COMPILED_SIMD
    g_ops.cp = memcpy_vector;
    g_ops.cmp = memcmp_vector;
    g_ops.xors = xorBuf_vector;
    g_ops.crc = crc32c_update_vector;
#endif
  } else {
    g_ops.cp = memcpy_scalar;
    g_ops.cmp = memcmp_scalar;
    g_ops.xors = xorBuf_scalar;
    g_ops.crc = crc32c_update_scalar;
  }
  g_ready = 1;
}

uint32_t crc32c_update_common(uint32_t state, const uint8_t* data, size_t n) {
  if (!data || !n) return state;
  ensure_dispatch();
  return g_ops.crc(state, data, n);
}

uint8_t g_a[4160], g_b[4160], g_c[4160], g_mask[32];

uint32_t next_rand(uint32_t& s) {
  s = s * 1664525u + 1013904223u;
  return s;
}
void fill_pattern(uint8_t* p, size_t n, uint32_t& seed) {
  for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(next_rand(seed) >> 17);
}
int sign(int x) { return (x > 0) - (x < 0); }

}

extern "C" {

int croak_simd_available(void) { return cpu_has_simd(); }
int croak_simd_backend(void) { return cpu_has_simd() ? CROAK_BACKEND_ID : CROAK_SIMD_BACKEND_SCALAR; }
const char* croak_simd_backend_name(void) {
  return cpu_has_simd() ? CROAK_BACKEND_NAME : "scalar";
}
void croak_simd_set_override(int mode) {
  g_override = (mode < CROAK_SIMD_AUTO || mode > CROAK_SIMD_VECTOR) ? CROAK_SIMD_AUTO : mode;
  g_ready = 0;
}

void* memcpy_fast(void* dst, const void* src, size_t n) {
  if (!dst || !src || !n) return dst;
  ensure_dispatch();
  return g_ops.cp(dst, src, n);
}

int memcmp_fast(const void* a, const void* b, size_t n) {
  if (!n) return 0;
  ensure_dispatch();
  return g_ops.cmp(a, b, n);
}

void xorBuf(uint8_t* buf, const uint8_t* mask, size_t maskLen, size_t n) {
  if (!buf || !mask || !maskLen || !n) return;
  ensure_dispatch();
  g_ops.xors(buf, mask, maskLen, n);
}

uint32_t crc32c_update(uint32_t state, const uint8_t* data, size_t n) {
  return crc32c_update_common(state, data, n);
}

uint32_t crc32c(const uint8_t* data, size_t n) {
  return crc32c_update_common(0xffffffffu, data, n) ^ 0xffffffffu;
}

int croak_simd_selftest(void) {
  const int saved = g_override;
  static const size_t kMaskLens[] = {1, 2, 3, 4, 5, 7, 8, 11, 13, 16, 17, 32};
  uint32_t seed = 0x9e3779b9u;

  croak_simd_set_override(CROAK_SIMD_SCALAR);
  for (size_t len = 0; len <= 4096; ++len) {
    fill_pattern(g_a, len, seed);
    for (size_t i = len; i < len + 32; ++i) g_a[i] = 0xa5;

    memcpy_scalar(g_b, g_a, len);
    for (size_t i = len; i < len + 32; ++i) g_b[i] = 0x5a;
    croak_simd_set_override(CROAK_SIMD_VECTOR);
    for (size_t i = 0; i < len + 32; ++i) g_c[i] = 0x5a;
    memcpy_fast(g_c, g_a, len);
    if (memcmp_scalar(g_b, g_c, len + 32) != 0) { croak_simd_set_override(saved); return 1; }
    croak_simd_set_override(CROAK_SIMD_SCALAR);
    for (size_t i = 0; i < len + 32; ++i) g_c[i] = 0x5a;
    memcpy_fast(g_c, g_a, len);
    if (memcmp_scalar(g_b, g_c, len + 32) != 0) { croak_simd_set_override(saved); return 1; }

    memcpy_scalar(g_b, g_a, len);
    for (int variant = 0; variant < 4; ++variant) {
      const size_t idx = variant == 1 ? 0 : (variant == 2 ? len / 2 : len - 1);
      if (len && variant > 0) g_b[idx] = static_cast<uint8_t>(g_a[idx] ^ 0x80);
      const int want = sign(memcmp_scalar(g_a, g_b, len));
      croak_simd_set_override(CROAK_SIMD_VECTOR);
      const int gotVec = sign(memcmp_fast(g_a, g_b, len));
      croak_simd_set_override(CROAK_SIMD_SCALAR);
      const int gotSca = sign(memcmp_fast(g_a, g_b, len));
      if (gotVec != want || gotSca != want) { croak_simd_set_override(saved); return 2; }
      if (len && variant > 0) g_b[idx] = g_a[idx];
    }

    const size_t maskCount = len <= 256 ? sizeof(kMaskLens) / sizeof(kMaskLens[0]) : 6;
    for (size_t mi = 0; mi < maskCount; ++mi) {
      const size_t ml = kMaskLens[mi];
      next_rand(seed);
      for (size_t k = 0; k < ml; ++k) g_mask[k] = static_cast<uint8_t>(next_rand(seed));
      memcpy_scalar(g_b, g_a, len);
      xorBuf_scalar(g_b, g_mask, ml, len);
      croak_simd_set_override(CROAK_SIMD_VECTOR);
      memcpy_scalar(g_c, g_a, len);
      xorBuf(g_c, g_mask, ml, len);
      if (memcmp_scalar(g_b, g_c, len) != 0) { croak_simd_set_override(saved); return 3; }
      croak_simd_set_override(CROAK_SIMD_SCALAR);
      memcpy_scalar(g_c, g_a, len);
      xorBuf(g_c, g_mask, ml, len);
      if (memcmp_scalar(g_b, g_c, len) != 0) { croak_simd_set_override(saved); return 3; }
    }

    const uint32_t want = crc32c_update_scalar(0xffffffffu, g_a, len);
    croak_simd_set_override(CROAK_SIMD_VECTOR);
    if (crc32c_update(0xffffffffu, g_a, len) != want ||
        crc32c(g_a, len) != (want ^ 0xffffffffu)) {
      croak_simd_set_override(saved); return 4;
    }
    croak_simd_set_override(CROAK_SIMD_SCALAR);
    if (crc32c_update(0xffffffffu, g_a, len) != want ||
        crc32c(g_a, len) != (want ^ 0xffffffffu)) {
      croak_simd_set_override(saved); return 4;
    }
  }

  static const uint8_t kCheck[9] = {'1','2','3','4','5','6','7','8','9'};
  if (crc32c(kCheck, 9) != 0xe3069283u || crc32c(nullptr, 0) != 0u) {
    croak_simd_set_override(saved);
    return 4;
  }
  croak_simd_set_override(saved);
  return 0;
}

#if defined(__wasm__) && defined(CROAK_SIMD_FREESTANDING)
void* memcpy(void* dst, const void* src, size_t n) { return memcpy_fast(dst, src, n); }
int memcmp(const void* a, const void* b, size_t n) { return memcmp_fast(a, b, n); }
void* memset(void* dst, int c, size_t n) {
  uint8_t* d = static_cast<uint8_t*>(dst);
  for (size_t i = 0; i < n; ++i) d[i] = static_cast<uint8_t>(c);
  return dst;
}
#endif

}

#ifdef CROAK_SIMD_MAIN
#include <cstdio>
int main() {
  std::printf("backend=%s available=%d selftest=%d\n", croak_simd_backend_name(),
              croak_simd_available(), croak_simd_selftest());
  return croak_simd_selftest();
}
#endif
