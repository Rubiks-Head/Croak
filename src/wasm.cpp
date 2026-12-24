
#include "croak/quic.h"
#include <cstdint>

namespace {

croak::StreamMux& mux() {
  static croak::StreamMux m(4 * 65536);
  return m;
}

constexpr uint32_t kMaxOutCap = 65536u;
constexpr uint32_t kMaxInLen = 1u << 20;
constexpr uint32_t kMaxCStrLen = 4096u;

size_t memSize() {
  return static_cast<size_t>(__builtin_wasm_memory_size(0)) * 65536u;
}

bool rangeOk(const void* ptr, size_t len) {
  const auto p = reinterpret_cast<size_t>(ptr);
  const size_t end = memSize();
  return p <= end && len <= end - p;
}

bool outOk(const void* ptr, uint32_t cap) {
  return cap <= kMaxOutCap && rangeOk(ptr, cap);
}

bool inOk(const void* ptr, uint32_t len) {
  return len <= kMaxInLen && rangeOk(ptr, len);
}

bool cstrOk(const char* s) {
  if (!s) return true;
  const auto p = reinterpret_cast<size_t>(s);
  const size_t end = memSize();
  if (p >= end) return false;
  const auto* b = reinterpret_cast<const uint8_t*>(p);
  const size_t limit = end - p < kMaxCStrLen ? end - p : kMaxCStrLen;
  for (size_t i = 0; i < limit; ++i) if (!b[i]) return true;
  return false;
}
}

#ifdef CROAK_WASM_FREESTANDING

extern "C" {
alignas(16) static uint8_t g_heap[256 * 1024];
static size_t g_brk = 0;
void* croak_alloc(size_t n) {
  if (n > SIZE_MAX - 15u) return nullptr;
  n = (n + 15u) & ~size_t(15);
  if (n > sizeof(g_heap) - g_brk) return nullptr;
  void* p = g_heap + g_brk;
  g_brk += n;
  return p;
}
void* memcpy(void* dst, const void* src, size_t n) {
  auto* d = static_cast<uint8_t*>(dst);
  const auto* s = static_cast<const uint8_t*>(src);
  for (size_t i = 0; i < n; ++i) d[i] = s[i];
  return dst;
}
void* memset(void* dst, int c, size_t n) {
  auto* d = static_cast<uint8_t*>(dst);
  for (size_t i = 0; i < n; ++i) d[i] = static_cast<uint8_t>(c);
  return dst;
}
void* memmove(void* dst, const void* src, size_t n) {
  auto* d = static_cast<uint8_t*>(dst);
  const auto* s = static_cast<const uint8_t*>(src);
  if (d < s) for (size_t i = 0; i < n; ++i) d[i] = s[i];
  else for (size_t i = n; i > 0; --i) d[i - 1] = s[i - 1];
  return dst;
}
size_t strlen(const char* s) {
  size_t n = 0;
  while (s[n]) ++n;
  return n;
}
int memcmp(const void* a, const void* b, size_t n) {
  const auto* x = static_cast<const uint8_t*>(a);
  const auto* y = static_cast<const uint8_t*>(b);
  for (size_t i = 0; i < n; ++i) if (x[i] != y[i]) return int(x[i]) - int(y[i]);
  return 0;
}
int __cxa_atexit(void (*)(void*), void*, void*) { return 0; }
}
extern "C" [[noreturn]] void _ZNSt21_LIBCPP_ABI_NAMESPACE22__libcpp_verbose_abortEPKcz(const char*, ...) noexcept {
  __builtin_trap();
}
void* operator new(size_t n) { return croak_alloc(n); }
void* operator new[](size_t n) { return croak_alloc(n); }
void operator delete(void*) noexcept {}
void operator delete[](void*) noexcept {}
void operator delete(void*, size_t) noexcept {}
void operator delete[](void*, size_t) noexcept {}
#endif

extern "C" {

uint32_t croak_version() { return 0x00010000u; }

uint32_t croak_quic_varint(uint64_t value, uint8_t* out, uint32_t cap) {
  if (!outOk(out, cap)) return 0;
  const croak::Bytes b = croak::writeVarint(value);
  if (b.size() > cap) return 0;
  for (size_t i = 0; i < b.size(); ++i) out[i] = b[i];
  return static_cast<uint32_t>(b.size());
}

uint32_t croak_h3_frame(uint64_t type, const uint8_t* payload, uint32_t len,
                        uint8_t* out, uint32_t cap) {
  if (!inOk(payload, len) || !outOk(out, cap)) return 0;
  const croak::Bytes b = croak::encodeH3Frame(static_cast<croak::H3Frame>(type),
                                              croak::View(payload, len));
  if (b.size() > cap) return 0;
  for (size_t i = 0; i < b.size(); ++i) out[i] = b[i];
  return static_cast<uint32_t>(b.size());
}

uint32_t croak_qpack_request(const char* method, const char* scheme,
                             const char* authority, const char* path,
                             uint8_t* out, uint32_t cap) {
  if (!outOk(out, cap) || !cstrOk(method) || !cstrOk(scheme) ||
      !cstrOk(authority) || !cstrOk(path)) return 0;
  std::vector<croak::H3Header> h = {
      {":method", method ? method : "GET"},
      {":scheme", scheme ? scheme : "https"},
      {":authority", authority ? authority : ""},
      {":path", path ? path : "/"},
  };
  const croak::Bytes b = croak::encodeQpackHeaders(h);
  if (b.size() > cap) return 0;
  for (size_t i = 0; i < b.size(); ++i) out[i] = b[i];
  return static_cast<uint32_t>(b.size());
}

uint64_t croak_mux_open() { return mux().open(); }
int32_t croak_mux_close(uint64_t id) { return mux().close(id) ? 1 : 0; }
uint64_t croak_mux_take_credit(uint64_t id, uint64_t want) {
  return mux().takeCredit(id, want);
}
int32_t croak_mux_grant_credit(uint64_t id, uint64_t bytes) {
  if (!mux().has(id)) return 0;
  mux().grantCredit(id, bytes);
  return 1;
}

}
