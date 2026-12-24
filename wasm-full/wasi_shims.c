
#include <errno.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>

__attribute__((import_module("wasi_snapshot_preview1"),
               import_name("random_get")))
extern uint16_t wasi_random_get(uint8_t *buf, uint32_t len);

__attribute__((import_module("wasi_snapshot_preview1"),
               import_name("clock_time_get")))
extern uint16_t wasi_clock_time_get(uint32_t clock_id, uint64_t precision,
                                    uint64_t *out);

#define HEAP_BYTES (20u * 1024u * 1024u)
#define HDR_BYTES 32u
#define HDR_MAGIC 0x43524f4bu
static unsigned char g_heap[HEAP_BYTES] __attribute__((aligned(16)));
static size_t g_brk = 0;
_Thread_local int errno = 0;

static int block_free(const size_t *hdr) { return (hdr[1] & 1u) != 0; }
static size_t block_size(const size_t *hdr) { return hdr[1] & ~((size_t)1u); }

static void set_hdr(size_t *hdr, size_t userSize, size_t total, int isFree) {
  hdr[0] = userSize;
  hdr[1] = total | (size_t)(isFree ? 1u : 0u);
  hdr[2] = (size_t)HDR_MAGIC;
  hdr[3] = userSize ^ (total * 2654435761u) ^ (size_t)HDR_MAGIC;
}

static int hdr_valid(const size_t *hdr, const unsigned char *p, int inUse) {
  if (((uintptr_t)p & 15u) != 0) return 0;
  if (p < g_heap + HDR_BYTES || p >= g_heap + g_brk) return 0;
  if (hdr[2] != (size_t)HDR_MAGIC) return 0;
  const size_t total = block_size(hdr);
  if (total < HDR_BYTES || total > (size_t)(g_heap + g_brk - p)) return 0;
  if (hdr[0] > total - HDR_BYTES) return 0;
  if (hdr[3] != (hdr[0] ^ (total * 2654435761u) ^ (size_t)HDR_MAGIC)) return 0;
  if (inUse && block_free(hdr)) return 0;
  return 1;
}

static int walk_ok(const size_t *hdr, const unsigned char *p) {
  if (hdr[2] != (size_t)HDR_MAGIC) return 0;
  const size_t total = block_size(hdr);
  return total >= HDR_BYTES && total <= (size_t)(g_heap + g_brk - p);
}

void *malloc(size_t n) {
  if (n > HEAP_BYTES - HDR_BYTES) return NULL;
  if (n > SIZE_MAX - HDR_BYTES - 15u) return NULL;
  const size_t want = (n + HDR_BYTES + 15u) & ~((size_t)15u);
  if (want < HDR_BYTES || want > HEAP_BYTES) return NULL;
  unsigned char *p = g_heap;
  while (p + HDR_BYTES <= g_heap + g_brk) {
    size_t *hdr = (size_t *)(void *)p;
    if (!walk_ok(hdr, p)) break;
    const size_t total = block_size(hdr);
    if (block_free(hdr) && total >= want) {
      size_t usedTotal = want;
      if (total - want >= HDR_BYTES + 16u) {
        size_t *next = (size_t *)(void *)(p + want);
        set_hdr(next, 0, total - want, 1);
      } else {
        usedTotal = total;
      }
      set_hdr(hdr, n, usedTotal, 0);
      return p + HDR_BYTES;
    }
    p += total;
  }
  if (want > HEAP_BYTES - g_brk) return NULL;
  size_t *hdr = (size_t *)(void *)(g_heap + g_brk);
  g_brk += want;
  set_hdr(hdr, n, want, 0);
  return (unsigned char *)hdr + HDR_BYTES;
}

uint32_t croak_alloc_stats(uint32_t *out, uint32_t cap) {
  size_t freeBytes = 0;
  unsigned char *p = g_heap;
  while (p + HDR_BYTES <= g_heap + g_brk) {
    size_t *hdr = (size_t *)(void *)p;
    if (!walk_ok(hdr, p)) break;
    const size_t total = block_size(hdr);
    if (block_free(hdr)) freeBytes += total;
    p += total;
  }
  const size_t used = g_brk - freeBytes;
  const uint32_t vals[4] = {
      (uint32_t)used, (uint32_t)freeBytes, (uint32_t)g_brk, (uint32_t)HEAP_BYTES};
  if (out && cap) {
    const size_t n = cap < 4 ? cap : 4;
    const uintptr_t p = (uintptr_t)out;
    const size_t end = (size_t)__builtin_wasm_memory_size(0) * 65536u;
    if (p > end || n * sizeof(uint32_t) > end - p) return vals[0];
    for (size_t i = 0; i < n; ++i) out[i] = vals[i];
  }
  return vals[0];
}

void *calloc(size_t count, size_t size) {
  if (count && size > SIZE_MAX / count) return NULL;
  size_t total = count * size;
  void *p = malloc(total);
  if (p) memset(p, 0, total);
  return p;
}

void free(void *ptr);

void *realloc(void *ptr, size_t size) {
  if (!ptr) return malloc(size);
  unsigned char *p = (unsigned char *)ptr - HDR_BYTES;
  size_t *hdr = (size_t *)(void *)p;
  if (!hdr_valid(hdr, p, 1)) return NULL;
  const size_t old_size = hdr[0];
  const size_t old_cap = block_size(hdr) - HDR_BYTES;
  if (size <= old_cap) { set_hdr(hdr, size, block_size(hdr), 0); return ptr; }
  void *q = malloc(size);
  if (!q) return NULL;
  if (old_size) memcpy(q, ptr, old_size < size ? old_size : size);
  free(ptr);
  return q;
}

void free(void *ptr) {
  if (!ptr) return;
  unsigned char *p = (unsigned char *)ptr - HDR_BYTES;
  size_t *hdr = (size_t *)(void *)p;
  if (!hdr_valid(hdr, p, 1)) return;
  size_t total = block_size(hdr);

  unsigned char *next = p + total;
  if (next < g_heap + g_brk) {
    size_t *nh = (size_t *)(void *)next;
    if (walk_ok(nh, next) && block_free(nh)) total += block_size(nh);
  }

  unsigned char *cur = g_heap;
  while (cur < p) {
    size_t *ch = (size_t *)(void *)cur;
    if (!walk_ok(ch, cur)) break;
    const size_t ct = block_size(ch);
    unsigned char *after = cur + ct;
    if (after == p) {
      if (block_free(ch)) {
        hdr = ch;
        p = cur;
        total += ct;
      }
      break;
    }
    cur = after;
  }
  set_hdr(hdr, 0, total, 1);
}

void *memcpy(void *dst, const void *src, size_t n) {
  __builtin_memcpy(dst, src, n);
  return dst;
}

void *memset(void *dst, int c, size_t n) {
  __builtin_memset(dst, c, n);
  return dst;
}

void *memmove(void *dst, const void *src, size_t n) {
  __builtin_memmove(dst, src, n);
  return dst;
}

size_t strlen(const char *s) {
  size_t n = 0;
  while (s[n]) ++n;
  return n;
}

int memcmp(const void *a, const void *b, size_t n) {
  const unsigned char *x = (const unsigned char *)a;
  const unsigned char *y = (const unsigned char *)b;
  for (size_t i = 0; i < n; ++i) {
    if (x[i] != y[i]) return (int)x[i] - (int)y[i];
  }
  return 0;
}

void *memchr(const void *s, int c, size_t n) {
  const unsigned char *p = (const unsigned char *)s;
  for (size_t i = 0; i < n; ++i) {
    if (p[i] == (unsigned char)c) return (void *)(p + i);
  }
  return NULL;
}

void *bsearch(const void *key, const void *base, size_t nmemb, size_t size,
              int (*compar)(const void *, const void *)) {
  const unsigned char *p = (const unsigned char *)base;
  size_t lo = 0, hi = nmemb;
  while (lo < hi) {
    const size_t mid = lo + (hi - lo) / 2;
    const int cmp = compar(key, p + mid * size);
    if (cmp < 0) hi = mid;
    else if (cmp > 0) lo = mid + 1;
    else return (void *)(p + mid * size);
  }
  return NULL;
}

char *strerror(int err) {
  (void)err;
  return (char *)"WASI error";
}

int strcmp(const char *a, const char *b) {
  while (*a && *a == *b) { ++a; ++b; }
  return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

int strncmp(const char *a, const char *b, size_t n) {
  for (size_t i = 0; i < n; ++i) {
    if (a[i] != b[i] || !a[i]) return (int)(unsigned char)a[i] - (int)(unsigned char)b[i];
  }
  return 0;
}

char *strchr(const char *s, int c) {
  for (; *s; ++s) if (*s == (char)c) return (char *)s;
  return c == 0 ? (char *)s : NULL;
}

char *strcpy(char *dst, const char *src) {
  char *d = dst;
  while ((*d++ = *src++)) {}
  return dst;
}

char *strncpy(char *dst, const char *src, size_t n) {
  size_t i = 0;
  for (; i < n && src[i]; ++i) dst[i] = src[i];
  for (; i < n; ++i) dst[i] = 0;
  return dst;
}

int getentropy(void *buf, size_t len) {
  if (len > 256) { errno = EIO; return -1; }
  if (!buf) { errno = EIO; return -1; }
  if (wasi_random_get((uint8_t *)buf, (uint32_t)len) != 0) {
    errno = EIO;
    return -1;
  }
  return 0;
}

time_t time(time_t *out) {
  uint64_t ns = 0;
  if (wasi_clock_time_get(0, 1000000, &ns) != 0) ns = 0;
  const time_t secs = (time_t)(ns / 1000000000ULL);
  if (out) *out = secs;
  return secs;
}

int gettimeofday(struct timeval *tv, void *tz) {
  (void)tz;
  uint64_t ns = 0;
  if (wasi_clock_time_get(0, 1000, &ns) != 0) ns = 0;
  if (tv) {
    tv->tv_sec = (long)(ns / 1000000000ULL);
    tv->tv_usec = (long)((ns / 1000ULL) % 1000000ULL);
  }
  return 0;
}

void perror(const char *msg) { (void)msg; }
int fprintf(FILE *stream, const char *fmt, ...) { (void)stream; (void)fmt; return 0; }
int printf(const char *fmt, ...) { (void)fmt; return 0; }
int puts(const char *s) { (void)s; return 0; }
int fflush(FILE *stream) { (void)stream; return 0; }
void abort(void) { __builtin_trap(); }
void exit(int code) { (void)code; __builtin_trap(); }
void __stack_chk_fail(void) { __builtin_trap(); }

#define FMT_MAX_WIDTH 4096u
#define FMT_MAX_OUTPUT 65536u

typedef struct {
  char *buf;
  size_t cap;
  size_t len;
} FmtOut;

static void emit(FmtOut *o, char c) {
  if (o->cap && o->len + 1 < o->cap) o->buf[o->len] = c;
  if (o->len < FMT_MAX_OUTPUT) ++o->len;
}

static void emitPad(FmtOut *o, char c, size_t count) {
  if (count > FMT_MAX_OUTPUT) count = FMT_MAX_OUTPUT;
  for (size_t i = 0; i < count; ++i) emit(o, c);
}

static size_t uintDigits(uint64_t v, unsigned base) {
  size_t n = 1;
  while (v >= base) { v /= base; ++n; }
  return n;
}

static void emitUint(FmtOut *o, uint64_t v, unsigned base, int upper,
                     size_t width, int zeroPad) {
  const char *digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
  char tmp[32];
  size_t n = 0;
  do { tmp[n++] = digits[v % base]; v /= base; } while (v);
  const size_t pad = n < width ? width - n : 0;
  if (!zeroPad) emitPad(o, ' ', pad);
  while (n > 0) emit(o, tmp[--n]);
  if (zeroPad) emitPad(o, '0', pad);
}

int vsnprintf(char *buf, size_t cap, const char *fmt, va_list ap) {
  FmtOut o = {buf, cap, 0};
  for (const char *p = fmt; *p; ++p) {
    if (*p != '%') { emit(&o, *p); continue; }
    ++p;
    if (*p == '%') { emit(&o, '%'); continue; }
    int left = 0, zero = 0;
    while (*p == '-' || *p == '0' || *p == ' ' || *p == '+' || *p == '#') {
      if (*p == '-') left = 1;
      if (*p == '0') zero = 1;
      ++p;
    }
    size_t width = 0;
    while (*p >= '0' && *p <= '9') {
      if (width <= FMT_MAX_WIDTH) width = width * 10 + (size_t)(*p - '0');
      ++p;
    }
    if (width > FMT_MAX_WIDTH) width = FMT_MAX_WIDTH;
    size_t prec = (size_t)-1;
    if (*p == '.') {
      prec = 0;
      ++p;
      if (*p == '*') {
        ++p;
        const int w = va_arg(ap, int);
        prec = w > 0 ? ((size_t)w > FMT_MAX_OUTPUT ? FMT_MAX_OUTPUT : (size_t)w) : 0;
      } else {
        while (*p >= '0' && *p <= '9') {
          if (prec <= FMT_MAX_WIDTH) prec = prec * 10 + (size_t)(*p - '0');
          ++p;
        }
        if (prec > FMT_MAX_WIDTH) prec = FMT_MAX_WIDTH;
      }
    }
    int wide = 0;
    while (*p == 'l' || *p == 'h' || *p == 'z' || *p == 'j' || *p == 't') {
      if (*p == 'l' || *p == 'z' || *p == 'j') wide = 1;
      ++p;
    }
    const char conv = *p;
    if (!conv) break;
    if (conv == 's') {
      const char *s = va_arg(ap, const char *);
      if (!s) s = "(null)";
      size_t len = 0;
      while (s[len] && len < FMT_MAX_OUTPUT) ++len;
      if (prec != (size_t)-1 && len > prec) len = prec;
      const size_t pad = len < width ? width - len : 0;
      if (!left) emitPad(&o, ' ', pad);
      for (size_t i = 0; i < len; ++i) emit(&o, s[i]);
      if (left) emitPad(&o, ' ', pad);
    } else if (conv == 'c') {
      emit(&o, (char)va_arg(ap, int));
    } else if (conv == 'p') {
      emit(&o, '0'); emit(&o, 'x');
      emitUint(&o, (uintptr_t)va_arg(ap, void *), 16, 0, 0, 0);
    } else if (conv == 'd' || conv == 'i') {
      const int64_t v = wide ? va_arg(ap, int64_t) : va_arg(ap, int);
      uint64_t mag = v < 0 ? (uint64_t)(-(v + 1)) + 1u : (uint64_t)v;
      const size_t digits = uintDigits(mag, 10);
      const size_t pad = digits + (v < 0 ? 1u : 0u) < width
                             ? width - digits - (v < 0 ? 1u : 0u) : 0;
      if (!left && !zero) emitPad(&o, ' ', pad);
      if (v < 0) emit(&o, '-');
      if (!left && zero) emitPad(&o, '0', pad);
      emitUint(&o, mag, 10, 0, 0, 0);
      if (left) emitPad(&o, ' ', pad);
    } else if (conv == 'u' || conv == 'x' || conv == 'X' || conv == 'o') {
      const uint64_t v = wide ? va_arg(ap, uint64_t) : va_arg(ap, unsigned int);
      const unsigned base = conv == 'u' ? 10u : (conv == 'o' ? 8u : 16u);
      emitUint(&o, v, base, conv == 'X', width, zero && !left);
    }
  }
  if (o.cap) o.buf[o.len < o.cap ? o.len : o.cap - 1] = 0;
  return (int)o.len;
}

int snprintf(char *buf, size_t cap, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  const int n = vsnprintf(buf, cap, fmt, ap);
  va_end(ap);
  return n;
}
uint32_t croak_scratch_alloc(uint32_t n) { if (!n) return 0; return (uint32_t)(uintptr_t)malloc(n); }
void croak_scratch_free(uint32_t p) { if (p) free((void *)(uintptr_t)p); }
