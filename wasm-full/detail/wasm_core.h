#pragma once

#include <__algorithm/comp.h>
_LIBCPP_BEGIN_NAMESPACE_STD
template <class _Comp, class _Iter> void __sort(_Iter, _Iter, _Comp);
template <>
void __sort<__less<unsigned short>&, unsigned short*>(
    unsigned short* first, unsigned short* last, __less<unsigned short>&) {
  for (unsigned short* i = first + 1; i < last; ++i) {
    const unsigned short v = *i;
    unsigned short* j = i;
    while (j > first && *(j - 1) > v) { *j = *(j - 1); --j; }
    *j = v;
  }
}
_LIBCPP_END_NAMESPACE_STD

#include "croak/quic.h"
#include "modules/h3/qpack/qpack.h"
#include "modules/quic/quic_packet.h"
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/mem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

_LIBCPP_BEGIN_NAMESPACE_STD
template class basic_string<char>;
_LIBCPP_END_NAMESPACE_STD

namespace {
struct CaBundle;
}
#include "wasm_tls_cache.h"
namespace {
struct TlsCtx {
  SSL_CTX* sslCtx = nullptr;
  CaBundle* bundle = nullptr;
  SessionSlot sessions[kSessionSlots];
  bool verify = true;
  char lastError[256] = {};
};

struct MemBio {
  std::vector<uint8_t> in;
  std::vector<uint8_t> out;
};

struct TlsConn {
  SSL* ssl = nullptr;
  MemBio bio;
  char lastError[256] = {};
  bool failed = false;
  ~TlsConn() { if (ssl) SSL_free(ssl); }
};

constexpr size_t kMaxBioQueue = 4u * 1024u * 1024u;

int memBioWrite(BIO* bio, const char* data, int len) {
  if (len <= 0) return 0;
  auto* m = static_cast<MemBio*>(BIO_get_data(bio));
  if (!m || m->out.size() > kMaxBioQueue ||
      static_cast<size_t>(len) > kMaxBioQueue - m->out.size()) return -1;
  const auto* b = reinterpret_cast<const uint8_t*>(data);
  m->out.insert(m->out.end(), b, b + len);
  return len;
}

int memBioRead(BIO* bio, char* data, int len) {
  BIO_clear_retry_flags(bio);
  auto* m = static_cast<MemBio*>(BIO_get_data(bio));
  if (!m || len <= 0) return 0;
  if (m->in.empty()) { BIO_set_retry_read(bio); return -1; }
  const size_t n = static_cast<size_t>(len) < m->in.size()
                       ? static_cast<size_t>(len) : m->in.size();
  std::memcpy(data, m->in.data(), n);
  m->in.erase(m->in.begin(), m->in.begin() + static_cast<ptrdiff_t>(n));
  return static_cast<int>(n);
}

long memBioCtrl(BIO*, int cmd, long, void*) {
  return cmd == BIO_CTRL_FLUSH ? 1 : 0;
}
int memBioCreate(BIO*) { return 1; }
int memBioDestroy(BIO*) { return 1; }

BIO_METHOD* memBioMethod() {
  static BIO_METHOD* m = [] {
    BIO_METHOD* method = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "croak_wasm_mem");
    BIO_meth_set_write(method, memBioWrite);
    BIO_meth_set_read(method, memBioRead);
    BIO_meth_set_ctrl(method, memBioCtrl);
    BIO_meth_set_create(method, memBioCreate);
    BIO_meth_set_destroy(method, memBioDestroy);
    return method;
  }();
  return m;
}

struct QpackCtx {
  croak::h3::qpack::Decoder decoder;
  explicit QpackCtx(uint64_t cap) : decoder(cap) {}
};

template <typename T>
struct HandleTable {
  static constexpr uint32_t kCap = 64;
  T* objs[kCap] = {};
  uint32_t gens[kCap] = {};

  uint32_t add(T* p) {
    for (uint32_t i = 0; i < kCap; ++i) {
      if (!objs[i]) {
        uint32_t g = (gens[i] + 1u) & 0xffu;
        if (!g) g = 1u;
        gens[i] = g;
        objs[i] = p;
        return ((i + 1u) & 0xffu) | (g << 8);
      }
    }
    return 0;
  }
  T* get(uint32_t h) const {
    if (!h || (h & 0xffu) == 0) return nullptr;
    const uint32_t idx = (h & 0xffu) - 1u;
    const uint32_t gen = h >> 8;
    if (idx >= kCap || gen == 0 || gen != gens[idx]) return nullptr;
    return objs[idx];
  }
  T* remove(uint32_t h) {
    T* p = get(h);
    if (!p) return nullptr;
    objs[(h & 0xffu) - 1u] = nullptr;
    return p;
  }
};
HandleTable<TlsCtx> g_tls;
HandleTable<TlsConn> g_conn;
HandleTable<QpackCtx> g_qpack;

constexpr uint32_t kMaxOutCap = 65536u;
constexpr uint32_t kMaxInLen = 1u << 20;
constexpr uint32_t kMaxInfoSlots = 256u;
constexpr uint32_t kMaxInfoBytes = 4096u;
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

bool slotsOk(const void* ptr, uint32_t cap) {
  if (!ptr || !cap) return !ptr && !cap;
  return cap <= kMaxInfoSlots && rangeOk(ptr, static_cast<size_t>(cap) * 4u);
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

void setError(TlsCtx* c, const char* msg) {
  size_t n = msg ? std::strlen(msg) : 0;
  if (n >= sizeof(c->lastError)) n = sizeof(c->lastError) - 1;
  if (n) std::memcpy(c->lastError, msg, n);
  c->lastError[n] = 0;
}

void opensslError(TlsCtx* c) {
  char buf[256] = {};
  const unsigned long code = ERR_get_error();
  if (code) ERR_error_string_n(code, buf, sizeof(buf));
  setError(c, buf);
}

void setConnError(TlsConn* c, const char* msg) {
  size_t n = msg ? std::strlen(msg) : 0;
  if (n >= sizeof(c->lastError)) n = sizeof(c->lastError) - 1;
  if (n) std::memcpy(c->lastError, msg, n);
  c->lastError[n] = 0;
  c->failed = true;
}

void connOpenSSL(TlsConn* c, int sslErr) {
  char buf[256] = {};
  const unsigned long code = ERR_get_error();
  if (code) ERR_error_string_n(code, buf, sizeof(buf));
  if (!buf[0]) {
    const char* desc = SSL_error_description(sslErr);
    setConnError(c, desc ? desc : "croak: TLS error");
  } else setConnError(c, buf);
}

bool buildAlpnWire(const uint8_t* alpn, uint32_t len, std::vector<uint8_t>& wire) {
  if (!alpn || !len) return false;
  uint32_t i = 0;
  while (i < len) {
    uint32_t j = i;
    while (j < len && alpn[j] != ',') ++j;
    if (j > i && j - i < 256) {
      wire.push_back(static_cast<uint8_t>(j - i));
      wire.insert(wire.end(), alpn + i, alpn + j);
    }
    if (j == len) break;
    i = j + 1;
  }
  return !wire.empty();
}

TlsConn* createConn(TlsCtx* ctx, const char* host, uint32_t hostLen,
                    const uint8_t* alpn, uint32_t alpnLen) {
  if (!ctx || !ctx->sslCtx) return nullptr;
  ERR_clear_error();
  TlsConn* c = new TlsConn();
  c->ssl = SSL_new(ctx->sslCtx);
  if (!c->ssl) { connOpenSSL(c, SSL_ERROR_SSL); delete c; return nullptr; }
  BIO* bio = BIO_new(memBioMethod());
  if (!bio) {
    setConnError(c, "croak: BIO allocation failed");
    delete c;
    return nullptr;
  }
  BIO_set_data(bio, &c->bio);
  BIO_set_init(bio, 1);
  SSL_set_bio(c->ssl, bio, bio);
  SSL_set_connect_state(c->ssl);
  if (hostLen) {
    const std::string h(host, hostLen);
    if (SSL_set_tlsext_host_name(c->ssl, h.c_str()) != 1 ||
        (ctx->verify && SSL_set1_host(c->ssl, h.c_str()) != 1)) {
      connOpenSSL(c, SSL_ERROR_SSL);
      delete c;
      return nullptr;
    }
    if (ctx->verify) {
      SSL_SESSION* sess = sessionCacheTake(ctx->sessions, h.c_str());
      if (sess) { SSL_set_session(c->ssl, sess); SSL_SESSION_free(sess); }
    }
  } else if (ctx->verify) {
    setConnError(c, "croak: hostname required for verification");
    delete c;
    return nullptr;
  }
  if (alpnLen) {
    std::vector<uint8_t> wire;
    if (!buildAlpnWire(alpn, alpnLen, wire) ||
        SSL_set_alpn_protos(c->ssl, wire.data(), wire.size()) != 0) {
      if (!c->lastError[0]) setConnError(c, "croak: invalid ALPN");
      delete c;
      return nullptr;
    }
  }
  ERR_clear_error();
  const int ret = SSL_do_handshake(c->ssl);
  if (ret != 1) {
    const int err = SSL_get_error(c->ssl, ret);
    if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) connOpenSSL(c, err);
  }
  return c;
}

croak::StreamMux& mux() {
  static croak::StreamMux m(4 * 65536);
  return m;
}

void putU32LE(uint8_t* p, uint32_t v) {
  p[0] = static_cast<uint8_t>(v);
  p[1] = static_cast<uint8_t>(v >> 8);
  p[2] = static_cast<uint8_t>(v >> 16);
  p[3] = static_cast<uint8_t>(v >> 24);
}

void putU64LE(uint8_t* p, uint64_t v) {
  for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>(v >> (8 * i));
}

uint32_t be16(const uint8_t* p) {
  return (static_cast<uint32_t>(p[0]) << 8) | p[1];
}

void parseClientHelloInfo(const uint8_t* ch, uint32_t n,
                          uint32_t* info, uint32_t infoCap) {
  if (!info || infoCap < 16) return;
  for (uint32_t i = 0; i < 16; ++i) info[i] = 0;
  info[0] = n;
  if (n < 49 || ch[0] != 0x16 || ch[5] != 0x01) return;
  uint32_t pos = 9 + 34;
  const uint32_t sidLen = ch[pos++];
  if (sidLen > n - pos - 2) return;
  pos += sidLen;
  if (n - pos < 3) return;
  const uint32_t csLen = be16(ch + pos);
  if (csLen > n - pos - 3) return;
  pos += 2 + csLen;
  if (pos >= n) return;
  pos += 1 + ch[pos];
  if (pos > n || n - pos < 2) return;
  const uint32_t extLen = be16(ch + pos);
  pos += 2;
  if (extLen > n - pos) return;
  const uint32_t end = pos + extLen;
  while (pos + 4 <= end) {
    const uint32_t type = be16(ch + pos);
    const uint32_t elen = be16(ch + pos + 2);
    pos += 4;
    if (elen > end - pos) return;
    const uint32_t d = pos, e = pos + elen;
    if (type == 0x0000 && d + 5 <= e && be16(ch + d) <= e - (d + 2)) {
      uint32_t p = d + 2;
      const uint32_t listEnd = d + 2 + be16(ch + d);
      while (p + 3 <= listEnd) {
        const uint32_t nameLen = be16(ch + p + 1);
        if (nameLen > listEnd - (p + 3)) break;
        if (ch[p] == 0 && info[1] == 0) {
          info[1] = p + 3;
          info[2] = nameLen;
        }
        p += 3 + nameLen;
      }
    } else if (type == 0x0010 && d + 2 <= e && be16(ch + d) <= e - (d + 2)) {
      uint32_t p = d + 2;
      const uint32_t listEnd = d + 2 + be16(ch + d);
      while (p < listEnd && info[3] < 6) {
        const uint32_t plen = ch[p++];
        if (plen > listEnd - p) break;
        const uint32_t slot = 4 + 2 * info[3];
        info[slot] = p;
        info[slot + 1] = plen;
        ++info[3];
        p += plen;
      }
    }
    pos = e;
  }
}

uint32_t buildClientHello(TlsCtx* c, const char* host, const char* alpn,
                          uint8_t* out, uint32_t cap,
                          uint32_t* info, uint32_t infoCap) {
  if (!c || !c->sslCtx || !out || cap > kMaxOutCap || !rangeOk(out, cap) ||
      !cstrOk(host) || !cstrOk(alpn) || (info && !slotsOk(info, infoCap))) return 0;
  c->lastError[0] = 0;
  if (info && infoCap >= 16) {
    for (uint32_t i = 0; i < 16; ++i) info[i] = 0;
  }
  ERR_clear_error();

  SSL* ssl = SSL_new(c->sslCtx);
  if (!ssl) { opensslError(c); return 0; }

  bool ok = true;
  if (host && *host) {
    if (SSL_set_tlsext_host_name(ssl, host) != 1) {
      opensslError(c);
      ok = false;
    }
  }
  if (ok && alpn && *alpn) {
    croak::Bytes wire;
    for (size_t i = 0; i < std::strlen(alpn);) {
      const size_t comma = std::strchr(alpn + i, ',')
                               ? static_cast<size_t>(std::strchr(alpn + i, ',') - alpn)
                               : std::strlen(alpn);
      if (comma > i) {
        wire.push_back(static_cast<uint8_t>(comma - i));
        append(wire, croak::View(reinterpret_cast<const uint8_t*>(alpn + i), comma - i));
      }
      if (comma == std::strlen(alpn)) break;
      i = comma + 1;
    }
    if (!wire.empty() && SSL_set_alpn_protos(ssl, wire.data(), wire.size()) != 0) {
      opensslError(c);
      ok = false;
    }
  }

  BIO* rbio = ok ? BIO_new(BIO_s_mem()) : nullptr;
  BIO* wbio = ok ? BIO_new(BIO_s_mem()) : nullptr;
  if (!rbio || !wbio) {
    setError(c, "croak: BIO allocation failed");
    ok = false;
  } else {
    SSL_set_bio(ssl, rbio, wbio);
    SSL_set_connect_state(ssl);
    const int ret = SSL_do_handshake(ssl);
    const int err = SSL_get_error(ssl, ret);
    if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
      opensslError(c);
      if (!c->lastError[0]) setError(c, "croak: ClientHello generation failed");
      ok = false;
    }
  }

  uint32_t n = 0;
  if (ok) {
    const size_t pending = BIO_ctrl_pending(wbio);
    if (pending == 0) {
      setError(c, "croak: no ClientHello produced");
    } else if (pending > cap) {
      setError(c, "croak: output buffer too small");
    } else {
      const int got = BIO_read(wbio, out, static_cast<int>(pending));
      if (got > 0) {
        n = static_cast<uint32_t>(got);
        parseClientHelloInfo(out, n, info, infoCap);
      } else opensslError(c);
    }
  }

  SSL_free(ssl);
  return n;
}

bool makeKeySet(uint32_t cipher, const uint8_t* key, const uint8_t* iv,
                const uint8_t* hp, croak::quicpkt::KeySet& ks) {
  if (cipher > 1 || !key || !iv || !hp) return false;
  const size_t keyLen = cipher == 0 ? 16 : 32;
  ks.key.assign(key, key + keyLen);
  ks.iv.assign(iv, iv + 12);
  ks.hp.assign(hp, hp + keyLen);
  return true;
}

const croak::h3::qpack::Decoder& staticQpackDecoder() {
  static croak::h3::qpack::Decoder* staticOnly = nullptr;
  if (!staticOnly) staticOnly = new croak::h3::qpack::Decoder(0);
  return *staticOnly;
}
}
