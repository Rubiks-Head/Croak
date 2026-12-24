
#pragma once

#include <openssl/err.h>
#include <openssl/mem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <cstdint>
#include <cstring>
#include <vector>

namespace {
struct RawX509Object {
  int type;
  void* data;
};

struct RawX509LookupMethod {
  int (*new_item)(void*);
  void (*free)(void*);
  int (*ctrl)(void*, int, const char*, long, char**);
  int (*get_by_subject)(void*, int, const X509_NAME*, void*);
};

struct RawX509Lookup {
  const void* method;
  void* method_data;
  void* store_ctx;
};

struct CaIndexEntry {
  uint32_t hash;
  uint32_t off;
  uint32_t len;
  uint32_t loaded;
};

struct CaBundle {
  uint8_t* der = nullptr;
  uint32_t derLen = 0;
  bool registered = false;
  std::vector<CaIndexEntry> index;
};

void caBundleClear(CaBundle* b);

uint32_t caU32LE(const uint8_t* p) {
  return static_cast<uint32_t>(p[0]) |
         (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) |
         (static_cast<uint32_t>(p[3]) << 24);
}

bool derTlv(const uint8_t* p, const uint8_t* end, uint8_t* tag,
            const uint8_t** val, uint32_t* len) {
  if (p + 2 > end) return false;
  *tag = *p++;
  const uint8_t b = *p++;
  uint32_t n = 0;
  if (b < 0x80) {
    n = b;
  } else {
    const uint32_t bytes = b & 0x7fu;
    if (bytes == 0 || bytes > 4 || p + bytes > end) return false;
    for (uint32_t i = 0; i < bytes; ++i) n = (n << 8) | *p++;
  }
  if (n > static_cast<uint32_t>(end - p)) return false;
  *val = p;
  *len = n;
  return true;
}

bool caSubjectDer(const uint8_t* der, uint32_t len, const uint8_t** out,
                  uint32_t* outLen) {
  uint8_t tag = 0;
  const uint8_t* val = nullptr;
  uint32_t bodyLen = 0;
  if (!derTlv(der, der + len, &tag, &val, &bodyLen) || tag != 0x30) return false;
  const uint8_t* end = val + bodyLen;
  if (!derTlv(val, end, &tag, &val, &bodyLen) || tag != 0x30) return false;
  const uint8_t* p = val;
  const uint8_t* tbsEnd = p + bodyLen;
  uint8_t t = 0;
  const uint8_t* v = nullptr;
  uint32_t n = 0;
  if (!derTlv(p, tbsEnd, &t, &v, &n)) return false;
  if (t == 0xa0) p = v + n;
  for (int i = 0; i < 5; ++i) {
    if (!derTlv(p, tbsEnd, &t, &v, &n)) return false;
    if (t != (i == 0 ? 0x02 : 0x30)) return false;
    if (i == 4) {
      *out = p;
      *outLen = static_cast<uint32_t>((v + n) - p);
      return true;
    }
    p = v + n;
  }
  return false;
}

int caLookupNewItem(void* lookup) { (void)lookup; return 1; }
void caLookupFree(void* lookup) { (void)lookup; }
int caLookupCtrl(void*, int, const char*, long, char**) { return 0; }

int caLookupBySubject(void* lookup, int type, const X509_NAME* name,
                      void* retObj) {
  if (type != X509_LU_X509 || !lookup || !name || !retObj) return 0;
  auto* lu = reinterpret_cast<RawX509Lookup*>(lookup);
  auto* c = static_cast<TlsCtx*>(lu->method_data);
  if (!c || !c->bundle) return 0;
  const uint32_t hash = X509_NAME_hash(name);
  auto& idx = c->bundle->index;
  size_t lo = 0, hi = idx.size();
  while (lo < hi) {
    const size_t mid = lo + (hi - lo) / 2;
    if (idx[mid].hash < hash) lo = mid + 1;
    else hi = mid;
  }
  X509_STORE* store = SSL_CTX_get_cert_store(c->sslCtx);
  for (size_t i = lo; i < idx.size() && idx[i].hash == hash; ++i) {
    if (idx[i].loaded) continue;
    const uint8_t* cursor = c->bundle->der + idx[i].off;
    X509* cert = d2i_X509(nullptr, &cursor, static_cast<long>(idx[i].len));
    if (!cert || cursor != c->bundle->der + idx[i].off + idx[i].len) {
      if (cert) X509_free(cert);
      continue;
    }
    if (X509_STORE_add_cert(store, cert) != 1) {
      const unsigned long e = ERR_peek_last_error();
      X509_free(cert);
      if (ERR_GET_LIB(e) != ERR_LIB_X509 ||
          ERR_GET_REASON(e) != X509_R_CERT_ALREADY_IN_HASH_TABLE) {
        caBundleClear(c->bundle);
        return 0;
      }
      ERR_clear_error();
    } else {
      X509_free(cert);
    }
    idx[i].loaded = 1;
  }
  STACK_OF(X509_OBJECT)* objs = X509_STORE_get0_objects(store);
  if (!objs) return 0;
  const int num = sk_X509_OBJECT_num(objs);
  for (int i = 0; i < num; ++i) {
    X509_OBJECT* obj = sk_X509_OBJECT_value(objs, i);
    if (X509_OBJECT_get_type(obj) != X509_LU_X509) continue;
    X509* cert = static_cast<X509*>(reinterpret_cast<RawX509Object*>(obj)->data);
    if (!cert || X509_NAME_hash(X509_get_subject_name(cert)) != hash) continue;
    if (X509_NAME_cmp(X509_get_subject_name(cert), name) != 0) continue;
    auto* out = reinterpret_cast<RawX509Object*>(retObj);
    out->type = X509_LU_X509;
    out->data = cert;
    return 1;
  }
  return 0;
}

const RawX509LookupMethod kCaLookupMethod = {
    caLookupNewItem, caLookupFree, caLookupCtrl, caLookupBySubject};

void caBundleClear(CaBundle* b) {
  if (!b) return;
  OPENSSL_free(b->der);
  b->der = nullptr;
  b->derLen = 0;
  b->index.clear();
}

void caBundleFree(CaBundle* b) {
  if (!b) return;
  caBundleClear(b);
  delete b;
}

bool loadDerCaBundle(TlsCtx* c, const uint8_t* ptr, uint32_t len) {
  if (len < 20 || std::memcmp(ptr, "CRKD", 4) != 0) return false;
  const uint32_t version = caU32LE(ptr + 4);
  const uint32_t count = caU32LE(ptr + 8);
  const uint32_t flags = caU32LE(ptr + 12);
  const uint32_t derTotal = caU32LE(ptr + 16);
  const uint32_t header = 20u + 4u * count;
  if (version != 1 || flags != 0 || count > 1024 || header > len ||
      derTotal != len - header) {
    setError(c, "croak: invalid DER CA bundle header");
    return false;
  }
  if (!c->bundle) c->bundle = new CaBundle();
  CaBundle* b = c->bundle;
  caBundleClear(b);
  uint8_t* owned = static_cast<uint8_t*>(OPENSSL_malloc(derTotal ? derTotal : 1));
  if (!owned) {
    setError(c, "croak: CA bundle allocation failed");
    return false;
  }
  std::vector<CaIndexEntry> idx;
  idx.reserve(count);
  uint32_t off = 20;
  uint32_t consumed = 0;
  for (uint32_t i = 0; i < count; ++i) {
    if (off > len - 4) { setError(c, "croak: truncated DER CA bundle"); OPENSSL_free(owned); return false; }
    const uint32_t n = caU32LE(ptr + off);
    off += 4;
    if (!n || n > derTotal - consumed || n > len - off) {
      setError(c, "croak: truncated DER certificate");
      OPENSSL_free(owned);
      return false;
    }
    const uint8_t* subject = nullptr;
    uint32_t subjectLen = 0;
    if (!caSubjectDer(ptr + off, n, &subject, &subjectLen)) {
      setError(c, "croak: invalid DER certificate structure");
      OPENSSL_free(owned);
      return false;
    }
    const uint8_t* cursor = subject;
    X509_NAME* nm = d2i_X509_NAME(nullptr, &cursor, static_cast<long>(subjectLen));
    if (!nm || cursor != subject + subjectLen) {
      if (nm) X509_NAME_free(nm);
      setError(c, "croak: invalid DER subject name");
      OPENSSL_free(owned);
      return false;
    }
    const uint32_t hash = X509_NAME_hash(nm);
    X509_NAME_free(nm);
    std::memcpy(owned + consumed, ptr + off, n);
    idx.push_back({hash, consumed, n, 0});
    consumed += n;
    off += n;
  }
  if (consumed != derTotal || off != len) {
    setError(c, "croak: DER CA bundle length mismatch");
    OPENSSL_free(owned);
    return false;
  }
  for (size_t i = 1; i < idx.size(); ++i) {
    const CaIndexEntry v = idx[i];
    size_t j = i;
    while (j > 0 && idx[j - 1].hash > v.hash) {
      idx[j] = idx[j - 1];
      --j;
    }
    idx[j] = v;
  }
  if (!b->registered) {
    X509_STORE* store = SSL_CTX_get_cert_store(c->sslCtx);
    X509_LOOKUP* lu = X509_STORE_add_lookup(
        store, reinterpret_cast<const X509_LOOKUP_METHOD*>(&kCaLookupMethod));
    if (!lu) {
      setError(c, "croak: X509_STORE lookup registration failed");
      OPENSSL_free(owned);
      return false;
    }
    reinterpret_cast<RawX509Lookup*>(lu)->method_data = c;
    b->registered = true;
  }
  b->der = owned;
  b->derLen = derTotal;
  b->index.swap(idx);
  return true;
}
}
