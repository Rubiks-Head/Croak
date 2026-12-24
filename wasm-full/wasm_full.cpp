#include "detail/wasm_core.h"
#include "detail/wasm_tls_load.h"

extern "C" {
int __cxa_atexit(void (*)(void*), void*, void*) { return 0; }
void __cxa_finalize(void*) {}
}
extern "C" [[noreturn]] void
_ZNSt21_LIBCPP_ABI_NAMESPACE22__libcpp_verbose_abortEPKcz(const char*, ...) noexcept {
  __builtin_trap();
}
extern "C" [[noreturn]] void
_ZNSt3__122__libcpp_verbose_abortEPKcz(const char*, ...) noexcept {
  __builtin_trap();
}
void* operator new(size_t n) { return malloc(n); }
void* operator new[](size_t n) { return malloc(n); }
void operator delete(void* p) noexcept { free(p); }
void operator delete[](void* p) noexcept { free(p); }
void operator delete(void* p, size_t) noexcept { free(p); }
void operator delete[](void* p, size_t) noexcept { free(p); }

extern "C" {

uint32_t croak_version() { return 0x00010000u; }

int tlsNewSessionCb(SSL* ssl, SSL_SESSION* session) {
  SSL_CTX* ctx = SSL_get_SSL_CTX(ssl);
  TlsCtx* c = ctx ? static_cast<TlsCtx*>(SSL_CTX_get_app_data(ctx)) : nullptr;
  if (!c || !c->verify) return 0;
  const char* host = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
  if (!host) return 0;
  sessionCacheStore(c->sessions, host, session);
  return 1;
}

uint32_t croak_tls_ctx_new() {
  ERR_clear_error();
  SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
  if (!ctx) return 0;
  SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
  SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
  SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
  SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT);
  SSL_CTX_sess_set_new_cb(ctx, tlsNewSessionCb);
  TlsCtx* c = new TlsCtx();
  c->sslCtx = ctx;
  c->verify = true;
  SSL_CTX_set_app_data(ctx, c);
  const uint32_t h = g_tls.add(c);
  if (!h) { SSL_CTX_free(ctx); delete c; }
  return h;
}

uint32_t croak_tls_ctx_set_ca(uint32_t handle, const uint8_t* ptr, uint32_t len) {
  TlsCtx* c = g_tls.get(handle);
  if (!c || !c->sslCtx || !ptr || !len || !inOk(ptr, len)) return 0;
  ERR_clear_error();
  c->lastError[0] = 0;
  sessionCacheClear(c->sessions);
  if (len >= 20 && std::memcmp(ptr, "CRKD", 4) == 0) {
    return loadDerCaBundle(c, ptr, len) ? 1 : 0;
  }
  caBundleClear(c->bundle);
  BIO* mem = BIO_new_mem_buf(ptr, static_cast<int>(len));
  if (!mem) { opensslError(c); return 0; }
  X509_STORE* store = SSL_CTX_get_cert_store(c->sslCtx);
  uint32_t count = 0;
  bool ok = true;
  while (X509* cert = PEM_read_bio_X509(mem, nullptr, nullptr, nullptr)) {
    if (X509_STORE_add_cert(store, cert) != 1) {
      const unsigned long e = ERR_peek_last_error();
      if (ERR_GET_LIB(e) == ERR_LIB_X509 &&
          ERR_GET_REASON(e) == X509_R_CERT_ALREADY_IN_HASH_TABLE) {
        ERR_clear_error();
      } else {
        opensslError(c);
        X509_free(cert);
        ok = false;
        break;
      }
    }
    X509_free(cert);
    ++count;
  }
  BIO_free(mem);
  if (ok && !count) { setError(c, "croak: no PEM certificates found"); ok = false; }
  return ok ? 1 : 0;
}

uint32_t croak_tls_ctx_set_verify(uint32_t handle, uint32_t mode) {
  TlsCtx* c = g_tls.get(handle);
  if (!c || !c->sslCtx) return 0;
  c->verify = mode != 0;
  sessionCacheClear(c->sessions);
  SSL_CTX_set_verify(c->sslCtx, c->verify ? SSL_VERIFY_PEER : SSL_VERIFY_NONE, nullptr);
  return 1;
}

void croak_tls_ctx_free(uint32_t handle) {
  TlsCtx* c = g_tls.remove(handle);
  if (!c) return;
  sessionCacheClear(c->sessions);
  if (c->sslCtx) SSL_CTX_free(c->sslCtx);
  caBundleFree(c->bundle);
  delete c;
}

uint32_t croak_tls_conn_new(uint32_t ctxHandle, const char* hostPtr, uint32_t hostLen,
                            const uint8_t* alpnPtr, uint32_t alpnLen) {
  if ((hostLen && !cstrOk(hostPtr)) || !inOk(hostPtr, hostLen) ||
      !inOk(alpnPtr, alpnLen)) return 0;
  TlsConn* c = createConn(g_tls.get(ctxHandle), hostPtr, hostLen, alpnPtr, alpnLen);
  if (!c) return 0;
  const uint32_t h = g_conn.add(c);
  if (!h) delete c;
  return h;
}

void croak_tls_conn_free(uint32_t handle) {
  delete g_conn.remove(handle);
}

uint32_t croak_tls_conn_in(uint32_t handle, const uint8_t* ptr, uint32_t len) {
  TlsConn* c = g_conn.get(handle);
  if (!c || !ptr || !len || !inOk(ptr, len)) return 0;
  if (c->bio.in.size() > kMaxBioQueue || len > kMaxBioQueue - c->bio.in.size()) return 0;
  c->bio.in.insert(c->bio.in.end(), ptr, ptr + len);
  return 1;
}

uint32_t croak_tls_conn_out(uint32_t handle, uint8_t* out, uint32_t cap) {
  TlsConn* c = g_conn.get(handle);
  if (!c || !out || !cap || !outOk(out, cap)) return 0;
  const size_t n = c->bio.out.size() < cap ? c->bio.out.size() : cap;
  if (!n) return 0;
  std::memcpy(out, c->bio.out.data(), n);
  c->bio.out.erase(c->bio.out.begin(), c->bio.out.begin() + static_cast<ptrdiff_t>(n));
  return static_cast<uint32_t>(n);
}

int32_t croak_tls_conn_step(uint32_t handle) {
  TlsConn* c = g_conn.get(handle);
  if (!c || !c->ssl || c->failed) return -2;
  ERR_clear_error();
  const int ret = SSL_do_handshake(c->ssl);
  if (ret == 1) return 1;
  const int err = SSL_get_error(c->ssl, ret);
  if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) return 0;
  connOpenSSL(c, err);
  return -2;
}

int32_t croak_tls_conn_write(uint32_t handle, const uint8_t* ptr, uint32_t len) {
  TlsConn* c = g_conn.get(handle);
  if (!c || !c->ssl || (len && !inOk(ptr, len))) return -2;
  if (!len) return 0;
  ERR_clear_error();
  const int ret = SSL_write(c->ssl, ptr, static_cast<int>(len));
  if (ret > 0) return ret;
  const int err = SSL_get_error(c->ssl, ret);
  if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) return 0;
  connOpenSSL(c, err);
  return -2;
}

int32_t croak_tls_conn_read(uint32_t handle, uint8_t* out, uint32_t cap) {
  TlsConn* c = g_conn.get(handle);
  if (!c || !c->ssl || !outOk(out, cap)) return -2;
  if (!cap) return 0;
  ERR_clear_error();
  const int ret = SSL_read(c->ssl, out, static_cast<int>(cap));
  if (ret > 0) return ret;
  const int err = SSL_get_error(c->ssl, ret);
  if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) return 0;
  if (err == SSL_ERROR_ZERO_RETURN) return -1;
  connOpenSSL(c, err);
  return -2;
}

uint32_t croak_tls_conn_error(uint32_t handle, char* out, uint32_t cap) {
  TlsConn* c = g_conn.get(handle);
  if (!c || !out || !cap || !outOk(out, cap)) return 0;
  const size_t n = std::strlen(c->lastError);
  const size_t copy = n < cap ? n : cap;
  if (copy) std::memcpy(out, c->lastError, copy);
  return static_cast<uint32_t>(copy);
}

uint32_t croak_tls_conn_peer_spki(uint32_t handle, uint8_t* out, uint32_t cap) {
  TlsConn* c = g_conn.get(handle);
  if (!c || !c->ssl || !outOk(out, cap)) return 0;
  X509* peer = SSL_get_peer_certificate(c->ssl);
  if (!peer) { setConnError(c, "croak: no peer certificate"); return 0; }
  uint8_t* der = nullptr;
  const int n = i2d_X509_PUBKEY(X509_get_X509_PUBKEY(peer), &der);
  X509_free(peer);
  if (n <= 0 || !der) { setConnError(c, "croak: SPKI encoding failed"); return 0; }
  uint32_t outLen = 0;
  if (static_cast<uint32_t>(n) <= cap) {
    std::memcpy(out, der, static_cast<size_t>(n));
    outLen = static_cast<uint32_t>(n);
  } else setConnError(c, "croak: SPKI output buffer too small");
  OPENSSL_free(der);
  return outLen;
}

uint32_t croak_tls_client_hello(uint32_t handle, const char* host, const char* alpn,
                                uint8_t* out, uint32_t cap) {
  return buildClientHello(g_tls.get(handle), host, alpn, out, cap, nullptr, 0);
}

uint32_t croak_tls_client_hello_with_sni(uint32_t handle, const char* host,
                                         const char* alpn, uint8_t* out, uint32_t cap,
                                         uint32_t* info, uint32_t infoCap) {
  return buildClientHello(g_tls.get(handle), host, alpn, out, cap, info, infoCap);
}

uint32_t croak_tls_last_error(uint32_t handle, char* out, uint32_t cap) {
  TlsCtx* c = g_tls.get(handle);
  if (!c || !out || !cap || !outOk(out, cap)) return 0;
  const size_t n = std::strlen(c->lastError);
  const size_t copy = n < cap - 1 ? n : cap - 1;
  if (copy) std::memcpy(out, c->lastError, copy);
  out[copy] = 0;
  return static_cast<uint32_t>(copy);
}

uint32_t croak_quic_initial_keys(const uint8_t* dcid, uint32_t dcidLen,
                                 uint8_t* out, uint32_t cap) {
  if (!dcid || !out || cap < 88 || !inOk(dcid, dcidLen) || !outOk(out, cap)) return 0;
  croak::quicpkt::InitialKeys k;
  if (!croak::quicpkt::deriveInitialKeys(croak::View(dcid, dcidLen), k)) return 0;
  const croak::Bytes* parts[6] = {
      &k.client.key, &k.client.iv, &k.client.hp,
      &k.server.key, &k.server.iv, &k.server.hp};
  uint32_t off = 0;
  for (const croak::Bytes* p : parts) {
    if (p->size() > 88 - off) return 0;
    std::memcpy(out + off, p->data(), p->size());
    off += static_cast<uint32_t>(p->size());
  }
  return off;
}

uint32_t croak_quic_build_header(uint32_t type, const uint8_t* dcid, uint32_t dcidLen,
                                 const uint8_t* scid, uint32_t scidLen,
                                 const uint8_t* token, uint32_t tokenLen,
                                 uint64_t pn, uint32_t pnLen, uint32_t payloadLen,
                                 uint32_t* pnOffsetOut, uint8_t* out, uint32_t cap) {
  if (type > 4 || type == 3 || !out || (dcidLen && !dcid) ||
      (scidLen && !scid) || (tokenLen && !token) ||
      !inOk(dcid, dcidLen) || !inOk(scid, scidLen) || !inOk(token, tokenLen) ||
      !outOk(out, cap) || (pnOffsetOut && !rangeOk(pnOffsetOut, 4))) return 0;
  croak::Bytes header;
  size_t pnOff = 0;
  if (!croak::quicpkt::buildHeader(
          static_cast<croak::quicpkt::PacketType>(type),
          croak::View(dcid, dcidLen), croak::View(scid, scidLen),
          croak::View(token, tokenLen), pn, static_cast<uint8_t>(pnLen),
          payloadLen, header, pnOff)) return 0;
  if (header.size() > cap) return 0;
  std::memcpy(out, header.data(), header.size());
  if (pnOffsetOut) *pnOffsetOut = static_cast<uint32_t>(pnOff);
  return static_cast<uint32_t>(header.size());
}

uint32_t croak_quic_seal(uint32_t cipher, const uint8_t* key, const uint8_t* iv,
                         const uint8_t* hp, const uint8_t* header, uint32_t headerLen,
                         uint32_t pnOffset, uint32_t pnLen, uint64_t pn,
                         const uint8_t* plaintext, uint32_t plaintextLen,
                         uint8_t* out, uint32_t cap) {
  const uint32_t keyLen = cipher == 0 ? 16u : (cipher == 1 ? 32u : 0u);
  if (!header || !plaintext || !out || !keyLen || pnLen < 1 || pnLen > 4 ||
      pnOffset > headerLen || !inOk(key, keyLen) || !inOk(iv, 12) ||
      !inOk(hp, keyLen) || !inOk(header, headerLen) ||
      !inOk(plaintext, plaintextLen) || !outOk(out, cap)) return 0;
  croak::quicpkt::KeySet ks;
  if (!makeKeySet(cipher, key, iv, hp, ks)) return 0;
  croak::Bytes sealed;
  if (!croak::quicpkt::sealPacket(
          static_cast<croak::quicpkt::Cipher>(cipher), ks,
          croak::Bytes(header, header + headerLen), pnOffset,
          static_cast<uint8_t>(pnLen), pn,
          croak::View(plaintext, plaintextLen), sealed)) return 0;
  if (sealed.size() > cap) return 0;
  std::memcpy(out, sealed.data(), sealed.size());
  return static_cast<uint32_t>(sealed.size());
}

uint32_t croak_quic_open(uint32_t cipher, const uint8_t* key, const uint8_t* iv,
                         const uint8_t* hp, const uint8_t* packet, uint32_t packetLen,
                         uint64_t largestAcked, uint32_t shortDcidLen,
                         uint8_t* info, uint32_t infoCap,
                         uint8_t* plaintext, uint32_t plainCap) {
  const uint32_t keyLen = cipher == 0 ? 16u : (cipher == 1 ? 32u : 0u);
  if (!packet || !plaintext || !keyLen || !inOk(key, keyLen) || !inOk(iv, 12) ||
      !inOk(hp, keyLen) || !inOk(packet, packetLen) ||
      !outOk(plaintext, plainCap) ||
      (info && (infoCap > kMaxInfoBytes || !rangeOk(info, infoCap)))) return 0;
  croak::quicpkt::KeySet ks;
  if (!makeKeySet(cipher, key, iv, hp, ks)) return 0;
  croak::quicpkt::PacketHeader hdr;
  croak::Bytes payload;
  if (!croak::quicpkt::openPacket(
          static_cast<croak::quicpkt::Cipher>(cipher), ks,
          croak::View(packet, packetLen), largestAcked, hdr, payload,
          shortDcidLen)) return 0;
  if (payload.size() > plainCap) return 0;
  if (info && infoCap >= 56) {
    std::memset(info, 0, 56);
    putU64LE(info, hdr.pn);
    info[8] = hdr.pnLen;
    putU32LE(info + 9, static_cast<uint32_t>(hdr.headerLen));
    info[13] = static_cast<uint8_t>(hdr.type);
    info[14] = static_cast<uint8_t>(hdr.dcid.size());
    info[15] = static_cast<uint8_t>(hdr.scid.size());
    if (!hdr.dcid.empty()) std::memcpy(info + 16, hdr.dcid.data(), hdr.dcid.size());
    if (!hdr.scid.empty()) std::memcpy(info + 36, hdr.scid.data(), hdr.scid.size());
  }
  std::memcpy(plaintext, payload.data(), payload.size());
  return static_cast<uint32_t>(payload.size());
}

uint32_t croak_qpack_decoder_new(uint32_t maxTableCapacity) {
  QpackCtx* c = new QpackCtx(maxTableCapacity);
  const uint32_t h = g_qpack.add(c);
  if (!h) delete c;
  return h;
}

void croak_qpack_decoder_free(uint32_t handle) {
  delete g_qpack.remove(handle);
}

int32_t croak_qpack_encoder_stream(uint32_t handle, const uint8_t* data, uint32_t len) {
  if ((!data && len) || !inOk(data, len)) return 0;
  QpackCtx* c = g_qpack.get(handle);
  if (!c) return 0;
  std::string error;
  return c->decoder.feedEncoderStream(croak::View(data, len), error) ? 1 : 0;
}

uint32_t croak_qpack_decode(uint32_t handle, const uint8_t* block, uint32_t blockLen,
                            uint8_t* out, uint32_t cap) {
  if ((!block && blockLen) || !out || !inOk(block, blockLen) || !outOk(out, cap)) return 0;
  QpackCtx* owned = handle ? g_qpack.get(handle) : nullptr;
  if (handle && !owned) return 0;
  const croak::h3::qpack::Decoder& dec = owned ? owned->decoder : staticQpackDecoder();
  std::vector<croak::H3Header> headers;
  bool blocked = false, ackRequired = false;
  std::string error;
  if (!dec.decodeFieldSection(croak::View(block, blockLen), headers,
                              blocked, ackRequired, error)) return 0;
  size_t off = 0;
  for (const croak::H3Header& h : headers) {
    const size_t need = h.name.size() + 1 + h.value.size() + 1;
    if (need > cap - off) return 0;
    if (h.name.size()) std::memcpy(out + off, h.name.data(), h.name.size());
    off += h.name.size();
    out[off++] = 0;
    if (h.value.size()) std::memcpy(out + off, h.value.data(), h.value.size());
    off += h.value.size();
    out[off++] = 0;
  }
  return static_cast<uint32_t>(off);
}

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
