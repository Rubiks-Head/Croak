#include "fastconnect.h"
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <algorithm>
#include <chrono>
#include <iomanip>
#include <sstream>

namespace croak {
namespace fastconnect {
namespace {

uint64_t steadyUs() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now().time_since_epoch()).count());
}

uint64_t steadyMs() { return steadyUs() / 1000; }

std::string toLower(std::string s) {
  for (char& c : s) {
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
  }
  return s;
}

std::string hexOf(const uint8_t* data, size_t len) {
  std::ostringstream os;
  os << std::hex << std::setfill('0');
  for (size_t i = 0; i < len; ++i) os << std::setw(2) << static_cast<unsigned>(data[i]);
  return os.str();
}

Bytes alpnWire(const std::string& alpn) {
  Bytes wire;
  for (size_t i = 0; i < alpn.size();) {
    const size_t comma = alpn.find(',', i);
    const std::string proto = alpn.substr(i, comma == std::string::npos ? comma : comma - i);
    if (!proto.empty() && proto.size() <= 255) {
      wire.push_back(static_cast<uint8_t>(proto.size()));
      wire.insert(wire.end(), proto.begin(), proto.end());
    }
    if (comma == std::string::npos) break;
    i = comma + 1;
  }
  return wire;
}

std::string opensslError() {
  char buf[256] = {};
  ERR_error_string_n(ERR_get_error(), buf, sizeof(buf));
  return buf;
}

}

std::string CacheKey::str() const {
  return toLower(sni) + "|" + alpn + "|" + std::to_string(port);
}

CacheKey makeCacheKey(const std::string& sni, const std::string& alpn, uint16_t port) {
  return {toLower(sni), alpn, port};
}

SessionTicketStore::SessionTicketStore(uint32_t defaultTtlSec, size_t maxEntries)
    : clock_(steadyMs), defaultTtlSec_(defaultTtlSec),
      maxEntries_(std::max<size_t>(maxEntries, 1)) {}

void SessionTicketStore::setClock(Clock clock) {
  std::lock_guard<std::mutex> lk(mu_);
  clock_ = clock ? clock : steadyMs;
}

uint64_t SessionTicketStore::nowMs() const { return clock_(); }

void SessionTicketStore::prune() {
  const uint64_t now = nowMs();
  for (auto it = entries_.begin(); it != entries_.end();) {
    if (it->second.expiresAtMs <= now) {
      it = entries_.erase(it);
      ++telemetry_.expiredEvictions;
    } else {
      ++it;
    }
  }
  for (auto it = idArchive_.begin(); it != idArchive_.end();) {
    if (it->second.expiresAtMs <= now) it = idArchive_.erase(it);
    else ++it;
  }
}

bool SessionTicketStore::putBytes(const CacheKey& key, const Bytes& der,
                                  const std::vector<uint8_t>& sessionId,
                                  uint32_t ttlSec, bool earlyDataCapable) {
  if (der.empty()) return false;
  std::lock_guard<std::mutex> lk(mu_);
  prune();
  const uint64_t now = nowMs();
  TicketEntry entry;
  entry.key = key;
  entry.sessionDer = der;
  entry.sessionId = sessionId;
  entry.createdAtMs = now;
  entry.ttlSec = ttlSec;
  entry.expiresAtMs = now + static_cast<uint64_t>(ttlSec) * 1000;
  entry.earlyDataCapable = earlyDataCapable;
  entries_[key] = entry;
  idArchive_[hexOf(sessionId.data(), sessionId.size())] =
      ArchivedSession{der, entry.expiresAtMs};
  while (entries_.size() > maxEntries_) {
    entries_.erase(entries_.begin());
  }
  return true;
}

bool SessionTicketStore::put(const CacheKey& key, const SSL_SESSION* session) {
  if (!session) return false;
  uint8_t* der = nullptr;
  size_t len = 0;
  if (SSL_SESSION_to_bytes(session, &der, &len) != 1 || !der) return false;
  Bytes bytes(der, der + len);
  OPENSSL_free(der);
  unsigned int idLen = 0;
  const uint8_t* id = SSL_SESSION_get_id(session, &idLen);
  std::vector<uint8_t> sessionId(id, id + idLen);
  const uint32_t ticketTimeout = SSL_SESSION_get_timeout(session);
  const uint32_t ttl = ticketTimeout == 0 ? defaultTtlSec_
                                          : std::min(ticketTimeout, defaultTtlSec_);
  return putBytes(key, bytes, sessionId, ttl,
                  SSL_SESSION_early_data_capable(session) == 1);
}

bool SessionTicketStore::take(const CacheKey& key, TicketEntry& out) {
  std::lock_guard<std::mutex> lk(mu_);
  prune();
  const auto it = entries_.find(key);
  if (it == entries_.end()) return false;
  out = it->second;
  entries_.erase(it);
  return true;
}

bool SessionTicketStore::peek(const CacheKey& key, TicketEntry& out) const {
  std::lock_guard<std::mutex> lk(mu_);
  const uint64_t now = clock_();
  const auto it = entries_.find(key);
  if (it == entries_.end() || it->second.expiresAtMs <= now) return false;
  out = it->second;
  return true;
}

bool SessionTicketStore::remove(const CacheKey& key) {
  std::lock_guard<std::mutex> lk(mu_);
  return entries_.erase(key) > 0;
}

size_t SessionTicketStore::size() const {
  std::lock_guard<std::mutex> lk(mu_);
  return entries_.size();
}

Telemetry SessionTicketStore::telemetry() const {
  std::lock_guard<std::mutex> lk(mu_);
  return telemetry_;
}

void SessionTicketStore::recordEarlyDataAccepted() {
  std::lock_guard<std::mutex> lk(mu_);
  ++telemetry_.earlyDataAccepted;
}

void SessionTicketStore::recordEarlyDataEligible() {
  std::lock_guard<std::mutex> lk(mu_);
  ++telemetry_.earlyDataEligible;
}

void SessionTicketStore::recordEarlyDataBlocked() {
  std::lock_guard<std::mutex> lk(mu_);
  ++telemetry_.earlyDataBlocked;
}

const CallbackBinding* SessionTicketStore::bindingOf(SSL* ssl, SSL_CTX* ctx) {
  auto* b = static_cast<const CallbackBinding*>(ssl ? SSL_get_app_data(ssl) : nullptr);
  if (b && b->magic == CallbackBinding::kMagic) return b;
  b = static_cast<const CallbackBinding*>(ctx ? SSL_CTX_get_app_data(ctx) : nullptr);
  if (b && b->magic == CallbackBinding::kMagic) return b;
  return nullptr;
}

int SessionTicketStore::newSessionCallback(SSL* ssl, SSL_SESSION* session) {
  if (!ssl || !session) return 0;
  const CallbackBinding* b = bindingOf(ssl, SSL_get_SSL_CTX(ssl));
  if (!b || !b->store) return 0;
  if (!b->store->put(b->key, session)) return 0;
  {
    std::lock_guard<std::mutex> lk(b->store->mu_);
    ++b->store->telemetry_.newSessionCallbacks;
  }
  return 0;
}

SSL_SESSION* SessionTicketStore::getSessionCallback(SSL* ssl, const uint8_t* id,
                                                    int idLen, int* outCopy) {
  if (outCopy) *outCopy = 0;
  if (!id || idLen <= 0) return nullptr;
  const CallbackBinding* b = bindingOf(ssl, SSL_get_SSL_CTX(ssl));
  if (!b || !b->store) return nullptr;
  SSL_CTX* ctx = SSL_get_SSL_CTX(ssl);
  Bytes der;
  {
    std::lock_guard<std::mutex> lk(b->store->mu_);
    const auto it = b->store->idArchive_.find(hexOf(id, static_cast<size_t>(idLen)));
    if (it == b->store->idArchive_.end() ||
        it->second.expiresAtMs <= b->store->clock_()) {
      return nullptr;
    }
    der = it->second.der;
    ++b->store->telemetry_.getSessionCallbacks;
  }
  return SSL_SESSION_from_bytes(der.data(), der.size(), ctx);
}

void SessionTicketStore::installClientCallbacks(SSL_CTX* ctx, CallbackBinding& binding) {
  SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT);
  SSL_CTX_sess_set_new_cb(ctx, &SessionTicketStore::newSessionCallback);

  SSL_CTX_sess_set_get_cb(ctx, &SessionTicketStore::getSessionCallback);
  SSL_CTX_set_app_data(ctx, &binding);
}

void SessionTicketStore::installServerCallbacks(SSL_CTX* ctx, CallbackBinding& binding) {
  SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_SERVER);
  SSL_CTX_sess_set_get_cb(ctx, &SessionTicketStore::getSessionCallback);
  SSL_CTX_set_app_data(ctx, &binding);
}

SSL_SESSION* SessionTicketStore::offerSession(SSL* ssl, const CacheKey& key) {
  TicketEntry entry;
  if (!take(key, entry)) return nullptr;
  SSL_SESSION* session = SSL_SESSION_from_bytes(
      entry.sessionDer.data(), entry.sessionDer.size(), SSL_get_SSL_CTX(ssl));
  if (!session) return nullptr;
  if (SSL_set_session(ssl, session) != 1) {
    SSL_SESSION_free(session);
    return nullptr;
  }
  return session;
}

void SessionTicketStore::recordHandshake(SSL* ssl, bool resumed, uint64_t durationUs) {
  const CallbackBinding* b = bindingOf(ssl, SSL_get_SSL_CTX(ssl));
  if (!b || !b->store) return;
  std::lock_guard<std::mutex> lk(b->store->mu_);
  Telemetry& t = b->store->telemetry_;
  if (resumed) ++t.resumedHandshakes;
  else ++t.fullHandshakes;
  t.totalHandshakeDurationUs += durationUs;
  if (t.minHandshakeDurationUs == 0 || durationUs < t.minHandshakeDurationUs) {
    t.minHandshakeDurationUs = durationUs;
  }
  if (durationUs > t.maxHandshakeDurationUs) t.maxHandshakeDurationUs = durationUs;
}

FastConnectClient::FastConnectClient(SessionTicketStore& store, bool verifyPeer,
                                     const std::string& caPem)
    : store_(store) {
  ctx_ = SSL_CTX_new(TLS_client_method());
  if (!ctx_) return;
  SSL_CTX_set_min_proto_version(ctx_, TLS1_2_VERSION);
  SSL_CTX_set_max_proto_version(ctx_, TLS1_3_VERSION);
  if (verifyPeer) {
    SSL_CTX_set_verify(ctx_, SSL_VERIFY_PEER, nullptr);
    if (caPem.empty()) {
      loadSystemRootCerts(ctx_);
    } else {
      BIO* mem = BIO_new_mem_buf(caPem.data(), static_cast<int>(caPem.size()));
      X509* cert = nullptr;
      while (mem && (cert = PEM_read_bio_X509(mem, nullptr, nullptr, nullptr)) != nullptr) {
        if (X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx_), cert) != 1) ERR_clear_error();
        X509_free(cert);
      }
      if (mem) BIO_free(mem);
      ERR_clear_error();
    }
  } else {
    SSL_CTX_set_verify(ctx_, SSL_VERIFY_NONE, nullptr);
  }
  binding_.store = &store_;
  store_.installClientCallbacks(ctx_, binding_);
}

FastConnectClient::~FastConnectClient() {
  if (ctx_) SSL_CTX_free(ctx_);
}

FastConnectResult FastConnectClient::connect(ByteTransport& transport,
                                             const FastConnectOptions& opts) {
  FastConnectResult result;
  if (!ctx_) { result.error = "SSL_CTX_new failed"; return result; }
  const uint64_t startUs = steadyUs();
  SSL* ssl = SSL_new(ctx_);
  if (!ssl) { result.error = "SSL_new failed"; return result; }
  binding_.key = opts.key;
  SSL_set_app_data(ssl, &binding_);
  SSL_set_msg_callback(ssl, &detail::messageCallback);
  SSL_set_msg_callback_arg(ssl, &result.counters);
  if (!opts.key.sni.empty()) {
    SSL_set_tlsext_host_name(ssl, opts.key.sni.c_str());
    if (SSL_CTX_get_verify_mode(ctx_) == SSL_VERIFY_PEER &&
        SSL_set1_host(ssl, opts.key.sni.c_str()) != 1) {
      result.error = "SSL_set1_host: " + opensslError();
      SSL_free(ssl);
      return result;
    }
  }
  const Bytes wire = alpnWire(opts.key.alpn);
  if (!wire.empty()) SSL_set_alpn_protos(ssl, wire.data(), static_cast<unsigned>(wire.size()));

  SSL_SESSION* offered = store_.offerSession(ssl, opts.key);
  if (offered) {
    const EarlyDataDecision decision = applyEarlyDataPolicy(
        ssl, offered, store_, opts.enableEarlyData, opts.method);
    result.earlyDataEligible = decision.eligible;
    result.earlyDataReason = decision.reason;
    SSL_SESSION_free(offered);
  } else {
    SSL_set_early_data_enabled(ssl, 0);
  }

  detail::BioState bioState{&transport, &result.counters, false};
  BIO* bio = detail::makeTransportBio(&bioState);
  if (!bio) {
    result.error = "BIO allocation failed";
    SSL_free(ssl);
    return result;
  }
  SSL_set_bio(ssl, bio, bio);

  ERR_clear_error();
  int ret = SSL_connect(ssl);
  if (ret != 1 && SSL_get_error(ssl, ret) == SSL_ERROR_EARLY_DATA_REJECTED) {
    SSL_reset_early_data_reject(ssl);
    ERR_clear_error();
    ret = SSL_connect(ssl);
  }
  if (ret != 1) {
    result.error = "SSL_connect: " + opensslError();
    SSL_free(ssl);
    return result;
  }
  result.resumed = SSL_session_reused(ssl) == 1;
  result.tlsVersion = SSL_version(ssl);
  const unsigned char* alpn = nullptr;
  unsigned alpnLen = 0;
  SSL_get0_alpn_selected(ssl, &alpn, &alpnLen);
  result.alpn.assign(reinterpret_cast<const char*>(alpn), alpnLen);

  const std::string request = opts.method + " " + opts.path +
                              " HTTP/1.1\r\nHost: " + opts.key.sni +
                              "\r\nConnection: close\r\n\r\n";
  if (inEarlyData(ssl)) {
    result.sentInEarlyData = true;
    bioState.appDataWrite = true;
    const int written = SSL_write(ssl, request.data(), static_cast<int>(request.size()));
    bioState.appDataWrite = false;
    if (written != static_cast<int>(request.size())) {
      result.error = "early SSL_write: " + opensslError();
      SSL_free(ssl);
      return result;
    }
    ERR_clear_error();
    if (SSL_do_handshake(ssl) != 1) {
      result.error = "early-data SSL_do_handshake: " + opensslError();
      SSL_free(ssl);
      return result;
    }
    bioState.handshakeDone = true;
  } else {
    bioState.handshakeDone = true;
    bioState.appDataWrite = true;
    const int written = SSL_write(ssl, request.data(), static_cast<int>(request.size()));
    bioState.appDataWrite = false;
    if (written != static_cast<int>(request.size())) {
      result.error = "SSL_write: " + opensslError();
      SSL_free(ssl);
      return result;
    }
  }
  result.earlyDataAccepted = earlyDataAccepted(ssl);
  result.earlyDataReason = earlyDataReasonString(ssl);
  if (result.earlyDataAccepted) store_.recordEarlyDataAccepted();

  char buf[4096];
  int n = SSL_read(ssl, buf, sizeof(buf));
  while (n > 0) {
    result.response.append(buf, static_cast<size_t>(n));
    n = SSL_read(ssl, buf, sizeof(buf));
  }
  if (SSL_in_init(ssl)) {
    ERR_clear_error();
    SSL_do_handshake(ssl);
  }
  bioState.handshakeDone = true;
  result.handshakeDurationUs = steadyUs() - startUs;
  SessionTicketStore::recordHandshake(ssl, result.resumed, result.handshakeDurationUs);
  result.ok = result.response.find("FASTCONNECT-OK") != std::string::npos;
  if (!result.ok) {
    result.error = "unexpected response (len=" +
                   std::to_string(result.response.size()) + ") or read error=" +
                   std::to_string(SSL_get_error(ssl, n)) + " " + opensslError();
  }
  SSL_free(ssl);
  return result;
}

}
}
