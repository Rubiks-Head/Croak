#pragma once
#include "croak/buffer.h"
#include "croak/tls.h"
#include <openssl/bio.h>
#include <openssl/ssl.h>
#include <openssl/ssl3.h>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <vector>

namespace croak {
namespace fastconnect {

struct CacheKey {
  std::string sni;
  std::string alpn;
  uint16_t port = 443;

  std::string str() const;
  bool operator<(const CacheKey& other) const { return str() < other.str(); }
};

CacheKey makeCacheKey(const std::string& sni, const std::string& alpn, uint16_t port);

struct Telemetry {
  uint64_t fullHandshakes = 0;
  uint64_t resumedHandshakes = 0;
  uint64_t totalHandshakeDurationUs = 0;
  uint64_t minHandshakeDurationUs = 0;
  uint64_t maxHandshakeDurationUs = 0;
  uint64_t newSessionCallbacks = 0;
  uint64_t getSessionCallbacks = 0;
  uint64_t expiredEvictions = 0;
  uint64_t earlyDataEligible = 0;
  uint64_t earlyDataBlocked = 0;
  uint64_t earlyDataAccepted = 0;

  double avgHandshakeDurationUs() const {
    const uint64_t n = fullHandshakes + resumedHandshakes;
    return n ? static_cast<double>(totalHandshakeDurationUs) / n : 0.0;
  }
};

struct TicketEntry {
  CacheKey key;
  Bytes sessionDer;
  std::vector<uint8_t> sessionId;
  uint64_t createdAtMs = 0;
  uint64_t expiresAtMs = 0;
  uint32_t ttlSec = 0;
  bool earlyDataCapable = false;
};

class SessionTicketStore;

struct CallbackBinding {
  static constexpr uint32_t kMagic = 0x46434354u;
  uint32_t magic = kMagic;
  SessionTicketStore* store = nullptr;
  CacheKey key;
};

class SessionTicketStore {
 public:
  using Clock = std::function<uint64_t()>;

  explicit SessionTicketStore(uint32_t defaultTtlSec = 7200, size_t maxEntries = 256);

  void setClock(Clock clock);
  void setDefaultTtlSec(uint32_t ttlSec) { defaultTtlSec_ = ttlSec; }
  uint32_t defaultTtlSec() const { return defaultTtlSec_; }

  bool put(const CacheKey& key, const SSL_SESSION* session);
  bool putBytes(const CacheKey& key, const Bytes& der,
                const std::vector<uint8_t>& sessionId, uint32_t ttlSec,
                bool earlyDataCapable);

  bool take(const CacheKey& key, TicketEntry& out);
  bool peek(const CacheKey& key, TicketEntry& out) const;
  bool remove(const CacheKey& key);
  size_t size() const;
  void prune();
  Telemetry telemetry() const;
  void recordEarlyDataAccepted();
  void recordEarlyDataEligible();
  void recordEarlyDataBlocked();

  void installClientCallbacks(SSL_CTX* ctx, CallbackBinding& binding);

  void installServerCallbacks(SSL_CTX* ctx, CallbackBinding& binding);

  SSL_SESSION* offerSession(SSL* ssl, const CacheKey& key);

  static int newSessionCallback(SSL* ssl, SSL_SESSION* session);
  static SSL_SESSION* getSessionCallback(SSL* ssl, const uint8_t* id, int idLen,
                                         int* outCopy);
  static void recordHandshake(SSL* ssl, bool resumed, uint64_t durationUs);

 private:
  uint64_t nowMs() const;
  static const CallbackBinding* bindingOf(SSL* ssl, SSL_CTX* ctx);

  mutable std::mutex mu_;
  Clock clock_;
  uint32_t defaultTtlSec_;
  size_t maxEntries_;
  std::map<CacheKey, TicketEntry> entries_;

  struct ArchivedSession {
    Bytes der;
    uint64_t expiresAtMs = 0;
  };
  std::map<std::string, ArchivedSession> idArchive_;
  Telemetry telemetry_;
};

struct EarlyDataDecision {
  bool eligible = false;
  std::string reason;
};

bool isReplaySafeMethod(const std::string& method);

EarlyDataDecision evaluateEarlyDataEligibility(const SSL_SESSION* session,
                                               bool earlyDataEnabled,
                                               const std::string& method);

EarlyDataDecision applyEarlyDataPolicy(SSL* ssl, const SSL_SESSION* session,
                                       SessionTicketStore& store,
                                       bool earlyDataEnabled,
                                       const std::string& method);

bool earlyDataAccepted(const SSL* ssl);
bool inEarlyData(const SSL* ssl);
std::string earlyDataReasonString(const SSL* ssl);

bool configureQuicEarlyDataContext(SSL* ssl, View context);

struct HandshakeCounters {
  uint64_t clientWriteFlights = 0;
  uint64_t clientReadFlights = 0;
  uint64_t clientHandshakeBytesOut = 0;
  uint64_t clientHandshakeBytesIn = 0;
  uint64_t handshakeMessages = 0;
  uint64_t certificateMessages = 0;
  uint64_t earlyAppDataBytes = 0;
  uint64_t roundTripsToAppData = 0;
  uint64_t serverFlights = 0;
};

struct FastConnectOptions {
  CacheKey key;
  std::string method = "GET";
  std::string path = "/";
  bool enableEarlyData = true;
};

struct FastConnectResult {
  bool ok = false;
  bool resumed = false;
  bool earlyDataEligible = false;
  bool earlyDataAccepted = false;
  bool sentInEarlyData = false;
  uint16_t tlsVersion = 0;
  uint64_t handshakeDurationUs = 0;
  std::string alpn;
  std::string earlyDataReason;
  std::string response;
  std::string error;
  HandshakeCounters counters;
};

class FastConnectClient {
 public:
  FastConnectClient(SessionTicketStore& store, bool verifyPeer = true,
                    const std::string& caPem = "");
  ~FastConnectClient();
  FastConnectClient(const FastConnectClient&) = delete;
  FastConnectClient& operator=(const FastConnectClient&) = delete;

  FastConnectResult connect(ByteTransport& transport, const FastConnectOptions& opts);

 private:
  SessionTicketStore& store_;
  SSL_CTX* ctx_ = nullptr;
  CallbackBinding binding_;
};

namespace detail {

struct BioState {
  ByteTransport* transport = nullptr;
  HandshakeCounters* counters = nullptr;
  bool handshakeDone = false;
  bool appDataWrite = false;
  bool appDataCounted = false;
  bool awaitingServer = false;
};

inline int transportBioWrite(BIO* bio, const char* data, int len) {
  auto* st = static_cast<BioState*>(BIO_get_data(bio));
  if (!st || !st->transport || len <= 0) return -1;
  if (!st->transport->send(View(reinterpret_cast<const uint8_t*>(data),
                                static_cast<size_t>(len)))) {
    return -1;
  }
  if (st->counters) {
    if (!st->handshakeDone) {
      ++st->counters->clientWriteFlights;
      st->counters->clientHandshakeBytesOut += static_cast<uint64_t>(len);
    }
    if (st->appDataWrite) {

      if (!st->appDataCounted) {
        st->counters->roundTripsToAppData = st->counters->serverFlights;
        st->appDataCounted = true;
      }
      if (!st->handshakeDone) st->counters->earlyAppDataBytes += static_cast<uint64_t>(len);
    }
    st->awaitingServer = true;
  }
  return len;
}

inline int transportBioRead(BIO* bio, char* data, int len) {
  auto* st = static_cast<BioState*>(BIO_get_data(bio));
  if (!st || !st->transport || len <= 0) return -1;
  BIO_clear_retry_flags(bio);
  const int n = st->transport->recv(reinterpret_cast<uint8_t*>(data),
                                    static_cast<size_t>(len));

  if (n == -2) {
    BIO_set_retry_read(bio);
    return -1;
  }
  if (n < 0) return -1;
  if (n == 0) {
    BIO_set_retry_read(bio);
    return -1;
  }
  if (st->counters) {
    if (st->awaitingServer) {
      ++st->counters->serverFlights;
      st->awaitingServer = false;
    }
    ++st->counters->clientReadFlights;
    if (!st->handshakeDone) {
      st->counters->clientHandshakeBytesIn += static_cast<uint64_t>(n);
    }
  }
  return n;
}

inline long transportBioCtrl(BIO*, int cmd, long, void*) {
  return cmd == BIO_CTRL_FLUSH ? 1 : 0;
}

inline BIO_METHOD* transportBioMethod() {
  static BIO_METHOD* m = [] {
    BIO_METHOD* method = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "fastconnect_transport");
    BIO_meth_set_write(method, transportBioWrite);
    BIO_meth_set_read(method, transportBioRead);
    BIO_meth_set_ctrl(method, transportBioCtrl);
    BIO_meth_set_create(method, [](BIO*) { return 1; });
    BIO_meth_set_destroy(method, [](BIO*) { return 1; });
    return method;
  }();
  return m;
}

inline BIO* makeTransportBio(BioState* state) {
  BIO* bio = BIO_new(transportBioMethod());
  if (bio) {
    BIO_set_data(bio, state);
    BIO_set_init(bio, 1);
  }
  return bio;
}

inline void messageCallback(int is_write, int, int content_type, const void* buf,
                            size_t len, SSL*, void* arg) {
  (void)is_write;
  auto* counters = static_cast<HandshakeCounters*>(arg);
  if (!counters || content_type != SSL3_RT_HANDSHAKE || len < 4) return;
  const uint8_t type = static_cast<const uint8_t*>(buf)[0];
  ++counters->handshakeMessages;
  if (type == SSL3_MT_CERTIFICATE) ++counters->certificateMessages;
}

}

}
}
