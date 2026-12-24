#pragma once
#include "curl_parity.h"
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <vector>

namespace croak {
namespace client {
namespace ext {

bool decompressBrotli(const Bytes& in, Bytes& out, std::string& error);
bool decompressZstd(const Bytes& in, Bytes& out, std::string& error);
bool decompressExt(const std::string& encoding, const Bytes& in, Bytes& out, std::string& error);

extern "C" {

int croak_ext_decompress_brotli(const uint8_t* in, size_t in_len, uint8_t** out, size_t* out_len);
int croak_ext_decompress_zstd(const uint8_t* in, size_t in_len, uint8_t** out, size_t* out_len);
void croak_ext_free(void* ptr);
}

enum class SocksVersion { V4 = 4, V5 = 5 };
struct SocksAuth {
  std::string username;
  std::string password;
};

bool socksConnect(croak::ByteTransport& t, SocksVersion version, const std::string& host,
                  uint16_t port, const SocksAuth& auth = {}, std::string* error = nullptr);

struct SessionEntry {
  Bytes session;
  std::string pin;
  uint64_t expiresAt = 0;
};

class SessionCache {
 public:
  explicit SessionCache(uint32_t ttlSec = 7200, size_t maxEntries = 256)
      : ttlSec_(ttlSec), maxEntries_(maxEntries) {}
  bool get(const std::string& key, SessionEntry& out, double nowSec = 0);
  void put(const std::string& key, const SessionEntry& entry, double nowSec = 0);
  bool remove(const std::string& key);
  void clear() { entries_.clear(); }
  size_t size() const { return entries_.size(); }
  static std::string key(const std::string& host, uint16_t port);
  static double nowEpoch();

 private:
  void prune(double nowSec);
  uint32_t ttlSec_;
  size_t maxEntries_;
  std::map<std::string, SessionEntry> entries_;
};

std::string spkiPinSha256(X509* cert);

bool loadCaPem(SSL_CTX* ctx, const std::string& caPem, std::string& error);
bool verifySpkiPin(X509* cert, const std::vector<std::string>& pins);

struct TlsExtOptions {
  std::string host;
  uint16_t port = 443;
  bool verify = true;
  std::string caPem;
  std::vector<std::string> spkiPins;
  std::string alpn = "http/1.1";
  SessionCache* sessionCache = nullptr;
};

struct TlsExtResult {
  bool resumed = false;
  std::string pin;
  std::string alpn;
  std::string error;
};

class TlsExtSession {
 public:
  ~TlsExtSession();
  TlsExtSession(const TlsExtSession&) = delete;
  TlsExtSession& operator=(const TlsExtSession&) = delete;
  bool write(const Bytes& data);
  int read(uint8_t* dst, size_t max);
  const TlsExtResult& result() const;

 private:
  friend class TlsExtClient;
  TlsExtSession();
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

class TlsExtClient {
 public:
  bool connect(croak::ByteTransport& transport, const TlsExtOptions& opts, TlsExtResult& out);
  std::unique_ptr<TlsExtSession> connectSession(croak::ByteTransport& transport,
                                                const TlsExtOptions& opts, TlsExtResult& out);
};

struct RetryPolicy {
  size_t maxAttempts = 3;
  uint32_t baseBackoffMs = 100;
  uint32_t maxBackoffMs = 5000;
  bool honorRetryAfter = true;
  std::function<void(uint32_t)> onBackoff;
};

bool isTransientStatus(uint16_t status);
bool parseRetryAfter(const std::string& value, uint32_t& delayMs, double nowSec = 0);
bool shouldRetry(uint16_t status, const Headers& headers, size_t attempt,
                 const RetryPolicy& policy, uint32_t& delayMs, double nowSec = 0);

ClientResponse performWithRetries(const std::function<ClientResponse(size_t)>& attemptFn,
                                  const RetryPolicy& policy, double nowSec = 0);

struct AltSvcEntry {
  std::string protocol;
  std::string host;
  uint16_t port = 0;
  uint32_t maxAge = 86400;
  bool persist = false;
};

bool parseAltSvc(const std::string& header, std::vector<AltSvcEntry>& out);
std::string altSvcAuthority(const AltSvcEntry& entry, const std::string& defaultHost,
                            uint16_t defaultPort);
const AltSvcEntry* selectAltSvc(const std::vector<AltSvcEntry>& entries,
                                const std::vector<std::string>& preference);

std::string digestSha256Auth(const std::string& username, const std::string& password,
                             const std::string& challenge, const std::string& method,
                             const std::string& uri, const Bytes& body = {},
                             const std::string& cnonceOverride = {});

struct NtlmChallenge {
  std::string targetName;
  std::string targetInfo;
  uint32_t flags = 0;
  Bytes serverChallenge;
};

Bytes ntlmType1(const std::string& domain = {}, const std::string& workstation = {},
                uint32_t flags = 0);
bool parseNtlmType2(const Bytes& msg, NtlmChallenge& out, std::string* error = nullptr);
Bytes ntlmType3(const std::string& username, const std::string& password,
                const std::string& domain, const std::string& workstation,
                const NtlmChallenge& challenge,
                const Bytes& clientChallenge = Bytes(8, 'A'));
std::string ntlmAuthHeader(const Bytes& type3);

}
}
}
