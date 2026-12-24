#pragma once

#include "croak/buffer.h"
#include "croak/http.h"
#include "croak/tls.h"
#include <openssl/ssl.h>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace croak {

inline bool isOws(uint8_t c) { return c == ' ' || c == '\t'; }

inline bool isTokenChar(uint8_t c) {
  if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))
    return true;
  switch (c) {
    case '!': case '#': case '$': case '%': case '&': case '\'': case '*':
    case '+': case '-': case '.': case '^': case '_': case '`': case '|':
    case '~': return true;
    default: return false;
  }
}

inline bool isValidHeaderName(View name) {
  if (name.empty() || !name.data) return false;
  for (size_t i = 0; i < name.size; ++i)
    if (!isTokenChar(name.data[i])) return false;
  return true;
}

inline bool isValidHeaderValue(View value) {
  if (value.size && !value.data) return false;
  size_t a = 0, z = value.size;
  while (a < z && isOws(value.data[a])) ++a;
  while (z > a && isOws(value.data[z - 1])) --z;
  for (size_t i = a; i < z; ++i) {
    const uint8_t c = value.data[i];
    if (c != '\t' && (c < 0x20 || c > 0x7e)) return false;
  }
  return true;
}

inline View viewOf(const std::string& s) {
  return View(reinterpret_cast<const uint8_t*>(s.data()), s.size());
}

inline std::string trimOws(const std::string& s) {
  size_t a = 0, z = s.size();
  while (a < z && isOws(static_cast<uint8_t>(s[a]))) ++a;
  while (z > a && isOws(static_cast<uint8_t>(s[z - 1]))) --z;
  return s.substr(a, z - a);
}

inline bool sanitizeHeaders(const Headers& in, Headers& out) {
  out.clear();
  out.reserve(in.size());
  for (const auto& [name, value] : in) {
    if (!isValidHeaderName(viewOf(name)) || !isValidHeaderValue(viewOf(value))) {
      out.clear();
      return false;
    }
    out.emplace_back(trimOws(name), trimOws(value));
  }
  return true;
}

inline int hexValue(uint8_t c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

inline bool isSafeUriBytes(View v) {
  if (v.size && !v.data) return false;
  for (size_t i = 0; i < v.size; ++i) {
    const uint8_t c = v.data[i];
    if (c <= 0x20 || c >= 0x7f || c == '\\') return false;
    if (c == '%' && i + 2 < v.size) {
      const int hi = hexValue(v.data[i + 1]), lo = hexValue(v.data[i + 2]);
      if (hi >= 0 && lo >= 0) {
        const uint8_t dec = static_cast<uint8_t>((hi << 4) | lo);
        if (dec < 0x20 || dec == 0x7f) return false;
      }
    }
  }
  return true;
}

inline bool isValidRequestTarget(View v) { return !v.empty() && isSafeUriBytes(v); }
inline bool isSafeUrl(View v) { return isValidRequestTarget(v); }
inline bool isValidAuthority(View v) {
  if (v.empty() || !isSafeUriBytes(v)) return false;
  for (size_t i = 0; i < v.size; ++i) {
    const uint8_t c = v.data[i];
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' ||
                    c == ':' || c == '[' || c == ']' || c == '%';
    if (!ok) return false;
  }
  return true;
}

}

namespace croak {
namespace relay {

BIO_METHOD* transportBioMethod();
Bytes alpnWire(const std::string& list);

constexpr uint32_t kInitialWindow = 4 * 65536;
constexpr uint32_t kCreditStep = 65536;
constexpr size_t kMaxChunk = 65536;

enum class Op : uint8_t {
  HttpOpen = 0x01,
  HttpHead = 0x02,
  Data = 0x03,
  End = 0x04,
  WsOpen = 0x05,
  WsOpened = 0x06,
  WsClose = 0x07,
  Abort = 0x08,
  Error = 0x09,
  Credit = 0x0a,
  DataText = 0x0b,
  RawOpen = 0x0c,
  RawOpened = 0x0d,
};

struct GtFrame {
  uint8_t op = 0;
  uint32_t id = 0;
  Bytes payload;
};

bool encodeGtFrame(uint8_t op, uint32_t id, View payload, Bytes& out);
bool decodeGtFrame(View in, GtFrame& out);
Bytes encodeCredit(uint32_t bytes);
uint32_t decodeCredit(View payload);

struct Json {
  enum class Type { Null, Bool, Num, Str, Arr, Obj };
  Type type = Type::Null;
  bool boolean = false;
  double number = 0;
  std::string str;
  std::vector<Json> arr;
  std::vector<std::pair<std::string, Json>> obj;

  static Json makeObject();
  static Json makeArray();
  static Json string(std::string s);
  static Json numberVal(double n);
  static Json boolVal(bool b);
  void set(const std::string& key, Json value);
  const Json* find(const std::string& key) const;
  std::string text(const std::string& def = "") const;
  int integer(int def = 0) const;
};

bool jsonParse(View in, Json& out, std::string& err);
Bytes jsonSerialize(const Json& value);
std::string jsonStringify(const Json& value);
Json headersJson(const croak::Headers& headers);

bool headersFromJson(const Json* node, croak::Headers& out);
croak::Headers headersFromJson(const Json* node);
Json errorJson(const std::string& message);

struct UrlSpec {
  std::string scheme;
  std::string host;
  uint16_t port = 80;
  std::string path = "/";
  std::string query;
  std::string authority;
};
bool parseTargetUrl(const std::string& url, UrlSpec& out);
bool isHopHeader(const std::string& name);
bool isHopResponseHeader(const std::string& name);
std::string statusText(uint16_t status);
std::string base64(const uint8_t* data, size_t len);
bool randomBytes(uint8_t* dst, size_t len);
inline View strView(const char* s) {
  return View(reinterpret_cast<const uint8_t*>(s), std::strlen(s));
}

class SocketTransport final : public croak::ByteTransport {
 public:
  SocketTransport();
  ~SocketTransport() override;
  SocketTransport(const SocketTransport&) = delete;
  SocketTransport& operator=(const SocketTransport&) = delete;

  bool connect(const std::string& host, uint16_t port, uint32_t timeoutMs, std::string& error);
  bool listen(const std::string& host, uint16_t port, uint16_t& boundPort, std::string& error);

  intptr_t acceptOne(uint32_t waitMs);
  void adopt(intptr_t fd);
  void setTimeouts(uint32_t ms);
  void shutdown();
  void close();
  bool valid() const { return fd_.load(std::memory_order_acquire) != -1; }
  intptr_t fd() const { return fd_.load(std::memory_order_acquire); }
  bool send(View data) override;
  int recv(uint8_t* dst, size_t max) override;

 private:
  struct FdGuard {
    SocketTransport& owner;
    intptr_t fd;
    explicit FdGuard(SocketTransport& o);
    ~FdGuard();
  };
  intptr_t beginOp();
  void endOp();

  mutable std::mutex fdMu_;
  std::condition_variable fdCv_;
  std::atomic<intptr_t> fd_{-1};
  size_t activeOps_ = 0;
};

struct TlsConfig {
  bool verify = true;
  std::string caPem;
  std::string alpn = "h2,http/1.1";
  uint32_t timeoutMs = 10000;
  std::string proxyUrl;
};

class SharedTls {
 public:
  explicit SharedTls(const TlsConfig& cfg);
  ~SharedTls();
  SharedTls(const SharedTls&) = delete;
  SharedTls& operator=(const SharedTls&) = delete;

  const TlsConfig& config() const { return cfg_; }
  croak::TlsOptions optionsFor(const std::string& host, const std::string& alpn) const;

  SSL* newClientSsl(const std::string& host, croak::ByteTransport& transport) const;

 private:
  TlsConfig cfg_;
  SSL_CTX* ctx_ = nullptr;
};

class ByteQueue {
 public:
  void push(const uint8_t* data, size_t len);
  void close();
  size_t read(uint8_t* dst, size_t max);
  bool empty() const;

 private:
  mutable std::mutex mu_;
  std::condition_variable cv_;
  std::deque<uint8_t> buf_;
  bool closed_ = false;
};

}
}
