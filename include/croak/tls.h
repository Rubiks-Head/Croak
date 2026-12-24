#pragma once
#include "croak/buffer.h"
#include <openssl/base.h>
#include <memory>
#include <string>
#include <vector>

namespace croak {

class ByteTransport {
 public:
  virtual ~ByteTransport() = default;
  virtual bool send(View data) = 0;

  virtual int recv(uint8_t* dst, size_t max) = 0;
};

struct QuicKeySet {
  Bytes readKey, readIv, readHp, writeKey, writeIv, writeHp;
};

struct TlsOptions {
  std::string host;
  std::string alpn = "h2,http/1.1";
  bool verify = true;
  std::string caPem;
};

class TlsSession {
 public:
  virtual ~TlsSession() = default;
  virtual bool handshake(const TlsOptions& opts) = 0;
  virtual bool write(View data) = 0;
  virtual int read(uint8_t* dst, size_t max) = 0;
  virtual std::string alpn() const = 0;
  virtual std::string lastError() const = 0;

  virtual bool enableQuic(const std::vector<uint8_t>& transportParams) = 0;
  virtual bool quicKeys(uint8_t level, QuicKeySet& out) const = 0;
};

std::unique_ptr<TlsSession> makeBoringSslSession(ByteTransport& transport);

void loadSystemRootCerts(SSL_CTX* ctx);

}
