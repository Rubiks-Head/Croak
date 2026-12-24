#include "croak/engine.h"

namespace croak {

CroakEngine::CroakEngine(ByteTransport& transport) {
  tls_ = makeBoringSslSession(transport);
}
CroakEngine::~CroakEngine() = default;

bool CroakEngine::connectTls(const TlsOptions& opts, std::string& error) {
  if (!tls_->handshake(opts)) {
    error = tls_->lastError();
    return false;
  }
  return true;
}

bool CroakEngine::enableQuic(const Bytes& transportParams, std::string& error) {
  if (!tls_->enableQuic(transportParams)) {
    error = tls_->lastError();
    return false;
  }
  return true;
}

std::string CroakEngine::alpn() const { return tls_->alpn(); }

EngineResult CroakEngine::request(const HttpRequest& req) {
  EngineResult result;
  const Bytes wire = serializeRequest(req);
  if (!tls_->write(View(wire))) {
    result.error = tls_->lastError();
    return result;
  }
  HttpResponseParser parser;
  HttpResponse resp;
  uint8_t buf[16384];
  for (;;) {
    const int n = tls_->read(buf, sizeof(buf));
    if (n <= 0) {
      if (parser.done() || (n == 0 && parser.finish() == HttpStatus::Ok)) break;
      result.error = n == 0 ? "croak: unexpected EOF" : tls_->lastError();
      return result;
    }
    const HttpStatus s = parser.feed(View(buf, static_cast<size_t>(n)), resp);
    if (s == HttpStatus::Error) { result.error = "croak: invalid HTTP/1.1 response"; return result; }
    if (s == HttpStatus::Ok) break;
  }
  result.status = resp.status;
  result.headers = std::move(resp.headers);
  result.body = std::move(resp.body);
  return result;
}

bool CroakEngine::quicKeys(uint8_t level, Bytes& readKey, Bytes& readIv, Bytes& readHp,
                           Bytes& writeKey, Bytes& writeIv, Bytes& writeHp) const {
  QuicKeySet k;
  if (!tls_->quicKeys(level, k)) return false;
  readKey = std::move(k.readKey); readIv = std::move(k.readIv); readHp = std::move(k.readHp);
  writeKey = std::move(k.writeKey); writeIv = std::move(k.writeIv); writeHp = std::move(k.writeHp);
  return true;
}

}
