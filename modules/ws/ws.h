#pragma once

#include "croak/buffer.h"
#include "croak/tls.h"
#include <openssl/ssl.h>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>
#include <zlib.h>

namespace croak {
namespace ws {

constexpr const char* kAcceptGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
constexpr size_t kMaxControlPayload = 125;
constexpr size_t kMaxHandshake = 65536;
constexpr size_t kDefaultMaxMessage = 4u << 20;

enum class Opcode : uint8_t {
  Continuation = 0x0,
  Text = 0x1,
  Binary = 0x2,
  Close = 0x8,
  Ping = 0x9,
  Pong = 0xa,
};

enum class Error {
  None = 0,
  Io,
  Protocol,
  TooLarge,
  BadUtf8,
  BadCloseCode,
  Handshake,
};

const char* errorText(Error e);

struct Message {
  uint8_t opcode = 0;
  Bytes payload;
  uint16_t closeCode = 0;
  std::string closeReason;
};

struct Config {
  size_t maxMessageBytes = kDefaultMaxMessage;
  bool permessageDeflate = true;
  bool autoPong = true;
};

struct DeflateConfig {
  int clientBits = 15;
  int serverBits = 15;
  bool clientNoContext = true;
  bool serverNoContext = true;
};

struct HandshakeOptions {
  std::string key;
  std::string host;
  std::string origin;
  std::vector<std::string> protocols;
  bool permessageDeflate = true;
  std::map<std::string, std::string> extraHeaders;
};

struct HandshakeRequest {
  std::string method;
  std::string target;
  std::string host;
  std::map<std::string, std::string> headers;
  std::vector<std::string> protocols;
  std::vector<std::string> extensions;
};

struct HandshakeResponse {
  uint16_t status = 101;
  std::string accept;
  std::string protocol;
  std::string extension;
  std::map<std::string, std::string> headers;
};

std::string base64Encode(View data);
bool base64Decode(const std::string& in, Bytes& out);
std::string acceptKey(const std::string& clientKey);
std::string makeClientKey();
bool validUtf8(View data);
bool validCloseCode(uint16_t code);
bool lowerContains(const std::string& haystack, const std::string& needle);
std::vector<std::string> splitList(const std::string& value);
inline std::string joinStrings(const std::vector<std::string>& list, const char* sep) {
  std::string out;
  for (size_t i = 0; i < list.size(); ++i) {
    if (i) out += sep;
    out += list[i];
  }
  return out;
}

std::string buildClientHandshake(const std::string& host, const std::string& path,
                                 const HandshakeOptions& opts);
bool parseClientHandshake(View head, HandshakeRequest& out, std::string& err);
std::string buildServerHandshake(const HandshakeRequest& req, const HandshakeOptions& opts,
                                 HandshakeResponse& resp, std::string& err);
bool parseServerHandshake(View head, const std::string& expectedKey,
                          HandshakeResponse& out, std::string& err);
bool parseDeflateResponse(const std::string& value, DeflateConfig& cfg, std::string& err);

class TlsSessionTransport final : public ByteTransport {
 public:
  explicit TlsSessionTransport(TlsSession& session) : session_(session) {}
  bool send(View data) override { return session_.write(data); }
  int recv(uint8_t* dst, size_t max) override { return session_.read(dst, max); }

 private:
  TlsSession& session_;
};

class SslTransport final : public ByteTransport {
 public:
  explicit SslTransport(SSL* ssl) : ssl_(ssl) {}
  bool send(View data) override;
  int recv(uint8_t* dst, size_t max) override;

 private:
  SSL* ssl_;
};

class Endpoint {
 public:
  Endpoint(ByteTransport& transport, bool isClient, Config cfg = {});
  virtual ~Endpoint();

  Endpoint(const Endpoint&) = delete;
  Endpoint& operator=(const Endpoint&) = delete;

  bool sendText(View data);
  bool sendBinary(View data);
  bool sendFragmented(uint8_t opcode, View data, size_t chunk);
  bool sendFrame(uint8_t opcode, View payload);
  bool ping(View payload = {});
  bool pong(View payload = {});
  bool close(uint16_t code = 1000, const std::string& reason = "");

  bool read(Message& out, std::string& err);
  bool closed() const { return closed_; }
  Error lastError() const { return lastError_; }
  const std::string& protocol() const { return protocol_; }
  const std::string& negotiatedExtension() const { return extension_; }
  bool deflateEnabled() const { return deflate_; }

 protected:
  Error lastError_ = Error::None;
  bool ensure(size_t need);
  bool readHead(Bytes& head, std::string& err);
  void sendHttp(const std::string& text);
  void configure(const std::string& protocol, const std::string& extension,
                 const DeflateConfig& deflate);
  bool sendCloseFrame(uint16_t code, const std::string& reason);
  bool writeFrame(uint8_t opcode, View payload, bool rsv1, bool fin = true);
  bool writeRawFrame(uint8_t opcode, View payload, bool rsv1, bool fin);

 private:
  bool parseHeader(View payload);
  bool handleData(uint8_t opcode, bool fin, bool rsv1, View payload, Message& out);
  bool compress(View data, Bytes& out);
  bool decompress(View data, Bytes& out);
  bool initZlibStream(bool compressing, int bits);
  void deflateStop(bool compressing);

  ByteTransport& transport_;
  bool isClient_;
  Config cfg_;
  Bytes rx_;
  size_t headConsumed_ = 0;
  std::mutex writeMu_;
  bool closed_ = false;
  bool closeSent_ = false;
  bool closeReceived_ = false;
  std::string protocol_;
  std::string extension_;
  bool deflate_ = false;
  DeflateConfig deflateCfg_;

  uint8_t fragmentOpcode_ = 0;
  bool fragmentRsv1_ = false;
  Bytes fragment_;

  z_stream deflateStrm_{};
  z_stream inflateStrm_{};
  bool deflateReady_ = false;
  bool inflateReady_ = false;
};

class WsClient : public Endpoint {
 public:
  WsClient(ByteTransport& transport, const Config& cfg = {})
      : Endpoint(transport, true, cfg) {}
  bool handshake(const std::string& host, const std::string& path,
                 const HandshakeOptions& opts, std::string& err);
};

class WsServer : public Endpoint {
 public:
  WsServer(ByteTransport& transport, const Config& cfg = {})
      : Endpoint(transport, false, cfg) {}

  bool handshake(const std::string& expectedPath,
                 const HandshakeOptions& opts, std::string& err);
};

}
}
