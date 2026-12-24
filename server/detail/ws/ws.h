#pragma once

#include "detail/net/common.h"
#include <atomic>
#include <map>
#include <mutex>
#include <string>

namespace croak {
namespace relay {

constexpr size_t kWsMaxFrame = 32u << 20;

struct WsMessage {
  uint8_t opcode = 0;
  Bytes payload;
};

const char* wsAcceptGuid();
std::string wsAcceptKey(const std::string& clientKey);

struct WsHandshakeInfo {
  std::string path;
  std::string key;
  std::map<std::string, std::string> headers;
};

bool wsAcceptHandshake(SocketTransport& sock, const std::string& expectedPath,
                       WsHandshakeInfo& info, std::string& error);

class WsFraming {
 public:
  WsFraming(croak::ByteTransport& transport, bool maskOut);

  bool writeFrame(uint8_t opcode, View payload);

  bool readFrame(WsMessage& out);
  void close();
  bool closed() const { return closed_; }

 private:
  bool ensure(size_t need);

  croak::ByteTransport& transport_;
  bool maskOut_;
  std::mutex writeMu_;
  Bytes buf_;
  Bytes fragment_;
  uint8_t fragmentOpcode_ = 0;
  std::atomic<bool> closed_{false};
};

}
}
