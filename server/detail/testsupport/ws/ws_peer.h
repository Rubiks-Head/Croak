#pragma once

#include "detail/net/common.h"
#include "detail/ws/ws.h"
#include <memory>
#include <string>

namespace croak {
namespace relay {
namespace testsupport {

class WsPeer {
 public:
  WsPeer();
  ~WsPeer();
  bool connect(const std::string& url, std::string& error);
  bool send(uint8_t opcode, View payload);
  bool recv(WsMessage& out);
  void close();
  bool connected() const { return framing_ != nullptr; }

 private:
  std::unique_ptr<SocketTransport> sock_;
  std::unique_ptr<WsFraming> framing_;
};

}
}
}
