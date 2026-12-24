#pragma once

#include "detail/ws/ws_client.h"
#include "detail/net/common.h"
#include <condition_variable>
#include <deque>
#include <functional>
#include <mutex>
#include <string>

namespace croak {
namespace relay {

struct RelayWsStream {
  RelayWsStream(uint32_t i, std::string d) : id(i), desc(std::move(d)) {}
  uint32_t id;
  std::string desc;
  std::mutex mu;
  std::condition_variable cv;
  std::deque<WsMessage> outbound;
  bool closeSent = false;
  bool aborted = false;
  uint16_t closeCode = 1000;
  std::string closeReason;
  bool readerDone = false;
};

void serveWsTunnel(RelayWsStream& s, const SharedTls& tls,
                   const std::function<bool(uint8_t, uint32_t, View)>& sendGt,
                   const std::function<void(uint32_t)>& erase);

}
}
