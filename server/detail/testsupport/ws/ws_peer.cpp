#include "detail/testsupport/ws/ws_peer.h"

#include <cctype>
#include <cstring>

namespace croak {
namespace relay {
namespace testsupport {

WsPeer::WsPeer() = default;
WsPeer::~WsPeer() { close(); }

void WsPeer::close() {
  framing_.reset();
  if (sock_) sock_->close();
}

bool WsPeer::connect(const std::string& url, std::string& error) {
  UrlSpec u;
  if (!parseTargetUrl(url, u) || u.scheme != "ws") {
    error = "WsPeer: expected ws:// URL";
    return false;
  }
  sock_ = std::make_unique<SocketTransport>();
  if (!sock_->connect(u.host, u.port, 5000, error)) return false;
  sock_->setTimeouts(5000);
  uint8_t rawKey[16];
  if (!randomBytes(rawKey, sizeof(rawKey))) { error = "WsPeer: RAND failed"; return false; }
  const std::string key = base64(rawKey, sizeof(rawKey));
  const std::string target = u.path + (u.query.empty() ? "" : "?" + u.query);
  const std::string req = "GET " + target + " HTTP/1.1\r\n"
                          "Host: " + u.authority + "\r\n"
                          "Upgrade: websocket\r\n"
                          "Connection: Upgrade\r\n"
                          "Sec-WebSocket-Key: " + key + "\r\n"
                          "Sec-WebSocket-Version: 13\r\n\r\n";
  if (!sock_->send(View(reinterpret_cast<const uint8_t*>(req.data()), req.size()))) {
    error = "WsPeer: handshake send failed";
    return false;
  }
  Bytes head;
  uint8_t b = 0;
  size_t end = SIZE_MAX;
  while (head.size() < 65536) {
    if (sock_->recv(&b, 1) != 1) { error = "WsPeer: handshake read failed"; return false; }
    head.push_back(b);
    if (head.size() >= 4 && head[head.size() - 4] == '\r' &&
        head[head.size() - 3] == '\n' && head[head.size() - 2] == '\r' && b == '\n') {
      end = head.size(); break;
    }
  }
  if (end == SIZE_MAX) { error = "WsPeer: handshake too large"; return false; }
  const std::string text(reinterpret_cast<const char*>(head.data()), end);
  if (text.compare(0, 12, "HTTP/1.1 101") != 0 ||
      text.find("Sec-WebSocket-Accept: " + wsAcceptKey(key)) == std::string::npos) {
    error = "WsPeer: 101 handshake invalid";
    return false;
  }
  framing_ = std::make_unique<WsFraming>(*sock_, true);
  return true;
}

bool WsPeer::send(uint8_t opcode, View payload) {
  return framing_ && framing_->writeFrame(opcode, payload);
}

bool WsPeer::recv(WsMessage& out) {
  return framing_ && framing_->readFrame(out);
}

}
}
}
