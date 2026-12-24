#include "detail/tunnel/tunnel.h"

#include "detail/net/common.h"
#include <thread>
#ifdef _WIN32
#include <winsock2.h>
#endif

namespace croak {
namespace relay {

void serveWsTunnel(RelayWsStream& s, const SharedTls& tls,
                   const std::function<bool(uint8_t, uint32_t, View)>& sendGt,
                   const std::function<void(uint32_t)>& erase) {
  Json desc;
  std::string jerr;
  if (!jsonParse(View(reinterpret_cast<const uint8_t*>(s.desc.data()), s.desc.size()), desc, jerr)) {
    sendGt(uint8_t(Op::Error), s.id, jsonSerialize(errorJson("CGT: invalid WSOpen JSON")));
    erase(s.id);
    return;
  }
  WsClientOptions opts;
  const std::string url = desc.find("url") ? desc.find("url")->text() : "";
  if (const Json* ps = desc.find("protocols")) {
    for (const auto& p : ps->arr) opts.protocols.push_back(p.text());
  }
  opts.headers = headersFromJson(desc.find("headers"));
  WsClient client(tls);
  std::string err;
  if (!client.connect(url, opts, err)) {
    sendGt(uint8_t(Op::Error), s.id, jsonSerialize(errorJson(err)));
    erase(s.id);
    return;
  }
  Json opened = Json::makeObject();
  opened.set("protocol", Json::string(client.protocol()));
  opened.set("extensions", Json::string(client.extensions()));
  sendGt(uint8_t(Op::WsOpened), s.id, jsonSerialize(opened));

  std::thread reader([&] {
    WsMessage m;
    while (client.read(m)) {
      sendGt(m.opcode == 0x1 ? uint8_t(Op::DataText) : uint8_t(Op::Data), s.id, View(m.payload));
    }
    { std::lock_guard<std::mutex> lk(s.mu); s.readerDone = true; }
    s.cv.notify_all();
  });
  for (;;) {
    WsMessage m;
    bool stop = false;
    {
      std::unique_lock<std::mutex> lk(s.mu);
      s.cv.wait(lk, [&] { return !s.outbound.empty() || s.closeSent || s.aborted || s.readerDone; });
      if (!s.outbound.empty()) { m = std::move(s.outbound.front()); s.outbound.pop_front(); }
      else stop = true;
    }
    if (stop) break;
    if (!client.write(m.opcode, View(m.payload))) break;
  }
  bool initiated = false;
  uint16_t code = 1000;
  std::string reason;
  {
    std::lock_guard<std::mutex> lk(s.mu);
    initiated = s.closeSent && !s.aborted;
    code = s.closeCode;
    reason = s.closeReason;
  }
  if (initiated) client.sendClose(code, reason);
  client.abort();
  reader.join();
  client.close();
  if (!initiated) {
    Json close = Json::makeObject();
    close.set("code", Json::numberVal(1006));
    close.set("reason", Json::string("upstream closed"));
    sendGt(uint8_t(Op::WsClose), s.id, jsonSerialize(close));
  }
  erase(s.id);
}

}
}
