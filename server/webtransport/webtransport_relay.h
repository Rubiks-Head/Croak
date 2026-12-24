#pragma once

#include "detail/egress.h"
#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace croak {
namespace webtransport {

struct WebTransportOptions {
  uint16_t port = 4433;
  std::string host = "127.0.0.1";
  std::string path = "/gtp";
  std::string certPemPath;
  bool verifyEgress = true;
  std::shared_ptr<relay::SharedTls> tls;
};

struct WebTransportStats {
  relay::EgressStats egress;
  size_t connections = 0;
  size_t activeConnections = 0;
  size_t sessions = 0;
  size_t httpStreams = 0;
  size_t wsStreams = 0;
  size_t controlFrames = 0;
  size_t datagrams = 0;
  bool settingsSent = false;
  bool extendedConnectOk = false;
  std::string lastError;
};

namespace detail {
class UdpListener;
}
class QuicConnection;

class WebTransportRelay {
 public:
  explicit WebTransportRelay(const WebTransportOptions& opts = {});
  ~WebTransportRelay();
  WebTransportRelay(const WebTransportRelay&) = delete;
  WebTransportRelay& operator=(const WebTransportRelay&) = delete;

  bool start(std::string& error);
  void stop();
  uint16_t port() const { return port_; }
  std::string endpoint() const;
  WebTransportStats stats() const;

 private:
  friend class QuicConnection;
  void dispatchLoop();
  void onExtendedConnect();
  void onSettingsSent();
  void setError(const std::string& error);

  WebTransportOptions opts_;
  std::shared_ptr<relay::SharedTls> tls_;
  std::unique_ptr<relay::EgressPool> egress_;
  std::unique_ptr<detail::UdpListener> udp_;
  SSL_CTX* serverCtx_ = nullptr;
  std::thread dispatchThread_;
  std::atomic<bool> stopping_{false};
  mutable std::mutex mu_;
  std::vector<std::shared_ptr<QuicConnection>> conns_;
  uint16_t port_ = 0;
  std::atomic<size_t> totalConns_{0}, activeConns_{0}, sessions_{0}, httpStreams_{0},
      wsStreams_{0}, controlFrames_{0}, datagrams_{0};
  std::atomic<bool> settingsSent_{false}, extendedConnectOk_{false};
  std::string lastError_;
};

}
}
