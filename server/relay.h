#pragma once

#include "detail/egress.h"
#include "detail/net/common.h"
#include <atomic>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace croak {
namespace relay {

class RelayConnection;

struct RelayOptions {
  uint16_t port = 0;
  std::string host = "127.0.0.1";
  std::string path = "/gtp";
  std::shared_ptr<SharedTls> tls;
  H3Driver h3Driver;
  bool allowH2c = false;
  bool allowRawPrivateTargets = false;
};

struct RelayStats {
  EgressStats egress;
  size_t connections = 0;
  size_t activeConnections = 0;
  size_t httpStreams = 0;
  size_t wsStreams = 0;
  size_t credits = 0;
};

class CroakRelay {
 public:
  explicit CroakRelay(const RelayOptions& opts = {});
  ~CroakRelay();
  CroakRelay(const CroakRelay&) = delete;
  CroakRelay& operator=(const CroakRelay&) = delete;

  bool start(std::string& error);
  void stop();
  uint16_t port() const { return port_; }
  std::string endpoint() const;
  RelayStats stats() const;

 private:
  struct IngressThread {
    std::thread thread;
    std::atomic<bool> done{false};
  };
  friend class RelayConnection;
  void acceptLoop();
  void dropConnection(RelayConnection* conn);

  RelayOptions opts_;
  std::shared_ptr<SharedTls> tls_;
  std::unique_ptr<EgressPool> egress_;
  SocketTransport listener_;
  std::thread acceptThread_;
  std::atomic<bool> stopping_{false};
  std::mutex mu_;
  std::vector<std::shared_ptr<RelayConnection>> conns_;
  std::vector<std::shared_ptr<IngressThread>> ingressThreads_;
  uint16_t port_ = 0;
  std::atomic<size_t> totalConns_{0}, activeConns_{0}, httpStreams_{0}, wsStreams_{0}, credits_{0};
};

}
}
