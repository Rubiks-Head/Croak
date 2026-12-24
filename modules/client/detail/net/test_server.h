#pragma once
#include "curl_parity.h"
#include <atomic>
#include <functional>
#include <memory>
#include <thread>
#include <vector>

namespace croak {
namespace client {
namespace test {

class Conn : public croak::ByteTransport {
 public:
  Conn() = default;
  ~Conn() override;
  Conn(const Conn&) = delete;
  Conn& operator=(const Conn&) = delete;
  bool openSocket(intptr_t fd);
  bool openTls(intptr_t fd, void* sslCtx);
  bool send(croak::View data) override;
  int recv(uint8_t* dst, size_t max) override;

  bool readHead(std::string& head, std::string& leftover);
  bool readExact(size_t n, Bytes& out);
  std::string requestLine() const;
  std::string header(const std::string& name) const;
  std::string bodyText() const { return std::string(body_.begin(), body_.end()); }
  const Bytes& body() const { return body_; }
  const std::string& rawHead() const { return head_; }
  void setResponseTimeoutMs(uint32_t ms);
  intptr_t rawFd() const { return fd_; }

 private:
  intptr_t fd_ = -1;
  void* ssl_ = nullptr;
  std::string head_;
  std::string leftover_;
  Bytes body_;
};

class LoopbackServer {
 public:
  using Handler = std::function<void(Conn& conn)>;
  explicit LoopbackServer(Handler handler);
  ~LoopbackServer();
  LoopbackServer(const LoopbackServer&) = delete;
  LoopbackServer& operator=(const LoopbackServer&) = delete;
  bool start();
  void stop();
  uint16_t port() const { return port_; }
  std::string url(const std::string& path = "/") const;
  std::atomic<bool> shutdown{false};

 private:
  void acceptLoop();
  Handler handler_;
  intptr_t fd_ = -1;
  uint16_t port_ = 0;
  std::thread acceptThread_;
  std::vector<std::thread> workers_;
};

void* makeTlsServerContext();
void freeTlsServerContext(void* ctx);

void runConnectProxy(Conn& conn, const std::string& head,
                     const std::string& expectedProxyAuth, std::atomic<bool>& stopFlag);

}
}
}
