#pragma once

#include "detail/net/common.h"
#include <atomic>
#include <memory>
#include <string>
#include <thread>
#include <openssl/ssl.h>

namespace croak {
namespace relay {
namespace testsupport {

struct UpstreamStats {
  std::atomic<size_t> tcpConnections{0};
  std::atomic<size_t> http1Requests{0};
  std::atomic<size_t> http2Requests{0};
  std::atomic<size_t> wsConnections{0};
  std::atomic<size_t> aborts{0};
  std::atomic<size_t> h2Resets{0};
};

struct TestResponse {
  uint16_t status = 200;
  croak::Headers headers;
  Bytes body;
};

struct TestHandler {
  UpstreamStats& stats;
  bool useH2 = false;
  std::string via = "h1";
};

bool peerClosed(intptr_t fd, int waitMs);

class UpstreamTestServer {
 public:
  UpstreamTestServer(bool tls, bool preferH2, const UpstreamTestServer* shareCertWith = nullptr);
  ~UpstreamTestServer();
  UpstreamTestServer(const UpstreamTestServer&) = delete;
  UpstreamTestServer& operator=(const UpstreamTestServer&) = delete;

  bool start(std::string& error);
  void stop();
  uint16_t port() const { return port_; }
  std::string baseUrl() const;
  std::string wsBaseUrl() const;
  const std::string& caCertPem() const { return caPem_; }
  const UpstreamStats& stats() const { return stats_; }
  bool preferH2() const { return preferH2_; }

 private:
  void acceptLoop();
  void serveOne(intptr_t fd);

  bool tls_;
  bool preferH2_;
  const UpstreamTestServer* shareCertWith_;
  SocketTransport listener_;
  SSL_CTX* ctx_ = nullptr;
  EVP_PKEY* key_ = nullptr;
  X509* cert_ = nullptr;
  std::string caPem_;
  uint16_t port_ = 0;
  std::atomic<bool> stopping_{false};
  UpstreamStats stats_;
  std::thread acceptThread_;
};

}
}
}
