#pragma once

#include "croak/buffer.h"
#include <openssl/ssl.h>
#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace croak {
namespace relay {
namespace h3driver {
namespace test {

struct H3OriginRequest {
  uint64_t streamId = 0;
  std::string method;
  std::string path;
  std::string authority;
  Bytes body;
};

class LocalH3Origin {
 public:
  LocalH3Origin() = default;
  ~LocalH3Origin();
  LocalH3Origin(const LocalH3Origin&) = delete;
  LocalH3Origin& operator=(const LocalH3Origin&) = delete;

  bool start(std::string& error);
  void stop();
  uint16_t port() const { return port_.load(); }
  const std::string& caPem() const { return caPem_; }
  std::vector<H3OriginRequest> requests() const;
  uint64_t aborts() const { return aborts_.load(); }

 private:
  void run();
  bool createCertChain(std::string& error);

  std::atomic<bool> stop_{false};
  std::atomic<bool> started_{false};
  std::atomic<uint16_t> port_{0};
  std::atomic<uint64_t> aborts_{0};
  std::atomic<bool> closeCounted_{false};
  std::string caPem_;
  SSL_CTX* ctx_ = nullptr;
  mutable std::mutex mu_;
  std::vector<H3OriginRequest> requests_;
  std::thread thread_;
};

}
}
}
}
