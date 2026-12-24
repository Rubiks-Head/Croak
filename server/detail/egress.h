#pragma once

#include "detail/net/common.h"
#include <atomic>
#include <condition_variable>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

namespace croak {
namespace h3 {
class H3StreamIO;
}
namespace relay {

struct UpstreamHead {
  uint16_t status = 0;
  std::string statusText;
  croak::Headers headers;
};

using BodySink = std::function<bool(const UpstreamHead& head, View chunk, bool final)>;

struct UpstreamRequest {
  std::string method = "GET";
  std::string url;
  croak::Headers headers;
  Bytes body;
  uint32_t timeoutMs = 10000;
  std::shared_ptr<std::atomic<bool>> cancelled;
  BodySink sink;
};

struct UpstreamResponse {
  uint16_t status = 0;
  std::string statusText;
  croak::Headers headers;
  Bytes body;
  std::string finalUrl;
  bool redirected = false;
  std::string protocol;
};

using H3Driver = std::function<std::unique_ptr<croak::h3::H3StreamIO>(
    const std::string& host, uint16_t port, std::string& error)>;

class OriginSession;
struct EgressStats {
  size_t h3 = 0;
  size_t h2 = 0;
  size_t h1 = 0;
  size_t proxy = 0;
  size_t reused = 0;
  size_t failures = 0;
  size_t sessions = 0;
};

class EgressPool {
 public:
  EgressPool(std::shared_ptr<SharedTls> tls, H3Driver h3 = nullptr, bool allowH2c = false);
  ~EgressPool();
  EgressPool(const EgressPool&) = delete;
  EgressPool& operator=(const EgressPool&) = delete;

  UpstreamResponse request(const UpstreamRequest& req, std::string& error);

  void cancelOrigin(const std::string& url);
  static std::string originKey(const std::string& url);
  EgressStats stats() const;
  void close();

 private:
  std::shared_ptr<OriginSession> acquire(const UrlSpec& u, std::string& error,
                                         bool allowH2 = true);
  std::shared_ptr<OriginSession> createSession(const UrlSpec& u, std::string& error,
                                               bool allowH2 = true);
  UpstreamResponse viaProxy(const UpstreamRequest& req, std::string& error);

  std::shared_ptr<SharedTls> tls_;
  H3Driver h3_;
  bool allowH2c_;
  mutable std::mutex mu_;
  std::map<std::string, std::shared_ptr<OriginSession>> pool_;
  std::atomic<size_t> h3Count_{0}, h2Count_{0}, h1Count_{0}, proxy_{0}, reused_{0}, failures_{0};
  bool closed_ = false;
};

}
}
