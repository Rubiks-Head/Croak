#pragma once

#include "quic_tls_driver.h"
#include <atomic>
#include <cstdint>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace croak {
namespace quic_driver {
class UdpQuicIO;
namespace detail {

struct H3ServerRequest {
  uint64_t streamId = 0;
  std::string method;
  std::string path;
  std::string authority;
  Bytes body;
};

class TestQuicH3Server {
 public:
  TestQuicH3Server() = default;
  ~TestQuicH3Server();
  TestQuicH3Server(const TestQuicH3Server&) = delete;
  TestQuicH3Server& operator=(const TestQuicH3Server&) = delete;

  bool start(std::string& error);
  void stop();

  uint16_t port() const { return port_.load(); }
  bool handshakeComplete() const { return handshakeDone_.load(); }
  bool clientSettingsReceived() const { return settingsReceived_.load(); }
  bool clientTransportParamsReceived() const { return paramsReceived_.load(); }
  std::string alpn() const;
  uint64_t packetsSent() const;
  uint64_t packetsReceived() const;
  uint64_t retransmits() const;
  uint64_t closeCode() const;
  std::vector<H3ServerRequest> requests() const;

 private:
  void run();
  bool sendServerSettings(std::string& error);
  bool handleH3(std::string& error);
  bool respond(uint64_t streamId, const H3ServerRequest& req, std::string& error);

  std::atomic<bool> stop_{false};
  std::atomic<bool> started_{false};
  std::atomic<bool> handshakeDone_{false};
  std::atomic<bool> settingsReceived_{false};
  std::atomic<bool> paramsReceived_{false};
  std::atomic<uint16_t> port_{0};
  mutable std::mutex mu_;
  std::vector<H3ServerRequest> requests_;
  std::string alpn_;
  uint64_t packetsSent_ = 0, packetsReceived_ = 0, retransmits_ = 0;
  uint64_t closeCode_ = 0;
  UdpQuicIO* io_ = nullptr;
  std::set<uint64_t> knownStreams_, handledUni_, responded_;
  std::map<uint64_t, Bytes> inbound_;
  std::thread thread_;
};

}
}
}
