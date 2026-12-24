#pragma once

#include "detail/egress.h"
#include "detail/net/common.h"
#include "detail/tunnel/tunnel.h"
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace croak {
namespace webtransport {
namespace detail {

class CgtSession {
 public:
  using SendRecord = std::function<bool(View record)>;
  struct Hooks {
    std::function<void()> httpOpen;
    std::function<void()> wsOpen;
    std::function<void()> credit;
    std::function<void()> streamsChanged;
  };

  CgtSession(relay::EgressPool& egress, const relay::SharedTls& tls,
             SendRecord send, Hooks hooks);
  ~CgtSession();
  CgtSession(const CgtSession&) = delete;
  CgtSession& operator=(const CgtSession&) = delete;

  void dispatch(const relay::GtFrame& f);
  void shutdown();
  size_t httpStreams() const;
  size_t wsStreams() const;

 private:
  struct ThreadRec {
    std::thread thread;
    std::atomic<bool> done{false};
  };
  struct HttpStream {
    explicit HttpStream(uint32_t i) : id(i) {}
    uint32_t id;
    std::string url;
    std::mutex mu;
    std::condition_variable cv;
    uint64_t credits = 0;
    Bytes reqBody;
    bool bodyDone = false;
    bool aborted = false;
    bool headReady = false;
    bool egressDone = false;
    relay::UpstreamHead head;
    std::deque<std::pair<Bytes, bool>> out;
    std::atomic<bool> cancelled{false};
  };

  bool sendGt(uint8_t op, uint32_t id, View payload = {});
  void failHttp(uint32_t id, const char* msg);
  bool appendWs(const std::shared_ptr<relay::RelayWsStream>& ws, uint8_t opcode,
                const Bytes& payload);
  void abortWs(uint32_t id, const std::shared_ptr<relay::RelayWsStream>& ws, const char* msg);
  void eraseHttp(uint32_t id);
  void eraseWs(uint32_t id);
  template <class Fn> void launch(Fn fn);
  void handleHttp(const std::shared_ptr<HttpStream>& s, const std::string& descJson);
  void handleWs(const std::shared_ptr<relay::RelayWsStream>& s);

  relay::EgressPool& egress_;
  const relay::SharedTls& tls_;
  SendRecord send_;
  Hooks hooks_;
  std::atomic<bool> closing_{false};
  std::mutex shutdownMu_;
  bool shutdownDone_ = false;
  mutable std::mutex mu_;
  std::map<uint32_t, std::shared_ptr<HttpStream>> httpStreams_;
  std::map<uint32_t, std::shared_ptr<relay::RelayWsStream>> wsStreams_;
  std::vector<std::shared_ptr<ThreadRec>> threads_;
};

}
}
}
