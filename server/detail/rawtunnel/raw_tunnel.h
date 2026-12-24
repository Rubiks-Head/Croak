#pragma once

#include "detail/net/common.h"
#include "perf/thread_reaper.h"
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace croak {
namespace relay {
namespace rawtunnel {

struct RawPolicy {
  bool allowPrivate = false;
  bool allowAnyPort = false;
  std::set<uint16_t> allowedPorts = {443};
  size_t maxPerConnection = 64;
  size_t maxGlobal = 1024;
};

using SendFrame = std::function<bool(uint8_t, uint32_t, View)>;

bool parseRawOpen(View payload, const RawPolicy& policy, std::string& connectHost,
                  uint16_t& port, std::string& error);

class RawTunnel {
 public:
  RawTunnel(uint32_t id, std::unique_ptr<SocketTransport> sock, SendFrame send);
  ~RawTunnel();
  void runReader();
  void runWriter();
  void onData(View data);
  void onCredit(uint32_t bytes);
  void abort();

 private:
  void fail(const char* message);
  bool isAborted();

  uint32_t id_;
  std::unique_ptr<SocketTransport> sock_;
  SendFrame send_;
  std::mutex mu_;
  std::condition_variable cv_;
  std::deque<Bytes> out_;
  size_t outBytes_ = 0;
  uint64_t inCredit_ = 0;
  uint64_t outCredit_ = kInitialWindow;
  uint64_t pendingCredit_ = 0;
  bool aborted_ = false;
  bool failed_ = false;
};

class RawTunnelManager {
 public:
  RawTunnelManager(RawPolicy policy, SendFrame send, perf::ThreadReaper& reaper);
  bool has(uint32_t id) const;
  bool open(uint32_t id, View payload);
  void onData(uint32_t id, View data);
  void onCredit(uint32_t id, uint32_t bytes);
  void onAbort(uint32_t id);
  void closeAll();
  size_t count() const;

 private:
  void erase(uint32_t id);
  void finishPending(uint32_t id);
  void connectAndStart(uint32_t id, const std::string& host, uint16_t port);
  std::shared_ptr<RawTunnel> find(uint32_t id);

  RawPolicy policy_;
  SendFrame send_;
  perf::ThreadReaper& reaper_;
  mutable std::mutex mu_;
  std::unordered_map<uint32_t, std::shared_ptr<RawTunnel>> streams_;
  std::unordered_set<uint32_t> pending_;
  bool stopping_ = false;
};

}
}
}
