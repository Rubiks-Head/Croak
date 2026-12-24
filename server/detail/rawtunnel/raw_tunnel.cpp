#include "detail/rawtunnel/raw_tunnel.h"

#include "perf/frame_stack.h"
#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstring>
#include <limits>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#endif

namespace croak {
namespace relay {
namespace rawtunnel {
namespace {

bool isAlpha(uint8_t c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
bool isDigit(uint8_t c) { return c >= '0' && c <= '9'; }

bool isBlockedV4(const uint8_t a[4]) {
  if (a[0] == 0 || a[0] == 10 || a[0] == 127) return true;
  if (a[0] == 169 && a[1] == 254) return true;
  if (a[0] == 172 && a[1] >= 16 && a[1] <= 31) return true;
  if (a[0] == 192 && (a[1] == 168 || a[1] == 0)) return true;
  if (a[0] == 100 && a[1] >= 64 && a[1] <= 127) return true;
  if (a[0] == 198 && (a[1] == 18 || a[1] == 19 || a[1] == 51)) return true;
  if (a[0] == 203 && a[1] == 0 && a[2] == 113) return true;
  return a[0] >= 224;
}

bool isBlockedV6(const uint8_t a[16]) {
  bool v4Mapped = true;
  bool nat64 = true;
  bool translated = true;
  bool lowZero = true;
  for (int i = 0; i < 10; ++i) if (a[i] != 0) v4Mapped = false;
  for (int i = 0; i < 12; ++i) if (a[i] != 0) nat64 = false;
  for (int i = 0; i < 8; ++i) if (a[i] != 0) translated = false;
  for (int i = 0; i < 15; ++i) if (a[i] != 0) lowZero = false;
  if (v4Mapped && a[10] == 0xff && a[11] == 0xff) return isBlockedV4(a + 12);
  if (nat64) return isBlockedV4(a + 12);
  if (translated && a[8] == 0xff && a[9] == 0xff && a[10] == 0 && a[11] == 0)
    return isBlockedV4(a + 12);
  if (a[0] == 0x00 && a[1] == 0x64 && a[2] == 0xff && a[3] == 0x9b) {
    bool wellKnown = true;
    for (int i = 4; i < 12; ++i) if (a[i] != 0) wellKnown = false;
    if (wellKnown) return isBlockedV4(a + 12);
    if (a[4] == 0x00 && a[5] == 0x01) return true;
  }
  if (a[0] == 0x20 && a[1] == 0x02) return true;
  if (a[0] == 0x20 && a[1] == 0x01 && a[2] == 0x00 && a[3] == 0x00) return true;
  if (lowZero && (a[15] == 0 || a[15] == 1)) return true;
  if ((a[0] & 0xfe) == 0xfc) return true;
  if (a[0] == 0xfe && (a[1] & 0xc0) == 0x80) return true;
  if (a[0] >= 0xff) return true;
  return a[0] == 0x20 && a[1] == 0x01 && a[2] == 0x0d && a[3] == 0xb8;
}

bool blockedSockAddr(const sockaddr* sa) {
  if (sa->sa_family == AF_INET) {
    uint8_t ip[4];
    std::memcpy(ip, &reinterpret_cast<const sockaddr_in*>(sa)->sin_addr, 4);
    return isBlockedV4(ip);
  }
  if (sa->sa_family == AF_INET6) {
    uint8_t ip[16];
    std::memcpy(ip, &reinterpret_cast<const sockaddr_in6*>(sa)->sin6_addr, 16);
    return isBlockedV6(ip);
  }
  return true;
}

bool isValidHostname(const std::string& h) {
  if (h.empty() || h.size() > 253) return false;
  const size_t end = h.back() == '.' ? h.size() - 1 : h.size();
  if (end == 0) return false;
  size_t label = 0;
  for (size_t i = 0; i < end; ++i) {
    const uint8_t c = static_cast<uint8_t>(h[i]);
    if (c <= 0x20 || c >= 0x7f) return false;
    if (c == '.') {
      if (label == 0 || label > 63 || h[i - 1] == '-') return false;
      label = 0;
      continue;
    }
    if (!isAlpha(c) && !isDigit(c) && c != '-' && c != '_' && c != '~') return false;
    ++label;
  }
  return label > 0 && label <= 63 && h[end - 1] != '-';
}

std::string formatAddress(const sockaddr* sa) {
  char buf[INET6_ADDRSTRLEN + 1] = {};
  if (sa->sa_family == AF_INET) {
    if (inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in*>(sa)->sin_addr,
                  buf, sizeof(buf)) != nullptr) return buf;
  } else if (sa->sa_family == AF_INET6) {
    if (inet_ntop(AF_INET6, &reinterpret_cast<const sockaddr_in6*>(sa)->sin6_addr,
                  buf, sizeof(buf)) != nullptr) return buf;
  }
  return "";
}

constexpr size_t kMaxRawOutBytes = 2 * 1024 * 1024;
std::atomic<size_t> gActiveRaw{0};

}

bool parseRawOpen(View payload, const RawPolicy& policy, std::string& connectHost,
                  uint16_t& port, std::string& error) {
  Json desc;
  std::string parseErr;
  if (!jsonParse(payload, desc, parseErr) || desc.type != Json::Type::Obj) {
    error = "CGT: invalid RawOpen JSON";
    return false;
  }
  const Json* hostNode = desc.find("host");
  const Json* portNode = desc.find("port");
  if (!hostNode || hostNode->type != Json::Type::Str || !portNode ||
      portNode->type != Json::Type::Num) {
    error = "CGT: invalid RawOpen target";
    return false;
  }
  const double p = portNode->number;
  if (!(p >= 1.0 && p <= 65535.0) || p != std::floor(p)) {
    error = "CGT: invalid RawOpen port";
    return false;
  }
  port = static_cast<uint16_t>(p);
  if (!policy.allowAnyPort && policy.allowedPorts.find(port) == policy.allowedPorts.end()) {
    error = "CGT: raw target port not allowed";
    return false;
  }
  const std::string& host = hostNode->str;

  std::string lookupHost = host;
  if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
    lookupHost = host.substr(1, host.size() - 2);
    uint8_t ip[16];
    if (inet_pton(AF_INET6, lookupHost.c_str(), ip) != 1) {
      error = "CGT: invalid RawOpen host";
      return false;
    }
    if (!policy.allowPrivate && isBlockedV6(ip)) {
      error = "CGT: raw target IP not allowed";
      return false;
    }
    connectHost = lookupHost;
    return true;
  }
  uint8_t v4[4];
  if (inet_pton(AF_INET, host.c_str(), v4) == 1) {
    if (!policy.allowPrivate && isBlockedV4(v4)) {
      error = "CGT: raw target IP not allowed";
      return false;
    }
    connectHost = host;
    return true;
  }
  if (!isValidHostname(lookupHost)) {
    error = "CGT: invalid RawOpen host";
    return false;
  }

  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* res = nullptr;
  if (getaddrinfo(lookupHost.c_str(), std::to_string(port).c_str(), &hints, &res) != 0 || !res) {
    error = "CGT: raw DNS resolution failed";
    return false;
  }
  std::string v4Addr, v6Addr;
  bool blocked = false;
  for (addrinfo* ai = res; ai; ai = ai->ai_next) {
    if (ai->ai_family != AF_INET && ai->ai_family != AF_INET6) continue;
    if (blockedSockAddr(ai->ai_addr)) blocked = true;
    const std::string formatted = formatAddress(ai->ai_addr);
    if (formatted.empty()) continue;
    if (ai->ai_family == AF_INET && v4Addr.empty()) v4Addr = formatted;
    if (ai->ai_family == AF_INET6 && v6Addr.empty()) v6Addr = formatted;
  }
  freeaddrinfo(res);
  if (!policy.allowPrivate && blocked) {
    error = "CGT: raw target IP not allowed";
    return false;
  }
  connectHost = v4Addr.empty() ? v6Addr : v4Addr;
  if (connectHost.empty()) {
    error = "CGT: raw DNS resolution failed";
    return false;
  }
  return true;
}

RawTunnel::RawTunnel(uint32_t id, std::unique_ptr<SocketTransport> sock, SendFrame send)
    : id_(id), sock_(std::move(sock)), send_(std::move(send)) {}

RawTunnel::~RawTunnel() { gActiveRaw.fetch_sub(1, std::memory_order_acq_rel); }

bool RawTunnel::isAborted() {
  std::lock_guard<std::mutex> lk(mu_);
  return aborted_;
}

void RawTunnel::fail(const char* message) {
  bool shouldSend = false;
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (!aborted_ && !failed_) { failed_ = true; shouldSend = true; }
  }
  if (shouldSend) send_(uint8_t(Op::Error), id_, View(jsonSerialize(errorJson(message))));
  abort();
}

void RawTunnel::abort() {
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (aborted_) return;
    aborted_ = true;
  }
  sock_->shutdown();
  cv_.notify_all();
}

void RawTunnel::onData(View data) {
  uint32_t grant = 0;
  bool overflow = false;
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (aborted_ || data.empty() || !data.data) return;
    if (data.size > kMaxRawOutBytes - outBytes_) {
      overflow = true;
    } else {
      out_.emplace_back(data.data, data.data + data.size);
      outBytes_ += data.size;
      outCredit_ = outCredit_ > data.size ? outCredit_ - data.size : 0;
      pendingCredit_ += data.size;
      if (pendingCredit_ >= kCreditStep) {
        grant = static_cast<uint32_t>(std::min<uint64_t>(pendingCredit_, kInitialWindow));
        pendingCredit_ -= grant;
        outCredit_ = std::min<uint64_t>(kInitialWindow, outCredit_ + grant);
      }
    }
  }
  if (overflow) { fail("CGT: raw write queue overflow"); return; }
  cv_.notify_one();
  if (grant) {
    uint8_t buf[4];
    send_(uint8_t(Op::Credit), id_, perf::encodeCreditInto(grant, buf));
  }
}

void RawTunnel::onCredit(uint32_t bytes) {
  if (!bytes) return;
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (inCredit_ > std::numeric_limits<uint64_t>::max() - bytes)
      inCredit_ = std::numeric_limits<uint64_t>::max();
    else
      inCredit_ += bytes;
  }
  cv_.notify_one();
}

void RawTunnel::runReader() {
  uint8_t buf[kMaxChunk];
  uint64_t localCredit = 0;
  for (;;) {
    const int n = sock_->recv(buf, sizeof(buf));
    if (n <= 0) {
      if (!isAborted()) {
        if (n == 0) send_(uint8_t(Op::End), id_, {});
        else fail("CGT: raw socket read failed");
      }
      break;
    }
    size_t total = static_cast<size_t>(n);
    size_t off = 0;
    while (off < total) {
      if (localCredit == 0) {
        std::unique_lock<std::mutex> lk(mu_);
        cv_.wait(lk, [&] { return inCredit_ > 0 || aborted_; });
        if (aborted_) return;
        localCredit = inCredit_;
        inCredit_ = 0;
      }
      const size_t take = static_cast<size_t>(std::min<uint64_t>(localCredit,
          std::min<size_t>(kMaxChunk, total - off)));
      localCredit -= take;
      if (!send_(uint8_t(Op::Data), id_, View(buf + off, take))) { abort(); return; }
      off += take;
    }
  }
}

void RawTunnel::runWriter() {
  for (;;) {
    Bytes chunk;
    {
      std::unique_lock<std::mutex> lk(mu_);
      cv_.wait(lk, [&] { return !out_.empty() || aborted_; });
      if (aborted_) return;
      chunk = std::move(out_.front());
      outBytes_ -= chunk.size();
      out_.pop_front();
    }
    if (!sock_->send(View(chunk))) { fail("CGT: raw socket write failed"); return; }
  }
}

RawTunnelManager::RawTunnelManager(RawPolicy policy, SendFrame send, perf::ThreadReaper& reaper)
    : policy_(policy), send_(std::move(send)), reaper_(reaper) {}

bool RawTunnelManager::has(uint32_t id) const {
  std::lock_guard<std::mutex> lk(mu_);
  return streams_.find(id) != streams_.end() || pending_.find(id) != pending_.end();
}

size_t RawTunnelManager::count() const {
  std::lock_guard<std::mutex> lk(mu_);
  return streams_.size() + pending_.size();
}

std::shared_ptr<RawTunnel> RawTunnelManager::find(uint32_t id) {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = streams_.find(id);
  return it == streams_.end() ? nullptr : it->second;
}

void RawTunnelManager::erase(uint32_t id) {
  std::lock_guard<std::mutex> lk(mu_);
  streams_.erase(id);
}

void RawTunnelManager::finishPending(uint32_t id) {
  bool removed = false;
  {
    std::lock_guard<std::mutex> lk(mu_);
    removed = pending_.erase(id) != 0;
  }
  if (removed) gActiveRaw.fetch_sub(1, std::memory_order_acq_rel);
}

void RawTunnelManager::connectAndStart(uint32_t id, const std::string& host, uint16_t port) {
  auto sock = std::make_unique<SocketTransport>();
  std::string connErr;
  if (!sock->connect(host, port, 8000, connErr)) {
    finishPending(id);
    send_(uint8_t(Op::Error), id, View(jsonSerialize(errorJson("CGT: raw TCP connect failed"))));
    return;
  }
  sock->setTimeouts(1000);
  std::shared_ptr<RawTunnel> tunnel;
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (!stopping_ && pending_.erase(id) == 1 &&
        streams_.size() < policy_.maxPerConnection) {
      tunnel = std::make_shared<RawTunnel>(id, std::move(sock), send_);
      streams_[id] = tunnel;
    }
  }
  if (!tunnel) {
    gActiveRaw.fetch_sub(1, std::memory_order_acq_rel);
    return;
  }
  uint8_t buf[4];
  if (!send_(uint8_t(Op::RawOpened), id, {}) ||
      !send_(uint8_t(Op::Credit), id, perf::encodeCreditInto(kInitialWindow, buf))) {
    erase(id);
    tunnel->abort();
    return;
  }
  const bool reader = reaper_.launch([tunnel] { tunnel->runReader(); });
  const bool writer = reaper_.launch([tunnel] { tunnel->runWriter(); });
  if (!reader || !writer) {
    erase(id);
    tunnel->abort();
    send_(uint8_t(Op::Error), id, View(jsonSerialize(errorJson("CGT: raw tunnel thread limit"))));
  }
}

bool RawTunnelManager::open(uint32_t id, View payload) {
  bool rejected = false;
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (stopping_ || streams_.count(id) || pending_.count(id) ||
        streams_.size() + pending_.size() >= policy_.maxPerConnection ||
        gActiveRaw.load(std::memory_order_acquire) >= policy_.maxGlobal) {
      rejected = true;
    } else {
      pending_.insert(id);
      gActiveRaw.fetch_add(1, std::memory_order_acq_rel);
    }
  }
  if (rejected) {
    send_(uint8_t(Op::Error), id, View(jsonSerialize(errorJson("CGT: raw tunnel limit"))));
    return false;
  }
  Bytes copy(payload.data, payload.data + payload.size);
  if (!reaper_.launch([this, id, copy = std::move(copy)] {
        std::string host, err;
        uint16_t port = 0;
        if (!parseRawOpen(View(copy), policy_, host, port, err)) {
          finishPending(id);
          send_(uint8_t(Op::Error), id, View(jsonSerialize(errorJson(err))));
          return;
        }
        connectAndStart(id, host, port);
      })) {
    finishPending(id);
    send_(uint8_t(Op::Error), id, View(jsonSerialize(errorJson("CGT: raw tunnel thread limit"))));
    return false;
  }
  return true;
}

void RawTunnelManager::onData(uint32_t id, View data) {
  if (auto t = find(id)) t->onData(data);
}

void RawTunnelManager::onCredit(uint32_t id, uint32_t bytes) {
  if (auto t = find(id)) t->onCredit(bytes);
}

void RawTunnelManager::onAbort(uint32_t id) {
  std::shared_ptr<RawTunnel> t;
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (pending_.erase(id) == 1) gActiveRaw.fetch_sub(1, std::memory_order_acq_rel);
    auto it = streams_.find(id);
    if (it != streams_.end()) { t = it->second; streams_.erase(it); }
  }
  if (t) t->abort();
}

void RawTunnelManager::closeAll() {
  std::vector<std::shared_ptr<RawTunnel>> all;
  {
    std::lock_guard<std::mutex> lk(mu_);
    stopping_ = true;
    const size_t n = pending_.size();
    pending_.clear();
    if (n) gActiveRaw.fetch_sub(n, std::memory_order_acq_rel);
    for (auto& kv : streams_) all.push_back(kv.second);
    streams_.clear();
  }
  for (auto& t : all) t->abort();
}

}
}
}
