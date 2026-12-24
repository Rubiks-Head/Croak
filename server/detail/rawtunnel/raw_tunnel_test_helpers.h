#pragma once

#include "detail/net/common.h"
#include "croak/tls.h"
#include <algorithm>
#include <chrono>
#include <cstring>
#include <memory>
#include <thread>
#include <vector>

namespace croak {
namespace relay {
namespace rawtunnel {
namespace testhelpers {

template <class Client>
class RawCgtTransport final : public croak::ByteTransport {
 public:
  RawCgtTransport(Client& client, uint32_t id) : client_(client), id_(id) {}

  bool open(const std::string& host, uint16_t port, std::string& err) {
    client_.reserve(id_);
    Json desc = Json::makeObject();
    desc.set("host", Json::string(host));
    desc.set("port", Json::numberVal(port));
    client_.send(uint8_t(Op::RawOpen), id_, View(jsonSerialize(desc)));
    GtFrame f;
    if (!client_.nextFrame(id_, f, 8000)) { err = "RawOpen timed out"; return false; }
    if (static_cast<Op>(f.op) == Op::Error) {
      Json j;
      std::string je;
      if (jsonParse(View(f.payload), j, je))
        err = j.find("message") ? j.find("message")->text() : "RawOpen error";
      else err = "RawOpen error";
      return false;
    }
    if (static_cast<Op>(f.op) != Op::RawOpened) { err = "expected RawOpened"; return false; }
    client_.send(uint8_t(Op::Credit), id_, View(encodeCredit(kInitialWindow)));
    return true;
  }

  bool send(View data) override {
    size_t off = 0;
    while (off < data.size) {
      const size_t n = std::min<size_t>(kMaxChunk, data.size - off);
      const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(8);
      while (client_.grantedCredits(id_) < n &&
             std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
      if (client_.grantedCredits(id_) < n) return false;
      const View chunk = data.sub(off, n);
      append(capturedTx_, chunk);
      if (!client_.send(uint8_t(Op::Data), id_, chunk)) return false;
      off += n;
    }
    return true;
  }

  int recv(uint8_t* dst, size_t max) override {
    if (rx_.empty()) {
      GtFrame f;
      if (!client_.nextFrame(id_, f, 8000)) return -1;
      const Op op = static_cast<Op>(f.op);
      if (op == Op::Data) {
        append(capturedRx_, View(f.payload));
        rx_.assign(f.payload.begin(), f.payload.end());
        client_.send(uint8_t(Op::Credit), id_, View(encodeCredit(kCreditStep)));
      } else if (op == Op::End || op == Op::Abort || op == Op::Error) {
        return -1;
      } else {
        return 0;
      }
    }
    const size_t n = std::min(max, rx_.size());
    std::memcpy(dst, rx_.data(), n);
    rx_.erase(rx_.begin(), rx_.begin() + static_cast<ptrdiff_t>(n));
    return static_cast<int>(n);
  }

  void abort() { client_.send(uint8_t(Op::Abort), id_); }

  Bytes capturedTx_, capturedRx_;

 private:
  Client& client_;
  uint32_t id_;
  Bytes rx_;
};

class RawEchoServer {
 public:
  ~RawEchoServer() { stop(); }

  bool start(std::string& err) {
    if (!listener_.listen("127.0.0.1", 0, port_, err)) return false;
    stopping_ = false;
    accept_ = std::thread([this] { acceptLoop(); });
    return true;
  }

  void stop() {
    stopping_ = true;
    listener_.close();
    if (accept_.joinable()) accept_.join();
    for (auto& t : workers_) if (t.joinable()) t.join();
    workers_.clear();
  }

  uint16_t port() const { return port_; }
  size_t connections() const { return connections_; }

 private:
  void acceptLoop() {
    while (!stopping_) {
      const intptr_t fd = listener_.acceptOne(100);
      if (fd < 0) continue;
      ++connections_;
      workers_.emplace_back([fd] {
        SocketTransport s;
        s.adopt(fd);
        s.setTimeouts(1000);
        uint8_t buf[16384];
        for (;;) {
          const int n = s.recv(buf, sizeof(buf));
          if (n <= 0 || !s.send(View(buf, static_cast<size_t>(n)))) break;
        }
        s.shutdown();
      });
    }
  }

  SocketTransport listener_;
  uint16_t port_ = 0;
  std::atomic<bool> stopping_{false};
  size_t connections_ = 0;
  std::thread accept_;
  std::vector<std::thread> workers_;
};

template <class T>
Bytes readRawAll(T& t, size_t want) {
  Bytes out;
  uint8_t buf[16384];
  while (out.size() < want) {
    const int n = t.recv(buf, sizeof(buf));
    if (n <= 0) break;
    append(out, View(buf, static_cast<size_t>(n)));
  }
  return out;
}

template <class T>
bool tlsPassthrough(T& t, const std::string& host, const std::string& caPem,
                    const std::string& request, std::string& decrypted, std::string& err) {
  TlsOptions opts;
  opts.host = host;
  opts.alpn = "http/1.1";
  opts.verify = true;
  opts.caPem = caPem;
  auto session = makeBoringSslSession(t);
  if (!session->handshake(opts)) { err = session->lastError(); return false; }
  if (!session->write(View(reinterpret_cast<const uint8_t*>(request.data()), request.size()))) {
    err = session->lastError(); return false;
  }
  uint8_t buf[8192];
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
  while (decrypted.size() < 256 && std::chrono::steady_clock::now() < deadline) {
    const int n = session->read(buf, sizeof(buf));
    if (n <= 0) break;
    decrypted.append(reinterpret_cast<const char*>(buf), static_cast<size_t>(n));
  }
  return !decrypted.empty();
}

inline bool containsBytes(const Bytes& haystack, const std::string& needle) {
  if (needle.empty() || haystack.size() < needle.size()) return false;
  return std::search(haystack.begin(), haystack.end(),
                     reinterpret_cast<const uint8_t*>(needle.data()),
                     reinterpret_cast<const uint8_t*>(needle.data() + needle.size())) !=
         haystack.end();
}

}
}
}
}
