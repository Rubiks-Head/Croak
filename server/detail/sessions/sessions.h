#pragma once

#include "detail/egress.h"
#include "detail/net/common.h"
#include "h2_client.h"
#include "h3_client.h"
#include <condition_variable>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

namespace croak {
namespace relay {

struct Connected {
  std::unique_ptr<SocketTransport> sock;
  std::unique_ptr<croak::TlsSession> tls;
  std::string alpn;
  std::string authority;
};

std::string lower(const std::string& s);
bool iequals(const std::string& a, const char* b);
bool connectOrigin(const std::string& host, uint16_t port, bool https,
                   const std::string& alpnList, uint32_t timeoutMs, const SharedTls& cfg,
                   Connected& out, std::string& error);
Bytes serializeH1(const UrlSpec& u, const UpstreamRequest& req);
UpstreamHead headOf(const UpstreamResponse& r);

class OriginSession {
 public:
  virtual ~OriginSession() = default;
  virtual UpstreamResponse exchange(const UpstreamRequest& req, std::string& error) = 0;
  virtual bool alive() const = 0;
  virtual void cancel() = 0;
  virtual std::string protocol() const = 0;
};

struct Task {
  UpstreamRequest req;
  UpstreamResponse resp;
  size_t sinkSent = 0;
  bool headSent = false;
  bool done = false;
  std::string error;
  std::mutex mu;
  std::condition_variable cv;

  bool wait(uint32_t timeoutMs) {
    std::unique_lock<std::mutex> lk(mu);
    return cv.wait_for(lk, std::chrono::milliseconds(timeoutMs), [&] { return done; });
  }
  void finish(const std::string& err) {
    { std::lock_guard<std::mutex> lk(mu); if (done) return; error = err; done = true; }
    cv.notify_all();
  }
};

class H1Session final : public OriginSession {
 public:
  H1Session(Connected c, std::shared_ptr<SharedTls> cfg);
  UpstreamResponse exchange(const UpstreamRequest& req, std::string& error) override;
  bool alive() const override;
  std::string protocol() const override { return "HTTP/1.1"; }
  void cancel() override;

 private:
  bool sendAll(View data);
  void cancelLocked();

  Connected conn_;
  std::shared_ptr<SharedTls> cfg_;
  mutable std::mutex mu_;
  std::atomic<bool> alive_{true};
};

class QueueIo final : public croak::h2::H2IO {
 public:
  QueueIo(ByteQueue& rx, Connected& conn);
  size_t read(uint8_t* dst, size_t max) override;
  bool write(View data) override;

 private:
  ByteQueue& rx_;
  Connected& conn_;
};

class H2Session final : public OriginSession {
 public:
  H2Session(Connected c, std::shared_ptr<SharedTls> cfg);
  ~H2Session() override;
  bool start(std::string& error);
  UpstreamResponse exchange(const UpstreamRequest& req, std::string& error) override;
  bool alive() const override;
  std::string protocol() const override { return "HTTP/2"; }
  void cancel() override;

 private:
  void readerLoop();
  void workerLoop();
  void failAll(const std::string& err);

  Connected conn_;
  std::shared_ptr<SharedTls> cfg_;
  ByteQueue rx_;
  QueueIo io_;
  std::unique_ptr<croak::h2::H2Client> h2_;
  std::thread reader_, worker_;
  mutable std::mutex mu_;
  std::condition_variable cv_;
  std::deque<std::shared_ptr<Task>> pending_;
  std::map<uint32_t, std::shared_ptr<Task>> active_;
  std::atomic<bool> alive_{false};
  std::atomic<bool> stop_{false};
};

class H3Session final : public OriginSession {
 public:
  H3Session(std::unique_ptr<croak::h3::H3StreamIO> io, std::shared_ptr<SharedTls> cfg);
  ~H3Session() override;
  bool start(std::string& error);
  UpstreamResponse exchange(const UpstreamRequest& req, std::string& error) override;
  bool alive() const override;
  std::string protocol() const override { return "HTTP/3"; }
  void cancel() override;

 private:
  void workerLoop();
  void failAll(const std::string& err);

  std::unique_ptr<croak::h3::H3StreamIO> io_;
  std::shared_ptr<SharedTls> cfg_;
  std::unique_ptr<croak::h3::H3ClientSession> h3_;
  std::thread worker_;
  mutable std::mutex mu_;
  std::condition_variable cv_;
  std::deque<std::shared_ptr<Task>> pending_;
  std::map<uint64_t, std::shared_ptr<Task>> active_;
  std::atomic<bool> alive_{false};
  std::atomic<bool> stop_{false};
};

}
}
