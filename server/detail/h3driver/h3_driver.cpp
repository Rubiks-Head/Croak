#include "detail/h3driver/h3_driver.h"

#include "detail/h3driver/trust.h"
#include "detail/net/common.h"
#include "detail/net/doh.h"
#include "h3_client.h"
#include "quic_tls_driver.h"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
using SocketFd = SOCKET;
constexpr SocketFd kInvalidFd = INVALID_SOCKET;
inline void closeFd(SocketFd fd) { closesocket(fd); }
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/select.h>
#include <unistd.h>
using SocketFd = int;
constexpr SocketFd kInvalidFd = -1;
inline void closeFd(SocketFd fd) { ::close(fd); }
#endif

#include <algorithm>
#include <chrono>
#include <mutex>
#include <string>

namespace croak {
namespace relay {
namespace h3driver {
namespace {

bool resolveIPv4(const std::string& host, uint16_t port, std::string& ip,
                 std::string& error) {
  sockaddr_in sin{};
  if (::inet_pton(AF_INET, host.c_str(), &sin.sin_addr) == 1) {
    ip = host;
    return true;
  }
  std::string derr;
  addrinfo* res = resolveHost(host, port, derr);
  if (res) {
    for (addrinfo* ai = res; ai; ai = ai->ai_next) {
      if (ai->ai_family != AF_INET || !ai->ai_addr) continue;
      char buf[INET_ADDRSTRLEN]{};
      const auto* a = reinterpret_cast<const sockaddr_in*>(ai->ai_addr);
      if (::inet_ntop(AF_INET, &a->sin_addr, buf, sizeof(buf))) { ip = buf; break; }
    }
    freeaddrinfo(res);
  }
  if (ip.empty()) ip = dohResolveA(host);
  if (ip.empty()) { error = "H3 DNS: no IPv4 address for " + host; return false; }
  return true;
}

class UdpBufferedTransport final : public quic_driver::PacketTransport {
 public:
  ~UdpBufferedTransport() override {
    if (fd_ != kInvalidFd) closeFd(fd_);
  }
  UdpBufferedTransport() = default;
  UdpBufferedTransport(const UdpBufferedTransport&) = delete;
  UdpBufferedTransport& operator=(const UdpBufferedTransport&) = delete;

  bool open(const std::string& ip, uint16_t port, std::string& error) {
    fd_ = static_cast<SocketFd>(::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
    if (fd_ == kInvalidFd) { error = "H3 UDP socket creation failed"; return false; }
    int rcvBuf = 4 * 1024 * 1024;
    setsockopt(fd_, SOL_SOCKET, SO_RCVBUF,
               reinterpret_cast<const char*>(&rcvBuf), sizeof(rcvBuf));
    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    local.sin_port = 0;
    if (::bind(fd_, reinterpret_cast<sockaddr*>(&local), sizeof(local)) != 0) {
      error = "H3 UDP bind failed";
      return false;
    }
    peer_ = {};
    peer_.sin_family = AF_INET;
    peer_.sin_port = htons(port);
    if (::inet_pton(AF_INET, ip.c_str(), &peer_.sin_addr) != 1) {
      error = "H3 invalid IPv4 peer: " + ip;
      return false;
    }
    return true;
  }

  bool sendDatagram(View data) override {
    if (fd_ == kInvalidFd) return false;
    return ::sendto(fd_, reinterpret_cast<const char*>(data.data),
                    static_cast<int>(data.size), 0,
                    reinterpret_cast<const sockaddr*>(&peer_), sizeof(peer_)) ==
           static_cast<int>(data.size);
  }

  bool recvDatagram(Bytes& out, uint32_t timeoutMs) override {
    if (fd_ == kInvalidFd) return false;
    fd_set set;
    FD_ZERO(&set);
    FD_SET(fd_, &set);
    timeval tv{static_cast<long>(timeoutMs / 1000),
               static_cast<long>((timeoutMs % 1000) * 1000)};
    if (::select(static_cast<int>(fd_) + 1, &set, nullptr, nullptr, &tv) <= 0 ||
        !FD_ISSET(fd_, &set)) {
      return false;
    }
    uint8_t buf[65536];
    const int n = ::recvfrom(fd_, reinterpret_cast<char*>(buf), sizeof(buf), 0,
                             nullptr, nullptr);
    if (n <= 0) return false;
    out.assign(buf, buf + n);
    return true;
  }

 private:
  SocketFd fd_ = kInvalidFd;
  sockaddr_in peer_{};
};

class QuicH3StreamIo final : public croak::h3::H3StreamIO {
 public:
  QuicH3StreamIo(std::unique_ptr<UdpBufferedTransport> udp, uint32_t waitMs)
      : udp_(std::move(udp)), driver_(*udp_, quic_driver::Role::Client),
        waitMs_(waitMs) {}

  bool handshake(const quic_driver::QuicTlsConfig& cfg,
                 uint32_t timeoutMs, std::string& error) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!driver_.initClient(cfg, error)) return false;
    std::string err;
    if (!driver_.flush(err)) {
      error = "H3 initial packet flush failed" + (err.empty() ? "" : ": " + err);
      return false;
    }
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(timeoutMs ? timeoutMs : 1400);
    while (!driver_.handshakeConfirmed() && !driver_.isClosed() &&
           std::chrono::steady_clock::now() < deadline) {
      if (!driver_.pump(10, err)) {
        error = "H3 QUIC handshake failed" + (err.empty() ? "" : ": " + err);
        closed_ = true;
        return false;
      }
      if (!driver_.flush(err)) {
        error = "H3 QUIC flush failed" + (err.empty() ? "" : ": " + err);
        closed_ = true;
        return false;
      }
    }
    if (driver_.isClosed()) {
      error = "H3 QUIC handshake rejected: " + (err.empty() ? "connection closed" : err);
      return false;
    }
    if (!driver_.handshakeConfirmed()) {
      error = "H3 QUIC handshake timed out";
      closed_ = true;
      return false;
    }
    const std::string alpn = driver_.alpn();
    if (!alpn.empty() && alpn != "h3") {
      error = "H3 unexpected ALPN: " + alpn;
      closed_ = true;
      return false;
    }
    return true;
  }

  uint64_t openUnidirectional() override {
    std::lock_guard<std::mutex> lk(mu_);
    return driver_.openUnidirectional();
  }
  uint64_t openBidirectional() override {
    std::lock_guard<std::mutex> lk(mu_);
    return driver_.openBidirectional();
  }
  uint64_t acceptPeerStream() override {
    std::lock_guard<std::mutex> lk(mu_);
    std::string err;
    drive(waitMs_, err);
    return driver_.acceptPeerStream();
  }
  bool send(uint64_t id, View data, bool fin) override {
    std::lock_guard<std::mutex> lk(mu_);
    std::string err;

    constexpr size_t kMaxStreamFrame = 800;
    size_t off = 0;
    while (off < data.size) {
      const size_t n = std::min<size_t>(kMaxStreamFrame, data.size - off);
      if (!driver_.sendStream(id, View(data.data + off, n), false)) return false;
      off += n;
      if (!flushQueued(err)) return false;
    }
    if (fin) {
      if (!driver_.sendStream(id, {}, true)) return false;
      if (!flushQueued(err)) return false;
    }
    return true;
  }
  int recv(uint64_t id, uint8_t* dst, size_t max) override {
    std::lock_guard<std::mutex> lk(mu_);
    std::string err;
    drive(1, err);
    return driver_.recvStream(id, dst, max);
  }
  void reset(uint64_t id, uint64_t code) override {
    std::lock_guard<std::mutex> lk(mu_);
    std::string err;
    driver_.resetStream(id, code);
    drive(0, err);
  }
  void closeConnection(uint64_t code) override {
    std::lock_guard<std::mutex> lk(mu_);
    if (closed_) return;
    std::string err;
    driver_.closeConnection(code);
    drive(0, err);
    closed_ = true;
  }
  bool isClosed() const override {
    std::lock_guard<std::mutex> lk(mu_);
    return closed_ || driver_.isClosed();
  }

 private:
  void drive(uint32_t waitMs, std::string& err) {
    if (closed_ || driver_.isClosed()) return;
    if (!driver_.pump(waitMs, err)) closed_ = true;
    else if (!driver_.flush(err)) closed_ = true;
  }

  bool flushQueued(std::string& err) {
    for (int spin = 0; spin < 400; ++spin) {
      const uint64_t before = driver_.packetsSent();
      drive(0, err);
      if (closed_ || driver_.isClosed()) return false;
      if (driver_.packetsSent() > before) return true;
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return false;
  }

  std::unique_ptr<UdpBufferedTransport> udp_;
  quic_driver::QuicTlsDriver driver_;
  mutable std::mutex mu_;
  uint32_t waitMs_ = 2;
  bool closed_ = false;
};

}

H3Driver makeH3Driver(std::shared_ptr<SharedTls> tls, const H3DriverOptions& opts) {
  return [tls, opts](const std::string& host, uint16_t port, std::string& error)
             -> std::unique_ptr<croak::h3::H3StreamIO> {
    const auto& cfg = tls->config();
    const bool verify = opts.verify && cfg.verify;
    std::string pem;
    if (verify) {
      const std::string& custom = opts.caPem.empty() ? cfg.caPem : opts.caPem;
      if (custom.empty()) {
        std::string terr;
        pem = systemRootPem(terr);
        if (pem.empty()) { error = terr; return nullptr; }
      } else {
        pem = custom;
      }
    }

    std::string ip, derr;
    if (!resolveIPv4(host, port, ip, derr)) { error = derr; return nullptr; }

    auto udp = std::make_unique<UdpBufferedTransport>();
    if (!udp->open(ip, port, error)) return nullptr;

    quic_driver::QuicTlsConfig qcfg;
    qcfg.host = host;
    qcfg.alpn = "h3";
    qcfg.verify = verify;
    std::unique_ptr<ScopedCertFile> guard;
    if (verify) guard = std::make_unique<ScopedCertFile>(pem);

    auto stream = std::make_unique<QuicH3StreamIo>(std::move(udp), opts.waitMs);
    if (!stream->handshake(qcfg, opts.handshakeTimeoutMs, error)) return nullptr;
    return stream;
  };
}

H3Driver makeH3Driver(SharedTls& tls, const H3DriverOptions& opts) {
  return makeH3Driver(std::shared_ptr<SharedTls>(&tls, [](SharedTls*) {}), opts);
}

}
}
}
