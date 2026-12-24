#include "detail/server/test_server.h"
#include "detail/tls/tls_setup.h"
#include "detail/net/udp.h"
#include "quic_tls_driver.h"
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>

using namespace croak;
using namespace croak::quic_driver;

namespace {

int checks = 0;
#define CHECK(x) do { ++checks; if (!(x)) { \
  std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); std::abort(); } } while (0)

std::string text(View v) {
  return std::string(reinterpret_cast<const char*>(v.data), v.size);
}

Bytes bytes(const char* s) {
  const auto* p = reinterpret_cast<const uint8_t*>(s);
  return Bytes(p, p + std::strlen(s));
}

bool waitUntil(bool (*pred)(void*), void* ctx, uint32_t ms) {
  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(ms);
  while (std::chrono::steady_clock::now() < deadline) {
    if (pred(ctx)) return true;
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  return pred(ctx);
}

bool serverHandshakeReady(void* ctx) {
  return static_cast<detail::TestQuicH3Server*>(ctx)->handshakeComplete();
}
bool serverSettingsReady(void* ctx) {
  return static_cast<detail::TestQuicH3Server*>(ctx)->clientSettingsReceived();
}

class LossyTransport final : public PacketTransport {
 public:
  explicit LossyTransport(PacketTransport& inner) : inner_(inner) {}
  void armDrop(uint32_t absoluteSend) { dropAt_ = absoluteSend; dropsLeft_ = 1; }
  void armDropNext() { dropAt_ = 0; dropsLeft_ = 1; }
  uint32_t dropped() const { return dropped_; }
  bool sendDatagram(View data) override {
    ++sent_;
    if (dropsLeft_ && (dropAt_ == 0 || sent_ == dropAt_)) {
      --dropsLeft_;
      ++dropped_;
      return true;
    }
    return inner_.sendDatagram(data);
  }
  bool recvDatagram(Bytes& out, uint32_t timeoutMs) override {
    return inner_.recvDatagram(out, timeoutMs);
  }

 private:
  PacketTransport& inner_;
  uint32_t sent_ = 0, dropAt_ = 0, dropsLeft_ = 0, dropped_ = 0;
};

class DriverStreamIO final : public h3::H3StreamIO {
 public:
  explicit DriverStreamIO(QuicTlsDriver& d) : d_(d) {}
  uint64_t openUnidirectional() override { return d_.openUnidirectional(); }
  uint64_t openBidirectional() override { return d_.openBidirectional(); }
  uint64_t acceptPeerStream() override { return d_.acceptPeerStream(); }
  bool send(uint64_t id, View data, bool fin) override {
    return d_.sendStream(id, data, fin);
  }
  int recv(uint64_t id, uint8_t* dst, size_t max) override {
    return d_.recvStream(id, dst, max);
  }
  void reset(uint64_t id, uint64_t code) override { d_.resetStream(id, code); }
  void closeConnection(uint64_t code) override { d_.closeConnection(code); }
  bool isClosed() const override { return d_.isClosed(); }

 private:
  QuicTlsDriver& d_;
};

QuicTlsConfig clientConfig() {
  QuicTlsConfig cfg;
  cfg.host = "localhost";
  cfg.alpn = "h3";
  cfg.verify = false;
  return cfg;
}

void testNormalExchange() {
  std::string err;
  detail::TestQuicH3Server server;
  CHECK(server.start(err));

  QuicH3Client client("127.0.0.1", server.port(), clientConfig());
  CHECK(client.connect(err));
  CHECK(client.driver().handshakeConfirmed());
  CHECK(client.driver().alpn() == "h3");
  CHECK(!client.driver().peerTransportParams().empty());
  CHECK(waitUntil(serverHandshakeReady, &server, 2000));
  CHECK(server.alpn() == "h3");
  CHECK(server.clientTransportParamsReceived());
  bool pumpOk = true;
  for (int i = 0; i < 200 && !client.session().peerSettings().settingsReceived; ++i) {
    pumpOk = client.pump(10, err);
    if (!pumpOk) break;
  }
  CHECK(pumpOk);
  CHECK(waitUntil(serverSettingsReady, &server, 2000));
  CHECK(client.session().peerSettings().settingsReceived);

  h3::H3Request get;
  get.authority = "localhost";
  get.path = "/hello?a=1";
  h3::H3Response resp;
  CHECK(client.request(get, resp, err));
  CHECK(resp.status == 200 && resp.complete && resp.error.empty());
  CHECK(text(View(resp.body)) == "GET OK /hello?a=1");

  h3::H3Request post;
  post.method = "POST";
  post.authority = "localhost";
  post.path = "/submit";
  post.body = bytes("payload-123");
  CHECK(client.request(post, resp, err));
  CHECK(resp.status == 200 && resp.complete);
  CHECK(text(View(resp.body)) == "POST OK payload-123");

  const auto reqs = server.requests();
  CHECK(reqs.size() == 2);
  CHECK(reqs[0].method == "GET" && reqs[0].path == "/hello?a=1");
  CHECK(reqs[1].method == "POST" && reqs[1].body == bytes("payload-123"));
  CHECK(client.driver().packetsSent() > 0 && client.driver().packetsReceived() > 0);
  CHECK(server.packetsSent() > 0 && server.packetsReceived() > 0);

  client.close();
  server.stop();
  CHECK(server.closeCode() == h3::H3_NO_ERROR);
}

void testLossAndRecovery() {
  std::string err;
  detail::TestQuicH3Server server;
  CHECK(server.start(err));

  UdpQuicIO io(Role::Client);
  CHECK(io.bindLoopback(err));
  CHECK(io.setPeer("127.0.0.1", server.port(), err));
  LossyTransport lossy(io);
  lossy.armDrop(2);

  QuicTlsDriver driver(lossy, Role::Client);
  CHECK(driver.initClient(clientConfig(), err));
  CHECK(driver.handshake(err));
  CHECK(driver.handshakeConfirmed());
  CHECK(driver.alpn() == "h3");
  CHECK(waitUntil(serverHandshakeReady, &server, 2000));
  CHECK(driver.retransmits() > 0 || server.retransmits() > 0);
  CHECK(lossy.dropped() == 1);

  DriverStreamIO streamIo(driver);
  h3::H3ClientSession h3s(streamIo);
  CHECK(h3s.start(err));
  CHECK(driver.flush(err));
  bool pumpOk = true;
  for (int i = 0; i < 200 && !h3s.peerSettings().settingsReceived; ++i) {
    pumpOk = h3s.pump(err) && driver.pump(10, err) && driver.flush(err);
    if (!pumpOk) break;
  }
  CHECK(pumpOk);

  lossy.armDropNext();
  h3::H3Request req;
  req.authority = "localhost";
  req.path = "/lost-packet";
  const uint64_t id = h3s.submit(req, err);
  CHECK(id != h3::kInvalidStreamId);
  CHECK(driver.flush(err));
  h3::H3Response resp;
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(4);
  while (!h3s.takeResponse(id, resp) &&
         std::chrono::steady_clock::now() < deadline) {
    if (!h3s.pump(err) || !driver.pump(10, err) || !driver.flush(err)) break;
  }
  CHECK(resp.status == 200 && resp.complete);
  CHECK(text(View(resp.body)) == "GET OK /lost-packet");
  CHECK(driver.retransmits() > 0);
  CHECK(lossy.dropped() == 2);
  CHECK(server.requests().size() == 1);
  h3s.close();
  std::string ignored;
  driver.flush(ignored);
  server.stop();
}

}

int main() {
  testNormalExchange();
  testLossAndRecovery();
  std::printf("quic_e2e_test: %d checks passed\n", checks);
  return 0;
}
