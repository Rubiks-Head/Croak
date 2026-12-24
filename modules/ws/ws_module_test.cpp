
#include "ws.h"
#include "detail/tls_test.h"

#include <openssl/ssl.h>
#include <atomic>
#include <cctype>
#include <condition_variable>
#include <deque>
#include <future>
#include <iostream>
#include <memory>
#include <mutex>
#include <thread>

namespace {

using croak::ByteTransport;
using croak::Bytes;
using croak::TlsOptions;
using croak::View;
using namespace croak::ws;

int gPass = 0;
int gFail = 0;
bool gServerOk = true;

#define CHECK(cond, msg)                                                       \
  do {                                                                         \
    if (!(cond)) {                                                             \
      std::cerr << "FAIL [" << __LINE__ << "]: " << msg << "\n";               \
      ++gFail;                                                                 \
      return false;                                                            \
    }                                                                          \
    ++gPass;                                                                   \
  } while (0)

#define SCHECK(cond, msg)                                                      \
  do {                                                                         \
    if (!(cond)) {                                                             \
      std::cerr << "FAIL [server]: " << msg << "\n";                           \
      ++gFail;                                                                 \
      gServerOk = false;                                                       \
    } else {                                                                   \
      ++gPass;                                                                 \
    }                                                                          \
  } while (0)

struct Queue {
  std::mutex mu;
  std::condition_variable cv;
  std::deque<uint8_t> data;
  bool closed = false;
};

class Pipe final : public ByteTransport {
 public:
  Pipe(std::shared_ptr<Queue> in, std::shared_ptr<Queue> out)
      : in_(std::move(in)), out_(std::move(out)) {}
  bool send(View data) override {
    std::lock_guard<std::mutex> lk(out_->mu);
    if (out_->closed) return false;
    out_->data.insert(out_->data.end(), data.data, data.data + data.size);
    out_->cv.notify_all();
    return true;
  }
  int recv(uint8_t* dst, size_t max) override {
    std::unique_lock<std::mutex> lk(in_->mu);
    in_->cv.wait(lk, [&] { return !in_->data.empty() || in_->closed; });
    if (in_->data.empty()) return 0;
    const size_t n = std::min(max, in_->data.size());
    for (size_t i = 0; i < n; ++i) { dst[i] = in_->data.front(); in_->data.pop_front(); }
    return static_cast<int>(n);
  }

 private:
  std::shared_ptr<Queue> in_, out_;
};

struct PipePair {
  std::shared_ptr<Queue> c2s = std::make_shared<Queue>();
  std::shared_ptr<Queue> s2c = std::make_shared<Queue>();
  Pipe client{s2c, c2s};
  Pipe server{c2s, s2c};
  void close() {
    for (auto* q : {c2s.get(), s2c.get()}) {
      { std::lock_guard<std::mutex> lk(q->mu); q->closed = true; }
      q->cv.notify_all();
    }
  }
};

class TapTransport final : public ByteTransport {
 public:
  TapTransport(ByteTransport& inner, std::atomic<size_t>& bytes)
      : inner_(inner), bytes_(bytes) {}
  bool send(View data) override {
    if (!inner_.send(data)) return false;
    bytes_ += data.size;
    return true;
  }
  int recv(uint8_t* dst, size_t max) override { return inner_.recv(dst, max); }

 private:
  ByteTransport& inner_;
  std::atomic<size_t>& bytes_;
};

void injectFrame(ByteTransport& out, uint8_t b0, View payload, bool mask,
                 uint8_t lenForm = 0) {
  Bytes frame;
  frame.push_back(b0);
  const uint8_t maskBit = mask ? 0x80 : 0;
  if (lenForm == 126) {
    frame.push_back(maskBit | 126);
    frame.push_back(static_cast<uint8_t>(payload.size >> 8));
    frame.push_back(static_cast<uint8_t>(payload.size));
  } else if (lenForm == 127) {
    frame.push_back(maskBit | 127);
    const uint64_t n = payload.size;
    for (int s = 56; s >= 0; s -= 8) frame.push_back(static_cast<uint8_t>(n >> s));
  } else {
    frame.push_back(maskBit | static_cast<uint8_t>(payload.size));
  }
  static const uint8_t key[4] = {0x37, 0xfa, 0x21, 0x3d};
  if (mask) frame.insert(frame.end(), key, key + 4);
  for (size_t i = 0; i < payload.size; ++i) {
    frame.push_back(mask ? static_cast<uint8_t>(payload[i] ^ key[i & 3]) : payload[i]);
  }
  out.send(View(frame));
}

View str(const char* s) { return View(reinterpret_cast<const uint8_t*>(s), std::strlen(s)); }

using ServerBody = std::function<void(WsServer&, std::string&)>;

struct Fixture {
  std::thread serverThread;
  PipePair pipes;
  test::TestTls tlsCtx;
  std::unique_ptr<croak::TlsSession> cSession;
  std::unique_ptr<TlsSessionTransport> cTrans;
  std::unique_ptr<SslTransport> sTrans;
  SSL* sSsl = nullptr;
  std::atomic<size_t> clientBytes{0};
  std::unique_ptr<TapTransport> cTap;
  std::unique_ptr<WsClient> client;
  std::unique_ptr<WsServer> server;
  std::promise<bool> hsPromise;
  std::future<bool> hsFuture;
  std::string serverErr, clientErr;
  bool useTls = false;

  ~Fixture() { shutdown(); }

  bool start(bool tlsEnabled, const Config& cc, const Config& sc,
             const HandshakeOptions& opts, ServerBody body = nullptr) {
    useTls = tlsEnabled;
    gServerOk = true;
    if (tlsEnabled && !test::makeTestTls(tlsCtx, serverErr)) return false;
    hsFuture = hsPromise.get_future();
    serverThread = std::thread([this, sc, opts, body] {
      ByteTransport* wire = &pipes.server;
      if (useTls) {
        sSsl = test::newServerSsl(tlsCtx.serverCtx, pipes.server);
        if (!sSsl) { serverErr = "SSL_accept failed"; hsPromise.set_value(false); return; }
        sTrans = std::make_unique<SslTransport>(sSsl);
        wire = sTrans.get();
      }
      server = std::make_unique<WsServer>(*wire, sc);
      bool ok = server->handshake("/ws", opts, serverErr);
      hsPromise.set_value(ok);
      if (ok && body) body(*server, serverErr);
    });
    if (tlsEnabled) {
      cSession = croak::makeBoringSslSession(pipes.client);
      TlsOptions to;
      to.host = "localhost";
      to.verify = true;
      to.caPem = tlsCtx.caPem;
      to.alpn = "";
      if (!cSession->handshake(to)) {
        clientErr = "client TLS: " + cSession->lastError();
        hsFuture.get();
        shutdown();
        return false;
      }
      cTrans = std::make_unique<TlsSessionTransport>(*cSession);
      cTap = std::make_unique<TapTransport>(*cTrans, clientBytes);
    } else {
      cTap = std::make_unique<TapTransport>(pipes.client, clientBytes);
    }
    client = std::make_unique<WsClient>(*cTap, cc);
    const bool cOk = client->handshake("localhost", "/ws", opts, clientErr);
    const bool sOk = hsFuture.get();
    if (!cOk || !sOk) { shutdown(); return false; }
    return true;
  }

  void shutdown() {
    if (serverThread.joinable()) serverThread.join();
    pipes.close();
    client.reset(); server.reset(); cTap.reset(); cTrans.reset(); sTrans.reset(); cSession.reset();
    if (sSsl) { SSL_free(sSsl); sSsl = nullptr; }
  }
};

bool testUtilities() {
  CHECK(base64Encode(str("foobar")) == "Zm9vYmFy", "base64Encode");
  Bytes dec;
  CHECK(base64Decode("Zm9vYmFy", dec) && View(dec).equals("foobar"), "base64Decode");
  CHECK(acceptKey("dGhlIHNhbXBsZSBub25jZQ==") == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
        "RFC 6455 accept key vector");
  CHECK(validUtf8(str("hello \xf0\x9f\x90\xb8")), "valid UTF-8 emoji");
  CHECK(!validUtf8(str("\xc3\x28")), "invalid UTF-8 rejected");
  CHECK(!validUtf8(str("\xed\xa0\x80")), "UTF-8 surrogate rejected");
  CHECK(!validUtf8(str("\xc0\xaf")), "UTF-8 overlong rejected");
  CHECK(validCloseCode(1000) && validCloseCode(1007) && validCloseCode(1014) &&
        validCloseCode(3000) && validCloseCode(4001), "valid close codes");
  CHECK(!validCloseCode(1004) && !validCloseCode(1005) && !validCloseCode(1006) &&
        !validCloseCode(1015) && !validCloseCode(999) && !validCloseCode(5000),
        "invalid close codes rejected");
  return true;
}

bool testSession(bool tls) {
  Fixture f;
  Config cfg;
  HandshakeOptions opts;
  opts.origin = "https://example.test";
  opts.protocols = {"chat", "superchat"};
  opts.key = makeClientKey();
  CHECK(!opts.key.empty(), "client key generated");

  if (!f.start(tls, cfg, cfg, opts, [&](WsServer& srv, std::string& err) {
    SCHECK(srv.protocol() == "chat", "subprotocol negotiated");
    SCHECK(srv.deflateEnabled(), "permessage-deflate negotiated");
    Message m;

    for (int i = 0; i < 4; ++i) {
      SCHECK(srv.read(m, err), "read client message " + std::to_string(i));
      if (i == 0) SCHECK(m.opcode == 1 && m.payload.size() == 10, "text payload");
      if (i == 1) SCHECK(m.opcode == 2 && m.payload.size() == 200, "16-bit binary payload");
      if (i == 2) SCHECK(m.opcode == 2 && m.payload.size() == 70000, "64-bit binary payload");
      if (i == 3) SCHECK(m.opcode == 1 && View(m.payload).equals("fragmented-text-binary"),
                         "fragmented text reassembled");
      SCHECK(srv.sendFrame(m.opcode == 1 ? 1 : 2, View(m.payload)), "echo message");
    }

    SCHECK(srv.read(m, err) && m.opcode == 2 && m.payload.size() == 5000,
           "fragmented binary + interleaved ping");
    SCHECK(srv.pong(str("pong-body")), "server pong");

    SCHECK(srv.read(m, err) && m.opcode == 9 && View(m.payload).equals("ping-1"),
           "client ping");

    SCHECK(srv.read(m, err) && m.opcode == 1 && m.payload.size() == 8192, "deflate text");
    SCHECK(srv.sendText(View(m.payload)), "echo deflate text");

    SCHECK(srv.ping(str("ping-2")), "server ping");
    SCHECK(srv.read(m, err) && m.opcode == 10 && View(m.payload).equals("ping-2"),
           "client pong");

    SCHECK(srv.read(m, err) && m.opcode == 8 && m.closeCode == 1000 &&
           m.closeReason == "bye", "close code + reason");
    SCHECK(srv.close(1000, "bye"), "server close echo");
  })) { return false; }

  WsClient& client = *f.client;
  CHECK(client.protocol() == "chat", "client subprotocol");
  CHECK(client.deflateEnabled(), "client permessage-deflate");

  const Bytes binary200(200, 0x7e);
  Bytes binary64k(70000);
  for (size_t i = 0; i < binary64k.size(); ++i) binary64k[i] = static_cast<uint8_t>(i * 31 + 7);
  CHECK(client.sendText(str("hello \xf0\x9f\x90\xb8")), "send UTF-8 text");
  CHECK(client.sendBinary(View(binary200)), "send 16-bit binary");
  CHECK(client.sendBinary(View(binary64k)), "send 64-bit binary");
  CHECK(client.sendFragmented(1, str("fragmented-text-binary"), 7), "send fragmented text");

  Bytes fragBin(5000);
  for (size_t i = 0; i < fragBin.size(); ++i) fragBin[i] = static_cast<uint8_t>(i & 0xff);
  CHECK(client.sendFragmented(2, View(fragBin), 900), "send fragmented binary");
  CHECK(client.ping(str("ping-1")), "send ping");

  Message m;
  std::string err;
  for (int i = 0; i < 4; ++i) {
    CHECK(client.read(m, err), "read echoed message " + std::to_string(i));
    if (i == 0) CHECK(m.opcode == 1 && View(m.payload).equals("hello \xf0\x9f\x90\xb8"), "echo text");
    if (i == 1) CHECK(m.opcode == 2 && m.payload == binary200, "echo 16-bit binary");
    if (i == 2) CHECK(m.opcode == 2 && m.payload == binary64k, "echo 64-bit binary");
    if (i == 3) CHECK(m.opcode == 1 && View(m.payload).equals("fragmented-text-binary"), "echo fragmented");
  }
  CHECK(client.read(m, err) && m.opcode == 10 && View(m.payload).equals("pong-body"),
        "pong during fragmented binary");
  CHECK(client.read(m, err) && m.opcode == 10 && View(m.payload).equals("ping-1"),
        "auto-pong on client ping");
  const size_t before = f.clientBytes.load();
  const Bytes compressible(8192, 'A');
  CHECK(client.sendText(View(compressible)), "send compressible text");
  CHECK(f.clientBytes.load() - before < 200, "deflate compressed payload on wire");
  CHECK(client.read(m, err) && m.opcode == 1 && m.payload.size() == 8192, "deflate echo");
  CHECK(client.read(m, err) && m.opcode == 9 && View(m.payload).equals("ping-2"),
        "server ping");
  CHECK(client.close(1000, "bye"), "client clean close");
  CHECK(client.read(m, err) && m.opcode == 8 && m.closeCode == 1000,
        "received close echo");
  CHECK(!client.read(m, err) && client.closed(), "closed after close handshake");
  f.shutdown();
  CHECK(gServerOk && f.serverErr.empty(), "server assertions " + f.serverErr);
  return true;
}

bool testRawFrameRejection(uint8_t b0, View payload, bool mask, uint8_t lenForm,
                           Error expected, const char* label) {
  Config sc;
  sc.maxMessageBytes = 1024;
  sc.permessageDeflate = false;
  Fixture f;
  HandshakeOptions opts;
  opts.permessageDeflate = false;
  if (!f.start(false, Config{}, sc, opts, [&](WsServer& srv, std::string& err) {
    Message m;
    SCHECK(!srv.read(m, err), std::string(label) + " rejected");
    SCHECK(srv.lastError() == expected,
           std::string(label) + " error=" + errorText(srv.lastError()) +
               " expected=" + errorText(expected));
    SCHECK(srv.closed(), std::string(label) + " marked closed");
  })) return false;
  injectFrame(f.pipes.client, b0, payload, mask, lenForm);
  f.shutdown();
  CHECK(gServerOk, std::string("protocol rejection: ") + label);
  return true;
}

bool testProtocolErrors() {
  CHECK(testRawFrameRejection(0x81, str("unmasked"), false, 0, Error::Protocol,
                              "bad masking"), "bad masking");
  CHECK(testRawFrameRejection(0x81, str("\xc3\x28"), true, 0, Error::BadUtf8,
                              "invalid utf8"), "invalid UTF-8");
  CHECK(testRawFrameRejection(0xa1, str("rsv2"), true, 0, Error::Protocol,
                              "reserved bits"), "reserved bits");
  CHECK(testRawFrameRejection(0xc1, str("rsv1"), true, 0, Error::Protocol,
                              "rsv1 without deflate"), "rsv1 without deflate");
  CHECK(testRawFrameRejection(0x81, Bytes(2000, 'x'), true, 126, Error::TooLarge,
                              "oversized frame"), "oversized frame");
  CHECK(testRawFrameRejection(0x88, Bytes{0x03, 0xed}, true, 0, Error::BadCloseCode,
                              "close code 1005"), "bad close code");
  CHECK(testRawFrameRejection(0x88, Bytes{0x03, 0xe8, 0xff}, true, 0, Error::BadUtf8,
                              "close reason utf8"), "bad close reason UTF-8");
  CHECK(testRawFrameRejection(0x80, str("orphan continuation"), true, 0, Error::Protocol,
                              "orphan continuation"), "orphan continuation");
  CHECK(testRawFrameRejection(0x09, str("fragmented ping"), true, 0, Error::Protocol,
                              "fragmented control"), "fragmented control frame");
  CHECK(testRawFrameRejection(0x81, str("short"), true, 126, Error::Protocol,
                              "non-minimal length"), "non-minimal 16-bit length");
  return true;
}

bool testHandshakeFailures() {

  Fixture f;
  std::thread rogue([&] {
    Bytes head;
    uint8_t tmp[4096];
    for (;;) {
      const int n = f.pipes.server.recv(tmp, sizeof(tmp));
      if (n <= 0) break;
      head.insert(head.end(), tmp, tmp + n);
      if (head.size() >= 4 && head[head.size() - 4] == '\r' &&
          head[head.size() - 3] == '\n' && head[head.size() - 2] == '\r' &&
          head[head.size() - 1] == '\n') break;
    }
    f.pipes.server.send(str("HTTP/1.1 101 Switching Protocols\r\n"
                            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                            "Sec-WebSocket-Accept: wrong\r\n\r\n"));
  });
  WsClient c(f.pipes.client);
  HandshakeOptions o;
  o.key = makeClientKey();
  CHECK(!c.handshake("localhost", "/ws", o, f.clientErr), "bad accept rejected");
  CHECK(c.lastError() == Error::Handshake, "handshake error class");
  rogue.join();
  f.pipes.close();
  return true;
}

}

int main() {
  const bool ok = testUtilities() &&
                  testSession(false) &&
                  testSession(true) &&
                  testProtocolErrors() &&
                  testHandshakeFailures();
  std::cout << "ws_module_test: " << gPass << " passed, " << gFail << " failed ("
            << (ok ? "ALL PASS" : "FAILURE") << ")\n";
  return ok ? 0 : 1;
}
