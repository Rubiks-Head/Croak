#include "fastconnect.h"
#include "detail/loopback.h"
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <iostream>
#include <string>

namespace {

int gChecks = 0;
int gFailures = 0;

void check(bool ok, const char* expr, int line) {
  ++gChecks;
  if (!ok) {
    ++gFailures;
    std::cerr << "FAIL line " << line << ": " << expr << "\n";
  }
}

#define CHECK(expr) check((expr), #expr, __LINE__)

using namespace croak;
using namespace croak::fastconnect;

bool connectSocket(uint16_t port, detail::SocketTransport& out) {
  if (!detail::socketInit()) return false;
  out.sock = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (out.sock == detail::kInvalidSocket) return false;
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (::connect(out.sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) ==
      detail::kSocketError) {
    detail::socketClose(out.sock);
    out.sock = detail::kInvalidSocket;
    return false;
  }
  return true;
}

FastConnectResult runConnect(FastConnectClient& client, uint16_t port,
                             const FastConnectOptions& opts) {
  detail::SocketTransport transport(detail::kInvalidSocket);
  if (!connectSocket(port, transport)) {
    FastConnectResult failed;
    failed.error = "connect() to loopback failed";
    return failed;
  }
  FastConnectResult result = client.connect(transport, opts);
  detail::socketClose(transport.sock);
  transport.sock = detail::kInvalidSocket;
  return result;
}

void dump(const char* label, const FastConnectResult& r) {
  std::cout << "  " << label
            << ": ok=" << r.ok << " resumed=" << r.resumed
            << " tls=" << std::hex << r.tlsVersion << std::dec
            << " alpn=" << r.alpn
            << " eligible=" << r.earlyDataEligible
            << " sentEarly=" << r.sentInEarlyData
            << " earlyAccepted=" << r.earlyDataAccepted
            << " reason=" << r.earlyDataReason
            << " us=" << r.handshakeDurationUs
            << " flights=" << r.counters.clientWriteFlights
            << " rtToAppData=" << r.counters.roundTripsToAppData
            << " hsMsgs=" << r.counters.handshakeMessages
            << " certMsgs=" << r.counters.certificateMessages
            << " hsBytesIn=" << r.counters.clientHandshakeBytesIn
            << " earlyBytes=" << r.counters.earlyAppDataBytes
            << " respLen=" << r.response.size()
            << (r.error.empty() ? "" : (" error=" + r.error))
            << "\n";
}

int quicNoopSecret(SSL*, ssl_encryption_level_t, const SSL_CIPHER*, const uint8_t*, size_t) {
  return 1;
}
int quicNoopData(SSL*, ssl_encryption_level_t, const uint8_t*, size_t) { return 1; }
int quicNoopFlush(SSL*) { return 1; }
int quicNoopAlert(SSL*, ssl_encryption_level_t, uint8_t) { return 1; }

}

int main() {
  EVP_PKEY* key = nullptr;
  X509* cert = nullptr;
  const std::string caPem = detail::makeLoopbackCert(&key, &cert);
  CHECK(!caPem.empty() && key != nullptr && cert != nullptr);
  if (caPem.empty()) return 1;

  SessionTicketStore store(3600, 64);
  detail::LoopbackServer server;
  server.store = &store;
  server.binding = {CallbackBinding::kMagic, &store, {}};
  server.enableEarlyData = true;
  CHECK(server.start(key, cert, 0));
  if (server.listenSock == detail::kInvalidSocket) return 1;

  {
    detail::SocketTransport transport(detail::kInvalidSocket);
    CHECK(connectSocket(server.port, transport));
    TlsOptions tlsOpts;
    tlsOpts.host = "localhost";
    tlsOpts.alpn = "h2";
    tlsOpts.verify = true;
    tlsOpts.caPem = caPem;
    auto session = makeBoringSslSession(transport);
    CHECK(session->handshake(tlsOpts));
    CHECK(session->alpn() == "h2");
    const char req[] = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    CHECK(session->write(View(reinterpret_cast<const uint8_t*>(req), sizeof(req) - 1)));
    uint8_t buf[512];
    std::string baselineResp;
    int n = session->read(buf, sizeof(buf));
    while (n > 0) {
      baselineResp.append(reinterpret_cast<const char*>(buf), static_cast<size_t>(n));
      n = session->read(buf, sizeof(buf));
    }
    CHECK(baselineResp.find("FASTCONNECT-OK") != std::string::npos);
    detail::socketClose(transport.sock);
  }

  std::cout << "[1] TLS 1.3 resumption, 0-RTT and telemetry (port " << server.port << ")\n";
  FastConnectClient client(store, true, caPem);
  const CacheKey cacheKey = makeCacheKey("localhost", "h2", server.port);
  CHECK(cacheKey.str() == "localhost|h2|" + std::to_string(server.port));

  const FastConnectOptions getOpts{cacheKey, "GET", "/index", true};
  const FastConnectResult full = runConnect(client, server.port, getOpts);
  dump("full  ", full);
  CHECK(full.ok);
  CHECK(!full.resumed);
  CHECK(!full.sentInEarlyData);
  CHECK(!full.earlyDataAccepted);
  CHECK(full.tlsVersion == TLS1_3_VERSION);
  CHECK(full.alpn == "h2");
  CHECK(full.counters.certificateMessages >= 1);
  CHECK(full.counters.roundTripsToAppData == 1);
  CHECK(full.counters.earlyAppDataBytes == 0);
  CHECK(store.size() == 1);
  CHECK(server.resumedConnections == 0);
  Telemetry t = store.telemetry();
  CHECK(t.fullHandshakes == 1 && t.resumedHandshakes == 0);
  CHECK(t.newSessionCallbacks == 1);

  TicketEntry firstTicket;
  CHECK(store.peek(cacheKey, firstTicket));
  CHECK(firstTicket.earlyDataCapable);
  CHECK(firstTicket.ttlSec == 3600);
  CHECK(firstTicket.expiresAtMs > firstTicket.createdAtMs);

  const FastConnectResult resumedGet = runConnect(client, server.port, getOpts);
  dump("0-RTT ", resumedGet);
  CHECK(resumedGet.ok);
  CHECK(resumedGet.resumed);
  CHECK(resumedGet.earlyDataEligible);
  CHECK(resumedGet.sentInEarlyData);
  CHECK(resumedGet.earlyDataAccepted);
  CHECK(resumedGet.counters.roundTripsToAppData == 0);
  CHECK(resumedGet.counters.roundTripsToAppData < full.counters.roundTripsToAppData);
  CHECK(resumedGet.counters.earlyAppDataBytes > 0);
  CHECK(resumedGet.counters.certificateMessages == 0);
  CHECK(resumedGet.counters.handshakeMessages < full.counters.handshakeMessages);
  CHECK(resumedGet.counters.clientHandshakeBytesIn < full.counters.clientHandshakeBytesIn);
  CHECK(server.resumedConnections == 1);
  CHECK(server.earlyDataConnections == 1);
  CHECK(server.earlyDataPolicyViolations == 0);
  t = store.telemetry();
  CHECK(t.fullHandshakes == 1 && t.resumedHandshakes == 1);
  CHECK(t.newSessionCallbacks == 2);
  CHECK(t.earlyDataEligible == 1 && t.earlyDataAccepted == 1);
  CHECK(t.minHandshakeDurationUs > 0 && t.maxHandshakeDurationUs >= t.minHandshakeDurationUs);
  CHECK(t.avgHandshakeDurationUs() > 0);

  const FastConnectOptions postOpts{cacheKey, "POST", "/submit", true};
  const FastConnectResult resumedPost = runConnect(client, server.port, postOpts);
  dump("POST  ", resumedPost);
  CHECK(resumedPost.ok);
  CHECK(resumedPost.resumed);
  CHECK(!resumedPost.earlyDataEligible);
  CHECK(!resumedPost.sentInEarlyData);
  CHECK(!resumedPost.earlyDataAccepted);
  CHECK(resumedPost.counters.roundTripsToAppData == 1);
  CHECK(resumedPost.counters.earlyAppDataBytes == 0);
  CHECK(server.earlyDataConnections == 1);
  CHECK(server.earlyDataPolicyViolations == 0);
  t = store.telemetry();
  CHECK(t.fullHandshakes == 1 && t.resumedHandshakes == 2);
  CHECK(t.newSessionCallbacks == 3);
  CHECK(t.earlyDataBlocked == 1 && t.earlyDataAccepted == 1);

  std::cout << "  telemetry: full=" << t.fullHandshakes
            << " resumed=" << t.resumedHandshakes
            << " new_cb=" << t.newSessionCallbacks
            << " get_cb=" << t.getSessionCallbacks
            << " expired=" << t.expiredEvictions
            << " early_ok=" << t.earlyDataEligible
            << " early_blocked=" << t.earlyDataBlocked
            << " early_accepted=" << t.earlyDataAccepted
            << " avg_us=" << t.avgHandshakeDurationUs() << "\n";

  std::cout << "[2] Ticket expiry, key isolation, and callback hooks\n";
  uint64_t fakeMs = 100000;
  SessionTicketStore ttlStore(1, 16);
  ttlStore.setClock([&fakeMs] { return fakeMs; });
  detail::LoopbackServer ttlServer;
  ttlServer.store = &ttlStore;
  ttlServer.binding = {CallbackBinding::kMagic, &ttlStore, {}};
  ttlServer.enableEarlyData = false;
  CHECK(ttlServer.start(key, cert, 0));
  FastConnectClient ttlClient(ttlStore, true, caPem);
  const CacheKey ttlKey = makeCacheKey("localhost", "h2", ttlServer.port);
  const FastConnectOptions ttlOpts{ttlKey, "GET", "/", true};
  const FastConnectResult beforeExpiry = runConnect(ttlClient, ttlServer.port, ttlOpts);
  dump("ttl#1 ", beforeExpiry);
  CHECK(beforeExpiry.ok && !beforeExpiry.resumed);
  CHECK(ttlStore.size() == 1);
  TicketEntry ttlEntry;
  CHECK(ttlStore.peek(ttlKey, ttlEntry));
  CHECK(ttlEntry.expiresAtMs - ttlEntry.createdAtMs == 1000);
  fakeMs += 2000;
  CHECK(!ttlStore.peek(ttlKey, ttlEntry));
  ttlStore.prune();
  CHECK(ttlStore.size() == 0);
  CHECK(ttlStore.telemetry().expiredEvictions == 1);
  const FastConnectResult afterExpiry = runConnect(ttlClient, ttlServer.port, ttlOpts);
  dump("ttl#2 ", afterExpiry);
  CHECK(afterExpiry.ok && !afterExpiry.resumed);
  CHECK(ttlStore.telemetry().fullHandshakes == 2 &&
        ttlStore.telemetry().resumedHandshakes == 0);

  const CacheKey otherAlpn = makeCacheKey("localhost", "h3", server.port);
  const FastConnectResult other = runConnect(
      client, server.port, FastConnectOptions{otherAlpn, "GET", "/", true});
  dump("h3    ", other);
  CHECK(other.ok && !other.resumed && other.alpn.empty());

  SSL_CTX* probeCtx = SSL_CTX_new(TLS_client_method());
  CHECK(probeCtx != nullptr);
  TicketEntry ticket;
  CHECK(store.peek(cacheKey, ticket));
  SSL_SESSION* session = SSL_SESSION_from_bytes(
      ticket.sessionDer.data(), ticket.sessionDer.size(), probeCtx);
  CHECK(session != nullptr);
  if (session) {
    int copy = 1;
    SSL* probe = SSL_new(probeCtx);
    CHECK(probe != nullptr);
    CallbackBinding probeBinding{CallbackBinding::kMagic, &store, cacheKey};
    SSL_set_app_data(probe, &probeBinding);
    SSL_SESSION* found = SessionTicketStore::getSessionCallback(
        probe, ticket.sessionId.data(), static_cast<int>(ticket.sessionId.size()), &copy);
    std::cout << "  get_session_cb: found=" << (found != nullptr)
              << " copy=" << copy << " idLen=" << ticket.sessionId.size()
              << " storeSize=" << store.size() << "\n";
    CHECK(found != nullptr && copy == 0);
    SSL_SESSION_free(found);
    CHECK(store.telemetry().getSessionCallbacks >= 1);

    CHECK(evaluateEarlyDataEligibility(session, true, "GET").eligible);
    CHECK(evaluateEarlyDataEligibility(session, true, "HEAD").eligible);
    CHECK(!evaluateEarlyDataEligibility(session, true, "POST").eligible);
    CHECK(!evaluateEarlyDataEligibility(session, true, "PUT").eligible);
    CHECK(!evaluateEarlyDataEligibility(session, true, "DELETE").eligible);
    CHECK(!evaluateEarlyDataEligibility(session, true, "PATCH").eligible);
    CHECK(!evaluateEarlyDataEligibility(session, true, "OPTIONS").eligible);
    CHECK(!evaluateEarlyDataEligibility(session, true, "get").eligible);
    CHECK(!evaluateEarlyDataEligibility(session, true, "").eligible);
    CHECK(!evaluateEarlyDataEligibility(session, false, "GET").eligible);
    CHECK(!evaluateEarlyDataEligibility(nullptr, true, "GET").eligible);

    const SSL_QUIC_METHOD quicMethod = {quicNoopSecret, quicNoopSecret,
                                        quicNoopData, quicNoopFlush, quicNoopAlert};
    SSL* quic = SSL_new(probeCtx);
    CHECK(quic != nullptr);
    if (quic) {
      CHECK(SSL_set_quic_method(quic, &quicMethod) == 1);
      CHECK(configureQuicEarlyDataContext(
          quic, View(reinterpret_cast<const uint8_t*>("croak-quic-0rtt"), 15)));
      CHECK(applyEarlyDataPolicy(quic, session, store, true, "GET").eligible);
      CHECK(!applyEarlyDataPolicy(quic, session, store, true, "POST").eligible);
      CHECK(!earlyDataAccepted(quic) && !inEarlyData(quic));
    }
    SSL_free(quic);
    SSL_free(probe);
    SSL_SESSION_free(session);
  }
  SSL_CTX_free(probeCtx);

  std::cout << "[3] server: connections=" << server.connections
            << " resumed=" << server.resumedConnections
            << " early=" << server.earlyDataConnections
            << " policy_violations=" << server.earlyDataPolicyViolations
            << " last_error='" << server.lastError << "'\n";
  for (const auto& line : server.requestLog) std::cout << "  server: " << line << "\n";
  CHECK(server.lastError.empty());
  CHECK(server.earlyDataPolicyViolations == 0);

  ttlServer.stop();
  server.stop();
  EVP_PKEY_free(key);
  X509_free(cert);

  std::cout << "RESULT checks=" << gChecks << " failures=" << gFailures << "\n";
  return gFailures == 0 ? 0 : 1;
}
