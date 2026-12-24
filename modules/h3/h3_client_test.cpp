#include "h3_client.h"
#include "test_support/fake_h3.h"
#include <openssl/opensslv.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

using namespace croak;
using namespace croak::h3;
using namespace croak::h3::test;

namespace {

int checks = 0;
#define CHECK(x) do { ++checks; if (!(x)) { \
  std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); std::abort(); } \
} while (0)

void exchange(H3ClientSession& client, FakeH3Server& server, int rounds = 8) {
  for (int i = 0; i < rounds; ++i) {
    server.pump();
    std::string error;
    if (!client.pump(error)) {
      std::fprintf(stderr, "pump failed: %s\n", error.c_str());
      std::abort();
    }
  }
}

std::string asString(const Bytes& b) {
  return std::string(reinterpret_cast<const char*>(b.data()), b.size());
}

bool hasHeader(const std::vector<H3Header>& headers, const char* name,
               const char* value) {
  for (const auto& h : headers) {
    if (h.name == name && h.value == value) return true;
  }
  return false;
}

H3Request getRequest(const char* path) {
  H3Request r;
  r.method = "GET";
  r.scheme = "https";
  r.authority = "example.test";
  r.path = path;
  return r;
}

void testSettings() {
  FakeH3IO io;
  H3ClientSession client(io);
  FakeH3Server server(io);
  std::string error;
  CHECK(client.start(error));
  CHECK(error.empty());
  exchange(client, server);

  CHECK(server.receivedClientSettings());
  CHECK(server.clientSettings().headerTableSize == 4096);
  CHECK(server.clientSettings().maxFieldSectionSize == 65536);
  CHECK(server.clientSettings().enableConnectProtocol);
  CHECK(client.peerSettings().settingsReceived);
  CHECK(client.peerSettings().headerTableSize == 4096);
  CHECK(client.peerSettings().maxFieldSectionSize == 65536);
  CHECK(client.peerSettings().enableConnectProtocol);
  CHECK(client.controlStreamId() == 2);
  CHECK(client.qpackEncoderStreamId() == 6);
  CHECK(client.qpackDecoderStreamId() == 10);
  CHECK(!io.closeCode());
}

void testGetPostAndCredits() {
  FakeH3IO io;
  H3ClientSession client(io);
  FakeH3Server server(io);
  exchange(client, server);

  std::string error;
  const uint64_t getStream = client.submit(getRequest("/hello"), error);
  CHECK(getStream != kInvalidStreamId && error.empty());
  CHECK(client.availableCredit(getStream) < 4 * 65536);
  exchange(client, server);
  H3Response resp;
  CHECK(client.takeResponse(getStream, resp));
  CHECK(resp.status == 200);
  CHECK(asString(resp.body) == "hello:/hello");
  CHECK(hasHeader(resp.headers, "content-type", "text/plain"));
  CHECK(hasHeader(resp.headers, "x-croak", "ok"));
  CHECK(server.request(getStream).method == "GET");
  CHECK(client.activeRequests() == 0);

  H3Request post = getRequest("/submit");
  post.method = "POST";
  post.headers.push_back({"content-type", "text/plain"});
  const char* payload = "payload=42";
  const auto* p = reinterpret_cast<const uint8_t*>(payload);
  post.body.assign(p, p + std::strlen(payload));
  const uint64_t postStream = client.submit(post, error);
  CHECK(postStream != kInvalidStreamId);
  exchange(client, server);
  CHECK(server.request(postStream).method == "POST");
  CHECK(asString(server.request(postStream).body) == "payload=42");
  CHECK(client.takeResponse(postStream, resp));
  CHECK(resp.status == 200 && asString(resp.body) == "posted:payload=42");
}

void testMultiplexing() {
  FakeH3IO io;
  H3ClientSession client(io);
  FakeH3Server server(io);
  exchange(client, server);

  std::string error;
  const uint64_t a = client.submit(getRequest("/first"), error);
  const uint64_t b = client.submit(getRequest("/second"), error);
  CHECK(a == 0 && b == 4);
  CHECK(client.activeRequests() == 2);
  exchange(client, server);
  H3Response ra, rb;
  CHECK(client.takeResponse(b, rb));
  CHECK(client.takeResponse(a, ra));
  CHECK(asString(ra.body) == "hello:/first");
  CHECK(asString(rb.body) == "hello:/second");

  const uint64_t slow = client.submit(getRequest("/slow"), error);
  const uint64_t fast = client.submit(getRequest("/slow"), error);
  CHECK(slow == 8 && fast == 12);
  exchange(client, server, 4);
  server.respond(fast, 201, "fast-reply", {{"x-order", "first"}});
  server.respond(slow, 200, "slow-reply", {{"x-order", "second"}});
  exchange(client, server);
  H3Response r1, r2;
  CHECK(client.takeResponse(fast, r1));
  CHECK(client.takeResponse(slow, r2));
  CHECK(r1.status == 201 && asString(r1.body) == "fast-reply");
  CHECK(hasHeader(r1.headers, "x-order", "first"));
  CHECK(r2.status == 200 && asString(r2.body) == "slow-reply");
  CHECK(hasHeader(r2.headers, "x-order", "second"));
}

void testTrailers() {
  FakeH3IO io;
  H3ClientSession client(io);
  FakeH3Server server(io);
  exchange(client, server);
  std::string error;
  const uint64_t id = client.submit(getRequest("/trailers"), error);
  CHECK(id != kInvalidStreamId);
  exchange(client, server);
  H3Response resp;
  CHECK(client.takeResponse(id, resp));
  CHECK(resp.status == 200 && asString(resp.body) == "trailer-body");
  CHECK(resp.trailers.size() == 1);
  CHECK(hasHeader(resp.trailers, "x-checksum", "abc"));
}

void testGoAway() {
  FakeH3IO io;
  H3ClientSession client(io);
  FakeH3Server server(io);
  exchange(client, server);
  std::string error;
  const uint64_t id = client.submit(getRequest("/inflight"), error);
  CHECK(id == 0);
  const uint64_t rejected = client.submit(getRequest("/slow"), error);
  CHECK(rejected == 4);
  exchange(client, server);
  H3Response resp;
  CHECK(client.takeResponse(id, resp));
  CHECK(resp.status == 200);

  server.sendGoAway(0);
  exchange(client, server);
  H3Response rejResp;
  CHECK(client.takeResponse(rejected, rejResp));
  CHECK(!rejResp.error.empty());
  CHECK(client.goAwayReceived());
  CHECK(client.goAwayStreamId() == 0);
  CHECK(client.submit(getRequest("/after-goaway"), error) == kInvalidStreamId);
  CHECK(!error.empty());
  client.close();
  CHECK(io.closeCode() == H3_NO_ERROR);
}

void testQpackDynamicRoundTrip() {
  FakeH3IO io;
  H3ClientSession client(io);
  FakeH3Server server(io);
  exchange(client, server);
  std::string error;

  const Bytes ins = client.qpackEncoder().insertLiteral("x-client-dyn",
                                                        "token-7");
  CHECK(!ins.empty());
  CHECK(client.sendQpackEncoderInstruction(ins, error));
  exchange(client, server, 10);
  CHECK(server.clientInsertCount() == 1);

  H3Request req = getRequest("/check-dyn");
  req.headers.push_back({"x-client-dyn", "token-7"});
  const uint64_t sid = client.submit(req, error);
  CHECK(sid != kInvalidStreamId);

  const Bytes& wire = io.serverStream(sid).fromClient;
  CHECK(wire.size() > 3 && wire[0] == 0x01);

  CHECK(wire[2] == 0x02 && wire[3] == 0x00);
  exchange(client, server);
  CHECK(server.request(sid).path == "/check-dyn");
  bool echoed = false;
  for (const auto& h : server.request(sid).headers) {
    if (h.name == "x-client-dyn" && h.value == "token-7") echoed = true;
  }
  CHECK(echoed);
  H3Response resp;
  CHECK(client.takeResponse(sid, resp));
  CHECK(resp.status == 200);

  server.enableServerDynamicTable(4096);
  CHECK(!server.serverInsertStaticName(53, "application/x-croak").empty());
  CHECK(!server.serverInsertLiteral("x-dyn-token", "croak-xyz").empty());
  CHECK(server.serverInsertCount() == 2);
  exchange(client, server, 10);
  CHECK(client.qpackDecoder().table().insertCount() == 2);
  bool sawInc = false;
  for (const auto& d : server.decoderAcks()) {
    if (d.kind == qpack::DecoderInstruction::Kind::InsertCountInc &&
        d.value == 2) {
      sawInc = true;
    }
  }
  CHECK(sawInc);

  const uint64_t dynStream = client.submit(getRequest("/dynamic"), error);
  CHECK(dynStream != kInvalidStreamId);
  exchange(client, server, 10);
  H3Response dynResp;
  CHECK(client.waitForResponse(dynStream, dynResp, error));
  CHECK(dynResp.status == 200);
  CHECK(asString(dynResp.body) == "dynamic-body");
  CHECK(hasHeader(dynResp.headers, "content-type", "application/x-croak"));
  CHECK(hasHeader(dynResp.headers, "x-dyn-token", "croak-xyz"));
  bool sawAck = false;
  for (const auto& d : server.decoderAcks()) {
    if (d.kind == qpack::DecoderInstruction::Kind::SectionAck &&
        d.value == dynStream) {
      sawAck = true;
    }
  }
  CHECK(sawAck);
}

void testQpackPostBasePositiveDelta() {
  qpack::Encoder enc(4096);
  qpack::Decoder dec(4096);
  std::string error;
  Bytes instructions;
  append(instructions, enc.setCapacity(4096));
  append(instructions, enc.insertLiteral("x-pb", "v0"));
  append(instructions, enc.insertLiteral("x-pb", "v1"));
  append(instructions, enc.insertLiteral("x-pb", "v2"));
  CHECK(dec.feedEncoderStream(View(instructions), error));
  CHECK(dec.table().insertCount() == 3);

  const uint8_t block[] = {0x04, 0x80, 0x10};
  std::vector<H3Header> out;
  bool blocked = false, ackRequired = false;
  CHECK(dec.decodeFieldSection(View(block, sizeof(block)), out, blocked,
                               ackRequired, error));
  CHECK(!blocked && ackRequired);
  CHECK(out.size() == 1 && out[0].name == "x-pb" && out[0].value == "v2");
}

}

int main() {
  CHECK(std::strstr(OpenSSL_version(OPENSSL_VERSION), "BoringSSL") != nullptr);
  std::setvbuf(stdout, nullptr, _IONBF, 0);
  std::printf("[settings]\n"); testSettings();
  std::printf("[get/post]\n"); testGetPostAndCredits();
  std::printf("[multiplex]\n"); testMultiplexing();
  std::printf("[trailers]\n"); testTrailers();
  std::printf("[goaway]\n"); testGoAway();
  std::printf("[qpack-dynamic]\n"); testQpackDynamicRoundTrip();
  std::printf("[qpack-post-base]\n"); testQpackPostBasePositiveDelta();
  std::printf("h3_client_test: %d checks passed\n", checks);
  return 0;
}
