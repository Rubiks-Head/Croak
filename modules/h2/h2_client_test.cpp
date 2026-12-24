#include "h2_client.h"
#include "detail/fake_server.h"
#include "hpack/hpack.h"
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

using namespace croak;
using namespace croak::h2;
using namespace croak::h2::test;
using hpack::viewOf;

namespace {

int checks = 0;
#define CHECK(x) do { ++checks; if (!(x)) { std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); std::abort(); } } while (0)

Bytes fromHex(const char* s) {
  auto nibble = [](char c) -> uint8_t {
    if (c >= '0' && c <= '9') return uint8_t(c - '0');
    return uint8_t(c - 'a' + 10);
  };
  Bytes out;
  for (size_t i = 0; s[i] && s[i + 1]; i += 2)
    out.push_back(uint8_t((nibble(s[i]) << 4) | nibble(s[i + 1])));
  return out;
}

void testHpackPrimitives() {

  CHECK(hpack::staticEntry(1).name == std::string(":authority"));
  CHECK(hpack::staticEntry(2).name == std::string(":method") &&
        std::strcmp(hpack::staticEntry(2).value, "GET") == 0);
  CHECK(hpack::staticEntry(3).value == std::string("POST"));
  CHECK(hpack::staticEntry(8).name == std::string(":status") &&
        std::strcmp(hpack::staticEntry(8).value, "200") == 0);
  CHECK(std::strcmp(hpack::staticEntry(16).value, "gzip, deflate") == 0);
  CHECK(std::strcmp(hpack::staticEntry(61).name, "www-authenticate") == 0);

  Bytes i1, i2, i3;
  hpack::encodeInt(i1, 0x20, 5, 10);
  hpack::encodeInt(i2, 0x20, 5, 1337);
  hpack::encodeInt(i3, 0x00, 8, 42);
  CHECK(i1.size() == 1 && i1[0] == 0x2a);
  CHECK(i2.size() == 3 && i2[0] == 0x3f && i2[1] == 0x9a && i2[2] == 0x0a);
  CHECK(i3.size() == 1 && i3[0] == 0x2a);
  uint64_t val = 0;
  View v(i2);
  CHECK(hpack::decodeInt(v, 5, val) && val == 1337 && v.empty());
  v = View(i1);
  CHECK(hpack::decodeInt(v, 5, val) && val == 10);
  const Bytes tooLong = {0x3f, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00};
  v = View(tooLong);
  CHECK(!hpack::decodeInt(v, 5, val));

  CHECK(hpack::huffmanEncode(viewOf("www.example.com")) == fromHex("f1e3c2e5f23a6ba0ab90f4ff"));
  CHECK(hpack::huffmanEncode(viewOf("no-cache")) == fromHex("a8eb10649cbf"));
  CHECK(hpack::huffmanEncode(viewOf("custom-key")) == fromHex("25a849e95ba97d7f"));
  CHECK(hpack::huffmanEncode(viewOf("custom-value")) == fromHex("25a849e95bb8e8b4bf"));
  Bytes all;
  for (int i = 0; i <= 256; ++i) all.push_back(static_cast<uint8_t>(i));
  const Bytes allHuff = hpack::huffmanEncode(View(all));
  std::string decoded;
  CHECK(hpack::huffmanDecode(View(allHuff), decoded));
  CHECK(decoded.size() == all.size() && std::memcmp(decoded.data(), all.data(), all.size()) == 0);
  const Bytes badEos = fromHex("3fffffff");
  CHECK(!hpack::huffmanDecode(View(badEos), decoded));
  const Bytes badPad = {0x00};
  CHECK(!hpack::huffmanDecode(View(badPad), decoded));

  hpack::Encoder enc(4096, true);
  hpack::Decoder dec(4096);
  hpack::Headers out;
  const Bytes b1 = enc.encode({{":method", "GET"}, {":scheme", "http"},
                               {":path", "/"}, {":authority", "www.example.com"}});
  CHECK(b1 == fromHex("828684418cf1e3c2e5f23a6ba0ab90f4ff"));
  out.clear();
  CHECK(dec.decode(View(b1), out) && out.size() == 4);
  CHECK(out[3].first == ":authority" && out[3].second == "www.example.com");
  CHECK(enc.dynamicSize() == 57 && dec.dynamicSize() == 57);

  const Bytes b2 = enc.encode({{":method", "GET"}, {":scheme", "http"},
                               {":path", "/"}, {":authority", "www.example.com"},
                               {"cache-control", "no-cache"}});
  CHECK(b2 == fromHex("828684be5886a8eb10649cbf"));
  out.clear();
  CHECK(dec.decode(View(b2), out) && out.size() == 5);
  CHECK(enc.dynamicSize() == 110 && dec.dynamicSize() == 110);

  const Bytes b3 = enc.encode({{":method", "GET"}, {":scheme", "https"},
                               {":path", "/index.html"}, {":authority", "www.example.com"},
                               {"custom-key", "custom-value"}});
  CHECK(b3 == fromHex("828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf"));
  out.clear();
  CHECK(dec.decode(View(b3), out) && out.size() == 5);
  CHECK(out[4].first == "custom-key" && out[4].second == "custom-value");
  CHECK(enc.dynamicSize() == 164 && dec.dynamicSize() == 164);

  hpack::Encoder e2(256, true);
  hpack::Decoder d2(256);
  const hpack::Headers resp1 = {{":status", "302"}, {"cache-control", "private"},
      {"date", "Mon, 21 Oct 2013 20:13:21 GMT"}, {"location", "https://www.example.com"}};
  const Bytes r1 = e2.encode(resp1);
  CHECK(r1 == fromHex("488264025885aec3771a4b6196d07abe941054d444a8200595040b8166"
                      "e082a62d1bff6e919d29ad171863c78f0b97c8e9ae82ae43d3"));
  out.clear();
  CHECK(d2.decode(View(r1), out) && out == resp1);
  CHECK(e2.dynamicSize() == 222);
  const hpack::Headers resp2 = {{":status", "307"}, {"cache-control", "private"},
      {"date", "Mon, 21 Oct 2013 20:13:21 GMT"}, {"location", "https://www.example.com"}};
  const Bytes r2 = e2.encode(resp2);
  CHECK(r2 == fromHex("4883640effc1c0bf"));
  out.clear();
  CHECK(d2.decode(View(r2), out) && out == resp2);
  CHECK(e2.dynamicSize() == 222 && e2.dynamicCount() == 4);
  e2.setMaxTableSize(64);
  CHECK(e2.dynamicSize() <= 64);
  const Bytes r3 = e2.encode({{":status", "200"}});
  CHECK(r3[0] == 0x3f && r3[1] == 0x21 && r3[2] == 0x88);
  out.clear();
  CHECK(d2.decode(View(r3), out) && out.size() == 1 && out[0].second == "200");

  const Bytes sens = enc.encode({{"authorization", "Bearer tok"}});
  CHECK(sens[0] == 0x10);
  out.clear();
  CHECK(dec.decode(View(sens), out) && out.size() == 1 && out[0].first == "authorization");
  CHECK(enc.dynamicCount() == 3);
  const Bytes badIndex = {0xff, 0x7f};
  out.clear();
  CHECK(!dec.decode(View(badIndex), out));
}

void testH2Client() {
  Pipe c2s, s2c;
  DirectionalIO clientIO{s2c, c2s};
  FakeServer server(c2s, s2c);
  std::thread serverThread([&] { server.run(); });

  H2Options opts;
  opts.headerTableSize = 4096;
  opts.initialWindowSize = 65535;
  opts.maxFrameSize = 16384;
  opts.huffman = true;
  H2Client client(clientIO, opts);
  std::string err;

  CHECK(client.connect(err));
  CHECK(server.prefaceOk);
  CHECK(client.peerInitialWindowSize() == 64);
  CHECK(client.peerHeaderTableSize() == 4096);
  CHECK(client.peerMaxFrameSize() == 16384);

  H2Request get1;
  get1.method = "GET";
  get1.scheme = "https";
  get1.authority = "example.test";
  get1.path = "/get";
  get1.headers = {{"cache-control", "no-cache"}, {"x-custom", "hello-h2"}};
  H2Response r1;
  CHECK(client.request(get1, r1, err));
  CHECK(r1.status == 200 && r1.complete && !r1.reset);
  CHECK(r1.headers.size() == 4);
  CHECK(r1.headers[0] == hpack::Header("content-type", "text/plain"));
  CHECK(r1.headers[1] == hpack::Header("x-order", "first"));
  CHECK(r1.headers[2] == hpack::Header("x-order", "second"));
  CHECK(r1.headers[3] == hpack::Header("x-echo", "hello-h2"));
  CHECK(r1.body.size() == 250 && r1.body[0] == 'G' && r1.body[249] == 'G');
  CHECK(r1.trailers.size() == 1 && r1.trailers[0] == hpack::Header("x-checksum", "deadbeef"));
  CHECK(server.requests[1].headers[0] == hpack::Header(":method", "GET"));
  CHECK(server.requests[1].headers[3] == hpack::Header(":path", "/get"));
  CHECK(server.requests[1].headers[5] == hpack::Header("x-custom", "hello-h2"));
  CHECK(client.ping(viewOf("abcdefgh"), err));
  while (!client.pingAckReceived()) CHECK(client.pump(err));
  CHECK(str(client.lastPingAck()) == "abcdefgh");

  Bytes postBody(200, 'P');
  H2Request post;
  post.method = "POST";
  post.authority = "example.test";
  post.path = "/post";
  post.headers = {{"content-type", "application/octet-stream"}};
  post.body = View(postBody);
  const uint32_t sid3 = client.submit(post, err);
  if (sid3 == 0) std::fprintf(stderr, "POST submit error: %s\n", err.c_str());
  CHECK(sid3 == 3);
  while (!(client.response(3)->complete || client.response(3)->reset))
    CHECK(client.pump(err));
  CHECK(server.requests[3].body == postBody);
  CHECK(server.connWindowUpdates >= 3 && server.streamWindowUpdates >= 3);
  CHECK(client.response(3)->status == 201);
  CHECK(client.response(3)->headers.size() == 1 &&
        client.response(3)->headers[0] == hpack::Header("x-received", "200"));
  CHECK(client.response(3)->body.empty());

  H2Request getA, getB;
  getA.authority = getB.authority = "example.test";
  getA.path = "/a";
  getB.path = "/b";
  CHECK(client.submit(getA, err) == 5);
  CHECK(client.submit(getB, err) == 7);
  CHECK(client.waitAll(err));
  CHECK(client.response(5)->status == 202);
  CHECK(client.response(5)->headers.size() == 1);
  CHECK(client.response(5)->headers[0] == hpack::Header("x-seq", "five"));
  CHECK(str(View(client.response(5)->body)) == std::string(32, '5'));
  CHECK(client.response(7)->status == 200);
  CHECK(client.response(7)->headers.size() == 2);
  CHECK(client.response(7)->headers[0].first == "x-big");
  CHECK(client.response(7)->headers[0].second.size() == 20000);
  CHECK(client.response(7)->headers[1] == hpack::Header("x-seq", "seven"));
  CHECK(str(View(client.response(7)->body)) == std::string(64, '7'));

  H2Request getReset;
  getReset.authority = "example.test";
  getReset.path = "/reset";
  CHECK(client.submit(getReset, err) == 9);
  while (!client.goawayReceived()) CHECK(client.pump(err));
  CHECK(client.response(9)->reset);
  CHECK(client.response(9)->resetCode == uint32_t(ErrorCode::Cancel));
  CHECK(client.goawayLastStreamId() == 9 && client.goawayError() == 0);
  CHECK(client.goAway(9, uint32_t(ErrorCode::NoError), viewOf("ack-bye"), err));

  H2Request getCancel;
  getCancel.authority = "example.test";
  getCancel.path = "/cancel";
  CHECK(client.submit(getCancel, err) == 11);
  CHECK(client.resetStream(11, uint32_t(ErrorCode::Cancel), err));

  serverThread.join();
  CHECK(server.settingsAck);
  CHECK(server.pingAck);
  CHECK(server.clientGoAway);
  CHECK(server.goawayLastId == 9 && server.goawayDebug == "ack-bye");
  CHECK(server.priorityFrames == 0);
  CHECK(server.rstStreamId == 11 && server.rstStreamCode == uint32_t(ErrorCode::Cancel));
  CHECK(client.framesSent() > 10 && client.framesReceived() > 10);
  CHECK(client.allComplete());
}

struct ScriptedIO : H2IO {
  Bytes in;
  Bytes out;
  size_t pos = 0;
  size_t read(uint8_t* dst, size_t max) override {
    if (pos >= in.size()) return 0;
    const size_t n = max < in.size() - pos ? max : in.size() - pos;
    std::memcpy(dst, in.data() + pos, n);
    pos += n;
    return n;
  }
  bool write(View data) override {
    out.insert(out.end(), data.data, data.data + data.size);
    return true;
  }
  bool hasFrameType(uint8_t type) const {
    size_t off = 0;
    while (off + 9 <= out.size()) {
      const uint32_t len = (uint32_t(out[off]) << 16) | (uint32_t(out[off + 1]) << 8) |
                           uint32_t(out[off + 2]);
      if (out[off + 3] == type) return true;
      off += 9 + len;
    }
    return false;
  }
};

void testPriorityIgnored() {
  ScriptedIO io;
  append(io.in, encodeFrame(uint8_t(FrameType::Settings), 0, 0, {}));
  const Bytes prio1 = {0x80, 0x00, 0x00, 0x00, 0x20};
  append(io.in, encodeFrame(uint8_t(FrameType::Priority), 0, 1, View(prio1)));
  const Bytes prio0 = {0x00, 0x00, 0x00, 0x00, 0x10};
  append(io.in, encodeFrame(uint8_t(FrameType::Priority), 0, 0, View(prio0)));
  hpack::Encoder enc(4096, true);
  const Bytes block = enc.encode({{":status", "200"}, {"x-priority", "ignored"}});
  append(io.in, encodeFrame(uint8_t(FrameType::Headers),
                            uint8_t(FrameFlags::EndHeaders) | uint8_t(FrameFlags::EndStream),
                            1, View(block)));
  H2Client client(io);
  std::string err;
  CHECK(client.connect(err));
  H2Request req;
  req.authority = "example.test";
  req.path = "/priority";
  CHECK(client.submit(req, err) == 1);
  CHECK(client.pump(err) && client.pump(err) && client.pump(err));
  const H2Response* r = client.response(1);
  CHECK(r && r->complete && !r->reset && r->status == 200);
  CHECK(r->headers.size() == 1 && r->headers[0] == hpack::Header("x-priority", "ignored"));
  CHECK(!io.hasFrameType(uint8_t(FrameType::RstStream)) &&
        !io.hasFrameType(uint8_t(FrameType::GoAway)));

  ScriptedIO bad;
  append(bad.in, encodeFrame(uint8_t(FrameType::Settings), 0, 0, {}));
  const Bytes shortPrio = {0x00, 0x00, 0x00, 0x10};
  append(bad.in, encodeFrame(uint8_t(FrameType::Priority), 0, 1, View(shortPrio)));
  H2Client badClient(bad);
  CHECK(badClient.connect(err));
  CHECK(!badClient.pump(err) && err.find("invalid PRIORITY") != std::string::npos);
  CHECK(!bad.hasFrameType(uint8_t(FrameType::RstStream)));
}

}

int main() {
  testHpackPrimitives();
  testH2Client();
  testPriorityIgnored();
  std::printf("h2_client_test: %d checks passed\n", checks);
  return 0;
}
