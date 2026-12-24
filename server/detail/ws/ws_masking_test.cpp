#include "detail/ws/ws.h"
#include <cstdio>
#include <cstring>

using namespace croak;
using namespace croak::relay;

namespace {

int checks = 0;
#define CHECK(x) do { ++checks; if (!(x)) { std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); std::abort(); } } while (0)

struct MemTransport : ByteTransport {
  Bytes in;
  Bytes out;
  size_t pos = 0;

  bool send(View data) override {
    out.insert(out.end(), data.data, data.data + data.size);
    return true;
  }
  int recv(uint8_t* dst, size_t max) override {
    if (pos >= in.size()) return 0;
    const size_t n = max < in.size() - pos ? max : in.size() - pos;
    std::memcpy(dst, in.data() + pos, n);
    pos += n;
    return static_cast<int>(n);
  }
};

Bytes fromHex(const char* s) {
  auto nibble = [](char c) -> uint8_t {
    if (c >= '0' && c <= '9') return uint8_t(c - '0');
    if (c >= 'a' && c <= 'f') return uint8_t(c - 'a' + 10);
    return uint8_t(c - 'A' + 10);
  };
  Bytes out;
  for (size_t i = 0; s[i] && s[i + 1]; i += 2)
    out.push_back(uint8_t((nibble(s[i]) << 4) | nibble(s[i + 1])));
  return out;
}

void testServerRole() {
  MemTransport io;
  io.in = fromHex("818537fa213d7f9f4d5158");
  WsFraming f(io, false);
  WsMessage m;
  CHECK(f.readFrame(m) && m.opcode == 0x1 &&
        std::string(m.payload.begin(), m.payload.end()) == "Hello");
  CHECK(!f.closed());

  MemTransport bad;
  bad.in = fromHex("810548656c6c6f");
  WsFraming bf(bad, false);
  CHECK(!bf.readFrame(m) && bf.closed() && bad.out.empty());

  MemTransport ping;
  ping.in = fromHex("898537fa213d7f9f4d5158888237fa213d3412");
  WsFraming pf(ping, false);
  CHECK(pf.readFrame(m) && m.opcode == 0x8 && pf.closed());
  CHECK(ping.out == fromHex("8a0548656c6c6f"));

  MemTransport badPing;
  badPing.in = fromHex("890548656c6c6f");
  WsFraming bpf(badPing, false);
  CHECK(!bpf.readFrame(m) && bpf.closed() && badPing.out.empty());

  MemTransport badClose;
  badClose.in = fromHex("880203e8");
  WsFraming bcf(badClose, false);
  CHECK(!bcf.readFrame(m) && bcf.closed());
}

void testClientRole() {
  MemTransport io;
  io.in = fromHex("810548656c6c6f");
  WsFraming f(io, true);
  WsMessage m;
  CHECK(f.readFrame(m) && m.opcode == 0x1 &&
        std::string(m.payload.begin(), m.payload.end()) == "Hello");
  const Bytes hi = fromHex("4869");
  CHECK(!f.closed() && f.writeFrame(0x1, View(hi)) &&
        io.out.size() == 8 && io.out[0] == 0x81 && (io.out[1] & 0x80) != 0 &&
        io.out[1] == 0x82);

  MemTransport bad;
  bad.in = fromHex("818537fa213d7f9f4d5158");
  WsFraming bf(bad, true);
  CHECK(!bf.readFrame(m) && bf.closed() && bad.out.empty());

  MemTransport badPing;
  badPing.in = fromHex("898537fa213d7f9f4d5158");
  WsFraming bpf(badPing, true);
  CHECK(!bpf.readFrame(m) && bpf.closed() && badPing.out.empty());
}

}

int main() {
  testServerRole();
  testClientRole();
  std::printf("ws_masking_test: %d checks passed\n", checks);
  return 0;
}
