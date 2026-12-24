#include "detail/harness.h"
#include <algorithm>

namespace croakfuzz {

std::array<std::vector<Bytes>, kTargetCount> gCorpus;
croak::quicpkt::InitialKeys gInitialKeys;
static bool gKeysReady = false;
bool gSelfTestCrash = false;

Bytes literal(const char* s) {
  const size_t n = std::strlen(s);
  return Bytes(reinterpret_cast<const uint8_t*>(s),
               reinterpret_cast<const uint8_t*>(s) + n);
}

namespace {

void buildHttpSeeds() {
  auto& c = gCorpus[kHttp11];
  const char* seeds[] = {
      "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
      "HTTP/1.1 204 No Content\r\n\r\n",
      "HTTP/1.1 304 Not Modified\r\nContent-Length: 99\r\n\r\n",
      "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n",
      "HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nhi",
      "HTTP/1.1 200 OK\r\nContent-Length: 4294967295\r\n\r\n",
      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;ext=1\r\nA\r\n0\r\n\r\n",
      "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n",
      "HTTP/1.1 200 OK\r\nX-A: 1\r\nX-B: 2\r\nContent-Length: 1\r\n\r\nZ",
  };
  for (const char* s : seeds) c.push_back(literal(s));
  c.push_back({});
  c.push_back(literal("\r\n\r\n"));
  c.push_back(literal("HTTP/1.1 200 OK"));
}

void buildHpackSeeds() {
  auto& c = gCorpus[kHpackDecode];
  using namespace croak::h2::hpack;
  Encoder enc(4096, true);
  c.push_back(enc.encode({{":status", "200"}, {"content-type", "text/plain"},
                          {"x-test", "alpha"}}));
  c.push_back(enc.encode({{":status", "404"}, {"content-length", "0"}}));
  Encoder raw(4096, false);
  c.push_back(raw.encode({{"authorization", "Bearer secret"}, {"cookie", "a=b"}}));
  const std::vector<Bytes> fixed = {
      {0x82},
      {0x20},
      {0x3f, 0xe1, 0x1f, 0x00},
      {0x40, 0x82, 0x63, 'a', 'b', 'c'},
      {0x00, 0x03, 'f', 'o', 'o', 0x03, 'b', 'a', 'r'},
      {0x80, 0x00},
      {0xff, 0xff, 0xff, 0xff, 0x0f},
      {0x82, 0x82, 0x82, 0x82},
  };
  for (const auto& f : fixed) c.push_back(f);
  c.push_back({});
  c.push_back(huffmanEncode(literal("www.example.com")));
}

void buildQpackSeeds() {
  auto& c = gCorpus[kQpackFieldSection];
  auto& e = gCorpus[kQpackEncoderStream];
  using namespace croak::h3::qpack;
  Encoder enc(4096);
  Bytes cap = enc.setCapacity(1024);
  Bytes ins1 = enc.insertStaticName(1, "/index.html");
  Bytes ins2 = enc.insertLiteral("x-custom", "value-1");
  Bytes dup = enc.duplicate(0);
  e.push_back(cap);
  Bytes all = cap;
  all.insert(all.end(), ins1.begin(), ins1.end());
  all.insert(all.end(), ins2.begin(), ins2.end());
  all.insert(all.end(), dup.begin(), dup.end());
  e.push_back(all);
  e.push_back(ins1);
  e.push_back(ins2);
  e.push_back(dup);
  const uint8_t rawEnc[][5] = {
      {0x3f, 0xff, 0xff, 0xff, 0x0f},
      {0xc0, 0x00},
      {0x40, 0x00, 0x00},
      {0x00},
      {0x7f, 0x00},
  };
  for (const auto& f : rawEnc) e.emplace_back(f, f + sizeof(f));
  e.push_back({});

  c.push_back(enc.encodeFieldSection({{":method", "GET"}, {":path", "/"},
                                      {"x-custom", "value-1"}}, 0));
  c.push_back(enc.encodeFieldSection({{":status", "200"},
                                      {"content-type", "text/html"}}, 3));
  const uint8_t rawSec[][6] = {
      {0x00, 0x00, 0xc0},
      {0x00, 0x00, 0xff, 0x00, 0x01, 0x00},
      {0x02, 0x80, 0xc1},
      {0x00, 0x7f, 0x00},
      {0xff, 0xff, 0xff, 0xff, 0x0f, 0x00},
      {0x00, 0x00, 0x10, 0x00},
  };
  for (const auto& f : rawSec) c.emplace_back(f, f + sizeof(f));
  c.push_back({});
}

void buildQuicSeeds() {
  auto& v = gCorpus[kQuicVarint];
  const uint64_t vals[] = {0, 1, 63, 64, 16383, 16384, 1073741823,
                           1073741824, (uint64_t{1} << 62) - 1};
  for (uint64_t n : vals) {
    Bytes b = croak::writeVarint(n);
    v.push_back(b);
    v.push_back(croak::encodeStreamFrame(n % 16, n % 256, asView(b), true));
    v.push_back(croak::encodeH3Frame(
        static_cast<croak::H3Frame>((n % 3) == 0 ? 0 : ((n % 3) == 1 ? 1 : 4)),
        asView(b)));
  }
  const uint8_t rawVarint[][5] = {
      {0x40}, {0x80}, {0xc0}, {0xff, 0xff, 0xff, 0xff, 0xff},
      {0x08, 0x40, 0x01, 0x02}, {0x0f, 0x00, 0x05, 'h', 'i'},
      {0x02, 0x00, 0x00, 0x00},
  };
  for (const auto& f : rawVarint) v.emplace_back(f, f + sizeof(f));
  v.push_back({});
}

Bytes makeQuicPacket(croak::quicpkt::Cipher c, bool longHeader, uint8_t pnLen,
                     size_t plaintextSize, uint64_t pn) {
  using namespace croak::quicpkt;
  const uint8_t dcid[8] = {0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08};
  const uint8_t scid[4] = {0x01, 0x02, 0x03, 0x04};
  Bytes header;
  size_t pnOff = 0;
  Bytes plain(plaintextSize, 0x5a);
  const PacketType type = longHeader ? PacketType::Initial : PacketType::ShortHeader;
  if (!buildHeader(type, asView(Bytes(dcid, dcid + 8)), asView(Bytes(scid, scid + 4)),
                   asView(Bytes()), pn, pnLen, plain.size(), header, pnOff)) {
    return {};
  }
  Bytes out;
  if (!sealPacket(c, keySetFor(c), header, pnOff, pnLen, pn, asView(plain), out)) {
    return {};
  }
  return out;
}

void buildQuicOpenSeeds() {
  auto& c = gCorpus[kQuicOpenPacket];
  const uint8_t dcid[8] = {0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08};
  gKeysReady = croak::quicpkt::deriveInitialKeys(asView(Bytes(dcid, dcid + 8)),
                                                 gInitialKeys);
  const croak::quicpkt::Cipher ciphers[] = {croak::quicpkt::Cipher::Aes128Gcm,
                                            croak::quicpkt::Cipher::ChaCha20Poly1305};
  for (auto cph : ciphers) {
    for (uint8_t pnLen = 1; pnLen <= 4; ++pnLen) {
      c.push_back(makeQuicPacket(cph, true, pnLen, 0, pnLen));
      c.push_back(makeQuicPacket(cph, true, pnLen, 32, pnLen + 10));
      c.push_back(makeQuicPacket(cph, false, pnLen, 16, pnLen + 20));
    }
  }
  const uint8_t raw[][24] = {
      {0xc0, 0x00, 0x00, 0x00, 0x01, 0x08, 1, 2, 3, 4, 5, 6, 7, 8, 0x00,
       0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
      {0x40, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
  };
  for (const auto& f : raw) c.emplace_back(f, f + sizeof(f));
  c.push_back({});
}

void buildCgtSeeds() {
  auto& c = gCorpus[kCgt1Frame];
  for (uint8_t op = 0x01; op <= 0x0b; ++op) {
    Bytes out;
    croak::relay::encodeGtFrame(op, 0x01020304u, literal("payload"), out);
    c.push_back(out);
    croak::relay::encodeGtFrame(op, 0xffffffffu, asView(Bytes()), out);
    c.push_back(out);
  }
  c.push_back(croak::relay::encodeCredit(0));
  c.push_back(croak::relay::encodeCredit(0xffffffffu));
  c.push_back({});
  c.push_back(literal("\x01\x00\x00\x00\x01"));
}

void buildJsonSeeds() {
  auto& c = gCorpus[kJsonParser];
  const char* seeds[] = {
      "null", "true", "false", "0", "-1.25e+10", "1e999",
      "\"hello\\u0041\\n\\t\\\"\\\\\"", "\"\\ud83d\\ude00\"",
      "[]", "{}", "[1,2,3]", "{\"a\":1,\"b\":[true,null,\"x\"]}",
      "{\"method\":\"GET\",\"headers\":[[\"host\",\"example.com\"]]}",
      "  \t\r\n { \"nested\" : { \"arr\" : [ 0, -0.5, false ] } } \n",
  };
  for (const char* s : seeds) c.push_back(literal(s));
  croak::relay::Json j = croak::relay::Json::makeObject();
  j.set("s", croak::relay::Json::string("text\x01\n"));
  j.set("n", croak::relay::Json::numberVal(42.5));
  j.set("a", croak::relay::Json::makeArray());
  c.push_back(croak::relay::jsonSerialize(j));
  c.push_back({});
}

}

croak::quicpkt::KeySet keySetFor(croak::quicpkt::Cipher c) {
  croak::quicpkt::KeySet ks;
  const size_t keyLen = c == croak::quicpkt::Cipher::Aes128Gcm ? 16 : 32;
  croak::quicpkt::deriveKeySet(asView(gInitialKeys.clientSecret), keyLen, 12, ks);
  return ks;
}

void buildCorpus() {
  buildHttpSeeds();
  buildHpackSeeds();
  buildQpackSeeds();
  buildQuicSeeds();
  buildQuicOpenSeeds();
  buildCgtSeeds();
  buildJsonSeeds();
  (void)gKeysReady;
}

void validateCorpus() {
  for (int t = 0; t < kTargetCount; ++t) {
    size_t valid = 0;
    for (size_t i = 0; i < gCorpus[t].size(); ++i) {
      Rng r(0x1234567ULL + static_cast<uint64_t>(t) * 1009ULL + i);
      Counter cnt;
      guardedExecute(static_cast<Target>(t), gCorpus[t][i], r, cnt, 0);
      if (cnt.accepted) valid++;
    }
    std::printf("SEEDCHECK target=%s valid=%u total=%u\n", kTargetNames[t],
                static_cast<unsigned>(valid),
                static_cast<unsigned>(gCorpus[t].size()));
  }
  std::fflush(stdout);
}

}
