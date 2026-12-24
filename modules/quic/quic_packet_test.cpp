#include "quic_packet.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

using namespace croak;
using namespace croak::quicpkt;

namespace {

int checks = 0;
#define CHECK(x) do { ++checks; if (!(x)) { \
  std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); std::abort(); } } while (0)

Bytes hex(const char* s) {
  Bytes out;
  for (const char* p = s; *p;) {
    if (*p == ' ' || *p == '\n' || *p == '\r' || *p == '\t') { ++p; continue; }
    auto nib = [](char c) -> uint8_t {
      return c >= '0' && c <= '9' ? uint8_t(c - '0')
           : c >= 'a' && c <= 'f' ? uint8_t(c - 'a' + 10)
           : uint8_t(c - 'A' + 10);
    };
    out.push_back(static_cast<uint8_t>((nib(p[0]) << 4) | nib(p[1])));
    p += 2;
  }
  return out;
}

bool eq(const Bytes& a, const char* h) { return a == hex(h); }

const char* kDcid = "8394c8f03e515708";
const char* kInitialSecret = "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44";
const char* kClientSecret = "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea";
const char* kClientKey = "1f369613dd76d5467730efcbe3b1a22d";
const char* kClientIv = "fa044b2f42a3fd3b46fb255c";
const char* kClientHp = "9f50449e04a0e810283a1e9933adedd2";
const char* kServerSecret = "3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b";
const char* kServerKey = "cf3a5331653c364c88f0f379b6067e37";
const char* kServerIv = "0ac1493ca1905853b0bba03e";
const char* kServerHp = "c206b8d9b9f0f37644430b490eeaa314";

const char* kA2CryptoFrame =
    "060040f1010000ed0303ebf8fa56f129 39b9584a3896472ec40bb863cfd3e868"
    "04fe3a47f06a2b69484c000004130113 02010000c000000010000e00000b6578"
    "616d706c652e636f6dff01000100000a 00080006001d00170018001000070005"
    "04616c706e0005000501000000000033 00260024001d00209370b2c9caa47fba"
    "baf4559fedba753de171fa71f50f1ce1 5d43e994ec74d748002b000302030400"
    "0d0010000e0403050306030203080408 050806002d00020101001c0002400100"
    "3900320408ffffffffffffffff050480 00ffff07048000ffff08011001048000"
    "75300901100f088394c8f03e51570806 048000ffff";

const char* kA2Protected =
    "c000000001088394c8f03e5157080000 449e7b9aec34d1b1c98dd7689fb8ec11"
    "d242b123dc9bd8bab936b47d92ec356c 0bab7df5976d27cd449f63300099f399"
    "1c260ec4c60d17b31f8429157bb35a12 82a643a8d2262cad67500cadb8e7378c"
    "8eb7539ec4d4905fed1bee1fc8aafba1 7c750e2c7ace01e6005f80fcb7df6212"
    "30c83711b39343fa028cea7f7fb5ff89 eac2308249a02252155e2347b63d58c5"
    "457afd84d05dfffdb20392844ae81215 4682e9cf012f9021a6f0be17ddd0c208"
    "4dce25ff9b06cde535d0f920a2db1bf3 62c23e596d11a4f5a6cf3948838a3aec"
    "4e15daf8500a6ef69ec4e3feb6b1d98e 610ac8b7ec3faf6ad760b7bad1db4ba3"
    "485e8a94dc250ae3fdb41ed15fb6a8e5 eba0fc3dd60bc8e30c5c4287e53805db"
    "059ae0648db2f64264ed5e39be2e20d8 2df566da8dd5998ccabdae053060ae6c"
    "7b4378e846d29f37ed7b4ea9ec5d82e7 961b7f25a9323851f681d582363aa5f8"
    "9937f5a67258bf63ad6f1a0b1d96dbd4 faddfcefc5266ba6611722395c906556"
    "be52afe3f565636ad1b17d508b73d874 3eeb524be22b3dcbc2c7468d54119c74"
    "68449a13d8e3b95811a198f3491de3e7 fe942b330407abf82a4ed7c1b311663a"
    "c69890f4157015853d91e923037c227a 33cdd5ec281ca3f79c44546b9d90ca00"
    "f064c99e3dd97911d39fe9c5d0b23a22 9a234cb36186c4819e8b9c5927726632"
    "291d6a418211cc2962e20fe47feb3edf 330f2c603a9d48c0fcb5699dbfe58964"
    "25c5bac4aee82e57a85aaf4e2513e4f0 5796b07ba2ee47d80506f8d2c25e50fd"
    "14de71e6c418559302f939b0e1abd576 f279c4b2e0feb85c1f28ff18f58891ff"
    "ef132eef2fa09346aee33c28eb130ff2 8f5b766953334113211996d20011a198"
    "e3fc433f9f2541010ae17c1bf202580f 6047472fb36857fe843b19f5984009dd"
    "c324044e847a4f4a0ab34f719595de37 252d6235365e9b84392b061085349d73"
    "203a4a13e96f5432ec0fd4a1ee65accd d5e3904df54c1da510b0ff20dcc0c77f"
    "cb2c0e0eb605cb0504db87632cf3d8b4 dae6e705769d1de354270123cb11450e"
    "fc60ac47683d7b8d0f811365565fd98c 4c8eb936bcab8d069fc33bd801b03ade"
    "a2e1fbc5aa463d08ca19896d2bf59a07 1b851e6c239052172f296bfb5e724047"
    "90a2181014f3b94a4e97d117b4381303 68cc39dbb2d198065ae3986547926cd2"
    "162f40a29f0c3c8745c0f50fba3852e5 66d44575c29d39a03f0cda721984b6f4"
    "40591f355e12d439ff150aab7613499d bd49adabc8676eef023b15b65bfc5ca0"
    "6948109f23f350db82123535eb8a7433 bdabcb909271a6ecbcb58b936a88cd4e"
    "8f2e6ff5800175f113253d8fa9ca8885 c2f552e657dc603f252e1a8e308f76f0"
    "be79e2fb8f5d5fbbe2e30ecadd220723 c8c0aea8078cdfcb3868263ff8f09400"
    "54da48781893a7e49ad5aff4af300cd8 04a6b6279ab3ff3afb64491c85194aab"
    "760d58a606654f9f4400e8b38591356f bf6425aca26dc85244259ff2b19c41b9"
    "f96f3ca9ec1dde434da7d2d392b905dd f3d1f9af93d1af5950bd493f5aa731b4"
    "056df31bd267b6b90a079831aaf579be 0a39013137aac6d404f518cfd4684064"
    "7e78bfe706ca4cf5e9c5453e9f7cfd2b 8b4c8d169a44e55c88d4a9a7f9474241"
    "e221af44860018ab0856972e194cd934";

const char* kA3Plaintext =
    "02000000000600405a020000560303ee fce7f7b37ba1d1632e96677825ddf739"
    "88cfc79825df566dc5430b9a045a1200 130100002e00330024001d00209d3c94"
    "0d89690b84d08a60993c144eca684d10 81287c834d5311bcf32bb9da1a002b00"
    "020304";

const char* kA3Protected =
    "cf000000010008f067a5502a4262b500 4075c0d95a482cd0991cd25b0aac406a"
    "5816b6394100f37a1c69797554780bb3 8cc5a99f5ede4cf73c3ec2493a1839b3"
    "dbcba3f6ea46c5b7684df3548e7ddeb9 c3bf9c73cc3f3bded74b562bfb19fb84"
    "022f8ef4cdd93795d77d06edbb7aaf2f 58891850abbdca3d20398c276456cbc4"
    "2158407dd074ee";

void testInitialKeys() {
  InitialKeys k;
  const Bytes cid = hex(kDcid);
  CHECK(deriveInitialKeys(View(cid), k));
  CHECK(eq(k.initialSecret, kInitialSecret));
  CHECK(eq(k.clientSecret, kClientSecret));
  CHECK(eq(k.serverSecret, kServerSecret));
  CHECK(eq(k.client.key, kClientKey));
  CHECK(eq(k.client.iv, kClientIv));
  CHECK(eq(k.client.hp, kClientHp));
  CHECK(eq(k.server.key, kServerKey));
  CHECK(eq(k.server.iv, kServerIv));
  CHECK(eq(k.server.hp, kServerHp));

  Bytes out;
  CHECK(hkdfExpandLabel(View(k.clientSecret), "quic key", View(), 16, out));
  CHECK(eq(out, kClientKey));
  CHECK(!hkdfExpandLabel(View(k.clientSecret), "quic key", View(), 256, out));
}

void testRfc9001Packets() {
  InitialKeys k;
  CHECK(deriveInitialKeys(View(hex(kDcid)), k));

  Bytes plaintext = hex(kA2CryptoFrame);
  plaintext.resize(1162, 0);
  Bytes header;
  size_t pnOff = 0;
  CHECK(buildHeader(PacketType::Initial, View(hex(kDcid)), View(), View(), 2, 4,
                    1162, header, pnOff));
  CHECK(eq(header, "c300000001088394c8f03e5157080000449e00000002"));
  Bytes sealed;
  CHECK(sealPacket(Cipher::Aes128Gcm, k.client, header, pnOff, 4, 2,
                   View(plaintext), sealed));
  CHECK(sealed == hex(kA2Protected));

  PacketHeader hdr;
  Bytes opened;
  CHECK(openPacket(Cipher::Aes128Gcm, k.client, View(hex(kA2Protected)), 0,
                   hdr, opened));
  CHECK(hdr.type == PacketType::Initial && hdr.version == 1);
  CHECK(hdr.pn == 2 && hdr.pnLen == 4 && hdr.length == 1182);
  CHECK(hdr.dcid == hex(kDcid) && hdr.scid.empty() && hdr.token.empty());
  CHECK(opened == plaintext);

  CHECK(eq(hpMask(Cipher::Aes128Gcm, View(hex(kServerHp)),
                  hex("2cd0991cd25b0aac406a5816b6394100")),
           "2ec0d8356a"));
  CHECK(openPacket(Cipher::Aes128Gcm, k.server, View(hex(kA3Protected)), 0,
                   hdr, opened));
  CHECK(hdr.type == PacketType::Initial && hdr.pn == 1 && hdr.pnLen == 2);
  CHECK(hdr.scid == hex("f067a5502a4262b5") && hdr.dcid.empty());
  CHECK(eq(opened, kA3Plaintext));

  KeySet c20;
  const Bytes secret = hex(
      "9ac312a7f877468ebe69422748ad00a1 5443f18203a07d6060f688f30f21632b");
  CHECK(deriveKeySet(View(secret), 32, 12, c20));
  CHECK(eq(c20.key, "c6d98ff3441c3fe1b2182094f69caa2e"
                    "d4b716b65488960a7a984979fb23e1c8"));
  CHECK(eq(c20.iv, "e0459b3474bdd0e44a41c144"));
  CHECK(eq(c20.hp, "25a282b9e82f06f21f488917a4fc8f1b"
                   "73573685608597d0efcb076b0ab7a7a4"));
  const Bytes sample = hex("5e5cd55c41f69080575d7999c25a5bfb");
  CHECK(eq(hpMask(Cipher::ChaCha20Poly1305, View(c20.hp), View(sample)),
           "aefefe7d03"));
  CHECK(buildHeader(PacketType::ShortHeader, View(), View(), View(), 654360564,
                    3, 0, header, pnOff));
  CHECK(eq(header, "4200bff4"));
  CHECK(sealPacket(Cipher::ChaCha20Poly1305, c20, header, pnOff, 3, 654360564,
                   View(hex("01")), sealed));
  CHECK(eq(sealed, "4cfe4189655e5cd55c41f69080575d7999c25a5bfb"));

  CHECK(openPacket(Cipher::ChaCha20Poly1305, c20, View(sealed), 654360563,
                   hdr, opened));
  CHECK(hdr.type == PacketType::ShortHeader && hdr.pn == 654360564);
  CHECK(hdr.pnLen == 3 && opened == hex("01"));

  Bytes bad = hex(kA2Protected);
  bad[bad.size() - 1] ^= 0x01;
  CHECK(!openPacket(Cipher::Aes128Gcm, k.client, View(bad), 0, hdr, opened));
  bad = hex(kA2Protected);
  bad[0] ^= 0x10;
  CHECK(!openPacket(Cipher::Aes128Gcm, k.client, View(bad), 0, hdr, opened));
}

void testRoundTripAndPn() {
  InitialKeys k;
  CHECK(deriveInitialKeys(View(hex(kDcid)), k));
  const Bytes dcid = hex("0102030405060708");
  const Bytes scid = hex("aabbccddeeff");
  const Bytes payload = hex("0600409a0102030405");
  const PacketType types[] = {PacketType::Initial, PacketType::Handshake,
                              PacketType::ShortHeader};
  for (PacketType t : types) {
    for (Cipher c : {Cipher::Aes128Gcm, Cipher::ChaCha20Poly1305}) {
      KeySet keys = c == Cipher::Aes128Gcm ? k.client : KeySet{};
      if (c == Cipher::ChaCha20Poly1305) {
        CHECK(deriveKeySet(View(hex(kClientSecret)), 32, 12, keys));
      }
      Bytes header;
      size_t pnOff = 0;
      const uint64_t pn = 0x1234;
      const uint8_t pnLen = 2;
      CHECK(buildHeader(t, t == PacketType::ShortHeader ? View(dcid) : View(dcid),
                        View(scid), View(hex("cafebabe")), pn, pnLen,
                        payload.size(), header, pnOff));
      Bytes wire;
      CHECK(sealPacket(c, keys, header, pnOff, pnLen, pn, View(payload), wire));
      PacketHeader got;
      Bytes out;
      CHECK(openPacket(c, keys, View(wire), pn - 1, got, out,
                       t == PacketType::ShortHeader ? dcid.size() : 0));
      CHECK(got.type == t && got.pn == pn && got.pnLen == pnLen);
      CHECK(got.dcid == dcid && out == payload);
      if (t != PacketType::ShortHeader) CHECK(got.scid == scid);
      if (t == PacketType::Initial) CHECK(eq(got.token, "cafebabe"));
    }
  }

  uint64_t pn = 0;
  CHECK(decodePacketNumber(0x9b32, 2, 0xa82f30ea, pn));
  CHECK(pn == 0xa82f9b32);
  CHECK(decodePacketNumber(0xfe, 1, 1, pn));
  CHECK(pn == 0xfe);
  CHECK(decodePacketNumber(2, 1, 1, pn));
  CHECK(pn == 2);
  CHECK(pnLengthFor(0, 0) == 1);
  CHECK(pnLengthFor(200, 0) == 2);
  CHECK(pnLengthFor(0xac5c02, 0xabe8b3) == 2);
  CHECK(pnLengthFor(0xace8fe, 0xabe8b3) == 3);
  Bytes encoded = encodePacketNumber(49140, 3);
  CHECK(eq(encoded, "00bff4"));
}

void testAckFrame() {
  AckFrame f;
  f.largestAcked = 100;
  f.ackDelayUs = 2000;
  f.firstAckRange = 3;
  f.additionalRanges.push_back({1, 2});
  f.additionalRanges.push_back({4, 1});
  Bytes wire;
  CHECK(encodeAckFrame(f, wire));
  AckFrame got;
  CHECK(decodeAckFrame(View(wire), got));
  CHECK(got.largestAcked == f.largestAcked && got.ackDelayUs == f.ackDelayUs);
  CHECK(got.firstAckRange == f.firstAckRange);
  CHECK(got.additionalRanges.size() == 2);
  CHECK(got.additionalRanges[0].gap == 1 && got.additionalRanges[0].range == 2);
  CHECK(got.additionalRanges[1].gap == 4 && got.additionalRanges[1].range == 1);

  Bytes ecn = {0x03, 0x05, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00};
  CHECK(decodeAckFrame(View(ecn), got));
  CHECK(got.largestAcked == 5 && got.firstAckRange == 2);
}

void testRttAndRecovery() {
  Recovery r(1200, 333000, 25000);
  r.setHandshakeConfirmed(true);
  CHECK(r.smoothedRttUs() == 333000 && r.rttvarUs() == 166500);
  CHECK(r.cwnd() == 12000 && r.ssthresh() == UINT64_MAX);
  CHECK(r.ccState() == CcState::SlowStart);
  CHECK(r.canSend(12000) && !r.canSend(12001));

  r.onRttSample(100000, 0, false);
  CHECK(r.latestRttUs() == 100000 && r.smoothedRttUs() == 100000);
  CHECK(r.rttvarUs() == 50000 && r.minRttUs() == 100000);
  r.onRttSample(120000, 10000, true);
  CHECK(r.smoothedRttUs() == 101250 && r.rttvarUs() == 39687);
  CHECK(r.minRttUs() == 100000);

  for (uint64_t pn = 0; pn < 6; ++pn) {
    r.onPacketSent(pn, 0, 1200, true, true, Space::Application, hex("01"));
  }
  CHECK(r.bytesInFlight() == 7200 && r.ptoArmed());
  AckFrame ack;
  ack.largestAcked = 5;
  ack.firstAckRange = 5;
  std::vector<LossEvent> lost;
  r.onAckReceived(ack, Space::Application, 100000, lost, true);
  CHECK(lost.empty() && r.bytesInFlight() == 0);
  CHECK(r.cwnd() == 12000 + 7200);
  CHECK(r.latestRttUs() == 100000 && r.smoothedRttUs() == 101093);

  for (uint64_t pn = 6; pn <= 10; ++pn) {
    r.onPacketSent(pn, 100000, 1200, true, true, Space::Application,
                   hex("0a0b"));
  }
  AckFrame ack2;
  ack2.largestAcked = 10;
  r.onAckReceived(ack2, Space::Application, 200000, lost, true);
  CHECK(lost.size() == 2);
  CHECK(lost[0].pn == 6 && lost[1].pn == 7);
  CHECK(lost[0].frames == hex("0a0b"));
  CHECK(r.bytesInFlight() == 2400);
  CHECK(r.ccState() == CcState::Recovery);
  CHECK(r.ssthresh() == (12000 + 7200 + 1200) / 2 && r.cwnd() == r.ssthresh());

  Recovery a(1200);
  a.setHandshakeConfirmed(true);
  for (uint64_t pn = 0; pn < 4; ++pn) {
    a.onPacketSent(pn, 0, 1200, true, true, Space::Application, hex("0a"));
  }
  AckFrame ackA;
  ackA.largestAcked = 3;
  lost.clear();
  a.onAckReceived(ackA, Space::Application, 100000, lost, true);
  CHECK(lost.size() == 1 && lost[0].pn == 0);
  CHECK(a.ccState() == CcState::Recovery);
  const uint64_t ssthresh = a.ssthresh();
  a.onPacketSent(4, 100000, 1200, true, true, Space::Application, hex("0c"));
  AckFrame ackB;
  ackB.largestAcked = 4;
  ackB.firstAckRange = 3;
  lost.clear();
  a.onAckReceived(ackB, Space::Application, 110000, lost, true);
  CHECK(lost.empty() && a.ccState() == CcState::CongestionAvoidance);
  CHECK(a.cwnd() > ssthresh);

  Recovery t(1200);
  t.setHandshakeConfirmed(true);
  t.onPacketSent(0, 1000, 1200, true, true, Space::Application, hex("aa"));
  t.onPacketSent(1, 100000, 1200, true, true, Space::Application, hex("bb"));
  AckFrame ackT;
  ackT.largestAcked = 1;
  const uint64_t ackTime = 500000;
  lost.clear();
  t.onAckReceived(ackT, Space::Application, ackTime, lost, true);
  CHECK(lost.size() == 1 && lost[0].pn == 0 && lost[0].frames == hex("aa"));

  Recovery p(1200);
  const uint64_t cwndBefore = p.cwnd();
  p.onPacketSent(0, 0, 1200, true, true, Space::Initial, hex("cc"));
  CHECK(p.ptoArmed() && p.ptoUs(Space::Initial) == 999000);
  CHECK(!p.ptoExpired(998999) && p.ptoExpired(999000));
  std::vector<LossEvent> probes;
  p.onPtoTimeout(999000, probes);
  CHECK(probes.size() == 1 && probes[0].pn == 0 && probes[0].frames == hex("cc"));
  CHECK(p.ptoCount() == 1 && p.ptoUs(Space::Initial) == 2 * 999000);
  CHECK(p.cwnd() == cwndBefore && p.bytesInFlight() == 1200);
  CHECK(p.ccState() == CcState::SlowStart);
  p.discardSpace(Space::Initial);
  CHECK(p.bytesInFlight() == 0 && !p.ptoArmed());
}

void testNoSampleInitialPto() {
  Recovery r(1200);
  CHECK(!r.hasRttSample());
  CHECK(r.ptoUs(Space::Initial) == 999000);
  CHECK(r.ptoUs(Space::Handshake) == 999000);
  r.onPacketSent(0, 1000, 1200, true, true, Space::Initial, hex("06"));
  CHECK(r.ptoArmed() && !r.ptoExpired(999999) && r.ptoExpired(1000000));
  std::vector<LossEvent> probes;
  r.onPtoTimeout(1000000, probes);
  CHECK(probes.size() == 1 && probes[0].pn == 0 && probes[0].space == Space::Initial);
  CHECK(r.ptoCount() == 1 && r.ptoUs(Space::Initial) == 1998000);
  r.onRttSample(100000, 0, false);
  CHECK(r.hasRttSample() && r.ptoUs(Space::Initial) == 2 * 300000);
  CHECK(r.ptoUs(Space::Application) == 2 * 325000);
}

}

int main() {
  testInitialKeys();
  testRfc9001Packets();
  testRoundTripAndPn();
  testAckFrame();
  testRttAndRecovery();
  testNoSampleInitialPto();
  std::printf("quic_packet_test: %d checks passed\n", checks);
  return 0;
}
