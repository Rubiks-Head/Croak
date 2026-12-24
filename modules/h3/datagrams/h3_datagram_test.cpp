#include "datagram.h"
#include <openssl/opensslv.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

using namespace croak;
using namespace croak::h3::datagram;

namespace {

int checks = 0;
#define CHECK(x) do { ++checks; if (!(x)) { \
  std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); std::abort(); } \
} while (0)

Bytes makeBytes(const char* s) {
  return Bytes(reinterpret_cast<const uint8_t*>(s),
               reinterpret_cast<const uint8_t*>(s) + std::strlen(s));
}

std::string asString(const Bytes& b) {
  return std::string(reinterpret_cast<const char*>(b.data()), b.size());
}

Bytes makeQuicFrame(uint64_t flowId, View payload, bool withLen = true) {
  const Bytes h3 = encodeH3Datagram(flowId, payload);
  if (!withLen) return encodeQuicDatagramNoLenFrame(View(h3));
  return encodeQuicDatagramFrame(h3.size(), View(h3));
}

bool decodeQuicH3(Bytes frame, uint64_t& flowId, Bytes& payload) {
  View dg;
  size_t used = 0;
  if (!decodeQuicDatagramFrame(View(frame), dg, used) || used != frame.size())
    return false;
  View body;
  size_t h3Used = 0;
  if (!decodeH3Datagram(dg, flowId, body, h3Used) || h3Used != dg.size)
    return false;
  payload.assign(body.data, body.data + body.size);
  return true;
}

DatagramChannel makeChannel(size_t depth = 64,
                            DropPolicy policy = DropPolicy::DropOldest) {
  DatagramChannel ch(1200, 1200, depth, policy);
  CHECK(ch.setPeerMaxDatagramFrameSize(1200));
  ch.applyPeerH3DatagramSetting(1);
  return ch;
}

void testVarintFlowIds() {
  const uint64_t quarters[] = {
      0, 1, 63, 64, 255, 16383, 16384, (uint64_t{1} << 30) - 1,
      uint64_t{1} << 30};
  const size_t expectedWidths[] = {1, 1, 1, 2, 2, 2, 4, 4, 8};
  for (size_t i = 0; i < sizeof(quarters) / sizeof(quarters[0]); ++i) {
    const uint64_t quarter = quarters[i];
    const uint64_t flowId = fromQuarterStreamId(quarter);
    const Bytes payload = makeBytes("fg-id");
    const Bytes frame = encodeH3Datagram(flowId, View(payload));
    CHECK(!frame.empty());
    CHECK(frame[0] == kH3FrameDatagram);
    const Bytes wantQuarter = writeVarint(quarter);
    CHECK(wantQuarter.size() == expectedWidths[i]);

    size_t pos = 1;
    uint64_t frameLen = 0;
    size_t used = 0;
    CHECK(readVarint(View(frame).sub(pos), frameLen, used));
    pos += used;
    CHECK(frame.size() == pos + static_cast<size_t>(frameLen));
    CHECK(frame.size() - pos == wantQuarter.size() + payload.size());
    CHECK(std::memcmp(frame.data() + pos, wantQuarter.data(), wantQuarter.size()) == 0);

    uint64_t decodedFlow = UINT64_MAX;
    View decodedPayload;
    size_t decodedUsed = 0;
    CHECK(decodeH3Datagram(View(frame), decodedFlow, decodedPayload, decodedUsed));
    CHECK(decodedFlow == flowId);
    CHECK(decodedUsed == frame.size());
    CHECK(decodedPayload.size == payload.size());
    CHECK(std::memcmp(decodedPayload.data, payload.data(), payload.size()) == 0);

    uint64_t bodyFlow = 0;
    View bodyPayload;
    CHECK(decodeH3DatagramBody(View(frame).sub(pos), bodyFlow, bodyPayload));
    CHECK(bodyFlow == flowId && bodyPayload.size == payload.size());
  }
  uint64_t q = 0;
  CHECK(!toQuarterStreamId(1, q));
  CHECK(!toQuarterStreamId(2, q));
  CHECK(!toQuarterStreamId(3, q));
  CHECK(!toQuarterStreamId(UINT64_MAX, q));
  CHECK(!encodeH3Datagram(4, View(makeBytes("ok"))).empty());
}

void testCodecRoundTrips() {
  const Bytes h3 = encodeH3Datagram(8, View(makeBytes("hello-h3")));
  CHECK(!h3.empty());

  const Bytes quic = encodeQuicDatagramFrame(h3.size(), View(h3));
  CHECK(!quic.empty() && quic[0] == kQuicDatagramWithLen);
  View dg;
  size_t used = 0;
  CHECK(decodeQuicDatagramFrame(View(quic), dg, used));
  CHECK(used == quic.size() && dg.size == h3.size());
  CHECK(std::memcmp(dg.data, h3.data(), h3.size()) == 0);
  uint64_t flowId = 0;
  Bytes payload;
  CHECK(decodeQuicH3(quic, flowId, payload));
  CHECK(flowId == 8 && asString(payload) == "hello-h3");

  const Bytes raw = encodeQuicDatagramNoLenFrame(View(h3));
  CHECK(raw[0] == kQuicDatagramNoLen);
  CHECK(decodeQuicH3(raw, flowId, payload));
  CHECK(flowId == 8 && asString(payload) == "hello-h3");

  const Bytes emptyQuic = makeQuicFrame(0, View());
  CHECK(decodeQuicH3(emptyQuic, flowId, payload));
  CHECK(flowId == 0 && payload.empty());

  CHECK(encodeQuicDatagramFrame(h3.size() + 1, View(h3)).empty());
  const uint8_t badTag[] = {0x10, 0x00};
  CHECK(!decodeQuicDatagramFrame(View(badTag, sizeof(badTag)), dg, used));
  const uint8_t truncated[] = {0x31, 0x40, 0x01};
  CHECK(!decodeQuicDatagramFrame(View(truncated, sizeof(truncated)), dg, used));
  const uint8_t badH3[] = {0x30, 0x00};
  uint64_t unusedFlow = 0;
  View unusedPayload;
  CHECK(!decodeH3Datagram(View(badH3, sizeof(badH3)), unusedFlow, unusedPayload,
                          used));
  const uint8_t emptyBodyH3[] = {0x30, 0x00};
  CHECK(!decodeH3Datagram(View(emptyBodyH3, sizeof(emptyBodyH3)), unusedFlow,
                          unusedPayload, used));
  const uint8_t zeroFlowH3[] = {0x30, 0x01, 0x00};
  CHECK(decodeH3Datagram(View(zeroFlowH3, sizeof(zeroFlowH3)), unusedFlow,
                         unusedPayload, used) &&
        unusedFlow == 0 && unusedPayload.empty());

  bool enabled = false;
  CHECK(!decodeH3DatagramSetting(View(makeBytes("x")), enabled));
  CHECK(!decodeH3DatagramSetting(View(Bytes{0x02}), enabled));
  CHECK(decodeH3DatagramSetting(View(encodeH3DatagramSetting(true)), enabled) &&
        enabled);
  CHECK(decodeH3DatagramSetting(View(encodeH3DatagramSetting(false)), enabled) &&
        !enabled);
  uint64_t param = 0;
  CHECK(decodeMaxDatagramFrameSizeParam(
            View(encodeMaxDatagramFrameSizeParam(9000)), param) &&
        param == 9000);
}

void testNegotiationAndMtu() {
  DatagramChannel ch;
  CHECK(ch.localMaxDatagramFrameSize() == 1200);
  CHECK(ch.peerMaxDatagramFrameSize() == 0);
  CHECK(!ch.enabled());
  CHECK(ch.setPeerMaxDatagramFrameSize(0) == false);
  CHECK(!ch.enabled());
  CHECK(ch.setPeerMaxDatagramFrameSize(4096));
  CHECK(ch.negotiatedMaxDatagramFrameSize() == 1200);
  CHECK(!ch.enabled());
  ch.applyPeerH3DatagramSetting(1);
  CHECK(ch.enabled());

  CHECK(ch.registerFlow(0));
  const size_t maxPayload = ch.maxPayloadSize(0);
  CHECK(maxPayload > 1000 && maxPayload < 1200);
  const Bytes big(maxPayload, 0x5a);
  CHECK(ch.send(0, View(big)));
  Bytes frame;
  CHECK(ch.popOutbound(frame));
  CHECK(frame.size() <= ch.negotiatedMaxDatagramFrameSize());
  CHECK(frame.size() + kQuicShortHeaderOverhead <= ch.pathMtu());
  uint64_t flowId = 0;
  Bytes decoded;
  CHECK(decodeQuicH3(frame, flowId, decoded) && flowId == 0 &&
        decoded == big);

  const Bytes oversize(maxPayload + 1, 0x5a);
  CHECK(!ch.send(0, View(oversize)));
  CHECK(ch.stats().droppedOversize == 1);
  CHECK(ch.queuedOutbound() == 0);

  ch.setPeerMaxDatagramFrameSize(256);
  CHECK(ch.negotiatedMaxDatagramFrameSize() == 256);
  const size_t smaller = ch.maxPayloadSize(0);
  CHECK(smaller < maxPayload);
  CHECK(ch.send(0, View(Bytes(smaller, 0x11))));
  CHECK(!ch.send(0, View(Bytes(smaller + 1, 0x11))));
  CHECK(ch.stats().droppedOversize == 2);

  ch.setPathMtu(kQuicShortHeaderOverhead);
  CHECK(!ch.enabled() && ch.maxPayloadSize(0) == 0);
  CHECK(!ch.send(0, View(makeBytes("nope"))));
  CHECK(ch.stats().droppedInvalid == 1);
  ch.setPathMtu(1200);

  CHECK(!ch.send(12, View(makeBytes("unregistered"))));
  CHECK(ch.stats().droppedInvalid == 2);
  CHECK(!ch.registerFlow(1));
}

void testMultiFlowDemux() {
  DatagramChannel tx = makeChannel();
  DatagramChannel rx = makeChannel();
  const uint64_t flows[] = {0, 4, 8, 40, 400};
  for (uint64_t f : flows) {
    CHECK(tx.registerFlow(f));
    CHECK(rx.registerFlow(f));
  }
  for (uint64_t f : flows) {
    const std::string msg = "flow-" + std::to_string(f);
    CHECK(tx.send(f, View(Bytes(msg.begin(), msg.end()))));
  }
  std::vector<Bytes> wire;
  CHECK(tx.drainOutbound(wire));
  CHECK(wire.size() == 5);
  for (const Bytes& frame : wire) {
    CHECK(rx.onQuicDatagramFrame(View(frame)));
  }
  std::vector<InboundDatagram> inbound;
  CHECK(rx.drainInbound(inbound));
  CHECK(inbound.size() == 5);
  for (size_t i = 0; i < 5; ++i) {
    CHECK(inbound[i].flowId == flows[i]);
    CHECK(asString(inbound[i].payload) == "flow-" + std::to_string(flows[i]));
  }
  CHECK(rx.stats().received == 5 && rx.stats().droppedInvalid == 0);

  CHECK(tx.send(4, View(makeBytes("a4"))));
  CHECK(tx.send(8, View(makeBytes("a8"))));
  CHECK(tx.send(4, View(makeBytes("b4"))));
  CHECK(tx.drainOutbound(wire));
  for (const Bytes& frame : wire) CHECK(rx.onQuicDatagramFrame(View(frame)));
  Bytes out;
  CHECK(rx.popInbound(4, out) && asString(out) == "a4");
  CHECK(rx.popInbound(8, out) && asString(out) == "a8");
  CHECK(rx.popInbound(4, out) && asString(out) == "b4");
  CHECK(!rx.popInbound(4, out));
  CHECK(!rx.popInbound(0, out));

  CHECK(rx.onQuicDatagramFrame(View(makeQuicFrame(12, View(makeBytes("x"))))) ==
        false);
  CHECK(rx.stats().droppedInvalid == 1);
  CHECK(rx.onQuicDatagramFrame(View(makeQuicFrame(0, View(makeBytes("y"))))));
  CHECK(rx.closeFlow(0));
  CHECK(!rx.hasFlow(0));
  CHECK(rx.queuedInbound() == 0);
  CHECK(rx.stats().droppedInvalid == 2);
}

void testQueueOverflowDrop() {
  {
    DatagramChannel rx = makeChannel(3, DropPolicy::DropOldest);
    CHECK(rx.registerFlow(0));
    for (int i = 0; i < 5; ++i) {
      const std::string s = "d" + std::to_string(i);
      CHECK(rx.onQuicDatagramFrame(View(makeQuicFrame(0, View(Bytes(s.begin(), s.end()))))));
    }
    CHECK(rx.queuedInbound() == 3);
    CHECK(rx.stats().droppedInbound == 2);
    std::vector<InboundDatagram> out;
    CHECK(rx.drainInbound(out) && out.size() == 3);
    CHECK(asString(out[0].payload) == "d2");
    CHECK(asString(out[1].payload) == "d3");
    CHECK(asString(out[2].payload) == "d4");
  }
  {
    DatagramChannel rx = makeChannel(3, DropPolicy::DropNewest);
    CHECK(rx.registerFlow(0));
    for (int i = 0; i < 5; ++i) {
      const std::string s = "d" + std::to_string(i);
      const bool accepted = rx.onQuicDatagramFrame(
          View(makeQuicFrame(0, View(Bytes(s.begin(), s.end())))));
      CHECK(accepted == (i < 3));
    }
    CHECK(rx.queuedInbound() == 3);
    CHECK(rx.stats().droppedInbound == 2);
    std::vector<InboundDatagram> out;
    CHECK(rx.drainInbound(out) && out.size() == 3);
    CHECK(asString(out[0].payload) == "d0");
    CHECK(asString(out[2].payload) == "d2");
  }
  {
    DatagramChannel tx = makeChannel(2, DropPolicy::DropOldest);
    CHECK(tx.registerFlow(0));
    CHECK(tx.send(0, View(makeBytes("o0"))));
    CHECK(tx.send(0, View(makeBytes("o1"))));
    CHECK(tx.send(0, View(makeBytes("o2"))));
    CHECK(tx.stats().droppedOutbound == 1);
    std::vector<Bytes> frames;
    CHECK(tx.drainOutbound(frames) && frames.size() == 2);
    uint64_t f = 0;
    Bytes p;
    CHECK(decodeQuicH3(frames[0], f, p) && asString(p) == "o1");
    CHECK(decodeQuicH3(frames[1], f, p) && asString(p) == "o2");
  }
  {
    DatagramChannel tx = makeChannel(2, DropPolicy::DropNewest);
    CHECK(tx.registerFlow(0));
    CHECK(tx.send(0, View(makeBytes("o0"))));
    CHECK(tx.send(0, View(makeBytes("o1"))));
    CHECK(!tx.send(0, View(makeBytes("o2"))));
    CHECK(tx.stats().droppedOutbound == 1);
    std::vector<Bytes> frames;
    CHECK(tx.drainOutbound(frames) && frames.size() == 2);
    uint64_t f = 0;
    Bytes p;
    CHECK(decodeQuicH3(frames[0], f, p) && asString(p) == "o0");
    CHECK(decodeQuicH3(frames[1], f, p) && asString(p) == "o1");
  }
  {
    DatagramChannel zero = makeChannel(0, DropPolicy::DropOldest);
    CHECK(zero.registerFlow(0));
    CHECK(!zero.send(0, View(makeBytes("drop"))));
    CHECK(!zero.onQuicDatagramFrame(View(makeQuicFrame(0, View(makeBytes("drop"))))));
    CHECK(zero.stats().droppedOutbound == 1 && zero.stats().droppedInbound == 1);
  }
}

}

int main() {
  CHECK(std::strstr(OpenSSL_version(OPENSSL_VERSION), "BoringSSL") != nullptr);
  std::setvbuf(stdout, nullptr, _IONBF, 0);
  std::printf("[varint-flow-ids]\n");
  testVarintFlowIds();
  std::printf("[codec-round-trips]\n");
  testCodecRoundTrips();
  std::printf("[negotiation-and-mtu]\n");
  testNegotiationAndMtu();
  std::printf("[multi-flow-demux]\n");
  testMultiFlowDemux();
  std::printf("[queue-overflow-drop]\n");
  testQueueOverflowDrop();
  std::printf("h3_datagram_test: %d checks passed\n", checks);
  return 0;
}
