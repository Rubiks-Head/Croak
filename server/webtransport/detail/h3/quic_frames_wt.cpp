
#include "quic_frames_wt.h"
#include "croak/quic.h"
#include <algorithm>

namespace croak {
namespace webtransport {
namespace detail {

thread_local std::function<void(View)>* tlsDatagramSink = nullptr;

DatagramSinkScope::DatagramSinkScope(const std::function<void(View)>& sink) {
  tlsDatagramSink = const_cast<std::function<void(View)>*>(&sink);
}
DatagramSinkScope::~DatagramSinkScope() { tlsDatagramSink = nullptr; }

std::function<void(View)>* activeDatagramSink() { return tlsDatagramSink; }

}
}

namespace quic_driver {
namespace detail {
namespace {

uint32_t be32(const uint8_t* p) {
  return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
         (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

size_t skipVarints(View in, size_t pos, size_t count) {
  for (size_t i = 0; i < count; ++i) {
    uint64_t v = 0, used = 0;
    if (!readVarint(in.sub(pos), v, used)) return 0;
    pos += used;
  }
  return pos;
}

}

bool splitDatagram(View dg, std::vector<View>& packets) {
  packets.clear();
  size_t pos = 0;
  while (pos < dg.size) {
    const uint8_t first = dg[pos];
    if ((first & 0x80) == 0) {
      if ((first & 0x40) == 0 || dg.size - pos < 2) return false;
      packets.push_back(dg.sub(pos));
      return true;
    }
    if ((first & 0xc0) != 0xc0 || dg.size - pos < 6) return false;
    if (be32(dg.data + pos + 1) != 1) return false;
    const uint8_t type = (first >> 4) & 0x03;
    size_t p = pos + 5;
    const size_t dcidLen = dg[p++];
    if (dcidLen > 20 || p + dcidLen + 1 > dg.size) return false;
    p += dcidLen;
    const size_t scidLen = dg[p++];
    if (scidLen > 20 || p + scidLen > dg.size) return false;
    p += scidLen;
    if (type == static_cast<uint8_t>(quicpkt::PacketType::Initial)) {
      uint64_t tokenLen = 0, used = 0;
      if (!readVarint(dg.sub(p), tokenLen, used)) return false;
      p += used;
      if (tokenLen > dg.size - p) return false;
      p += static_cast<size_t>(tokenLen);
    }
    uint64_t len = 0, used = 0;
    if (!readVarint(dg.sub(p), len, used)) return false;
    p += used;
    if (len < 4 || len > dg.size - p) return false;
    p += static_cast<size_t>(len);
    packets.push_back(View(dg.data + pos, p - pos));
    pos = p;
  }
  return !packets.empty();
}

size_t parseFrame(View in, ParsedFrame& out) {
  out = ParsedFrame{};
  if (in.empty()) return 0;
  const uint8_t tag = in[0];
  out.tag = tag;

  size_t pos = 1, used = 0;
  if (tag == 0x00 || tag == 0x01 || tag == 0x1e) {
    out.raw = in.sub(0, 1);
    return 1;
  }
  if (tag == 0x02 || tag == 0x03) {
    if (!quicpkt::decodeAckFrame(in, out.ack)) return 0;
    const size_t p = skipVarints(in, 1, 2);
    if (!p) return 0;
    uint64_t count = 0;
    if (!readVarint(in.sub(p), count, used) || count > in.size) return 0;
    const size_t varints = 4 + 2 * static_cast<size_t>(count) + (tag == 0x03 ? 3 : 0);
    pos = skipVarints(in, 1, varints);
    if (!pos) return 0;
    out.raw = in.sub(0, pos);
    return pos;
  }
  if (tag == 0x04 || tag == 0x05) {
    pos = skipVarints(in, 1, tag == 0x04 ? 3 : 2);
    if (!pos) return 0;
    readVarint(in.sub(1), out.streamId, used);
    if (tag == 0x04) readVarint(in.sub(1 + used), out.closeCode, used);
    out.raw = in.sub(0, pos);
    return pos;
  }
  if (tag == 0x06) {
    uint64_t len = 0;
    pos = skipVarints(in, 1, 1);
    if (!pos) return 0;
    if (!readVarint(in.sub(pos), len, used)) return 0;
    pos += used;
    if (len > in.size - pos) return 0;
    readVarint(in.sub(1), out.offset, used);
    out.data = in.sub(pos, static_cast<size_t>(len));
    pos += static_cast<size_t>(len);
    out.raw = in.sub(0, pos);
    return pos;
  }
  if ((tag & 0xf8) == static_cast<uint8_t>(QuicFrame::Stream)) {
    const bool hasOff = (tag & 0x02) != 0;
    const bool hasLen = (tag & 0x04) != 0;
    out.fin = (tag & 0x01) != 0;
    if (!readVarint(in.sub(pos), out.streamId, used)) return 0;
    pos += used;
    if (hasOff) {
      if (!readVarint(in.sub(pos), out.offset, used)) return 0;
      pos += used;
    }
    uint64_t len = in.size - pos;
    if (hasLen) {
      if (!readVarint(in.sub(pos), len, used)) return 0;
      pos += used;
    }
    if (len > in.size - pos) return 0;
    out.data = in.sub(pos, static_cast<size_t>(len));
    pos += static_cast<size_t>(len);
    out.raw = in.sub(0, pos);
    return pos;
  }
  if (tag == 0x10 || tag == 0x12 || tag == 0x13 || tag == 0x15) {
    pos = skipVarints(in, 1, 1);
  } else if (tag == 0x11 || tag == 0x14 || tag == 0x1a || tag == 0x1b) {
    pos = skipVarints(in, 1, 2);
  } else if (tag == 0x16 || tag == 0x17 || tag == 0x19) {
    pos = skipVarints(in, 1, 2);
    if (pos && tag == 0x16) {
      uint64_t tokenLen = 0;
      if (!readVarint(in.sub(pos), tokenLen, used)) return 0;
      pos += used;
      if (tokenLen > in.size - pos) return 0;
      pos += static_cast<size_t>(tokenLen);
    }
  } else if (tag == 0x18) {
    pos = skipVarints(in, 1, 4);
    if (pos && pos < in.size) pos += 1 + in[pos];
    if (pos + 16 > in.size) return 0;
    pos += 16;
  } else if (tag == 0x20) {
    pos = skipVarints(in, 1, 4);
    if (pos) readVarint(in.sub(1), out.streamId, used);
  } else if (tag == 0x30 || tag == 0x31) {
    uint64_t len = 0;
    if (!readVarint(in.sub(1), len, used)) return 0;
    pos = 1 + used;
    if (len > in.size - pos) return 0;
    out.data = in.sub(pos, static_cast<size_t>(len));
    pos += static_cast<size_t>(len);
    out.raw = in.sub(0, pos);
    auto* sink = croak::webtransport::detail::activeDatagramSink();
    if (sink && *sink) (*sink)(out.data);
    return pos;
  } else if (tag == 0x1c || tag == 0x1d) {
    pos = skipVarints(in, 1, tag == 0x1c ? 3 : 2);
    if (!pos) return 0;
    readVarint(in.sub(1), out.closeCode, used);
    if (tag == 0x1c) readVarint(in.sub(1 + used), out.closeCode, used);

    if (pos > in.size) return 0;
    pos += in.size - pos;
  } else {
    return 0;
  }
  if (!pos || pos > in.size) return 0;
  out.raw = in.sub(0, pos);
  return pos;
}

Bytes buildAckFrame(const std::vector<uint64_t>& pns) {
  Bytes out;
  if (pns.empty()) return out;
  std::vector<uint64_t> v = pns;
  std::sort(v.begin(), v.end());
  v.erase(std::unique(v.begin(), v.end()), v.end());
  std::reverse(v.begin(), v.end());
  struct Range { uint64_t largest, smallest; };
  std::vector<Range> ranges;
  for (uint64_t pn : v) {
    if (ranges.empty() || ranges.back().smallest == 0 ||
        pn != ranges.back().smallest - 1) {
      ranges.push_back({pn, pn});
    } else {
      ranges.back().smallest = pn;
    }
  }
  quicpkt::AckFrame f;
  f.largestAcked = ranges[0].largest;
  f.firstAckRange = ranges[0].largest - ranges[0].smallest;
  for (size_t i = 1; i < ranges.size(); ++i) {
    quicpkt::AckRange r;
    r.gap = ranges[i - 1].smallest - ranges[i].largest - 1;
    r.range = ranges[i].largest - ranges[i].smallest;
    f.additionalRanges.push_back(r);
  }
  quicpkt::encodeAckFrame(f, out);
  return out;
}

bool ackCovers(const quicpkt::AckFrame& ack, uint64_t pn) {
  std::vector<std::pair<uint64_t, uint64_t>> ranges;
  uint64_t cur = ack.largestAcked;
  const uint64_t low = cur >= ack.firstAckRange ? cur - ack.firstAckRange : 0;
  ranges.push_back({low, cur});
  if (cur <= ack.firstAckRange) {
    for (const auto& r : ranges) if (pn >= r.first && pn <= r.second) return true;
    return false;
  }
  cur -= ack.firstAckRange + 1;
  for (const auto& r : ack.additionalRanges) {
    if (cur < r.gap || cur - r.gap == 0) break;
    cur -= r.gap + 1;
    const uint64_t end = cur;
    const uint64_t start = end >= r.range ? end - r.range : 0;
    ranges.push_back({start, end});
    if (end <= r.range) break;
    cur = end - r.range - 1;
  }
  for (const auto& r : ranges) if (pn >= r.first && pn <= r.second) return true;
  return false;
}

struct StreamAssembler {
  uint64_t consumed = 0;
  size_t lastHave = 0;
  std::map<uint64_t, Bytes> pending;
};

void mergeChunk(std::map<uint64_t, Bytes>& chunks, Bytes& contiguous,
                uint64_t baseOffset, uint64_t offset, View data) {
  (void)baseOffset;
  static thread_local std::map<const std::map<uint64_t, Bytes>*, StreamAssembler> state;
  auto& a = state[&chunks];
  const size_t have = contiguous.size();
  if (a.lastHave >= have) a.consumed += a.lastHave - have;
  const uint64_t end = a.consumed + have;
  if (offset < end) {
    const uint64_t skip = end - offset;
    if (skip >= data.size) { a.lastHave = have; return; }
    data = data.sub(static_cast<size_t>(skip));
    offset = end;
  }
  if (a.pending.size() > 256 && a.pending.find(offset) == a.pending.end()) return;
  a.pending[offset] = Bytes(data.data, data.data + data.size);
  uint64_t cur = end;
  for (;;) {
    auto it = a.pending.find(cur);
    if (it == a.pending.end()) break;
    append(contiguous, View(it->second));
    cur += it->second.size();
    a.pending.erase(it);
  }
  a.lastHave = contiguous.size();
}

bool parseInitialCids(View packet, Bytes& dcid, Bytes& scid) {
  if (packet.size < 6 || (packet[0] & 0xc0) != 0xc0 || be32(packet.data + 1) != 1) {
    return false;
  }
  size_t p = 5;
  const size_t dcidLen = packet[p++];
  if (dcidLen > 20 || p + dcidLen + 1 > packet.size) return false;
  dcid.assign(packet.data + p, packet.data + p + dcidLen);
  p += dcidLen;
  const size_t scidLen = packet[p++];
  if (scidLen > 20 || p + scidLen > packet.size) return false;
  scid.assign(packet.data + p, packet.data + p + scidLen);
  return true;
}

}
}
}
