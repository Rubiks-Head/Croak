#include "datagram.h"

namespace croak {
namespace h3 {
namespace datagram {
namespace {

constexpr uint64_t kMaxVarint = (uint64_t{1} << 62) - 1;

}

size_t varintSize(uint64_t v) {
  if (v > kMaxVarint) return 0;
  if (v < 64) return 1;
  if (v < 16384) return 2;
  if (v < (uint64_t{1} << 30)) return 4;
  return 8;
}

bool toQuarterStreamId(uint64_t flowId, uint64_t& quarterId) {

  if ((flowId & 0x03) != 0) return false;
  const uint64_t quarter = flowId / 4;
  if (quarter > kMaxVarint || fromQuarterStreamId(quarter) != flowId) {
    return false;
  }
  quarterId = quarter;
  return true;
}

uint64_t fromQuarterStreamId(uint64_t quarterId) { return quarterId * 4; }

Bytes encodeH3Datagram(uint64_t flowId, View payload) {
  uint64_t quarter = 0;
  if (!toQuarterStreamId(flowId, quarter)) return {};
  const Bytes q = writeVarint(quarter);
  if (q.empty()) return {};
  Bytes body = q;
  append(body, payload);
  const Bytes len = writeVarint(body.size());
  if (len.empty()) return {};
  Bytes out = writeVarint(kH3FrameDatagram);
  append(out, len);
  append(out, View(body));
  return out;
}

bool decodeH3DatagramBody(View body, uint64_t& flowId, View& payload) {
  uint64_t quarter = 0;
  size_t used = 0;
  if (!readVarint(body, quarter, used) || used > body.size) return false;
  flowId = fromQuarterStreamId(quarter);
  payload = body.sub(used);
  return true;
}

bool decodeH3Datagram(View in, uint64_t& flowId, View& payload, size_t& used) {
  uint64_t type = 0, len = 0;
  size_t p = 0, u = 0;
  if (!readVarint(in, type, u)) return false;
  p += u;
  if (type != kH3FrameDatagram) return false;
  if (!readVarint(in.sub(p), len, u)) return false;
  p += u;
  if (len > in.size - p) return false;
  const View body = in.sub(p, static_cast<size_t>(len));
  if (!decodeH3DatagramBody(body, flowId, payload)) return false;
  used = p + static_cast<size_t>(len);
  return true;
}

Bytes encodeQuicDatagramFrame(size_t len, View payload) {
  if (len != payload.size) return {};
  const Bytes lenBytes = writeVarint(len);
  if (lenBytes.empty()) return {};
  Bytes out;
  out.push_back(kQuicDatagramWithLen);
  append(out, View(lenBytes));
  append(out, payload);
  return out;
}

Bytes encodeQuicDatagramNoLenFrame(View payload) {
  Bytes out;
  out.push_back(kQuicDatagramNoLen);
  append(out, payload);
  return out;
}

bool decodeQuicDatagramFrame(View frame, View& payload, size_t& used) {
  if (frame.empty()) return false;
  const uint8_t tag = frame[0];
  if (tag == kQuicDatagramNoLen) {
    payload = frame.sub(1);
    used = frame.size;
    return true;
  }
  if (tag != kQuicDatagramWithLen) return false;
  uint64_t len = 0;
  size_t u = 0;
  if (!readVarint(frame.sub(1), len, u)) return false;
  const size_t p = 1 + u;
  if (len > frame.size - p) return false;
  payload = frame.sub(p, static_cast<size_t>(len));
  used = p + static_cast<size_t>(len);
  return true;
}

Bytes encodeH3DatagramSetting(bool enabled) {
  return writeVarint(enabled ? 1 : 0);
}

bool decodeH3DatagramSetting(View payload, bool& enabled) {
  uint64_t v = 0;
  size_t used = 0;
  if (!readVarint(payload, v, used) || used != payload.size) return false;
  if (v > 1) return false;
  enabled = (v == 1);
  return true;
}

Bytes encodeMaxDatagramFrameSizeParam(uint64_t size) {
  return writeVarint(size);
}

bool decodeMaxDatagramFrameSizeParam(View value, uint64_t& size) {
  uint64_t v = 0;
  size_t used = 0;
  if (!readVarint(value, v, used) || used != value.size) return false;
  size = v;
  return true;
}

}
}
}
