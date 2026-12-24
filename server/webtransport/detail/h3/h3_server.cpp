#include "h3_server.h"
#include "croak/quic.h"
#include <algorithm>
#include <cstring>
#include <iostream>

namespace croak {
namespace webtransport {
namespace detail {
namespace {

constexpr uint64_t kSettingQpackMaxTable = 0x01;
constexpr uint64_t kSettingMaxFieldSection = 0x06;
constexpr uint64_t kSettingEnableConnect = 0x08;
constexpr uint64_t kSettingH3Datagram = 0x33;
constexpr uint64_t kSettingWtMaxSessionsDraft02 = 0x2a9a;
constexpr uint64_t kSettingWtMaxDatagramSize = 0x2a9b;
constexpr uint64_t kSettingWtMaxSessionsDraft07 = 0xc671706a;
constexpr uint64_t kSettingWtEnabledDraft17 = 0x20b8933b;

constexpr uint64_t kStreamControl = 0x00;
constexpr uint64_t kStreamQpackEncoder = 0x02;
constexpr uint64_t kStreamQpackDecoder = 0x03;
constexpr uint64_t kFrameWebTransportStream = 0x41;

bool validOp(uint8_t op) { return op >= 0x01 && op <= 0x0b; }

std::string header(const std::vector<H3Header>& hdrs, const std::string& name) {
  for (const auto& h : hdrs) {
    if (h.name == name) return h.value;
  }
  return "";
}

}

H3Server::H3Server(H3ServerCallbacks cb) : cb_(std::move(cb)) {}

bool H3Server::sendSettings(std::string& error) {
  if (controlStreamStarted_) return true;
  Bytes settings;
  const std::pair<uint64_t, uint64_t> vals[] = {
      {kSettingQpackMaxTable, 0},
      {kSettingMaxFieldSection, 65536},
      {kSettingEnableConnect, 1},
      {kSettingH3Datagram, 1},
      {kSettingWtMaxSessionsDraft02, 100},
      {kSettingWtMaxDatagramSize, 1200},
      {kSettingWtMaxSessionsDraft07, 100},
      {kSettingWtEnabledDraft17, 1},
  };
  for (const auto& kv : vals) {
    append(settings, writeVarint(kv.first));
    append(settings, writeVarint(kv.second));
  }
  Bytes ctrl = writeVarint(kStreamControl);
  append(ctrl, encodeH3Frame(H3Frame::Settings, View(settings)));
  cb_.send(static_cast<uint64_t>(-3), View(ctrl), false);
  cb_.send(static_cast<uint64_t>(-2), View(writeVarint(kStreamQpackEncoder)), false);
  cb_.send(static_cast<uint64_t>(-1), View(writeVarint(kStreamQpackDecoder)), false);
  controlStreamStarted_ = true;
  (void)error;
  return true;
}

void H3Server::sendConnectResponse(uint64_t connectStreamId,
                                   const std::string& sessionId) {
  std::vector<H3Header> headers = {{":status", "200"},
                                   {"sec-webtransport-session-id", sessionId}};
  Bytes block = qpackEnc_.encodeFieldSection(headers, 0);
  cb_.send(connectStreamId, View(encodeH3Frame(H3Frame::Headers, View(block))), false);
  connectAccepted_ = true;
}

void H3Server::parseSettings(View payload) {
  size_t pos = 0;
  while (pos < payload.size) {
    uint64_t id = 0, val = 0, used = 0;
    if (!readVarint(payload.sub(pos), id, used)) break;
    pos += used;
    if (!readVarint(payload.sub(pos), val, used)) break;
    pos += used;
    if (id == kSettingH3Datagram && val == 1) clientSettings_ = true;
    if (id == kSettingWtMaxSessionsDraft02 && val > 0) clientSettings_ = true;
    if (id == kSettingWtMaxSessionsDraft07 && val > 0) clientSettings_ = true;
    if (id == kSettingWtEnabledDraft17 && val == 1) clientSettings_ = true;
  }
}

bool H3Server::decodeHeaders(View block, std::vector<H3Header>& out) {
  bool blocked = false, ack = false;
  if (!qpackDec_.decodeFieldSection(block, out, blocked, ack, lastError_)) {
    return false;
  }
  (void)ack;
  return true;
}

void H3Server::onStreamData(uint64_t id, View data, bool fin) {
  auto& st = streams_[id];
  append(st.buf, data);
  consumeStream(id, st);
  if (fin) st.buf.clear();
  (void)fin;
}

void H3Server::consumeStream(uint64_t id, StreamState& st) {
  const bool uni = (id & 0x2) != 0;
  if (uni) {
    if (!st.typeKnown) {
      uint64_t type = 0, used = 0;
      if (!readVarint(View(st.buf), type, used)) return;
      st.type = type;
      st.typeKnown = true;
      st.buf.erase(st.buf.begin(), st.buf.begin() + used);
    }
    if (st.type == kStreamControl) consumeControl(id, st);
    else if (st.type == kStreamQpackEncoder) {
      std::string err;
      if (!qpackDec_.feedEncoderStream(View(st.buf), err)) lastError_ = err;
      st.buf.clear();
    } else {
      st.buf.clear();
    }
    return;
  }
  consumeConnectOrData(id, st);
}

void H3Server::consumeControl(uint64_t id, StreamState& st) {
  size_t pos = 0;
  while (pos < st.buf.size()) {
    H3Frame type{};
    View payload;
    size_t used = 0;
    if (!decodeH3Frame(View(st.buf).sub(pos), type, payload, used)) break;
    pos += used;
    if (type == H3Frame::Settings) parseSettings(payload);
  }
  if (pos) st.buf.erase(st.buf.begin(), st.buf.begin() + pos);
  (void)id;
}

void H3Server::consumeConnectOrData(uint64_t id, StreamState& st) {
  if (st.isConnect) {

    st.buf.clear();
    return;
  }
  if (!st.headersDone && !st.wtStreamKnown) {

    uint64_t first = 0, used = 0;
    if (!readVarint(View(st.buf), first, used)) return;
    if (first == kFrameWebTransportStream) {
      uint64_t session = 0, u2 = 0;
      if (!readVarint(View(st.buf).sub(used), session, u2)) return;
      st.headersDone = true;
      st.wtStreamKnown = true;
      st.wtSession = session;
      if (controlStreamId_ == 0) controlStreamId_ = id;
      st.buf.erase(st.buf.begin(), st.buf.begin() + used + u2);
      consumeRecords(id, st, 0);
      return;
    }
    size_t pos = 0;
    while (pos < st.buf.size()) {
      H3Frame type{};
      View payload;
      size_t used = 0;
      if (!decodeH3Frame(View(st.buf).sub(pos), type, payload, used)) break;
      pos += used;
      if (type != H3Frame::Headers) continue;
      std::vector<H3Header> hdrs;
      if (!decodeHeaders(payload, hdrs)) {
        std::cerr << "wt: QPACK decode failed on stream " << id
                  << ": " << lastError_ << "\n";
        return;
      }
      st.headersDone = true;
      const std::string method = header(hdrs, ":method");
      const std::string proto = header(hdrs, ":protocol");
      const std::string path = header(hdrs, ":path");
      if (method == "CONNECT" && proto.find("webtransport") != std::string::npos) {
        st.isConnect = true;
        if (connectStreamId_ == 0) connectStreamId_ = id;
        cb_.onConnect(path, hdrs);
      } else {
        lastError_ = "unsupported H3 request " + method + " " + path;
      }
    }
    if (pos) st.buf.erase(st.buf.begin(), st.buf.begin() + pos);
    return;
  }

  if (!st.wtStreamKnown) {
    uint64_t signal = 0, session = 0, used = 0;
    if (!readVarint(View(st.buf), signal, used)) return;
    if (signal != kFrameWebTransportStream) {
      st.buf.clear();
      return;
    }
    size_t p = used;
    if (!readVarint(View(st.buf).sub(p), session, used)) return;
    p += used;
    st.wtSession = session;
    st.wtStreamKnown = true;
    if (controlStreamId_ == 0) controlStreamId_ = id;
    st.buf.erase(st.buf.begin(), st.buf.begin() + p);
  }
  consumeRecords(id, st, 0);
}

void H3Server::consumeRecords(uint64_t id, StreamState& st, size_t start) {
  size_t pos = start;
  while (pos < st.buf.size()) {
    uint64_t len = 0, used = 0;
    if (!readVarint(View(st.buf).sub(pos), len, used)) break;
    const size_t hdr = pos + used;
    if (len > st.buf.size() - hdr) break;
    relay::GtFrame f;
    if (decodeGtFrame(View(st.buf).sub(hdr, static_cast<size_t>(len)), f) &&
        validOp(f.op)) {
      cb_.onFrame(f);
    }
    pos = hdr + static_cast<size_t>(len);
  }
  if (pos) st.buf.erase(st.buf.begin(), st.buf.begin() + pos);
  (void)id;
}

void H3Server::onDatagramFrame(View dgPayload) {
  ++datagramFrames_;
  uint64_t qsid = 0, used = 0;
  if (!readVarint(dgPayload, qsid, used)) return;
  View payload = dgPayload.sub(used);
  relay::GtFrame f;
  bool ok = decodeGtFrame(payload, f) && validOp(f.op);
  if (!ok) {

    uint64_t sid = 0, u2 = 0;
    if (readVarint(payload, sid, u2)) {
      View p2 = payload.sub(u2);
      ok = decodeGtFrame(p2, f) && validOp(f.op);
      if (ok) payload = p2;
    }
  }
  if (ok) {
    cb_.onDatagram(payload.size);
    cb_.onFrame(f);
  }
}

}
}
}
