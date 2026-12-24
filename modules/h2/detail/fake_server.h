#pragma once
#include "h2_client.h"
#include "detail/internal.h"
#include "hpack/hpack.h"
#include <condition_variable>
#include <cstring>
#include <deque>
#include <map>
#include <mutex>
#include <string>
#include <vector>

namespace croak {
namespace h2 {
namespace test {
using detail::str;
using hpack::viewOf;

struct Pipe : H2IO {
  std::mutex mu;
  std::condition_variable cv;
  std::deque<uint8_t> buf;
  bool closed = false;

  size_t read(uint8_t* dst, size_t max) override {
    std::unique_lock<std::mutex> lk(mu);
    cv.wait(lk, [&] { return !buf.empty() || closed; });
    if (buf.empty()) return 0;
    const size_t n = max < buf.size() ? max : buf.size();
    for (size_t i = 0; i < n; ++i) { dst[i] = buf.front(); buf.pop_front(); }
    return n;
  }
  bool write(View data) override {
    std::lock_guard<std::mutex> lk(mu);
    buf.insert(buf.end(), data.data, data.data + data.size);
    cv.notify_all();
    return true;
  }
  void close() {
    { std::lock_guard<std::mutex> lk(mu); closed = true; }
    cv.notify_all();
  }
};

struct DirectionalIO : H2IO {
  Pipe& in;
  Pipe& out;
  DirectionalIO(Pipe& i, Pipe& o) : in(i), out(o) {}
  size_t read(uint8_t* dst, size_t max) override { return in.read(dst, max); }
  bool write(View data) override { return out.write(data); }
};

void appendSetting(Bytes& out, uint16_t id, uint32_t value) {
  out.push_back(uint8_t(id >> 8));
  out.push_back(uint8_t(id));
  out.push_back(uint8_t(value >> 24));
  out.push_back(uint8_t(value >> 16));
  out.push_back(uint8_t(value >> 8));
  out.push_back(uint8_t(value));
}

uint32_t u32(const uint8_t* p) {
  return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | p[3];
}

void putU32(Bytes& out, uint32_t v) {
  out.push_back(uint8_t(v >> 24));
  out.push_back(uint8_t(v >> 16));
  out.push_back(uint8_t(v >> 8));
  out.push_back(uint8_t(v));
}

struct RequestState {
  hpack::Headers headers;
  Bytes body;
  bool headersComplete = false;
  bool endStream = false;
};

class FakeServer {
 public:
  FakeServer(Pipe& in, Pipe& out) : in_(in), out_(out) {}

  void run() {
    Bytes settings;
    appendSetting(settings, uint16_t(SettingId::HeaderTableSize), 4096);
    appendSetting(settings, uint16_t(SettingId::InitialWindowSize), 64);
    appendSetting(settings, uint16_t(SettingId::MaxFrameSize), 16384);
    send(uint8_t(FrameType::Settings), 0, 0, View(settings));

    uint8_t preface[24];
    if (!readExact(preface, sizeof(preface))) return;
    prefaceOk = std::memcmp(preface, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24) == 0;

    for (;;) {
      Frame f;
      Bytes p;
      if (!recvFrame(f, p)) break;
      if (!dispatch(f, View(p))) break;
      if (cancelSeen) break;
    }
    out_.close();
  }

  bool prefaceOk = false;
  bool settingsAck = false;
  bool pingAck = false;
  bool clientGoAway = false;
  bool cancelSeen = false;
  uint32_t clientSettingsWindow = 0;
  uint32_t clientSettingsTable = 0;
  uint32_t connWindowUpdates = 0;
  uint32_t streamWindowUpdates = 0;
  uint32_t priorityFrames = 0;
  uint32_t rstStreamId = 0;
  uint32_t rstStreamCode = 0;
  uint32_t goawayLastId = 0;
  uint32_t goawayError = 0;
  std::string goawayDebug;
  std::map<uint32_t, RequestState> requests;

 private:
  bool readExact(uint8_t* dst, size_t len) {
    size_t got = 0;
    while (got < len) {
      const size_t n = in_.read(dst + got, len - got);
      if (n == 0) return false;
      got += n;
    }
    return true;
  }
  void send(uint8_t type, uint8_t flags, uint32_t sid, View p) {
    const Bytes frame = encodeFrame(type, flags, sid, p);
    out_.write(View(frame));
  }
  bool recvFrame(Frame& f, Bytes& p) {
    uint8_t head[9];
    if (!readExact(head, sizeof(head))) return false;
    if (!decodeFrameHeader(View(head, sizeof(head)), f)) return false;
    p.resize(f.length);
    if (f.length && !readExact(p.data(), f.length)) return false;
    f.payload = View(p);
    return true;
  }
  void sendWindowUpdate(uint32_t sid, uint32_t inc) {
    Bytes p;
    putU32(p, inc);
    send(uint8_t(FrameType::WindowUpdate), 0, sid, View(p));
    if (sid == 0) ++connWindowUpdates;
    else ++streamWindowUpdates;
  }
  void sendHeaders(uint32_t sid, const hpack::Headers& headers, bool endStream) {
    const Bytes block = respEncoder_.encode(headers);
    const size_t limit = 16384;
    size_t off = 0;
    bool first = true;
    do {
      const size_t chunk = limit < block.size() - off ? limit : block.size() - off;
      const bool last = off + chunk == block.size();
      const uint8_t flags = (last ? uint8_t(FrameFlags::EndHeaders) : 0) |
                            (last && endStream ? uint8_t(FrameFlags::EndStream) : 0);
      const uint8_t type = first ? uint8_t(FrameType::Headers)
                                 : uint8_t(FrameType::Continuation);
      send(type, flags, sid, View(block).sub(off, chunk));
      off += chunk;
      first = false;
    } while (off < block.size());
  }
  void emitResponse(uint32_t sid) {
    const std::string path = header(sid, ":path");
    if (path == "/get") {
      const uint8_t prio[5] = {0, 0, 0, 0, 16};
      send(uint8_t(FrameType::Priority), 0, sid, View(prio, 5));
      send(uint8_t(FrameType::Ping), 0, 0, viewOf("ping1234"));
      sendHeaders(sid, {{":status", "200"}, {"content-type", "text/plain"},
                        {"x-order", "first"}, {"x-order", "second"},
                        {"x-echo", "hello-h2"}}, false);
      Bytes big(250, 'G');
      for (size_t i = 0; i < big.size(); i += 84)
        send(uint8_t(FrameType::Data), 0, sid, View(big).sub(i, 84));
      sendHeaders(sid, {{"x-checksum", "deadbeef"}}, true);
    } else if (path == "/post") {
      sendHeaders(sid, {{":status", "201"}, {"x-received",
                      std::to_string(requests[sid].body.size())}}, true);
    } else if (path == "/a") {
      pendingA_ = true;
      maybeEmitConcurrent();
    } else if (path == "/b") {
      pendingB_ = true;
      maybeEmitConcurrent();
    } else if (path == "/reset") {
      Bytes p;
      putU32(p, uint32_t(ErrorCode::Cancel));
      send(uint8_t(FrameType::RstStream), 0, sid, View(p));
      Bytes g;
      putU32(g, sid);
      putU32(g, uint32_t(ErrorCode::NoError));
      append(g, "bye");
      send(uint8_t(FrameType::GoAway), 0, 0, View(g));
    }

  }
  void maybeEmitConcurrent() {
    if (!pendingA_ || !pendingB_) return;
    pendingA_ = pendingB_ = false;

    std::string bigVal(20000, 'A');
    sendHeaders(7, {{":status", "200"}, {"x-big", bigVal}, {"x-seq", "seven"}}, false);
    Bytes body7(64, '7');
    send(uint8_t(FrameType::Data), uint8_t(FrameFlags::EndStream), 7, View(body7));
    sendHeaders(5, {{":status", "202"}, {"x-seq", "five"}}, false);
    Bytes body5(32, '5');
    send(uint8_t(FrameType::Data), uint8_t(FrameFlags::EndStream), 5, View(body5));
  }
  std::string header(uint32_t sid, const char* name) const {
    const auto it = requests.find(sid);
    if (it == requests.end()) return {};
    for (const auto& [k, v] : it->second.headers) if (k == name) return v;
    return {};
  }
  bool dispatch(const Frame& f, View p) {
    switch (static_cast<FrameType>(f.type)) {
      case FrameType::Settings: {
        if (f.flags & uint8_t(FrameFlags::Ack)) { settingsAck = true; return true; }
        if (p.size % 6 != 0) return false;
        for (size_t i = 0; i < p.size; i += 6) {
          const uint16_t id = uint16_t(p[i]) << 8 | p[i + 1];
          const uint32_t v = u32(p.data + i + 2);
          if (id == uint16_t(SettingId::HeaderTableSize)) clientSettingsTable = v;
          if (id == uint16_t(SettingId::InitialWindowSize)) clientSettingsWindow = v;
        }
        send(uint8_t(FrameType::Settings), uint8_t(FrameFlags::Ack), 0, {});
        return true;
      }
      case FrameType::Headers:
      case FrameType::Continuation: {
        View frag = p;
        if (f.type == uint8_t(FrameType::Headers)) {
          blocks_[f.streamId].clear();
          if (f.flags & uint8_t(FrameFlags::Padded)) {
            const uint32_t pad = frag[0];
            frag = frag.sub(1);
            if (pad > frag.size) return false;
            frag = frag.sub(0, frag.size - pad);
          }
          if (f.flags & uint8_t(FrameFlags::Priority)) {
            if (frag.size < 5) return false;
            frag = frag.sub(5);
          }
        }
        append(blocks_[f.streamId], frag);
        if (f.flags & uint8_t(FrameFlags::EndHeaders)) {
          RequestState& st = requests[f.streamId];
          if (!reqDecoder_.decode(View(blocks_[f.streamId]), st.headers)) return false;
          st.headersComplete = true;
          if (f.flags & uint8_t(FrameFlags::EndStream)) {
            st.endStream = true;
            emitResponse(f.streamId);
          }
        }
        return true;
      }
      case FrameType::Data: {
        View body = p;
        if (f.flags & uint8_t(FrameFlags::Padded)) {
          const uint32_t pad = body[0];
          body = body.sub(1);
          if (pad > body.size) return false;
          body = body.sub(0, body.size - pad);
        }
        append(requests[f.streamId].body, body);
        sendWindowUpdate(0, f.length);
        sendWindowUpdate(f.streamId, f.length);
        if (f.flags & uint8_t(FrameFlags::EndStream)) {
          requests[f.streamId].endStream = true;
          emitResponse(f.streamId);
        }
        return true;
      }
      case FrameType::WindowUpdate: return true;
      case FrameType::Ping:
        if (!(f.flags & uint8_t(FrameFlags::Ack)))
          send(uint8_t(FrameType::Ping), uint8_t(FrameFlags::Ack), 0, p);
        else pingAck = true;
        return true;
      case FrameType::Priority: ++priorityFrames; return true;
      case FrameType::RstStream:
        rstStreamId = f.streamId;
        rstStreamCode = u32(p.data);
        if (rstStreamId == 11) cancelSeen = true;
        return true;
      case FrameType::GoAway:
        clientGoAway = true;
        goawayLastId = u32(p.data) & 0x7fffffffu;
        goawayError = u32(p.data + 4);
        goawayDebug = str(p.sub(8));
        return true;
      default: return true;
    }
  }

  Pipe& in_;
  Pipe& out_;
  hpack::Decoder reqDecoder_{4096};
  hpack::Encoder respEncoder_{4096, true};
  std::map<uint32_t, Bytes> blocks_;
  bool pendingA_ = false;
  bool pendingB_ = false;
};
}
}
}
