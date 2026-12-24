#include "detail/testsupport/h2/h2_server.h"
#include "detail/testsupport/handler.h"
#include "h2_client.h"

#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <map>
#include <mutex>

namespace croak {
namespace relay {
namespace testsupport {
namespace h2 {
namespace {

using croak::h2::Frame;
using croak::h2::FrameFlags;
using croak::h2::FrameType;
using croak::h2::SettingId;
using croak::h2::encodeFrame;
using croak::h2::decodeFrameHeader;
using croak::h2::hpack::Decoder;
using croak::h2::hpack::Encoder;
using croak::h2::hpack::Headers;

void putU32(Bytes& out, uint32_t v) {
  out.push_back(uint8_t(v >> 24)); out.push_back(uint8_t(v >> 16));
  out.push_back(uint8_t(v >> 8)); out.push_back(uint8_t(v));
}
uint32_t getU32(View v) {
  return (uint32_t(v[0]) << 24) | (uint32_t(v[1]) << 16) |
         (uint32_t(v[2]) << 8) | v[3];
}
void appendSetting(Bytes& out, uint16_t id, uint32_t val) {
  out.push_back(uint8_t(id >> 8)); out.push_back(uint8_t(id));
  putU32(out, val);
}

struct StreamState {
  Headers headers;
  Bytes body;
  Bytes block;
  bool endStream = false;
};

class Server {
 public:
  Server(croak::ByteTransport& w, intptr_t fd, TestHandler& c)
      : wire_(w), fd_(fd), ctx_(c) {}

  bool run() {
    Bytes settings;
    appendSetting(settings, uint16_t(SettingId::MaxFrameSize), 16384);
    appendSetting(settings, uint16_t(SettingId::InitialWindowSize), 65535);
    if (!send(uint8_t(FrameType::Settings), 0, 0, View(settings))) return false;
    uint8_t preface[24];
    if (!readExact(preface, sizeof(preface)) ||
        std::memcmp(preface, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24) != 0) return false;
    for (;;) {
      Frame f;
      Bytes payload;
      if (!readFrame(f, payload)) return false;
      if (!dispatch(f, View(payload))) return false;
    }
  }

 private:
  bool readExact(uint8_t* dst, size_t len) {
    size_t got = 0;
    while (got < len) {
      const int n = wire_.recv(dst + got, len - got);
      if (n <= 0) return false;
      got += static_cast<size_t>(n);
    }
    return true;
  }
  bool send(uint8_t type, uint8_t flags, uint32_t sid, View payload) {
    const Bytes frame = encodeFrame(type, flags, sid, payload);
    return wire_.send(View(frame));
  }
  bool readFrame(Frame& f, Bytes& payload) {
    uint8_t head[9];
    if (!readExact(head, sizeof(head))) return false;
    if (!decodeFrameHeader(View(head, sizeof(head)), f)) return false;
    payload.resize(f.length);
    if (f.length && !readExact(payload.data(), f.length)) return false;
    f.payload = View(payload);
    return true;
  }
  bool sendHeaders(uint32_t sid, const Headers& headers, bool endStream) {
    const Bytes block = enc_.encode(headers);
    size_t off = 0;
    bool first = true;
    do {
      const size_t chunk = std::min<size_t>(16384, block.size() - off);
      const bool last = off + chunk == block.size();
      const uint8_t flags = uint8_t(last ? uint8_t(FrameFlags::EndHeaders) : 0) |
                            uint8_t(last && endStream ? uint8_t(FrameFlags::EndStream) : 0);
      const uint8_t type = first ? uint8_t(FrameType::Headers)
                                 : uint8_t(FrameType::Continuation);
      if (!send(type, flags, sid, View(block).sub(off, chunk))) return false;
      off += chunk; first = false;
    } while (off < block.size());
    return true;
  }
  bool sendData(uint32_t sid, View data, bool endStream) {
    size_t off = 0;
    do {
      const size_t chunk = std::min<size_t>(16384, data.size - off);
      const bool last = off + chunk == data.size;
      {
        std::unique_lock<std::mutex> lk(winMu_);
        if (!winCv_.wait_for(lk, std::chrono::seconds(5), [&] {
              return connWin_ >= static_cast<int64_t>(chunk) &&
                     streamWin_[sid] >= static_cast<int64_t>(chunk);
            })) return false;
        connWin_ -= static_cast<int64_t>(chunk);
        streamWin_[sid] -= static_cast<int64_t>(chunk);
      }
      if (!send(uint8_t(FrameType::Data),
                uint8_t(last && endStream ? uint8_t(FrameFlags::EndStream) : 0),
                sid, data.sub(off, chunk))) return false;
      off += chunk;
    } while (off < data.size);
    if (data.empty() && endStream)
      return send(uint8_t(FrameType::Data), uint8_t(FrameFlags::EndStream), sid, {});
    return true;
  }
  bool emit(uint32_t sid) {
    StreamState& st = streams_[sid];
    std::string method, path;
    for (const auto& [k, v] : st.headers) {
      if (k == ":method") method = v;
      if (k == ":path") path = v;
    }
    const size_t q = path.find('?');
    UrlSpec u{"https", "localhost", 443, path.substr(0, q),
              q == std::string::npos ? "" : path.substr(q + 1), "localhost"};
    TestResponse resp = handleTestRequest(method, u, st.headers, st.body, ctx_);
    Headers out;
    out.emplace_back(":status", std::to_string(resp.status));
    for (const auto& [k, v] : resp.headers) out.emplace_back(k, v);
    const bool slow = u.path == "/slow";
    if (!sendHeaders(sid, out, false)) return false;
    if (slow) {
      if (!sendData(sid, View(resp.body).sub(0, 16384), false)) return false;
      if (peerClosed(fd_, 2000)) { ctx_.stats.aborts++; return false; }
      return sendData(sid, View(resp.body).sub(16384), true);
    }
    return sendData(sid, View(resp.body), true);
  }
  bool dispatch(const Frame& f, View p) {
    switch (static_cast<FrameType>(f.type)) {
      case FrameType::Settings:
        if (!(f.flags & uint8_t(FrameFlags::Ack))) {
          for (size_t i = 0; i + 5 < p.size; i += 6) {
            const uint16_t id = uint16_t(p[i]) << 8 | p[i + 1];
            if (id == uint16_t(SettingId::InitialWindowSize)) {
              const int64_t next = getU32(p.sub(i + 2, 4)) & 0x7fffffff;
              std::lock_guard<std::mutex> lk(winMu_);
              const int64_t delta = next - streamInitial_;
              streamInitial_ = next;
              for (auto& kv : streamWin_) kv.second += delta;
              winCv_.notify_all();
            }
          }
          return send(uint8_t(FrameType::Settings), uint8_t(FrameFlags::Ack), 0, {});
        }
        return true;
      case FrameType::WindowUpdate: {
        if (p.size < 4) return false;
        const int64_t inc = getU32(p.sub(0, 4)) & 0x7fffffff;
        std::lock_guard<std::mutex> lk(winMu_);
        if (f.streamId == 0) connWin_ += inc;
        else streamWin_[f.streamId] += inc;
        winCv_.notify_all();
        return true;
      }
      case FrameType::Ping:
        return (f.flags & uint8_t(FrameFlags::Ack)) ? true
            : send(uint8_t(FrameType::Ping), uint8_t(FrameFlags::Ack), 0, p);
      case FrameType::Headers:
      case FrameType::Continuation: {
        View frag = p;
        if (f.type == uint8_t(FrameType::Headers)) {
          auto& st = streams_[f.streamId];
          st.block.clear();
          { std::lock_guard<std::mutex> lk(winMu_); streamWin_[f.streamId] = streamInitial_; }
          if (f.flags & uint8_t(FrameFlags::Padded)) {
            if (frag.empty()) return false;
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
        auto& st = streams_[f.streamId];
        append(st.block, frag);
        if (f.flags & uint8_t(FrameFlags::EndHeaders)) {
          if (!dec_.decode(View(st.block), st.headers)) return false;
          st.block.clear();
          if (f.flags & uint8_t(FrameFlags::EndStream)) {
            st.endStream = true;
            return emit(f.streamId);
          }
        }
        return true;
      }
      case FrameType::Data: {
        auto& st = streams_[f.streamId];
        append(st.body, p);
        Bytes upd;
        putU32(upd, uint32_t(p.size));
        if (!send(uint8_t(FrameType::WindowUpdate), 0, 0, View(upd))) return false;
        if (!send(uint8_t(FrameType::WindowUpdate), 0, f.streamId, View(upd))) return false;
        if (f.flags & uint8_t(FrameFlags::EndStream)) {
          st.endStream = true;
          return emit(f.streamId);
        }
        return true;
      }
      case FrameType::RstStream:
        ctx_.stats.h2Resets++;
        ctx_.stats.aborts++;
        return false;
      case FrameType::GoAway: return false;
      default: return true;
    }
  }

  croak::ByteTransport& wire_;
  intptr_t fd_;
  TestHandler& ctx_;
  Decoder dec_{4096};
  Encoder enc_{4096, true};
  std::map<uint32_t, StreamState> streams_;
  std::mutex winMu_;
  std::condition_variable winCv_;
  int64_t connWin_ = 8u << 20;
  int64_t streamInitial_ = 65535;
  std::map<uint32_t, int64_t> streamWin_;
};

}

void serveH2(croak::ByteTransport& wire, intptr_t rawFd, TestHandler& ctx) {
  Server s(wire, rawFd, ctx);
  s.run();
}

}
}
}
}
