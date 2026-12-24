#include "h2_client.h"
#include "detail/internal.h"
#include <algorithm>
#include <cctype>
#include <cstring>

namespace croak {
namespace h2 {
using detail::kMaxFrameSizeLimit;
using detail::kMaxWindow;
using detail::readU16;
using detail::readU32;
namespace {

constexpr char kClientPreface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

std::string lower(std::string s) {
  for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

bool forbiddenRequestHeader(const std::string& name) {
  return name == "connection" || name == "keep-alive" || name == "proxy-connection" ||
         name == "transfer-encoding" || name == "upgrade" || name == "host";
}

}

Bytes encodeFrame(uint8_t type, uint8_t flags, uint32_t streamId, View payload) {
  Bytes out;
  out.reserve(9 + payload.size);
  const uint32_t len = static_cast<uint32_t>(payload.size);
  out.push_back(static_cast<uint8_t>((len >> 16) & 0xff));
  out.push_back(static_cast<uint8_t>((len >> 8) & 0xff));
  out.push_back(static_cast<uint8_t>(len & 0xff));
  out.push_back(type);
  out.push_back(flags);
  out.push_back(static_cast<uint8_t>((streamId >> 24) & 0x7f));
  out.push_back(static_cast<uint8_t>((streamId >> 16) & 0xff));
  out.push_back(static_cast<uint8_t>((streamId >> 8) & 0xff));
  out.push_back(static_cast<uint8_t>(streamId & 0xff));
  append(out, payload);
  return out;
}

bool decodeFrameHeader(View in, Frame& out) {
  if (in.size < 9) return false;
  out.length = (uint32_t(in[0]) << 16) | (uint32_t(in[1]) << 8) | uint32_t(in[2]);
  out.type = in[3];
  out.flags = in[4];
  out.streamId = readU32(in.data + 5) & 0x7fffffffu;
  out.payload = {};
  return true;
}

H2Client::H2Client(H2IO& io, const H2Options& opts)
    : io_(io),
      opts_(opts),
      encoder_(opts.headerTableSize, opts.huffman),
      decoder_(opts.headerTableSize),
      recvConnWindow_(opts.connectionWindow) {}

bool H2Client::fail(std::string& err, const char* message, uint32_t errorCode) {
  lastError_ = message;
  if (errorCode != 0) lastError_ += " (error=" + std::to_string(errorCode) + ")";
  err = lastError_;
  return false;
}

bool H2Client::sendFrame(uint8_t type, uint8_t flags, uint32_t streamId, View payload,
                         std::string& err) {
  if (payload.size > peerMaxFrameSize_ || payload.size > kMaxFrameSizeLimit)
    return fail(err, "outbound frame exceeds peer max frame size");
  const Bytes frame = encodeFrame(type, flags, streamId, payload);
  if (!io_.write(View(frame))) return fail(err, "IO write failed");
  ++framesSent_;
  return true;
}

bool H2Client::readExact(uint8_t* dst, size_t len, std::string& err) {
  size_t got = 0;
  while (got < len) {
    const size_t n = io_.read(dst + got, len - got);
    if (n == 0 || n > len - got) return fail(err, "IO read failed or EOF");
    got += n;
  }
  return true;
}

bool H2Client::readFrame(Frame& frame, Bytes& payload, std::string& err) {
  uint8_t head[9];
  if (!readExact(head, sizeof(head), err)) return false;
  if (!decodeFrameHeader(View(head, sizeof(head)), frame))
    return fail(err, "short frame header");
  if (frame.length > opts_.maxFrameSize)
    return fail(err, "inbound frame exceeds our max frame size", uint32_t(ErrorCode::FrameSizeError));
  payload.resize(frame.length);
  if (frame.length && !readExact(payload.data(), frame.length, err)) return false;
  frame.payload = View(payload);
  return true;
}

bool H2Client::sendSettings(std::string& err) {
  Bytes p;
  const SettingId ids[] = {
      SettingId::HeaderTableSize, SettingId::EnablePush, SettingId::MaxConcurrentStreams,
      SettingId::InitialWindowSize, SettingId::MaxFrameSize, SettingId::MaxHeaderListSize};
  const uint32_t values[] = {
      opts_.headerTableSize, opts_.enablePush ? 1u : 0u, opts_.maxConcurrentStreams,
      opts_.initialWindowSize, opts_.maxFrameSize, opts_.maxHeaderListSize};
  for (size_t i = 0; i < 6; ++i) {
    const uint16_t id = static_cast<uint16_t>(ids[i]);
    p.push_back(static_cast<uint8_t>(id >> 8));
    p.push_back(static_cast<uint8_t>(id));
    const uint32_t v = values[i];
    p.push_back(static_cast<uint8_t>(v >> 24));
    p.push_back(static_cast<uint8_t>(v >> 16));
    p.push_back(static_cast<uint8_t>(v >> 8));
    p.push_back(static_cast<uint8_t>(v));
  }
  return sendFrame(static_cast<uint8_t>(FrameType::Settings), 0, 0, View(p), err);
}

bool H2Client::applySettings(View payload, bool ack, std::string& err) {
  if (ack) {
    if (!payload.empty()) return fail(err, "SETTINGS ACK with payload");
    settingsAckSeen_ = true;
    return true;
  }
  if (payload.size % 6 != 0) return fail(err, "invalid SETTINGS payload size");
  for (size_t off = 0; off < payload.size; off += 6) {
    const uint16_t id = readU16(payload.data + off);
    const uint32_t value = readU32(payload.data + off + 2);
    switch (static_cast<SettingId>(id)) {
      case SettingId::HeaderTableSize:
        peerHeaderTableSize_ = value;
        encoder_.setMaxTableSize(value);
        break;
      case SettingId::EnablePush:
        break;
      case SettingId::MaxConcurrentStreams:
        peerMaxConcurrentStreams_ = value;
        break;
      case SettingId::InitialWindowSize: {
        const int64_t delta = int64_t(value) - int64_t(peerInitialWindowSize_);
        peerInitialWindowSize_ = value;
        for (auto& [sid, st] : streams_) {
          st.sendWindow += delta;
          if (st.sendWindow > kMaxWindow) st.sendWindow = kMaxWindow;
          (void)sid;
        }
        break;
      }
      case SettingId::MaxFrameSize:
        if (value < 16384 || value > kMaxFrameSizeLimit)
          return fail(err, "invalid SETTINGS_MAX_FRAME_SIZE", value);
        peerMaxFrameSize_ = value;
        break;
      case SettingId::MaxHeaderListSize:
        break;
      default:
        break;
    }
  }
  return true;
}

bool H2Client::connect(std::string& err) {
  if (connected_) return true;
  const View preface(reinterpret_cast<const uint8_t*>(kClientPreface), sizeof(kClientPreface) - 1);
  if (!io_.write(preface)) return fail(err, "failed to write client preface");
  if (!sendSettings(err)) return false;
  for (;;) {
    Frame frame;
    Bytes payload;
    if (!readFrame(frame, payload, err)) return false;
    ++framesReceived_;
    if (!prefaceSeen_) {
      if (frame.streamId != 0 || frame.type != static_cast<uint8_t>(FrameType::Settings) ||
          (frame.flags & static_cast<uint8_t>(FrameFlags::Ack)))
        return fail(err, "server preface must be a SETTINGS frame");
      prefaceSeen_ = true;
      if (!applySettings(View(payload), false, err)) return false;
      if (!sendFrame(static_cast<uint8_t>(FrameType::Settings),
                     static_cast<uint8_t>(FrameFlags::Ack), 0, {}, err))
        return false;
      connected_ = true;
      return true;
    }
    if (!onFrame(frame, View(payload), err)) return false;
  }
}

bool H2Client::sendHeaders(uint32_t streamId, const H2Headers& headers, bool endStream,
                           std::string& err) {
  const Bytes block = encoder_.encode(headers);
  const size_t limit = std::min<size_t>(peerMaxFrameSize_, kMaxFrameSizeLimit);
  size_t off = 0;
  bool first = true;
  do {
    const size_t chunk = std::min(limit, block.size() - off);
    const bool last = off + chunk == block.size();
    const uint8_t flags =
        (last ? uint8_t(FrameFlags::EndHeaders) : 0) |
        (last && endStream ? uint8_t(FrameFlags::EndStream) : 0);
    const uint8_t type = first ? static_cast<uint8_t>(FrameType::Headers)
                               : static_cast<uint8_t>(FrameType::Continuation);
    if (!sendFrame(type, flags, streamId, View(block).sub(off, chunk), err)) return false;
    off += chunk;
    first = false;
  } while (off < block.size());
  if (endStream) updateState(streamId, true, false);
  return true;
}

bool H2Client::sendData(uint32_t streamId, View body, bool endStream, std::string& err) {
  if (body.empty()) {
    if (endStream) {
      if (!sendFrame(static_cast<uint8_t>(FrameType::Data),
                     static_cast<uint8_t>(FrameFlags::EndStream), streamId, {}, err))
        return false;
      updateState(streamId, true, false);
    }
    return true;
  }
  size_t off = 0;
  while (off < body.size) {
    int64_t avail = std::min(sendConnWindow_, streams_[streamId].sendWindow);
    while (avail <= 0) {
      if (!pump(err)) return false;
      avail = std::min(sendConnWindow_, streams_[streamId].sendWindow);
    }
    const size_t chunk = std::min<size_t>(
        {static_cast<size_t>(avail), static_cast<size_t>(peerMaxFrameSize_), body.size - off});
    const bool last = off + chunk == body.size;
    const uint8_t flags = (endStream && last) ? static_cast<uint8_t>(FrameFlags::EndStream) : 0;
    if (!sendFrame(static_cast<uint8_t>(FrameType::Data), flags, streamId, body.sub(off, chunk),
                   err))
      return false;
    sendConnWindow_ -= static_cast<int64_t>(chunk);
    streams_[streamId].sendWindow -= static_cast<int64_t>(chunk);
    off += chunk;
    if (last && endStream) updateState(streamId, true, false);
  }
  return true;
}

uint32_t H2Client::submit(const H2Request& req, std::string& err) {
  if (!connected_) return fail(err, "connection preamble not complete"), 0;
  if (nextStreamId_ >= 0x7fffffffu) return fail(err, "stream ID space exhausted"), 0;
  size_t active = 0;
  for (const auto& [sid, st] : streams_) {
    if (st.state == State::Open || st.state == State::HalfClosedLocal ||
        st.state == State::HalfClosedRemote)
      ++active;
    (void)sid;
  }
  if (peerMaxConcurrentStreams_ != 0 && active >= peerMaxConcurrentStreams_)
    return fail(err, "peer MAX_CONCURRENT_STREAMS reached"), 0;

  const uint32_t id = nextStreamId_;
  nextStreamId_ += 2;

  std::string authority = req.authority;
  if (authority.empty()) {
    for (const auto& [name, value] : req.headers) {
      if (lower(name) == "host") { authority = value; break; }
    }
  }
  H2Headers headers;
  headers.emplace_back(":method", req.method);
  headers.emplace_back(":scheme", req.scheme);
  headers.emplace_back(":authority", authority);
  headers.emplace_back(":path", req.path);
  for (const auto& [name, value] : req.headers) {
    const std::string lowerName = lower(name);
    if (forbiddenRequestHeader(lowerName)) continue;
    if (lowerName == "te" && lower(value) != "trailers") continue;
    headers.emplace_back(lowerName, value);
  }

  Stream st;
  st.id = id;
  st.state = State::Open;
  st.sendWindow = peerInitialWindowSize_;
  st.recvWindow = opts_.initialWindowSize;
  streams_[id] = st;
  responses_[id] = H2Response{};

  if (!sendHeaders(id, headers, req.body.empty(), err)) { closeStream(id, true, uint32_t(ErrorCode::Cancel)); return 0; }
  if (!req.body.empty() && !sendData(id, req.body, true, err)) {
    closeStream(id, true, uint32_t(ErrorCode::Cancel));
    return 0;
  }
  return id;
}

bool H2Client::request(const H2Request& req, H2Response& out, std::string& err) {
  const uint32_t id = submit(req, err);
  if (id == 0) return false;
  for (;;) {
    const H2Response* r = response(id);
    if (r && (r->complete || r->reset)) { out = *r; return true; }
    if (!pump(err)) return false;
  }
}

bool H2Client::pump(std::string& err) {
  Frame frame;
  Bytes payload;
  if (!readFrame(frame, payload, err)) return false;
  ++framesReceived_;
  return onFrame(frame, View(payload), err);
}

bool H2Client::waitAll(std::string& err) {
  while (!allComplete()) {
    if (!pump(err)) return false;
  }
  return true;
}

bool H2Client::resetStream(uint32_t streamId, uint32_t errorCode, std::string& err) {
  uint8_t p[4] = {static_cast<uint8_t>(errorCode >> 24), static_cast<uint8_t>(errorCode >> 16),
                  static_cast<uint8_t>(errorCode >> 8), static_cast<uint8_t>(errorCode)};
  if (!sendFrame(static_cast<uint8_t>(FrameType::RstStream), 0, streamId, View(p, 4), err))
    return false;
  closeStream(streamId, true, errorCode);
  return true;
}

bool H2Client::ping(View opaque, std::string& err) {
  uint8_t p[8] = {};
  if (opaque.size > 8) return fail(err, "PING payload must be at most 8 bytes");
  if (opaque.size) std::memcpy(p, opaque.data, opaque.size);
  return sendFrame(static_cast<uint8_t>(FrameType::Ping), 0, 0, View(p, 8), err);
}

bool H2Client::goAway(uint32_t lastStreamId, uint32_t errorCode, View debug, std::string& err) {
  Bytes p(8);
  const uint32_t id = lastStreamId & 0x7fffffffu;
  p[0] = static_cast<uint8_t>(id >> 24);
  p[1] = static_cast<uint8_t>(id >> 16);
  p[2] = static_cast<uint8_t>(id >> 8);
  p[3] = static_cast<uint8_t>(id);
  p[4] = static_cast<uint8_t>(errorCode >> 24);
  p[5] = static_cast<uint8_t>(errorCode >> 16);
  p[6] = static_cast<uint8_t>(errorCode >> 8);
  p[7] = static_cast<uint8_t>(errorCode);
  append(p, debug);
  return sendFrame(static_cast<uint8_t>(FrameType::GoAway), 0, 0, View(p), err);
}

H2Response* H2Client::response(uint32_t streamId) {
  const auto it = responses_.find(streamId);
  return it == responses_.end() ? nullptr : &it->second;
}

bool H2Client::allComplete() const {
  for (const auto& [sid, st] : streams_) {
    if (st.state == State::Open || st.state == State::HalfClosedLocal ||
        st.state == State::HalfClosedRemote)
      return false;
    const auto it = responses_.find(sid);
    if (it == responses_.end() || (!it->second.complete && !it->second.reset)) return false;
  }
  return true;
}

void H2Client::closeStream(uint32_t streamId, bool markReset, uint32_t errorCode) {
  const auto it = streams_.find(streamId);
  if (it != streams_.end()) it->second.state = State::Closed;
  auto r = responses_.find(streamId);
  if (r != responses_.end() && markReset) {
    r->second.reset = true;
    r->second.resetCode = errorCode;
    r->second.complete = true;
  }
}

void H2Client::updateState(uint32_t streamId, bool sendingEndStream, bool receivingEndStream) {
  const auto it = streams_.find(streamId);
  if (it == streams_.end()) return;
  State& st = it->second.state;
  if (sendingEndStream) {
    if (st == State::Open) st = State::HalfClosedLocal;
    else if (st == State::HalfClosedRemote) st = State::Closed;
  } else if (receivingEndStream) {
    if (st == State::Open) st = State::HalfClosedRemote;
    else if (st == State::HalfClosedLocal) st = State::Closed;
  }
}

}
}
