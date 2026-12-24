#include "h2_client.h"
#include "detail/internal.h"
#include <algorithm>
#include <cstring>

namespace croak {
namespace h2 {
using detail::kMaxWindow;
using detail::readU32;

bool H2Client::onFrame(const Frame& frame, View payload, std::string& err) {
  if (continuationStream_ != 0) {
    if (frame.type != static_cast<uint8_t>(FrameType::Continuation) ||
        frame.streamId != continuationStream_)
      return fail(err, "expected CONTINUATION frame", uint32_t(ErrorCode::ProtocolError));
  } else if (frame.type == static_cast<uint8_t>(FrameType::Continuation)) {
    return fail(err, "unexpected CONTINUATION frame", uint32_t(ErrorCode::ProtocolError));
  }

  const bool connectionFrame =
      frame.type == static_cast<uint8_t>(FrameType::Settings) ||
      frame.type == static_cast<uint8_t>(FrameType::Ping) ||
      frame.type == static_cast<uint8_t>(FrameType::GoAway);
  if (connectionFrame && frame.streamId != 0)
    return fail(err, "connection frame with nonzero stream ID", uint32_t(ErrorCode::ProtocolError));
  if (!connectionFrame && frame.streamId == 0 &&
      frame.type != static_cast<uint8_t>(FrameType::Priority) &&
      frame.type != static_cast<uint8_t>(FrameType::WindowUpdate))
    return fail(err, "stream frame with zero stream ID", uint32_t(ErrorCode::ProtocolError));

  switch (static_cast<FrameType>(frame.type)) {
    case FrameType::Settings:
      if (!applySettings(payload, (frame.flags & uint8_t(FrameFlags::Ack)) != 0, err)) return false;
      if (!(frame.flags & uint8_t(FrameFlags::Ack)))
        return sendFrame(static_cast<uint8_t>(FrameType::Settings),
                         static_cast<uint8_t>(FrameFlags::Ack), 0, {}, err);
      return true;
    case FrameType::Headers: return onHeaders(frame, payload, err);
    case FrameType::Continuation: return onContinuation(frame, payload, err);
    case FrameType::Data: return onData(frame, payload, err);
    case FrameType::WindowUpdate: return onWindowUpdate(frame, payload, err);
    case FrameType::RstStream: return onRstStream(frame, payload, err);
    case FrameType::GoAway: return onGoAway(frame, payload, err);
    case FrameType::Ping: return onPing(frame, payload, err);
    case FrameType::Priority:
      if (payload.size != 5) return fail(err, "invalid PRIORITY frame", uint32_t(ErrorCode::FrameSizeError));
      return true;
    case FrameType::PushPromise:
      if (payload.size < 4)
        return fail(err, "truncated PUSH_PROMISE frame", uint32_t(ErrorCode::FrameSizeError));
      if (!opts_.enablePush) {
        uint8_t p[4] = {0, 0, 0, 7};
        return sendFrame(static_cast<uint8_t>(FrameType::RstStream), 0,
                         readU32(payload.data) & 0x7fffffffu, View(p, 4), err);
      }
      return true;
    default:
      return true;
  }
}

bool H2Client::onHeaders(const Frame& frame, View payload, std::string& err) {
  if (frame.streamId % 2 == 0) {
    uint8_t p[4] = {0, 0, 0, 7};
    return sendFrame(static_cast<uint8_t>(FrameType::RstStream), 0, frame.streamId, View(p, 4),
                     err);
  }
  const auto it = streams_.find(frame.streamId);
  if (it == streams_.end() || it->second.state == State::Closed)
    return fail(err, "HEADERS on closed stream", uint32_t(ErrorCode::StreamClosed));
  View p = payload;
  uint32_t padLen = 0;
  if (frame.flags & uint8_t(FrameFlags::Padded)) {
    if (p.empty()) return fail(err, "missing PADDED length", uint32_t(ErrorCode::ProtocolError));
    padLen = p[0];
    p = p.sub(1);
  }
  if (frame.flags & uint8_t(FrameFlags::Priority)) {
    if (p.size < 5) return fail(err, "truncated PRIORITY in HEADERS", uint32_t(ErrorCode::ProtocolError));
    p = p.sub(5);
  }
  if (padLen > p.size) return fail(err, "invalid padding in HEADERS", uint32_t(ErrorCode::ProtocolError));
  p = p.sub(0, p.size - padLen);
  headerBlock_.clear();
  append(headerBlock_, p);
  continuationStream_ = (frame.flags & uint8_t(FrameFlags::EndHeaders)) ? 0 : frame.streamId;
  continuationEndStream_ = (frame.flags & uint8_t(FrameFlags::EndStream)) != 0;
  if (continuationStream_ == 0) return finishHeaderBlock(frame.streamId, continuationEndStream_, err);
  return true;
}

bool H2Client::onContinuation(const Frame& frame, View payload, std::string& err) {
  append(headerBlock_, payload);
  if (frame.flags & uint8_t(FrameFlags::EndHeaders)) {
    const uint32_t sid = continuationStream_;
    continuationStream_ = 0;
    continuationEndStream_ = (frame.flags & uint8_t(FrameFlags::EndStream)) != 0;
    return finishHeaderBlock(sid, continuationEndStream_, err);
  }
  return true;
}

bool H2Client::finishHeaderBlock(uint32_t streamId, bool endStream, std::string& err) {
  hpack::Headers decoded;
  if (!decoder_.decode(View(headerBlock_), decoded)) {
    headerBlock_.clear();
    continuationEndStream_ = false;
    return fail(err, "HPACK decoding failed", uint32_t(ErrorCode::CompressionError));
  }
  H2Response& resp = responses_[streamId];
  const bool initial = !resp.headersComplete;
  bool sawRegular = false;
  for (const auto& [name, value] : decoded) {
    if (!name.empty() && name[0] == ':') {
      if (sawRegular || !initial || name != ":status" || value.size() != 3 ||
          !std::all_of(value.begin(), value.end(),
                       [](char c) { return c >= '0' && c <= '9'; }))
        return fail(err, "invalid pseudo-header in response", uint32_t(ErrorCode::ProtocolError));
      resp.status = static_cast<uint16_t>((value[0] - '0') * 100 + (value[1] - '0') * 10 +
                                          (value[2] - '0'));
    } else {
      sawRegular = true;
      (initial ? resp.headers : resp.trailers).emplace_back(name, value);
    }
  }
  if (initial) {
    if (resp.status == 0) return fail(err, "missing :status", uint32_t(ErrorCode::ProtocolError));
    resp.headersComplete = true;
  }
  if (endStream) {
    resp.complete = true;
    updateState(streamId, false, true);
  }
  headerBlock_.clear();
  continuationEndStream_ = false;
  return true;
}

bool H2Client::onData(const Frame& frame, View payload, std::string& err) {
  const auto it = streams_.find(frame.streamId);
  if (it == streams_.end() || it->second.state == State::Closed)
    return fail(err, "DATA on closed stream", uint32_t(ErrorCode::StreamClosed));
  if (frame.length > static_cast<uint32_t>(recvConnWindow_) ||
      frame.length > static_cast<uint32_t>(it->second.recvWindow))
    return fail(err, "flow control window exceeded", uint32_t(ErrorCode::FlowControlError));
  View p = payload;
  if (frame.flags & uint8_t(FrameFlags::Padded)) {
    if (p.empty()) return fail(err, "missing PADDED length", uint32_t(ErrorCode::ProtocolError));
    const uint32_t padLen = p[0];
    p = p.sub(1);
    if (padLen > p.size) return fail(err, "invalid padding in DATA", uint32_t(ErrorCode::ProtocolError));
    p = p.sub(0, p.size - padLen);
  }
  recvConnWindow_ -= frame.length;
  it->second.recvWindow -= frame.length;
  H2Response& resp = responses_[frame.streamId];
  append(resp.body, p);

  const bool endStream = (frame.flags & uint8_t(FrameFlags::EndStream)) != 0;
  if (frame.length > 0) {
    uint8_t inc[4] = {static_cast<uint8_t>(frame.length >> 24),
                      static_cast<uint8_t>(frame.length >> 16),
                      static_cast<uint8_t>(frame.length >> 8),
                      static_cast<uint8_t>(frame.length)};
    if (!sendFrame(static_cast<uint8_t>(FrameType::WindowUpdate), 0, 0, View(inc, 4), err))
      return false;
    if (!endStream && it->second.state != State::HalfClosedRemote) {
      if (!sendFrame(static_cast<uint8_t>(FrameType::WindowUpdate), 0, frame.streamId,
                     View(inc, 4), err))
        return false;
    }
  }
  if (endStream) {
    resp.complete = true;
    updateState(frame.streamId, false, true);
  }
  return true;
}

bool H2Client::onWindowUpdate(const Frame& frame, View payload, std::string& err) {
  if (payload.size != 4)
    return fail(err, "invalid WINDOW_UPDATE size", uint32_t(ErrorCode::FrameSizeError));
  const uint32_t inc = readU32(payload.data) & 0x7fffffffu;
  if (inc == 0) return fail(err, "zero WINDOW_UPDATE increment", uint32_t(ErrorCode::ProtocolError));
  if (frame.streamId == 0) {
    if (sendConnWindow_ + inc > kMaxWindow)
      return fail(err, "connection window overflow", uint32_t(ErrorCode::FlowControlError));
    sendConnWindow_ += inc;
    return true;
  }
  const auto it = streams_.find(frame.streamId);
  if (it == streams_.end() || it->second.state == State::Closed) return true;
  if (it->second.sendWindow + inc > kMaxWindow)
    return fail(err, "stream window overflow", uint32_t(ErrorCode::FlowControlError));
  it->second.sendWindow += inc;
  return true;
}

bool H2Client::onRstStream(const Frame& frame, View payload, std::string& err) {
  if (payload.size != 4)
    return fail(err, "invalid RST_STREAM size", uint32_t(ErrorCode::FrameSizeError));
  const auto it = streams_.find(frame.streamId);
  if (it == streams_.end() || it->second.state == State::Closed) return true;
  H2Response& resp = responses_[frame.streamId];
  resp.reset = true;
  resp.resetCode = readU32(payload.data);
  resp.complete = true;
  it->second.state = State::Closed;
  return true;
}

bool H2Client::onGoAway(const Frame& frame, View payload, std::string& err) {
  if (payload.size < 8)
    return fail(err, "invalid GOAWAY size", uint32_t(ErrorCode::FrameSizeError));
  goawayReceived_ = true;
  goawayLastStreamId_ = readU32(payload.data) & 0x7fffffffu;
  goawayError_ = readU32(payload.data + 4);
  for (auto& [sid, st] : streams_) {
    if (sid > goawayLastStreamId_ && st.state != State::Closed) {
      st.state = State::Closed;
      H2Response& resp = responses_[sid];
      resp.reset = true;
      resp.resetCode = goawayError_;
      resp.complete = true;
    }
  }
  (void)frame;
  return true;
}

bool H2Client::onPing(const Frame& frame, View payload, std::string& err) {
  if (payload.size != 8)
    return fail(err, "invalid PING size", uint32_t(ErrorCode::FrameSizeError));
  if (frame.flags & uint8_t(FrameFlags::Ack)) {
    pingAckReceived_ = true;
    lastPingAck_.assign(payload.data, payload.data + payload.size);
    return true;
  }
  return sendFrame(static_cast<uint8_t>(FrameType::Ping),
                   static_cast<uint8_t>(FrameFlags::Ack), 0, payload, err);
}
}
}
