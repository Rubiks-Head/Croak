#include "h3_client.h"
#include "detail/h3_helpers.h"

namespace croak {
namespace h3 {

using detail::decoderInstructionLength;
using detail::fieldSectionSize;
using detail::isUnidirectional;
using detail::kMaxFramePayload;
using detail::kRecvChunk;

bool H3ClientSession::parseSettings(View payload, std::string& error) {
  size_t pos = 0;
  uint64_t seenIds = 0;
  while (pos < payload.size) {
    uint64_t id = 0, value = 0, used = 0;
    if (!readVarint(payload.sub(pos), id, used)) {
      return fail(H3_FRAME_ERROR, "malformed SETTINGS id", error);
    }
    pos += used;
    if (!readVarint(payload.sub(pos), value, used)) {
      return fail(H3_FRAME_ERROR, "malformed SETTINGS value", error);
    }
    pos += used;
    if (id <= kSettingQpackBlockedStreams) {
      const uint64_t bit = uint64_t{1} << id;
      if (seenIds & bit) {
        return fail(H3_FRAME_ERROR, "duplicate SETTINGS identifier", error);
      }
      seenIds |= bit;
    }
    switch (id) {
      case kSettingHeaderTableSize:
        peer_.headerTableSize = std::min<uint64_t>(value, detail::kMaxDynamicCapacity);
        break;
      case kSettingMaxFieldSectionSize:
        peer_.maxFieldSectionSize = value;
        break;
      case kSettingQpackBlockedStreams:
        peer_.blockedStreams = value;
        break;
      case kSettingEnableConnectProtocol:
        if (value > 1) {
          return fail(H3_FRAME_ERROR, "invalid ENABLE_CONNECT_PROTOCOL", error);
        }
        peer_.enableConnectProtocol = value == 1;
        break;
      default:
        break;
    }
  }
  return true;
}

bool H3ClientSession::handleControl(StreamState& st, H3Frame type,
                                    View payload, std::string& error) {
  if (!st.settingsSeen && type != H3Frame::Settings) {
    return fail(H3_FRAME_ERROR, "missing SETTINGS on control stream", error);
  }
  if (type == H3Frame::Settings) {
    if (st.settingsSeen) {
      return fail(H3_FRAME_UNEXPECTED, "duplicate SETTINGS frame", error);
    }
    st.settingsSeen = true;
    if (!parseSettings(payload, error)) return false;
    peer_.settingsReceived = true;
    if (started_ && peer_.headerTableSize >= 32) {
      qpackEnc_ = qpack::Encoder(peer_.headerTableSize);
      const Bytes cap = qpackEnc_.setCapacity(peer_.headerTableSize);
      if (!cap.empty() && !io_.send(qpackEncoderStream_, cap, false)) {
        return fail(H3_INTERNAL_ERROR, "QPACK capacity send failed", error);
      }
    }
    return true;
  }
  if (type == H3Frame::GoAway) {
    uint64_t id = 0, used = 0;
    if (!readVarint(payload, id, used) || used != payload.size ||
        (id % 4) != 0) {
      return fail(H3_FRAME_ERROR, "malformed GOAWAY frame", error);
    }
    goAway_ = true;
    goAwayId_ = id;
    for (auto& kv : streams_) {
      if (kv.first >= id && muxByStream_.count(kv.first)) {
        kv.second.response.complete = true;
        kv.second.response.error = "rejected by GOAWAY";
        kv.second.finalResponse = true;
      }
    }
    return true;
  }
  if (type == H3Frame::Data || type == H3Frame::Headers) {
    return fail(H3_FRAME_UNEXPECTED, "unexpected frame on control stream",
                error);
  }
  return true;
}

bool H3ClientSession::decodeHeaders(View block, std::vector<H3Header>& out,
                                    bool& blocked, bool& ack,
                                    std::string& error) {
  blocked = false;
  ack = false;

  if (block.size >= 2 && block[0] == 0x00 && block[1] != 0x00) {
    std::vector<H3Header> compat;
    if (decodeQpackHeaders(block, compat)) {
      out = std::move(compat);
      return true;
    }
  }
  std::string qerr;
  if (!qpackDec_.decodeFieldSection(block, out, blocked, ack, qerr)) {
    if (blocked) return true;
    return fail(H3_QPACK_DECOMPRESSION_FAILED, qerr, error);
  }
  return true;
}

bool H3ClientSession::handleRequest(uint64_t streamId, StreamState& st,
                                    H3Frame type, View payload,
                                    std::string& error) {
  if (type == H3Frame::Settings || type == H3Frame::GoAway) {
    return fail(H3_FRAME_UNEXPECTED, "control frame on request stream", error);
  }
  if (type == H3Frame::Data) {
    if (!st.headersSeen) {
      return fail(H3_FRAME_UNEXPECTED, "DATA before HEADERS", error);
    }
    if (st.trailersSeen) {
      return fail(H3_FRAME_UNEXPECTED, "DATA after trailers", error);
    }
    const uint64_t muxId = st.muxId;
    if (!mux_.pushInbound(muxId, payload)) {
      return fail(H3_EXCESSIVE_LOAD, "inbound credit exhausted", error);
    }
    Bytes drained;
    mux_.popInbound(muxId, drained);
    append(st.response.body, drained);
    return true;
  }
  if (type != H3Frame::Headers) return true;
  if (st.trailersSeen) {
    return fail(H3_FRAME_UNEXPECTED, "HEADERS after trailers", error);
  }
  const bool isTrailers = st.headersSeen;
  std::vector<H3Header> fields;
  bool blocked = false, ack = false;
  if (!decodeHeaders(payload, fields, blocked, ack, error)) return false;
  if (blocked) {
    if (isTrailers) {
      st.blockedTrailers = true;
      st.blockedTrailerBlock.assign(payload.data, payload.data + payload.size);
    } else {
      st.blockedHeaders = true;
      st.blockedBlock.assign(payload.data, payload.data + payload.size);
    }
    return true;
  }
  if (local_.maxFieldSectionSize &&
      fieldSectionSize(fields) > local_.maxFieldSectionSize) {
    return fail(H3_EXCESSIVE_LOAD, "response field section too large", error);
  }
  if (ack && !io_.send(qpackDecoderStream_,
                       qpack::sectionAcknowledgment(streamId), false)) {
    return fail(H3_INTERNAL_ERROR, "section ack send failed", error);
  }
  std::vector<H3Header> regular;
  for (const auto& h : fields) {
    if (!h.name.empty() && h.name[0] == ':') {
      if (isTrailers) {
        return fail(H3_FRAME_ERROR, "pseudo-header in trailers", error);
      }
      if (h.name == ":status") {
        if (h.value.size() != 3 ||
            !std::all_of(h.value.begin(), h.value.end(),
                         [](char c) { return c >= '0' && c <= '9'; })) {
          return fail(H3_FRAME_ERROR, "invalid :status", error);
        }
        st.response.status = static_cast<uint16_t>(
            (h.value[0] - '0') * 100 + (h.value[1] - '0') * 10 +
            (h.value[2] - '0'));
      }
    } else {
      regular.push_back(h);
    }
  }
  if (!isTrailers) {
    if (st.response.status == 0) {
      return fail(H3_FRAME_ERROR, "missing :status", error);
    }
    if (st.response.status >= 100 && st.response.status < 200) {
      st.response.status = 0;
      return true;
    }
    st.headersSeen = true;
    st.finalResponse = true;
    st.response.headers = std::move(regular);
  } else {
    st.trailersSeen = true;
    st.response.trailers = std::move(regular);
  }
  return true;
}

bool H3ClientSession::handleQpackEncoder(StreamState& st,
                                         std::string& error) {
  if (st.pending.empty()) return true;
  if (!qpackDec_.feedEncoderStream(View(st.pending), error)) {
    return fail(H3_QPACK_ENCODER_STREAM_ERROR, error, error);
  }
  st.pending.clear();
  if (qpackDec_.insertCount() > decoderAcked_) {
    const uint64_t inc = qpackDec_.insertCount() - decoderAcked_;
    decoderAcked_ = qpackDec_.insertCount();
    if (!io_.send(qpackDecoderStream_, qpack::insertCountIncrement(inc),
                  false)) {
      return fail(H3_INTERNAL_ERROR, "insert count increment send failed",
                  error);
    }
  }
  for (auto& kv : streams_) {
    StreamState& rs = kv.second;
    if (!rs.blockedHeaders && !rs.blockedTrailers) continue;
    const bool trailers = rs.blockedTrailers;
    const Bytes block = trailers ? rs.blockedTrailerBlock : rs.blockedBlock;
    rs.blockedHeaders = false;
    rs.blockedTrailers = false;
    rs.blockedBlock.clear();
    rs.blockedTrailerBlock.clear();
    if (!handleRequest(kv.first, rs, H3Frame::Headers, block, error)) {
      return false;
    }
  }
  return true;
}

bool H3ClientSession::handleQpackDecoder(StreamState& st,
                                         std::string& error) {
  while (!st.pending.empty()) {
    const size_t len = decoderInstructionLength(View(st.pending));
    if (len == 0) return true;
    qpack::DecoderInstruction insn;
    if (!qpack::decodeDecoderInstruction(View(st.pending).sub(0, len), insn)) {
      return fail(H3_QPACK_DECODER_STREAM_ERROR, "bad decoder instruction",
                  error);
    }
    st.pending.erase(st.pending.begin(), st.pending.begin() + len);
    using Kind = qpack::DecoderInstruction::Kind;
    if (insn.kind == Kind::SectionAck) {
      if (insn.value > qpackEnc_.table().insertCount()) {
        return fail(H3_QPACK_DECODER_STREAM_ERROR,
                    "section ack exceeds insert count", error);
      }
      knownReceived_ = std::max(knownReceived_, insn.value);
    } else if (insn.kind == Kind::InsertCountInc) {
      if (knownReceived_ + insn.value > qpackEnc_.table().insertCount()) {
        return fail(H3_QPACK_DECODER_STREAM_ERROR,
                    "insert count increment exceeds inserts", error);
      }
      knownReceived_ += insn.value;
    }
  }
  return true;
}

bool H3ClientSession::readStream(uint64_t streamId, StreamState& st,
                                 std::string& error) {
  uint8_t buf[kRecvChunk];
  for (;;) {
    const int n = io_.recv(streamId, buf, sizeof(buf));
    if (n < 0) return n == -1;
    if (n == 0) {
      st.finReceived = true;
      if (!st.pending.empty()) {
        return fail(H3_FRAME_ERROR, "truncated frame at FIN", error);
      }
      if (!isUnidirectional(streamId) && !st.blockedHeaders &&
          !st.blockedTrailers) {
        if (!st.finalResponse) {
          return fail(H3_FRAME_ERROR, "incomplete response at FIN", error);
        }
        st.response.complete = !st.response.error.empty() ||
                               st.response.status != 0 ||
                               goAwayId_ == streamId;
        if (!st.response.complete) {
          st.response.error = "stream closed without final response";
          st.response.complete = true;
        }
        cv_.notify_all();
      } else if (isUnidirectional(streamId) && st.typeKnown &&
                 (st.type == kStreamTypeControl ||
                  st.type == kStreamTypeQpackEncoder ||
                  st.type == kStreamTypeQpackDecoder) && !goAwaySent_) {
        return fail(H3_CLOSED_CRITICAL_STREAM,
                    "critical unidirectional stream closed", error);
      }
      return true;
    }
    append(st.pending, View(buf, static_cast<size_t>(n)));
    if (!st.typeKnown) {
      uint64_t type = 0, used = 0;
      if (!readVarint(View(st.pending), type, used)) continue;
      st.type = type;
      st.typeKnown = true;
      st.pending.erase(st.pending.begin(), st.pending.begin() + used);
      if (type == kStreamTypeControl) {
        if (peerControlStream_ != 0) {
          return fail(H3_STREAM_CREATION_ERROR, "duplicate control stream",
                      error);
        }
        peerControlStream_ = streamId;
      } else if (type != kStreamTypeQpackEncoder &&
                 type != kStreamTypeQpackDecoder) {
        st.pending.clear();
        return true;
      }
    }
    if (st.pending.size() > kMaxFramePayload) {
      return fail(H3_EXCESSIVE_LOAD, "stream buffer limit exceeded", error);
    }
    if (isUnidirectional(streamId)) {
      if (st.type == kStreamTypeQpackEncoder) {
        if (!handleQpackEncoder(st, error)) return false;
      } else if (st.type == kStreamTypeQpackDecoder) {
        if (!handleQpackDecoder(st, error)) return false;
      } else if (st.type == kStreamTypeControl) {
        for (;;) {
          H3Frame type{};
          View payload;
          size_t used = 0;
          if (!decodeH3Frame(View(st.pending), type, payload, used)) break;
          if (!handleControl(st, type, payload, error)) return false;
          st.pending.erase(st.pending.begin(), st.pending.begin() + used);
        }
      }
      continue;
    }
    for (;;) {
      H3Frame type{};
      View payload;
      size_t used = 0;
      if (!decodeH3Frame(View(st.pending), type, payload, used)) break;
      if (!handleRequest(streamId, st, type, payload, error)) return false;
      st.pending.erase(st.pending.begin(), st.pending.begin() + used);
    }
  }
}

}
}
