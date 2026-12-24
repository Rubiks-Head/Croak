#include "h3_client.h"
#include "detail/h3_helpers.h"
#include <chrono>

namespace croak {
namespace h3 {

using detail::fieldSectionSize;
using detail::isUnidirectional;
using detail::validateFieldNames;

H3ClientSession::H3ClientSession(H3StreamIO& io, const H3Settings& settings)
    : io_(io),
      local_(settings),
      mux_(4 * 65536),
      qpackEnc_(0),
      qpackDec_(settings.headerTableSize) {}

H3ClientSession::~H3ClientSession() = default;

bool H3ClientSession::fail(uint64_t code, const std::string& message,
                           std::string& error) {
  lastError_ = code;
  error = message;
  io_.closeConnection(code);
  return false;
}

Bytes H3ClientSession::encodeSettings() const {
  Bytes out;
  append(out, writeVarint(kSettingHeaderTableSize));
  append(out, writeVarint(local_.headerTableSize));
  append(out, writeVarint(kSettingMaxFieldSectionSize));
  append(out, writeVarint(local_.maxFieldSectionSize));
  append(out, writeVarint(kSettingEnableConnectProtocol));
  append(out, writeVarint(local_.enableConnectProtocol ? 1 : 0));
  if (local_.blockedStreams) {
    append(out, writeVarint(kSettingQpackBlockedStreams));
    append(out, writeVarint(local_.blockedStreams));
  }
  return out;
}

bool H3ClientSession::writeFrame(uint64_t streamId, H3Frame type, View payload,
                                 bool fin) {
  return io_.send(streamId, encodeH3Frame(type, payload), fin);
}

bool H3ClientSession::start(std::string& error) {
  if (started_) return true;
  controlStream_ = io_.openUnidirectional();
  qpackEncoderStream_ = io_.openUnidirectional();
  qpackDecoderStream_ = io_.openUnidirectional();
  streams_[controlStream_];
  streams_[qpackEncoderStream_];
  streams_[qpackDecoderStream_];
  Bytes ctrl = writeVarint(kStreamTypeControl);
  append(ctrl, encodeH3Frame(H3Frame::Settings, encodeSettings()));
  if (!io_.send(controlStream_, ctrl, false)) {
    return fail(H3_INTERNAL_ERROR, "control stream send failed", error);
  }
  if (!io_.send(qpackEncoderStream_, writeVarint(kStreamTypeQpackEncoder),
                false) ||
      !io_.send(qpackDecoderStream_, writeVarint(kStreamTypeQpackDecoder),
                false)) {
    return fail(H3_INTERNAL_ERROR, "QPACK stream send failed", error);
  }
  started_ = true;
  return true;
}

uint64_t H3ClientSession::submit(const H3Request& req, std::string& error,
                                 bool fin) {
  if (!start(error)) return kInvalidStreamId;
  if (goAway_ || io_.isClosed()) {
    error = "connection is shutting down (GOAWAY)";
    return kInvalidStreamId;
  }
  if (!validateFieldNames(req.headers)) {
    error = "uppercase field name";
    return kInvalidStreamId;
  }
  const bool connect = req.method == "CONNECT";
  std::vector<H3Header> fields;
  fields.emplace_back(":method", req.method);
  if (!connect) fields.emplace_back(":scheme", req.scheme);
  if (!req.authority.empty()) fields.emplace_back(":authority", req.authority);
  if (!connect) {
    fields.emplace_back(":path", req.path.empty() ? "/" : req.path);
  }
  for (const auto& h : req.headers) fields.push_back(h);
  if (local_.maxFieldSectionSize &&
      fieldSectionSize(fields) > local_.maxFieldSectionSize) {
    error = "request field section too large";
    return kInvalidStreamId;
  }

  Bytes block;
  if (qpackEnc_.maxTableCapacity() == 0 || qpackEnc_.table().capacity() == 0) {
    block = encodeQpackHeaders(fields);
  } else {
    block = qpackEnc_.encodeFieldSection(fields, knownReceived_);
  }
  Bytes payload = encodeH3Frame(H3Frame::Headers, block);
  if (!req.body.empty()) {
    append(payload, encodeH3Frame(H3Frame::Data, req.body));
  }
  const uint64_t streamId = io_.openBidirectional();
  if (streamId == kInvalidStreamId) {
    return fail(H3_INTERNAL_ERROR, "could not open request stream", error);
  }
  const uint64_t muxId = mux_.open();
  if (mux_.takeCredit(muxId, payload.size()) < payload.size()) {
    mux_.close(muxId);
    return fail(H3_EXCESSIVE_LOAD, "insufficient outbound credit", error);
  }
  if (!io_.send(streamId, payload, fin)) {
    mux_.close(muxId);
    return fail(H3_INTERNAL_ERROR, "request send failed", error);
  }
  muxByStream_[streamId] = muxId;
  StreamState st;
  st.muxId = muxId;
  st.typeKnown = true;
  st.type = 0;
  streams_[streamId] = st;
  return streamId;
}

bool H3ClientSession::sendData(uint64_t streamId, View data,
                               std::string& error) {
  auto it = muxByStream_.find(streamId);
  if (it == muxByStream_.end() || !streams_.count(streamId)) {
    error = "unknown request stream";
    return false;
  }
  if (mux_.takeCredit(it->second, data.size) < data.size) {
    return fail(H3_EXCESSIVE_LOAD, "insufficient outbound credit", error);
  }
  if (!io_.send(streamId, encodeH3Frame(H3Frame::Data, data), false)) {
    return fail(H3_INTERNAL_ERROR, "DATA send failed", error);
  }
  return true;
}

bool H3ClientSession::finishRequest(uint64_t streamId, std::string& error) {
  if (!streams_.count(streamId)) {
    error = "unknown request stream";
    return false;
  }
  if (!io_.send(streamId, {}, true)) {
    return fail(H3_INTERNAL_ERROR, "FIN send failed", error);
  }
  return true;
}

void H3ClientSession::cancel(uint64_t streamId, uint64_t appError) {
  io_.reset(streamId, appError);
  auto it = muxByStream_.find(streamId);
  if (it != muxByStream_.end()) {
    mux_.close(it->second);
    muxByStream_.erase(it);
  }
  streams_.erase(streamId);
}

void H3ClientSession::grantCredit(uint64_t streamId, uint64_t bytes) {
  auto it = muxByStream_.find(streamId);
  if (it != muxByStream_.end()) mux_.grantCredit(it->second, bytes);
}

uint64_t H3ClientSession::availableCredit(uint64_t streamId) const {
  auto it = muxByStream_.find(streamId);
  return it == muxByStream_.end() ? 0 : mux_.availableCredit(it->second);
}

bool H3ClientSession::sendQpackEncoderInstruction(View instruction,
                                                  std::string& error) {
  if (!started_ || !start(error)) return false;
  if (!io_.send(qpackEncoderStream_, instruction, false)) {
    return fail(H3_INTERNAL_ERROR, "QPACK instruction send failed", error);
  }
  return true;
}

bool H3ClientSession::pump(std::string& error) {
  if (!start(error)) return false;
  for (;;) {
    const uint64_t id = io_.acceptPeerStream();
    if (id == 0) break;
    streams_[id] = StreamState{};
  }

  for (auto& kv : streams_) {
    if (isUnidirectional(kv.first) && !kv.second.typeKnown) {
      if (!readStream(kv.first, kv.second, error)) return false;
    }
  }

  for (auto& kv : streams_) {
    if (!isUnidirectional(kv.first) || !kv.second.typeKnown ||
        kv.second.type != kStreamTypeQpackEncoder) {
      continue;
    }
    if (!readStream(kv.first, kv.second, error)) return false;
  }
  for (auto& kv : streams_) {
    if (!isUnidirectional(kv.first) || !kv.second.typeKnown ||
        kv.second.type != kStreamTypeControl) {
      continue;
    }
    if (!readStream(kv.first, kv.second, error)) return false;
  }
  for (auto& kv : streams_) {
    if (!isUnidirectional(kv.first) || !kv.second.typeKnown ||
        kv.second.type != kStreamTypeQpackDecoder) {
      continue;
    }
    if (!readStream(kv.first, kv.second, error)) return false;
  }
  for (auto& kv : streams_) {
    if (isUnidirectional(kv.first) && kv.second.finReceived) continue;
    if (!readStream(kv.first, kv.second, error)) return false;
  }
  return true;
}

bool H3ClientSession::takeResponse(uint64_t streamId, H3Response& out) {
  auto it = streams_.find(streamId);
  if (it == streams_.end()) return false;
  if (!it->second.response.complete) return false;
  out = std::move(it->second.response);
  auto mit = muxByStream_.find(streamId);
  if (mit != muxByStream_.end()) {
    mux_.close(mit->second);
    muxByStream_.erase(mit);
  }
  streams_.erase(it);
  return true;
}

bool H3ClientSession::waitForResponse(uint64_t streamId, H3Response& out,
                                      std::string& error) {
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
  std::unique_lock<std::mutex> lk(cvMu_);
  for (;;) {
    if (takeResponse(streamId, out)) return true;
    if (io_.isClosed()) {
      error = "connection closed while waiting for response";
      return false;
    }
    if (std::chrono::steady_clock::now() >= deadline) {
      error = "timed out waiting for response";
      return false;
    }
    lk.unlock();
    const bool ok = pump(error);
    cv_.notify_all();
    lk.lock();
    if (!ok) return false;
    if (takeResponse(streamId, out)) return true;
    cv_.wait_for(lk, std::chrono::milliseconds(1));
  }
}

size_t H3ClientSession::activeRequests() const {
  size_t n = 0;
  for (const auto& kv : streams_) {
    if (muxByStream_.count(kv.first) && !kv.second.response.complete) ++n;
  }
  return n;
}

void H3ClientSession::close(uint64_t errorCode) {
  if (started_ && !goAwaySent_) {
    goAwaySent_ = true;
    io_.send(controlStream_, encodeH3Frame(H3Frame::GoAway, writeVarint(0)),
             true);
    io_.send(qpackEncoderStream_, {}, true);
    io_.send(qpackDecoderStream_, {}, true);
  }
  lastError_ = errorCode;
  io_.closeConnection(errorCode);
}

}
}
