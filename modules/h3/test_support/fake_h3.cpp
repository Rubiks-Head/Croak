#include "test_support/fake_h3.h"
#include "detail/h3_helpers.h"
#include <cstring>

namespace croak {
namespace h3 {
namespace test {
namespace {

uint64_t nextServerUni(FakeH3IO& io) {
  static uint64_t ids = 0;
  const uint64_t id = 3 + ids * 4;
  ++ids;
  io.serverRegister(id);
  return id;
}

size_t decoderInstructionLength(View in) {
  if (in.empty()) return 0;
  const uint8_t b = in[0];
  const unsigned bits = (b & 0x80) ? 7 : 6;
  const uint8_t mask = static_cast<uint8_t>((1u << bits) - 1);
  if ((b & mask) < mask) return 1;
  size_t pos = 1;
  while (pos < in.size) {
    const uint8_t c = in[pos++];
    if ((c & 0x80) == 0) return pos;
  }
  return 0;
}

std::string asString(const Bytes& b) {
  return std::string(reinterpret_cast<const char*>(b.data()), b.size());
}

Bytes encodeSettingsPayload(const H3Settings& s) {
  Bytes out;
  append(out, writeVarint(kSettingHeaderTableSize));
  append(out, writeVarint(s.headerTableSize));
  append(out, writeVarint(kSettingMaxFieldSectionSize));
  append(out, writeVarint(s.maxFieldSectionSize));
  append(out, writeVarint(kSettingEnableConnectProtocol));
  append(out, writeVarint(s.enableConnectProtocol ? 1 : 0));
  return out;
}

bool parseSettingsPayload(View payload, H3Settings& out) {
  size_t pos = 0;
  while (pos < payload.size) {
    uint64_t id = 0, value = 0, used = 0;
    if (!readVarint(payload.sub(pos), id, used)) return false;
    pos += used;
    if (!readVarint(payload.sub(pos), value, used)) return false;
    pos += used;
    if (id == kSettingHeaderTableSize) out.headerTableSize = value;
    if (id == kSettingMaxFieldSectionSize) out.maxFieldSectionSize = value;
    if (id == kSettingEnableConnectProtocol) {
      out.enableConnectProtocol = value != 0;
    }
  }
  return true;
}

bool decodeBlock(View block, qpack::Decoder& dyn,
                 std::vector<H3Header>& out) {
  if (block.size >= 2 && block[0] == 0x00 && block[1] != 0x00) {
    std::vector<H3Header> compat;
    if (decodeQpackHeaders(block, compat)) {
      out = std::move(compat);
      return true;
    }
  }
  bool blocked = false, ack = false;
  std::string error;
  return dyn.decodeFieldSection(block, out, blocked, ack, error) && !blocked;
}

}

uint64_t FakeH3IO::openUnidirectional() {
  const uint64_t id = nextUni_;
  nextUni_ += 4;
  clientStreams_.push_back(id);
  return id;
}

uint64_t FakeH3IO::openBidirectional() {
  const uint64_t id = nextBidi_;
  nextBidi_ += 4;
  clientStreams_.push_back(id);
  return id;
}

uint64_t FakeH3IO::acceptPeerStream() {
  if (peerStreams_.empty()) return 0;
  const uint64_t id = peerStreams_.front();
  peerStreams_.erase(peerStreams_.begin());
  return id;
}

bool FakeH3IO::send(uint64_t id, View data, bool fin) {
  FakeStream& s = serverStream(id);
  append(s.fromClient, data);
  if (fin) s.clientFin = true;
  return true;
}

int FakeH3IO::recv(uint64_t id, uint8_t* dst, size_t max) {
  auto it = streams_.find(id);
  if (it == streams_.end() || it->second.toClient.empty()) {
    return (it != streams_.end() && it->second.serverFin) ? 0 : -1;
  }
  const size_t n = max < it->second.toClient.size() ? max
                                                    : it->second.toClient.size();
  std::memcpy(dst, it->second.toClient.data(), n);
  it->second.toClient.erase(it->second.toClient.begin(),
                            it->second.toClient.begin() + n);
  return static_cast<int>(n);
}

void FakeH3IO::reset(uint64_t id, uint64_t code) {
  FakeStream& s = serverStream(id);
  s.reset = true;
  s.resetCode = code;
}

void FakeH3IO::closeConnection(uint64_t code) {
  closed_ = true;
  closeCode_ = code;
}

FakeStream& FakeH3IO::serverStream(uint64_t id) { return streams_[id]; }

void FakeH3IO::serverSend(uint64_t id, View data, bool fin) {
  FakeStream& s = serverStream(id);
  append(s.toClient, data);
  if (fin) s.serverFin = true;
}

void FakeH3IO::serverRegister(uint64_t id) { peerStreams_.push_back(id); }

FakeH3Server::FakeH3Server(FakeH3IO& io)
    : io_(io), clientQpackDec_(4096), serverQpackEnc_(0) {}

void FakeH3Server::ensureServerStreams() {
  if (serverControl_ != 0) return;
  serverControl_ = nextServerUni(io_);
  serverQpackEncStream_ = nextServerUni(io_);
  serverQpackDecStream_ = nextServerUni(io_);
  H3Settings advertised;
  advertised.headerTableSize = 4096;
  advertised.maxFieldSectionSize = 65536;
  advertised.enableConnectProtocol = true;
  Bytes ctrl = writeVarint(kStreamTypeControl);
  append(ctrl, encodeH3Frame(H3Frame::Settings,
                             encodeSettingsPayload(advertised)));
  io_.serverSend(serverControl_, ctrl);
  io_.serverSend(serverQpackEncStream_, writeVarint(kStreamTypeQpackEncoder));
  io_.serverSend(serverQpackDecStream_, writeVarint(kStreamTypeQpackDecoder));
}

void FakeH3Server::pump() {
  ensureServerStreams();
  for (uint64_t id : io_.clientStreams()) {
    FakeStream& s = io_.serverStream(id);
    if ((id & 0x2) != 0) {
      if (!s.typePrefixSent) {
        uint64_t type = 0, used = 0;
        if (!readVarint(View(s.fromClient), type, used)) continue;
        s.typePrefixSent = true;
        s.fromClient.erase(s.fromClient.begin(),
                           s.fromClient.begin() + used);
        if (type == kStreamTypeControl) {
          handleControl(id, s);
        } else if (type == kStreamTypeQpackEncoder) {
          handleQpackEncoder(id, s);
        } else if (type == kStreamTypeQpackDecoder) {
          handleQpackDecoder(id, s);
        } else {
          s.fromClient.clear();
        }
      } else if (id == 2) {
        handleControl(id, s);
      } else if (id == 6) {
        handleQpackEncoder(id, s);
      } else if (id == 10) {
        handleQpackDecoder(id, s);
      }
      continue;
    }
    handleRequest(id, s);
  }
}

void FakeH3Server::handleControl(uint64_t, FakeStream& s) {
  for (;;) {
    H3Frame type{};
    View payload;
    size_t used = 0;
    if (!decodeH3Frame(View(s.fromClient), type, payload, used)) break;
    if (type == H3Frame::Settings && !receivedSettings_) {
      parseSettingsPayload(payload, clientSettings_);
      receivedSettings_ = true;
      if (clientSettings_.headerTableSize >= 32) {
        serverQpackEnc_ = qpack::Encoder(clientSettings_.headerTableSize);
      }
    }
    s.fromClient.erase(s.fromClient.begin(), s.fromClient.begin() + used);
  }
}

void FakeH3Server::handleQpackEncoder(uint64_t, FakeStream& s) {
  if (s.fromClient.empty()) return;
  std::string error;
  if (!clientQpackDec_.feedEncoderStream(View(s.fromClient), error)) return;
  s.fromClient.clear();
  if (clientQpackDec_.insertCount() > clientAckedInserts_) {
    const uint64_t inc = clientQpackDec_.insertCount() - clientAckedInserts_;
    clientAckedInserts_ = clientQpackDec_.insertCount();
    io_.serverSend(serverQpackDecStream_, qpack::insertCountIncrement(inc));
  }
}

void FakeH3Server::handleQpackDecoder(uint64_t, FakeStream& s) {
  while (!s.fromClient.empty()) {
    const size_t len = decoderInstructionLength(View(s.fromClient));
    if (len == 0) return;
    qpack::DecoderInstruction insn;
    if (!qpack::decodeDecoderInstruction(View(s.fromClient).sub(0, len),
                                         insn)) {
      s.fromClient.clear();
      return;
    }
    s.fromClient.erase(s.fromClient.begin(), s.fromClient.begin() + len);
    decoderAcks_.push_back(insn);
    if (insn.kind == qpack::DecoderInstruction::Kind::InsertCountInc) {
      serverKnownReceived_ += insn.value;
    } else if (insn.kind == qpack::DecoderInstruction::Kind::SectionAck &&
               insn.value > serverKnownReceived_) {
      serverKnownReceived_ = insn.value;
    }
  }
}

void FakeH3Server::handleRequest(uint64_t id, FakeStream& s) {
  FakeRequest& req = requests_[id];
  req.streamId = id;
  for (;;) {
    H3Frame type{};
    View payload;
    size_t used = 0;
    if (!decodeH3Frame(View(s.fromClient), type, payload, used)) break;
    if (type == H3Frame::Headers) {
      std::vector<H3Header> fields;
      if (decodeBlock(payload, clientQpackDec_, fields)) {
        for (const auto& h : fields) {
          if (h.name == ":method") req.method = h.value;
          if (h.name == ":path") req.path = h.value;
          if (!h.name.empty() && h.name[0] != ':') req.headers.push_back(h);
        }
      }
    } else if (type == H3Frame::Data) {
      append(req.body, payload);
    }
    s.fromClient.erase(s.fromClient.begin(), s.fromClient.begin() + used);
  }
  if (s.clientFin && !req.complete) {
    req.complete = true;
    finishRequest(id, req);
  }
}

Bytes FakeH3Server::encodeDynamicHeaders(
    const std::vector<H3Header>& headers) {
  if (serverQpackEnc_.table().capacity() > 0 && serverKnownReceived_ > 0) {
    return serverQpackEnc_.encodeFieldSection(headers, serverKnownReceived_);
  }
  return encodeQpackHeaders(headers);
}

void FakeH3Server::respond(uint64_t streamId, uint16_t status,
                           const std::string& body,
                           const std::vector<H3Header>& headers,
                           const std::vector<H3Header>& trailers) {
  std::vector<H3Header> fields;
  fields.emplace_back(":status", std::to_string(status));
  for (const auto& h : headers) fields.push_back(h);
  Bytes out = encodeH3Frame(H3Frame::Headers, encodeDynamicHeaders(fields));
  append(out, encodeH3Frame(H3Frame::Data, View(
      reinterpret_cast<const uint8_t*>(body.data()), body.size())));
  if (!trailers.empty()) {
    append(out, encodeH3Frame(H3Frame::Headers, encodeDynamicHeaders(trailers)));
  }
  io_.serverSend(streamId, out, true);
}

void FakeH3Server::finishRequest(uint64_t id, FakeRequest& req) {
  if (req.path == "/slow") return;
  if (req.path == "/trailers") {
    respond(id, 200, "trailer-body", {{"content-type", "text/plain"}},
            {{"x-checksum", "abc"}});
  } else if (req.path == "/dynamic") {
    respond(id, 200, "dynamic-body",
            {{"content-type", "application/x-croak"},
             {"x-dyn-token", "croak-xyz"}});
  } else if (req.method == "POST") {
    std::string body = "posted:" + asString(req.body);
    respond(id, 200, body, {{"content-type", "text/plain"}});
  } else {
    respond(id, 200, "hello:" + req.path, {{"content-type", "text/plain"},
                                           {"x-croak", "ok"}});
  }
}

void FakeH3Server::sendGoAway(uint64_t lastStreamId) {
  ensureServerStreams();
  if (goAwaySent_) return;
  goAwaySent_ = true;
  io_.serverSend(serverControl_,
                 encodeH3Frame(H3Frame::GoAway, writeVarint(lastStreamId)));
}

void FakeH3Server::enableServerDynamicTable(uint64_t capacity) {
  ensureServerStreams();
  if (capacity < 32) return;
  serverQpackEnc_ = qpack::Encoder(capacity);
  const Bytes instr = serverQpackEnc_.setCapacity(capacity);
  io_.serverSend(serverQpackEncStream_, instr);
}

Bytes FakeH3Server::serverInsertStaticName(uint64_t staticIdx,
                                           const std::string& value) {
  const Bytes instr = serverQpackEnc_.insertStaticName(staticIdx, value);
  if (!instr.empty()) io_.serverSend(serverQpackEncStream_, instr);
  return instr;
}

Bytes FakeH3Server::serverInsertLiteral(const std::string& name,
                                        const std::string& value) {
  const Bytes instr = serverQpackEnc_.insertLiteral(name, value);
  if (!instr.empty()) io_.serverSend(serverQpackEncStream_, instr);
  return instr;
}

const FakeRequest& FakeH3Server::request(uint64_t streamId) const {
  static const FakeRequest kEmpty;
  auto it = requests_.find(streamId);
  return it == requests_.end() ? kEmpty : it->second;
}

}
}
}
