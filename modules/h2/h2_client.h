#pragma once
#include "croak/buffer.h"
#include "hpack/hpack.h"
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace croak {
namespace h2 {

enum class FrameType : uint8_t {
  Data = 0x00,
  Headers = 0x01,
  Priority = 0x02,
  RstStream = 0x03,
  Settings = 0x04,
  PushPromise = 0x05,
  Ping = 0x06,
  GoAway = 0x07,
  WindowUpdate = 0x08,
  Continuation = 0x09,
};

enum class FrameFlags : uint8_t {
  None = 0x00,
  EndStream = 0x01,
  Ack = 0x01,
  EndHeaders = 0x04,
  Padded = 0x08,
  Priority = 0x20,
};

enum class SettingId : uint16_t {
  HeaderTableSize = 0x01,
  EnablePush = 0x02,
  MaxConcurrentStreams = 0x03,
  InitialWindowSize = 0x04,
  MaxFrameSize = 0x05,
  MaxHeaderListSize = 0x06,
};

enum class ErrorCode : uint32_t {
  NoError = 0x00,
  ProtocolError = 0x01,
  InternalError = 0x02,
  FlowControlError = 0x03,
  SettingsTimeout = 0x04,
  StreamClosed = 0x05,
  FrameSizeError = 0x06,
  RefusedStream = 0x07,
  Cancel = 0x08,
  CompressionError = 0x09,
  ConnectError = 0x0a,
  EnhanceYourCalm = 0x0b,
  InadequateSecurity = 0x0c,
  Http11Required = 0x0d,
};

struct H2IO {
  virtual ~H2IO() = default;
  virtual size_t read(uint8_t* dst, size_t max) = 0;
  virtual bool write(View data) = 0;
};

struct H2Options {
  uint32_t headerTableSize = 4096;
  uint32_t initialWindowSize = 65535;
  uint32_t maxFrameSize = 16384;
  uint32_t maxHeaderListSize = 1 << 20;
  uint32_t maxConcurrentStreams = 100;
  uint32_t connectionWindow = 65535;
  bool huffman = true;
  bool enablePush = false;
};

using H2Headers = hpack::Headers;

struct H2Request {
  std::string method = "GET";
  std::string scheme = "https";
  std::string authority;
  std::string path = "/";
  H2Headers headers;
  View body;
};

struct H2Response {
  uint16_t status = 0;
  H2Headers headers;
  H2Headers trailers;
  Bytes body;
  bool headersComplete = false;
  bool complete = false;
  bool reset = false;
  uint32_t resetCode = 0;
};

struct Frame {
  uint32_t length = 0;
  uint8_t type = 0;
  uint8_t flags = 0;
  uint32_t streamId = 0;
  View payload;
};

Bytes encodeFrame(uint8_t type, uint8_t flags, uint32_t streamId, View payload);
bool decodeFrameHeader(View in, Frame& out);

class H2Client {
 public:
  H2Client(H2IO& io, const H2Options& opts = {});

  bool connect(std::string& err);

  uint32_t submit(const H2Request& req, std::string& err);

  bool request(const H2Request& req, H2Response& out, std::string& err);

  bool pump(std::string& err);

  bool waitAll(std::string& err);

  bool resetStream(uint32_t streamId, uint32_t errorCode, std::string& err);
  bool ping(View opaque, std::string& err);
  bool goAway(uint32_t lastStreamId, uint32_t errorCode, View debug, std::string& err);

  bool connected() const { return connected_; }
  bool allComplete() const;
  const H2Options& options() const { return opts_; }
  const hpack::Encoder& encoder() const { return encoder_; }
  const hpack::Decoder& decoder() const { return decoder_; }
  const std::map<uint32_t, H2Response>& responses() const { return responses_; }
  H2Response* response(uint32_t streamId);

  uint32_t peerHeaderTableSize() const { return peerHeaderTableSize_; }
  uint32_t peerInitialWindowSize() const { return peerInitialWindowSize_; }
  uint32_t peerMaxFrameSize() const { return peerMaxFrameSize_; }
  uint32_t peerMaxConcurrentStreams() const { return peerMaxConcurrentStreams_; }
  bool goawayReceived() const { return goawayReceived_; }
  uint32_t goawayLastStreamId() const { return goawayLastStreamId_; }
  uint32_t goawayError() const { return goawayError_; }
  bool pingAckReceived() const { return pingAckReceived_; }
  View lastPingAck() const { return View(lastPingAck_.data(), lastPingAck_.size()); }
  uint64_t framesSent() const { return framesSent_; }
  uint64_t framesReceived() const { return framesReceived_; }
  const std::string& lastError() const { return lastError_; }

 private:
  enum class State { Idle, Open, HalfClosedLocal, HalfClosedRemote, Closed };
  struct Stream {
    uint32_t id = 0;
    State state = State::Idle;
    bool headersReceived = false;
    int64_t sendWindow = 65535;
    int64_t recvWindow = 65535;
  };

  bool sendFrame(uint8_t type, uint8_t flags, uint32_t streamId, View payload, std::string& err);
  bool readExact(uint8_t* dst, size_t len, std::string& err);
  bool readFrame(Frame& frame, Bytes& payload, std::string& err);
  bool sendSettings(std::string& err);
  bool applySettings(View payload, bool ack, std::string& err);
  bool sendHeaders(uint32_t streamId, const H2Headers& headers, bool endStream,
                   std::string& err);
  bool sendData(uint32_t streamId, View body, bool endStream, std::string& err);
  bool onFrame(const Frame& frame, View payload, std::string& err);
  bool onHeaders(const Frame& frame, View payload, std::string& err);
  bool onData(const Frame& frame, View payload, std::string& err);
  bool onWindowUpdate(const Frame& frame, View payload, std::string& err);
  bool onRstStream(const Frame& frame, View payload, std::string& err);
  bool onGoAway(const Frame& frame, View payload, std::string& err);
  bool onPing(const Frame& frame, View payload, std::string& err);
  bool onContinuation(const Frame& frame, View payload, std::string& err);
  bool finishHeaderBlock(uint32_t streamId, bool endStream, std::string& err);
  bool fail(std::string& err, const char* message, uint32_t errorCode = 0);
  void closeStream(uint32_t streamId, bool sendRst, uint32_t errorCode);
  void updateState(uint32_t streamId, bool sendingEndStream, bool receivingEndStream);

  H2IO& io_;
  H2Options opts_;
  hpack::Encoder encoder_;
  hpack::Decoder decoder_;
  bool connected_ = false;
  bool prefaceSeen_ = false;
  bool settingsAckSeen_ = false;

  uint32_t peerHeaderTableSize_ = 4096;
  uint32_t peerInitialWindowSize_ = 65535;
  uint32_t peerMaxFrameSize_ = 16384;
  uint32_t peerMaxConcurrentStreams_ = 0;
  int64_t sendConnWindow_ = 65535;
  int64_t recvConnWindow_ = 65535;

  uint32_t nextStreamId_ = 1;
  std::map<uint32_t, Stream> streams_;
  std::map<uint32_t, H2Response> responses_;

  uint32_t continuationStream_ = 0;
  Bytes headerBlock_;
  bool continuationEndStream_ = false;

  bool goawayReceived_ = false;
  uint32_t goawayLastStreamId_ = 0;
  uint32_t goawayError_ = 0;
  bool pingAckReceived_ = false;
  Bytes lastPingAck_;
  uint64_t framesSent_ = 0;
  uint64_t framesReceived_ = 0;
  std::string lastError_;
};

}
}
