#pragma once
#include "croak/quic.h"
#include "qpack/qpack.h"
#include <condition_variable>
#include <cstdint>
#include <map>
#include <mutex>
#include <string>
#include <vector>

namespace croak {
namespace h3 {

constexpr uint64_t H3_NO_ERROR = 0x100;
constexpr uint64_t H3_INTERNAL_ERROR = 0x102;
constexpr uint64_t H3_STREAM_CREATION_ERROR = 0x103;
constexpr uint64_t H3_CLOSED_CRITICAL_STREAM = 0x104;
constexpr uint64_t H3_FRAME_UNEXPECTED = 0x105;
constexpr uint64_t H3_FRAME_ERROR = 0x106;
constexpr uint64_t H3_EXCESSIVE_LOAD = 0x107;
constexpr uint64_t H3_REQUEST_CANCELLED = 0x10c;
constexpr uint64_t H3_QPACK_DECOMPRESSION_FAILED = 0x200;
constexpr uint64_t H3_QPACK_ENCODER_STREAM_ERROR = 0x201;
constexpr uint64_t H3_QPACK_DECODER_STREAM_ERROR = 0x202;

constexpr uint64_t kInvalidStreamId = UINT64_MAX;

constexpr uint64_t kStreamTypeControl = 0x00;
constexpr uint64_t kStreamTypeQpackEncoder = 0x02;
constexpr uint64_t kStreamTypeQpackDecoder = 0x03;

constexpr uint64_t kSettingHeaderTableSize = 0x01;
constexpr uint64_t kSettingMaxFieldSectionSize = 0x06;
constexpr uint64_t kSettingQpackBlockedStreams = 0x07;
constexpr uint64_t kSettingEnableConnectProtocol = 0x08;

class H3StreamIO {
 public:
  virtual ~H3StreamIO() = default;
  virtual uint64_t openUnidirectional() = 0;
  virtual uint64_t openBidirectional() = 0;

  virtual uint64_t acceptPeerStream() = 0;

  virtual bool send(uint64_t streamId, View data, bool fin) = 0;

  virtual int recv(uint64_t streamId, uint8_t* dst, size_t max) = 0;
  virtual void reset(uint64_t streamId, uint64_t errorCode) = 0;
  virtual void closeConnection(uint64_t errorCode) = 0;
  virtual bool isClosed() const = 0;
};

struct H3Settings {
  uint64_t headerTableSize = 4096;
  uint64_t maxFieldSectionSize = 65536;
  bool enableConnectProtocol = true;
  uint64_t blockedStreams = 0;
};

struct PeerSettings {
  uint64_t headerTableSize = 0;
  uint64_t maxFieldSectionSize = 0;
  uint64_t blockedStreams = 0;
  bool enableConnectProtocol = false;
  bool settingsReceived = false;
};

struct H3Request {
  std::string method = "GET";
  std::string scheme = "https";
  std::string authority;
  std::string path = "/";
  std::vector<H3Header> headers;
  Bytes body;
};

struct H3Response {
  uint16_t status = 0;
  std::vector<H3Header> headers;
  Bytes body;
  std::vector<H3Header> trailers;
  bool complete = false;
  std::string error;
};

class H3ClientSession {
 public:
  H3ClientSession(H3StreamIO& io, const H3Settings& settings = {});
  ~H3ClientSession();

  H3ClientSession(const H3ClientSession&) = delete;
  H3ClientSession& operator=(const H3ClientSession&) = delete;

  bool start(std::string& error);

  uint64_t submit(const H3Request& req, std::string& error, bool fin = true);

  bool sendData(uint64_t streamId, View data, std::string& error);

  bool finishRequest(uint64_t streamId, std::string& error);
  void cancel(uint64_t streamId, uint64_t appError = H3_REQUEST_CANCELLED);

  void grantCredit(uint64_t streamId, uint64_t bytes);
  uint64_t availableCredit(uint64_t streamId) const;

  bool pump(std::string& error);
  bool takeResponse(uint64_t streamId, H3Response& out);
  bool waitForResponse(uint64_t streamId, H3Response& out, std::string& error);

  void close(uint64_t errorCode = H3_NO_ERROR);

  const PeerSettings& peerSettings() const { return peer_; }
  bool goAwayReceived() const { return goAway_; }
  uint64_t goAwayStreamId() const { return goAwayId_; }
  uint64_t lastError() const { return lastError_; }
  size_t activeRequests() const;
  uint64_t controlStreamId() const { return controlStream_; }
  uint64_t qpackEncoderStreamId() const { return qpackEncoderStream_; }
  uint64_t qpackDecoderStreamId() const { return qpackDecoderStream_; }
  bool sendQpackEncoderInstruction(View instruction, std::string& error);
  qpack::Encoder& qpackEncoder() { return qpackEnc_; }
  const qpack::Decoder& qpackDecoder() const { return qpackDec_; }
  const StreamMux& mux() const { return mux_; }

 private:
  struct StreamState {
    uint64_t muxId = 0;
    uint64_t type = 0;
    bool typeKnown = false;
    bool finReceived = false;
    bool settingsSeen = false;
    bool headersSeen = false;
    bool trailersSeen = false;
    bool finalResponse = false;
    Bytes pending;
    H3Response response;
    bool blockedHeaders = false;
    Bytes blockedBlock;
    bool blockedTrailers = false;
    Bytes blockedTrailerBlock;
  };

  bool fail(uint64_t code, const std::string& message, std::string& error);
  bool writeFrame(uint64_t streamId, H3Frame type, View payload, bool fin);
  bool readStream(uint64_t streamId, StreamState& st, std::string& error);
  bool handleControl(StreamState& st, H3Frame type, View payload,
                     std::string& error);
  bool handleQpackEncoder(StreamState& st, std::string& error);
  bool handleQpackDecoder(StreamState& st, std::string& error);
  bool handleRequest(uint64_t streamId, StreamState& st, H3Frame type,
                     View payload, std::string& error);
  bool decodeHeaders(View block, std::vector<H3Header>& out, bool& blocked,
                     bool& ack, std::string& error);
  bool parseSettings(View payload, std::string& error);
  Bytes encodeSettings() const;

  H3StreamIO& io_;
  H3Settings local_;
  PeerSettings peer_;
  StreamMux mux_;
  qpack::Encoder qpackEnc_;
  qpack::Decoder qpackDec_;
  std::map<uint64_t, StreamState> streams_;
  std::map<uint64_t, uint64_t> muxByStream_;
  uint64_t controlStream_ = 0;
  uint64_t qpackEncoderStream_ = 0;
  uint64_t qpackDecoderStream_ = 0;
  uint64_t peerControlStream_ = 0;
  uint64_t knownReceived_ = 0;
  uint64_t decoderAcked_ = 0;
  uint64_t lastError_ = 0;
  bool started_ = false;
  bool goAway_ = false;
  bool goAwaySent_ = false;
  uint64_t goAwayId_ = 0;
  mutable std::mutex cvMu_;
  std::condition_variable cv_;
};

}
}
