#pragma once

#include "detail/net/common.h"
#include "h3_client.h"
#include "qpack/qpack.h"
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <vector>

namespace croak {
namespace webtransport {
namespace detail {

struct H3ServerCallbacks {

  std::function<void(int64_t streamId, View data, bool fin)> send;
  std::function<void(const std::string& path, const std::vector<H3Header>& headers)> onConnect;
  std::function<void(const relay::GtFrame&)> onFrame;
  std::function<void(size_t)> onDatagram;
};

class H3Server {
 public:
  explicit H3Server(H3ServerCallbacks cb);
  bool sendSettings(std::string& error);
  void onStreamData(uint64_t streamId, View data, bool fin);
  void onDatagramFrame(View dgPayload);
  void sendConnectResponse(uint64_t connectStreamId, const std::string& sessionId);
  bool clientSettingsSeen() const { return clientSettings_; }
  bool connectAccepted() const { return connectAccepted_; }
  uint64_t connectStreamId() const { return connectStreamId_; }
  uint64_t controlStreamId() const { return controlStreamId_; }
  const std::string& lastError() const { return lastError_; }
  size_t datagramFrames() const { return datagramFrames_; }

 private:
  struct StreamState {
    Bytes buf;
    bool typeKnown = false;
    uint64_t type = 0;
    bool headersDone = false;
    bool isConnect = false;
    bool wtStreamKnown = false;
    uint64_t wtSession = 0;
    size_t parsed = 0;
  };

  void consumeStream(uint64_t id, StreamState& st);
  void consumeControl(uint64_t id, StreamState& st);
  void consumeConnectOrData(uint64_t id, StreamState& st);
  void consumeRecords(uint64_t id, StreamState& st, size_t start);
  void parseSettings(View payload);
  bool decodeHeaders(View block, std::vector<H3Header>& out);

  H3ServerCallbacks cb_;
  h3::qpack::Decoder qpackDec_{4096};
  h3::qpack::Encoder qpackEnc_{0};
  std::map<uint64_t, StreamState> streams_;
  std::string lastError_;
  uint64_t connectStreamId_ = 0;
  uint64_t controlStreamId_ = 0;
  size_t datagramFrames_ = 0;
  bool controlStreamStarted_ = false;
  bool clientSettings_ = false;
  bool connectAccepted_ = false;
};

}
}
}
