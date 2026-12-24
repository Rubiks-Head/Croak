#pragma once
#include "croak/buffer.h"
#include <cstdint>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace croak {

bool readVarint(View in, uint64_t& value, size_t& used);
Bytes writeVarint(uint64_t value);

enum class QuicFrame : uint8_t {
  Padding = 0x00,
  Ping = 0x01,
  Ack = 0x02,
  AckEcn = 0x03,
  Crypto = 0x06,
  Stream = 0x08,
  MaxData = 0x10,
  MaxStreamData = 0x11,
  MaxStreams = 0x12,
  ConnectionClose = 0x1c,
  ApplicationClose = 0x1d,
};

struct QuicStreamFrame {
  uint64_t streamId = 0;
  uint64_t offset = 0;
  bool fin = false;
  View data;
};

Bytes encodeStreamFrame(uint64_t streamId, uint64_t offset, View data, bool fin);
bool decodeStreamFrame(View frame, QuicStreamFrame& out);

enum class H3Frame : uint64_t {
  Data = 0x00,
  Headers = 0x01,
  Settings = 0x04,
  GoAway = 0x07,
};

Bytes encodeH3Frame(H3Frame type, View payload);
bool decodeH3Frame(View in, H3Frame& type, View& payload, size_t& used);

struct H3Header {
  std::string name;
  std::string value;
  H3Header() = default;
  H3Header(std::string n, std::string v) : name(std::move(n)), value(std::move(v)) {}
};
Bytes encodeQpackHeaders(const std::vector<H3Header>& headers);
bool decodeQpackHeaders(View block, std::vector<H3Header>& out);

class StreamMux {
 public:
  explicit StreamMux(uint64_t initialWindow = 4 * 65536);

  uint64_t open();
  bool close(uint64_t streamId);
  bool has(uint64_t streamId) const;

  uint64_t availableCredit(uint64_t streamId) const;
  uint64_t takeCredit(uint64_t streamId, uint64_t want);
  void grantCredit(uint64_t streamId, uint64_t bytes);

  bool pushInbound(uint64_t streamId, View data);
  bool popInbound(uint64_t streamId, Bytes& out);

 private:
  struct Stream {
    uint64_t sendCredit = 0;
    uint64_t recvWindow = 0;
    Bytes inbound;
  };
  uint64_t initialWindow_;
  uint64_t nextId_ = 0;
  std::map<uint64_t, Stream> streams_;
};

}
