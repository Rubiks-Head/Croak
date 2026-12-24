#pragma once
#include "croak/buffer.h"
#include "croak/quic.h"
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <vector>

namespace croak {
namespace h3 {
namespace datagram {

constexpr uint64_t kSettingH3Datagram = 0x33;

constexpr uint64_t kH3FrameDatagram = 0x30;

constexpr uint8_t kQuicDatagramNoLen = 0x30;
constexpr uint8_t kQuicDatagramWithLen = 0x31;

constexpr uint64_t kMinPathMtu = 1200;
constexpr uint64_t kQuicShortHeaderOverhead = 41;

size_t varintSize(uint64_t v);

bool toQuarterStreamId(uint64_t flowId, uint64_t& quarterId);
uint64_t fromQuarterStreamId(uint64_t quarterId);

Bytes encodeH3Datagram(uint64_t flowId, View payload);

bool decodeH3Datagram(View in, uint64_t& flowId, View& payload, size_t& used);

bool decodeH3DatagramBody(View body, uint64_t& flowId, View& payload);

Bytes encodeQuicDatagramFrame(size_t len, View payload);

Bytes encodeQuicDatagramNoLenFrame(View payload);

bool decodeQuicDatagramFrame(View frame, View& payload, size_t& used);

Bytes encodeH3DatagramSetting(bool enabled);
bool decodeH3DatagramSetting(View payload, bool& enabled);
Bytes encodeMaxDatagramFrameSizeParam(uint64_t size);
bool decodeMaxDatagramFrameSizeParam(View value, uint64_t& size);

enum class DropPolicy {
  DropOldest,
  DropNewest,
};

struct InboundDatagram {
  uint64_t flowId = 0;
  Bytes payload;
};

struct DatagramStats {
  uint64_t sent = 0;
  uint64_t received = 0;
  uint64_t droppedInbound = 0;
  uint64_t droppedOutbound = 0;
  uint64_t droppedOversize = 0;
  uint64_t droppedInvalid = 0;
};

class DatagramChannel {
 public:
  explicit DatagramChannel(uint64_t localMaxDatagramFrameSize = kMinPathMtu,
                           uint64_t pathMtu = kMinPathMtu,
                           size_t maxQueueDepth = 64,
                           DropPolicy policy = DropPolicy::DropOldest);

  uint64_t localMaxDatagramFrameSize() const { return localMax_; }
  uint64_t peerMaxDatagramFrameSize() const { return peerMax_; }

  uint64_t negotiatedMaxDatagramFrameSize() const;
  uint64_t pathMtu() const { return pathMtu_; }
  bool enabled() const;

  void setLocalMaxDatagramFrameSize(uint64_t size);

  bool setPeerMaxDatagramFrameSize(uint64_t size);
  void setPathMtu(uint64_t mtu);
  void setH3DatagramEnabled(bool enabled) { h3Enabled_ = enabled; }
  void applyPeerH3DatagramSetting(uint64_t value);
  bool peerH3DatagramEnabled() const { return peerH3Enabled_; }

  bool registerFlow(uint64_t streamId);
  bool closeFlow(uint64_t streamId);
  bool hasFlow(uint64_t streamId) const;
  size_t flowCount() const { return flows_.size(); }

  size_t maxPayloadSize(uint64_t streamId) const;

  bool send(uint64_t streamId, View payload);
  bool popOutbound(Bytes& frame);
  bool drainOutbound(std::vector<Bytes>& frames);

  bool onQuicDatagramFrame(View frame);
  bool popInbound(uint64_t streamId, Bytes& payload);
  bool drainInbound(std::vector<InboundDatagram>& out);

  size_t queuedInbound() const { return inbound_.size(); }
  size_t queuedOutbound() const { return outbound_.size(); }
  const DatagramStats& stats() const { return stats_; }

 private:
  bool enqueueInbound(uint64_t flowId, Bytes payload);

  uint64_t localMax_ = kMinPathMtu;
  uint64_t peerMax_ = 0;
  uint64_t pathMtu_ = kMinPathMtu;
  size_t maxQueueDepth_ = 64;
  DropPolicy policy_ = DropPolicy::DropOldest;
  bool h3Enabled_ = true;
  bool peerH3Enabled_ = false;
  std::map<uint64_t, bool> flows_;
  std::deque<InboundDatagram> inbound_;
  std::deque<Bytes> outbound_;
  DatagramStats stats_;
};

}
}
}
