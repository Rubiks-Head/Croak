#include "datagram.h"
#include <algorithm>
#include <utility>

namespace croak {
namespace h3 {
namespace datagram {
namespace {

uint64_t frameSizeFor(uint64_t quarter, uint64_t payloadSize) {
  const uint64_t qLen = varintSize(quarter);
  if (qLen == 0) return 0;
  const uint64_t innerLen = qLen + payloadSize;
  const uint64_t h3Len = varintSize(kH3FrameDatagram) + varintSize(innerLen) +
                         innerLen;
  const uint64_t quicLen = 1 + varintSize(h3Len) + h3Len;
  return quicLen;
}

uint64_t packetBudget(uint64_t negotiatedMax, uint64_t pathMtu) {
  const uint64_t linkBudget =
      pathMtu > kQuicShortHeaderOverhead ? pathMtu - kQuicShortHeaderOverhead : 0;
  return std::min(negotiatedMax, linkBudget);
}

}

DatagramChannel::DatagramChannel(uint64_t localMaxDatagramFrameSize,
                                 uint64_t pathMtu, size_t maxQueueDepth,
                                 DropPolicy policy)
    : localMax_(localMaxDatagramFrameSize),
      pathMtu_(pathMtu),
      maxQueueDepth_(maxQueueDepth),
      policy_(policy) {}

uint64_t DatagramChannel::negotiatedMaxDatagramFrameSize() const {
  return peerMax_ == 0 ? 0 : std::min(localMax_, peerMax_);
}

bool DatagramChannel::enabled() const {
  return h3Enabled_ && peerH3Enabled_ &&
         negotiatedMaxDatagramFrameSize() > 0 &&
         packetBudget(negotiatedMaxDatagramFrameSize(), pathMtu_) > 0;
}

void DatagramChannel::setLocalMaxDatagramFrameSize(uint64_t size) {
  localMax_ = size;
}

bool DatagramChannel::setPeerMaxDatagramFrameSize(uint64_t size) {
  peerMax_ = size;
  return size != 0;
}

void DatagramChannel::setPathMtu(uint64_t mtu) { pathMtu_ = mtu; }

void DatagramChannel::applyPeerH3DatagramSetting(uint64_t value) {
  if (value <= 1) peerH3Enabled_ = (value == 1);
}

bool DatagramChannel::registerFlow(uint64_t streamId) {
  uint64_t quarter = 0;
  if (!toQuarterStreamId(streamId, quarter) ||
      fromQuarterStreamId(quarter) != streamId) {
    return false;
  }
  flows_[streamId] = true;
  return true;
}

bool DatagramChannel::closeFlow(uint64_t streamId) {
  if (flows_.erase(streamId) == 0) return false;
  for (auto it = inbound_.begin(); it != inbound_.end();) {
    if (it->flowId == streamId) {
      it = inbound_.erase(it);
      ++stats_.droppedInvalid;
    } else {
      ++it;
    }
  }
  return true;
}

bool DatagramChannel::hasFlow(uint64_t streamId) const {
  return flows_.count(streamId) == 1;
}

size_t DatagramChannel::maxPayloadSize(uint64_t streamId) const {
  if (!enabled()) return 0;
  uint64_t quarter = 0;
  if (!toQuarterStreamId(streamId, quarter)) return 0;
  const uint64_t budget = packetBudget(negotiatedMaxDatagramFrameSize(), pathMtu_);
  uint64_t lo = 0, hi = budget;
  while (lo < hi) {
    const uint64_t mid = lo + (hi - lo + 1) / 2;
    if (frameSizeFor(quarter, mid) <= budget) {
      lo = mid;
    } else {
      hi = mid - 1;
    }
  }
  return static_cast<size_t>(lo);
}

bool DatagramChannel::send(uint64_t streamId, View payload) {
  if (!enabled() || !hasFlow(streamId)) {
    ++stats_.droppedInvalid;
    return false;
  }
  if (payload.size > maxPayloadSize(streamId)) {
    ++stats_.droppedOversize;
    return false;
  }
  const Bytes h3 = encodeH3Datagram(streamId, payload);
  if (h3.empty()) {
    ++stats_.droppedInvalid;
    return false;
  }
  const Bytes quic = encodeQuicDatagramFrame(h3.size(), View(h3));
  const uint64_t budget = packetBudget(negotiatedMaxDatagramFrameSize(), pathMtu_);
  if (quic.empty() || quic.size() > budget) {
    ++stats_.droppedOversize;
    return false;
  }
  if (outbound_.size() >= maxQueueDepth_) {
    ++stats_.droppedOutbound;
    if (policy_ == DropPolicy::DropNewest || maxQueueDepth_ == 0 ||
        outbound_.empty()) {
      return false;
    }
    outbound_.pop_front();
  }
  outbound_.push_back(quic);
  ++stats_.sent;
  return true;
}

bool DatagramChannel::popOutbound(Bytes& frame) {
  if (outbound_.empty()) return false;
  frame = std::move(outbound_.front());
  outbound_.pop_front();
  return true;
}

bool DatagramChannel::drainOutbound(std::vector<Bytes>& frames) {
  frames.assign(outbound_.begin(), outbound_.end());
  outbound_.clear();
  return !frames.empty();
}

bool DatagramChannel::enqueueInbound(uint64_t flowId, Bytes payload) {
  if (inbound_.size() >= maxQueueDepth_) {
    ++stats_.droppedInbound;
    if (policy_ == DropPolicy::DropNewest || maxQueueDepth_ == 0 ||
        inbound_.empty()) {
      return false;
    }
    inbound_.pop_front();
  }
  inbound_.push_back(InboundDatagram{flowId, std::move(payload)});
  ++stats_.received;
  return true;
}

bool DatagramChannel::onQuicDatagramFrame(View frame) {
  if (!enabled()) {
    ++stats_.droppedInvalid;
    return false;
  }
  const uint64_t budget = packetBudget(negotiatedMaxDatagramFrameSize(), pathMtu_);
  if (frame.size > budget) {
    ++stats_.droppedOversize;
    return false;
  }
  View payload;
  size_t used = 0;
  if (!decodeQuicDatagramFrame(frame, payload, used) || used != frame.size) {
    ++stats_.droppedInvalid;
    return false;
  }
  uint64_t flowId = 0;
  View body;
  size_t h3Used = 0;
  if (!decodeH3Datagram(payload, flowId, body, h3Used) ||
      h3Used != payload.size) {
    ++stats_.droppedInvalid;
    return false;
  }

  if (!hasFlow(flowId)) {
    ++stats_.droppedInvalid;
    return false;
  }
  return enqueueInbound(flowId, Bytes(body.data, body.data + body.size));
}

bool DatagramChannel::popInbound(uint64_t streamId, Bytes& payload) {
  for (auto it = inbound_.begin(); it != inbound_.end(); ++it) {
    if (it->flowId == streamId) {
      payload = std::move(it->payload);
      inbound_.erase(it);
      return true;
    }
  }
  return false;
}

bool DatagramChannel::drainInbound(std::vector<InboundDatagram>& out) {
  out.assign(inbound_.begin(), inbound_.end());
  inbound_.clear();
  return !out.empty();
}

}
}
}
