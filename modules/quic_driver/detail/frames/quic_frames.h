#pragma once

#include "croak/buffer.h"
#include "quic_packet.h"
#include <cstddef>
#include <cstdint>
#include <map>
#include <vector>

namespace croak {
namespace quic_driver {
namespace detail {

struct ParsedFrame {
  uint8_t tag = 0;
  View raw;
  uint64_t offset = 0;
  View data;
  uint64_t streamId = 0;
  bool fin = false;
  uint64_t closeCode = 0;
  quicpkt::AckFrame ack;
};

bool splitDatagram(View dg, std::vector<View>& packets);

size_t parseFrame(View in, ParsedFrame& out);

Bytes buildAckFrame(const std::vector<uint64_t>& pns);

bool ackCovers(const quicpkt::AckFrame& ack, uint64_t pn);

void mergeChunk(std::map<uint64_t, Bytes>& chunks, Bytes& contiguous,
                uint64_t baseOffset, uint64_t offset, View data);

bool parseInitialCids(View packet, Bytes& dcid, Bytes& scid);

}
}
}
