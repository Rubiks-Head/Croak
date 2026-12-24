#pragma once

#include "croak/buffer.h"
#include <cstddef>
#include <cstdint>
#include <map>
#include <vector>

namespace croak {
namespace quicpkt {

extern const uint8_t kInitialSalt[20];

struct KeySet {
  Bytes key, iv, hp;
};

struct InitialKeys {
  Bytes initialSecret, clientSecret, serverSecret;
  KeySet client, server;
};

bool hkdfExpandLabel(View secret, const char* label, View context, size_t outLen, Bytes& out);
bool deriveKeySet(View secret, size_t keyLen, size_t ivLen, KeySet& out);
bool deriveInitialKeys(View dcid, InitialKeys& out);

enum class Cipher { Aes128Gcm, ChaCha20Poly1305 };

enum class PacketType : uint8_t {
  Initial = 0x00,
  ZeroRtt = 0x01,
  Handshake = 0x02,
  Retry = 0x03,
  ShortHeader = 0x04,
};

struct PacketHeader {
  PacketType type = PacketType::ShortHeader;
  uint32_t version = 0x00000001;
  Bytes dcid, scid, token;
  uint64_t length = 0;
  uint64_t pn = 0;
  uint8_t pnLen = 0;
  size_t headerLen = 0;
  size_t pnOffset = 0;
};

uint8_t pnLengthFor(uint64_t pn, uint64_t largestAcked);
Bytes encodePacketNumber(uint64_t pn, uint8_t pnLen);
bool decodePacketNumber(uint64_t truncated, uint8_t pnLen, uint64_t largestAcked, uint64_t& pn);

Bytes hpMask(Cipher cipher, View hpKey, View sample);
bool applyHeaderProtection(Cipher cipher, View hpKey, Bytes& packet, size_t pnOffset,
                           uint8_t pnLen, bool isLong);

bool buildHeader(PacketType type, View dcid, View scid, View token, uint64_t pn,
                 uint8_t pnLen, size_t payloadLen, Bytes& header, size_t& pnOffset);

bool sealPacket(Cipher cipher, const KeySet& keys, const Bytes& header, size_t pnOffset,
                uint8_t pnLen, uint64_t pn, View plaintext, Bytes& out);

bool openPacket(Cipher cipher, const KeySet& keys, View datagram, uint64_t largestAcked,
                PacketHeader& hdr, Bytes& payload, size_t shortDcidLen = 0);

enum class Space : uint8_t { Initial = 0, Handshake = 1, Application = 2, Count = 3 };

struct AckRange {
  uint64_t gap = 0;
  uint64_t range = 0;
};

struct AckFrame {
  uint64_t largestAcked = 0;
  uint64_t ackDelayUs = 0;
  uint64_t firstAckRange = 0;
  std::vector<AckRange> additionalRanges;
};

bool encodeAckFrame(const AckFrame& f, Bytes& out);
bool decodeAckFrame(View frame, AckFrame& out, size_t* consumed = nullptr);
bool decodeAckFrameExact(View frame, AckFrame& out);

struct LossEvent {
  uint64_t pn = 0;
  Space space = Space::Application;
  Bytes frames;
};

enum class CcState { SlowStart, Recovery, CongestionAvoidance };

class Recovery {
 public:
  static constexpr uint64_t kPacketThreshold = 3;
  static constexpr uint64_t kTimeThresholdNum = 9;
  static constexpr uint64_t kTimeThresholdDen = 8;
  static constexpr uint64_t kGranularityUs = 1000;
  static constexpr uint64_t kInitialRttUs = 333000;
  static constexpr uint64_t kPersistentCongestionThreshold = 3;

  explicit Recovery(uint64_t maxDatagramSize = 1200,
                    uint64_t initialRttUs = kInitialRttUs,
                    uint64_t maxAckDelayUs = 25000);

  uint64_t latestRttUs() const { return latestRttUs_; }
  uint64_t smoothedRttUs() const { return smoothedRttUs_; }
  uint64_t rttvarUs() const { return rttvarUs_; }
  uint64_t minRttUs() const { return minRttUs_; }
  bool hasRttSample() const { return hasSample_; }

  uint64_t cwnd() const { return cwnd_; }
  uint64_t ssthresh() const { return ssthresh_; }
  uint64_t bytesInFlight() const { return bytesInFlight_; }
  CcState ccState() const { return ccState_; }
  uint64_t ptoCount() const { return ptoCount_; }
  bool handshakeConfirmed() const { return handshakeConfirmed_; }
  void setHandshakeConfirmed(bool v) { handshakeConfirmed_ = v; }

  bool canSend(uint64_t bytes, bool ptoProbe = false) const;

  void onRttSample(uint64_t rttUs, uint64_t ackDelayUs, bool handshakeConfirmed);

  void onPacketSent(uint64_t pn, uint64_t nowUs, uint64_t size, bool ackEliciting,
                    bool inFlight, Space space, View frames);

  void onAckReceived(const AckFrame& ack, Space space, uint64_t nowUs,
                     std::vector<LossEvent>& lost, bool handshakeConfirmed);

  uint64_t ptoUs(Space space) const;
  bool ptoArmed() const;
  bool ptoExpired(uint64_t nowUs) const;
  void onPtoTimeout(uint64_t nowUs, std::vector<LossEvent>& probes);

  void discardSpace(Space space);
  void enterPersistentCongestion();

 private:
  struct SentPacket {
    uint64_t pn = 0;
    uint64_t timeSentUs = 0;
    uint64_t size = 0;
    bool ackEliciting = false;
    bool inFlight = false;
    Bytes frames;
  };

  uint64_t ackedBytes(Space space, const AckFrame& ack) const;
  void onCongestionEvent(uint64_t nowUs);
  void exitRecoveryIfDone(uint64_t sentTimeUs);
  void updatePtoArm(uint64_t nowUs);

  uint64_t maxDatagramSize_;
  uint64_t maxAckDelayUs_;
  uint64_t latestRttUs_ = 0, smoothedRttUs_ = 0, rttvarUs_ = 0, minRttUs_ = 0;
  bool hasSample_ = false;
  bool handshakeConfirmed_ = false;

  uint64_t cwnd_, ssthresh_, bytesInFlight_ = 0, minCwnd_;
  CcState ccState_ = CcState::SlowStart;
  bool recoveryActive_ = false;
  uint64_t recoveryEndSentTimeUs_ = 0;

  uint64_t ptoCount_ = 0;
  uint64_t ptoDeadlineUs_ = 0;
  bool ptoArmed_ = false;
  uint64_t lastAckElicitingUs_[3] = {0, 0, 0};
  bool hasLastAckEliciting_[3] = {false, false, false};
  uint64_t largestAcked_[3] = {0, 0, 0};
  bool hasAcked_[3] = {false, false, false};
  uint64_t largestSentOrder_ = 0;

  std::map<Space, std::map<uint64_t, SentPacket>> sent_;
};

}
}
