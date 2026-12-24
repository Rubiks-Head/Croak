#pragma once

#include "croak/buffer.h"
#include "quic_packet.h"
#include <openssl/ssl.h>
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace croak {
namespace quic_driver {

enum class Role { Client, Server };

class PacketTransport {
 public:
  virtual ~PacketTransport() = default;
  virtual bool sendDatagram(View data) = 0;

  virtual bool recvDatagram(Bytes& out, uint32_t timeoutMs) = 0;
};

struct QuicTlsConfig {
  std::string host = "localhost";
  std::string alpn = "h3";
  bool verify = false;
  std::string caPem;
  Bytes transportParams;
  Bytes scid;
  Bytes dcid;
  uint32_t maxDatagramSize = 1200;
};

Bytes makeDefaultTransportParams(uint64_t maxData = 1 << 20,
                                 uint64_t maxStreamsBidi = 16,
                                 uint64_t maxStreamsUni = 16);

class QuicTlsDriver {
 public:
  QuicTlsDriver(PacketTransport& io, Role role);
  ~QuicTlsDriver();
  static const SSL_QUIC_METHOD* quicMethod();
  static int setReadSecret(SSL*, ssl_encryption_level_t, const SSL_CIPHER*,
                           const uint8_t*, size_t);
  static int setWriteSecret(SSL*, ssl_encryption_level_t, const SSL_CIPHER*,
                            const uint8_t*, size_t);
  static int addHandshakeData(SSL*, ssl_encryption_level_t, const uint8_t*, size_t);
  static int flushFlight(SSL*);
  static int sendAlert(SSL*, ssl_encryption_level_t, uint8_t);
  QuicTlsDriver(const QuicTlsDriver&) = delete;
  QuicTlsDriver& operator=(const QuicTlsDriver&) = delete;

  bool initClient(const QuicTlsConfig& cfg, std::string& error);
  bool initServer(SSL_CTX* ctx, const Bytes& scid,
                  const Bytes& transportParams, std::string& error);

  bool handshake(std::string& error);

  bool pump(uint32_t timeoutMs, std::string& error);

  bool flush(std::string& error);

  uint64_t openUnidirectional();
  uint64_t openBidirectional();
  uint64_t acceptPeerStream();
  std::vector<uint64_t> peerStreams() const { return peerStreams_; }
  bool sendStream(uint64_t id, View data, bool fin);
  int recvStream(uint64_t id, uint8_t* dst, size_t max);
  void resetStream(uint64_t id, uint64_t errorCode);
  void closeConnection(uint64_t errorCode);
  bool isClosed() const { return closed_; }
  uint64_t closeCode() const { return closeCode_; }

  bool handshakeConfirmed() const { return confirmed_; }
  std::string alpn() const { return alpn_; }
  Bytes peerTransportParams() const { return peerParams_; }
  uint64_t packetsSent() const { return packetsSent_; }
  uint64_t packetsReceived() const { return packetsReceived_; }
  uint64_t retransmits() const { return retransmits_; }
  uint64_t rttUs() const { return recovery_.latestRttUs(); }

 private:
  struct Level {
    bool hasRead = false;
    bool hasWrite = false;
    quicpkt::Cipher cipher = quicpkt::Cipher::Aes128Gcm;
    quicpkt::KeySet readKeys, writeKeys;
    uint64_t nextPn = 0;
    uint64_t largestAcked = 0;
    Bytes cryptoOut;
    size_t cryptoFramed = 0;
    Bytes cryptoIn;
    uint64_t cryptoRecvOff = 0;
    std::map<uint64_t, Bytes> cryptoChunks;
    std::vector<uint64_t> ackQueue;
    std::vector<Bytes> pendingFrames;
  };

  struct Stream {
    std::map<uint64_t, Bytes> chunks;
    Bytes contiguous;
    bool fin = false;
    bool reset = false;
    uint64_t sendOff = 0;
    bool finSent = false;
  };

  struct SentLog {
    Bytes frames;
    uint64_t size = 0;
    uint64_t timeSentUs = 0;
  };

  static QuicTlsDriver* fromSsl(SSL* ssl) {
    return static_cast<QuicTlsDriver*>(SSL_get_app_data(ssl));
  }

  bool installSecret(ssl_encryption_level_t level, const SSL_CIPHER* cipher,
                     const uint8_t* secret, size_t len, bool write,
                     std::string& error);
  static size_t spaceOf(ssl_encryption_level_t level);
  static ssl_encryption_level_t tlsLevelOf(size_t space);
  static uint64_t nowUs();

  bool driveTls(std::string& error);
  bool onDatagram(View dg, std::string& error);
  bool onPacket(quicpkt::PacketType type, View packet, size_t shortDcidLen,
                std::string& error);
  bool handleFrames(View payload, size_t space, bool& ackEliciting,
                    std::string& error);
  void feedCrypto(size_t space, uint64_t offset, View data);
  void onAck(const quicpkt::AckFrame& ack, size_t space);
  void queueCrypto(size_t space);
  bool emitPacket(size_t space, size_t minSize, Bytes& out, std::string& error);
  bool flushPending(std::string& error);
  void markConfirmed();
  void fail(const std::string& message, std::string& error);

  PacketTransport& io_;
  Role role_;
  SSL_CTX* ctx_ = nullptr;
  SSL* ssl_ = nullptr;
  bool ownsCtx_ = false;
  std::string host_, alpn_, error_;
  Bytes clientScid_, serverScid_, initialDcid_, peerParams_;
  Bytes localParams_;
  size_t shortDcidLen_ = 0;
  uint32_t maxDatagramSize_ = 1200;
  Level lv_[3];
  quicpkt::Recovery recovery_;
  std::map<size_t, std::map<uint64_t, SentLog>> sent_;
  std::vector<Bytes> streamOut_;
  std::map<uint64_t, Stream> streams_;
  std::vector<uint64_t> peerStreams_;
  size_t peerCursor_ = 0;
  uint64_t nextUni_ = 2, nextBidi_ = 0;
  uint64_t packetsSent_ = 0, packetsReceived_ = 0, retransmits_ = 0;
  uint64_t closeCode_ = 0;
  bool inHandshake_ = false;
  bool tlsDone_ = false;
  bool confirmed_ = false;
  bool closed_ = false;
  bool sendHandshakeDone_ = false;
};

}
}
