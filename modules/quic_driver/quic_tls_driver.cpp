#include "quic_tls_driver.h"
#include "detail/frames/quic_frames.h"
#include "croak/quic.h"
#include <openssl/err.h>
#include <algorithm>
#include <chrono>
#include <cstring>

namespace croak {
namespace quic_driver {
namespace {

constexpr size_t kMaxFrameBytes = 1024;
constexpr uint64_t kMinInitialDatagram = 1200;

const SSL_QUIC_METHOD kQuicMethod = {
    QuicTlsDriver::setReadSecret,
    QuicTlsDriver::setWriteSecret,
    QuicTlsDriver::addHandshakeData,
    QuicTlsDriver::flushFlight,
    QuicTlsDriver::sendAlert,
};

std::string sslError() {
  char buf[256] = {};
  ERR_error_string_n(ERR_get_error(), buf, sizeof(buf));
  return buf;
}

}

const SSL_QUIC_METHOD* QuicTlsDriver::quicMethod() { return &kQuicMethod; }

QuicTlsDriver::QuicTlsDriver(PacketTransport& io, Role role)
    : io_(io), role_(role), recovery_(kMinInitialDatagram) {
  nextUni_ = role == Role::Client ? 2 : 3;
  nextBidi_ = role == Role::Client ? 0 : 1;
}

QuicTlsDriver::~QuicTlsDriver() {
  if (ssl_) SSL_free(ssl_);
  if (ownsCtx_ && ctx_) SSL_CTX_free(ctx_);
}

size_t QuicTlsDriver::spaceOf(ssl_encryption_level_t level) {
  if (level == ssl_encryption_application) return 2;
  return level == ssl_encryption_handshake ? 1 : 0;
}

ssl_encryption_level_t QuicTlsDriver::tlsLevelOf(size_t space) {
  if (space == 0) return ssl_encryption_initial;
  if (space == 1) return ssl_encryption_handshake;
  return ssl_encryption_application;
}

uint64_t QuicTlsDriver::nowUs() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

void QuicTlsDriver::fail(const std::string& message, std::string& error) {
  error = message + (error_.empty() ? "" : ": " + error_);
  closed_ = true;
}

bool QuicTlsDriver::installSecret(ssl_encryption_level_t level,
                                  const SSL_CIPHER* cipher,
                                  const uint8_t* secret, size_t len,
                                  bool write, std::string& error) {
  const uint16_t suite = cipher
                             ? static_cast<uint16_t>(SSL_CIPHER_get_id(cipher) & 0xffff)
                             : static_cast<uint16_t>(0x1301);
  const quicpkt::Cipher c =
      suite == 0x1303 ? quicpkt::Cipher::ChaCha20Poly1305 : quicpkt::Cipher::Aes128Gcm;
  const size_t keyLen = c == quicpkt::Cipher::ChaCha20Poly1305 ? 32 : 16;
  Level& st = lv_[spaceOf(level)];
  quicpkt::KeySet& keys = write ? st.writeKeys : st.readKeys;
  if (!quicpkt::deriveKeySet(View(secret, len), keyLen, 12, keys)) {
    fail("QUIC key derivation failed", error);
    return false;
  }
  st.cipher = c;
  if (write) st.hasWrite = true; else st.hasRead = true;
  return true;
}

int QuicTlsDriver::setReadSecret(SSL* ssl, ssl_encryption_level_t level,
                                 const SSL_CIPHER* cipher,
                                 const uint8_t* secret, size_t len) {
  auto* self = fromSsl(ssl);
  std::string err;
  if (!self || !self->installSecret(level, cipher, secret, len, false, err)) {
    if (self) self->error_ = err;
    return 0;
  }
  return 1;
}

int QuicTlsDriver::setWriteSecret(SSL* ssl, ssl_encryption_level_t level,
                                  const SSL_CIPHER* cipher,
                                  const uint8_t* secret, size_t len) {
  auto* self = fromSsl(ssl);
  std::string err;
  if (!self || !self->installSecret(level, cipher, secret, len, true, err)) {
    if (self) self->error_ = err;
    return 0;
  }
  return 1;
}

int QuicTlsDriver::addHandshakeData(SSL* ssl, ssl_encryption_level_t level,
                                    const uint8_t* data, size_t len) {
  auto* self = fromSsl(ssl);
  if (!self) return 0;
  append(self->lv_[spaceOf(level)].cryptoOut, View(data, len));
  return 1;
}

int QuicTlsDriver::flushFlight(SSL*) { return 1; }

int QuicTlsDriver::sendAlert(SSL* ssl, ssl_encryption_level_t level, uint8_t alert) {
  auto* self = fromSsl(ssl);
  if (self) {
    self->error_ = "TLS fatal alert " + std::to_string(alert) + " at level " +
                   std::to_string(static_cast<int>(level));
    self->closed_ = true;
  }
  return 1;
}

bool QuicTlsDriver::driveTls(std::string& error) {
  for (int iter = 0; iter < 8 && ssl_; ++iter) {
    const size_t space = spaceOf(SSL_quic_read_level(ssl_));
    bool progressed = false;
    if (!lv_[space].cryptoIn.empty()) {
      Bytes chunk;
      chunk.swap(lv_[space].cryptoIn);
      lv_[space].cryptoRecvOff += chunk.size();
      const size_t maxFlight =
          SSL_quic_max_handshake_flight_len(ssl_, tlsLevelOf(space));
      if (chunk.size() > maxFlight) {
        fail("QUIC CRYPTO flight exceeds TLS limit", error);
        return false;
      }
      ERR_clear_error();
      if (SSL_provide_quic_data(ssl_, tlsLevelOf(space), chunk.data(), chunk.size()) != 1) {
        fail(sslError(), error);
        return false;
      }
      progressed = true;
      const bool inInit = SSL_in_init(ssl_) != 0;
      const int ret = inInit
                          ? SSL_do_handshake(ssl_)
                          : (SSL_process_quic_post_handshake(ssl_) == 1 ? 1 : -1);
      if (ret != 1 && (!inInit || SSL_get_error(ssl_, ret) != SSL_ERROR_WANT_READ)) {
        fail(sslError(), error);
        return false;
      }
      if (ret == 1) {
        tlsDone_ = true;
        const unsigned char* proto = nullptr;
        unsigned protoLen = 0;
        SSL_get0_alpn_selected(ssl_, &proto, &protoLen);
        alpn_.assign(reinterpret_cast<const char*>(proto), protoLen);
        const uint8_t* peer = nullptr;
        size_t peerLen = 0;
        SSL_get_peer_quic_transport_params(ssl_, &peer, &peerLen);
        peerParams_.assign(peer, peer + peerLen);
        if (role_ == Role::Server) { sendHandshakeDone_ = true; markConfirmed(); }
      }
    } else if (SSL_in_init(ssl_)) {
      ERR_clear_error();
      const int ret = SSL_do_handshake(ssl_);
      if (ret != 1 && SSL_get_error(ssl_, ret) != SSL_ERROR_WANT_READ) {
        fail(sslError(), error);
        return false;
      }
      break;
    } else {
      break;
    }
    if (!progressed) break;
  }
  return true;
}

void QuicTlsDriver::feedCrypto(size_t space, uint64_t offset, View data) {
  detail::mergeChunk(lv_[space].cryptoChunks, lv_[space].cryptoIn,
                     lv_[space].cryptoRecvOff, offset, data);
}

void QuicTlsDriver::markConfirmed() {
  if (confirmed_) return;
  confirmed_ = true;
  inHandshake_ = false;
  recovery_.setHandshakeConfirmed(true);
  recovery_.discardSpace(quicpkt::Space::Initial);
}

void QuicTlsDriver::onAck(const quicpkt::AckFrame& ack, size_t space) {
  std::vector<quicpkt::LossEvent> lost;
  recovery_.onAckReceived(ack, static_cast<quicpkt::Space>(space), nowUs(), lost,
                          confirmed_);
  auto& sent = sent_[space];
  for (const auto& ev : lost) {
    if (ev.space != static_cast<quicpkt::Space>(space)) continue;
    auto it = sent.find(ev.pn);
    if (it != sent.end() && !it->second.frames.empty()) {
      lv_[space].pendingFrames.push_back(it->second.frames);
      ++retransmits_;
    }
    sent.erase(ev.pn);
  }

  for (auto it = sent.begin(); it != sent.end();) {
    const uint64_t pn = it->first;
    const bool covered = detail::ackCovers(ack, pn);
    const bool lostByGap = pn < ack.largestAcked && ack.largestAcked - pn >= 2;
    if (covered || lostByGap) {
      if (lostByGap && !covered && !it->second.frames.empty()) {
        lv_[space].pendingFrames.push_back(it->second.frames);
        ++retransmits_;
      }
      it = sent.erase(it);
    } else {
      ++it;
    }
  }
  if (space == 2 && role_ == Role::Client && !confirmed_) markConfirmed();
}

bool QuicTlsDriver::handleFrames(View payload, size_t space, bool& ackEliciting,
                                 std::string& error) {
  (void)error;
  size_t pos = 0;
  while (pos < payload.size) {
    detail::ParsedFrame f;
    const size_t used = detail::parseFrame(payload.sub(pos), f);
    if (!used) break;
    pos += used;
    if (f.tag == 0x00) continue;
    if (f.tag == 0x02 || f.tag == 0x03) {
      onAck(f.ack, space);
      continue;
    }
    ackEliciting = true;
    if (f.tag == 0x06) {
      feedCrypto(space, f.offset, f.data);
    } else if ((f.tag & 0xf8) == static_cast<uint8_t>(QuicFrame::Stream)) {
      Stream& st = streams_[f.streamId];
      detail::mergeChunk(st.chunks, st.contiguous, 0, f.offset, f.data);
      if (f.fin) st.fin = true;

      const bool peerInitiated = ((f.streamId & 1) != 0) == (role_ == Role::Client);
      if (peerInitiated) peerStreams_.push_back(f.streamId);
    } else if (f.tag == 0x04 || f.tag == 0x05) {
      streams_[f.streamId].reset = true;
      peerStreams_.push_back(f.streamId);
    } else if (f.tag == 0x1e) {
      if (role_ == Role::Client) markConfirmed();
    } else if (f.tag == 0x1c || f.tag == 0x1d) {
      closed_ = true;
      closeCode_ = f.closeCode;
      break;
    }
  }
  return true;
}

bool QuicTlsDriver::onPacket(quicpkt::PacketType type, View packet,
                             size_t shortDcidLen, std::string& error) {
  const size_t space = type == quicpkt::PacketType::Initial ? 0
                     : type == quicpkt::PacketType::Handshake ? 1 : 2;
  Level& st = lv_[space];
  if (!st.hasRead) return true;
  quicpkt::PacketHeader hdr;
  Bytes payload;
  if (!quicpkt::openPacket(st.cipher, st.readKeys, packet, st.largestAcked,
                           hdr, payload, shortDcidLen)) {
    return true;
  }
  st.largestAcked = std::max(st.largestAcked, hdr.pn);
  ++packetsReceived_;
  bool ackEliciting = false;
  if (!handleFrames(View(payload), space, ackEliciting, error)) return false;
  if (ackEliciting) st.ackQueue.push_back(hdr.pn);
  return driveTls(error);
}

bool QuicTlsDriver::onDatagram(View dg, std::string& error) {
  std::vector<View> packets;
  if (!detail::splitDatagram(dg, packets)) return true;
  for (View pkt : packets) {
    const uint8_t first = pkt[0];
    quicpkt::PacketType type = (first & 0x80)
                                   ? static_cast<quicpkt::PacketType>((first >> 4) & 0x03)
                                   : quicpkt::PacketType::ShortHeader;
    if (type == quicpkt::PacketType::Retry) {
      fail("QUIC Retry not supported", error);
      return false;
    }
    if (type == quicpkt::PacketType::Initial) {
      Bytes dcid, scid;
      if (!detail::parseInitialCids(pkt, dcid, scid)) continue;
      if (!lv_[0].hasRead) {

        quicpkt::InitialKeys ik;
        if (!quicpkt::deriveInitialKeys(View(dcid), ik)) {
          fail("server initial key derivation failed", error);
          return false;
        }

        lv_[0].readKeys = ik.client;
        lv_[0].writeKeys = ik.server;
        lv_[0].cipher = quicpkt::Cipher::Aes128Gcm;
        lv_[0].hasRead = lv_[0].hasWrite = true;
        clientScid_ = scid;
        shortDcidLen_ = clientScid_.size();
      } else if (role_ == Role::Client) {

        serverScid_ = scid;
        shortDcidLen_ = serverScid_.size();
      }
    }
    if (!onPacket(type, pkt, shortDcidLen_, error)) return false;
  }
  return true;
}

void QuicTlsDriver::queueCrypto(size_t space) {
  Level& st = lv_[space];
  while (st.cryptoOut.size() > st.cryptoFramed) {
    const size_t avail = st.cryptoOut.size() - st.cryptoFramed;
    const size_t take = std::min(avail, kMaxFrameBytes - 16);
    Bytes frame{0x06};
    append(frame, writeVarint(st.cryptoFramed));
    append(frame, writeVarint(take));
    append(frame, View(st.cryptoOut).sub(st.cryptoFramed, take));
    st.pendingFrames.push_back(std::move(frame));
    st.cryptoFramed += take;
  }
}

bool QuicTlsDriver::emitPacket(size_t space, size_t minSize, Bytes& out,
                               std::string& error) {
  Level& st = lv_[space];
  if (!st.hasWrite) return false;
  Bytes payload, log;
  const Bytes ack = detail::buildAckFrame(st.ackQueue);
  append(payload, View(ack));
  size_t taken = 0;
  while (taken < st.pendingFrames.size() &&
         payload.size() + st.pendingFrames[taken].size() <= kMaxFrameBytes) {
    append(payload, View(st.pendingFrames[taken]));
    append(log, View(st.pendingFrames[taken]));
    ++taken;
  }
  if (space == 2) {
    while (!streamOut_.empty() &&
           payload.size() + streamOut_.front().size() <= kMaxFrameBytes) {
      append(payload, View(streamOut_.front()));
      append(log, View(streamOut_.front()));
      streamOut_.erase(streamOut_.begin());
    }
  }
  if (payload.empty()) return false;
  const bool ackEliciting = !log.empty();
  if (ackEliciting && !recovery_.canSend(payload.size() + 48)) return false;

  const quicpkt::PacketType type = space == 0 ? quicpkt::PacketType::Initial
                                   : space == 1 ? quicpkt::PacketType::Handshake
                                                : quicpkt::PacketType::ShortHeader;
  const Bytes& dcid = role_ == Role::Client
                          ? (space == 0 ? initialDcid_ : serverScid_)
                          : clientScid_;
  const Bytes& scid = role_ == Role::Client ? clientScid_ : serverScid_;
  const uint64_t pn = st.nextPn++;
  const uint8_t pnLen = quicpkt::pnLengthFor(pn, st.largestAcked);

  const size_t overhead = 1 + 4 + 1 + dcid.size() + 1 + scid.size() +
                          2 + pnLen + 16 + (space == 0 ? 1 : 0);
  if (minSize > overhead && payload.size() < minSize - overhead) {
    payload.resize(minSize - overhead, 0x00);
  }
  Bytes header;
  size_t pnOffset = 0;
  if (!quicpkt::buildHeader(type, View(dcid), View(scid), {}, pn, pnLen,
                            payload.size(), header, pnOffset) ||
      !quicpkt::sealPacket(st.cipher, st.writeKeys, header, pnOffset, pnLen, pn,
                           View(payload), out)) {
    fail("QUIC packet seal failed", error);
    return false;
  }
  if (out.size() > maxDatagramSize_) {
    fail("QUIC packet exceeds max_datagram_size", error);
    return false;
  }
  st.pendingFrames.erase(st.pendingFrames.begin(),
                         st.pendingFrames.begin() + taken);
  st.ackQueue.clear();
  const uint64_t now = nowUs();
  recovery_.onPacketSent(pn, now, out.size(), ackEliciting, ackEliciting,
                         static_cast<quicpkt::Space>(space), View(log));
  sent_[space][pn] = SentLog{std::move(log), out.size(), now};
  return true;
}

bool QuicTlsDriver::flushPending(std::string& error) {
  for (size_t s = 0; s < 3; ++s) queueCrypto(s);
  if (sendHandshakeDone_ && lv_[2].hasWrite &&
      SSL_quic_write_level(ssl_) == ssl_encryption_application) {
    lv_[2].pendingFrames.push_back(Bytes{0x1e});
    sendHandshakeDone_ = false;
  }
  Bytes pkt[3];
  size_t coalesced = 0;
  for (int s = 2; s >= 0; --s) {
    const size_t minSize = (s == 0 && coalesced < kMinInitialDatagram)
                               ? static_cast<size_t>(kMinInitialDatagram - coalesced)
                               : 0;
    if (emitPacket(static_cast<size_t>(s), minSize, pkt[s], error)) {
      coalesced += pkt[s].size();
    }
  }
  Bytes dg;
  for (int s = 0; s < 3; ++s) append(dg, View(pkt[s]));
  if (dg.empty() || closed_) return true;
  if (!io_.sendDatagram(View(dg))) {
    fail("UDP send failed", error);
    return false;
  }
  ++packetsSent_;
  return true;
}

}
}
