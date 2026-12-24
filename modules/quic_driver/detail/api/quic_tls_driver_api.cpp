#include "quic_tls_driver.h"
#include "croak/quic.h"
#include "detail/frames/quic_frames.h"

namespace croak {
namespace quic_driver {

bool QuicTlsDriver::pump(uint32_t timeoutMs, std::string& error) {
  const uint64_t deadline = nowUs() + static_cast<uint64_t>(timeoutMs) * 1000;
  while (!closed_) {
    Bytes dg;
    const uint64_t now = nowUs();
    const uint64_t remain = deadline > now ? (deadline - now) / 1000 : 0;
    if (io_.recvDatagram(dg, static_cast<uint32_t>(std::min<uint64_t>(remain, 20)))) {
      if (!onDatagram(View(dg), error)) return false;
      if (!flushPending(error)) return false;
    }
    if (closed_) break;
    if (recovery_.ptoExpired(nowUs())) {
      std::vector<quicpkt::LossEvent> probes;
      recovery_.onPtoTimeout(nowUs(), probes);
      bool probeSent = false;
      for (const auto& ev : probes) {
        const size_t s = static_cast<size_t>(ev.space);
        auto it = sent_[s].find(ev.pn);
        if (it != sent_[s].end() && !it->second.frames.empty()) {
          lv_[s].pendingFrames.push_back(it->second.frames);
          ++retransmits_;
          probeSent = true;
        }
      }
      if (!probeSent && !confirmed_ && lv_[2].hasWrite) {
        lv_[2].pendingFrames.push_back(Bytes{0x01});
        probeSent = true;
      }
      if (probeSent && !flushPending(error)) return false;
    }
    if (nowUs() >= deadline) break;
  }
  return true;
}

bool QuicTlsDriver::flush(std::string& error) { return flushPending(error); }

bool QuicTlsDriver::handshake(std::string& error) {
  inHandshake_ = true;
  const uint64_t deadline = nowUs() + 8000000;
  if (!driveTls(error) || !flushPending(error)) return false;
  while (!confirmed_ && !closed_ && nowUs() < deadline) {
    if (!pump(20, error)) return false;
  }
  if (!confirmed_) {
    fail("QUIC/TLS handshake timed out (" + error_ + ")", error);
    return false;
  }
  return true;
}

uint64_t QuicTlsDriver::openUnidirectional() { return nextUni_ += 4, nextUni_ - 4; }
uint64_t QuicTlsDriver::openBidirectional() { return nextBidi_ += 4, nextBidi_ - 4; }
uint64_t QuicTlsDriver::acceptPeerStream() {
  return peerCursor_ < peerStreams_.size() ? peerStreams_[peerCursor_++] : 0;
}

bool QuicTlsDriver::sendStream(uint64_t id, View data, bool fin) {
  Stream& st = streams_[id];
  Bytes frame = encodeStreamFrame(id, st.sendOff, data, fin);
  st.sendOff += data.size;
  if (fin) st.finSent = true;
  streamOut_.push_back(std::move(frame));
  return true;
}

int QuicTlsDriver::recvStream(uint64_t id, uint8_t* dst, size_t max) {
  auto it = streams_.find(id);
  if (it == streams_.end()) return -1;
  Stream& st = it->second;
  if (st.reset) return -2;
  if (st.contiguous.empty()) return st.fin ? 0 : -1;
  const size_t n = std::min(max, st.contiguous.size());
  std::memcpy(dst, st.contiguous.data(), n);
  st.contiguous.erase(st.contiguous.begin(), st.contiguous.begin() + n);
  return static_cast<int>(n);
}

void QuicTlsDriver::resetStream(uint64_t id, uint64_t errorCode) {
  Bytes frame{0x04};
  append(frame, writeVarint(id));
  append(frame, writeVarint(errorCode));
  append(frame, writeVarint(0));
  streamOut_.push_back(std::move(frame));
}

void QuicTlsDriver::closeConnection(uint64_t errorCode) {
  Bytes frame{0x1d};
  append(frame, writeVarint(errorCode));
  append(frame, writeVarint(0));
  streamOut_.push_back(std::move(frame));
  flushPending(error_);
}

}
}
