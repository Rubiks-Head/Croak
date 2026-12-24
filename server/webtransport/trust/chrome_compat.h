#pragma once

#include "quic_tls_driver.h"
#include "quic_packet.h"
#include "detail/h3/h3_server.h"
#include "detail/h3/quic_frames_wt.h"
#include "detail/frames/quic_frames.h"
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace croak {
namespace webtransport {
namespace trust {

inline bool gChromeCompat = false;
inline size_t gServerScidLen = 0;

inline bool readVarint(const uint8_t* p, size_t n, size_t& off, uint64_t& out) {
  if (off >= n) return false;
  const uint8_t lead = p[off];
  const size_t len = 1u << (lead >> 6);
  if (len > n - off) return false;
  uint64_t v = lead & 0x3fu;
  for (size_t i = 1; i < len; ++i) v = (v << 8) | p[off + i];
  off += len;
  out = v;
  return true;
}

inline void appendVarint(std::vector<uint8_t>& out, uint64_t v) {
  if (v < 64) {
    out.push_back(static_cast<uint8_t>(v));
  } else if (v < 16384) {
    out.push_back(static_cast<uint8_t>(0x40 | (v >> 8)));
    out.push_back(static_cast<uint8_t>(v));
  } else if (v < (uint64_t{1} << 30)) {
    out.push_back(static_cast<uint8_t>(0x80 | (v >> 24)));
    out.push_back(static_cast<uint8_t>(v >> 16));
    out.push_back(static_cast<uint8_t>(v >> 8));
    out.push_back(static_cast<uint8_t>(v));
  } else if (v < (uint64_t{1} << 62)) {
    out.push_back(static_cast<uint8_t>(0xc0 | ((v >> 56) & 0x3fu)));
    for (int shift = 48; shift >= 0; shift -= 8) {
      out.push_back(static_cast<uint8_t>(v >> shift));
    }
  }
}

inline bool isNumericParam(uint64_t id) {
  switch (id) {
    case 0x01: case 0x02: case 0x03: case 0x04:
    case 0x05: case 0x06: case 0x07: case 0x08:
    case 0x09: case 0x0a: case 0x0b: case 0x0e:
    case 0x20:
      return true;
    default:
      return false;
  }
}

inline bool sanitizeTransportParams(const uint8_t* params, size_t len,
                                    const croak::Bytes& serverScid,
                                    croak::Bytes& out) {
  out.clear();
  out.reserve(len + 16);
  size_t off = 0;
  while (off < len) {
    uint64_t id = 0;
    if (!readVarint(params, len, off, id)) return false;
    if (id == 0x17f7586d2cb570ull) {
      uint64_t vlen = 0;
      if (!readVarint(params, len, off, vlen) || vlen > len - off) return false;
      off += static_cast<size_t>(vlen);
      continue;
    }
    if (id == 0x00 || id == 0x0f) {
      uint64_t vlen = 0;
      if (!readVarint(params, len, off, vlen) || vlen > len - off) return false;
      appendVarint(out, id);
      if (id == 0x0f) {
        appendVarint(out, serverScid.size());
        out.insert(out.end(), serverScid.begin(), serverScid.end());
      } else {
        appendVarint(out, vlen);
        out.insert(out.end(), params + off, params + off + vlen);
      }
      off += static_cast<size_t>(vlen);
      continue;
    }
    if (isNumericParam(id)) {
      const size_t start = off;
      uint64_t value = 0;
      if (!readVarint(params, len, off, value)) return false;
      appendVarint(out, id == 0x02 ? 0x01 : id);
      appendVarint(out, off - start);
      out.insert(out.end(), params + start, params + off);
      continue;
    }
    return false;
  }
  appendVarint(out, 0x17f7586d2cb571ull);
  appendVarint(out, 0);
  return true;
}

inline bool injectWebTransportSetting(croak::View in, croak::Bytes& out) {
  if (in.size < 3 || in.data[0] != 0x00 || in.data[1] != 0x04) return false;
  size_t off = 2;
  uint64_t len = 0;
  if (!readVarint(in.data, in.size, off, len) ||
      len > in.size - off || off + len != in.size) return false;
  const uint64_t kWtDraft00 = 0x2b603742ull;
  croak::Bytes settings;
  settings.reserve(static_cast<size_t>(len) + 10);
  settings.insert(settings.end(), in.data + off, in.data + in.size);
  size_t pos = 0;
  while (pos < settings.size()) {
    uint64_t id = 0, val = 0, used = 0;
    if (!croak::readVarint(croak::View(settings).sub(pos), id, used)) break;
    pos += used;
    if (!croak::readVarint(croak::View(settings).sub(pos), val, used)) break;
    pos += used;
    if (id == kWtDraft00) return false;
  }
  appendVarint(settings, kWtDraft00);
  appendVarint(settings, 1);
  out.clear();
  out.push_back(0x00);
  out.push_back(0x04);
  appendVarint(out, settings.size());
  out.insert(out.end(), settings.begin(), settings.end());
  return true;
}

}
}
}

#ifdef CROAK_CHROME_COMPAT_BUILD
extern "C" bool __real__ZN5croak11quic_driver13QuicTlsDriver10initServerEP10ssl_ctx_stRKSt6vectorIhSaIhEES8_RNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE(
    croak::quic_driver::QuicTlsDriver* self, SSL_CTX* ctx,
    const croak::Bytes& scid, const croak::Bytes& transportParams,
    std::string& error);
extern "C" bool __wrap__ZN5croak11quic_driver13QuicTlsDriver10initServerEP10ssl_ctx_stRKSt6vectorIhSaIhEES8_RNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE(
    croak::quic_driver::QuicTlsDriver* self, SSL_CTX* ctx,
    const croak::Bytes& scid, const croak::Bytes& transportParams,
    std::string& error) {
  if (!croak::webtransport::trust::gChromeCompat) {
    return __real__ZN5croak11quic_driver13QuicTlsDriver10initServerEP10ssl_ctx_stRKSt6vectorIhSaIhEES8_RNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE(
        self, ctx, scid, transportParams, error);
  }
  croak::webtransport::trust::gServerScidLen = scid.size();
  croak::Bytes fixed;
  if (croak::webtransport::trust::sanitizeTransportParams(
          transportParams.data(), transportParams.size(), scid, fixed)) {
    return __real__ZN5croak11quic_driver13QuicTlsDriver10initServerEP10ssl_ctx_stRKSt6vectorIhSaIhEES8_RNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE(
        self, ctx, scid, fixed, error);
  }
  return __real__ZN5croak11quic_driver13QuicTlsDriver10initServerEP10ssl_ctx_stRKSt6vectorIhSaIhEES8_RNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE(
      self, ctx, scid, transportParams, error);
}

extern "C" bool __real__ZN5croak11quic_driver13QuicTlsDriver10sendStreamEyNS_4ViewEb(
    croak::quic_driver::QuicTlsDriver* self, uint64_t id,
    croak::View data, bool fin);
extern "C" bool __wrap__ZN5croak11quic_driver13QuicTlsDriver10sendStreamEyNS_4ViewEb(
    croak::quic_driver::QuicTlsDriver* self, uint64_t id,
    croak::View data, bool fin) {
  croak::Bytes patched;
  if (croak::webtransport::trust::gChromeCompat &&
      croak::webtransport::trust::injectWebTransportSetting(data, patched)) {
    data = croak::View(patched.data(), patched.size());
  }
  return __real__ZN5croak11quic_driver13QuicTlsDriver10sendStreamEyNS_4ViewEb(self, id, data, fin);
}

extern "C" bool __real__ZN5croak7quicpkt10openPacketENS0_6CipherERKNS0_6KeySetENS_4ViewEyRNS0_12PacketHeaderERSt6vectorIhSaIhEEy(
    croak::quicpkt::Cipher cipher, const croak::quicpkt::KeySet& keys,
    croak::View datagram, uint64_t largestAcked,
    croak::quicpkt::PacketHeader& hdr, croak::Bytes& payload,
    size_t shortDcidLen);
extern "C" bool __wrap__ZN5croak7quicpkt10openPacketENS0_6CipherERKNS0_6KeySetENS_4ViewEyRNS0_12PacketHeaderERSt6vectorIhSaIhEEy(
    croak::quicpkt::Cipher cipher, const croak::quicpkt::KeySet& keys,
    croak::View datagram, uint64_t largestAcked,
    croak::quicpkt::PacketHeader& hdr, croak::Bytes& payload,
    size_t shortDcidLen) {
  const size_t dcidLen = croak::webtransport::trust::gChromeCompat &&
                                 datagram.size && (datagram.data[0] & 0x80) == 0 &&
                                 croak::webtransport::trust::gServerScidLen
                             ? croak::webtransport::trust::gServerScidLen
                             : shortDcidLen;
  return __real__ZN5croak7quicpkt10openPacketENS0_6CipherERKNS0_6KeySetENS_4ViewEyRNS0_12PacketHeaderERSt6vectorIhSaIhEEy(
      cipher, keys, datagram, largestAcked, hdr, payload, dcidLen);
}

extern "C" bool __real__ZN5croak2h35qpack15readPrefixedIntENS_4ViewEjRyS3_(
    croak::View in, unsigned prefixBits, uint64_t& value, size_t& used);
extern "C" bool __wrap__ZN5croak2h35qpack15readPrefixedIntENS_4ViewEjRyS3_(
    croak::View in, unsigned prefixBits, uint64_t& value, size_t& used) {
  if (!croak::webtransport::trust::gChromeCompat || prefixBits < 1 || prefixBits > 8 ||
      in.size == 0) {
    return __real__ZN5croak2h35qpack15readPrefixedIntENS_4ViewEjRyS3_(
        in, prefixBits, value, used);
  }
  const uint64_t maxPrefix = (uint64_t{1} << prefixBits) - 1;
  const uint64_t first = in.data[0] & maxPrefix;
  if (first < maxPrefix) {
    value = first;
    used = 1;
    return true;
  }
  uint64_t tail = 0;
  size_t pos = 1;
  while (pos < in.size) {
    const uint8_t b = in.data[pos++];
    tail = tail * 128 + (b & 0x7fu);
    if (tail > ((uint64_t{1} << 62) - 1)) return false;
    if ((b & 0x80) == 0) {
      value = first + tail;
      used = pos;
      return true;
    }
  }
  return false;
}

extern "C" bool __real__ZN5croak2h35qpack13huffmanDecodeENS_4ViewERNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE(
    croak::View encoded, std::string& out);
extern "C" bool __wrap__ZN5croak2h35qpack13huffmanDecodeENS_4ViewERNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE(
    croak::View encoded, std::string& out) {
  if (__real__ZN5croak2h35qpack13huffmanDecodeENS_4ViewERNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE(
          encoded, out)) {
    return true;
  }
  if (!croak::webtransport::trust::gChromeCompat || out.empty()) return false;
  static const uint8_t kHuffBits[256] = {
      13,23,28,28,28,28,28,28,28,24,30,28,28,30,28,28,28,28,28,28,28,28,30,28,28,28,28,28,28,28,28,28,
      6,10,10,12,13,6,8,11,10,10,8,11,8,6,6,6,5,5,5,6,6,6,6,6,6,6,7,8,15,6,12,10,
      13,6,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,8,7,8,13,19,13,14,6,
      15,5,6,5,6,5,6,6,6,5,7,7,6,6,6,5,6,7,6,5,5,6,7,7,7,7,7,15,11,14,13,28,
      20,22,20,20,22,22,22,23,22,23,23,23,23,23,24,23,24,24,22,23,24,23,23,23,23,21,22,23,22,23,23,24,
      22,21,20,22,22,23,23,21,23,22,22,24,21,22,23,23,21,21,22,21,23,22,23,23,20,22,22,22,23,22,22,23,
      26,26,20,19,22,23,22,25,26,26,26,27,27,26,24,25,19,21,26,27,27,26,27,24,21,21,26,26,28,27,27,27,
      20,24,20,21,22,21,21,23,22,22,25,25,24,24,26,23,26,27,26,26,27,27,27,27,27,28,27,27,27,27,27,26};
  size_t bit = 0;
  for (char c : out) bit += kHuffBits[static_cast<uint8_t>(c)];
  const size_t total = encoded.size * 8;
  if (bit > total || total - bit > 7) return false;
  for (size_t i = bit; i < total; ++i) {
    if (((encoded.data[i >> 3] >> (7 - (i & 7))) & 1) != 1) return false;
  }
  return true;
}

extern "C" croak::Bytes __real__ZN5croak17encodeStreamFrameEyyNS_4ViewEb(
    uint64_t streamId, uint64_t offset, croak::View data, bool fin);
extern "C" croak::Bytes __wrap__ZN5croak17encodeStreamFrameEyyNS_4ViewEb(
    uint64_t streamId, uint64_t offset, croak::View data, bool fin) {
  if (!croak::webtransport::trust::gChromeCompat) {
    return __real__ZN5croak17encodeStreamFrameEyyNS_4ViewEb(streamId, offset, data, fin);
  }
  croak::Bytes out;
  out.push_back(static_cast<uint8_t>(0x08 | 0x02  |
                                     (offset ? 0x04  : 0) |
                                     (fin ? 0x01  : 0)));
  croak::webtransport::trust::appendVarint(out, streamId);
  if (offset) croak::webtransport::trust::appendVarint(out, offset);
  croak::webtransport::trust::appendVarint(out, data.size);
  out.insert(out.end(), data.data, data.data + data.size);
  return out;
}

extern "C" size_t __real__ZN5croak11quic_driver6detail10parseFrameENS_4ViewERNS1_11ParsedFrameE(
    croak::View in, croak::quic_driver::detail::ParsedFrame& out);
extern "C" size_t __wrap__ZN5croak11quic_driver6detail10parseFrameENS_4ViewERNS1_11ParsedFrameE(
    croak::View in, croak::quic_driver::detail::ParsedFrame& out) {

  if (croak::webtransport::trust::gChromeCompat && in.size && in.data[0] == 0x30) {
    out = croak::quic_driver::detail::ParsedFrame{};
    out.tag = 0x30;
    out.data = in.sub(1);
    out.raw = in;
    auto* sink = croak::webtransport::detail::activeDatagramSink();
    if (sink && *sink) (*sink)(out.data);
    return in.size;
  }
  if (croak::webtransport::trust::gChromeCompat && in.size &&
      (in.data[0] & 0xf8) == 0x08) {
    out = croak::quic_driver::detail::ParsedFrame{};
    const uint8_t tag = in.data[0];
    out.tag = tag;
    out.fin = (tag & 0x01) != 0;
    size_t pos = 1;
    if (!croak::webtransport::trust::readVarint(in.data, in.size, pos, out.streamId)) return 0;
    if (tag & 0x04) {
      if (!croak::webtransport::trust::readVarint(in.data, in.size, pos, out.offset)) return 0;
    }
    uint64_t len = in.size - pos;
    if (tag & 0x02) {
      if (!croak::webtransport::trust::readVarint(in.data, in.size, pos, len)) return 0;
    }
    if (len > in.size - pos) return 0;
    out.data = in.sub(pos, static_cast<size_t>(len));
    pos += static_cast<size_t>(len);
    out.raw = in.sub(0, pos);
    return pos;
  }
  return __real__ZN5croak11quic_driver6detail10parseFrameENS_4ViewERNS1_11ParsedFrameE(in, out);
}
#endif
