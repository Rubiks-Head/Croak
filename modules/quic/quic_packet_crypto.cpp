#include "quic_packet.h"
#include "croak/quic.h"
#include <openssl/aead.h>
#include <openssl/aes.h>
#include <openssl/chacha.h>
#include <openssl/evp.h>
#include <openssl/hkdf.h>
#include <cstring>

namespace croak {
namespace quicpkt {

const uint8_t kInitialSalt[20] = {
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
    0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
};

namespace {

constexpr size_t kTagLen = 16;
constexpr size_t kSampleLen = 16;

const EVP_AEAD* aeadOf(Cipher cipher) {
  return cipher == Cipher::Aes128Gcm ? EVP_aead_aes_128_gcm()
                                     : EVP_aead_chacha20_poly1305();
}

size_t keyLenOf(Cipher cipher) {
  return cipher == Cipher::Aes128Gcm ? 16 : 32;
}

uint32_t readBe32(const uint8_t* p) {
  return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
         (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

void writeBe32(Bytes& out, uint32_t v) {
  out.push_back(static_cast<uint8_t>(v >> 24));
  out.push_back(static_cast<uint8_t>(v >> 16));
  out.push_back(static_cast<uint8_t>(v >> 8));
  out.push_back(static_cast<uint8_t>(v));
}

void makeNonce(const KeySet& keys, uint64_t pn, uint8_t nonce[12]) {
  std::memset(nonce, 0, 12);
  if (keys.iv.size() == 12) std::memcpy(nonce, keys.iv.data(), 12);
  const uint8_t pnBytes[8] = {
      static_cast<uint8_t>(pn >> 56), static_cast<uint8_t>(pn >> 48),
      static_cast<uint8_t>(pn >> 40), static_cast<uint8_t>(pn >> 32),
      static_cast<uint8_t>(pn >> 24), static_cast<uint8_t>(pn >> 16),
      static_cast<uint8_t>(pn >> 8),  static_cast<uint8_t>(pn),
  };
  for (size_t i = 0; i < 8; ++i) nonce[4 + i] ^= pnBytes[i];
}

bool parseHeaderLayout(View in, size_t shortDcidLen, PacketHeader& hdr,
                       size_t& pnOffset, size_t& lengthOff, size_t& lengthBytes,
                       uint8_t& pnLen) {
  if (in.size < 2) return false;
  const uint8_t first = in[0];
  if ((first & 0x80) == 0) {
    if ((first & 0x40) == 0) return false;
    hdr.type = PacketType::ShortHeader;
    hdr.version = 0;
    pnLen = static_cast<uint8_t>((first & 0x03) + 1);

    if (shortDcidLen > 20 || in.size <= 1 + shortDcidLen) return false;
    hdr.dcid.assign(in.data + 1, in.data + 1 + shortDcidLen);
    pnOffset = 1 + shortDcidLen;
    lengthOff = 0;
    lengthBytes = 0;
    return true;
  }
  if ((first & 0x40) == 0) return false;
  hdr.type = static_cast<PacketType>((first >> 4) & 0x03);
  if (hdr.type == PacketType::Retry) return false;
  pnLen = static_cast<uint8_t>((first & 0x03) + 1);
  size_t pos = 1;
  if (in.size - pos < 4) return false;
  hdr.version = readBe32(in.data + pos);
  pos += 4;
  if (pos >= in.size) return false;
  const size_t dcidLen = in[pos++];
  if (dcidLen > 20 || in.size - pos < dcidLen + 1) return false;
  hdr.dcid.assign(in.data + pos, in.data + pos + dcidLen);
  pos += dcidLen;
  const size_t scidLen = in[pos++];
  if (scidLen > 20 || in.size - pos < scidLen) return false;
  hdr.scid.assign(in.data + pos, in.data + pos + scidLen);
  pos += scidLen;
  if (hdr.type == PacketType::Initial) {
    uint64_t tokenLen = 0;
    size_t used = 0;
    if (!readVarint(in.sub(pos), tokenLen, used)) return false;
    pos += used;
    if (tokenLen > in.size - pos) return false;
    hdr.token.assign(in.data + pos, in.data + pos + static_cast<size_t>(tokenLen));
    pos += static_cast<size_t>(tokenLen);
  }
  uint64_t len = 0;
  size_t used = 0;
  lengthOff = pos;
  if (!readVarint(in.sub(pos), len, used)) return false;
  pos += used;
  lengthBytes = used;
  hdr.length = len;
  if (pos >= in.size) return false;
  pnOffset = pos;
  return true;
}

}

bool hkdfExpandLabel(View secret, const char* label, View context, size_t outLen,
                     Bytes& out) {
  if (!label || outLen > 255 || secret.empty()) return false;
  const size_t labelLen = std::strlen(label);
  if (labelLen > 255 - 6 || context.size > 255) return false;
  Bytes info;
  info.push_back(static_cast<uint8_t>(outLen >> 8));
  info.push_back(static_cast<uint8_t>(outLen));
  info.push_back(static_cast<uint8_t>(labelLen + 6));
  append(info, "tls13 ");
  append(info, View(reinterpret_cast<const uint8_t*>(label), labelLen));
  info.push_back(static_cast<uint8_t>(context.size));
  append(info, context);
  out.assign(outLen, 0);

  return HKDF_expand(out.data(), outLen, EVP_sha256(), secret.data, secret.size,
                     info.data(), info.size()) == 1;
}

bool deriveKeySet(View secret, size_t keyLen, size_t ivLen, KeySet& out) {
  return hkdfExpandLabel(secret, "quic key", View(), keyLen, out.key) &&
         hkdfExpandLabel(secret, "quic iv", View(), ivLen, out.iv) &&
         hkdfExpandLabel(secret, "quic hp", View(), keyLen, out.hp);
}

bool deriveInitialKeys(View dcid, InitialKeys& out) {
  uint8_t prk[32];
  size_t prkLen = 0;

  if (HKDF_extract(prk, &prkLen, EVP_sha256(), dcid.data, dcid.size,
                   kInitialSalt, sizeof(kInitialSalt)) != 1) {
    return false;
  }
  out.initialSecret.assign(prk, prk + sizeof(prk));
  if (!hkdfExpandLabel(View(out.initialSecret), "client in", View(), 32,
                       out.clientSecret) ||
      !hkdfExpandLabel(View(out.initialSecret), "server in", View(), 32,
                       out.serverSecret)) {
    return false;
  }
  return deriveKeySet(View(out.clientSecret), 16, 12, out.client) &&
         deriveKeySet(View(out.serverSecret), 16, 12, out.server);
}

Bytes encodePacketNumber(uint64_t pn, uint8_t pnLen) {
  Bytes out;
  for (int i = pnLen - 1; i >= 0; --i) {
    out.push_back(static_cast<uint8_t>(pn >> (8 * i)));
  }
  return out;
}

uint8_t pnLengthFor(uint64_t pn, uint64_t largestAcked) {

  const uint64_t unacked = largestAcked == 0
                               ? pn + 1
                               : (pn > largestAcked ? pn - largestAcked : 1);
  if (unacked < (uint64_t{1} << 7)) return 1;
  if (unacked < (uint64_t{1} << 15)) return 2;
  if (unacked < (uint64_t{1} << 23)) return 3;
  return 4;
}

bool decodePacketNumber(uint64_t truncated, uint8_t pnLen, uint64_t largestAcked,
                        uint64_t& pn) {
  if (pnLen < 1 || pnLen > 4) return false;
  const uint64_t win = uint64_t{1} << (8 * pnLen);
  const uint64_t hwin = win / 2;
  const uint64_t mask = win - 1;
  const uint64_t expected = largestAcked + 1;
  uint64_t candidate = (expected & ~mask) | (truncated & mask);

  if (expected >= hwin && candidate <= expected - hwin &&
      candidate < (uint64_t{1} << 62) - win) {
    candidate += win;
  } else if (candidate > expected + hwin && candidate >= win) {
    candidate -= win;
  }
  pn = candidate;
  return true;
}

Bytes hpMask(Cipher cipher, View hpKey, View sample) {
  Bytes mask(5, 0);
  if (sample.size < kSampleLen) return mask;
  if (cipher == Cipher::Aes128Gcm) {
    if (hpKey.size != 16) return mask;
    AES_KEY aes;
    if (AES_set_encrypt_key(hpKey.data, 128, &aes) != 0) return mask;
    uint8_t block[16];
    AES_ecb_encrypt(sample.data, block, &aes, AES_ENCRYPT);
    std::memcpy(mask.data(), block, 5);
  } else {
    if (hpKey.size != 32) return mask;

    const uint32_t counter = uint32_t(sample[0]) | (uint32_t(sample[1]) << 8) |
                             (uint32_t(sample[2]) << 16) |
                             (uint32_t(sample[3]) << 24);
    uint8_t block[16] = {};
    CRYPTO_chacha_20(block, block, sizeof(block), hpKey.data, sample.data + 4,
                     counter);
    std::memcpy(mask.data(), block, 5);
  }
  return mask;
}

bool applyHeaderProtection(Cipher cipher, View hpKey, Bytes& packet,
                           size_t pnOffset, uint8_t pnLen, bool isLong) {
  if (packet.empty() || pnLen < 1 || pnLen > 4) return false;

  const size_t sampleOff = pnOffset + 4;
  if (sampleOff + kSampleLen > packet.size()) return false;
  const Bytes mask = hpMask(cipher, hpKey, View(packet.data() + sampleOff, kSampleLen));
  if (mask.size() != 5) return false;
  packet[0] ^= static_cast<uint8_t>(mask[0] & (isLong ? 0x0f : 0x1f));
  if (pnOffset + pnLen > packet.size()) return false;
  for (size_t i = 0; i < pnLen; ++i) {
    packet[pnOffset + i] ^= mask[1 + i];
  }
  return true;
}

bool buildHeader(PacketType type, View dcid, View scid, View token, uint64_t pn,
                 uint8_t pnLen, size_t payloadLen, Bytes& header, size_t& pnOffset) {
  if (pnLen < 1 || pnLen > 4 || dcid.size > 20 || scid.size > 20) return false;
  header.clear();
  if (type == PacketType::ShortHeader || type == PacketType::Retry) {
    if (type == PacketType::Retry) return false;
    header.push_back(static_cast<uint8_t>(0x40 | (pnLen - 1)));
    append(header, dcid);
  } else {
    const uint8_t code = static_cast<uint8_t>(type);
    header.push_back(static_cast<uint8_t>(0xc0 | (code << 4) | (pnLen - 1)));
    writeBe32(header, 0x00000001);
    header.push_back(static_cast<uint8_t>(dcid.size));
    append(header, dcid);
    header.push_back(static_cast<uint8_t>(scid.size));
    append(header, scid);
    if (type == PacketType::Initial) {
      append(header, writeVarint(token.size));
      append(header, token);
    }
    append(header, writeVarint(static_cast<uint64_t>(pnLen) + payloadLen + kTagLen));
  }
  pnOffset = header.size();
  const Bytes pnBytes = encodePacketNumber(pn, pnLen);
  append(header, View(pnBytes));
  return true;
}

bool sealPacket(Cipher cipher, const KeySet& keys, const Bytes& header,
                size_t pnOffset, uint8_t pnLen, uint64_t pn, View plaintext,
                Bytes& out) {
  if (keys.key.size() != keyLenOf(cipher) || keys.iv.size() != 12 ||
      keys.hp.size() != keyLenOf(cipher) || pnLen < 1 || pnLen > 4) {
    return false;
  }
  PacketHeader dummy;
  size_t parsedPnOff = 0, lenOff = 0, lenBytes = 0;
  uint8_t parsedPnLen = 0;
  const size_t shortDcidLen = (header[0] & 0x80) == 0 ? pnOffset - 1 : 0;
  if (!parseHeaderLayout(View(header), shortDcidLen, dummy, parsedPnOff,
                         lenOff, lenBytes, parsedPnLen) ||
      parsedPnOff + parsedPnLen != header.size() || parsedPnOff != pnOffset ||
      parsedPnLen != pnLen) {
    return false;
  }
  uint8_t nonce[12];
  makeNonce(keys, pn, nonce);
  EVP_AEAD_CTX ctx;
  EVP_AEAD_CTX_zero(&ctx);
  if (EVP_AEAD_CTX_init(&ctx, aeadOf(cipher), keys.key.data(), keys.key.size(),
                        EVP_AEAD_DEFAULT_TAG_LENGTH, nullptr) != 1) {
    return false;
  }
  out = header;
  const size_t start = out.size();
  out.resize(start + plaintext.size + kTagLen);
  size_t written = 0;
  const bool ok = EVP_AEAD_CTX_seal(
      &ctx, out.data() + start, &written, out.size() - start, nonce,
      sizeof(nonce), plaintext.data, plaintext.size, header.data(),
      header.size()) == 1;
  EVP_AEAD_CTX_cleanup(&ctx);
  if (!ok || written != plaintext.size + kTagLen) {
    out.clear();
    return false;
  }

  const bool isLong = (header[0] & 0x80) != 0;
  if (!applyHeaderProtection(cipher, View(keys.hp), out, pnOffset, pnLen, isLong)) {
    out.clear();
    return false;
  }
  return true;
}

bool openPacket(Cipher cipher, const KeySet& keys, View datagram,
                uint64_t largestAcked, PacketHeader& hdr, Bytes& payload,
                size_t shortDcidLen) {
  if (keys.key.size() != keyLenOf(cipher) || keys.iv.size() != 12 ||
      keys.hp.size() != keyLenOf(cipher)) {
    return false;
  }
  size_t pnOffset = 0, lenOff = 0, lenBytes = 0;
  uint8_t pnLen = 0;
  PacketHeader layout;
  if (!parseHeaderLayout(datagram, shortDcidLen, layout, pnOffset, lenOff,
                         lenBytes, pnLen)) {
    return false;
  }
  Bytes buf(datagram.data, datagram.data + datagram.size);
  const bool isLong = (buf[0] & 0x80) != 0;

  const size_t sampleOff = pnOffset + 4;
  if (sampleOff + kSampleLen > buf.size()) return false;
  const Bytes mask =
      hpMask(cipher, View(keys.hp), View(buf.data() + sampleOff, kSampleLen));
  if (mask.size() != 5) return false;
  buf[0] ^= static_cast<uint8_t>(mask[0] & (isLong ? 0x0f : 0x1f));
  pnLen = static_cast<uint8_t>((buf[0] & 0x03) + 1);
  if (pnOffset + pnLen > buf.size()) return false;
  for (uint8_t i = 0; i < pnLen; ++i) buf[pnOffset + i] ^= mask[1 + i];
  if (!parseHeaderLayout(View(buf), shortDcidLen, hdr, pnOffset, lenOff,
                         lenBytes, pnLen)) {
    return false;
  }
  hdr.headerLen = pnOffset + pnLen;
  hdr.pnLen = pnLen;
  hdr.pnOffset = pnOffset;
  if (isLong &&
      hdr.length != static_cast<uint64_t>(buf.size() - (lenOff + lenBytes))) {
    return false;
  }
  uint64_t trunc = 0;
  for (uint8_t i = 0; i < pnLen; ++i) {
    trunc = (trunc << 8) | buf[pnOffset + i];
  }
  if (!decodePacketNumber(trunc, pnLen, largestAcked, hdr.pn)) return false;

  uint8_t nonce[12];
  makeNonce(keys, hdr.pn, nonce);
  EVP_AEAD_CTX ctx;
  EVP_AEAD_CTX_zero(&ctx);
  if (EVP_AEAD_CTX_init(&ctx, aeadOf(cipher), keys.key.data(), keys.key.size(),
                        EVP_AEAD_DEFAULT_TAG_LENGTH, nullptr) != 1) {
    return false;
  }
  const size_t cipherLen = buf.size() - hdr.headerLen;
  payload.assign(cipherLen, 0);
  size_t written = 0;
  const bool ok = EVP_AEAD_CTX_open(
      &ctx, payload.data(), &written, payload.size(), nonce, sizeof(nonce),
      buf.data() + hdr.headerLen, cipherLen, buf.data(), hdr.headerLen) == 1;
  EVP_AEAD_CTX_cleanup(&ctx);
  if (!ok) {
    payload.clear();
    return false;
  }
  payload.resize(written);
  return true;
}

}
}
