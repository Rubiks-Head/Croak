#include "detail/harness.h"
#include <algorithm>
#include <exception>
#include <string>

namespace croakfuzz {

Bytes mutate(Bytes in, Rng& r, const std::vector<Bytes>& corpus) {
  if (in.size() > 4096) in.resize(4096);
  const int nmut = 1 + static_cast<int>(r.pick(6));
  static const uint8_t kExtreme[] = {0x00, 0x01, 0x3f, 0x40, 0x7f,
                                     0x80, 0xbf, 0xc0, 0xfe, 0xff};
  for (int m = 0; m < nmut; ++m) {
    const unsigned op = static_cast<unsigned>(r.pick(8));
    if (in.empty()) {
      const size_t n = 1 + r.pick(24);
      for (size_t i = 0; i < n; ++i) in.push_back(static_cast<uint8_t>(r.next()));
      continue;
    }
    const size_t at = r.pick(in.size());
    switch (op) {
      case 0:
        in[at] ^= static_cast<uint8_t>(1u << r.pick(8));
        break;
      case 1: {
        const size_t n = 1 + r.pick(4);
        for (size_t i = 0; i < n; ++i)
          in.insert(in.begin() + static_cast<ptrdiff_t>(
                                     at < in.size() ? at : in.size()),
                    static_cast<uint8_t>(r.next()));
        break;
      }
      case 2:
        if (r.next() & 1) in.resize(r.pick(in.size() + 1));
        else in.erase(in.begin() + static_cast<ptrdiff_t>(at));
        break;
      case 3:
        in[at] = kExtreme[r.pick(sizeof(kExtreme))];
        break;
      case 4: {
        Bytes tok;
        const unsigned kind = static_cast<unsigned>(r.pick(3));
        if (kind == 0) {
          tok.assign(1 + r.pick(6), 0xff);
          tok.push_back(0x00);
        } else if (kind == 1) {
          tok = {0xff, 0xff, 0xff, 0xff, 0x0f};
        } else {
          tok = literal("\r\n\r\n");
        }
        in.insert(in.begin() + static_cast<ptrdiff_t>(at), tok.begin(), tok.end());
        break;
      }
      case 5: {
        if (corpus.size() > 1) {
          const Bytes& other = corpus[r.pick(corpus.size())];
          const size_t start = other.empty() ? 0 : r.pick(other.size());
          const size_t len = std::min<size_t>(other.size() - start, 1 + r.pick(32));
          in.insert(in.begin() + static_cast<ptrdiff_t>(at),
                    other.begin() + static_cast<ptrdiff_t>(start),
                    other.begin() + static_cast<ptrdiff_t>(start + len));
        }
        break;
      }
      case 6: {
        const size_t len = std::min<size_t>(in.size() - at, 1 + r.pick(16));
        Bytes slice(in.begin() + static_cast<ptrdiff_t>(at),
                    in.begin() + static_cast<ptrdiff_t>(at + len));
        in.insert(in.begin() + static_cast<ptrdiff_t>(at), slice.begin(), slice.end());
        break;
      }
      default: {
        const size_t n = 1 + r.pick(16);
        for (size_t i = 0; i < n; ++i) in.push_back(static_cast<uint8_t>(r.next()));
        break;
      }
    }
    if (in.size() > 4096) in.resize(4096);
  }
  return in;
}

void executeTarget(Target t, const Bytes& data, Rng& r, Counter& cnt) {
  try {
    if (gSelfTestCrash) {
      volatile uint8_t* bad = nullptr;
      *bad = 1;
    }
    cnt.calls++;
    bool ok = false;
    switch (t) {
      case kHttp11: {
        croak::HttpResponse resp;
        croak::HttpResponseParser p;
        croak::HttpStatus st = p.feed(asView(data), resp);

        if (st == croak::HttpStatus::NeedMore) {
          size_t pos = 0;
          for (int step = 0; step < 6 && pos < data.size(); ++step) {
            const size_t take = std::min<size_t>(data.size() - pos, 1 + r.pick(8));
            st = p.feed(View(data.data() + pos, take), resp);
            pos += take;
            if (st != croak::HttpStatus::NeedMore) break;
          }
        }
        p.reset();
        croak::HttpResponse resp2;
        p.feed(asView(data), resp2);
        ok = st == croak::HttpStatus::Ok || st == croak::HttpStatus::Error;
        break;
      }
      case kHpackDecode: {
        using namespace croak::h2::hpack;
        const uint32_t allowed[] = {0, 32, 128, 4096, 65536};
        Decoder dec(allowed[r.pick(5)]);
        Headers out;
        ok = dec.decode(asView(data), out);
        std::string s;
        huffmanDecode(asView(data), s);
        View v = asView(data);
        uint64_t iv = 0;
        decodeInt(v, static_cast<unsigned>(1 + r.pick(8)), iv);
        if (ok && out.size() <= 128) {
          Encoder enc(allowed[r.pick(5)], (r.next() & 1) != 0);
          Bytes round = enc.encode(out);
          if (!round.empty()) ok = true;
        }
        break;
      }
      case kQpackFieldSection: {
        using namespace croak::h3::qpack;
        const uint64_t caps[] = {0, 128, 1024, 4096, 65536};
        Decoder dec(caps[r.pick(5)]);
        std::string err;
        if ((r.next() & 1) == 0) {
          Encoder enc(caps[r.pick(5)]);
          Bytes pre = enc.setCapacity(1024);
          Bytes ins1 = enc.insertStaticName(1, "/seed");
          Bytes ins2 = enc.insertLiteral("x-fuzz", "v");
          pre.insert(pre.end(), ins1.begin(), ins1.end());
          pre.insert(pre.end(), ins2.begin(), ins2.end());
          dec.feedEncoderStream(asView(pre), err);
        }
        std::vector<croak::H3Header> out;
        bool blocked = false, ackRequired = false;
        ok = dec.decodeFieldSection(asView(data), out, blocked, ackRequired, err);
        std::vector<croak::H3Header> simple;
        croak::decodeQpackHeaders(asView(data), simple);
        break;
      }
      case kQpackEncoderStream: {
        using namespace croak::h3::qpack;
        const uint64_t caps[] = {0, 128, 1024, 4096, 65536};
        Decoder dec(caps[r.pick(5)]);
        std::string err;
        ok = dec.feedEncoderStream(asView(data), err);
        Encoder enc(caps[r.pick(5)]);
        std::string err2;
        enc.applyInstruction(asView(data), err2);
        const size_t len = std::min<size_t>(data.size(), 64);
        const std::string sample(reinterpret_cast<const char*>(data.data()), len);
        const uint64_t idx = r.next() % (staticTableSize() + 4);
        enc.insertStaticName(idx, sample);
        enc.insertLiteral(sample, sample);
        enc.duplicate(idx);
        break;
      }
      case kQuicVarint: {
        uint64_t val = 0;
        size_t used = 0;
        for (size_t i = 0; i < data.size() && i < 8; ++i) {
          if (croak::readVarint(asView(data).sub(i), val, used)) ok = true;
        }
        Bytes b = croak::writeVarint(val);
        (void)b;
        croak::QuicStreamFrame sf;
        if (croak::decodeStreamFrame(asView(data), sf)) ok = true;
        croak::H3Frame h3t;
        croak::View h3p;
        size_t h3used = 0;
        if (croak::decodeH3Frame(asView(data), h3t, h3p, h3used)) ok = true;
        break;
      }
      case kQuicOpenPacket: {
        using namespace croak::quicpkt;
        Cipher c = (r.next() & 1) ? Cipher::Aes128Gcm : Cipher::ChaCha20Poly1305;
        KeySet ks = keySetFor(c);
        if ((r.next() & 15) == 0 && !ks.key.empty())
          ks.key[r.pick(ks.key.size())] ^= 0x01;
        const uint64_t largestAcked[] = {0, 1, 1000, uint64_t{1} << 40,
                                         (uint64_t{1} << 62) - 1};
        const size_t dcidLen[] = {0, 8, 20};
        PacketHeader hdr;
        Bytes payload;
        ok = openPacket(c, ks, asView(data), largestAcked[r.pick(5)], hdr, payload,
                        dcidLen[r.pick(3)]);
        if (!ok) {

          Cipher alt = c == Cipher::Aes128Gcm ? Cipher::ChaCha20Poly1305
                                              : Cipher::Aes128Gcm;
          ok = openPacket(c, ks, asView(data), 0, hdr, payload, 8);
          if (!ok)
            ok = openPacket(alt, keySetFor(alt), asView(data), 0, hdr, payload, 8);
        }
        uint64_t pn = 0;
        decodePacketNumber(r.next() & 0xffffffffu,
                           static_cast<uint8_t>(1 + r.pick(4)),
                           largestAcked[r.pick(5)], pn);
        break;
      }
      case kCgt1Frame: {
        croak::relay::GtFrame frame;
        ok = croak::relay::decodeGtFrame(asView(data), frame);
        if (ok) {
          croak::relay::decodeCredit(View(frame.payload.data(),
                                          frame.payload.size()));
          Bytes re;
          croak::relay::encodeGtFrame(frame.op, frame.id,
                                      croak::relay::strView(""), re);
        }
        croak::relay::decodeCredit(asView(data));
        break;
      }
      case kJsonParser: {
        croak::relay::Json val;
        std::string err;
        ok = croak::relay::jsonParse(asView(data), val, err);
        if (ok) {
          const std::string s = croak::relay::jsonStringify(val);
          croak::relay::Json val2;
          std::string err2;
          ok = croak::relay::jsonParse(croak::relay::strView(s.c_str()), val2, err2);
          (void)croak::relay::headersFromJson(&val2);
        }
        break;
      }
      default: break;
    }
    if (ok) cnt.accepted++;
    else cnt.rejected++;
  } catch (const std::exception&) {
    cnt.exceptions++;
  } catch (...) {
    cnt.exceptions++;
  }
}

}
