
#include "vectors.h"
#include "croak/http.h"
#include "h2/h2_client.h"
#include "h3/h3_client.h"
#include "detail/ws/ws.h"
#include "curl_parity.h"
#include <cstring>

namespace croak {
namespace conformance {
namespace {

bool viewEq(View v, const Bytes& b) {
  return v.size == b.size() &&
         (b.empty() || std::memcmp(v.data, b.data(), b.size()) == 0);
}

class MemTransport final : public croak::ByteTransport {
 public:
  Bytes in, out;
  size_t pos = 0;
  bool send(View data) override {
    out.insert(out.end(), data.data, data.data + data.size);
    return true;
  }
  int recv(uint8_t* dst, size_t max) override {
    if (pos >= in.size()) return 0;
    const size_t n = std::min(max, in.size() - pos);
    std::memcpy(dst, in.data() + pos, n);
    pos += n;
    return static_cast<int>(n);
  }
};

void rfc9114Frames(Registry& reg) {
  auto& s = reg.suite("RFC 9114", "Sections 6.2/7.1/7.2", "h3-frame-and-varint-vectors");

  VCHECK(reg, s, toHex(writeVarint(0)) == "00", false);
  VCHECK(reg, s, toHex(writeVarint(63)) == "3f", false);
  VCHECK(reg, s, toHex(writeVarint(64)) == "4040", false);
  VCHECK(reg, s, toHex(writeVarint(16383)) == "7fff", false);
  VCHECK(reg, s, toHex(writeVarint(16384)) == "80004000", false);
  VCHECK(reg, s, toHex(writeVarint(1073741824)) == "c000000040000000", false);
  VCHECK(reg, s, writeVarint((uint64_t{1} << 62)).empty(), true);

  const uint8_t payload[] = {1, 2, 3, 4, 5};
  const Bytes dataFrame = encodeH3Frame(H3Frame::Data, View(payload, 5));
  VCHECK(reg, s, dataFrame == hex("00050102030405"), false);
  const Bytes headersFrame = encodeH3Frame(H3Frame::Headers, View(payload, 5));
  VCHECK(reg, s, headersFrame == hex("01050102030405"), false);
  const Bytes settingsFrame = encodeH3Frame(H3Frame::Settings, View(hex("014010")));
  VCHECK(reg, s, settingsFrame == hex("0403014010"), false);
  const Bytes goAwayFrame = encodeH3Frame(H3Frame::GoAway, View(hex("00")));
  VCHECK(reg, s, goAwayFrame == hex("070100"), false);

  H3Frame type;
  View p;
  size_t used = 0;
  VCHECK(reg, s, decodeH3Frame(View(settingsFrame), type, p, used) &&
                 type == H3Frame::Settings && viewEq(p, hex("014010")) &&
                 used == settingsFrame.size(), false);
  VCHECK(reg, s, decodeH3Frame(View(goAwayFrame), type, p, used) &&
                 type == H3Frame::GoAway && viewEq(p, hex("00")), false);
  VCHECK(reg, s, decodeH3Frame(View(hex("0000")), type, p, used) &&
                 type == H3Frame::Data && p.empty() && used == 2, false);

  VCHECK(reg, s, h3::kStreamTypeControl == 0x00 &&
                 h3::kStreamTypeQpackEncoder == 0x02 &&
                 h3::kStreamTypeQpackDecoder == 0x03, false);
  VCHECK(reg, s, h3::H3_NO_ERROR == 0x100 && h3::H3_FRAME_ERROR == 0x106, false);

  VCHECK(reg, s, !decodeH3Frame(View(hex("40")), type, p, used), true);
  VCHECK(reg, s, !decodeH3Frame(View(hex("010561")), type, p, used), true);
  VCHECK(reg, s, !decodeH3Frame(View(), type, p, used), true);
  VCHECK(reg, s, dataFrame[0] == 0x00 && dataFrame[1] == 0x05, false);
}

void rfc7540Frames(Registry& reg) {
  using namespace h2;
  auto& s = reg.suite("RFC 7540/9113", "Sections 4.1/6.4/6.5/6.7",
                      "h2-frame-header-and-control-vectors");

  const Bytes settings = encodeFrame(0x04, 0x00, 0,
      View(hex("000100001000 000200000000 000300000064")));
  VCHECK(reg, s, settings == hex(
      "000012040000000000 000100001000 000200000000 000300000064"), false);
  const Bytes settingsAck = encodeFrame(0x04, 0x01, 0, View());
  VCHECK(reg, s, settingsAck == hex("000000040100000000"), false);
  const Bytes ping = encodeFrame(0x06, 0x00, 0, View(hex("0102030405060708")));
  VCHECK(reg, s, ping == hex("000008060000000000 0102030405060708"), false);
  const Bytes pingAck = encodeFrame(0x06, 0x01, 0, View(hex("0102030405060708")));
  VCHECK(reg, s, pingAck == hex("000008060100000000 0102030405060708"), false);
  const Bytes rst = encodeFrame(0x03, 0, 3, View(hex("00000008")));
  VCHECK(reg, s, rst == hex("000004030000000003 00000008"), false);
  const Bytes goAway = encodeFrame(0x07, 0, 0, View(hex("0000000500000000")));
  VCHECK(reg, s, goAway == hex("000008070000000000 0000000500000000"), false);
  const Bytes windowUpdate = encodeFrame(0x08, 0, 0, View(hex("00010000")));
  VCHECK(reg, s, windowUpdate == hex("000004080000000000 00010000"), false);
  const Bytes headers = encodeFrame(0x01, 0x05, 1, View(hex("82868441")));
  VCHECK(reg, s, headers == hex("00000401050000000182868441"), false);
  const Bytes continuation = encodeFrame(0x09, 0x04, 1, View(hex("0f010203")));
  VCHECK(reg, s, continuation == hex("0000040904000000010f010203"), false);

  Frame f;
  VCHECK(reg, s, decodeFrameHeader(View(settings), f) && f.length == 18 &&
                 f.type == 0x04 && f.flags == 0x00 && f.streamId == 0, false);
  VCHECK(reg, s, decodeFrameHeader(View(headers), f) && f.length == 4 &&
                 f.type == 0x01 && f.flags == 0x05 && f.streamId == 1, false);

  VCHECK(reg, s, decodeFrameHeader(View(hex("0000000401ffffffff")), f) &&
                 f.streamId == 0x7fffffff, false);
  VCHECK(reg, s, uint16_t(SettingId::HeaderTableSize) == 0x01 &&
                 uint16_t(SettingId::MaxFrameSize) == 0x05 &&
                 uint32_t(ErrorCode::Cancel) == 0x08 &&
                 uint32_t(ErrorCode::NoError) == 0x00, false);

  VCHECK(reg, s, !decodeFrameHeader(View(hex("00000004010000")), f), true);
}

void rfc6455Ws(Registry& reg) {
  auto& s = reg.suite("RFC 6455", "Sections 4.1/4.2/5.2/5.5/5.7",
                      "websocket-handshake-and-frame-vectors");

  VCHECK(reg, s, relay::wsAcceptKey("dGhlIHNhbXBsZSBub25jZQ==") ==
                 "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", false);
  VCHECK(reg, s, std::strcmp(relay::wsAcceptGuid(),
                             "258EAFA5-E914-47DA-95CA-C5AB0DC85B11") == 0, false);

  {
    MemTransport io;
    io.in = hex("810548656c6c6f");
    relay::WsFraming f(io, true);
    relay::WsMessage m;
    VCHECK(reg, s, f.readFrame(m) && m.opcode == 0x1 &&
                   std::string(m.payload.begin(), m.payload.end()) == "Hello", false);
    VCHECK(reg, s, !f.readFrame(m), false);
  }

  {
    MemTransport io;
    io.in = hex("818537fa213d7f9f4d5158");
    relay::WsFraming f(io, false);
    relay::WsMessage m;
    VCHECK(reg, s, f.readFrame(m) && m.opcode == 0x1 &&
                   std::string(m.payload.begin(), m.payload.end()) == "Hello", false);
  }

  {
    MemTransport io;
    io.in = hex("010348656c80026c6f");
    relay::WsFraming f(io, true);
    relay::WsMessage m;
    VCHECK(reg, s, f.readFrame(m) && m.opcode == 0x1 &&
                   std::string(m.payload.begin(), m.payload.end()) == "Hello", false);
  }

  {
    MemTransport io;
    io.in = hex("898537fa213d7f9f4d5158 888237fa213d3412");
    relay::WsFraming f(io, false);
    relay::WsMessage m;
    VCHECK(reg, s, f.readFrame(m) && m.opcode == 0x8 && io.out == hex("8a0548656c6c6f"), false);
    VCHECK(reg, s, f.closed(), false);
  }

  {
    Bytes big(126, 'x');
    Bytes frame = hex("817e007e");
    frame.insert(frame.end(), big.begin(), big.end());
    MemTransport io;
    io.in = frame;
    relay::WsFraming f(io, true);
    relay::WsMessage m;
    VCHECK(reg, s, f.readFrame(m) && m.opcode == 0x1 && m.payload == big, false);
  }
  {
    Bytes big(65536, 'y');
    Bytes frame = hex("817f0000000000010000");
    frame.insert(frame.end(), big.begin(), big.end());
    MemTransport io;
    io.in = frame;
    relay::WsFraming f(io, true);
    relay::WsMessage m;
    VCHECK(reg, s, f.readFrame(m) && m.opcode == 0x1 && m.payload == big, false);
  }

  {
    MemTransport io;
    relay::WsFraming f(io, false);
    VCHECK(reg, s, f.writeFrame(0x1, View(hex("48656c6c6f"))) &&
                   io.out == hex("810548656c6c6f"), false);
    Bytes p(126, 'z');
    io.out.clear();
    VCHECK(reg, s, f.writeFrame(0x2, View(p)) && io.out.size() == 130 &&
                   io.out[0] == 0x82 && io.out[1] == 0x7e &&
                   io.out[2] == 0x00 && io.out[3] == 0x7e, false);
  }

  {
    MemTransport io;
    io.in = hex("0900");
    relay::WsFraming f(io, false);
    relay::WsMessage m;
    VCHECK(reg, s, !f.readFrame(m), true);
  }
  {
    MemTransport io;
    io.in = hex("83026162");
    relay::WsFraming f(io, false);
    relay::WsMessage m;
    VCHECK(reg, s, !f.readFrame(m), true);
  }
}

void rfc6265Cookies(Registry& reg) {
  auto& s = reg.suite("RFC 6265", "Sections 5.1-5.4", "cookie-jar-vectors");
  using client::CookieJar;
  const double now = 2000000000;
  CookieJar jar;

  VCHECK(reg, s, jar.setFromSetCookie(
      "SID=31d4d96e407aad42; Path=/; Secure; HttpOnly", "example.com", "/", now) == 1, false);
  VCHECK(reg, s, jar.setFromSetCookie(
      "lang=en-US; Path=/; Domain=example.com", "www.example.com", "/docs/a", now) == 1, false);
  VCHECK(reg, s, jar.cookieHeader("https", "example.com", "/", true, now) ==
                 "SID=31d4d96e407aad42; lang=en-US", false);
  VCHECK(reg, s, jar.cookieHeader("http", "example.com", "/", true, now) ==
                 "lang=en-US", false);
  VCHECK(reg, s, jar.cookieHeader("https", "example.com", "/", false, now) ==
                 "lang=en-US", false);
  VCHECK(reg, s, jar.cookieHeader("https", "notexample.com", "/", true, now).empty(), true);

  VCHECK(reg, s, jar.setFromSetCookie("deep=1; Path=/docs", "example.com", "/docs/a", now) == 1, false);
  VCHECK(reg, s, jar.cookieHeader("https", "example.com", "/docs/page", true, now) ==
                 "deep=1; SID=31d4d96e407aad42; lang=en-US", false);
  VCHECK(reg, s, jar.cookieHeader("https", "example.com", "/other", true, now) ==
                 "SID=31d4d96e407aad42; lang=en-US", false);

  CookieJar exp;
  VCHECK(reg, s, exp.setFromSetCookie("short=4; Max-Age=10", "example.com", "/", now) == 1, false);
  VCHECK(reg, s, exp.setFromSetCookie("old=1; Expires=Wed, 21 Oct 2015 07:28:00 GMT",
                                      "example.com", "/", now) == 0, true);
  VCHECK(reg, s, exp.setFromSetCookie("dead=1; Max-Age=-1", "example.com", "/", now) == 0, true);
  VCHECK(reg, s, exp.cookieHeader("http", "example.com", "/", true, now) == "short=4", false);
  VCHECK(reg, s, exp.cookieHeader("http", "example.com", "/", true, now + 11).empty(), false);

  VCHECK(reg, s, exp.setFromSetCookie("bad=1; Domain=com", "www.example.com", "/", now) == 0, true);
  VCHECK(reg, s, exp.setFromSetCookie("bad=1; Domain=other.com", "www.example.com", "/", now) == 0, true);
  VCHECK(reg, s, exp.setFromSetCookie("ok=1; Domain=.example.com", "www.example.com", "/", now) == 1, false);
  VCHECK(reg, s, exp.cookieHeader("http", "sub.example.com", "/", true, now) ==
                 "ok=1", false);
}

void http11(Registry& reg) {
  auto& s = reg.suite("HTTP/1.1 (RFC 9112)", "§6.3/§7.2", "length-and-chunked-vectors");
  Bytes req = serializeRequest(HttpRequest{"GET", "https", "example.com", "/hello?a=1",
                                           {{"x-test", "1"}, {"host", "spoof"}}});
  const std::string r(req.begin(), req.end());
  VCHECK(reg, s, r.find("GET /hello?a=1 HTTP/1.1\r\n") == 0, false);
  VCHECK(reg, s, r.find("Host: example.com\r\n") != std::string::npos, false);
  VCHECK(reg, s, r.find("host: spoof") == std::string::npos, false);

  HttpResponseParser p;
  HttpResponse r1;
  const char* head = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-A: b\r\n\r\nhello";
  VCHECK(reg, s, p.feed(View(reinterpret_cast<const uint8_t*>(head), 16), r1) ==
                 HttpStatus::NeedMore, false);
  VCHECK(reg, s, p.feed(View(reinterpret_cast<const uint8_t*>(head) + 16,
                             std::strlen(head) - 16), r1) == HttpStatus::Ok, false);
  VCHECK(reg, s, r1.status == 200 && r1.statusText == "OK" &&
                 std::string(r1.body.begin(), r1.body.end()) == "hello", false);
  VCHECK(reg, s, r1.headers.size() == 2 && r1.headers[1].first == "X-A" &&
                 r1.headers[1].second == "b", false);

  HttpResponseParser cp;
  HttpResponse cr;
  const char* chunked =
      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
      "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
  VCHECK(reg, s, cp.feed(View(reinterpret_cast<const uint8_t*>(chunked), 3), cr) ==
                 HttpStatus::NeedMore, false);
  VCHECK(reg, s, cp.feed(View(reinterpret_cast<const uint8_t*>(chunked) + 3,
                              std::strlen(chunked) - 3), cr) == HttpStatus::Ok, false);
  VCHECK(reg, s, std::string(cr.body.begin(), cr.body.end()) == "hello world", false);

  HttpResponseParser ep;
  HttpResponse er;
  const char* ext = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                    "a;foo=bar\r\n0123456789\r\n0\r\n\r\n";
  VCHECK(reg, s, ep.feed(View(reinterpret_cast<const uint8_t*>(ext), std::strlen(ext)), er) ==
                 HttpStatus::Ok && std::string(er.body.begin(), er.body.end()) ==
                 "0123456789", false);

  HttpResponseParser np;
  HttpResponse nr;
  const char* noBody = "HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n";
  VCHECK(reg, s, np.feed(View(reinterpret_cast<const uint8_t*>(noBody), std::strlen(noBody)), nr) ==
                 HttpStatus::Ok && nr.body.empty(), false);

  HttpResponseParser bp;
  HttpResponse br;
  const char* badStatus = "NOT-HTTP/1.1 200 OK\r\n\r\n";
  VCHECK(reg, s, bp.feed(View(reinterpret_cast<const uint8_t*>(badStatus),
                              std::strlen(badStatus)), br) == HttpStatus::Error, true);
  HttpResponseParser hp;
  HttpResponse hr;
  const char* badHex = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5g\r\nhello\r\n";
  VCHECK(reg, s, hp.feed(View(reinterpret_cast<const uint8_t*>(badHex),
                              std::strlen(badHex)), hr) == HttpStatus::Error, true);
  HttpResponseParser mp;
  HttpResponse mr;
  const char* badCrlf = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nXYY\r\n0\r\n\r\n";
  VCHECK(reg, s, mp.feed(View(reinterpret_cast<const uint8_t*>(badCrlf),
                              std::strlen(badCrlf)), mr) == HttpStatus::Error, true);
}

}

void addFraming(Registry& reg) {
  rfc9114Frames(reg);
  rfc7540Frames(reg);
  rfc6455Ws(reg);
  rfc6265Cookies(reg);
  http11(reg);
}

}
}
