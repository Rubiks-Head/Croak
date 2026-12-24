
#include "vectors.h"
#include "hpack/hpack.h"
#include "qpack/qpack.h"
#include <cstring>

namespace croak {
namespace conformance {
namespace {
using namespace croak::h2::hpack;

const char* kHpackStatic[61][2] = {
    {":authority", ""}, {":method", "GET"}, {":method", "POST"},
    {":path", "/"}, {":path", "/index.html"}, {":scheme", "http"},
    {":scheme", "https"}, {":status", "200"}, {":status", "204"},
    {":status", "206"}, {":status", "304"}, {":status", "400"},
    {":status", "404"}, {":status", "500"}, {"accept-charset", ""},
    {"accept-encoding", "gzip, deflate"}, {"accept-language", ""},
    {"accept-ranges", ""}, {"accept", ""}, {"access-control-allow-origin", ""},
    {"age", ""}, {"allow", ""}, {"authorization", ""}, {"cache-control", ""},
    {"content-disposition", ""}, {"content-encoding", ""},
    {"content-language", ""}, {"content-length", ""}, {"content-location", ""},
    {"content-range", ""}, {"content-type", ""}, {"cookie", ""},
    {"date", ""}, {"etag", ""}, {"expect", ""}, {"expires", ""},
    {"from", ""}, {"host", ""}, {"if-match", ""}, {"if-modified-since", ""},
    {"if-none-match", ""}, {"if-range", ""}, {"if-unmodified-since", ""},
    {"last-modified", ""}, {"link", ""}, {"location", ""}, {"max-forwards", ""},
    {"proxy-authenticate", ""}, {"proxy-authorization", ""}, {"range", ""},
    {"referer", ""}, {"refresh", ""}, {"retry-after", ""}, {"server", ""},
    {"set-cookie", ""}, {"strict-transport-security", ""},
    {"transfer-encoding", ""}, {"user-agent", ""}, {"vary", ""},
    {"via", ""}, {"www-authenticate", ""},
};

const char* kQpackStatic[99][2] = {
    {":authority", ""}, {":path", "/"}, {"age", "0"},
    {"content-disposition", ""}, {"content-length", "0"}, {"cookie", ""},
    {"date", ""}, {"etag", ""}, {"if-modified-since", ""},
    {"if-none-match", ""}, {"last-modified", ""}, {"link", ""},
    {"location", ""}, {"referer", ""}, {"set-cookie", ""},
    {":method", "CONNECT"}, {":method", "DELETE"}, {":method", "GET"},
    {":method", "HEAD"}, {":method", "OPTIONS"}, {":method", "POST"},
    {":method", "PUT"}, {":scheme", "http"}, {":scheme", "https"},
    {":status", "103"}, {":status", "200"}, {":status", "304"},
    {":status", "404"}, {":status", "503"}, {"accept", "*/*"},
    {"accept", "application/dns-message"},
    {"accept-encoding", "gzip, deflate, br"}, {"accept-ranges", "bytes"},
    {"access-control-allow-headers", "cache-control"},
    {"access-control-allow-headers", "content-type"},
    {"access-control-allow-origin", "*"},
    {"cache-control", "max-age=0"}, {"cache-control", "max-age=2592000"},
    {"cache-control", "max-age=604800"}, {"cache-control", "no-cache"},
    {"cache-control", "no-store"},
    {"cache-control", "public, max-age=31536000"},
    {"content-encoding", "br"}, {"content-encoding", "gzip"},
    {"content-type", "application/dns-message"},
    {"content-type", "application/javascript"},
    {"content-type", "application/json"},
    {"content-type", "application/x-www-form-urlencoded"},
    {"content-type", "image/gif"}, {"content-type", "image/jpeg"},
    {"content-type", "image/png"}, {"content-type", "text/css"},
    {"content-type", "text/html; charset=utf-8"},
    {"content-type", "text/plain"},
    {"content-type", "text/plain;charset=utf-8"}, {"range", "bytes=0-"},
    {"strict-transport-security", "max-age=31536000"},
    {"strict-transport-security", "max-age=31536000; includesubdomains"},
    {"strict-transport-security",
     "max-age=31536000; includesubdomains; preload"},
    {"vary", "accept-encoding"}, {"vary", "origin"},
    {"x-content-type-options", "nosniff"},
    {"x-xss-protection", "1; mode=block"},
    {":status", "100"}, {":status", "204"}, {":status", "206"},
    {":status", "302"}, {":status", "400"}, {":status", "403"},
    {":status", "421"}, {":status", "425"}, {":status", "500"},
    {"accept-language", ""},
    {"access-control-allow-credentials", "FALSE"},
    {"access-control-allow-credentials", "TRUE"},
    {"access-control-allow-headers", "*"},
    {"access-control-allow-methods", "get"},
    {"access-control-allow-methods", "get, post, options"},
    {"access-control-allow-methods", "options"},
    {"access-control-expose-headers", "content-length"},
    {"access-control-request-headers", "content-type"},
    {"access-control-request-method", "get"},
    {"access-control-request-method", "post"}, {"alt-svc", "clear"},
    {"authorization", ""},
    {"content-security-policy",
     "script-src 'none'; object-src 'none'; base-uri 'none'"},
    {"early-data", "1"}, {"expect-ct", ""}, {"forwarded", ""},
    {"if-range", ""}, {"origin", ""}, {"purpose", "prefetch"},
    {"server", ""}, {"timing-allow-origin", "*"},
    {"upgrade-insecure-requests", "1"}, {"user-agent", ""},
    {"x-forwarded-for", ""}, {"x-frame-options", "deny"},
    {"x-frame-options", "sameorigin"},
};

bool decodeAll(Decoder& dec, const char* hexBlock, Headers& out) {
  out.clear();
  return dec.decode(View(hex(hexBlock)), out);
}

void rfc7541StaticAndB(Registry& reg) {
  auto& s = reg.suite("RFC 7541", "Appendices A/B", "hpack-static-table-and-huffman");
  VCHECK(reg, s, kStaticTableSize == 61, false);
  for (size_t i = 0; i < 61; ++i) {
    const auto& e = staticEntry(i + 1);
    VCHECK(reg, s, std::strcmp(e.name, kHpackStatic[i][0]) == 0 &&
                   std::strcmp(e.value, kHpackStatic[i][1]) == 0, false);
  }

  VCHECK(reg, s, toHex(huffmanEncode(viewOf("www.example.com"))) ==
                 "f1e3c2e5f23a6ba0ab90f4ff", false);
  VCHECK(reg, s, toHex(huffmanEncode(viewOf("no-cache"))) == "a8eb10649cbf", false);
  VCHECK(reg, s, toHex(huffmanEncode(viewOf("custom-key"))) == "25a849e95ba97d7f", false);
  VCHECK(reg, s, toHex(huffmanEncode(viewOf("custom-value"))) == "25a849e95bb8e8b4bf", false);

  VCHECK(reg, s, toHex(huffmanEncode(View(reinterpret_cast<const uint8_t*>("0"), 1))) == "07", false);
  VCHECK(reg, s, toHex(huffmanEncode(View(reinterpret_cast<const uint8_t*>("a"), 1))) == "1f", false);
  Bytes all;
  for (int i = 0; i <= 256; ++i) all.push_back(static_cast<uint8_t>(i));
  const Bytes allHuff = huffmanEncode(View(all));
  std::string decoded;
  VCHECK(reg, s, huffmanDecode(View(allHuff), decoded) && decoded.size() == all.size() &&
                 std::memcmp(decoded.data(), all.data(), all.size()) == 0, false);

  VCHECK(reg, s, !huffmanDecode(View(hex("3fffffff")), decoded), true);
  VCHECK(reg, s, !huffmanDecode(View(hex("00")), decoded), true);
  VCHECK(reg, s, !huffmanDecode(View(hex("ff")), decoded), true);
}

void rfc7541C(Registry& reg) {
  auto& s = reg.suite("RFC 7541", "Appendix C.1-C.6", "hpack-integer-and-header-block-vectors");
  Bytes i1, i2, i3;
  encodeInt(i1, 0x20, 5, 10);
  encodeInt(i2, 0x20, 5, 1337);
  encodeInt(i3, 0x00, 8, 42);
  VCHECK(reg, s, i1 == hex("2a") && i2 == hex("3f9a0a") && i3 == hex("2a"), false);
  uint64_t val = 0;
  View v(i2);
  VCHECK(reg, s, decodeInt(v, 5, val) && val == 1337 && v.empty(), false);
  const Bytes tooLong = {0x3f, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00};
  v = View(tooLong);
  VCHECK(reg, s, !decodeInt(v, 5, val), true);

  {
    Decoder d;
    Headers out;
    VCHECK(reg, s, decodeAll(d, "400a637573746f6d2d6b65790d637573746f6d2d686561646572", out) &&
                   out == Headers({{"custom-key", "custom-header"}}) && d.dynamicSize() == 55, false);
    VCHECK(reg, s, decodeAll(d, "040c2f73616d706c652f70617468", out) &&
                   out == Headers({{":path", "/sample/path"}}) && d.dynamicSize() == 55, false);
    VCHECK(reg, s, decodeAll(d, "100870617373776f726406736563726574", out) &&
                   out == Headers({{"password", "secret"}}) && d.dynamicSize() == 55, false);
    VCHECK(reg, s, decodeAll(d, "82", out) && out == Headers({{":method", "GET"}}), false);
    VCHECK(reg, s, decodeAll(d, "80", out) == false, true);
  }

  {
    Encoder enc(4096, false);
    Decoder dec(4096);
    Headers out;
    const Headers h1{{":method", "GET"}, {":scheme", "http"}, {":path", "/"},
                     {":authority", "www.example.com"}};
    const Headers h2{{":method", "GET"}, {":scheme", "http"}, {":path", "/"},
                     {":authority", "www.example.com"}, {"cache-control", "no-cache"}};
    const Headers h3{{":method", "GET"}, {":scheme", "https"}, {":path", "/index.html"},
                     {":authority", "www.example.com"}, {"custom-key", "custom-value"}};
    const Bytes b1 = enc.encode(h1);
    VCHECK(reg, s, toHex(b1) == "828684410f7777772e6578616d706c652e636f6d", false);
    VCHECK(reg, s, decodeAll(dec, "828684410f7777772e6578616d706c652e636f6d", out) && out == h1 &&
                   dec.dynamicSize() == 57, false);
    VCHECK(reg, s, toHex(enc.encode(h2)) == "828684be58086e6f2d6361636865", false);
    VCHECK(reg, s, decodeAll(dec, "828684be58086e6f2d6361636865", out) && out == h2 &&
                   dec.dynamicSize() == 110, false);
    VCHECK(reg, s, toHex(enc.encode(h3)) ==
                   "828785bf400a637573746f6d2d6b65790c637573746f6d2d76616c7565", false);
    VCHECK(reg, s, decodeAll(dec,
                   "828785bf400a637573746f6d2d6b65790c637573746f6d2d76616c7565",
                   out) && out == h3 && dec.dynamicSize() == 164, false);
  }

  {
    Encoder enc(4096, true);
    Decoder dec(4096);
    Headers out;
    const Bytes b1 = enc.encode({{":method", "GET"}, {":scheme", "http"},
                                 {":path", "/"}, {":authority", "www.example.com"}});
    VCHECK(reg, s, toHex(b1) == "828684418cf1e3c2e5f23a6ba0ab90f4ff", false);
    VCHECK(reg, s, decodeAll(dec, "828684418cf1e3c2e5f23a6ba0ab90f4ff", out) && out.size() == 4 &&
                   out[3] == Header(":authority", "www.example.com"), false);
    VCHECK(reg, s, toHex(enc.encode({{":method", "GET"}, {":scheme", "http"}, {":path", "/"},
                                     {":authority", "www.example.com"},
                                     {"cache-control", "no-cache"}})) ==
                   "828684be5886a8eb10649cbf", false);
    VCHECK(reg, s, decodeAll(dec, "828684be5886a8eb10649cbf", out) && out.size() == 5, false);
    VCHECK(reg, s, toHex(enc.encode({{":method", "GET"}, {":scheme", "https"},
                                     {":path", "/index.html"},
                                     {":authority", "www.example.com"},
                                     {"custom-key", "custom-value"}})) ==
                   "828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf", false);
    VCHECK(reg, s, decodeAll(dec, "828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf",
                             out) && out.size() == 5 &&
                   out[4] == Header("custom-key", "custom-value"), false);
  }

  {
    Encoder enc(256, false);
    Decoder dec(256);
    const Headers r1{{":status", "302"}, {"cache-control", "private"},
                     {"date", "Mon, 21 Oct 2013 20:13:21 GMT"},
                     {"location", "https://www.example.com"}};
    const Headers r2{{":status", "307"}, {"cache-control", "private"},
                     {"date", "Mon, 21 Oct 2013 20:13:21 GMT"},
                     {"location", "https://www.example.com"}};
    Headers out;
    VCHECK(reg, s, toHex(enc.encode(r1)) ==
        "4803333032580770726976617465611d4d6f6e2c203231204f63742032303133203230"
        "3a31333a323120474d546e1768747470733a2f2f7777772e6578616d706c652e636f6d", false);
    VCHECK(reg, s, decodeAll(dec,
        "4803333032580770726976617465611d4d6f6e2c203231204f63742032303133203230"
        "3a31333a323120474d546e1768747470733a2f2f7777772e6578616d706c652e636f6d",
        out) && out == r1 && dec.dynamicSize() == 222, false);
    VCHECK(reg, s, toHex(enc.encode(r2)) == "4803333037c1c0bf", false);
    VCHECK(reg, s, decodeAll(dec, "4803333037c1c0bf", out) && out == r2 &&
                   dec.dynamicSize() == 222, false);
    VCHECK(reg, s, decodeAll(dec,
        "88c1611d4d6f6e2c203231204f637420323031332032303a31333a323220474d54c05a"
        "04677a69707738666f6f3d4153444a4b48514b425a584f5157454f5049554158515745"
        "4f49553b206d61782d6167653d333630303b2076657273696f6e3d31",
        out) && out[0] == Header(":status", "200") &&
                   out[4] == Header("content-encoding", "gzip") && out.size() == 6, false);
  }

  {
    Encoder enc(256, true);
    Decoder dec(256);
    Headers out;
    VCHECK(reg, s, toHex(enc.encode({{":status", "302"}, {"cache-control", "private"},
                                     {"date", "Mon, 21 Oct 2013 20:13:21 GMT"},
                                     {"location", "https://www.example.com"}})) ==
        "488264025885aec3771a4b6196d07abe941054d444a8200595040b8166e082a62d1bff"
        "6e919d29ad171863c78f0b97c8e9ae82ae43d3", false);
    VCHECK(reg, s, decodeAll(dec,
        "488264025885aec3771a4b6196d07abe941054d444a8200595040b8166e082a62d1bff"
        "6e919d29ad171863c78f0b97c8e9ae82ae43d3", out) && out.size() == 4 &&
                   out[0] == Header(":status", "302") && dec.dynamicSize() == 222, false);
    VCHECK(reg, s, toHex(enc.encode({{":status", "307"}, {"cache-control", "private"},
                                     {"date", "Mon, 21 Oct 2013 20:13:21 GMT"},
                                     {"location", "https://www.example.com"}})) ==
                   "4883640effc1c0bf", false);
    VCHECK(reg, s, decodeAll(dec, "4883640effc1c0bf", out) && out.size() == 4 &&
                   out[0] == Header(":status", "307"), false);
    VCHECK(reg, s, decodeAll(dec,
        "488264025885aec3771a4b6196d07abe941054d444a8200595040b8166e082a62d1bff"
        "6e919d29ad171863c78f0b97c8e9ae82ae43d3", out), false);
    VCHECK(reg, s, decodeAll(dec, "4883640effc1c0bf", out), false);
    VCHECK(reg, s, decodeAll(dec,
        "88c16196d07abe941054d444a8200595040b8166e084a62d1bffc05a839bd9ab77ad"
        "94e7821dd7f2e6c7b335dfdfcd5b3960d5af27087f3672c1ab270fb5291f958731"
        "6065c003ed4ee5b1063d5007", out) && out.size() == 6 &&
                   out[0] == Header(":status", "200"), false);
  }

  {
    Decoder d(256);
    Headers out;
    VCHECK(reg, s, !decodeAll(d, "ff7f", out), true);
    VCHECK(reg, s, !decodeAll(d, "3f8d02", out), true);
  }
}

void rfc9204(Registry& reg) {
  using namespace croak::h3;
  using namespace qpack;
  auto& a = reg.suite("RFC 9204", "Appendix A", "qpack-static-table-99-entries");
  VCHECK(reg, a, staticTableSize() == 99, false);
  for (size_t i = 0; i < 99; ++i) {
    const H3Header e = qpack::staticEntry(i);
    VCHECK(reg, a, e.name == kQpackStatic[i][0] && e.value == kQpackStatic[i][1], false);
    const Bytes wire = encodeQpackHeaders(std::vector<H3Header>{e});
    VCHECK(reg, a, wire.size() == 2 && wire[0] == 0x00 &&
                   wire[1] == static_cast<uint8_t>(0x80 | i), false);
    std::vector<H3Header> got;
    VCHECK(reg, a, decodeQpackHeaders(View(wire), got) && got.size() == 1 &&
                   got[0].name == e.name && got[0].value == e.value, false);
  }
  auto& b = reg.suite("RFC 9204", "Appendix B.1-B.5", "qpack-encoded-section-vectors");
  auto same = [](const H3Header& h, const char* name, const char* value) {
    return h.name == name && h.value == value;
  };

  {
    qpack::Decoder dec(220);
    std::string err;
    std::vector<H3Header> out;
    bool blocked = false, ack = false;
    VCHECK(reg, b, dec.decodeFieldSection(
        View(hex("0000510b2f696e6465782e68746d6c")), out, blocked, ack, err) &&
                   out.size() == 1 && out[0].name == ":path" &&
                   out[0].value == "/index.html" && !blocked && !ack, false);
  }

  {
    qpack::Decoder dec(220);
    std::string err;
    const Bytes encoderStream = hex(
        "3fbd01 c00f7777772e6578616d706c652e636f6d c10c2f73616d706c652f70617468");
    VCHECK(reg, b, dec.feedEncoderStream(View(encoderStream), err) &&
                   dec.insertCount() == 2 && dec.table().size() == 106, false);
    std::vector<H3Header> out;
    bool blocked = false, ack = false;
    VCHECK(reg, b, dec.decodeFieldSection(View(hex("03811011")), out, blocked, ack, err) &&
                   out.size() == 2 &&
                   same(out[0], ":authority", "www.example.com") &&
                   same(out[1], ":path", "/sample/path") && ack, false);
    VCHECK(reg, b, toHex(sectionAcknowledgment(4)) == "84", false);
  }

  {
    qpack::Decoder dec(220);
    std::string err;
    VCHECK(reg, b, dec.feedEncoderStream(View(hex(
        "3fbd01 c00f7777772e6578616d706c652e636f6d c10c2f73616d706c652f70617468")), err), false);
    VCHECK(reg, b, dec.feedEncoderStream(View(hex(
        "4a637573746f6d2d6b65790c637573746f6d2d76616c7565")), err) &&
                   dec.insertCount() == 3 && dec.table().size() == 160, false);
    VCHECK(reg, b, toHex(insertCountIncrement(1)) == "01", false);
    VCHECK(reg, b, dec.feedEncoderStream(View(hex("02")), err) &&
                   dec.insertCount() == 4 && dec.table().size() == 217, false);
    std::vector<H3Header> out;
    bool blocked = false, ack = false;
    VCHECK(reg, b, dec.decodeFieldSection(View(hex("050080c181")), out, blocked, ack, err) &&
                   out.size() == 3 &&
                   same(out[0], ":authority", "www.example.com") &&
                   same(out[1], ":path", "/") &&
                   same(out[2], "custom-key", "custom-value"), false);
    VCHECK(reg, b, toHex(streamCancellation(8)) == "48", false);
    VCHECK(reg, b, dec.feedEncoderStream(View(hex(
        "810d637573746f6d2d76616c756532")), err) && dec.insertCount() == 5 &&
                   dec.table().size() == 215 && dec.table().dropCount() == 1, false);
  }

  {
    qpack::Decoder dec(220);
    std::string err;
    std::vector<H3Header> out;
    bool blocked = false, ack = false;
    VCHECK(reg, b, !dec.decodeFieldSection(View(hex("0000ff24")), out, blocked, ack, err), true);
    VCHECK(reg, b, !dec.feedEncoderStream(View(hex("3fdf01")), err), true);
    VCHECK(reg, b, !dec.decodeFieldSection(View(hex("00")), out, blocked, ack, err), true);
  }
}

}

void addCompression(Registry& reg) {
  rfc7541StaticAndB(reg);
  rfc7541C(reg);
  rfc9204(reg);
}

}
}
