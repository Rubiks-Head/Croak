#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include "curl_parity_ext.h"
#include "detail/base/util.h"
#include "tests/tls_fixture.h"
#include <brotli/encode.h>
#include <zstd.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#ifdef X509_NAME
#undef X509_NAME
#endif
#include <cstdio>
#include <cstdlib>
#include <cstring>

using namespace croak;
using namespace croak::client;
using namespace croak::client::ext;

static int g_checks = 0;
static void check(bool cond, const char* expr, int line) {
  if (!cond) {
    std::fprintf(stderr, "FAIL at line %d: %s\n", line, expr);
    std::exit(1);
  }
  ++g_checks;
}
#define CHECK(x) check((x), #x, __LINE__)

static void testCodecs() {
  std::string plain;
  for (int i = 0; i < 800; ++i)
    plain += "croak-brotli-zstd-http-content-encoding-roundtrip-0123456789/";
  const Bytes input(plain.begin(), plain.end());

  const size_t brCap = BrotliEncoderMaxCompressedSize(input.size());
  Bytes brEnc(brCap);
  size_t brLen = brCap;
  CHECK(BrotliEncoderCompress(BROTLI_DEFAULT_QUALITY, BROTLI_DEFAULT_WINDOW,
                              BROTLI_DEFAULT_MODE, input.size(), input.data(),
                              &brLen, brEnc.data()) == BROTLI_TRUE);
  brEnc.resize(brLen);
  Bytes out;
  std::string err;
  CHECK(decompressBrotli(brEnc, out, err) && out == input);
  uint8_t* cptr = nullptr;
  size_t clen = 0;
  CHECK(croak_ext_decompress_brotli(brEnc.data(), brEnc.size(), &cptr, &clen) == 0);
  CHECK(clen == input.size() && std::memcmp(cptr, input.data(), clen) == 0);
  croak_ext_free(cptr);
  CHECK(decompressExt("BR", brEnc, out, err) && out == input);
  Bytes bad(brEnc.begin(), brEnc.begin() + brEnc.size() / 2);
  CHECK(!decompressBrotli(bad, out, err) && !err.empty());

  Bytes zEnc(ZSTD_compressBound(input.size()));
  const size_t zLen = ZSTD_compress(zEnc.data(), zEnc.size(), input.data(), input.size(), 3);
  CHECK(!ZSTD_isError(zLen));
  zEnc.resize(zLen);
  CHECK(decompressZstd(zEnc, out, err) && out == input);
  CHECK(croak_ext_decompress_zstd(zEnc.data(), zEnc.size(), &cptr, &clen) == 0);
  CHECK(clen == input.size() && std::memcmp(cptr, input.data(), clen) == 0);
  croak_ext_free(cptr);
  CHECK(decompressExt("zstd", zEnc, out, err) && out == input);
  CHECK(!decompressExt("lzma", zEnc, out, err));
  std::printf("codecs: brotli+zstd real encoder round-trips OK\n");
}

class FakeSocks : public croak::ByteTransport {
 public:
  enum class Mode { NoAuth, UserPass, Refused, Socks4a };
  explicit FakeSocks(Mode m) : mode_(m) {}
  Bytes capturedAuth;
  Bytes capturedRequest;

  bool send(croak::View data) override {
    in_.insert(in_.end(), data.data, data.data + data.size);
    pump();
    return true;
  }
  int recv(uint8_t* dst, size_t max) override {
    if (out_.empty()) return 0;
    const size_t n = std::min(max, out_.size());
    std::memcpy(dst, out_.data(), n);
    out_.erase(out_.begin(), out_.begin() + static_cast<ptrdiff_t>(n));
    return static_cast<int>(n);
  }

 private:
  static void put16(Bytes& b, uint16_t v) {
    b.push_back(static_cast<uint8_t>(v >> 8));
    b.push_back(static_cast<uint8_t>(v));
  }
  void pump() {
    if (mode_ == Mode::Socks4a) {
      if (state_ == 0) {
        const size_t userEnd = findNul(in_, 8);
        if (userEnd == std::string::npos) return;
        const size_t end = findNul(in_, userEnd + 1);
        if (end == std::string::npos) return;
        capturedRequest.assign(in_.begin(), in_.begin() + static_cast<ptrdiff_t>(end + 1));
        in_.erase(in_.begin(), in_.begin() + static_cast<ptrdiff_t>(end + 1));
        out_ = {0x00, 0x5A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
        state_ = 3;
      }
      return;
    }
    if (state_ == 0 && in_.size() >= 2 && in_.size() >= static_cast<size_t>(2 + in_[1])) {
      if (in_[0] != 5) { state_ = 99; return; }
      const bool hasUserPass = std::find(in_.begin() + 2, in_.end(), 0x02) != in_.end();
      in_.erase(in_.begin(), in_.begin() + static_cast<ptrdiff_t>(2 + in_[1]));
      if (mode_ == Mode::UserPass && hasUserPass) {
        out_ = {5, 2};
        state_ = 1;
      } else {
        out_ = {5, 0};
        state_ = 2;
      }
    }
    if (state_ == 1 && in_.size() >= 3) {
      const size_t need = 3 + in_[1] + in_[2 + in_[1]];
      if (in_.size() < need) return;
      capturedAuth.assign(in_.begin(), in_.begin() + static_cast<ptrdiff_t>(need));
      in_.erase(in_.begin(), in_.begin() + static_cast<ptrdiff_t>(need));
      out_ = {1, 0};
      state_ = 2;
    }
    if (state_ == 2 && in_.size() >= 4) {
      size_t addrLen = 0;
      if (in_[3] == 1) addrLen = 4;
      else if (in_[3] == 4) addrLen = 16;
      else if (in_[3] == 3) addrLen = 1 + in_[4];
      if (in_.size() < 4 + addrLen + 2) return;
      capturedRequest.assign(in_.begin(), in_.begin() + static_cast<ptrdiff_t>(4 + addrLen + 2));
      in_.clear();
      if (mode_ == Mode::Refused) {
        out_ = {5, 5, 0, 1, 0, 0, 0, 0, 0, 0};
      } else if (capturedRequest[3] == 4) {
        out_ = {5, 0, 0, 4};
        out_.insert(out_.end(), 16, 0);
        put16(out_, 0);
      } else {
        out_ = {5, 0, 0, 1, 0, 0, 0, 0};
        put16(out_, 0);
      }
      state_ = 3;
    }
  }
  static size_t findNul(const Bytes& b, size_t from) {
    for (size_t i = from; i < b.size(); ++i)
      if (b[i] == 0) return i;
    return std::string::npos;
  }
  Bytes in_, out_;
  int state_ = 0;
  Mode mode_;
};

static void testSocks() {
  {
    FakeSocks s(FakeSocks::Mode::NoAuth);
    std::string err;
    CHECK(socksConnect(s, SocksVersion::V5, "example.com", 443, {}, &err));
    const Bytes want = {5, 1, 0, 3, 11, 'e','x','a','m','p','l','e','.','c','o','m', 1, 0xBB};
    CHECK(s.capturedRequest == want);
  }
  {
    FakeSocks s(FakeSocks::Mode::UserPass);
    std::string err;
    CHECK(socksConnect(s, SocksVersion::V5, "2001:db8::1", 8080, {"alice", "s3cr3t"}, &err));
    CHECK(s.capturedAuth.size() == 14 && s.capturedAuth[0] == 1 &&
          s.capturedAuth[1] == 5 && std::memcmp(s.capturedAuth.data() + 2, "alice", 5) == 0 &&
          std::memcmp(s.capturedAuth.data() + 8, "s3cr3t", 6) == 0);
    CHECK(s.capturedRequest[3] == 4 && s.capturedRequest.size() == 4 + 16 + 2);
    CHECK(s.capturedRequest[20] == 0x1F && s.capturedRequest[21] == 0x90);
  }
  {
    FakeSocks s(FakeSocks::Mode::NoAuth);
    std::string err;
    CHECK(socksConnect(s, SocksVersion::V5, "93.184.216.34", 80, {}, &err));
    CHECK(s.capturedRequest[3] == 1 && s.capturedRequest.size() == 10);
  }
  {
    FakeSocks s(FakeSocks::Mode::Refused);
    std::string err;
    CHECK(!socksConnect(s, SocksVersion::V5, "example.com", 443, {}, &err));
    CHECK(err.find("Connection refused") != std::string::npos);
  }
  {
    FakeSocks s(FakeSocks::Mode::Socks4a);
    std::string err;
    CHECK(socksConnect(s, SocksVersion::V4, "example.net", 443, {"user"}, &err));
    CHECK(s.capturedRequest[0] == 4 && s.capturedRequest[1] == 1);
    CHECK(s.capturedRequest[7] == 1);
    CHECK(std::string(s.capturedRequest.begin() + 8, s.capturedRequest.begin() + 13) ==
          std::string("user\0", 5));
    CHECK(std::string(s.capturedRequest.begin() + 13, s.capturedRequest.end()) ==
          std::string("example.net\0", 12));
  }
  std::printf("socks: SOCKS5 no-auth/user-pass/IPv4/IPv6/reject + SOCKS4a OK\n");
}

using test_fixture::TlsTestServer;
using test_fixture::exchange;

static void testTls() {
  TlsTestServer srv;
  CHECK(srv.start());
  CHECK(!srv.pin.empty() && srv.pin.size() == 44);
  SessionCache cache(3600, 16);
  const std::string req = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
  std::string resp;

  TlsExtOptions opts;
  opts.host = "localhost";
  opts.port = srv.port;
  opts.verify = true;
  opts.caPem = srv.certPem;
  opts.spkiPins = {srv.pin};
  opts.alpn = "http/1.1";
  opts.sessionCache = &cache;

  {
    TcpTransport tcp;
    std::string err;
    CHECK(tcp.connect("127.0.0.1", srv.port, err));
    TlsExtResult res;
    auto s = TlsExtClient().connectSession(tcp, opts, res);
    CHECK(s && res.error.empty() && !res.resumed);
    CHECK(res.pin == srv.pin && res.alpn == "http/1.1");
    CHECK(exchange(*s, req, resp));
    CHECK(cache.size() == 1);
  }
  {
    TcpTransport tcp;
    std::string err;
    CHECK(tcp.connect("127.0.0.1", srv.port, err));
    TlsExtResult res;
    auto s = TlsExtClient().connectSession(tcp, opts, res);
    CHECK(s && res.error.empty() && res.resumed);
    CHECK(res.pin == srv.pin && exchange(*s, req, resp));
  }
  {
    TcpTransport tcp;
    std::string err;
    CHECK(tcp.connect("127.0.0.1", srv.port, err));
    TlsExtOptions badPin = opts;
    badPin.spkiPins = {"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="};
    TlsExtResult res;
    CHECK(!TlsExtClient().connect(tcp, badPin, res));
    CHECK(res.error.find("pin mismatch") != std::string::npos);
  }
  {
    TcpTransport tcp;
    std::string err;
    CHECK(tcp.connect("127.0.0.1", srv.port, err));
    TlsExtOptions badCa = opts;

    EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    EVP_PKEY* otherKey = nullptr;
    EVP_PKEY_keygen_init(pctx);
    EVP_PKEY_CTX_set_rsa_keygen_bits(pctx, 2048);
    EVP_PKEY_keygen(pctx, &otherKey);
    EVP_PKEY_CTX_free(pctx);
    X509* other = X509_new();
    X509_set_version(other, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(other), 2);
    X509_gmtime_adj(X509_get_notBefore(other), -60);
    X509_gmtime_adj(X509_get_notAfter(other), 3600);
    X509_set_pubkey(other, otherKey);
    X509_NAME* n = X509_get_subject_name(other);
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>("other"), -1, -1, 0);
    X509_set_issuer_name(other, n);
    X509_sign(other, otherKey, EVP_sha256());
    BIO* bio = BIO_new(BIO_s_mem());
    PEM_write_bio_X509(bio, other);
    char* pem = nullptr;
    const long len = BIO_get_mem_data(bio, &pem);
    badCa.caPem.assign(pem, static_cast<size_t>(len));
    badCa.spkiPins.clear();
    BIO_free(bio);
    X509_free(other);
    EVP_PKEY_free(otherKey);
    TlsExtResult res;
    CHECK(!TlsExtClient().connect(tcp, badCa, res) && !res.error.empty());
  }
  {
    SessionEntry e, seeded;
    seeded.session = {1, 2, 3};
    seeded.pin = srv.pin;
    seeded.expiresAt = static_cast<uint64_t>(SessionCache::nowEpoch()) + 3600;
    cache.put(SessionCache::key("LOCALHOST", srv.port), seeded);
    CHECK(cache.get(SessionCache::key("LOCALHOST", srv.port), e));
    CHECK(!e.session.empty() && e.pin == srv.pin && e.expiresAt > 0);
    SessionCache shortCache(0, 2);
    SessionEntry stale;
    stale.expiresAt = 100;
    shortCache.put("a:1", stale, 50);
    CHECK(!shortCache.get("a:1", e, 200));
  }
  std::printf("tls: TLS1.3 resumption + SPKI pin accept/reject + CA override + TTL OK\n");
}

static std::string sha256HexForTest(const std::string& s) {
  uint8_t md[EVP_MAX_MD_SIZE];
  unsigned n = 0;
  EVP_Digest(s.data(), s.size(), md, &n, EVP_sha256(), nullptr);
  static const char* kHex = "0123456789abcdef";
  std::string out;
  for (unsigned i = 0; i < n; ++i) { out.push_back(kHex[md[i] >> 4]); out.push_back(kHex[md[i] & 15]); }
  return out;
}
static uint32_t getLe32(const Bytes& b, size_t o) {
  return static_cast<uint32_t>(b[o]) | (static_cast<uint32_t>(b[o + 1]) << 8) |
         (static_cast<uint32_t>(b[o + 2]) << 16) | (static_cast<uint32_t>(b[o + 3]) << 24);
}
static void putLe16(Bytes& b, uint16_t v) { b.push_back(static_cast<uint8_t>(v)); b.push_back(static_cast<uint8_t>(v >> 8)); }
static void putLe32(Bytes& b, uint32_t v) { for (int i = 0; i < 4; ++i) b.push_back(static_cast<uint8_t>(v >> (8 * i))); }
static bool secBufStr(const Bytes& b, size_t o, std::string& out) {
  if (o + 8 > b.size()) return false;
  const size_t len = b[o] | (static_cast<size_t>(b[o + 1]) << 8);
  const size_t pos = getLe32(b, o + 4);
  if (pos + len > b.size()) return false;
  out.assign(b.begin() + static_cast<ptrdiff_t>(pos), b.begin() + static_cast<ptrdiff_t>(pos + len));
  return true;
}
static Bytes utf16ForTest(const std::string& s) {
  Bytes b;
  for (char c : s) putLe16(b, static_cast<uint8_t>(c));
  return b;
}
static std::string fromUtf16ForTest(const std::string& s) {
  std::string out;
  for (size_t i = 0; i + 1 < s.size(); i += 2)
    out.push_back(static_cast<char>(static_cast<uint8_t>(s[i])));
  return out;
}

static void testHttpExt() {
  RetryPolicy policy;
  policy.maxAttempts = 4;
  policy.baseBackoffMs = 50;
  policy.maxBackoffMs = 500;
  std::vector<uint32_t> delays;
  policy.onBackoff = [&](uint32_t ms) { delays.push_back(ms); };
  size_t calls = 0;
  ClientResponse final = performWithRetries([&](size_t attempt) {
    ++calls;
    ClientResponse r;
    if (attempt == 1) { r.status = 503; r.headers = {{"Retry-After", "2"}}; }
    else if (attempt == 2) r.status = 429;
    else if (attempt == 3) r.status = 502;
    else { r.status = 200; r.body = {'O','K'}; }
    return r;
  }, policy);
  CHECK(calls == 4 && final.status == 200 && final.text() == "OK");
  CHECK(delays.size() == 3 && delays[0] == 2000 && delays[1] == 100 && delays[2] == 200);
  uint32_t delay = 0;
  CHECK(!shouldRetry(404, {}, 1, policy, delay));
  CHECK(parseRetryAfter("Wed, 21 Oct 2015 07:28:10 GMT", delay, 1445412480.0) && delay == 10000);

  std::vector<AltSvcEntry> alt;
  CHECK(parseAltSvc("h3=\":443\"; ma=2592000, h2=\"alt.example.net:8443\"; persist=1; ma=3600, bad", alt));
  CHECK(alt.size() == 2 && alt[0].protocol == "h3" && alt[0].port == 443 && alt[0].maxAge == 2592000);
  CHECK(alt[1].host == "alt.example.net" && alt[1].port == 8443 && alt[1].persist);
  const AltSvcEntry* chosen = selectAltSvc(alt, {"h3", "h2"});
  CHECK(chosen && chosen->protocol == "h3");
  CHECK(altSvcAuthority(*chosen, "example.com", 443) == "example.com:443");
  CHECK(altSvcAuthority(alt[1], "example.com", 443) == "alt.example.net:8443");

  const std::string challenge =
      "Digest realm=\"testrealm@host.com\", nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", "
      "qop=\"auth\", algorithm=SHA-256, opaque=\"5ccc069c403ebaf9f0171e9517f40e41\"";
  const std::string hdr = digestSha256Auth("Mufasa", "Circle Of Life", challenge,
                                           "GET", "/dir/index.html", {}, "0a4f113b");
  CHECK(hdr.find("algorithm=SHA-256") != std::string::npos);
  CHECK(hdr.find("qop=auth") != std::string::npos);
  CHECK(hdr.find("nc=00000001") != std::string::npos);
  CHECK(hdr.find("opaque=\"5ccc069c403ebaf9f0171e9517f40e41\"") != std::string::npos);
  const size_t rp = hdr.find("response=\"");
  CHECK(rp != std::string::npos);
  const std::string response = hdr.substr(rp + 10, 64);
  CHECK(response.size() == 64);
  const std::string ha1_256 = sha256HexForTest("Mufasa:testrealm@host.com:Circle Of Life");
  const std::string ha2_256 = sha256HexForTest("GET:/dir/index.html");
  CHECK(response == sha256HexForTest(ha1_256 + ":dcd98b7102dd2f0e8b11d0f600bfb0c093:" +
                                     "00000001:0a4f113b:auth:" + ha2_256));
  CHECK(digestSha256Auth("u", "p", "Basic realm=x", "GET", "/").empty());
  CHECK(digestSha256Auth("u", "p", "Digest realm=r, nonce=n, algorithm=MD5", "GET", "/").empty());
  CHECK(!digestSha256Auth("u", "p", "Digest realm=r, nonce=n, algorithm=SHA-256-sess",
                          "GET", "/", {}, "abc").empty());

  const Bytes t1 = ntlmType1("CORP", "WS01");
  CHECK(t1.size() >= 32 && std::memcmp(t1.data(), "NTLMSSP\0", 8) == 0);
  CHECK(getLe32(t1, 8) == 1 && (getLe32(t1, 12) & 0x00000001) != 0);
  std::string dom, ws;
  CHECK(secBufStr(t1, 16, dom) && secBufStr(t1, 24, ws));
  CHECK(dom == "CORP" && ws == "WS01");

  const Bytes targetName = utf16ForTest("CORP");
  const Bytes targetInfo = utf16ForTest("AV");
  Bytes t2 = {'N','T','L','M','S','S','P',0};
  putLe32(t2, 2);
  putLe16(t2, 8); putLe16(t2, 8); putLe32(t2, 48);
  putLe32(t2, 0x00880001);
  for (uint8_t i = 1; i <= 8; ++i) t2.push_back(i);
  t2.insert(t2.end(), 8, 0);
  putLe16(t2, 4); putLe16(t2, 4); putLe32(t2, 56);
  t2.insert(t2.end(), targetName.begin(), targetName.end());
  t2.insert(t2.end(), targetInfo.begin(), targetInfo.end());
  NtlmChallenge ch;
  std::string nerr;
  CHECK(parseNtlmType2(t2, ch, &nerr) && ch.targetName == "CORP" &&
        ch.targetInfo == std::string(targetInfo.begin(), targetInfo.end()));
  CHECK(ch.serverChallenge.size() == 8 && ch.serverChallenge[0] == 1);

  Bytes t3 = ntlmType3("User", "Password", "Domain", "WORKSTATION", ch, Bytes(8, 'A'));
  CHECK(t3.size() > 64 && std::memcmp(t3.data(), "NTLMSSP\0", 8) == 0 && getLe32(t3, 8) == 3);
  std::string lm, nt, d, u, w;
  CHECK(secBufStr(t3, 12, lm) && secBufStr(t3, 20, nt) && secBufStr(t3, 28, d) &&
        secBufStr(t3, 36, u) && secBufStr(t3, 44, w));
  CHECK(lm.size() == 24 && nt.size() >= 16 + 28 + 4);
  CHECK(fromUtf16ForTest(d) == "Domain" && fromUtf16ForTest(u) == "User" &&
        fromUtf16ForTest(w) == "WORKSTATION");
  const Bytes ntBytes(nt.begin(), nt.end());
  const Bytes blob(ntBytes.begin() + 16, ntBytes.end());
  CHECK(blob[0] == 1 && blob[1] == 1 && blob[2] == 0 && blob[3] == 0);
  CHECK(std::memcmp(blob.data() + 16, "AAAAAAAA", 8) == 0);
  CHECK(std::string(blob.begin() + 28, blob.begin() + 28 + static_cast<ptrdiff_t>(targetInfo.size())) ==
        std::string(targetInfo.begin(), targetInfo.end()));

  Bytes pass16, id16;
  for (char c : std::string("Password")) { pass16.push_back(static_cast<uint8_t>(c)); pass16.push_back(0); }
  for (char c : std::string("USERDomain")) { id16.push_back(static_cast<uint8_t>(c)); id16.push_back(0); }
  uint8_t md4[EVP_MAX_MD_SIZE]; unsigned md4Len = 0;
  CHECK(EVP_Digest(pass16.data(), pass16.size(), md4, &md4Len, EVP_md4(), nullptr) == 1);
  uint8_t ntlmHash[EVP_MAX_MD_SIZE]; unsigned hashLen = 0;
  CHECK(HMAC(EVP_md5(), md4, static_cast<int>(md4Len), id16.data(), id16.size(),
             ntlmHash, &hashLen) != nullptr);
  Bytes proofIn = ch.serverChallenge;
  proofIn.insert(proofIn.end(), blob.begin(), blob.end());
  uint8_t proof[EVP_MAX_MD_SIZE]; unsigned proofLen = 0;
  CHECK(HMAC(EVP_md5(), ntlmHash, static_cast<int>(hashLen), proofIn.data(), proofIn.size(),
             proof, &proofLen) != nullptr);
  CHECK(proofLen == 16 && std::memcmp(ntBytes.data(), proof, 16) == 0);
  CHECK(ntlmAuthHeader(t3).compare(0, 5, "NTLM ") == 0);
  std::printf("http: retries/Alt-Svc/Digest-SHA256/NTLM-Type1-2-3 OK\n");
}

int main() {
#ifdef _WIN32
  WSADATA d;
  WSAStartup(MAKEWORD(2, 2), &d);
#endif
  testCodecs();
  testSocks();
  testTls();
  testHttpExt();
  std::printf("curl_ext_test: %d checks passed\n", g_checks);
  return 0;
}
