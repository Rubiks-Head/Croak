#include "curl_parity.h"
#include "detail/net/test_server.h"
#include "detail/base/util.h"
#include <zlib.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>

using namespace croak;
using namespace croak::client;

namespace {

int checks = 0;
#define CHECK(x) do { ++checks; if (!(x)) { std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); std::abort(); } } while (0)

std::string reply(uint16_t status, const std::string& headers, const std::string& body) {
  static const char* kReason = status == 200 ? "OK" : (status == 401 ? "Unauthorized" : "Redirect");
  return "HTTP/1.1 " + std::to_string(status) + " " + kReason + "\r\n" + headers +
         "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
}

void sendReply(test::Conn& c, uint16_t status, const std::string& headers,
               const std::string& body) {
  const std::string wire = reply(status, headers, body);
  c.send(View(reinterpret_cast<const uint8_t*>(wire.data()), wire.size()));
}

std::string gzipCompress(const std::string& in) {
  z_stream zs{};
  deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 16 + MAX_WBITS, 8, Z_DEFAULT_STRATEGY);
  std::string out(1024, '\0');
  zs.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(in.data()));
  zs.avail_in = static_cast<uInt>(in.size());
  zs.next_out = reinterpret_cast<Bytef*>(&out[0]);
  zs.avail_out = static_cast<uInt>(out.size());
  deflate(&zs, Z_FINISH);
  out.resize(out.size() - zs.avail_out);
  deflateEnd(&zs);
  return out;
}

std::string deflateCompress(const std::string& in, bool raw = false) {
  z_stream zs{};
  deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, raw ? -MAX_WBITS : MAX_WBITS, 8,
               Z_DEFAULT_STRATEGY);
  std::string out(1024, '\0');
  zs.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(in.data()));
  zs.avail_in = static_cast<uInt>(in.size());
  zs.next_out = reinterpret_cast<Bytef*>(&out[0]);
  zs.avail_out = static_cast<uInt>(out.size());
  deflate(&zs, Z_FINISH);
  out.resize(out.size() - zs.avail_out);
  deflateEnd(&zs);
  return out;
}

std::string extractField(const std::string& header, const std::string& key) {
  const size_t p = header.find(key + "=");
  if (p == std::string::npos) return {};
  const size_t q = header.find('"', p + key.size() + 1);
  if (q == std::string::npos) return {};
  const size_t e = header.find('"', q + 1);
  return e == std::string::npos ? std::string() : header.substr(q + 1, e - q - 1);
}

void handleHttpConn(test::Conn& c, void* sslCtx) {
  if (sslCtx && !c.openTls(c.rawFd(), sslCtx)) return;
  std::string head, leftover;
  if (!c.readHead(head, leftover)) return;
  const std::string line = c.requestLine();
  size_t p = line.find(' ');
  if (p == std::string::npos) return;
  const std::string method = line.substr(0, p);
  std::string target = line.substr(p + 1, line.find(' ', p + 1) - p - 1);
  if (target.find("://") != std::string::npos) {
    UrlParts u;
    if (!parseUrl(target, u)) return;
    target = u.path + (u.query.empty() ? "" : "?" + u.query);
  }
  const std::string lenStr = c.header("Content-Length");
  Bytes body;
  if (!lenStr.empty()) {
    if (!c.readExact(static_cast<size_t>(std::strtoul(lenStr.c_str(), nullptr, 10)), body)) return;
  }
  const std::string bodyStr = c.bodyText();
  const size_t qpos = target.find('?');
  const std::string path = qpos == std::string::npos ? target : target.substr(0, qpos);

  if (path == "/start") {
    sendReply(c, 302, "Location: /sub/../final?x=1\r\n", "go");
  } else if (path == "/final") {
    sendReply(c, 200, "", "arrived:" + target);
  } else if (path == "/post302") {
    sendReply(c, 302, "Location: /echo\r\n", "");
  } else if (path == "/post307") {
    sendReply(c, 307, "Location: /echo\r\n", "");
  } else if (path == "/post303") {
    sendReply(c, 303, "Location: /echo\r\n", "");
  } else if (path == "/chain1") {
    sendReply(c, 301, "Location: /chain2\r\n", "");
  } else if (path == "/chain2") {
    sendReply(c, 302, "Location: /chain3\r\n", "");
  } else if (path == "/chain3") {
    sendReply(c, 307, "Location: /final?x=3\r\n", "kept");
  } else if (path == "/loop") {
    sendReply(c, 302, "Location: /loop\r\n", "");
  } else if (path == "/echo") {
    sendReply(c, 200, "", method + "|" + bodyStr);
  } else if (path == "/gzip") {
    sendReply(c, 200, "Content-Encoding: gzip\r\n", gzipCompress(std::string(200, 'G')));
  } else if (path == "/deflate") {
    sendReply(c, 200, "Content-Encoding: deflate\r\n", deflateCompress("hello deflate"));
  } else if (path == "/rawdeflate") {
    sendReply(c, 200, "Content-Encoding: deflate\r\n", deflateCompress("raw deflate", true));
  } else if (path == "/setcookie") {
    sendReply(c, 200,
              "Set-Cookie: a=1; Path=/; Domain=127.0.0.1\r\n"
              "Set-Cookie: s=2; Path=/secure; Secure; HttpOnly; SameSite=Lax\r\n"
              "Set-Cookie: short=3; Max-Age=1; Path=/\r\n", "ok");
  } else if (path == "/showcookie") {
    sendReply(c, 200, "", "cookie=[" + c.header("Cookie") + "]");
  } else if (path == "/auth") {
    sendReply(c, 200, "", "auth=[" + c.header("Authorization") + "]");
  } else if (path == "/digest") {
    const std::string auth = c.header("Authorization");
    const std::string challenge =
        "Digest realm=\"croak\", nonce=\"nonce123\", qop=\"auth\", opaque=\"xyz\"";
    if (auth.find("Digest ") != 0 || extractField(auth, "response").size() != 32) {
      const std::string wire = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: " + challenge +
                               "\r\nContent-Length: 0\r\n\r\n";
      c.send(View(reinterpret_cast<const uint8_t*>(wire.data()), wire.size()));
    } else {
      const std::string ha1Input = "u:" + extractField(auth, "realm") + ":p";
      const std::string ha1 = detail::md5Hex(ha1Input.data(), ha1Input.size());
      const std::string ha2 = detail::md5Hex("GET:/digest", 11);
      const std::string check = ha1 + ":" + extractField(auth, "nonce") + ":00000001:" +
                                extractField(auth, "cnonce") + ":auth:" + ha2;
      const std::string expected = detail::md5Hex(check.data(), check.size());
      sendReply(c, 200, "", expected == extractField(auth, "response") ? "digest-ok" : "bad-digest");
    }
  } else if (path == "/multipart") {
    sendReply(c, 200, "", bodyStr);
  } else if (path == "/range") {
    sendReply(c, 206, "", "range=[" + c.header("Range") + "]");
  } else if (path == "/ping") {
    sendReply(c, 200, "", "pong");
  } else if (path == "/slow") {
    c.setResponseTimeoutMs(2500);
    uint8_t b[64];
    c.recv(b, sizeof(b));
  } else if (path == "/tls-cookie") {
    sendReply(c, 200, "Set-Cookie: tls=1; Secure; Path=/\r\n", "tls-ok");
  } else {
    sendReply(c, 404, "", "not found");
  }
}

void testUnitBasics() {
  UrlParts u;
  CHECK(parseUrl("HTTP://User:Pass@Example.COM:8443/a/b?q=1#frag", u));
  CHECK(u.scheme == "http" && u.host == "example.com" && u.port == 8443);
  CHECK(u.userinfo == "User:Pass" && u.authority == "example.com:8443");
  CHECK(u.path == "/a/b" && u.query == "q=1");
  CHECK(parseUrl("https://[::1]/x", u) && u.host == "::1" && u.port == 443);
  CHECK(!parseUrl("ftp://example.com", u));

  CHECK(resolveLocation("http://h/a/b/c?z=1", "../d?y=2") == "http://h/a/d?y=2");
  CHECK(resolveLocation("https://h/a/b", "/x/./y/../z") == "https://h/x/z");
  CHECK(resolveLocation("https://h/a/b?old=1", "?new=2") == "https://h/a/b?new=2");
  CHECK(resolveLocation("https://h/a/b", "//other.host/p") == "https://other.host/p");
  CHECK(resolveLocation("https://h/a", "http://elsewhere/q") == "http://elsewhere/q");

  CHECK(basicAuth("user", "pass") == "Basic dXNlcjpwYXNz");
  CHECK(bearerAuth("tok123") == "Bearer tok123");

  AuthCredentials auth{AuthCredentials::Kind::Digest, "u", "p", ""};
  const std::string hdr = digestAuth(
      auth, "Digest realm=\"croak\", nonce=\"nonce123\", qop=\"auth\", opaque=\"xyz\"",
      "GET", "/digest");
  CHECK(hdr.find("Digest username=\"u\"") == 0);
  CHECK(extractField(hdr, "opaque") == "xyz");
  const std::string cnonce = extractField(hdr, "cnonce");
  CHECK(cnonce.size() == 16);
  const std::string ha1 = detail::md5Hex("u:croak:p", 9);
  const std::string ha2 = detail::md5Hex("GET:/digest", 11);
  const std::string check = ha1 + ":nonce123:00000001:" + cnonce + ":auth:" + ha2;
  CHECK(extractField(hdr, "response") == detail::md5Hex(check.data(), check.size()));

  const std::string boundary = "TESTBOUNDARY";
  Bytes bin = {0, 1, 2, '\r', '\n', 255};
  const Bytes mp = buildMultipartBody(
      {{"field", Bytes({'a', 'b'}), "", ""}, {"file", bin, "f.bin", "application/octet-stream"}},
      boundary);
  const std::string mps(mp.begin(), mp.end());
  CHECK(mps.find("--TESTBOUNDARY\r\nContent-Disposition: form-data; name=\"field\"\r\n\r\nab\r\n") == 0);
  CHECK(mps.find("filename=\"f.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n") != std::string::npos);
  CHECK(mps.find(std::string(bin.begin(), bin.end())) != std::string::npos);
  CHECK(mps.find("--TESTBOUNDARY--\r\n") != std::string::npos);
  CHECK(multipartContentType(boundary) == "multipart/form-data; boundary=TESTBOUNDARY");

  ClientRequest r;
  setRange(r, 0, 99);
  CHECK(r.headers.size() == 1 && r.headers[0] == Header("Range", "bytes=0-99"));
  setRange(r, -500);
  CHECK(r.headers[0].second == "bytes=-500");

  Bytes out;
  std::string err;
  const std::string big(500, 'Z');
  const std::string gz = gzipCompress(big);
  const std::string zl = deflateCompress("zlib", false);
  const std::string raw = deflateCompress("raw", true);
  CHECK(decompressBody("gzip", Bytes(gz.begin(), gz.end()), out, err));
  CHECK(std::string(out.begin(), out.end()) == big);
  CHECK(decompressBody("deflate", Bytes(zl.begin(), zl.end()), out, err) && std::string(out.begin(), out.end()) == "zlib");
  CHECK(decompressBody("deflate", Bytes(raw.begin(), raw.end()), out, err) && std::string(out.begin(), out.end()) == "raw");
  CHECK(!decompressBody("br", Bytes{'x'}, out, err) && err.find("unsupported") != std::string::npos);
}

void testCookieJar() {
  CookieJar jar;
  const double now = 2000000000;
  CHECK(jar.setFromSetCookie("a=1; Path=/app; Domain=example.com; HttpOnly", "www.example.com",
                             "/app/index.html", now) == 1);
  CHECK(jar.setFromSetCookie("s=2; Secure; SameSite=Strict; Path=/", "www.example.com", "/", now) == 1);
  CHECK(jar.setFromSetCookie("exp=3; Expires=Wed, 21 Oct 2015 07:28:00 GMT", "www.example.com",
                             "/", now) == 0);
  CHECK(jar.setFromSetCookie("short=4; Max-Age=10", "www.example.com", "/", now) == 1);
  CHECK(jar.setFromSetCookie("bad=1; Domain=com", "www.example.com", "/", now) == 0);
  CHECK(jar.size() == 3);
  CHECK(jar.cookieHeader("http", "www.example.com", "/app/page", true, now) == "a=1; short=4");
  CHECK(jar.cookieHeader("http", "www.example.com", "/app/page", true, now) == "a=1; short=4");
  CHECK(jar.cookieHeader("http", "www.example.com", "/app/page", false, now) == "short=4");
  CHECK(jar.cookieHeader("https", "www.example.com", "/app/page", false, now) == "s=2; short=4");
  CHECK(jar.cookieHeader("https", "evil-example.com", "/", true, now).empty());
  CHECK(jar.cookieHeader("https", "www.example.com", "/other", true, now + 20) == "s=2");
}

class ScriptedTransport final : public ClientTransport {
 public:
  explicit ScriptedTransport(std::shared_ptr<std::string> log) : sentLog(std::move(log)) {}
  bool send(View d) override {
    sentLog->append(reinterpret_cast<const char*>(d.data), d.size);
    return true;
  }
  int recv(uint8_t* dst, size_t max) override {
    if (done) return 0;
    done = true;
    const size_t n = response.size() < max ? response.size() : max;
    std::memcpy(dst, response.data(), n);
    return static_cast<int>(n);
  }
  std::shared_ptr<std::string> sentLog;
  std::string response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
  bool done = false;
};

}

int main() {
  testUnitBasics();
  testCookieJar();

  test::LoopbackServer http([](test::Conn& c) { handleHttpConn(c, nullptr); });
  CHECK(http.start());

  {
    ClientRequest req;
    req.url = http.url("/start");
    ClientResponse r = perform(req);
    CHECK(r.ok() && r.status == 200 && r.text() == "arrived:/final?x=1");
    CHECK(r.redirectCount == 1 && r.finalUrl == http.url("/final?x=1"));
    CHECK(r.redirectChain.size() == 1 && r.redirectChain[0].status == 302);
  }

  {
    ClientRequest req;
    req.method = "POST";
    req.url = http.url("/post302");
    req.body = {'p', 'a', 'y'};
    ClientResponse r = perform(req);
    CHECK(r.ok() && r.text() == "GET|");
  }
  {
    ClientRequest req;
    req.method = "POST";
    req.url = http.url("/post307");
    req.body = {'k', 'e', 'e', 'p'};
    ClientResponse r = perform(req);
    CHECK(r.ok() && r.text() == "POST|keep");
  }
  {
    ClientRequest req;
    req.method = "PUT";
    req.url = http.url("/post303");
    req.body = {'x'};
    ClientResponse r = perform(req);
    CHECK(r.ok() && r.text() == "GET|");
  }

  {
    ClientRequest req;
    req.method = "POST";
    req.url = http.url("/chain1");
    req.body = {'k', 'e', 'p', 't'};
    ClientResponse r = perform(req);
    CHECK(r.ok() && r.redirectCount == 3 && r.finalUrl == http.url("/final?x=3"));
    CHECK(r.text() == "arrived:/final?x=3");
    CHECK(r.redirectChain.size() == 3);
    CHECK(r.redirectChain[0].status == 301 && r.redirectChain[1].status == 302 &&
          r.redirectChain[2].status == 307);
  }

  {
    ClientOptions opts;
    CHECK(opts.maxRedirects == 20);
    opts.maxRedirects = 3;
    ClientRequest req;
    req.url = http.url("/loop");
    ClientResponse r = perform(req, opts);
    CHECK(!r.ok() && r.error.find("redirect limit") != std::string::npos);
    CHECK(r.redirectCount == 3);
    opts.followRedirects = false;
    r = perform(req, opts);
    CHECK(r.ok() && r.status == 302 && r.redirectCount == 0);
  }

  {
    auto jar = std::make_shared<CookieJar>();
    ClientOptions opts;
    opts.cookieJar = jar;
    ClientRequest req;
    req.url = http.url("/setcookie");
    CHECK(perform(req, opts).ok());
    CHECK(jar->size() == 3);
    req.url = http.url("/showcookie");
    ClientResponse r = perform(req, opts);
    CHECK(r.ok() && r.text() == "cookie=[a=1; short=3]");
    CHECK(jar->cookies()[1].httpOnly && jar->cookies()[1].sameSite == 1);
    jar->prune(detail::nowEpoch() + 5);
    CHECK(jar->size() == 2);
  }

  {
    ClientRequest req;
    req.url = http.url("/auth");
    req.auth.kind = AuthCredentials::Kind::Basic;
    req.auth.username = "user";
    req.auth.password = "pass";
    CHECK(perform(req).text() == "auth=[Basic dXNlcjpwYXNz]");

    req.auth.kind = AuthCredentials::Kind::Bearer;
    req.auth.bearerToken = "tok123";
    CHECK(perform(req).text() == "auth=[Bearer tok123]");

    req.auth.kind = AuthCredentials::Kind::Digest;
    req.auth.username = "u";
    req.auth.password = "p";
    CHECK(perform(req).text() == "auth=[]");
  }

  {
    ClientRequest req;
    req.url = http.url("/digest");
    req.auth.kind = AuthCredentials::Kind::Digest;
    req.auth.username = "u";
    req.auth.password = "p";
    ClientResponse r = perform(req);
    CHECK(r.ok() && r.status == 200 && r.text() == "digest-ok");
  }

  {
    ClientRequest req;
    req.url = http.url("/multipart");
    req.multipartBoundary = "BOUND123";
    req.multipart = {{"name", Bytes({'a', 'b'}), "", ""},
                     {"data", Bytes({0, '\r', '\n', 255}), "bin.dat", "application/octet-stream"}};
    ClientResponse r = perform(req);
    CHECK(r.ok() && r.body == buildMultipartBody(req.multipart, "BOUND123"));
  }

  {
    ClientRequest req;
    req.url = http.url("/range");
    setRange(req, 10, 20);
    CHECK(perform(req).text() == "range=[bytes=10-20]");
  }

  {
    ClientRequest req;
    req.url = http.url("/gzip");
    CHECK(perform(req).text() == std::string(200, 'G'));
    req.url = http.url("/deflate");
    CHECK(perform(req).text() == "hello deflate");
    req.url = http.url("/rawdeflate");
    CHECK(perform(req).text() == "raw deflate");
  }

  {
    ClientOptions opts;
    opts.timeoutMs = 200;
    ClientRequest req;
    req.url = http.url("/slow");
    ClientResponse r = perform(req, opts);
    CHECK(!r.ok() && r.error.find("timeout") != std::string::npos);
  }

  void* tlsCtx = test::makeTlsServerContext();
  CHECK(tlsCtx != nullptr);
  test::LoopbackServer tls([tlsCtx](test::Conn& c) { handleHttpConn(c, tlsCtx); });
  CHECK(tls.start());
  {
    ClientOptions opts;
    opts.verifyTls = false;
    opts.alpn = "http/1.1";
    auto jar = std::make_shared<CookieJar>();
    opts.cookieJar = jar;
    ClientRequest req;
    req.url = "https://localhost:" + std::to_string(tls.port()) + "/tls-cookie";
    ClientResponse r = perform(req, opts);
    CHECK(r.ok() && r.status == 200 && r.text() == "tls-ok");
    CHECK(jar->size() == 1);
    req.url = "https://localhost:" + std::to_string(tls.port()) + "/showcookie";
    r = perform(req, opts);
    CHECK(r.ok() && r.text() == "cookie=[tls=1]");
    req.url = "http://127.0.0.1:" + std::to_string(http.port()) + "/showcookie";
    CHECK(perform(req, opts).text() == "cookie=[]");
  }

  {
    std::atomic<bool> proxyStop{false};
    const std::string expectAuth = basicAuth("puser", "ppass");
    test::LoopbackServer proxy([&](test::Conn& c) {
      std::string head, leftover;
      if (!c.readHead(head, leftover)) return;
      if (head.compare(0, 7, "CONNECT") == 0) {
        runConnectProxy(c, head, expectAuth, proxyStop);
      } else {
        if (c.header("Proxy-Authorization") != expectAuth) {
          sendReply(c, 407, "", "proxy-auth-required");
        } else {
          sendReply(c, 200, "", "ABS:" + c.requestLine() + "|PA:" + c.header("Proxy-Authorization"));
        }
      }
    });
    CHECK(proxy.start());
    ClientOptions opts;
    opts.verifyTls = false;
    opts.proxyUrl = "http://puser:ppass@127.0.0.1:" + std::to_string(proxy.port());

    ClientRequest req;
    req.url = "https://localhost:" + std::to_string(tls.port()) + "/ping";
    ClientResponse r = perform(req, opts);
    CHECK(r.ok() && r.status == 200 && r.text() == "pong");

    req.url = http.url("/ping");
    r = perform(req, opts);
    CHECK(r.ok() && r.text().find("ABS:GET " + http.url("/ping") + " HTTP/1.1|PA:" + expectAuth) == 0);

    opts.proxyUrl = "http://wrong:creds@127.0.0.1:" + std::to_string(proxy.port());
    r = perform(req, opts);
    CHECK(r.status == 407 && r.text() == "proxy-auth-required");

    proxyStop.store(true);
    proxy.stop();
  }

  {
    auto sentLog = std::make_shared<std::string>();
    ClientOptions opts;
    opts.transportFactory = [sentLog](const std::string&, uint16_t, uint32_t, std::string&) {
      return std::make_unique<ScriptedTransport>(sentLog);
    };
    ClientRequest req;
    req.url = http.url("/ping");
    ClientResponse r = perform(req, opts);
    CHECK(r.ok() && r.text() == "hi");
    CHECK(sentLog->find("GET /ping HTTP/1.1\r\n") == 0);

    opts.transportFactory = nullptr;
    opts.timeoutMs = 0;
    r = perform(req, opts);
    CHECK(r.ok() && r.status == 200 && r.text() == "pong");
  }

  http.stop();
  tls.stop();
  test::freeTlsServerContext(tlsCtx);
  std::printf("client_parity_test: %d checks passed\n", checks);
  return 0;
}
