#pragma once
#include "croak/engine.h"
#include "croak/http.h"
#include "croak/tls.h"
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace croak {
namespace client {

using Header = std::pair<std::string, std::string>;
using Headers = std::vector<Header>;

struct Cookie {
  std::string name;
  std::string value;
  std::string domain;
  std::string path = "/";
  bool hostOnly = true;
  bool secure = false;
  bool httpOnly = false;
  int sameSite = 0;
  double expires = 0;
  bool hasExpiry = false;
};

class CookieJar {
 public:

  size_t setFromSetCookie(const std::string& setCookie, const std::string& requestHost,
                          const std::string& requestPath, double nowSec = 0);
  void prune(double nowSec = 0);

  std::string cookieHeader(const std::string& scheme, const std::string& host,
                           const std::string& path, bool includeHttpOnly = true,
                           double nowSec = 0) const;
  size_t size() const { return cookies_.size(); }
  const std::vector<Cookie>& cookies() const { return cookies_; }

 private:
  std::vector<Cookie> cookies_;
};

struct AuthCredentials {
  enum class Kind { None, Basic, Bearer, Digest };
  Kind kind = Kind::None;
  std::string username;
  std::string password;
  std::string bearerToken;
};

struct MultipartField {
  std::string name;
  Bytes value;
  std::string filename;
  std::string contentType = "application/octet-stream";
};

struct UrlParts {
  std::string scheme;
  std::string host;
  std::string userinfo;
  std::string path = "/";
  std::string query;
  std::string authority;
  uint16_t port = 0;
  bool explicitPort = false;
};

class ClientTransport : public croak::ByteTransport {
 public:
  virtual bool timedOut() const { return false; }
};

using TransportFactory = std::function<std::unique_ptr<ClientTransport>(
    const std::string& host, uint16_t port, uint32_t timeoutMs, std::string& error)>;

std::unique_ptr<ClientTransport> makeDefaultTransport(const std::string& host, uint16_t port,
                                                      uint32_t timeoutMs, std::string& error);

struct ClientOptions {
  uint32_t timeoutMs = 10000;
  size_t maxRedirects = 20;
  bool followRedirects = true;
  bool verifyTls = true;
  std::string caPem;
  std::string alpn = "http/1.1";
  std::string proxyUrl;
  std::string proxyUsername;
  std::string proxyPassword;
  bool decompress = true;
  std::shared_ptr<CookieJar> cookieJar;
  TransportFactory transportFactory;
};

struct ClientRequest {
  std::string method = "GET";
  std::string url;
  Headers headers;
  Bytes body;
  AuthCredentials auth;
  uint32_t timeoutMs = 0;
  std::shared_ptr<CookieJar> cookieJar;
  bool sendCookies = true;
  std::string extraCookies;
  std::vector<MultipartField> multipart;
  std::string multipartBoundary;
};

struct RedirectStep {
  uint16_t status = 0;
  std::string location;
};

struct ClientResponse {
  uint16_t status = 0;
  std::string statusText;
  Headers headers;
  Bytes body;
  std::string finalUrl;
  size_t redirectCount = 0;
  std::vector<RedirectStep> redirectChain;
  std::string error;
  bool ok() const { return error.empty() && status != 0; }
  std::string header(const std::string& name) const;
  Headers headersNamed(const std::string& name) const;
  std::string text() const { return std::string(body.begin(), body.end()); }
};

bool parseUrl(const std::string& url, UrlParts& out);

std::string resolveLocation(const std::string& baseUrl, const std::string& location);
std::string basicAuth(const std::string& user, const std::string& pass);
std::string bearerAuth(const std::string& token);

std::string digestAuth(const AuthCredentials& auth, const std::string& challenge,
                       const std::string& method, const std::string& uri,
                       const Bytes& body = {});
std::string makeMultipartBoundary();
std::string multipartContentType(const std::string& boundary);
Bytes buildMultipartBody(const std::vector<MultipartField>& fields, const std::string& boundary);
bool decompressBody(const std::string& encoding, const Bytes& in, Bytes& out, std::string& error);
void setRange(ClientRequest& req, int64_t start, int64_t end = -1);

ClientResponse perform(const ClientRequest& req, const ClientOptions& opts = {});

}
}
