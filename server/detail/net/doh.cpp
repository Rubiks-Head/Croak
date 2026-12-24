#include "detail/net/doh.h"
#include "detail/net/common.h"
#include "croak/engine.h"
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <netdb.h>
#endif
#include <openssl/ssl.h>
#include <algorithm>
#include <chrono>
#include <cstring>
#include <thread>

namespace croak::relay {
namespace {
std::string query(const char* ip, const char* hostHeader, const char* path,
                  const std::string& name) {
  SocketTransport tcp;
  tcp.setTimeouts(4000);
  std::string err;
  if (!tcp.connect(ip, 443, 4000, err)) return {};
  TlsOptions tlsOpts;
  tlsOpts.host = ip;
  tlsOpts.alpn = "http/1.1";
  tlsOpts.verify = false;
  auto session = makeBoringSslSession(tcp);
  if (!session->handshake(tlsOpts)) return {};
  std::string req = std::string("GET ") + path + "?name=" + name + "&type=A HTTP/1.1\r\n" +
                    "Host: " + hostHeader + "\r\n" +
                    "accept: application/dns-json\r\nConnection: close\r\n\r\n";
  if (!session->write(View(reinterpret_cast<const uint8_t*>(req.data()), req.size()))) return {};
  std::string body;
  uint8_t buf[4096];
  for (;;) {
    const int n = session->read(buf, sizeof(buf));
    if (n <= 0) break;
    body.append(reinterpret_cast<const char*>(buf), static_cast<size_t>(n));
    if (body.size() > 1 << 20) break;
  }
  for (const char* key : {"\"data\":\"", "\"Address\":\""}) {
    size_t pos = 0;
    while ((pos = body.find(key, pos)) != std::string::npos) {
      const size_t s = pos + std::strlen(key);
      const size_t e = body.find('"', s);
      if (e == std::string::npos) break;
      std::string ipOut = body.substr(s, e - s);
      if (!ipOut.empty() && ipOut.find_first_not_of("0123456789.") == std::string::npos &&
          std::count(ipOut.begin(), ipOut.end(), '.') == 3) return ipOut;
      pos = e + 1;
    }
  }
  return {};
}
}

addrinfo* resolveHost(const std::string& host, uint16_t port, std::string& error) {
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* res = nullptr;
  const std::string portStr = std::to_string(port);

  for (int attempt = 0; attempt < 3 && !res; ++attempt) {
    if (getaddrinfo(host.c_str(), portStr.c_str(), &hints, &res) == 0) break;
    std::this_thread::sleep_for(std::chrono::milliseconds(80 * (attempt + 1)));
  }
  if (!res) {
    const std::string dohIp = dohResolveA(host);
    if (!dohIp.empty()) {
      addrinfo dohHints{};
      dohHints.ai_family = AF_INET;
      dohHints.ai_socktype = SOCK_STREAM;
      getaddrinfo(dohIp.c_str(), portStr.c_str(), &dohHints, &res);
    }
  }
  if (!res) error = "relay: DNS failed for " + host;
  return res;
}

std::string dohResolveA(const std::string& host) {
  if (host.empty() || host.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-") != std::string::npos)
    return {};
  std::string ip = query("1.1.1.1", "1.1.1.1", "/dns-query", host);
  if (ip.empty()) ip = query("8.8.8.8", "dns.google", "/resolve", host);
  return ip;
}

}
