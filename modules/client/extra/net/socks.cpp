#include "curl_parity_ext.h"
#include <cstring>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

namespace croak {
namespace client {
namespace ext {
namespace {

bool sendBytes(croak::ByteTransport& t, const Bytes& data, std::string* error, const char* stage) {
  if (!t.send(croak::View(data.data(), data.size()))) {
    if (error) *error = std::string("SOCKS: ") + stage + " send failed";
    return false;
  }
  return true;
}

bool readExact(croak::ByteTransport& t, size_t n, Bytes& out, std::string* error,
               const char* stage) {
  out.clear();
  uint8_t tmp[512];
  while (out.size() < n) {
    const size_t want = n - out.size() < sizeof(tmp) ? n - out.size() : sizeof(tmp);
    const int got = t.recv(tmp, want);
    if (got <= 0) {
      if (error) *error = std::string("SOCKS: ") + stage + " read failed (EOF/error)";
      return false;
    }
    out.insert(out.end(), tmp, tmp + got);
  }
  return true;
}

bool appendU16(Bytes& out, uint16_t v) {
  out.push_back(static_cast<uint8_t>(v >> 8));
  out.push_back(static_cast<uint8_t>(v));
  return true;
}

uint16_t readU16(const Bytes& b, size_t off) {
  return static_cast<uint16_t>((static_cast<uint16_t>(b[off]) << 8) | b[off + 1]);
}

bool parseIpv4(const std::string& host, Bytes& out) {
  uint8_t b[4]{};
  if (inet_pton(AF_INET, host.c_str(), b) != 1) return false;
  out.assign(b, b + 4);
  return true;
}

bool parseIpv6(const std::string& host, Bytes& out) {
  if (host.find(':') == std::string::npos) return false;
  uint8_t b[16]{};
  if (inet_pton(AF_INET6, host.c_str(), b) != 1) return false;
  out.assign(b, b + 16);
  return true;
}

const char* socks5ReplyError(uint8_t rep) {
  switch (rep) {
    case 1: return "general SOCKS server failure";
    case 2: return "connection not allowed by ruleset";
    case 3: return "Network unreachable";
    case 4: return "Host unreachable";
    case 5: return "Connection refused";
    case 6: return "TTL expired";
    case 7: return "Command not supported";
    case 8: return "Address type not supported";
    default: return "unknown reply code";
  }
}

bool socks5Connect(croak::ByteTransport& t, const std::string& host, uint16_t port,
                   const SocksAuth& auth, std::string* error) {
  const bool useAuth = !auth.username.empty() || !auth.password.empty();
  Bytes greeting{0x05, static_cast<uint8_t>(useAuth ? 2 : 1), 0x00};
  if (useAuth) greeting.push_back(0x02);
  if (!sendBytes(t, greeting, error, "greeting")) return false;

  Bytes reply;
  if (!readExact(t, 2, reply, error, "method reply")) return false;
  if (reply[0] != 0x05) {
    if (error) *error = "SOCKS5: invalid version in method reply";
    return false;
  }
  if (reply[1] == 0xFF) {
    if (error) *error = "SOCKS5: no acceptable authentication methods";
    return false;
  }
  if (reply[1] == 0x02) {
    if (!useAuth) {
      if (error) *error = "SOCKS5: server requires username/password";
      return false;
    }
    Bytes authMsg{0x01};
    if (auth.username.size() > 255 || auth.password.size() > 255) {
      if (error) *error = "SOCKS5: credentials exceed 255 bytes";
      return false;
    }
    authMsg.push_back(static_cast<uint8_t>(auth.username.size()));
    authMsg.insert(authMsg.end(), auth.username.begin(), auth.username.end());
    authMsg.push_back(static_cast<uint8_t>(auth.password.size()));
    authMsg.insert(authMsg.end(), auth.password.begin(), auth.password.end());
    if (!sendBytes(t, authMsg, error, "auth")) return false;
    if (!readExact(t, 2, reply, error, "auth reply")) return false;
    if (reply[0] != 0x01 || reply[1] != 0x00) {
      if (error) *error = "SOCKS5: username/password authentication failed";
      return false;
    }
  } else if (reply[1] != 0x00) {
    if (error) *error = "SOCKS5: unsupported authentication method";
    return false;
  }

  Bytes req{0x05, 0x01, 0x00};
  Bytes addr;
  if (parseIpv4(host, addr)) {
    req.push_back(0x01);
  } else if (parseIpv6(host, addr)) {
    req.push_back(0x04);
  } else {
    if (host.empty() || host.size() > 255) {
      if (error) *error = "SOCKS5: invalid destination domain";
      return false;
    }
    req.push_back(0x03);
    req.push_back(static_cast<uint8_t>(host.size()));
    addr.assign(host.begin(), host.end());
  }
  req.insert(req.end(), addr.begin(), addr.end());
  appendU16(req, port);
  if (!sendBytes(t, req, error, "CONNECT request")) return false;

  if (!readExact(t, 4, reply, error, "CONNECT reply header")) return false;
  if (reply[0] != 0x05 || reply[2] != 0x00) {
    if (error) *error = "SOCKS5: malformed CONNECT reply";
    return false;
  }
  if (reply[1] != 0x00) {
    if (error) *error = std::string("SOCKS5: ") + socks5ReplyError(reply[1]);
    return false;
  }
  size_t boundLen = 0;
  switch (reply[3]) {
    case 0x01: boundLen = 4; break;
    case 0x04: boundLen = 16; break;
    case 0x03: {
      Bytes lenByte;
      if (!readExact(t, 1, lenByte, error, "bound address length")) return false;
      boundLen = lenByte[0];
      break;
    }
    default:
      if (error) *error = "SOCKS5: invalid bound address type";
      return false;
  }
  Bytes trailing;
  if (!readExact(t, boundLen + 2, trailing, error, "bound address")) return false;
  return true;
}

bool socks4Connect(croak::ByteTransport& t, const std::string& host, uint16_t port,
                   const SocksAuth& auth, std::string* error) {
  Bytes req{0x04, 0x01};
  appendU16(req, port);
  Bytes ip;
  if (parseIpv4(host, ip)) {
    req.insert(req.end(), ip.begin(), ip.end());
  } else {
    req.insert(req.end(), 4, 0x00);
    req[7] = 0x01;
  }
  const std::string userid = auth.username.empty() ? "croak" : auth.username;
  req.insert(req.end(), userid.begin(), userid.end());
  req.push_back(0x00);
  if (ip.empty()) {
    req.insert(req.end(), host.begin(), host.end());
    req.push_back(0x00);
  }
  if (!sendBytes(t, req, error, "CONNECT request")) return false;

  Bytes reply;
  if (!readExact(t, 8, reply, error, "CONNECT reply")) return false;
  if (reply[0] != 0x00) {
    if (error) *error = "SOCKS4: invalid reply version";
    return false;
  }
  if (reply[1] != 0x5A) {
    if (error) *error = "SOCKS4: request rejected (" + std::to_string(reply[1]) + ")";
    return false;
  }
  return true;
}

}

bool socksConnect(croak::ByteTransport& t, SocksVersion version, const std::string& host,
                  uint16_t port, const SocksAuth& auth, std::string* error) {
  if (error) error->clear();
  if (version == SocksVersion::V5) return socks5Connect(t, host, port, auth, error);
  if (version == SocksVersion::V4) return socks4Connect(t, host, port, auth, error);
  if (error) *error = "SOCKS: unsupported version";
  return false;
}

}
}
}
