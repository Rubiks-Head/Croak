#pragma once
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include "curl_parity_ext.h"
#include <openssl/ssl.h>
#include <openssl/x509.h>
#ifdef X509_NAME
#undef X509_NAME
#endif
#include <atomic>
#include <cstdint>
#include <string>
#include <thread>

#ifdef _WIN32
#include <winsock2.h>
using sock_t = SOCKET;
constexpr sock_t kBadSock = INVALID_SOCKET;
#else
using sock_t = int;
constexpr sock_t kBadSock = -1;
#endif

namespace croak {
namespace client {
namespace ext {
namespace test_fixture {

struct TlsTestServer {
  SSL_CTX* serverCtx = nullptr;
  X509* cert = nullptr;
  EVP_PKEY* key = nullptr;
  std::string certPem;
  std::string pin;
  sock_t listenFd = kBadSock;
  uint16_t port = 0;
  std::atomic<bool> stop{false};
  std::thread worker;

  bool start();
  ~TlsTestServer();

 private:
  static int alpnSelect(SSL*, const unsigned char** out, unsigned char* outlen,
                        const unsigned char* in, unsigned inlen, void*);
  void serve();
};

bool exchange(TlsExtSession& s, const std::string& req, std::string& resp);

}
}
}
}
