#pragma once

#include "croak/buffer.h"
#include "croak/tls.h"
#include <openssl/ssl.h>
#include <string>

namespace croak {
namespace ws {
namespace test {

struct TestTls {
  SSL_CTX* serverCtx = nullptr;
  std::string caPem;
  ~TestTls();
};

bool makeTestTls(TestTls& out, std::string& err);
SSL* newServerSsl(SSL_CTX* ctx, ByteTransport& transport);

}
}
}
