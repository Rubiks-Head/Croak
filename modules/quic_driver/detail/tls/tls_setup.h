#pragma once
#include <openssl/ssl.h>
#include <string>

namespace croak {
namespace quic_driver {
namespace detail {

SSL_CTX* makeLoopbackServerCtx(const std::string& alpn, std::string& error);

}
}
}
