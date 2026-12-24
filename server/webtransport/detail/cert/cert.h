#pragma once

#include <openssl/ssl.h>
#include <string>

namespace croak {
namespace webtransport {
namespace detail {

SSL_CTX* makeWebTransportServerCtx(const std::string& alpn,
                                   const std::string& certPath,
                                   std::string& error);

}
}
}
