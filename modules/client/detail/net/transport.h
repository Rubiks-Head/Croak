#pragma once
#include "curl_parity.h"

namespace croak {
namespace client {
namespace detail {

std::unique_ptr<ClientTransport> wrapPrefix(std::unique_ptr<ClientTransport> base,
                                            const Bytes& prefix);
bool sendAll(croak::ByteTransport& t, croak::View data);
std::string timeoutError(uint32_t timeoutMs);
bool isTimeout(const croak::ByteTransport& t);
bool exchangeHttp(croak::ByteTransport& t, const croak::HttpRequest& req, uint32_t timeoutMs,
                  croak::HttpResponse& out, std::string& error);
bool readConnectHead(croak::ByteTransport& t, uint16_t& status, Headers& headers,
                     Bytes& leftover, std::string& error);

}
}
}
