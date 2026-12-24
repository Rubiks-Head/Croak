#pragma once
struct addrinfo;
#include <cstdint>
#include <string>

namespace croak::relay {

std::string dohResolveA(const std::string& host);

addrinfo* resolveHost(const std::string& host, uint16_t port, std::string& error);
}
