#pragma once
#include "curl_parity.h"
#include <string>

namespace croak {
namespace client {
namespace detail {

std::string lower(std::string s);
std::string trim(std::string s);
bool iequals(const std::string& a, const std::string& b);
bool startsWith(const std::string& s, const char* prefix);
std::string base64Encode(const std::string& in);
std::string md5Hex(const void* data, size_t len);
std::string urlDecode(const std::string& s);
double nowEpoch();

bool parseHttpDate(const std::string& s, double& outEpoch);
std::string headerValue(const Headers& headers, const std::string& name);
std::vector<std::string> headerValues(const Headers& headers, const std::string& name);
bool hasHeader(const Headers& headers, const std::string& name);

}
}
}
