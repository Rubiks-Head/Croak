#include "detail/base/util.h"
#include <openssl/md5.h>
#include <cctype>
#include <ctime>

namespace croak {
namespace client {
namespace detail {

std::string lower(std::string s) {
  for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

std::string trim(std::string s) {
  size_t a = 0, b = s.size();
  while (a < b && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
  while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
  return s.substr(a, b - a);
}

bool iequals(const std::string& a, const std::string& b) { return lower(a) == lower(b); }

bool startsWith(const std::string& s, const char* prefix) {
  const size_t n = std::strlen(prefix);
  return s.size() >= n && lower(s.substr(0, n)) == lower(prefix);
}

std::string base64Encode(const std::string& in) {
  static const char* kAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve(((in.size() + 2) / 3) * 4);
  for (size_t i = 0; i < in.size(); i += 3) {
    const uint32_t b0 = static_cast<unsigned char>(in[i]);
    const uint32_t b1 = i + 1 < in.size() ? static_cast<unsigned char>(in[i + 1]) : 0;
    const uint32_t b2 = i + 2 < in.size() ? static_cast<unsigned char>(in[i + 2]) : 0;
    const uint32_t v = (b0 << 16) | (b1 << 8) | b2;
    out.push_back(kAlphabet[(v >> 18) & 63]);
    out.push_back(kAlphabet[(v >> 12) & 63]);
    out.push_back(i + 1 < in.size() ? kAlphabet[(v >> 6) & 63] : '=');
    out.push_back(i + 2 < in.size() ? kAlphabet[v & 63] : '=');
  }
  return out;
}

std::string md5Hex(const void* data, size_t len) {
  uint8_t digest[MD5_DIGEST_LENGTH] = {};
  MD5(static_cast<const uint8_t*>(data), len, digest);
  static const char* kHex = "0123456789abcdef";
  std::string out;
  out.reserve(sizeof(digest) * 2);
  for (uint8_t b : digest) {
    out.push_back(kHex[b >> 4]);
    out.push_back(kHex[b & 15]);
  }
  return out;
}

std::string urlDecode(const std::string& s) {
  auto hexVal = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  std::string out;
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '%' && i + 2 < s.size() && hexVal(s[i + 1]) >= 0 && hexVal(s[i + 2]) >= 0) {
      out.push_back(static_cast<char>((hexVal(s[i + 1]) << 4) | hexVal(s[i + 2])));
      i += 2;
    } else if (s[i] == '+') {
      out.push_back(' ');
    } else {
      out.push_back(s[i]);
    }
  }
  return out;
}

double nowEpoch() { return static_cast<double>(std::time(nullptr)); }

static double daysFromCivil(int y, unsigned m, unsigned d) {
  y -= m <= 2;
  const int era = (y >= 0 ? y : y - 399) / 400;
  const unsigned yoe = static_cast<unsigned>(y - era * 400);
  const unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
  const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  return static_cast<double>(era * 146097 + static_cast<int>(doe) - 719468);
}

bool parseHttpDate(const std::string& raw, double& outEpoch) {
  const std::string s = trim(raw);
  static const char* kMonths[] = {"jan", "feb", "mar", "apr", "may", "jun",
                                  "jul", "aug", "sep", "oct", "nov", "dec"};

  int day = 0, year = 0, hh = 0, mm = 0, ss = 0;
  char mon[8] = {};
  char tail[8] = {};
  if (std::sscanf(s.c_str(), "%*[^,], %d %7s %d %d:%d:%d %7s",
                  &day, mon, &year, &hh, &mm, &ss, tail) == 7 &&
      iequals(tail, "GMT")) {
    for (int i = 0; i < 12; ++i) {
      if (iequals(mon, kMonths[i])) {
        outEpoch = (daysFromCivil(year, static_cast<unsigned>(i + 1),
                                  static_cast<unsigned>(day)) * 86400.0) +
                   hh * 3600 + mm * 60 + ss;
        return true;
      }
    }
  }

  if (std::sscanf(s.c_str(), "%*[^,], %d-%7s-%d %d:%d:%d %7s",
                  &day, mon, &year, &hh, &mm, &ss, tail) == 7 &&
      iequals(tail, "GMT")) {
    year += year < 70 ? 2000 : 1900;
    for (int i = 0; i < 12; ++i) {
      if (iequals(mon, kMonths[i])) {
        outEpoch = (daysFromCivil(year, static_cast<unsigned>(i + 1),
                                  static_cast<unsigned>(day)) * 86400.0) +
                   hh * 3600 + mm * 60 + ss;
        return true;
      }
    }
  }

  if (std::sscanf(s.c_str(), "%7s %7s %d %d:%d:%d %d",
                  mon, mon, &day, &hh, &mm, &ss, &year) == 7) {
    for (int i = 0; i < 12; ++i) {
      if (iequals(mon, kMonths[i])) {
        outEpoch = (daysFromCivil(year, static_cast<unsigned>(i + 1),
                                  static_cast<unsigned>(day)) * 86400.0) +
                   hh * 3600 + mm * 60 + ss;
        return true;
      }
    }
  }
  return false;
}

std::string headerValue(const Headers& headers, const std::string& name) {
  for (const auto& h : headers) {
    if (iequals(h.first, name)) return h.second;
  }
  return {};
}

std::vector<std::string> headerValues(const Headers& headers, const std::string& name) {
  std::vector<std::string> out;
  for (const auto& h : headers) {
    if (iequals(h.first, name)) out.push_back(h.second);
  }
  return out;
}

bool hasHeader(const Headers& headers, const std::string& name) {
  for (const auto& h : headers) {
    if (iequals(h.first, name)) return true;
  }
  return false;
}

}
}
}
