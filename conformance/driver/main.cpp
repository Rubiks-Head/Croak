
#include "vectors.h"
#include <cstdio>
#include <fstream>
#include <string>

namespace croak {
namespace conformance {

namespace {
int nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}
}

Bytes hex(const char* text) {
  Bytes out;
  for (const char* p = text; *p;) {
    if (*p == ' ' || *p == '\n' || *p == '\r' || *p == '\t') { ++p; continue; }
    const int hi = nibble(p[0]), lo = nibble(p[1]);
    if (hi < 0 || lo < 0) break;
    out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    p += 2;
  }
  return out;
}

std::string toHex(const Bytes& bytes) {
  static const char* digits = "0123456789abcdef";
  std::string out;
  out.reserve(bytes.size() * 2);
  for (uint8_t b : bytes) {
    out.push_back(digits[b >> 4]);
    out.push_back(digits[b & 0x0f]);
  }
  return out;
}

SuiteResult& Registry::suite(const char* rfc, const char* section,
                             const char* name) {
  for (auto& s : suites) {
    if (s.rfc == rfc && s.section == section && s.name == name) return s;
  }
  suites.push_back(SuiteResult{rfc, section, name, 0, 0, 0, 0});
  return suites.back();
}

void Registry::check(SuiteResult& s, bool ok, const char* label, int line,
                     bool negative) {
  ++s.checks;
  if (negative) {
    ++s.negative;
    negativeLabels.push_back(s.rfc + " " + s.section + " :: " + label +
                             " (line " + std::to_string(line) + ")");
  }
  if (ok) {
    ++s.pass;
  } else {
    ++s.fail;
    failures.push_back(s.name + " :: " + label + " (line " +
                       std::to_string(line) + ")");
    std::fprintf(stderr, "CONFORMANCE FAIL [%s %s] %s at line %d\n",
                 s.rfc.c_str(), s.section.c_str(), label, line);
  }
}

}
}

int main(int argc, char** argv) {
  using namespace croak::conformance;
  Registry reg;
  addQuic(reg);
  addCompression(reg);
  addFraming(reg);

  int checks = 0, pass = 0, fail = 0, negative = 0;
  for (const auto& s : reg.suites) {
    checks += s.checks;
    pass += s.pass;
    fail += s.fail;
    negative += s.negative;
  }
  if (argc > 1) {
    auto esc = [](const std::string& s) {
      std::string r;
      for (char c : s) {
        if (c == '"' || c == '\\') r.push_back('\\');
        r.push_back(c);
      }
      return r;
    };
    std::ofstream out(argv[1]);
    out << "{\n  \"checks\": " << checks << ",\n  \"pass\": " << pass
        << ",\n  \"fail\": " << fail << ",\n  \"negative\": " << negative
        << ",\n  \"suites\": [\n";
    for (size_t i = 0; i < reg.suites.size(); ++i) {
      const auto& s = reg.suites[i];
      out << "    {\"rfc\": \"" << esc(s.rfc) << "\", \"section\": \"" << esc(s.section)
          << "\", \"name\": \"" << esc(s.name) << "\", \"checks\": " << s.checks
          << ", \"pass\": " << s.pass << ", \"fail\": " << s.fail
          << ", \"negative\": " << s.negative << "}"
          << (i + 1 < reg.suites.size() ? "," : "") << "\n";
    }
    out << "  ],\n  \"negativeChecks\": [\n";
    for (size_t i = 0; i < reg.negativeLabels.size(); ++i) {
      out << "    \"" << esc(reg.negativeLabels[i]) << "\""
          << (i + 1 < reg.negativeLabels.size() ? "," : "") << "\n";
    }
    out << "  ]\n}\n";
  }
  std::printf("conformance_vectors: %d/%d checks passed (%d negative-case checks)\n",
              pass, checks, negative);
  for (const auto& f : reg.failures) std::printf("  FAIL %s\n", f.c_str());
  return fail == 0 ? 0 : 1;
}
