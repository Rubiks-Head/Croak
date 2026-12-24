#pragma once

#include "croak/buffer.h"
#include <string>
#include <vector>

namespace croak {
namespace conformance {

struct SuiteResult {
  std::string rfc;
  std::string section;
  std::string name;
  int checks = 0;
  int pass = 0;
  int fail = 0;
  int negative = 0;
};

struct Registry {
  std::vector<SuiteResult> suites;
  std::vector<std::string> failures;
  std::vector<std::string> negativeLabels;

  SuiteResult& suite(const char* rfc, const char* section, const char* name);
  void check(SuiteResult& s, bool ok, const char* label, int line,
             bool negative = false);
};

#define VCHECK(reg, s, expr, negative) \
  (reg).check((s), static_cast<bool>(expr), #expr, __LINE__, (negative))

void addQuic(Registry& reg);
void addCompression(Registry& reg);
void addFraming(Registry& reg);

Bytes hex(const char* text);
std::string toHex(const Bytes& bytes);

}
}
