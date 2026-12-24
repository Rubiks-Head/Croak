#pragma once

#include <string>

namespace croak {
namespace relay {
namespace h3driver {

std::string systemRootPem(std::string& error);

class ScopedCertFile {
 public:
  explicit ScopedCertFile(const std::string& pemContent);
  ~ScopedCertFile();
  ScopedCertFile(const ScopedCertFile&) = delete;
  ScopedCertFile& operator=(const ScopedCertFile&) = delete;

 private:
  std::string prev_;
  std::string path_;
  bool hadPrev_ = false;
};

}
}
}
