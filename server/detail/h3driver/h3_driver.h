#pragma once

#include "detail/egress.h"
#include <cstdint>
#include <memory>
#include <string>

namespace croak {
namespace relay {
namespace h3driver {

struct H3DriverOptions {
  bool verify = true;
  std::string caPem;
  uint32_t handshakeTimeoutMs = 1400;
  uint32_t waitMs = 2;
};

H3Driver makeH3Driver(std::shared_ptr<SharedTls> tls, const H3DriverOptions& opts = {});
H3Driver makeH3Driver(SharedTls& tls, const H3DriverOptions& opts = {});

}
}
}
