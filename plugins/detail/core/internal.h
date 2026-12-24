#pragma once
#include "plugins/plugin_abi.h"

namespace croak {
namespace plugins {
namespace detail {

std::unique_ptr<croak::ByteTransport> makeCgt1Transport(croak::ByteTransport& upstream);
std::unique_ptr<croak::ByteTransport> makeWtRelayTransport(croak::ByteTransport& upstream);
std::unique_ptr<croak::ByteTransport> makeSampleCustomTransport(croak::ByteTransport& upstream);

std::unique_ptr<croak::TlsSession> makeBoringTlsSession(croak::ByteTransport& transport);
std::unique_ptr<croak::TlsSession> makeQuicTlsSession(croak::ByteTransport& transport);

std::unique_ptr<HttpSession> makeBoringHttpSession(croak::ByteTransport& transport);
std::unique_ptr<HttpSession> makeH3HttpSession(std::unique_ptr<croak::TlsSession> tls);
inline std::unique_ptr<HttpSession> makeH3HttpSession(croak::ByteTransport& transport) {
  return makeH3HttpSession(makeQuicTlsSession(transport));
}

class PluginBase : public TransportPlugin {
 public:
  std::unique_ptr<croak::ByteTransport> makeByteTransport(
      const PluginContext&, croak::ByteTransport&) override {
    return nullptr;
  }
  std::unique_ptr<croak::TlsSession> makeTlsSession(croak::ByteTransport&) override {
    return nullptr;
  }
  std::unique_ptr<HttpSession> makeHttpSession(croak::ByteTransport&) override {
    return nullptr;
  }
};

}
}
}
