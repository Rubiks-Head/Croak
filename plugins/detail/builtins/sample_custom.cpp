#include "plugins/detail/builtins/builtin_spec.h"
#include "plugins/detail/core/internal.h"

namespace croak {
namespace plugins {
namespace {

class SampleCustomPlugin final : public detail::PluginBase {
 public:
  std::string name() const override { return detail::kSampleCustomName; }
  uint32_t version() const override { return detail::kSampleCustomVersion; }
  uint64_t capabilities() const override { return detail::kSampleCustomCaps; }
  std::vector<std::string> dependencies() const override {
    return {detail::kBoringTlsName};
  }
  std::string description() const override {
    return "Sample custom transport plugin (tag-framed echo)";
  }
  std::unique_ptr<croak::ByteTransport> makeByteTransport(
      const PluginContext&, croak::ByteTransport& up) override {
    return detail::makeSampleCustomTransport(up);
  }
  bool healthCheck(std::string& reason) const override {
    reason = "sample custom plugin ok";
    return true;
  }
};

}

std::unique_ptr<TransportPlugin> makeSampleCustomPlugin() {
  return std::make_unique<SampleCustomPlugin>();
}

}
}
