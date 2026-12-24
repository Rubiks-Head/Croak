
#include "plugins/plugin_abi.h"

#if defined(_WIN32)
#define CROAK_MODULE_EXPORT extern "C" __declspec(dllexport)
#else
#define CROAK_MODULE_EXPORT extern "C" __attribute__((visibility("default")))
#endif

namespace {

namespace cp = croak::plugins;

const cp::CroakPluginModuleV1 kBadModule{
    cp::kAbiMagic,
    cp::kAbiVersion + 99u,
    static_cast<uint32_t>(sizeof(cp::CroakPluginModuleV1)),
    cp::kAbiVersion,
    nullptr,
    nullptr,
    nullptr,
};

}

CROAK_MODULE_EXPORT const croak::plugins::CroakPluginModuleV1* croak_plugin_abi_v1(
    const croak::plugins::CroakPluginHostV1*) {
  return &kBadModule;
}
