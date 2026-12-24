
#include "plugins/plugin_registry.h"

#if defined(_WIN32)
#define CROAK_MODULE_EXPORT extern "C" __declspec(dllexport)
#else
#define CROAK_MODULE_EXPORT extern "C" __attribute__((visibility("default")))
#endif

namespace {

namespace cp = croak::plugins;

bool abiCheck(uint32_t hostAbi, uint32_t hostSize) {
  return hostAbi == cp::kAbiVersion && hostSize >= sizeof(cp::CroakPluginHostV1);
}

size_t enumeratePlugins(cp::TransportPlugin** out, size_t capacity) {
  if (!out || capacity < 1) return 1;
  out[0] = cp::makeSampleCustomPlugin().release();
  return 1;
}

void destroyPlugin(cp::TransportPlugin* p) { delete p; }

const cp::CroakPluginModuleV1 kModule{
    cp::kAbiMagic,
    cp::kAbiVersion,
    static_cast<uint32_t>(sizeof(cp::CroakPluginModuleV1)),
    cp::kAbiVersion,
    abiCheck,
    enumeratePlugins,
    destroyPlugin,
};

}

CROAK_MODULE_EXPORT const croak::plugins::CroakPluginModuleV1* croak_plugin_abi_v1(
    const croak::plugins::CroakPluginHostV1* host) {
  if (!abiCheck(host ? host->abi_version : 0, host ? host->size : 0)) return nullptr;
  if (host->magic != croak::plugins::kAbiMagic) return nullptr;
  return &kModule;
}
