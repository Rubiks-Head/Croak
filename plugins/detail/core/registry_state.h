#pragma once
#include "plugins/plugin_registry.h"
#include <map>
#include <mutex>
#include <vector>

namespace croak {
namespace plugins {
namespace detail {

struct DynamicModule {
  std::string path;
  void* handle = nullptr;
  std::shared_ptr<void> keepAlive;
  CroakPluginModuleV1 abi{};
  std::vector<std::string> pluginNames;
};

struct RegistryState {
  struct Entry {
    std::shared_ptr<TransportPlugin> plugin;
    uint64_t seq = 0;
    std::string modulePath;
  };

  mutable std::mutex mu;
  std::map<std::string, Entry> plugins;
  std::vector<std::unique_ptr<DynamicModule>> modules;
  uint64_t nextSeq = 1;
  uint32_t flags = kDefaultFeatureFlags;
  std::string trustedDir;
  std::string lastError;

  bool registerLocked(std::shared_ptr<TransportPlugin> plugin,
                      const std::string& modulePath, std::string& error);
  std::vector<PluginDescriptor> listLocked() const;
  std::vector<std::string> orderLocked() const;
};

}
}
}
