#pragma once
#include "plugins/plugin_abi.h"
#include <memory>
#include <string>
#include <vector>

namespace croak {
namespace plugins {

namespace detail {
struct RegistryState;
struct DynamicModule;
}

enum class LoadStatus {
  Ok,
  Disabled,
  InvalidPath,
  UnsupportedAbi,
  LoadFailed,
  RegisterFailed,
};

inline const char* loadStatusName(LoadStatus s) {
  switch (s) {
    case LoadStatus::Ok: return "ok";
    case LoadStatus::Disabled: return "disabled";
    case LoadStatus::InvalidPath: return "invalid-path";
    case LoadStatus::UnsupportedAbi: return "unsupported-abi";
    case LoadStatus::LoadFailed: return "load-failed";
    case LoadStatus::RegisterFailed: return "register-failed";
  }
  return "unknown";
}

class PluginRegistry {
 public:
  PluginRegistry();
  explicit PluginRegistry(uint32_t featureFlags);
  ~PluginRegistry();

  PluginRegistry(const PluginRegistry&) = delete;
  PluginRegistry& operator=(const PluginRegistry&) = delete;

  bool registerPlugin(std::shared_ptr<TransportPlugin> plugin, std::string& error);
  bool unregister(const std::string& name, std::string& error);
  std::shared_ptr<TransportPlugin> get(const std::string& name) const;
  bool contains(const std::string& name) const;
  size_t size() const;
  std::vector<PluginDescriptor> list() const;
  std::vector<std::string> loadOrder() const;

  uint32_t featureFlags() const;
  void enableFeature(PluginFeatureFlag flag);
  void disableFeature(PluginFeatureFlag flag);
  std::string lastError() const;

  static std::vector<PluginDescriptor> builtinDescriptors();
  bool registerBuiltins(std::string& error);

  static bool validateModule(const CroakPluginModuleV1& module, std::string& error);
  static const CroakPluginModuleV1* handshake(const CroakPluginHostV1& host,
                                              CroakPluginEntryFn entry,
                                              std::string& error);

  LoadStatus loadAbiModule(CroakPluginEntryFn entry, std::string& error);

  LoadStatus loadDynamicModule(const std::string& path, std::string& error);
  bool unloadDynamicModule(const std::string& path, std::string& error);
  size_t loadedModuleCount() const;
  void setTrustedDirectory(const std::string& dir);

 private:
  std::shared_ptr<detail::RegistryState> state_;
};

std::unique_ptr<TransportPlugin> makeBoringTlsPlugin();
std::unique_ptr<TransportPlugin> makeCgt1WsPlugin();
std::unique_ptr<TransportPlugin> makeQuicH3Plugin();
std::unique_ptr<TransportPlugin> makeWebTransportRelayPlugin();
std::unique_ptr<TransportPlugin> makeSampleCustomPlugin();

}
}
