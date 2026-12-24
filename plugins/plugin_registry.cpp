#include "plugins/detail/core/registry_state.h"
#include "plugins/detail/builtins/builtin_spec.h"
#include <algorithm>
#include <set>

namespace croak {
namespace plugins {
namespace {

void hostLog(const char*, void*) {}

std::vector<PluginDescriptor> builtinSpecs() {
  using C = PluginCapability;
  const uint64_t tls = static_cast<uint64_t>(C::TlsSession) | static_cast<uint64_t>(C::HttpSession);
  const uint64_t cgt = static_cast<uint64_t>(C::ByteTransport) | static_cast<uint64_t>(C::WebSocket) |
                       static_cast<uint64_t>(C::Relay);
  const uint64_t h3 = static_cast<uint64_t>(C::TlsSession) | static_cast<uint64_t>(C::HttpSession) |
                      static_cast<uint64_t>(C::Quic) | static_cast<uint64_t>(C::Datagram);
  const uint64_t wt = static_cast<uint64_t>(C::ByteTransport) | static_cast<uint64_t>(C::Quic) |
                      static_cast<uint64_t>(C::WebSocket) | static_cast<uint64_t>(C::Datagram) |
                      static_cast<uint64_t>(C::Relay);
  return {
      {detail::kBoringTlsName, detail::kBoringTlsVersion, tls, {},
       "Upstream BoringSSL TLS 1.2/1.3 + HTTP/1.1 engine"},
      {detail::kCgt1WsName, detail::kCgt1WsVersion, cgt, {},
       "CGT/1 WebSocket varint-framed byte transport"},
      {detail::kQuicH3Name, detail::kQuicH3Version, h3, {detail::kBoringTlsName},
       "QUIC v1 TLS handshake (SSL_QUIC_METHOD) + H3 frames"},
      {detail::kWebTransportRelayName, detail::kWebTransportRelayVersion, wt,
       {detail::kQuicH3Name, detail::kCgt1WsName},
       "WebTransport relay bridging WS/CGT1 and QUIC/H3"},
      {detail::kSampleCustomName, detail::kSampleCustomVersion,
       static_cast<uint64_t>(C::ByteTransport), {detail::kBoringTlsName},
       "Sample custom transport plugin (tag-framed echo)"},
  };
}

}

namespace detail {

bool RegistryState::registerLocked(std::shared_ptr<TransportPlugin> plugin,
                                   const std::string& modulePath, std::string& error) {
  if (!plugin) { error = "null plugin"; lastError = error; return false; }
  const std::string name = plugin->name();
  if (name.empty() || name.size() > 64) { error = "invalid plugin name"; lastError = error; return false; }
  if (plugin->version() == 0) { error = "invalid plugin version"; lastError = error; return false; }
  const uint64_t caps = plugin->capabilities();
  if (caps == 0) { error = "plugin declares no capabilities"; lastError = error; return false; }
  if (hasCapability(caps, PluginCapability::Experimental) &&
      !(flags & static_cast<uint32_t>(PluginFeatureFlag::AllowExperimental))) {
    error = "experimental plugin rejected (enable AllowExperimental)";
    lastError = error;
    return false;
  }
  if (plugins.count(name) != 0 &&
      !(flags & static_cast<uint32_t>(PluginFeatureFlag::AllowOverride))) {
    error = "duplicate plugin: " + name;
    lastError = error;
    return false;
  }
  const std::vector<std::string> deps = plugin->dependencies();
  if (flags & static_cast<uint32_t>(PluginFeatureFlag::StrictDependencies)) {
    for (const std::string& dep : deps) {
      if (dep == name) { error = "self-dependency: " + name; lastError = error; return false; }
      if (plugins.count(dep) == 0) {
        error = "missing dependency '" + dep + "' for " + name;
        lastError = error;
        return false;
      }
    }
  }
  std::string reason;
  if (!plugin->healthCheck(reason)) {
    error = "health check failed for " + name + ": " + reason;
    lastError = error;
    return false;
  }
  plugins[name] = Entry{std::move(plugin), nextSeq++, modulePath};
  lastError.clear();
  return true;
}

std::vector<PluginDescriptor> RegistryState::listLocked() const {
  std::vector<PluginDescriptor> out;
  out.reserve(plugins.size());
  for (const std::string& name : orderLocked()) {
    const Entry& e = plugins.at(name);
    out.push_back({e.plugin->name(), e.plugin->version(), e.plugin->capabilities(),
                   e.plugin->dependencies(), e.plugin->description()});
  }
  return out;
}

std::vector<std::string> RegistryState::orderLocked() const {
  std::vector<const Entry*> nodes;
  nodes.reserve(plugins.size());
  for (const auto& kv : plugins) nodes.push_back(&kv.second);
  std::sort(nodes.begin(), nodes.end(),
            [](const Entry* a, const Entry* b) { return a->seq < b->seq; });

  std::set<std::string> emitted;
  std::vector<std::string> order;
  order.reserve(nodes.size());
  bool progress = true;
  while (progress && order.size() < nodes.size()) {
    progress = false;
    for (const Entry* e : nodes) {
      if (emitted.count(e->plugin->name()) != 0) continue;
      bool ready = true;
      for (const std::string& dep : e->plugin->dependencies()) {
        if (plugins.count(dep) != 0 && emitted.count(dep) == 0) { ready = false; break; }
      }
      if (ready) {
        emitted.insert(e->plugin->name());
        order.push_back(e->plugin->name());
        progress = true;
      }
    }
  }
  for (const Entry* e : nodes) {
    if (emitted.count(e->plugin->name()) == 0) order.push_back(e->plugin->name());
  }
  return order;
}

}

PluginRegistry::PluginRegistry() : state_(std::make_shared<detail::RegistryState>()) {}
PluginRegistry::PluginRegistry(uint32_t featureFlags)
    : state_(std::make_shared<detail::RegistryState>()) {
  state_->flags = featureFlags;
}
PluginRegistry::~PluginRegistry() = default;

bool PluginRegistry::registerPlugin(std::shared_ptr<TransportPlugin> plugin, std::string& error) {
  std::lock_guard<std::mutex> lock(state_->mu);
  return state_->registerLocked(std::move(plugin), "", error);
}

bool PluginRegistry::unregister(const std::string& name, std::string& error) {
  std::lock_guard<std::mutex> lock(state_->mu);
  const auto it = state_->plugins.find(name);
  if (it == state_->plugins.end()) {
    error = "plugin not found: " + name;
    state_->lastError = error;
    return false;
  }
  if (state_->flags & static_cast<uint32_t>(PluginFeatureFlag::StrictDependencies)) {
    for (const auto& kv : state_->plugins) {
      const auto deps = kv.second.plugin->dependencies();
      if (std::find(deps.begin(), deps.end(), name) != deps.end()) {
        error = "cannot unregister '" + name + "': required by '" + kv.first + "'";
        state_->lastError = error;
        return false;
      }
    }
  }
  state_->plugins.erase(it);
  state_->lastError.clear();
  return true;
}

std::shared_ptr<TransportPlugin> PluginRegistry::get(const std::string& name) const {
  std::lock_guard<std::mutex> lock(state_->mu);
  const auto it = state_->plugins.find(name);
  return it == state_->plugins.end() ? nullptr : it->second.plugin;
}

bool PluginRegistry::contains(const std::string& name) const {
  std::lock_guard<std::mutex> lock(state_->mu);
  return state_->plugins.count(name) != 0;
}

size_t PluginRegistry::size() const {
  std::lock_guard<std::mutex> lock(state_->mu);
  return state_->plugins.size();
}

std::vector<PluginDescriptor> PluginRegistry::list() const {
  std::lock_guard<std::mutex> lock(state_->mu);
  return state_->listLocked();
}

std::vector<std::string> PluginRegistry::loadOrder() const {
  std::lock_guard<std::mutex> lock(state_->mu);
  return state_->orderLocked();
}

uint32_t PluginRegistry::featureFlags() const {
  std::lock_guard<std::mutex> lock(state_->mu);
  return state_->flags;
}

void PluginRegistry::enableFeature(PluginFeatureFlag flag) {
  std::lock_guard<std::mutex> lock(state_->mu);
  state_->flags |= static_cast<uint32_t>(flag);
}

void PluginRegistry::disableFeature(PluginFeatureFlag flag) {
  std::lock_guard<std::mutex> lock(state_->mu);
  state_->flags &= ~static_cast<uint32_t>(flag);
}

std::string PluginRegistry::lastError() const {
  std::lock_guard<std::mutex> lock(state_->mu);
  return state_->lastError;
}

std::vector<PluginDescriptor> PluginRegistry::builtinDescriptors() { return builtinSpecs(); }

bool PluginRegistry::registerBuiltins(std::string& error) {
  struct Factory { const char* name; std::unique_ptr<TransportPlugin> (*fn)(); };
  const Factory factories[] = {
      {detail::kBoringTlsName, makeBoringTlsPlugin},
      {detail::kCgt1WsName, makeCgt1WsPlugin},
      {detail::kQuicH3Name, makeQuicH3Plugin},
      {detail::kWebTransportRelayName, makeWebTransportRelayPlugin},
      {detail::kSampleCustomName, makeSampleCustomPlugin},
  };
  for (const Factory& f : factories) {
    if (!registerPlugin(f.fn(), error)) return false;
  }
  return true;
}

bool PluginRegistry::validateModule(const CroakPluginModuleV1& module, std::string& error) {
  if (module.magic != kAbiMagic) { error = "ABI magic mismatch"; return false; }
  if (module.abi_version != kAbiVersion) {
    error = "unsupported ABI version " + std::to_string(module.abi_version) +
            " (expected " + std::to_string(kAbiVersion) + ")";
    return false;
  }
  if (module.size < sizeof(CroakPluginModuleV1)) { error = "ABI struct size too small"; return false; }
  if (module.host_abi_version != kAbiVersion) { error = "module host ABI version mismatch"; return false; }
  if (!module.abi_check || !module.enumerate || !module.destroy) {
    error = "missing required ABI entry points";
    return false;
  }
  if (!module.abi_check(kAbiVersion, static_cast<uint32_t>(sizeof(CroakPluginHostV1)))) {
    error = "module rejected host ABI handshake";
    return false;
  }
  return true;
}

const CroakPluginModuleV1* PluginRegistry::handshake(const CroakPluginHostV1& host,
                                                     CroakPluginEntryFn entry,
                                                     std::string& error) {
  if (!entry) { error = "missing module entry symbol"; return nullptr; }
  if (host.magic != kAbiMagic || host.abi_version != kAbiVersion ||
      host.size < sizeof(CroakPluginHostV1)) {
    error = "invalid host ABI descriptor";
    return nullptr;
  }
  const CroakPluginModuleV1* module = entry(&host);
  if (!module) { error = "module refused ABI handshake"; return nullptr; }
  if (!validateModule(*module, error)) return nullptr;
  return module;
}

LoadStatus PluginRegistry::loadAbiModule(CroakPluginEntryFn entry, std::string& error) {
  const CroakPluginHostV1 host{kAbiMagic, kAbiVersion,
                               static_cast<uint32_t>(sizeof(CroakPluginHostV1)), hostLog, nullptr};
  const CroakPluginModuleV1* module = handshake(host, entry, error);
  if (!module) return LoadStatus::UnsupportedAbi;

  TransportPlugin* raw[kMaxDynamicPlugins] = {};
  const size_t count = module->enumerate(raw, kMaxDynamicPlugins);
  if (count == 0 || count > kMaxDynamicPlugins) {
    error = "module returned invalid plugin count";
    return LoadStatus::UnsupportedAbi;
  }

  std::vector<std::shared_ptr<TransportPlugin>> owned;
  owned.reserve(count);
  for (size_t i = 0; i < count; ++i) {
    if (!raw[i]) { error = "module returned null plugin"; return LoadStatus::RegisterFailed; }
    owned.push_back(std::shared_ptr<TransportPlugin>(raw[i], [module](TransportPlugin* p) {
      module->destroy(p);
    }));
  }

  std::vector<std::string> registered;
  {
    std::lock_guard<std::mutex> lock(state_->mu);
    for (auto& p : owned) {
      if (!state_->registerLocked(p, "", error)) {
        for (const std::string& name : registered) state_->plugins.erase(name);
        return LoadStatus::RegisterFailed;
      }
      registered.push_back(p->name());
    }
  }
  return LoadStatus::Ok;
}

}
}
