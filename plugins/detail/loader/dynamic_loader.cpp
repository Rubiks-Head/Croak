#include "plugins/detail/core/registry_state.h"
#include <algorithm>
#include <cctype>
#include <filesystem>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <dlfcn.h>
#endif

namespace croak {
namespace plugins {
namespace {

namespace fs = std::filesystem;

void closeLibrary(void* handle) {
  if (!handle) return;
#ifdef _WIN32
  FreeLibrary(static_cast<HMODULE>(handle));
#else
  dlclose(handle);
#endif
}

std::shared_ptr<void> openLibrary(const std::string& path, std::string& error) {
#ifdef _WIN32
  HMODULE h = LoadLibraryA(path.c_str());
  if (!h) { error = "LoadLibraryA failed for " + path; return nullptr; }
  return std::shared_ptr<void>(static_cast<void*>(h), closeLibrary);
#else
  void* h = dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
  if (!h) { error = std::string("dlopen failed: ") + (dlerror() ? dlerror() : "unknown"); return nullptr; }
  return std::shared_ptr<void>(h, closeLibrary);
#endif
}

CroakPluginEntryFn resolveEntry(void* handle) {
#ifdef _WIN32
  return reinterpret_cast<CroakPluginEntryFn>(
      GetProcAddress(static_cast<HMODULE>(handle), kPluginEntrySymbol));
#else
  return reinterpret_cast<CroakPluginEntryFn>(dlsym(handle, kPluginEntrySymbol));
#endif
}

bool validExtension(const std::string& path) {
  std::string ext = fs::path(path).extension().string();
  std::transform(ext.begin(), ext.end(), ext.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
#ifdef _WIN32
  return ext == ".dll";
#else
  return ext == ".so" || ext == ".dylib";
#endif
}

bool insideDirectory(const std::string& dir, const std::string& path) {
  const fs::path root = fs::absolute(dir).lexically_normal();
  const fs::path target = fs::absolute(path).lexically_normal();
  auto r = root.begin();
  auto t = target.begin();
  for (; r != root.end(); ++r, ++t) {
    if (t == target.end() || *r != *t) return false;
  }
  return true;
}

void hostLog(const char*, void*) {}

}

LoadStatus PluginRegistry::loadDynamicModule(const std::string& path, std::string& error) {
  {
    std::lock_guard<std::mutex> lock(state_->mu);
    if (!(state_->flags & static_cast<uint32_t>(PluginFeatureFlag::AllowDynamicLoad))) {
      error = "dynamic module loading disabled (enable AllowDynamicLoad)";
      state_->lastError = error;
      return LoadStatus::Disabled;
    }
    if (!state_->trustedDir.empty() && !insideDirectory(state_->trustedDir, path)) {
      error = "plugin path outside trusted directory: " + path;
      state_->lastError = error;
      return LoadStatus::InvalidPath;
    }
  }
  if (path.empty() || !validExtension(path) || !fs::is_regular_file(path)) {
    error = "invalid plugin module path: " + path;
    std::lock_guard<std::mutex> lock(state_->mu);
    state_->lastError = error;
    return LoadStatus::InvalidPath;
  }

  auto keepAlive = openLibrary(path, error);
  if (!keepAlive) {
    std::lock_guard<std::mutex> lock(state_->mu);
    state_->lastError = error;
    return LoadStatus::LoadFailed;
  }
  const CroakPluginEntryFn entry = resolveEntry(keepAlive.get());
  if (!entry) {
    error = std::string("missing ABI entry symbol ") + kPluginEntrySymbol + " in " + path;
    std::lock_guard<std::mutex> lock(state_->mu);
    state_->lastError = error;
    return LoadStatus::UnsupportedAbi;
  }

  const CroakPluginHostV1 host{kAbiMagic, kAbiVersion,
                               static_cast<uint32_t>(sizeof(CroakPluginHostV1)), hostLog, nullptr};
  const CroakPluginModuleV1* module = handshake(host, entry, error);
  if (!module) {
    std::lock_guard<std::mutex> lock(state_->mu);
    state_->lastError = error;
    return LoadStatus::UnsupportedAbi;
  }

  TransportPlugin* raw[kMaxDynamicPlugins] = {};
  const size_t count = module->enumerate(raw, kMaxDynamicPlugins);
  if (count == 0 || count > kMaxDynamicPlugins) {
    error = "module returned invalid plugin count";
    std::lock_guard<std::mutex> lock(state_->mu);
    state_->lastError = error;
    return LoadStatus::UnsupportedAbi;
  }

  std::vector<std::shared_ptr<TransportPlugin>> owned;
  owned.reserve(count);
  for (size_t i = 0; i < count; ++i) {
    if (!raw[i]) {
      error = "module returned null plugin";
      std::lock_guard<std::mutex> lock(state_->mu);
      state_->lastError = error;
      return LoadStatus::RegisterFailed;
    }
    owned.push_back(std::shared_ptr<TransportPlugin>(raw[i],
        [module, keepAlive](TransportPlugin* p) { module->destroy(p); }));
  }

  std::vector<std::string> registered;
  {
    std::lock_guard<std::mutex> lock(state_->mu);
    for (auto& plugin : owned) {
      if (!state_->registerLocked(plugin, path, error)) {
        for (const std::string& name : registered) state_->plugins.erase(name);
        return LoadStatus::RegisterFailed;
      }
      registered.push_back(plugin->name());
    }
    auto rec = std::make_unique<detail::DynamicModule>();
    rec->path = path;
    rec->handle = keepAlive.get();
    rec->keepAlive = keepAlive;
    rec->abi = *module;
    rec->pluginNames = registered;
    state_->modules.push_back(std::move(rec));
    state_->lastError.clear();
  }
  return LoadStatus::Ok;
}

bool PluginRegistry::unloadDynamicModule(const std::string& path, std::string& error) {
  std::lock_guard<std::mutex> lock(state_->mu);
  const auto it = std::find_if(state_->modules.begin(), state_->modules.end(),
                               [&path](const auto& m) { return m->path == path; });
  if (it == state_->modules.end()) {
    error = "dynamic module not loaded: " + path;
    state_->lastError = error;
    return false;
  }
  for (const std::string& name : (*it)->pluginNames) {
    if (state_->plugins.count(name) != 0) {
      error = "cannot unload " + path + ": plugin '" + name + "' still registered";
      state_->lastError = error;
      return false;
    }
  }
  state_->modules.erase(it);
  state_->lastError.clear();
  return true;
}

size_t PluginRegistry::loadedModuleCount() const {
  std::lock_guard<std::mutex> lock(state_->mu);
  return state_->modules.size();
}

void PluginRegistry::setTrustedDirectory(const std::string& dir) {
  std::lock_guard<std::mutex> lock(state_->mu);
  state_->trustedDir = dir;
}

}
}
