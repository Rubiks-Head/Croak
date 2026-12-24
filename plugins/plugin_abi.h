#pragma once

#include "croak/engine.h"
#include "croak/http.h"
#include "croak/quic.h"
#include "croak/tls.h"
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace croak {
namespace plugins {

constexpr uint32_t kAbiMagic = 0x43504C47u;
constexpr uint32_t kAbiVersion = 1u;
constexpr size_t kMaxDynamicPlugins = 16;
constexpr const char* kPluginEntrySymbol = "croak_plugin_abi_v1";

enum class PluginCapability : uint64_t {
  None = 0,
  ByteTransport = 1ull << 0,
  TlsSession = 1ull << 1,
  HttpSession = 1ull << 2,
  Quic = 1ull << 3,
  WebSocket = 1ull << 4,
  Datagram = 1ull << 5,
  Relay = 1ull << 6,
  Experimental = 1ull << 7,
};

inline bool hasCapability(uint64_t caps, PluginCapability cap) {
  return (caps & static_cast<uint64_t>(cap)) != 0;
}

enum class PluginFeatureFlag : uint32_t {
  None = 0,
  StrictDependencies = 1u << 0,
  AllowDynamicLoad = 1u << 1,
  AllowExperimental = 1u << 2,
  AllowOverride = 1u << 3,
};
constexpr uint32_t kDefaultFeatureFlags = static_cast<uint32_t>(PluginFeatureFlag::StrictDependencies);

constexpr uint32_t makeVersion(uint16_t major, uint8_t minor, uint8_t patch) {
  return (static_cast<uint32_t>(major) << 16) | (static_cast<uint32_t>(minor) << 8) | patch;
}
inline std::string versionString(uint32_t v) {
  return std::to_string(v >> 16) + "." + std::to_string((v >> 8) & 0xff) + "." +
         std::to_string(v & 0xff);
}

struct PluginContext {
  uint32_t abiVersion = kAbiVersion;
  std::string host = "croak";
  uint32_t featureFlags = kDefaultFeatureFlags;
};

struct PluginDescriptor {
  std::string name;
  uint32_t version = 0;
  uint64_t capabilities = 0;
  std::vector<std::string> dependencies;
  std::string description;
};

class HttpSession {
 public:
  virtual ~HttpSession() = default;
  virtual bool connect(const croak::TlsOptions& opts, std::string& error) = 0;
  virtual croak::EngineResult request(const croak::HttpRequest& req) = 0;
  virtual std::string protocol() const = 0;
};

class TransportPlugin {
 public:
  virtual ~TransportPlugin() = default;
  virtual std::string name() const = 0;
  virtual uint32_t version() const = 0;
  virtual uint64_t capabilities() const = 0;
  virtual std::vector<std::string> dependencies() const = 0;
  virtual std::string description() const = 0;
  virtual std::unique_ptr<croak::ByteTransport> makeByteTransport(
      const PluginContext& ctx, croak::ByteTransport& upstream) = 0;
  virtual std::unique_ptr<croak::TlsSession> makeTlsSession(
      croak::ByteTransport& transport) = 0;
  virtual std::unique_ptr<HttpSession> makeHttpSession(
      croak::ByteTransport& transport) = 0;
  virtual bool healthCheck(std::string& reason) const = 0;
};

extern "C" {

struct CroakPluginHostV1 {
  uint32_t magic;
  uint32_t abi_version;
  uint32_t size;
  void (*log)(const char* message, void* user_data);
  void* user_data;
};

struct CroakPluginModuleV1 {
  uint32_t magic;
  uint32_t abi_version;
  uint32_t size;
  uint32_t host_abi_version;
  bool (*abi_check)(uint32_t host_abi_version, uint32_t host_struct_size);
  size_t (*enumerate)(TransportPlugin** out, size_t capacity);
  void (*destroy)(TransportPlugin* plugin);
};

using CroakPluginEntryFn = const CroakPluginModuleV1* (*)(const CroakPluginHostV1* host);

}

}
}
