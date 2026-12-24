#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace croak {
namespace experimental {

enum class FeatureFlag : uint32_t {
  None = 0,
  PQ_TLS = 1u << 0,
  ZERO_RTT = 1u << 1,
  HTTP3_DATAGRAMS = 1u << 2,
  WEBTRANSPORT = 1u << 3,
  ADAPTIVE_H3 = 1u << 4,
  SIMD_CRYPTO = 1u << 5,
  BROTLI_ZSTD = 1u << 6,
  DOH_FALLBACK = 1u << 7,
  QUIC_MULTIPATH = 1u << 8,
  All = (1u << 9) - 1,
};

constexpr uint32_t maskOf(FeatureFlag f) { return static_cast<uint32_t>(f); }
constexpr FeatureFlag operator|(FeatureFlag a, FeatureFlag b) {
  return static_cast<FeatureFlag>(maskOf(a) | maskOf(b));
}
constexpr FeatureFlag operator&(FeatureFlag a, FeatureFlag b) {
  return static_cast<FeatureFlag>(maskOf(a) & maskOf(b));
}
constexpr FeatureFlag operator~(FeatureFlag a) {
  return static_cast<FeatureFlag>(~maskOf(a) & maskOf(FeatureFlag::All));
}

struct FlagInfo {
  FeatureFlag flag;
  const char* name;
  const char* description;
};

const std::vector<FlagInfo>& flagRegistry();
std::string normalizeFlagName(const std::string& name);
bool flagFromName(const std::string& name, FeatureFlag& out);
const char* flagName(FeatureFlag flag);
bool hasFlag(uint32_t mask, FeatureFlag flag);
bool validMask(uint32_t mask);

enum class FlagSource { Default, Config, Environment, Api };
const char* sourceName(FlagSource source);

struct FlagState {
  FlagInfo info;
  bool enabled = false;
  FlagSource source = FlagSource::Default;
};

class FeatureFlags {
 public:
  static constexpr const char* kEnvList = "CROAK_EXPERIMENTAL";
  static constexpr const char* kEnvPrefix = "CROAK_EXP_";

  FeatureFlags();
  explicit FeatureFlags(const std::string& tsConfig, std::string* error = nullptr);

  bool isEnabled(FeatureFlag flag) const;
  bool isEnabled(const std::string& name) const;
  uint32_t mask() const { return mask_.load(std::memory_order_acquire); }

  void enable(FeatureFlag flag);
  void disable(FeatureFlag flag);
  void set(FeatureFlag flag, bool on);
  void setMask(uint32_t mask);
  void reset();

  bool parseFlagList(const std::string& text, std::string* error = nullptr);

  bool parseConfig(const std::string& text, std::string* error = nullptr);

  bool applyEnvironment(std::string* error = nullptr);

  bool applyEnvironment(const std::string& list,
                        const std::vector<std::pair<std::string, std::string>>& perFlag,
                        std::string* error = nullptr);

  std::vector<FlagState> snapshot() const;
  std::string diagnosticsText() const;
  std::string diagnosticsJson() const;
  std::string lastError() const;

 private:
  void commit(uint32_t mask, const std::vector<FlagSource>& sources);

  std::atomic<uint32_t> mask_{0};
  mutable std::mutex mu_;
  std::vector<FlagSource> sources_;
  std::string lastError_;
};

FeatureFlags& globalFeatureFlags();

std::string escapeJson(const std::string& s);

}
}

extern "C" {

int croak_experimental_flag_from_name(const char* name, uint32_t* bitOut);
int croak_experimental_is_enabled(uint32_t flagBit);
int croak_experimental_enable(uint32_t flagBit);
int croak_experimental_disable(uint32_t flagBit);
uint32_t croak_experimental_mask(void);
int croak_experimental_parse_config(const char* text, char* errorOut, size_t errorCap);
int croak_experimental_parse_env(const char* list, char* errorOut, size_t errorCap);

size_t croak_experimental_diagnostics_json(char* out, size_t cap);

}
