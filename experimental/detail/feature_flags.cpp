#include "feature_flags.h"
#include "flag_parser.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace croak {
namespace experimental {

const std::vector<FlagInfo>& flagRegistry() {
  static const std::vector<FlagInfo> registry = {
      {FeatureFlag::PQ_TLS, "PQ_TLS", "Post-quantum / hybrid TLS key exchange"},
      {FeatureFlag::ZERO_RTT, "ZERO_RTT", "TLS 1.3 / QUIC 0-RTT early data"},
      {FeatureFlag::HTTP3_DATAGRAMS, "HTTP3_DATAGRAMS", "RFC 9221 HTTP/3 DATAGRAM frames"},
      {FeatureFlag::WEBTRANSPORT, "WEBTRANSPORT", "WebTransport over HTTP/3"},
      {FeatureFlag::ADAPTIVE_H3, "ADAPTIVE_H3", "Adaptive HTTP/3 connection selection"},
      {FeatureFlag::SIMD_CRYPTO, "SIMD_CRYPTO", "SIMD-accelerated crypto paths"},
      {FeatureFlag::BROTLI_ZSTD, "BROTLI_ZSTD", "Brotli / Zstd content codecs"},
      {FeatureFlag::DOH_FALLBACK, "DOH_FALLBACK", "DNS-over-HTTPS fallback resolver"},
      {FeatureFlag::QUIC_MULTIPATH, "QUIC_MULTIPATH", "QUIC multipath (RFC 9000 extension)"},
  };
  return registry;
}

std::string normalizeFlagName(const std::string& name) {
  size_t a = 0, b = name.size();
  while (a < b && std::isspace(static_cast<unsigned char>(name[a]))) ++a;
  while (b > a && std::isspace(static_cast<unsigned char>(name[b - 1]))) --b;
  std::string out;
  out.reserve(b - a);
  for (size_t i = a; i < b; ++i) {
    const char c = name[i];
    if (c == '-' || c == ' ') out += '_';
    else out += static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  }
  return out;
}

bool flagFromName(const std::string& name, FeatureFlag& out) {
  const std::string norm = normalizeFlagName(name);
  for (const auto& info : flagRegistry()) {
    if (norm == info.name) {
      out = info.flag;
      return true;
    }
  }
  return false;
}

const char* flagName(FeatureFlag flag) {
  for (const auto& info : flagRegistry()) {
    if (info.flag == flag) return info.name;
  }
  return nullptr;
}

bool hasFlag(uint32_t mask, FeatureFlag flag) { return (mask & maskOf(flag)) != 0; }
bool validMask(uint32_t mask) { return (mask & ~maskOf(FeatureFlag::All)) == 0; }

const char* sourceName(FlagSource source) {
  switch (source) {
    case FlagSource::Default: return "default";
    case FlagSource::Config: return "config";
    case FlagSource::Environment: return "env";
    case FlagSource::Api: return "api";
  }
  return "default";
}

std::string escapeJson(const std::string& s) {
  std::string out;
  out.reserve(s.size() + 2);
  for (unsigned char c : s) {
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (c < 0x20) {
          char buf[8];
          std::snprintf(buf, sizeof(buf), "\\u%04x", c);
          out += buf;
        } else {
          out += static_cast<char>(c);
        }
    }
  }
  return out;
}

FeatureFlags::FeatureFlags() : sources_(flagRegistry().size(), FlagSource::Default) {}

FeatureFlags::FeatureFlags(const std::string& tsConfig, std::string* error) : FeatureFlags() {
  parseConfig(tsConfig, error);
}

void FeatureFlags::commit(uint32_t mask, const std::vector<FlagSource>& sources) {
  std::lock_guard<std::mutex> lock(mu_);
  sources_ = sources;
  mask_.store(mask & maskOf(FeatureFlag::All), std::memory_order_release);
}

bool FeatureFlags::isEnabled(FeatureFlag flag) const {
  return hasFlag(mask_.load(std::memory_order_acquire), flag);
}

bool FeatureFlags::isEnabled(const std::string& name) const {
  FeatureFlag flag = FeatureFlag::None;
  return flagFromName(name, flag) && isEnabled(flag);
}

void FeatureFlags::enable(FeatureFlag flag) {
  std::lock_guard<std::mutex> lock(mu_);
  const size_t idx = detail::flagIndex(flag);
  if (idx >= sources_.size()) return;
  mask_.fetch_or(maskOf(flag), std::memory_order_acq_rel);
  sources_[idx] = FlagSource::Api;
}

void FeatureFlags::disable(FeatureFlag flag) {
  std::lock_guard<std::mutex> lock(mu_);
  const size_t idx = detail::flagIndex(flag);
  if (idx >= sources_.size()) return;
  mask_.fetch_and(~maskOf(flag), std::memory_order_acq_rel);
  sources_[idx] = FlagSource::Default;
}

void FeatureFlags::set(FeatureFlag flag, bool on) {
  if (on) enable(flag);
  else disable(flag);
}

void FeatureFlags::setMask(uint32_t mask) {
  std::vector<FlagSource> sources(flagRegistry().size(), FlagSource::Default);
  const uint32_t clean = mask & maskOf(FeatureFlag::All);
  for (const auto& info : flagRegistry()) {
    if (hasFlag(clean, info.flag)) sources[detail::flagIndex(info.flag)] = FlagSource::Api;
  }
  commit(clean, sources);
}

void FeatureFlags::reset() {
  commit(0, std::vector<FlagSource>(flagRegistry().size(), FlagSource::Default));
  std::lock_guard<std::mutex> lock(mu_);
  lastError_.clear();
}

bool FeatureFlags::parseFlagList(const std::string& text, std::string* error) {
  uint32_t candidate = 0;
  auto sources = std::vector<FlagSource>(flagRegistry().size(), FlagSource::Default);
  std::string err;
  if (!detail::applyListText(text, candidate, sources, FlagSource::Environment, &err)) {
    std::lock_guard<std::mutex> lock(mu_);
    lastError_ = err;
    if (error) *error = err;
    return false;
  }
  commit(candidate, sources);
  return true;
}

bool FeatureFlags::parseConfig(const std::string& text, std::string* error) {
  uint32_t candidate = 0;
  auto sources = std::vector<FlagSource>(flagRegistry().size(), FlagSource::Default);
  std::string err;
  if (!detail::parseConfigObject(text, candidate, sources, err)) {
    if (err.empty()) err = "invalid experimental config";
    std::lock_guard<std::mutex> lock(mu_);
    lastError_ = err;
    if (error) *error = err;
    return false;
  }
  commit(candidate, sources);
  return true;
}

bool FeatureFlags::applyEnvironment(std::string* error) {
  std::string list;
  if (const char* v = std::getenv(kEnvList)) list = v;
  std::vector<std::pair<std::string, std::string>> perFlag;
  for (const auto& info : flagRegistry()) {
    const std::string primary = std::string(kEnvPrefix) + info.name;
    const std::string alias = "CROAK_EXPERIMENTAL_" + std::string(info.name);
    if (const char* v = std::getenv(primary.c_str())) perFlag.emplace_back(info.name, v);
    else if (const char* v = std::getenv(alias.c_str())) perFlag.emplace_back(info.name, v);
  }
  return applyEnvironment(list, perFlag, error);
}

bool FeatureFlags::applyEnvironment(
    const std::string& list,
    const std::vector<std::pair<std::string, std::string>>& perFlag,
    std::string* error) {
  uint32_t candidate = 0;
  auto sources = std::vector<FlagSource>(flagRegistry().size(), FlagSource::Default);
  std::string err;
  if (!list.empty() &&
      !detail::applyListText(list, candidate, sources, FlagSource::Environment, &err)) {
    std::lock_guard<std::mutex> lock(mu_);
    lastError_ = err;
    if (error) *error = err;
    return false;
  }
  for (const auto& kv : perFlag) {
    FeatureFlag flag = FeatureFlag::None;
    if (!flagFromName(kv.first, flag)) {
      err = "unknown experimental flag '" + kv.first + "'";
      std::lock_guard<std::mutex> lock(mu_);
      lastError_ = err;
      if (error) *error = err;
      return false;
    }
    bool on = false;
    if (!detail::parseBoolToken(kv.second, on)) {
      err = "invalid value '" + kv.second + "' for " + kEnvPrefix + flagName(flag);
      std::lock_guard<std::mutex> lock(mu_);
      lastError_ = err;
      if (error) *error = err;
      return false;
    }
    detail::setBit(candidate, sources, flag, on, FlagSource::Environment);
  }
  commit(candidate, sources);
  return true;
}

std::vector<FlagState> FeatureFlags::snapshot() const {
  const uint32_t m = mask();
  std::lock_guard<std::mutex> lock(mu_);
  std::vector<FlagState> out;
  out.reserve(flagRegistry().size());
  for (size_t i = 0; i < flagRegistry().size(); ++i) {
    out.push_back({flagRegistry()[i], hasFlag(m, flagRegistry()[i].flag), sources_[i]});
  }
  return out;
}

std::string FeatureFlags::diagnosticsText() const {
  const auto states = snapshot();
  char hex[16];
  std::snprintf(hex, sizeof(hex), "%08x", mask());
  std::string out = "croak experimental v0.50.0-alpha mask=0x";
  out += hex;
  out += " (defaults: all off)\n";
  for (const auto& st : states) {
    out += "  ";
    out += st.info.name;
    out += "=";
    out += st.enabled ? "on" : "off";
    out += " [" + std::string(sourceName(st.source)) + ", bit=" +
           std::to_string(maskOf(st.info.flag)) + "] " + st.info.description + "\n";
  }
  const std::string err = lastError();
  if (!err.empty()) out += "  lastError: " + err + "\n";
  return out;
}

std::string FeatureFlags::diagnosticsJson() const {
  const auto states = snapshot();
  char hex[16];
  std::snprintf(hex, sizeof(hex), "0x%08x", mask());
  std::string out =
      "{\"version\":\"0.50.0-alpha\",\"mask\":" + std::to_string(mask()) +
      ",\"hexMask\":\"" + std::string(hex) +
      "\",\"envList\":\"" + kEnvList + "\",\"envPrefix\":\"" + kEnvPrefix +
      "\",\"lastError\":\"" + escapeJson(lastError()) + "\",\"flags\":[";
  for (size_t i = 0; i < states.size(); ++i) {
    const auto& st = states[i];
    if (i) out += ',';
    out += "{\"name\":\"" + std::string(st.info.name) +
           "\",\"bit\":" + std::to_string(maskOf(st.info.flag)) +
           ",\"enabled\":" + (st.enabled ? "true" : "false") +
           ",\"source\":\"" + sourceName(st.source) +
           "\",\"description\":\"" + escapeJson(st.info.description) + "\"}";
  }
  out += "]}";
  return out;
}

std::string FeatureFlags::lastError() const {
  std::lock_guard<std::mutex> lock(mu_);
  return lastError_;
}

FeatureFlags& globalFeatureFlags() {
  static FeatureFlags flags;
  return flags;
}

}
}

extern "C" {

using croak::experimental::FeatureFlag;
using croak::experimental::FeatureFlags;
using croak::experimental::flagFromName;
using croak::experimental::globalFeatureFlags;
using croak::experimental::maskOf;
using croak::experimental::validMask;

int croak_experimental_flag_from_name(const char* name, uint32_t* bitOut) {
  if (!name) return 0;
  FeatureFlag flag = FeatureFlag::None;
  if (!flagFromName(name, flag)) return 0;
  if (bitOut) *bitOut = maskOf(flag);
  return 1;
}

int croak_experimental_is_enabled(uint32_t flagBit) {
  if (!validMask(flagBit) || flagBit == 0) return 0;
  return globalFeatureFlags().isEnabled(static_cast<FeatureFlag>(flagBit)) ? 1 : 0;
}

int croak_experimental_enable(uint32_t flagBit) {
  if (!validMask(flagBit) || flagBit == 0) return -1;
  globalFeatureFlags().enable(static_cast<FeatureFlag>(flagBit));
  return 0;
}

int croak_experimental_disable(uint32_t flagBit) {
  if (!validMask(flagBit) || flagBit == 0) return -1;
  globalFeatureFlags().disable(static_cast<FeatureFlag>(flagBit));
  return 0;
}

uint32_t croak_experimental_mask(void) { return globalFeatureFlags().mask(); }

int croak_experimental_parse_config(const char* text, char* errorOut, size_t errorCap) {
  if (!text) return -1;
  std::string err;
  const bool ok = globalFeatureFlags().parseConfig(text, &err);
  if (errorOut && errorCap) std::snprintf(errorOut, errorCap, "%s", err.c_str());
  return ok ? 0 : -1;
}

int croak_experimental_parse_env(const char* list, char* errorOut, size_t errorCap) {
  if (!list) return -1;
  std::string err;
  const bool ok = globalFeatureFlags().applyEnvironment(list, {}, &err);
  if (errorOut && errorCap) std::snprintf(errorOut, errorCap, "%s", err.c_str());
  return ok ? 0 : -1;
}

size_t croak_experimental_diagnostics_json(char* out, size_t cap) {
  const std::string json = globalFeatureFlags().diagnosticsJson();
  if (out && cap) {
    const size_t n = std::min(json.size(), cap - 1);
    std::memcpy(out, json.data(), n);
    out[n] = '\0';
  }
  return json.size();
}

}
