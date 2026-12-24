#include "experimental_module.h"

#include <cstdio>

namespace croak {
namespace experimental {

void defaultLog(const std::string& line) {
  std::fprintf(stderr, "[croak:experimental] %s\n", line.c_str());
}

ExperimentalModuleLoader::ExperimentalModuleLoader(const FeatureFlags& flags, LogSink log)
    : flags_(flags), log_(log ? std::move(log) : LogSink(defaultLog)) {}

void ExperimentalModuleLoader::logLine(const std::string& line) {
  {
    std::lock_guard<std::mutex> lock(mu_);
    logs_.push_back(line);
  }
  if (log_) log_(line);
}

bool ExperimentalModuleLoader::registerModule(const std::string& key, FeatureFlag flag,
                                              ModuleFactory factory, std::string* error) {
  const std::string norm = normalizeFlagName(key);
  if (norm.empty() || !factory || flagName(flag) == nullptr) {
    if (error) *error = "invalid experimental module registration '" + key + "'";
    return false;
  }
  std::lock_guard<std::mutex> lock(mu_);
  for (const auto& e : entries_) {
    if (normalizeFlagName(e.key) == norm) {
      if (error) *error = "duplicate experimental module '" + key + "'";
      return false;
    }
  }
  entries_.push_back({key, flag, std::move(factory)});
  return true;
}

bool ExperimentalModuleLoader::isModuleEnabled(const std::string& key) const {
  const uint32_t mask = flags_.mask();
  const std::string norm = normalizeFlagName(key);
  std::lock_guard<std::mutex> lock(mu_);
  for (const auto& e : entries_) {
    if (normalizeFlagName(e.key) == norm) return (mask & maskOf(e.flag)) != 0;
  }
  return false;
}

std::vector<ModuleRecord> ExperimentalModuleLoader::registry() const {
  const uint32_t mask = flags_.mask();
  std::lock_guard<std::mutex> lock(mu_);
  std::vector<ModuleRecord> out;
  out.reserve(entries_.size());
  for (const auto& e : entries_) {
    out.push_back({e.key, e.flag, (mask & maskOf(e.flag)) != 0});
  }
  return out;
}

std::vector<std::unique_ptr<ExperimentalModule>> ExperimentalModuleLoader::load(
    std::string* error) {
  const uint32_t mask = flags_.mask();
  std::vector<Entry> snapshot;
  {
    std::lock_guard<std::mutex> lock(mu_);
    snapshot = entries_;
  }
  std::vector<std::unique_ptr<ExperimentalModule>> enabled;
  for (const auto& e : snapshot) {
    const char* flag = flagName(e.flag);
    if ((mask & maskOf(e.flag)) == 0) {
      logLine("gated off: " + e.key + " requires " + (flag ? flag : "unknown flag"));
      continue;
    }
    auto module = e.factory();
    if (!module) {
      const std::string msg = "factory returned null for module '" + e.key + "'";
      if (error) *error = msg;
      logLine("error: " + msg);
      return {};
    }
    if (module->requiredFlag() != e.flag) {
      const std::string msg = "module '" + e.key + "' declared flag mismatch";
      if (error) *error = msg;
      logLine("error: " + msg);
      return {};
    }
    logLine("enabled: " + e.key + " (" + (flag ? flag : "?") +
            ") [constructed only; initialize() not called]");
    enabled.push_back(std::move(module));
  }
  return enabled;
}

std::vector<std::string> ExperimentalModuleLoader::logs() const {
  std::lock_guard<std::mutex> lock(mu_);
  return logs_;
}

}
}
