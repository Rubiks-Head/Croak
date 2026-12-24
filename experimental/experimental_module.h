#pragma once

#include "feature_flags.h"

#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace croak {
namespace experimental {

class ExperimentalModule {
 public:
  virtual ~ExperimentalModule() = default;
  virtual std::string name() const = 0;
  virtual FeatureFlag requiredFlag() const = 0;

  virtual bool initialize(std::string& error) = 0;
  virtual void shutdown() {}
};

using LogSink = std::function<void(const std::string& line)>;
void defaultLog(const std::string& line);

using ModuleFactory = std::function<std::unique_ptr<ExperimentalModule>()>;

struct ModuleRecord {
  std::string key;
  FeatureFlag flag = FeatureFlag::None;
  bool enabled = false;
};

class ExperimentalModuleLoader {
 public:
  explicit ExperimentalModuleLoader(const FeatureFlags& flags, LogSink log = defaultLog);

  bool registerModule(const std::string& key, FeatureFlag flag, ModuleFactory factory,
                      std::string* error = nullptr);
  bool isModuleEnabled(const std::string& key) const;
  std::vector<ModuleRecord> registry() const;

  std::vector<std::unique_ptr<ExperimentalModule>> load(std::string* error = nullptr);

  std::vector<std::string> logs() const;

 private:
  struct Entry {
    std::string key;
    FeatureFlag flag;
    ModuleFactory factory;
  };
  void logLine(const std::string& line);

  const FeatureFlags& flags_;
  LogSink log_;
  mutable std::mutex mu_;
  std::vector<Entry> entries_;
  std::vector<std::string> logs_;
};

}
}
