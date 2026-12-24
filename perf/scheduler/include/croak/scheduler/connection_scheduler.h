#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <string>
#include <vector>

namespace croak {
namespace scheduler {

struct SessionHealth {
  std::string id;
  uint64_t rttUs = 0;
  uint64_t inFlight = 0;
  uint64_t requests = 0;
  uint64_t errors = 0;
  uint64_t idleUs = 0;
  uint64_t capacity = 0;
  bool healthy = true;
  bool pinned = false;
};

struct ScoreWeights {
  double rtt = 0.40;
  double load = 0.25;
  double error = 0.25;
  double idle = 0.10;
};

struct SessionScore {
  std::string id;
  double score = 0.0;
  double rttTerm = 0.0;
  double loadTerm = 0.0;
  double errorTerm = 0.0;
  double idleTerm = 0.0;
  bool eligible = false;
  bool pinned = false;
};

struct Selection {
  std::string sessionId;
  double score = 0.0;
  bool pinned = false;
  bool rebalanced = false;
};

class ConnectionScheduler {
 public:
  explicit ConnectionScheduler(ScoreWeights weights = {});

  bool addSession(const SessionHealth& h);
  size_t updateHealth(const SessionHealth& h);
  size_t removeSession(const std::string& id);
  void setWeights(ScoreWeights w);
  void setScales(uint64_t rttScaleUs, double loadScale, uint64_t idleScaleUs);
  void setMaxErrorRate(double rate);
  void setRebalanceDelta(double delta);
  void setAutoPinFlows(bool on);
  void setPinned(const std::string& id, bool pinned);
  void pinFlow(const std::string& flowKey, const std::string& sessionId);
  bool unpinFlow(const std::string& flowKey);
  void clearPins();

  Selection select(const std::string& flowKey = "");
  std::vector<SessionScore> scores() const;
  size_t rebalance();
  size_t pinnedFlowCount() const;
  std::string pinnedFlow(const std::string& flowKey) const;
  size_t sessionCount() const;

 private:
  bool eligible(const SessionHealth& h) const;
  SessionScore score(const SessionHealth& h) const;
  std::string bestSession(double* scoreOut) const;
  size_t rebalanceLocked(std::vector<std::string>* moved);

  mutable std::mutex mu_;
  std::map<std::string, SessionHealth> sessions_;
  std::map<std::string, std::string> pins_;
  std::map<std::string, bool> pinRebalanced_;
  ScoreWeights weights_;
  uint64_t rttScaleUs_ = 50000;
  double loadScale_ = 16.0;
  uint64_t idleScaleUs_ = 1000000;
  double maxErrorRate_ = 0.5;
  double rebalanceDelta_ = 20.0;
  bool autoPinFlows_ = true;
  size_t rebalanceCount_ = 0;
};

}
}
