#pragma once

#include "perf/thread_priority.h"
#include <atomic>
#include <condition_variable>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

namespace croak {
namespace relay {
namespace perf {

struct ThreadEntry {
  std::thread thread;
  std::condition_variable cv;
  std::function<void()> fn;
  std::atomic<bool> finished{false};
  bool hasTask = false;
  bool stop = false;
};

class ThreadReaper {
 public:
  ~ThreadReaper() { reapAll(); }

  template <class Fn>
  bool launch(Fn&& fn) {
    maintain();
    std::unique_lock<std::mutex> lk(mu_);
    if (!accepting_) return false;
    for (auto& e : entries_) {
      if (e->finished.load(std::memory_order_acquire)) {
        e->finished.store(false, std::memory_order_release);
        e->fn = std::forward<Fn>(fn);
        e->hasTask = true;
        e->cv.notify_one();
        return true;
      }
    }
    auto e = std::make_shared<ThreadEntry>();
    e->fn = std::forward<Fn>(fn);
    e->hasTask = true;
    entries_.push_back(e);
    e->thread = std::thread([this, e] { workerLoop(e); });
    return true;
  }

  void maintain(size_t maxIdle = 4) {
    std::vector<std::shared_ptr<ThreadEntry>> excess;
    {
      std::lock_guard<std::mutex> lk(mu_);
      size_t idle = 0;
      for (auto& e : entries_)
        if (e->finished.load(std::memory_order_acquire)) ++idle;
      if (idle <= maxIdle) return;
      for (auto it = entries_.begin(); it != entries_.end() && idle > maxIdle;) {
        if ((*it)->finished.load(std::memory_order_acquire)) {
          (*it)->stop = true;
          (*it)->cv.notify_one();
          excess.push_back(std::move(*it));
          it = entries_.erase(it);
          --idle;
        } else {
          ++it;
        }
      }
    }
    for (auto& e : excess)
      if (e->thread.joinable()) e->thread.join();
  }

  void reapAll() {
    std::vector<std::shared_ptr<ThreadEntry>> all;
    {
      std::lock_guard<std::mutex> lk(mu_);
      accepting_ = false;
      all.swap(entries_);
      for (auto& e : all) {
        e->stop = true;
        e->cv.notify_one();
      }
    }
    for (auto& e : all)
      if (e->thread.joinable()) e->thread.join();
  }

 private:
  void workerLoop(const std::shared_ptr<ThreadEntry>& e) {
    perf::boostCurrentThread();
    for (;;) {
      std::function<void()> fn;
      {
        std::unique_lock<std::mutex> lk(mu_);
        e->cv.wait(lk, [&] { return e->hasTask || e->stop; });
        if (e->stop && !e->hasTask) return;
        fn = std::move(e->fn);
        e->fn = nullptr;
        e->hasTask = false;
      }
      fn();
      e->finished.store(true, std::memory_order_release);
    }
  }

  std::mutex mu_;
  std::vector<std::shared_ptr<ThreadEntry>> entries_;
  bool accepting_ = true;
};

}
}
}
