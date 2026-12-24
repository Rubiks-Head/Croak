#include "detail/sessions/sessions.h"

#include <chrono>
#include <vector>

namespace croak {
namespace relay {

H3Session::H3Session(std::unique_ptr<croak::h3::H3StreamIO> io, std::shared_ptr<SharedTls> cfg)
    : io_(std::move(io)), cfg_(std::move(cfg)),
      h3_(std::make_unique<croak::h3::H3ClientSession>(*io_)) {}

H3Session::~H3Session() { cancel(); }

bool H3Session::start(std::string& error) {
  if (!h3_->start(error)) return false;
  alive_ = true;
  worker_ = std::thread([this] { workerLoop(); });
  return true;
}

UpstreamResponse H3Session::exchange(const UpstreamRequest& req, std::string& error) {
  auto task = std::make_shared<Task>();
  task->req = req;
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (!alive_) { error = "relay H3: connection closed"; return {}; }
    pending_.push_back(task);
  }
  cv_.notify_all();
  if (!task->wait(req.timeoutMs ? req.timeoutMs : cfg_->config().timeoutMs + 5000)) {
    cancel();
    error = "relay H3: timeout";
    return {};
  }
  if (!task->error.empty()) { error = task->error; return {}; }
  return std::move(task->resp);
}

bool H3Session::alive() const { return alive_ && !io_->isClosed(); }

void H3Session::cancel() {
  if (stop_.exchange(true)) return;
  alive_ = false;
  h3_->close();
  cv_.notify_all();
  if (worker_.joinable()) worker_.join();
  failAll("relay H3: connection aborted");
}

void H3Session::failAll(const std::string& err) {
  std::vector<std::shared_ptr<Task>> tasks;
  {
    std::lock_guard<std::mutex> lk(mu_);
    for (auto& t : pending_) tasks.push_back(t);
    pending_.clear();
    for (auto& kv : active_) tasks.push_back(kv.second);
    active_.clear();
  }
  for (auto& t : tasks) t->finish(err);
}

void H3Session::workerLoop() {
  std::string err;
  for (;;) {
    if (stop_ || io_->isClosed()) {
      alive_ = false;
      failAll("relay H3: connection closed");
      break;
    }
    std::deque<std::shared_ptr<Task>> local;
    {
      std::unique_lock<std::mutex> lk(mu_);
      if (pending_.empty() && active_.empty()) {
        cv_.wait_for(lk, std::chrono::milliseconds(2),
                     [&] { return !pending_.empty() || stop_.load() || !alive_; });
      }
      local.swap(pending_);
    }
    for (auto& t : local) {
      UrlSpec u;
      if (!parseTargetUrl(t->req.url, u)) { t->finish("relay H3: invalid URL"); continue; }
      croak::h3::H3Request hreq;
      hreq.method = t->req.method;
      hreq.scheme = u.scheme;
      hreq.authority = u.authority;
      hreq.path = u.path + (u.query.empty() ? "" : "?" + u.query);
      for (const auto& [name, value] : t->req.headers)
        if (!isHopHeader(name)) hreq.headers.emplace_back(lower(name), value);
      hreq.body = t->req.body;

      const uint64_t sid = h3_->submit(hreq, err, true);
      if (sid == croak::h3::kInvalidStreamId) {
        t->finish(err.empty() ? "relay H3: submit failed" : err);
        continue;
      }
      std::lock_guard<std::mutex> lk(mu_);
      active_[sid] = t;
    }
    if (!h3_->pump(err)) { alive_ = false; failAll(err); break; }
    bool progress = false;
    {
      std::lock_guard<std::mutex> lk(mu_);
      for (auto it = active_.begin(); it != active_.end();) {
        croak::h3::H3Response r;
        if (h3_->takeResponse(it->first, r) && r.complete) {
          auto& t = it->second;
          t->resp.status = r.status;
          t->resp.statusText = statusText(r.status);
          for (const auto& h : r.headers) t->resp.headers.emplace_back(h.name, h.value);
          t->resp.body = std::move(r.body);
          t->resp.finalUrl = t->req.url;
          t->resp.protocol = "HTTP/3";
          if (t->req.sink) {
            const UpstreamHead head = headOf(t->resp);
            if (!t->req.sink(head, {}, false) ||
                !t->req.sink(head, View(t->resp.body), true)) {
              h3_->cancel(it->first);
              t->finish("cancelled");
              it = active_.erase(it);
              continue;
            }
            t->resp.body.clear();
          }
          t->finish({});
          it = active_.erase(it);
          progress = true;
          continue;
        }
        ++it;
      }
    }
    if (!progress && !stop_ && alive_) {
      std::unique_lock<std::mutex> lk(mu_);
      cv_.wait_for(lk, std::chrono::milliseconds(1),
                   [&] { return !pending_.empty() || stop_.load() || !alive_; });
    }
  }
}

}
}
