#include "detail/sessions/sessions.h"

#include <chrono>
#include <vector>

namespace croak {
namespace relay {
namespace {

void finalizeOnEof(std::mutex& mu, std::deque<std::shared_ptr<Task>>& pending,
                   std::map<uint32_t, std::shared_ptr<Task>>& active) {
  std::vector<std::shared_ptr<Task>> tasks;
  {
    std::lock_guard<std::mutex> lk(mu);
    for (auto& t : pending) tasks.push_back(t);
    pending.clear();
    for (auto& kv : active) tasks.push_back(kv.second);
    active.clear();
  }
  for (auto& t : tasks) {
    if (t->headSent && !(t->req.cancelled && t->req.cancelled->load())) {
      t->finish("relay H2: upstream closed early");
    } else {
      t->finish("relay H2: upstream closed");
    }
  }
}

}

QueueIo::QueueIo(ByteQueue& rx, Connected& conn) : rx_(rx), conn_(conn) {}
size_t QueueIo::read(uint8_t* dst, size_t max) { return rx_.read(dst, max); }
bool QueueIo::write(View data) {
  return conn_.tls ? conn_.tls->write(data) : conn_.sock->send(data);
}

H2Session::H2Session(Connected c, std::shared_ptr<SharedTls> cfg)
    : conn_(std::move(c)), cfg_(std::move(cfg)), io_(rx_, conn_) {
  croak::h2::H2Options opts;
  opts.initialWindowSize = 8u << 20;
  opts.connectionWindow = 8u << 20;
  h2_ = std::make_unique<croak::h2::H2Client>(io_, opts);
  alive_ = true;
}

H2Session::~H2Session() { cancel(); }

bool H2Session::start(std::string& error) {
  reader_ = std::thread([this] { readerLoop(); });
  if (!h2_->connect(error)) { cancel(); return false; }
  worker_ = std::thread([this] { workerLoop(); });
  return true;
}

UpstreamResponse H2Session::exchange(const UpstreamRequest& req, std::string& error) {
  auto task = std::make_shared<Task>();
  task->req = req;
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (!alive_) { error = "relay H2: connection closed"; return {}; }
    pending_.push_back(task);
  }
  cv_.notify_all();

  const uint32_t timeout = req.timeoutMs ? std::min<uint32_t>(req.timeoutMs, 8000) : 8000;
  if (!task->wait(timeout + 1000)) {
    task->finish("relay H2: timeout");
    cancel();
    error = "relay H2: timeout";
    return {};
  }
  if (!task->error.empty()) {
    error = task->error; return {};
  }
  return std::move(task->resp);
}

bool H2Session::alive() const { return alive_ && conn_.sock->valid(); }

void H2Session::cancel() {
  if (stop_.exchange(true)) return;
  conn_.sock->shutdown();
  conn_.sock->close();
  rx_.close();
  cv_.notify_all();
  if (reader_.joinable()) reader_.join();
  if (worker_.joinable()) worker_.join();
  failAll("relay H2: connection aborted");
}

void H2Session::readerLoop() {
  uint8_t buf[16384];
  for (;;) {
    const int n = conn_.tls ? conn_.tls->read(buf, sizeof(buf))
                            : conn_.sock->recv(buf, sizeof(buf));
    if (n <= 0) break;
    rx_.push(buf, static_cast<size_t>(n));
  }

  alive_ = false;
  rx_.close();
  conn_.sock->shutdown();
  cv_.notify_all();
}

void H2Session::failAll(const std::string& err) {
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

void H2Session::workerLoop() {
  std::string err;
  std::map<uint32_t, bool> sinkFinal;
  for (;;) {
    std::deque<std::shared_ptr<Task>> local;
    {
      std::lock_guard<std::mutex> lk(mu_);
      local.swap(pending_);
    }
    for (auto& t : local) {
      UrlSpec u;
      if (!parseTargetUrl(t->req.url, u)) { t->finish("relay H2: invalid URL"); continue; }
      croak::h2::H2Request hreq;
      hreq.method = t->req.method;
      hreq.scheme = u.scheme;
      hreq.authority = u.authority;
      hreq.path = u.path + (u.query.empty() ? "" : "?" + u.query);
      for (const auto& [name, value] : t->req.headers)
        if (!isHopHeader(name)) hreq.headers.emplace_back(lower(name), value);
      hreq.body = View(t->req.body);
      const uint32_t sid = h2_->submit(hreq, err);
      if (!sid) { t->finish(err.empty() ? "relay H2: submit failed" : err); continue; }
      std::lock_guard<std::mutex> lk(mu_);
      active_[sid] = t;
    }
    {
      std::unique_lock<std::mutex> lk(mu_);
      if (active_.empty()) {
        cv_.wait_for(lk, std::chrono::milliseconds(500),
                     [&] { return !pending_.empty() || stop_.load() || !alive_; });
        if (!alive_) break;
        continue;
      }
    }
    if (!h2_->pump(err)) {
      if (!stop_.load() && !alive_ && err.find("IO read failed") != std::string::npos)
        finalizeOnEof(mu_, pending_, active_);
      else
        failAll(err);
      break;
    }
    std::lock_guard<std::mutex> lk(mu_);
    for (auto it = active_.begin(); it != active_.end();) {
      auto& t = it->second;
      croak::h2::H2Response* r = h2_->response(it->first);
      if (r && r->headersComplete && !t->headSent) {
        t->resp.status = r->status;
        t->resp.statusText = statusText(r->status);
        t->resp.headers = r->headers;
        t->resp.finalUrl = t->req.url;
        t->resp.protocol = "HTTP/2";
        t->headSent = true;
        if (t->req.sink && !t->req.sink(headOf(t->resp), {}, false)) {
          std::string cerr;
          h2_->resetStream(it->first, uint32_t(croak::h2::ErrorCode::Cancel), cerr);
          t->finish("cancelled");
          it = active_.erase(it);
          continue;
        }
      }
      if (r && t->req.sink && r->body.size() > t->sinkSent) {
        const View fresh = View(r->body).sub(t->sinkSent);
        t->sinkSent = r->body.size();
        if (!t->req.sink(headOf(t->resp), fresh, false)) {
          std::string cerr;
          h2_->resetStream(it->first, uint32_t(croak::h2::ErrorCode::Cancel), cerr);
          t->finish("cancelled");
          it = active_.erase(it);
          continue;
        }
      }

      if (r && t->req.sink && r->complete && !r->reset && !sinkFinal[it->first]) {
        if (!t->req.sink(headOf(t->resp), {}, true)) {
          std::string cerr;
          h2_->resetStream(it->first, uint32_t(croak::h2::ErrorCode::Cancel), cerr);
          t->finish("cancelled");
          it = active_.erase(it);
          continue;
        }
        sinkFinal[it->first] = true;
      }
      if (r && (r->complete || r->reset)) {
        t->resp.body = t->req.sink ? Bytes{} : std::move(r->body);
        if (t->resp.body.size() > (64u << 20)) t->error = "relay H2: response too large";
        else if (r->reset) t->error = "relay H2: stream reset";
        t->finish(t->error);
        it = active_.erase(it);
        continue;
      }
      if (t->req.cancelled && t->req.cancelled->load()) {
        std::string cerr;
        h2_->resetStream(it->first, uint32_t(croak::h2::ErrorCode::Cancel), cerr);
        t->finish("cancelled");
        it = active_.erase(it);
        continue;
      }
      ++it;
    }
  }
  failAll(err.empty() ? "relay H2: connection closed" : err);
}

}
}
