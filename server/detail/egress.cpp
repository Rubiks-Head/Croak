#include "detail/egress.h"

#include "curl_parity.h"
#include "detail/sessions/sessions.h"
#include <map>
#include <utility>

namespace croak {
namespace relay {
namespace {

std::mutex g_connectLocksMu;
std::map<std::pair<const EgressPool*, std::string>, std::shared_ptr<std::mutex>> g_connectLocks;

std::shared_ptr<std::mutex> connectLockFor(const EgressPool* pool, const std::string& key) {
  std::lock_guard<std::mutex> lk(g_connectLocksMu);
  auto& slot = g_connectLocks[std::make_pair(pool, key)];
  if (!slot) slot = std::make_shared<std::mutex>();
  return slot;
}

void dropConnectLocks(const EgressPool* pool) {
  std::lock_guard<std::mutex> lk(g_connectLocksMu);
  for (auto it = g_connectLocks.begin(); it != g_connectLocks.end();) {
    if (it->first.first == pool) it = g_connectLocks.erase(it);
    else ++it;
  }
}

}

EgressPool::EgressPool(std::shared_ptr<SharedTls> tls, H3Driver h3, bool allowH2c)
    : tls_(std::move(tls)), h3_(std::move(h3)), allowH2c_(allowH2c) {}

EgressPool::~EgressPool() { close(); dropConnectLocks(this); }

void EgressPool::close() {
  std::map<std::string, std::shared_ptr<OriginSession>> copy;
  {
    std::lock_guard<std::mutex> lk(mu_);
    closed_ = true;
    copy.swap(pool_);
  }
  for (auto& kv : copy) kv.second->cancel();
  dropConnectLocks(this);
}

std::string EgressPool::originKey(const std::string& url) {
  UrlSpec u;
  if (!parseTargetUrl(url, u)) return "";
  return u.scheme + "://" + u.authority;
}

UpstreamResponse EgressPool::viaProxy(const UpstreamRequest& req, std::string& error) {
  croak::client::ClientOptions opts;
  const auto& cfg = tls_->config();
  opts.followRedirects = false;
  opts.decompress = false;
  opts.verifyTls = cfg.verify;
  opts.caPem = cfg.caPem;
  opts.alpn = "http/1.1";
  opts.proxyUrl = cfg.proxyUrl;
  opts.timeoutMs = req.timeoutMs ? req.timeoutMs : cfg.timeoutMs;
  croak::client::ClientRequest creq;
  creq.method = req.method;
  creq.url = req.url;
  creq.headers = req.headers;
  creq.body = req.body;
  creq.timeoutMs = opts.timeoutMs;
  const auto res = croak::client::perform(creq, opts);
  if (!res.ok()) { error = res.error.empty() ? "relay proxy: request failed" : res.error; return {}; }
  UpstreamResponse out;
  out.status = res.status;
  out.statusText = res.statusText.empty() ? statusText(res.status) : res.statusText;
  out.headers = res.headers;
  out.body = res.body;
  out.finalUrl = res.finalUrl.empty() ? req.url : res.finalUrl;
  out.redirected = res.redirectCount > 0;
  out.protocol = "HTTP/1.1 (proxy)";
  if (req.sink) {
    const UpstreamHead head = headOf(out);
    if (!req.sink(head, {}, false)) return {};
    if (!req.sink(head, View(out.body), true)) return {};
    out.body.clear();
  }
  proxy_++;
  return out;
}

std::shared_ptr<OriginSession> EgressPool::createSession(const UrlSpec& u, std::string& error,
                                                        bool allowH2) {
  const bool https = u.scheme == "https";
  const auto& cfg = tls_->config();
  if (https && allowH2 && h3_) {
    std::string herr;
    auto io = h3_(u.host, u.port, herr);
    if (io) {
      auto s = std::make_shared<H3Session>(std::move(io), tls_);
      if (s->start(herr)) { h3Count_++; return s; }
    }
    error.clear();
  }
  Connected conn;
  const std::string alpn = https ? (allowH2 ? cfg.alpn : "http/1.1")
                                 : (allowH2 && allowH2c_ ? "h2,http/1.1" : "http/1.1");
  if (!connectOrigin(u.host, u.port, https, alpn, cfg.timeoutMs, *tls_, conn, error)) return nullptr;
  if (allowH2 && conn.alpn == "h2") {
    auto s = std::make_shared<H2Session>(std::move(conn), tls_);
    std::string serr;
    if (s->start(serr)) { h2Count_++; return s; }
    error = serr;
    return nullptr;
  }
  auto s = std::make_shared<H1Session>(std::move(conn), tls_);
  h1Count_++;
  return s;
}

std::shared_ptr<OriginSession> EgressPool::acquire(const UrlSpec& u, std::string& error,
                                                   bool allowH2) {
  const std::string key = u.scheme + "://" + u.authority;
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (closed_) { error = "relay: egress pool closed"; return nullptr; }
    auto it = allowH2 ? pool_.find(key) : pool_.end();
    if (it != pool_.end() && it->second->alive()) { reused_++; return it->second; }
    if (it != pool_.end()) pool_.erase(it);
  }
  auto connMu = connectLockFor(this, key);
  std::lock_guard<std::mutex> connLk(*connMu);
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (closed_) { error = "relay: egress pool closed"; return nullptr; }
    auto it = allowH2 ? pool_.find(key) : pool_.end();
    if (it != pool_.end() && it->second->alive()) { reused_++; return it->second; }
    if (it != pool_.end()) pool_.erase(it);
  }
  auto s = createSession(u, error, allowH2);
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (closed_) { if (s) s->cancel(); error = "relay: egress pool closed"; return nullptr; }
    if (s) pool_[key] = s;
  }
  return s;
}

UpstreamResponse EgressPool::request(const UpstreamRequest& req, std::string& error) {
  UrlSpec u;
  if (!parseTargetUrl(req.url, u) || (u.scheme != "http" && u.scheme != "https")) {
    error = "relay: unsupported URL " + req.url;
    failures_++;
    return {};
  }
  if (!tls_->config().proxyUrl.empty()) return viaProxy(req, error);

  std::shared_ptr<OriginSession> s = acquire(u, error);
  if (!s) { failures_++; return {}; }
  UpstreamResponse out = s->exchange(req, error);
  if (error.empty()) return out;

  const bool cancelled = (req.cancelled && req.cancelled->load()) || error == "cancelled";
  const std::string key = u.scheme + "://" + u.authority;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = pool_.find(key);
    if (it != pool_.end() && it->second == s) pool_.erase(it);
  }
  s->cancel();
  if (!cancelled) {
    error.clear();

    s = acquire(u, error, false);
    if (s) {
      UpstreamResponse retry = s->exchange(req, error);
      if (error.empty()) return retry;
    }
  }
  failures_++;
  return {};
}

void EgressPool::cancelOrigin(const std::string& url) {
  const std::string key = originKey(url);
  if (key.empty()) return;
  std::shared_ptr<OriginSession> s;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = pool_.find(key);
    if (it == pool_.end()) return;
    s = it->second;
    pool_.erase(it);
  }
  s->cancel();
}

EgressStats EgressPool::stats() const {
  EgressStats st;
  st.h3 = h3Count_; st.h2 = h2Count_; st.h1 = h1Count_; st.proxy = proxy_;
  st.reused = reused_; st.failures = failures_;
  std::lock_guard<std::mutex> lk(mu_);
  st.sessions = pool_.size();
  return st;
}

}
}
