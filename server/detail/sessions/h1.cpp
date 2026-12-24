#include "detail/sessions/sessions.h"

#include <cctype>
#include <cstdlib>

namespace croak {
namespace relay {

H1Session::H1Session(Connected c, std::shared_ptr<SharedTls> cfg)
    : conn_(std::move(c)), cfg_(std::move(cfg)) {
  conn_.sock->setTimeouts(cfg_->config().timeoutMs);
}

bool H1Session::sendAll(View data) {
  return conn_.tls ? conn_.tls->write(data) : conn_.sock->send(data);
}

void H1Session::cancelLocked() {
  alive_ = false;
  conn_.sock->shutdown();
  conn_.sock->close();
}

bool H1Session::alive() const { return alive_ && conn_.sock->valid(); }

void H1Session::cancel() {
  std::lock_guard<std::mutex> lk(mu_);
  cancelLocked();
}

UpstreamResponse H1Session::exchange(const UpstreamRequest& req, std::string& error) {
  std::lock_guard<std::mutex> lk(mu_);
  if (!alive_) { error = "relay H1: connection closed"; return {}; }
  UrlSpec u;
  if (!parseTargetUrl(req.url, u)) { error = "relay H1: invalid URL"; return {}; }
  const Bytes wire = serializeH1(u, req);
  if (!sendAll(View(wire))) { alive_ = false; error = "relay H1: send failed"; return {}; }

  croak::HttpResponseParser parser;
  croak::HttpResponse parsed;
  uint8_t buf[16384];
  Bytes headBuf;
  UpstreamHead head;
  bool headSent = false;
  const bool streaming = static_cast<bool>(req.sink);

  auto deliver = [&](View chunk) -> int {
    if (parser.feed(chunk, parsed) == HttpStatus::Error) {
      alive_ = false;
      error = "relay H1: invalid response";
      return -1;
    }

    if (streaming && headSent && (!parsed.body.empty() || parser.done())) {
      if (!req.sink(head, View(parsed.body), parser.done())) {
        cancelLocked();
        error = "cancelled";
        return -1;
      }
      parsed.body.clear();
    }
    if (parser.done()) return 0;
    if (parsed.body.size() > (64u << 20)) {
      cancelLocked();
      error = "relay H1: response exceeds 64 MiB";
      return -1;
    }
    return 1;
  };
  for (;;) {
    if (req.cancelled && req.cancelled->load()) {
      cancelLocked();
      error = "cancelled";
      return {};
    }
    const int n = conn_.tls ? conn_.tls->read(buf, sizeof(buf))
                            : conn_.sock->recv(buf, sizeof(buf));
    if (n <= 0) {
      if (parser.done()) break;
      if (n == 0 && parser.closeDelimited() && parser.finish() == HttpStatus::Ok) {
        if (streaming && headSent && !req.sink(head, {}, true)) {
          cancelLocked();
          error = "cancelled";
          return {};
        }
        break;
      }
      alive_ = false;
      error = "relay H1: upstream EOF";
      return {};
    }
    const View incoming(buf, static_cast<size_t>(n));
    if (!headSent) {
      append(headBuf, incoming);
      size_t headEnd = SIZE_MAX;
      for (size_t i = 0; i + 3 < headBuf.size(); ++i) {
        if (headBuf[i] == '\r' && headBuf[i + 1] == '\n' &&
            headBuf[i + 2] == '\r' && headBuf[i + 3] == '\n') { headEnd = i + 4; break; }
      }
      if (headEnd == SIZE_MAX) {
        if (headBuf.size() > (64u << 20)) {
          cancelLocked();
          error = "relay H1: response head exceeds 64 MiB";
          return {};
        }
        continue;
      }
      const std::string text(reinterpret_cast<const char*>(headBuf.data()), headEnd);
      const size_t le = text.find("\r\n");
      if (le == std::string::npos || text.compare(0, 7, "HTTP/1.") != 0) {
        alive_ = false;
        error = "relay H1: invalid status line";
        return {};
      }
      head.status = static_cast<uint16_t>(std::strtol(text.c_str() + 9, nullptr, 10));
      head.statusText = statusText(head.status);
      for (size_t pos = le + 2; pos < headEnd;) {
        const size_t e = text.find("\r\n", pos);
        if (e == std::string::npos || e == pos) break;
        const std::string h = text.substr(pos, e - pos);
        const size_t colon = h.find(':');
        if (colon != std::string::npos) {
          std::string v = h.substr(colon + 1);
          size_t a = 0, z = v.size();
          while (a < z && std::isspace(static_cast<unsigned char>(v[a]))) ++a;
          while (z > a && std::isspace(static_cast<unsigned char>(v[z - 1]))) --z;
          head.headers.emplace_back(h.substr(0, colon), v.substr(a, z - a));
        }
        pos = e + 2;
      }
      headSent = true;
      if (streaming && !req.sink(head, {}, false)) {
        cancelLocked();
        error = "cancelled";
        return {};
      }

      const int rc = deliver(View(headBuf));
      headBuf.clear();
      if (rc < 0) return {};
      if (rc == 0) break;
      continue;
    }
    const int rc = deliver(incoming);
    if (rc < 0) return {};
    if (rc == 0) break;
  }
  UpstreamResponse out;
  out.status = head.status ? head.status : parsed.status;
  out.statusText = head.statusText.empty() ? statusText(out.status) : head.statusText;
  out.headers = head.headers.empty() ? std::move(parsed.headers) : head.headers;
  out.body = std::move(parsed.body);
  out.finalUrl = req.url;
  out.protocol = "HTTP/1.1";
  return out;
}

}
}
