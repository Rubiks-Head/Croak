#include "cgt_session.h"
#include "croak/quic.h"
#include "detail/tunnel/tunnel.h"
#include <algorithm>

namespace croak {
namespace webtransport {
namespace detail {
namespace {

constexpr size_t kMaxHttpRequestBody = 16 * 1024 * 1024;
constexpr size_t kMaxWsOutbound = 8 * 1024 * 1024;
constexpr size_t kMaxHttpOutBytes = 2 * 1024 * 1024;
constexpr size_t kMaxThreads = 96;

}


CgtSession::CgtSession(relay::EgressPool& egress, const relay::SharedTls& tls,
                       SendRecord send, Hooks hooks)
    : egress_(egress), tls_(tls), send_(std::move(send)), hooks_(std::move(hooks)) {}

CgtSession::~CgtSession() { shutdown(); }

size_t CgtSession::httpStreams() const {
  std::lock_guard<std::mutex> lk(mu_);
  return httpStreams_.size();
}
size_t CgtSession::wsStreams() const {
  std::lock_guard<std::mutex> lk(mu_);
  return wsStreams_.size();
}

void CgtSession::shutdown() {
  std::vector<std::shared_ptr<ThreadRec>> threads;
  {
    std::lock_guard<std::mutex> lk(shutdownMu_);
    if (shutdownDone_) return;
    shutdownDone_ = true;
  }
  std::vector<std::shared_ptr<HttpStream>> hs;
  std::vector<std::shared_ptr<relay::RelayWsStream>> ws;
  {
    std::lock_guard<std::mutex> lk(mu_);
    closing_.store(true, std::memory_order_release);
    for (auto& kv : httpStreams_) hs.push_back(kv.second);
    for (auto& kv : wsStreams_) ws.push_back(kv.second);
    httpStreams_.clear();
    wsStreams_.clear();
    threads.swap(threads_);
  }
  for (auto& s : hs) {
    { std::lock_guard<std::mutex> lk(s->mu); s->aborted = true; s->cancelled = true; }
    s->cv.notify_all();
    egress_.cancelOrigin(s->url);
  }
  for (auto& s : ws) {
    { std::lock_guard<std::mutex> lk(s->mu); s->aborted = true; }
    s->cv.notify_all();
  }
  for (auto& t : threads) if (t->thread.joinable()) t->thread.join();
}

bool CgtSession::sendGt(uint8_t op, uint32_t id, View payload) {
  if (closing_) return false;
  Bytes frame;
  relay::encodeGtFrame(op, id, payload, frame);
  Bytes record = writeVarint(frame.size());
  append(record, View(frame));
  return send_(View(record));
}

void CgtSession::eraseHttp(uint32_t id) {
  { std::lock_guard<std::mutex> lk(mu_); httpStreams_.erase(id); }
  if (hooks_.streamsChanged) hooks_.streamsChanged();
}
void CgtSession::eraseWs(uint32_t id) {
  { std::lock_guard<std::mutex> lk(mu_); wsStreams_.erase(id); }
  if (hooks_.streamsChanged) hooks_.streamsChanged();
}

void CgtSession::failHttp(uint32_t id, const char* msg) {
  sendGt(uint8_t(relay::Op::Error), id, relay::jsonSerialize(relay::errorJson(msg)));
  eraseHttp(id);
}

bool CgtSession::appendWs(const std::shared_ptr<relay::RelayWsStream>& ws,
                          uint8_t opcode, const Bytes& payload) {
  { std::lock_guard<std::mutex> lk(ws->mu);
    size_t queued = 0;
    for (const auto& m : ws->outbound) queued += m.payload.size();
    if (queued > kMaxWsOutbound || payload.size() > kMaxWsOutbound - queued) return false;
    ws->outbound.push_back({opcode, payload}); }
  ws->cv.notify_all();
  return true;
}

void CgtSession::abortWs(uint32_t id, const std::shared_ptr<relay::RelayWsStream>& ws,
                         const char* msg) {
  { std::lock_guard<std::mutex> lk(ws->mu); ws->aborted = true; }
  ws->cv.notify_all();
  eraseWs(id);
  sendGt(uint8_t(relay::Op::Error), id, relay::jsonSerialize(relay::errorJson(msg)));
}

template <class Fn>
void CgtSession::launch(Fn fn) {
  std::vector<std::shared_ptr<ThreadRec>> finished;
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (closing_.load(std::memory_order_acquire)) return;
    for (auto it = threads_.begin(); it != threads_.end();) {
      if ((*it)->done.load(std::memory_order_acquire)) {
        finished.push_back(std::move(*it));
        it = threads_.erase(it);
      } else ++it;
    }
    if (threads_.size() >= kMaxThreads) return;
    auto rec = std::make_shared<ThreadRec>();
    rec->thread = std::thread([rec, fn = std::move(fn)] {
      fn();
      rec->done.store(true, std::memory_order_release);
    });
    threads_.push_back(std::move(rec));
  }
  for (auto& r : finished) if (r->thread.joinable()) r->thread.join();
}

void CgtSession::dispatch(const relay::GtFrame& f) {
  std::shared_ptr<HttpStream> hs;
  std::shared_ptr<relay::RelayWsStream> ws;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto hi = httpStreams_.find(f.id);
    if (hi != httpStreams_.end()) hs = hi->second;
    auto wi = wsStreams_.find(f.id);
    if (wi != wsStreams_.end()) ws = wi->second;
  }
  using Op = relay::Op;
  switch (static_cast<Op>(f.op)) {
    case Op::HttpOpen: {
      if (hs || ws) return;
      auto s = std::make_shared<HttpStream>(f.id);
      { std::lock_guard<std::mutex> lk(mu_); httpStreams_[f.id] = s; }
      if (hooks_.httpOpen) hooks_.httpOpen();
      sendGt(uint8_t(Op::Credit), f.id, View(relay::encodeCredit(relay::kInitialWindow)));
      launch([this, s, desc = std::string(reinterpret_cast<const char*>(f.payload.data()),
                                         f.payload.size())] { handleHttp(s, desc); });
      break;
    }
    case Op::Credit:
      if (hs) {
        { std::lock_guard<std::mutex> lk(hs->mu); hs->credits += relay::decodeCredit(View(f.payload)); }
        hs->cv.notify_all();
        if (hooks_.credit) hooks_.credit();
      }
      break;
    case Op::Data:
      if (hs) {
        bool overflow = false;
        { std::lock_guard<std::mutex> lk(hs->mu);
          if (f.payload.size() > kMaxHttpRequestBody - hs->reqBody.size()) overflow = true;
          else append(hs->reqBody, View(f.payload)); }
        if (overflow) {
          { std::lock_guard<std::mutex> lk(hs->mu); hs->aborted = true; hs->cancelled = true; }
          hs->cv.notify_all();
          egress_.cancelOrigin(hs->url);
          failHttp(f.id, "CGT: HTTP request body overflow");
          break;
        }
        hs->cv.notify_all();
      } else if (ws) {
        if (!appendWs(ws, 0x2, f.payload))
          abortWs(f.id, ws, "CGT: WS outbound overflow");
      }
      break;
    case Op::DataText:
      if (ws && !appendWs(ws, 0x1, f.payload))
        abortWs(f.id, ws, "CGT: WS outbound overflow");
      break;
    case Op::End:
      if (hs) {
        { std::lock_guard<std::mutex> lk(hs->mu); hs->bodyDone = true; }
        hs->cv.notify_all();
      }
      break;
    case Op::WsOpen: {
      if (hs || ws) return;
      auto s = std::make_shared<relay::RelayWsStream>(
          f.id, std::string(reinterpret_cast<const char*>(f.payload.data()), f.payload.size()));
      { std::lock_guard<std::mutex> lk(mu_); wsStreams_[f.id] = s; }
      if (hooks_.wsOpen) hooks_.wsOpen();
      launch([this, s] { handleWs(s); });
      break;
    }
    case Op::WsClose:
      if (ws) {
        relay::Json j;
        std::string err;
        if (relay::jsonParse(View(f.payload), j, err)) {
          { std::lock_guard<std::mutex> lk(ws->mu);
            ws->closeSent = true;
            ws->closeCode = static_cast<uint16_t>(j.find("code") ? j.find("code")->integer(1000) : 1000);
            const relay::Json* r = j.find("reason");
            ws->closeReason = r ? r->text() : ""; }
          ws->cv.notify_all();
        }
      }
      break;
    case Op::Abort:
      if (hs) {
        { std::lock_guard<std::mutex> lk(hs->mu); hs->aborted = true; hs->cancelled = true; }
        hs->cv.notify_all();
        egress_.cancelOrigin(hs->url);
        eraseHttp(f.id);
      } else if (ws) {
        { std::lock_guard<std::mutex> lk(ws->mu); ws->aborted = true; }
        ws->cv.notify_all();
        eraseWs(f.id);
      }
      break;
    default: break;
  }
}

void CgtSession::handleWs(const std::shared_ptr<relay::RelayWsStream>& s) {
  relay::serveWsTunnel(*s, tls_,
                       [this](uint8_t op, uint32_t id, View payload) {
                         return sendGt(op, id, payload);
                       },
                       [this](uint32_t id) { eraseWs(id); });
}

void CgtSession::handleHttp(const std::shared_ptr<HttpStream>& s,
                            const std::string& descJson) {
  using Op = relay::Op;
  relay::Json desc;
  std::string jerr;
  if (!relay::jsonParse(View(reinterpret_cast<const uint8_t*>(descJson.data()),
                             descJson.size()), desc, jerr)) {
    failHttp(s->id, "CGT: invalid HTTPOpen JSON");
    return;
  }
  auto req = std::make_shared<relay::UpstreamRequest>();
  req->method = desc.find("method") ? desc.find("method")->text("GET") : "GET";
  req->url = desc.find("url") ? desc.find("url")->text() : "";
  req->headers = relay::headersFromJson(desc.find("headers"));
  if (const relay::Json* origin = desc.find("origin")) {
    if (!origin->text().empty()) req->headers.emplace_back("Origin", origin->text());
  }
  if (const relay::Json* ref = desc.find("referrer")) {
    if (!ref->text().empty()) req->headers.emplace_back("Referer", ref->text());
  }
  req->cancelled = std::make_shared<std::atomic<bool>>(false);
  s->url = req->url;

  Bytes body;
  for (;;) {
    Bytes fresh;
    bool done = false;
    {
      std::unique_lock<std::mutex> lk(s->mu);
      s->cv.wait(lk, [&] { return !s->reqBody.empty() || s->bodyDone || s->aborted; });
      if (s->aborted) { eraseHttp(s->id); return; }
      fresh.swap(s->reqBody);
      done = s->bodyDone;
    }
    if (!fresh.empty()) {
      if (fresh.size() > kMaxHttpRequestBody - body.size()) {
        { std::lock_guard<std::mutex> lk(s->mu); s->aborted = true; s->cancelled = true; }
        s->cv.notify_all();
        egress_.cancelOrigin(s->url);
        eraseHttp(s->id);
        sendGt(uint8_t(Op::Error), s->id,
               relay::jsonSerialize(relay::errorJson("CGT: HTTP request body overflow")));
        return;
      }
      append(body, View(fresh));
      sendGt(uint8_t(Op::Credit), s->id, View(relay::encodeCredit(relay::kCreditStep)));
    }
    if (done) break;
  }
  req->body = std::move(body);
  size_t outBytes = 0;
  req->sink = [s, &outBytes](const relay::UpstreamHead& head, View chunk, bool final) -> bool {
    {
      std::unique_lock<std::mutex> lk(s->mu);
      s->cv.wait(lk, [&] { return outBytes < kMaxHttpOutBytes || s->aborted; });
      if (s->aborted) return false;
      if (!s->headReady) { s->head = head; s->headReady = true; }
      if (!chunk.empty() || final) {
        Bytes copy(chunk.data, chunk.data + chunk.size);
        outBytes += copy.size();
        s->out.emplace_back(std::move(copy), final);
      }
    }
    s->cv.notify_all();
    return true;
  };

  std::string egressErr;
  std::thread egressThread([&] {
    egress_.request(*req, egressErr);
    { std::lock_guard<std::mutex> lk(s->mu); s->egressDone = true; }
    s->cv.notify_all();
  });
  auto finishEgress = [&] {
    { std::lock_guard<std::mutex> lk(s->mu); s->aborted = true; s->cancelled = true; }
    s->cv.notify_all();
    egress_.cancelOrigin(req->url);
    if (egressThread.joinable()) egressThread.join();
  };
  relay::UpstreamHead headCopy;
  {
    std::unique_lock<std::mutex> lk(s->mu);
    s->cv.wait(lk, [&] { return s->headReady || s->egressDone || s->aborted; });
    if (s->aborted || closing_) { lk.unlock(); finishEgress(); eraseHttp(s->id); return; }
    if (!s->headReady) {
      lk.unlock();
      finishEgress();
      sendGt(uint8_t(Op::Error), s->id,
             relay::jsonSerialize(relay::errorJson(
                 egressErr.empty() ? "relay: no response head" : egressErr)));
      eraseHttp(s->id);
      return;
    }
    headCopy = s->head;
  }
  relay::Json head = relay::Json::makeObject();
  head.set("status", relay::Json::numberVal(headCopy.status));
  head.set("statusText", relay::Json::string(headCopy.statusText));
  head.set("headers", relay::headersJson(headCopy.headers));
  head.set("finalURL", relay::Json::string(req->url));
  head.set("redirected", relay::Json::boolVal(false));
  if (!sendGt(uint8_t(Op::HttpHead), s->id, relay::jsonSerialize(head))) {
    finishEgress(); eraseHttp(s->id); return;
  }
  for (;;) {
    Bytes chunk;
    bool final = false;
    {
      std::unique_lock<std::mutex> lk(s->mu);
      s->cv.wait(lk, [&] { return !s->out.empty() || s->aborted || s->egressDone; });
      if (s->aborted || (s->out.empty() && s->egressDone)) break;
      auto item = std::move(s->out.front());
      s->out.pop_front();
      chunk = std::move(item.first);
      final = item.second;
    }
    size_t off = 0;
    while (off < chunk.size()) {
      size_t n = 0;
      {
        std::unique_lock<std::mutex> lk(s->mu);
        s->cv.wait(lk, [&] { return s->credits > 0 || s->aborted; });
        if (s->aborted) break;
        n = static_cast<size_t>(std::min<uint64_t>(
            s->credits, std::min<size_t>(relay::kMaxChunk, chunk.size() - off)));
        s->credits -= n;
      }
      if (!n) break;
      if (!sendGt(uint8_t(Op::Data), s->id, View(chunk).sub(off, n))) {
        off = chunk.size(); break;
      }
      off += n;
    }
    if (off < chunk.size() || s->aborted) break;
    if (final) { sendGt(uint8_t(Op::End), s->id); break; }
  }
  if (!s->aborted && !closing_ && !egressErr.empty())
    sendGt(uint8_t(Op::Error), s->id, relay::jsonSerialize(relay::errorJson(egressErr)));
  if (egressThread.joinable()) egressThread.join();
  eraseHttp(s->id);
}

}
}
}
