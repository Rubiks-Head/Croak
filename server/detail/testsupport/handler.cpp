#include "detail/testsupport/handler.h"

namespace croak {
namespace relay {
namespace testsupport {

Bytes largeBody(size_t bytes) {
  Bytes out;
  out.reserve(bytes);
  for (size_t i = 0; i < bytes; ++i) out.push_back(static_cast<uint8_t>('A' + (i % 26)));
  return out;
}

TestResponse handleTestRequest(const std::string& method, const UrlSpec& u,
                               const croak::Headers&, const Bytes& body,
                               TestHandler& ctx) {
  TestResponse r;
  r.headers.emplace_back("x-upstream", "croak-cpp");
  r.headers.emplace_back("x-via", ctx.via);
  r.headers.emplace_back("cache-control", "no-store");
  if (u.path == "/redirect") {
    r.status = 302;
    r.headers.emplace_back("location", "/get");
    r.headers.emplace_back("content-type", "text/plain");
    append(r.body, "redirecting\n");
    return r;
  }
  if (u.path == "/post") {
    r.status = 200;
    r.headers.emplace_back("content-type", "application/octet-stream");
    r.headers.emplace_back("x-echo-len", std::to_string(body.size()));
    r.body = body;
    if (ctx.useH2) ctx.stats.http2Requests++; else ctx.stats.http1Requests++;
    return r;
  }
  if (u.path == "/large") {
    r.status = 200;
    r.headers.emplace_back("content-type", "application/octet-stream");
    r.headers.emplace_back("x-size", std::to_string(largeBody().size()));
    r.body = largeBody();
    if (ctx.useH2) ctx.stats.http2Requests++; else ctx.stats.http1Requests++;
    return r;
  }
  if (u.path == "/slow") {
    r.status = 200;
    r.headers.emplace_back("content-type", "application/octet-stream");
    r.headers.emplace_back("x-slow", "1");
    r.body = Bytes(512 * 1024, 'S');
    if (ctx.useH2) ctx.stats.http2Requests++; else ctx.stats.http1Requests++;
    return r;
  }
  if (u.path == "/get" && method != "POST") {
    r.status = 200;
    r.headers.emplace_back("content-type", "text/plain; charset=utf-8");
    r.headers.emplace_back("x-echo-path", u.path);
    Bytes part(4096, 'G');
    for (int i = 0; i < 10; ++i) append(r.body, View(part));
    if (ctx.useH2) ctx.stats.http2Requests++; else ctx.stats.http1Requests++;
    return r;
  }
  r.status = 404;
  r.headers.emplace_back("content-type", "text/plain");
  append(r.body, "not found\n");
  return r;
}

}
}
}
