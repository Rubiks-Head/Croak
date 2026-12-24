#pragma once

#include "detail/rawtunnel/raw_tunnel.h"
#include "detail/rawtunnel/raw_tunnel_test_helpers.h"
#include "detail/testsupport/test_server.h"
#include "detail/net/common.h"
#include <chrono>
#include <iostream>
#include <string>

namespace croak {
namespace relay {
namespace rawtunnel {
namespace testchecks {

template <class GtClient, class CheckFn, class BodyMatchFn>
void runRawChecks(GtClient& client, testhelpers::RawEchoServer& rawEchoSrv,
                  testsupport::UpstreamTestServer& tlsH1,
                  CheckFn check, BodyMatchFn bodyMatches, std::string& err) {
  testhelpers::RawCgtTransport<GtClient> re(client, 200);
  Bytes rawIn(180000);
  for (size_t i = 0; i < rawIn.size(); ++i) rawIn[i] = static_cast<uint8_t>((i * 73 + 11) & 0xff);
  check(re.open("127.0.0.1", rawEchoSrv.port(), err) && re.send(View(rawIn)) &&
        bodyMatches(testhelpers::readRawAll(re, rawIn.size()), rawIn) &&
        rawEchoSrv.connections() == 1, "RAW_OPEN verbatim plain TCP echo (180000 bytes)");
  re.abort();

  testhelpers::RawCgtTransport<GtClient> rt(client, 201);
  std::string decrypted, tlsErr;
  const std::string secret =
      "GET /get?opaque=croak-opaque-secret HTTP/1.1\r\nHost: localhost\r\n"
      "Cookie: croak-opaque-token=5f3a9c71\r\n\r\n";
  const bool tlsOk = rt.open("127.0.0.1", tlsH1.port(), tlsErr) &&
      testhelpers::tlsPassthrough(rt, "localhost", tlsH1.caCertPem(), secret, decrypted, tlsErr);
  const bool cipherOk = rt.capturedTx_.size() > 5 && rt.capturedRx_.size() > 5 &&
      rt.capturedTx_[0] == 0x16 && rt.capturedTx_[1] == 0x03 &&
      rt.capturedRx_[0] == 0x16 && rt.capturedRx_[1] == 0x03 &&
      !testhelpers::containsBytes(rt.capturedTx_, "croak-opaque-secret") &&
      !testhelpers::containsBytes(rt.capturedRx_, "croak-opaque-token");
  check(tlsOk && cipherOk && decrypted.find("200 OK") != std::string::npos,
        "RAW_OPEN BoringSSL TLS ciphertext passthrough (0x16 0x03, no HTTP plaintext)");
  rt.abort();

  testhelpers::RawCgtTransport<GtClient> rs(client, 202);
  Bytes streamIn(2 * 1024 * 1024);
  for (size_t i = 0; i < streamIn.size(); ++i)
    streamIn[i] = static_cast<uint8_t>((i * 131 + 7) & 0xff);
  const auto t0 = std::chrono::steady_clock::now();
  const bool sent = rs.open("127.0.0.1", rawEchoSrv.port(), err) && rs.send(View(streamIn));
  Bytes streamOut;
  if (sent) {
    uint8_t buf[16384];
    while (streamOut.size() < streamIn.size()) {
      const int n = rs.recv(buf, sizeof(buf));
      if (n <= 0) break;
      append(streamOut, View(buf, static_cast<size_t>(n)));
    }
  }
  const double sec = std::max(std::chrono::duration<double>(
      std::chrono::steady_clock::now() - t0).count(), 0.0001);
  const double mbs = (double(streamOut.size()) / sec) / 1e6;
  check(sent && bodyMatches(streamOut, streamIn) && mbs >= 5.0,
        "RAW_OPEN streaming throughput: " + std::to_string(mbs).substr(0, 6) +
        " MB/s over 2 MiB verbatim TCP echo (>= 5 MB/s)");
  rs.abort();
}

template <class CheckFn>
void runPolicyAndCapChecks(CheckFn check, std::string& err) {
  RawPolicy strict;
  std::string host, error;
  uint16_t port = 0;
  const bool allowed443 = parseRawOpen(strView("{\"host\":\"93.184.216.34\",\"port\":443}"),
                                       strict, host, port, error);
  const bool denied8080 = !parseRawOpen(strView("{\"host\":\"93.184.216.34\",\"port\":8080}"),
                                        strict, host, port, error) &&
                          error.find("port not allowed") != std::string::npos;
  check(allowed443 && denied8080, "RAW_OPEN default port allowlist permits 443 and rejects 8080");

  const char* blocked[] = {
      "[::ffff:127.0.0.1]", "[64:ff9b::127.0.0.1]", "[64:ff9b:1::1]",
      "[2002:7f00:1::1]", "[2001:0:4136:e378:8000:63bf:3fff:fdd2]",
      "[::ffff:0:7f00:1]"};
  bool allBlocked = true;
  for (const char* h : blocked) {
    const std::string desc = std::string("{\"host\":\"") + h + "\",\"port\":443}";
    if (parseRawOpen(strView(desc.c_str()), strict, host, port, error)) allBlocked = false;
  }
  check(allBlocked, "RAW_OPEN blocks IPv6 NAT64/6to4/Teredo/translated ranges");

  const std::string deep(140, '[');
  Json j;
  std::string jerr;
  check(!jsonParse(strView(deep.c_str()), j, jerr) &&
        jsonParse(strView("[[1]]"), j, jerr), "JsonParser enforces nesting depth cap 64");

  ByteQueue q;
  Bytes big(9 * 1024 * 1024, 0x41);
  q.push(big.data(), big.size());
  uint8_t buf[4096];
  size_t total = 0;
  for (;;) {
    const size_t n = q.read(buf, sizeof(buf));
    if (!n) break;
    total += n;
  }
  check(total < big.size(), "ByteQueue enforces byte cap");
}

}
}
}
}
