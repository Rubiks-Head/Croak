#include "detail/cli.h"

#include "relay.h"
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <sstream>
#include <thread>

namespace croak {
namespace relay {
namespace {

std::atomic<bool> gStop{false};
void onSignal(int) { gStop = true; }

std::string readFile(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) return "";
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

void usage() {
  std::cout << "Usage: croak_relay_test --serve [--port 9100] [--host 127.0.0.1] "
               "[--path /gtp] [--ca root.pem] [--no-verify] [--proxy http://host:port]\n"
               "       croak_relay_test            (runs the built-in end-to-end suite)\n";
}

}

bool serveMode(int argc, char** argv) {
  bool serve = false;
  uint16_t port = 9100;
  std::string host = "127.0.0.1", path = "/gtp", caPem, proxyUrl;
  bool verify = true;
  for (int i = 1; i < argc; ++i) {
    const std::string a = argv[i];
    auto next = [&](const char* name) -> std::string {
      if (i + 1 >= argc) { std::cerr << "missing value for " << name << "\n"; return ""; }
      return argv[++i];
    };
    if (a == "--serve") serve = true;
    else if (a == "--port") port = static_cast<uint16_t>(std::atoi(next("--port").c_str()));
    else if (a == "--host") host = next("--host");
    else if (a == "--path") path = next("--path");
    else if (a == "--ca") caPem = readFile(next("--ca"));
    else if (a == "--no-verify") verify = false;
    else if (a == "--proxy") proxyUrl = next("--proxy");
    else if (a == "--help" || a == "-h") { usage(); return true; }
    else { std::cerr << "unknown argument: " << a << "\n"; usage(); return true; }
  }
  if (!serve) return false;

  TlsConfig cfg;
  cfg.verify = verify;
  cfg.caPem = caPem;
  cfg.alpn = "h2,http/1.1";
  cfg.proxyUrl = proxyUrl;
  RelayOptions opts;
  opts.host = host;
  opts.port = port;
  opts.path = path;
  opts.tls = std::make_shared<SharedTls>(cfg);
  CroakRelay relay(opts);
  std::string err;
  if (!relay.start(err)) {
    std::cerr << "relay: start failed: " << err << "\n";
    return true;
  }
  std::signal(SIGINT, onSignal);
#ifdef SIGTERM
  std::signal(SIGTERM, onSignal);
#endif
  std::cout << "Croak C++ CGT/1 relay listening on " << relay.endpoint()
            << " (egress: H3 if QUIC driver, else H2 ALPN / HTTP/1.1; TLS: BoringSSL)\n"
            << std::flush;
  while (!gStop) std::this_thread::sleep_for(std::chrono::milliseconds(100));
  relay.stop();
  std::cout << "relay stopped\n";
  return true;
}

}
}
