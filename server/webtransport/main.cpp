#include "webtransport_relay.h"
#include "trust/chrome_compat.h"
#include <chrono>
#include <csignal>
#include <iostream>
#include <string>
#include <thread>

int runWebTransportRelayTest(int argc, char** argv);

namespace {

volatile std::sig_atomic_t gStop = 0;
void onSignal(int) { gStop = 1; }

std::string argValue(int argc, char** argv, const std::string& name,
                     const std::string& def) {
  for (int i = 1; i < argc; ++i) {
    if (name == argv[i] && i + 1 < argc) return argv[i + 1];
  }
  return def;
}
bool hasArg(int argc, char** argv, const std::string& name) {
  for (int i = 1; i < argc; ++i) if (name == argv[i]) return true;
  return false;
}

}

int main(int argc, char** argv) {
  if (!hasArg(argc, argv, "--serve-wt")) {
    return runWebTransportRelayTest(argc, argv);
  }
  std::signal(SIGINT, onSignal);
  std::signal(SIGTERM, onSignal);
  const char* compatEnv = std::getenv("CROAK_CHROME_COMPAT");
  croak::webtransport::trust::gChromeCompat =
      hasArg(argc, argv, "--chrome-compat") ||
      (compatEnv && compatEnv[0] && std::string(compatEnv) != "0");
  croak::webtransport::WebTransportOptions opts;
  opts.host = argValue(argc, argv, "--host", "127.0.0.1");
  opts.port = static_cast<uint16_t>(std::stoi(argValue(argc, argv, "--port", "4433")));
  opts.path = argValue(argc, argv, "--path", "/gtp");
  opts.certPemPath = argValue(argc, argv, "--cert-out", "");
  opts.verifyEgress = !hasArg(argc, argv, "--no-verify-egress");
  croak::webtransport::WebTransportRelay relay(opts);
  std::string error;
  if (!relay.start(error)) {
    std::cerr << "webtransport_relay: start failed: " << error << "\n";
    return 1;
  }
  std::cout << "Croak WebTransport/QUIC relay listening on " << relay.endpoint()
            << (croak::webtransport::trust::gChromeCompat ? " [chrome-compat]" : "")
            << std::endl;
  while (!gStop) {
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
  }
  relay.stop();
  std::cout << "Croak WebTransport/QUIC relay stopped" << std::endl;
  return 0;
}
