#include "plugins/plugin_registry.h"
#include "plugins/detail/core/internal.h"
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

using namespace croak;
using namespace croak::plugins;

namespace {

int checks = 0;
#define CHECK(x) do { ++checks; if (!(x)) { \
  std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); std::abort(); } } while (0)

#ifdef _WIN32
constexpr const char* kGoodModule = "/libsample_plugin_module.dll";
constexpr const char* kBadModule = "/libbad_abi_plugin_module.dll";
#else
constexpr const char* kGoodModule = "/libsample_plugin_module.so";
constexpr const char* kBadModule = "/libbad_abi_plugin_module.so";
#endif

std::string modulePath(const char* suffix) {
  return std::string(CROAK_PLUGIN_TEST_MODULE_DIR) + suffix;
}

class MemoryChannel final : public ByteTransport {
 public:
  void connect(MemoryChannel& peer) { peer_ = &peer; }
  void push(View data) {
    std::lock_guard<std::mutex> lock(mu_);
    append(in_, data);
  }
  Bytes drain() {
    std::lock_guard<std::mutex> lock(mu_);
    Bytes out = std::move(in_);
    in_.clear();
    return out;
  }
  bool send(View data) override {
    if (!peer_) return false;
    peer_->push(data);
    return true;
  }
  int recv(uint8_t* dst, size_t max) override {
    std::lock_guard<std::mutex> lock(mu_);
    if (in_.empty() || max == 0) return 0;
    const size_t n = std::min(max, in_.size());
    std::memcpy(dst, in_.data(), n);
    in_.erase(in_.begin(), in_.begin() + static_cast<ptrdiff_t>(n));
    return static_cast<int>(n);
  }

 private:
  std::mutex mu_;
  Bytes in_;
  MemoryChannel* peer_ = nullptr;
};

void makePair(MemoryChannel& a, MemoryChannel& b) {
  a.connect(b);
  b.connect(a);
}

class PassThroughTls final : public TlsSession {
 public:
  explicit PassThroughTls(ByteTransport& transport) : transport_(transport) {}
  bool handshake(const TlsOptions& opts) override {
    alpn_ = opts.alpn;
    return true;
  }
  bool write(View data) override { return transport_.send(data); }
  int read(uint8_t* dst, size_t max) override { return transport_.recv(dst, max); }
  std::string alpn() const override { return alpn_; }
  std::string lastError() const override { return {}; }
  bool enableQuic(const std::vector<uint8_t>&) override { return true; }
  bool quicKeys(uint8_t, QuicKeySet&) const override { return false; }

 private:
  ByteTransport& transport_;
  std::string alpn_;
};

class ThreadProbePlugin : public detail::PluginBase {
 public:
  explicit ThreadProbePlugin(std::string name, uint32_t version = makeVersion(1, 0, 0))
      : name_(std::move(name)), version_(version) {}
  std::string name() const override { return name_; }
  uint32_t version() const override { return version_; }
  uint64_t capabilities() const override {
    return static_cast<uint64_t>(PluginCapability::ByteTransport);
  }
  std::vector<std::string> dependencies() const override { return {}; }
  std::string description() const override { return "thread-safety probe"; }
  bool healthCheck(std::string& reason) const override {
    ++healthCalls;
    reason = "ok";
    return true;
  }
  static std::atomic<size_t> healthCalls;

 private:
  std::string name_;
  uint32_t version_;
};
std::atomic<size_t> ThreadProbePlugin::healthCalls{0};

class ExperimentalPlugin final : public ThreadProbePlugin {
 public:
  using ThreadProbePlugin::ThreadProbePlugin;
  uint64_t capabilities() const override {
    return static_cast<uint64_t>(PluginCapability::Experimental);
  }
};

int indexOf(const std::vector<std::string>& order, const std::string& name) {
  for (size_t i = 0; i < order.size(); ++i) {
    if (order[i] == name) return static_cast<int>(i);
  }
  return -1;
}

void testRegistrationAndLookup() {
  PluginRegistry reg;
  CHECK(reg.featureFlags() == kDefaultFeatureFlags);
  CHECK(reg.size() == 0);
  CHECK(!(reg.featureFlags() & static_cast<uint32_t>(PluginFeatureFlag::AllowDynamicLoad)));
  CHECK(reg.get("nope") == nullptr);
  CHECK(reg.contains("nope") == false);

  const auto specs = PluginRegistry::builtinDescriptors();
  CHECK(specs.size() == 5);
  CHECK(specs[0].name == "boringssl-tls" && specs[1].name == "cgt1-ws");
  CHECK(specs[2].name == "quic-h3" && specs[3].name == "webtransport-relay");
  CHECK(specs[4].name == "sample-custom");
  CHECK(specs[3].dependencies.size() == 2);

  std::string error;
  CHECK(!reg.registerPlugin(makeSampleCustomPlugin(), error));
  CHECK(error.find("missing dependency") != std::string::npos);
  CHECK(!reg.lastError().empty());

  CHECK(reg.registerBuiltins(error));
  CHECK(reg.size() == 5);
  auto tls = reg.get("boringssl-tls");
  CHECK(tls != nullptr);
  CHECK(tls->version() == makeVersion(1, 0, 0));
  CHECK(hasCapability(tls->capabilities(), PluginCapability::TlsSession));
  CHECK(hasCapability(tls->capabilities(), PluginCapability::HttpSession));
  CHECK(versionString(tls->version()) == "1.0.0");

  const std::vector<std::string> order = reg.loadOrder();
  CHECK(order.size() == 5);
  CHECK(indexOf(order, "boringssl-tls") < indexOf(order, "quic-h3"));
  CHECK(indexOf(order, "boringssl-tls") < indexOf(order, "sample-custom"));
  CHECK(indexOf(order, "quic-h3") < indexOf(order, "webtransport-relay"));
  CHECK(indexOf(order, "cgt1-ws") < indexOf(order, "webtransport-relay"));
  CHECK(reg.list().size() == 5);
  CHECK(reg.list()[0].name == order[0]);

  CHECK(!reg.registerPlugin(makeBoringTlsPlugin(), error));
  CHECK(error.find("duplicate") != std::string::npos);
  CHECK(!reg.unregister("boringssl-tls", error));
  CHECK(error.find("required by") != std::string::npos);
  CHECK(reg.unregister("sample-custom", error));
  CHECK(reg.size() == 4);
  CHECK(!reg.contains("sample-custom"));
  CHECK(reg.get("sample-custom") == nullptr);
  CHECK(!reg.unregister("sample-custom", error));

  reg.enableFeature(PluginFeatureFlag::AllowOverride);
  CHECK(reg.registerPlugin(
      std::make_shared<ThreadProbePlugin>("boringssl-tls", makeVersion(2, 0, 0)), error));
  CHECK(reg.size() == 4);
  CHECK(reg.get("boringssl-tls")->version() == makeVersion(2, 0, 0));
  CHECK(indexOf(reg.loadOrder(), "boringssl-tls") < indexOf(reg.loadOrder(), "quic-h3"));
}

void testFeatureFlagsAndHealth() {
  std::string error;
  PluginRegistry strict;
  CHECK(!strict.registerPlugin(std::make_shared<ExperimentalPlugin>("exp"), error));
  CHECK(error.find("Experimental") != std::string::npos);

  PluginRegistry relaxed(static_cast<uint32_t>(PluginFeatureFlag::AllowExperimental));
  CHECK(relaxed.registerPlugin(makeSampleCustomPlugin(), error));
  CHECK(relaxed.registerPlugin(std::make_shared<ExperimentalPlugin>("exp"), error));
  CHECK(relaxed.get("exp") != nullptr);
  CHECK(relaxed.size() == 2);

  PluginRegistry experimental(static_cast<uint32_t>(PluginFeatureFlag::AllowExperimental));
  CHECK(experimental.registerPlugin(std::make_shared<ExperimentalPlugin>("exp"), error));
  experimental.disableFeature(PluginFeatureFlag::AllowExperimental);
  CHECK(!(experimental.featureFlags() &
          static_cast<uint32_t>(PluginFeatureFlag::AllowExperimental)));

  PluginRegistry unhealthy;
  CHECK(!unhealthy.registerPlugin(nullptr, error));
  CHECK(error == "null plugin");
}

const CroakPluginModuleV1* goodEntry(const CroakPluginHostV1* host) {
  if (!host || host->magic != kAbiMagic || host->abi_version != kAbiVersion ||
      host->size != sizeof(CroakPluginHostV1)) {
    return nullptr;
  }
  struct Local {
    static bool check(uint32_t v, uint32_t sz) {
      return v == kAbiVersion && sz == sizeof(CroakPluginHostV1);
    }
    static size_t enumerate(TransportPlugin** out, size_t cap) {
      if (!out || cap < 1) return 1;
      out[0] = makeSampleCustomPlugin().release();
      return 1;
    }
    static void destroy(TransportPlugin* p) { delete p; }
  };
  static const CroakPluginModuleV1 module{kAbiMagic, kAbiVersion,
      static_cast<uint32_t>(sizeof(CroakPluginModuleV1)), kAbiVersion,
      Local::check, Local::enumerate, Local::destroy};
  return &module;
}

const CroakPluginModuleV1* badMagicEntry(const CroakPluginHostV1*) {
  static const CroakPluginModuleV1 module{0xDEADBEEFu, kAbiVersion,
      static_cast<uint32_t>(sizeof(CroakPluginModuleV1)), kAbiVersion,
      nullptr, nullptr, nullptr};
  return &module;
}

void testAbiRejection() {
  std::string error;
  CroakPluginHostV1 host{kAbiMagic, kAbiVersion,
                         static_cast<uint32_t>(sizeof(CroakPluginHostV1)), nullptr, nullptr};
  CHECK(PluginRegistry::handshake(host, nullptr, error) == nullptr);
  CHECK(PluginRegistry::handshake(host, badMagicEntry, error) == nullptr);
  const CroakPluginModuleV1* ok = PluginRegistry::handshake(host, goodEntry, error);
  CHECK(ok != nullptr);
  CHECK(ok->abi_version == kAbiVersion);

  CroakPluginModuleV1 bad = *ok;
  bad.magic = 0x12345678u;
  CHECK(!PluginRegistry::validateModule(bad, error));
  CHECK(error.find("magic") != std::string::npos);
  bad = *ok; bad.abi_version = kAbiVersion + 1;
  CHECK(!PluginRegistry::validateModule(bad, error));
  CHECK(error.find("version") != std::string::npos);
  bad = *ok; bad.size = 4;
  CHECK(!PluginRegistry::validateModule(bad, error));
  bad = *ok; bad.host_abi_version = 99;
  CHECK(!PluginRegistry::validateModule(bad, error));
  bad = *ok; bad.destroy = nullptr;
  CHECK(!PluginRegistry::validateModule(bad, error));
  bad = *ok; bad.abi_check = [](uint32_t, uint32_t) { return false; };
  CHECK(!PluginRegistry::validateModule(bad, error));
  CHECK(PluginRegistry::validateModule(*ok, error));

  host.abi_version = 2;
  CHECK(PluginRegistry::handshake(host, goodEntry, error) == nullptr);
  host.abi_version = kAbiVersion;

  PluginRegistry reg;
  CHECK(reg.loadAbiModule(badMagicEntry, error) == LoadStatus::UnsupportedAbi);
  CHECK(reg.loadAbiModule(nullptr, error) == LoadStatus::UnsupportedAbi);
  CHECK(reg.size() == 0);
  CHECK(reg.loadAbiModule(goodEntry, error) == LoadStatus::RegisterFailed);
  CHECK(reg.size() == 0);
  CHECK(reg.registerBuiltins(error));
  CHECK(reg.unregister("sample-custom", error));
  CHECK(reg.loadAbiModule(goodEntry, error) == LoadStatus::Ok);
  CHECK(reg.contains("sample-custom"));
  CHECK(std::string(loadStatusName(LoadStatus::UnsupportedAbi)) == "unsupported-abi");
}

void testCustomPluginRoundTrip() {
  PluginRegistry reg;
  std::string error;
  CHECK(reg.registerBuiltins(error));
  auto custom = reg.get("sample-custom");
  CHECK(custom != nullptr);

  MemoryChannel peerA, peerB;
  makePair(peerA, peerB);
  PluginContext ctx;
  auto framed = custom->makeByteTransport(ctx, peerB);
  CHECK(framed != nullptr);

  const char* msg = "ping";
  CHECK(framed->send(View(reinterpret_cast<const uint8_t*>(msg), 4)));
  const Bytes wire = peerA.drain();
  const std::string expected = std::string("CROAK-CUSTOM") +
      std::string(reinterpret_cast<const char*>(writeVarint(4).data()), 1) + "ping";
  CHECK(std::string(wire.begin(), wire.end()) == expected);

  Bytes reply = {0x43, 0x52, 0x4f, 0x41, 0x4b, 0x2d, 0x43, 0x55, 0x53, 0x54, 0x4f, 0x4d};
  append(reply, View(writeVarint(4)));
  append(reply, "pong");
  CHECK(peerA.send(View(reply)));
  uint8_t buf[32] = {};
  const int n = framed->recv(buf, sizeof(buf));
  CHECK(n == 4);
  CHECK(std::memcmp(buf, "pong", 4) == 0);

  auto cgt = reg.get("cgt1-ws")->makeByteTransport(ctx, peerB);
  CHECK(cgt->send(View(reinterpret_cast<const uint8_t*>("abc"), 3)));
  const Bytes cgtWire = peerA.drain();
  CHECK(cgtWire.size() == 4 && cgtWire[0] == 3 && std::memcmp(cgtWire.data() + 1, "abc", 3) == 0);
  CHECK(peerA.send(View(cgtWire)));
  uint8_t cgtBuf[8] = {};
  CHECK(cgt->recv(cgtBuf, sizeof(cgtBuf)) == 3 && std::memcmp(cgtBuf, "abc", 3) == 0);

  auto wt = reg.get("webtransport-relay")->makeByteTransport(ctx, peerB);
  CHECK(wt->send(View(reinterpret_cast<const uint8_t*>("wt"), 2)));
  const Bytes wtWire = peerA.drain();
  CHECK(wtWire.size() == 4 && wtWire[0] == 0x00 && wtWire[1] == 2);
  CHECK(peerA.send(View(wtWire)));
  uint8_t wtBuf[8] = {};
  CHECK(wt->recv(wtBuf, sizeof(wtBuf)) == 2 && std::memcmp(wtBuf, "wt", 2) == 0);

  MemoryChannel h3Peer, h3Client;
  makePair(h3Peer, h3Client);
  Bytes h3Resp = encodeH3Frame(H3Frame::Headers,
                               encodeQpackHeaders({{":status", "200"}, {"x-h3", "yes"}}));
  append(h3Resp, View(encodeH3Frame(
      H3Frame::Data, View(reinterpret_cast<const uint8_t*>("hello h3"), 8))));
  CHECK(h3Peer.send(View(h3Resp)));
  auto pluginH3 = reg.get("quic-h3")->makeHttpSession(h3Client);
  CHECK(pluginH3 != nullptr && pluginH3->protocol() == "h3");
  auto h3 = detail::makeH3HttpSession(std::make_unique<PassThroughTls>(h3Client));
  TlsOptions opts;
  opts.alpn = "h3";
  CHECK(h3->connect(opts, error));
  HttpRequest req{"GET", "https", "example.com", "/hello"};
  const EngineResult result = h3->request(req);
  CHECK(result.status == 200);
  CHECK(std::string(result.body.begin(), result.body.end()) == "hello h3");
  CHECK(h3Peer.drain().size() >= 5);
}

void testDynamicLoading() {
  PluginRegistry reg;
  std::string error;
  const std::string good = modulePath(kGoodModule);
  const std::string bad = modulePath(kBadModule);
  CHECK(reg.loadDynamicModule(good, error) == LoadStatus::Disabled);
  CHECK(error.find("disabled") != std::string::npos);
  CHECK(reg.loadedModuleCount() == 0);

  reg.enableFeature(PluginFeatureFlag::AllowDynamicLoad);
  CHECK(reg.registerBuiltins(error));
  CHECK(reg.unregister("sample-custom", error));

  reg.setTrustedDirectory(CROAK_PLUGIN_TEST_MODULE_DIR);
  CHECK(reg.loadDynamicModule(bad, error) == LoadStatus::UnsupportedAbi);
  CHECK(error.find("version") != std::string::npos);
  CHECK(reg.loadedModuleCount() == 0);

  CHECK(reg.loadDynamicModule(good, error) == LoadStatus::Ok);
  CHECK(reg.loadedModuleCount() == 1);
  CHECK(reg.contains("sample-custom"));
  const auto p = reg.get("sample-custom");
  CHECK(p != nullptr && p->name() == "sample-custom");
  CHECK(reg.loadDynamicModule(good, error) == LoadStatus::RegisterFailed);
  CHECK(reg.loadDynamicModule("C:/nonexistent/plugins/fake.dll", error) == LoadStatus::InvalidPath);

  CHECK(!reg.unloadDynamicModule(good, error));
  CHECK(reg.unregister("sample-custom", error));
  CHECK(reg.unloadDynamicModule(good, error));
  CHECK(reg.loadedModuleCount() == 0);
  CHECK(!reg.unloadDynamicModule(good, error));

  reg.setTrustedDirectory(std::string(CROAK_PLUGIN_TEST_MODULE_DIR) + "/trusted_only");
  CHECK(reg.loadDynamicModule(good, error) == LoadStatus::InvalidPath);
}

void testThreadSafety() {
  PluginRegistry reg(0);
  const size_t healthBefore = ThreadProbePlugin::healthCalls.load();
  std::atomic<bool> writersDone{false};
  std::atomic<size_t> okOps{0}, failOps{0};
  constexpr int kWriters = 4;
  constexpr int kIterations = 150;

  std::vector<std::thread> threads;
  for (int t = 0; t < kWriters; ++t) {
    threads.emplace_back([&, t] {
      for (int i = 0; i < kIterations; ++i) {
        const std::string name = "probe-" + std::to_string(t) + "-" + std::to_string(i);
        std::string error;
        if (!reg.registerPlugin(std::make_shared<ThreadProbePlugin>(name), error)) {
          ++failOps; continue;
        }
        if (reg.get(name) == nullptr) { ++failOps; continue; }
        if (!reg.contains(name)) { ++failOps; continue; }
        if (!reg.unregister(name, error)) { ++failOps; continue; }
        ++okOps;
      }
    });
  }
  for (int r = 0; r < 4; ++r) {
    threads.emplace_back([&] {
      while (!writersDone.load()) {
        const auto list = reg.list();
        (void)reg.size();
        (void)reg.get("never-registered");
        if (list.size() > kWriters) ++failOps;
        ++okOps;
      }
    });
  }
  for (int t = 0; t < kWriters; ++t) threads[t].join();
  writersDone.store(true);
  for (size_t i = kWriters; i < threads.size(); ++i) threads[i].join();

  CHECK(failOps.load() == 0);
  CHECK(okOps.load() > kWriters * kIterations);
  CHECK(reg.size() == 0);
  CHECK(reg.list().empty());
  CHECK(ThreadProbePlugin::healthCalls.load() - healthBefore == kWriters * kIterations);
}

}

int main() {
  testRegistrationAndLookup();
  testFeatureFlagsAndHealth();
  testAbiRejection();
  testCustomPluginRoundTrip();
  testDynamicLoading();
  testThreadSafety();
  std::printf("plugin_registry_test: %d checks passed\n", checks);
  return 0;
}
