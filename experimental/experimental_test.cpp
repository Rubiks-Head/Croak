#include "experimental_module.h"
#include "feature_flags.h"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <set>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#include <stdlib.h>
#define setenvImpl(name, value) _putenv_s(name, value)
#else
#include <cstdlib>
#define setenvImpl(name, value) setenv(name, value, 1)
#endif

using namespace croak::experimental;

namespace {

int totalChecks = 0;
int failedChecks = 0;

void check(bool ok, const std::string& label) {
  ++totalChecks;
  if (!ok) {
    ++failedChecks;
    std::printf("  FAIL: %s\n", label.c_str());
  }
}

struct JsonValidator {
  const std::string& s;
  size_t p = 0;
  bool bad = false;

  void ws() {
    while (p < s.size() && (s[p] == ' ' || s[p] == '\n' || s[p] == '\r' || s[p] == '\t')) ++p;
  }
  bool str() {
    if (p >= s.size() || s[p] != '"') return false;
    ++p;
    while (p < s.size() && s[p] != '"') {
      if (s[p] == '\\') {
        ++p;
        if (p >= s.size()) return false;
      }
      ++p;
    }
    if (p >= s.size()) return false;
    ++p;
    return true;
  }
  void value() {
    ws();
    if (p >= s.size()) { bad = true; return; }
    char c = s[p];
    if (c == '"') { if (!str()) bad = true; return; }
    if (c == '{') {
      ++p; ws();
      if (p < s.size() && s[p] == '}') { ++p; return; }
      for (;;) {
        ws();
        if (!str()) { bad = true; return; }
        ws();
        if (p >= s.size() || s[p] != ':') { bad = true; return; }
        ++p;
        value();
        if (bad) return;
        ws();
        if (p < s.size() && s[p] == ',') { ++p; continue; }
        if (p < s.size() && s[p] == '}') { ++p; return; }
        bad = true;
        return;
      }
    }
    if (c == '[') {
      ++p; ws();
      if (p < s.size() && s[p] == ']') { ++p; return; }
      for (;;) {
        value();
        if (bad) return;
        ws();
        if (p < s.size() && s[p] == ',') { ++p; continue; }
        if (p < s.size() && s[p] == ']') { ++p; return; }
        bad = true;
        return;
      }
    }
    if (s.compare(p, 4, "true") == 0) { p += 4; return; }
    if (s.compare(p, 5, "false") == 0) { p += 5; return; }
    if (s.compare(p, 4, "null") == 0) { p += 4; return; }
    const size_t start = p;
    while (p < s.size() && ((s[p] >= '0' && s[p] <= '9') || s[p] == '-' || s[p] == '.')) ++p;
    if (p == start) bad = true;
  }
  bool ok() {
    value();
    ws();
    return !bad && p == s.size();
  }
};

bool validJson(const std::string& s) {
  JsonValidator v{s};
  return v.ok();
}

struct ProbeModule : ExperimentalModule {
  static std::atomic<int> constructed;
  static std::atomic<int> initialized;
  std::string id;
  FeatureFlag flag = FeatureFlag::None;

  ProbeModule(std::string name, FeatureFlag f) : id(std::move(name)), flag(f) {
    ++constructed;
  }
  std::string name() const override { return id; }
  FeatureFlag requiredFlag() const override { return flag; }
  bool initialize(std::string& error) override {
    ++initialized;
    error.clear();
    return true;
  }
};
std::atomic<int> ProbeModule::constructed{0};
std::atomic<int> ProbeModule::initialized{0};

std::unique_ptr<ExperimentalModule> makeProbe(const std::string& id, FeatureFlag flag) {
  return std::unique_ptr<ExperimentalModule>(new ProbeModule(id, flag));
}

void testRegistryAndDefaults() {
  const auto& reg = flagRegistry();
  check(reg.size() == 9, "registry has 9 flags");
  std::set<uint32_t> bits;
  for (const auto& info : reg) {
    bits.insert(maskOf(info.flag));
    check(flagName(info.flag) != nullptr, std::string("flagName ") + info.name);
    FeatureFlag parsed = FeatureFlag::None;
    check(flagFromName(info.name, parsed) && parsed == info.flag,
          std::string("flagFromName ") + info.name);
  }
  check(bits.size() == 9, "all flag bits distinct");
  check(maskOf(FeatureFlag::All) == 0x1ff, "All mask is 0x1ff");
  check(validMask(maskOf(FeatureFlag::All)) && !validMask(0x200),
        "validMask bounds unknown bits");

  FeatureFlag f = FeatureFlag::None;
  check(flagFromName("pq-tls", f) && f == FeatureFlag::PQ_TLS, "normalized alias pq-tls");
  check(flagFromName("zero rtt", f) && f == FeatureFlag::ZERO_RTT, "normalized alias 'zero rtt'");
  check(flagFromName("HTTP3_DATAGRAMS", f) && f == FeatureFlag::HTTP3_DATAGRAMS, "uppercase name");
  check(!flagFromName("PQ_TLS_EXTRA", f), "unknown flag rejected by name");
  check(!flagFromName("", f), "empty flag name rejected");
  check(normalizeFlagName(" doh-fallback ") == "DOH_FALLBACK", "normalizeFlagName trims/uppercases");

  FeatureFlags flags;
  check(flags.mask() == 0, "safe default mask is 0");
  for (const auto& info : reg) check(!flags.isEnabled(info.flag),
                                     std::string("default off: ") + info.name);
  check(!flags.isEnabled("NONEXISTENT"), "unknown name isEnabled false");
  const std::string diag = flags.diagnosticsJson();
  check(validJson(diag), "diagnostics JSON is well-formed");
  check(diag.find("\"mask\":0") != std::string::npos, "diagnostics JSON mask=0");
  check(diag.find("\"enabled\":true") == std::string::npos, "diagnostics JSON all disabled");
  check(flags.diagnosticsText().find("defaults: all off") != std::string::npos,
        "diagnostics text reports safe defaults");
}

void testConfigParsing() {
  FeatureFlags flags;
  std::string err;
  check(flags.parseConfig("{\"PQ_TLS\": true, \"ZERO_RTT\": false, \"HTTP3_DATAGRAMS\": 1}", &err),
        "JSON config accepted");
  check(flags.mask() == (maskOf(FeatureFlag::PQ_TLS) | maskOf(FeatureFlag::HTTP3_DATAGRAMS)),
        "JSON config sets expected bits");
  check(flags.isEnabled("pq_tls") && !flags.isEnabled("zero_rtt"), "config boolean values");
  check(flags.snapshot()[0].source == FlagSource::Config, "config source recorded");

  const std::string ts =
      "// optional TypeScript config\n"
      "export const CROAK_EXPERIMENTAL = {\n"
      "  pq-tls: true,\n"
      "  \"zero_rtt\": off, /* disabled */\n"
      "  WEBTRANSPORT: false,\n"
      "  features: [\"DOH_FALLBACK\", \"BROTLI_ZSTD\"],\n"
      "} as const;\n";
  err.clear();
  const bool tsOk = flags.parseConfig(ts, &err);
  check(tsOk, "TS config with comments/arrays/accepted: " + err);
  check(flags.mask() == (maskOf(FeatureFlag::PQ_TLS) | maskOf(FeatureFlag::DOH_FALLBACK) |
                         maskOf(FeatureFlag::BROTLI_ZSTD)),
        "TS config produces expected mask");

  err.clear();
  const bool nestedOk = flags.parseConfig("{\"experimental\": {\"QUIC_MULTIPATH\": true}}", &err);
  check(nestedOk, "nested experimental object accepted: " + err);
  check(flags.mask() == maskOf(FeatureFlag::QUIC_MULTIPATH), "nested object sets bit");
  err.clear();
  const bool listOk = flags.parseConfig("{\"CROAK_EXPERIMENTAL\": \"ADAPTIVE_H3, SIMD_CRYPTO\"}", &err);
  check(listOk, "group string list accepted: " + err);
  check(flags.mask() == (maskOf(FeatureFlag::ADAPTIVE_H3) | maskOf(FeatureFlag::SIMD_CRYPTO)),
        "group string list sets bits");
  check(flags.parseConfig("{\"features\": \"all\"}", &err), "features=all accepted");
  check(flags.mask() == maskOf(FeatureFlag::All), "features=all enables every flag");
  check(flags.parseConfig("{\"features\": \"none\"}", &err), "features=none accepted");
  check(flags.mask() == 0, "features=none resets every flag");
  check(flags.parseConfig("{}", &err), "empty config accepted");
  check(flags.mask() == 0, "empty config clears mask");

  const uint32_t before = flags.mask();
  check(!flags.parseConfig("{\"PQ_TLS\": true, \"BOGUS_FLAG\": true}", &err),
        "unknown flag rejected");
  check(err.find("unknown experimental flag") != std::string::npos, "unknown flag error text");
  check(flags.mask() == before, "invalid config does not mutate mask");
  check(flags.lastError().find("BOGUS_FLAG") != std::string::npos, "lastError retains rejection");
  check(flags.diagnosticsJson().find("BOGUS_FLAG") != std::string::npos,
        "diagnostics JSON reports lastError");
  check(!flags.parseConfig("{\"PQ_TLS\": \"maybe\"}", &err), "invalid boolean value rejected");
  check(flags.mask() == before, "invalid boolean does not mutate mask");
  check(!flags.parseConfig("{\"PQ_TLS\": true} trailing", &err), "trailing garbage rejected");
  check(flags.mask() == before, "trailing garbage does not mutate mask");
  check(!flags.parseConfig("{\"experimental\": \"PQ_TLS, UNKNOWN\"}", &err),
        "unknown flag in group list rejected");
  check(!flags.parseConfig("{", &err), "malformed config rejected");
  check(validJson(flags.diagnosticsJson()) &&
        flags.diagnosticsJson().find("\"lastError\"") != std::string::npos,
        "diagnostics JSON always includes lastError");
}

void testListsAndEnvironment() {
  FeatureFlags flags;
  std::string err;
  check(flags.parseFlagList("pq_tls, +zero_rtt, -doh_fallback", &err), "flag list parsed");
  check(flags.mask() == (maskOf(FeatureFlag::PQ_TLS) | maskOf(FeatureFlag::ZERO_RTT)),
        "flag list +/- semantics");
  check(flags.parseFlagList("all -SIMD_CRYPTO", &err), "all minus one parsed");
  check(flags.mask() == (maskOf(FeatureFlag::All) & ~maskOf(FeatureFlag::SIMD_CRYPTO)),
        "all minus one mask");
  const uint32_t before = flags.mask();
  check(!flags.parseFlagList("PQ_TLS, NOT_A_FLAG", &err), "invalid list token rejected");
  check(flags.mask() == before, "invalid list token atomic");

  check(flags.applyEnvironment("PQ_TLS", {{"ZERO_RTT", "true"}, {"DOH_FALLBACK", "off"}}, &err),
        "pure env parsing accepted");
  check(flags.mask() == (maskOf(FeatureFlag::PQ_TLS) | maskOf(FeatureFlag::ZERO_RTT)),
        "pure env list + per-flag overrides");
  check(!flags.applyEnvironment("PQ_TLS", {{"ZERO_RTT", "maybe"}}, &err),
        "invalid per-flag env value rejected");
  check(flags.mask() == (maskOf(FeatureFlag::PQ_TLS) | maskOf(FeatureFlag::ZERO_RTT)),
        "invalid env value atomic");
  check(!flags.applyEnvironment("UNKNOWN_ENV_FLAG", {}, &err), "unknown env flag rejected");

  setenvImpl("CROAK_EXPERIMENTAL", "SIMD_CRYPTO");
  setenvImpl("CROAK_EXP_DOH_FALLBACK", "1");
  check(flags.applyEnvironment(&err), "real environment parsing accepted: " + err);
  check(flags.mask() == (maskOf(FeatureFlag::SIMD_CRYPTO) | maskOf(FeatureFlag::DOH_FALLBACK)),
        "real env var precedence");
  setenvImpl("CROAK_EXPERIMENTAL", "");
  setenvImpl("CROAK_EXP_DOH_FALLBACK", "");
  check(flags.applyEnvironment(&err) && flags.mask() == 0, "cleared env restores defaults");

  flags.setMask(maskOf(FeatureFlag::PQ_TLS) | 0x200);
  check(flags.mask() == maskOf(FeatureFlag::PQ_TLS), "setMask ignores unknown bits");
  check(flags.snapshot()[0].source == FlagSource::Api, "API source recorded");
  check(flags.diagnosticsText().find("PQ_TLS=on [api") != std::string::npos,
        "diagnostics text reports active flag and source");
  flags.reset();
}

void testCApi() {
  uint32_t bit = 0;
  check(croak_experimental_flag_from_name("quic-multipath", &bit) == 1 &&
        bit == maskOf(FeatureFlag::QUIC_MULTIPATH), "C API name lookup");
  check(croak_experimental_flag_from_name("not_real", &bit) == 0, "C API unknown name rejected");
  check(croak_experimental_flag_from_name(nullptr, &bit) == 0, "C API null name rejected");
  check(croak_experimental_is_enabled(bit) == 0, "C API default off");
  check(croak_experimental_enable(bit) == 0 && croak_experimental_is_enabled(bit) == 1,
        "C API enable");
  check(croak_experimental_enable(0) == -1 && croak_experimental_enable(0x200) == -1,
        "C API rejects invalid bits");
  check(croak_experimental_mask() == bit, "C API mask");

  char err[256] = {};
  check(croak_experimental_parse_config("{\"PQ_TLS\": true}", err, sizeof(err)) == 0,
        "C API parse config valid");
  check(croak_experimental_is_enabled(maskOf(FeatureFlag::PQ_TLS)) == 1 &&
        croak_experimental_is_enabled(bit) == 0, "C API config replaces prior mask");
  check(croak_experimental_parse_config("{\"NOPE\": true}", err, sizeof(err)) == -1 &&
        std::strlen(err) > 0, "C API parse config error reported");
  check(croak_experimental_parse_env("ZERO_RTT", err, sizeof(err)) == 0 &&
        croak_experimental_is_enabled(maskOf(FeatureFlag::ZERO_RTT)) == 1,
        "C API parse env list");

  const size_t need = croak_experimental_diagnostics_json(nullptr, 0);
  check(need > 100, "C API diagnostics length");
  std::string json(need + 1, '\0');
  check(croak_experimental_diagnostics_json(&json[0], json.size()) == need &&
        validJson(std::string(json.c_str())), "C API diagnostics valid JSON");
  check(croak_experimental_disable(maskOf(FeatureFlag::ZERO_RTT)) == 0 &&
        croak_experimental_is_enabled(maskOf(FeatureFlag::ZERO_RTT)) == 0,
        "C API disable");
  globalFeatureFlags().reset();
  check(croak_experimental_mask() == 0, "C API reset to defaults");
}

void testModuleLoader() {
  ProbeModule::constructed = 0;
  ProbeModule::initialized = 0;
  FeatureFlags flags;
  std::vector<std::string> logLines;
  ExperimentalModuleLoader loader(flags, [&](const std::string& line) { logLines.push_back(line); });
  std::string err;

  const auto factory = [](const std::string& id, FeatureFlag f) -> ModuleFactory {
    return [id, f]() { return makeProbe(id, f); };
  };
  check(loader.registerModule("pq_tls_module", FeatureFlag::PQ_TLS,
                              factory("pq", FeatureFlag::PQ_TLS), &err), "register PQ_TLS module");
  check(loader.registerModule("zero_rtt_module", FeatureFlag::ZERO_RTT,
                              factory("0rtt", FeatureFlag::ZERO_RTT), &err), "register ZERO_RTT module");
  check(loader.registerModule("wt_module", FeatureFlag::WEBTRANSPORT,
                              factory("wt", FeatureFlag::WEBTRANSPORT), &err), "register WEBTRANSPORT module");
  check(!loader.registerModule("pq_tls_module", FeatureFlag::PQ_TLS,
                               factory("dup", FeatureFlag::PQ_TLS), &err),
        "duplicate module rejected");
  check(!loader.registerModule("bad_module", FeatureFlag::None,
                               factory("bad", FeatureFlag::None), &err),
        "invalid flag module rejected");
  check(!loader.registerModule("null_module", FeatureFlag::PQ_TLS, nullptr, &err),
        "null factory rejected");

  check(loader.registry().size() == 3, "registry holds three modules");
  check(!loader.isModuleEnabled("pq_tls_module"), "gating check false when flag off");
  auto none = loader.load(&err);
  check(none.empty(), "no modules loaded when all flags off");
  check(ProbeModule::constructed == 0, "no modules constructed when gated off");
  check(logLines.size() == 3 && logLines[0].find("gated off") != std::string::npos,
        "gated-off log lines emitted");

  flags.enable(FeatureFlag::PQ_TLS);
  flags.enable(FeatureFlag::WEBTRANSPORT);
  check(loader.isModuleEnabled("pq_tls_module"), "gating check true when flag on");
  check(loader.registry()[0].enabled && !loader.registry()[1].enabled &&
        loader.registry()[2].enabled, "registry reflects active flags");
  logLines.clear();
  auto enabled = loader.load(&err);
  check(enabled.size() == 2, "only enabled modules constructed");
  check(ProbeModule::constructed == 2, "factory invoked exactly twice");
  check(ProbeModule::initialized == 0, "NO implicit execution on load()");
  size_t enabledLogs = 0;
  for (const auto& line : logLines) {
    if (line.find("enabled:") != std::string::npos) ++enabledLogs;
    check(line.find("initialize") != std::string::npos || line.find("gated off") != std::string::npos,
          "load log contains enablement/gating detail");
  }
  check(enabledLogs == 2, "enablement logged for each enabled module");
  std::string initErr;
  for (auto& m : enabled) check(m->initialize(initErr), "explicit initialize succeeds");
  check(ProbeModule::initialized == 2, "explicit initialize executed on demand");
  check(logLines.size() == 3, "initialize does not emit loader logs");

  ExperimentalModuleLoader badLoader(flags, [](const std::string&) {});
  badLoader.registerModule("mismatch", FeatureFlag::PQ_TLS,
                           factory("mismatch", FeatureFlag::ZERO_RTT), &err);
  auto bad = badLoader.load(&err);
  check(bad.empty() && err.find("mismatch") != std::string::npos, "flag mismatch rejected at load");
  badLoader.registerModule("null_factory", FeatureFlag::ZERO_RTT, []() {
    return std::unique_ptr<ExperimentalModule>();
  }, &err);
  check(!badLoader.registerModule("mismatch", FeatureFlag::PQ_TLS,
                                  factory("m2", FeatureFlag::PQ_TLS), &err),
        "loader registry remains consistent after load error");
}

void testThreadSafety() {
  FeatureFlags flags;
  flags.enable(FeatureFlag::DOH_FALLBACK);
  std::atomic<bool> bad{false};
  std::vector<std::thread> threads;
  threads.emplace_back([&]() {
    for (int i = 0; i < 400; ++i) {
      flags.set(FeatureFlag::PQ_TLS, (i & 1) == 0);
    }
  });
  for (int t = 0; t < 4; ++t) {
    threads.emplace_back([&]() {
      for (int i = 0; i < 400; ++i) {
        const uint32_t m = flags.mask();
        if (!validMask(m)) bad = true;
        if (!flags.isEnabled(FeatureFlag::DOH_FALLBACK) || !flags.isEnabled("doh_fallback")) bad = true;
        for (const auto& info : flagRegistry()) {
          const bool on = flags.isEnabled(info.flag);
          if (info.flag == FeatureFlag::DOH_FALLBACK && !on) bad = true;
          if (info.flag != FeatureFlag::DOH_FALLBACK && info.flag != FeatureFlag::PQ_TLS && on) bad = true;
        }
        for (const auto& st : flags.snapshot()) {
          if (st.info.flag == FeatureFlag::DOH_FALLBACK && !st.enabled) bad = true;
          if (st.info.flag != FeatureFlag::DOH_FALLBACK && st.info.flag != FeatureFlag::PQ_TLS && st.enabled)
            bad = true;
        }
        if (!validJson(flags.diagnosticsJson())) bad = true;
      }
    });
  }
  for (auto& th : threads) th.join();
  check(!bad, "concurrent reads and writes stay consistent");
  flags.reset();
  check(flags.mask() == 0, "final state clean after concurrency test");
}

}

int main() {
  std::printf("croak::experimental (v0.50.0-alpha) test suite\n");
  testRegistryAndDefaults();
  testConfigParsing();
  testListsAndEnvironment();
  testCApi();
  testModuleLoader();
  testThreadSafety();
  std::printf("experimental_test: %d checks, %d passed, %d failed\n",
              totalChecks, totalChecks - failedChecks, failedChecks);
  return failedChecks ? 1 : 0;
}
