
#include "detail/harness.h"
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

namespace {

using namespace croakfuzz;

struct Options {
  uint64_t iterations = 100000;
  uint64_t seed = 0xC40A1ULL;
  uint64_t timeoutMs = 500;
  int targetFilter = -1;
  bool quiet = false;
  bool validate = false;
  bool selfTestCrash = false;
};

bool parseArgs(int argc, char** argv, Options& o) {
  for (int i = 1; i < argc; ++i) {
    const char* a = argv[i];
    auto argVal = [&](const char* prefix, const char* val) -> bool {
      return val && std::strncmp(a, prefix, std::strlen(prefix)) == 0;
    };
    if (argVal("--iterations=", a + 13))
      o.iterations = std::strtoull(a + 13, nullptr, 10);
    else if (argVal("--seed=", a + 7))
      o.seed = std::strtoull(a + 7, nullptr, 10);
    else if (argVal("--timeout-ms=", a + 13))
      o.timeoutMs = std::strtoull(a + 13, nullptr, 10);
    else if (argVal("--target=", a + 9)) {
      const std::string name(a + 9);
      o.targetFilter = -1;
      for (int t = 0; t < kTargetCount; ++t)
        if (name == kTargetNames[t]) o.targetFilter = t;
    } else if (std::strcmp(a, "--quiet") == 0) {
      o.quiet = true;
    } else if (std::strcmp(a, "--validate") == 0) {
      o.validate = true;
      o.iterations = 0;
    } else if (std::strcmp(a, "--selftest-crash") == 0) {
      o.selfTestCrash = true;
      o.iterations = 0;
    } else if (std::strcmp(a, "--help") == 0) {
      std::printf("usage: croak_fuzz [--iterations=N] [--seed=N] [--timeout-ms=N]"
                  " [--target=NAME] [--validate] [--selftest-crash] [--quiet]\n");
      return false;
    }
  }
  return true;
}

}

#ifdef CROAK_FUZZ_LIBFUZZER
extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv) {
  (void)argc;
  (void)argv;
  croakfuzz::installCrashHandlers();
  croakfuzz::buildCorpus();
  return 0;
}
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  static bool ready = [] { croakfuzz::buildCorpus(); return true; }();
  (void)ready;
  if (size == 0) return 0;
  const croakfuzz::Target t = static_cast<croakfuzz::Target>(data[0] % croakfuzz::kTargetCount);
  croak::Bytes input(data + 1, data + size);
  croakfuzz::Rng r(data[0] ^ static_cast<uint64_t>(size));
  croakfuzz::Counter cnt;
  croakfuzz::guardedExecute(t, input, r, cnt, 0);
  return 0;
}
#else
int main(int argc, char** argv) {
  using namespace croakfuzz;
  Options o;
  if (!parseArgs(argc, argv, o)) return 0;
  installCrashHandlers();
  buildCorpus();
  if (o.validate) validateCorpus();
  if (o.selfTestCrash) {
    gSelfTestCrash = true;
    Bytes input = literal("SELFTEST_INPUT");
    Rng r(o.seed);
    Counter c;
    guardedExecute(kCgt1Frame, input, r, c, 0);
    gSelfTestCrash = false;
    std::printf("SELFTEST_CRASH_RECOVERED crashes=%llu code=0x%lx\n",
                static_cast<unsigned long long>(gCrashTotal), gLastCrashCode);
  }

  std::array<Counter, kTargetCount> counts;
  const auto t0 = std::chrono::steady_clock::now();
  uint64_t executed = 0;
  uint64_t exceptions = 0;
  uint64_t timeouts = 0;
  for (uint64_t iter = 0; iter < o.iterations; ++iter) {
    const Target t = o.targetFilter >= 0
                         ? static_cast<Target>(o.targetFilter)
                         : static_cast<Target>(iter % kTargetCount);
    Rng r(o.seed ^ ((iter + 1) * 0x9e3779b97f4a7c15ULL));
    const auto& corpus = gCorpus[t];
    Bytes input = corpus[r.pick(corpus.size())];
    const int nmut = (iter % 17 == 0) ? 0 : (1 + static_cast<int>(r.pick(6)));
    for (int m = 0; m < nmut; ++m) input = mutate(std::move(input), r, corpus);

    const auto s0 = std::chrono::steady_clock::now();
    guardedExecute(t, input, r, counts[t], iter);
    const uint64_t elapsedMs = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - s0).count());
    if (elapsedMs > o.timeoutMs) {
      counts[t].timeouts++;
      timeouts++;
    }
    executed++;
    exceptions = 0;
    for (const auto& c : counts) exceptions += c.exceptions;
    if (!o.quiet && executed % 10000 == 0) {
      const uint64_t totalMs = static_cast<uint64_t>(
          std::chrono::duration_cast<std::chrono::milliseconds>(
              std::chrono::steady_clock::now() - t0).count());
      std::printf("PROGRESS iter=%llu elapsed_ms=%llu crashes=%llu exceptions=%llu timeouts=%llu\n",
                  static_cast<unsigned long long>(executed),
                  static_cast<unsigned long long>(totalMs),
                  static_cast<unsigned long long>(gCrashTotal),
                  static_cast<unsigned long long>(exceptions),
                  static_cast<unsigned long long>(timeouts));
      std::fflush(stdout);
    }
  }
  const uint64_t totalMs = static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::steady_clock::now() - t0).count());
  std::printf("FUZZ_JSON:{\"iterations\":%llu,\"seed\":%llu,\"elapsed_ms\":%llu,"
              "\"crashes\":%llu,\"exceptions\":%llu,\"timeouts\":%llu,"
              "\"targets\":{",
              static_cast<unsigned long long>(executed),
              static_cast<unsigned long long>(o.seed),
              static_cast<unsigned long long>(totalMs),
              static_cast<unsigned long long>(gCrashTotal),
              static_cast<unsigned long long>(exceptions),
              static_cast<unsigned long long>(timeouts));
  for (int t = 0; t < kTargetCount; ++t) {
    const auto& c = counts[t];
    std::printf("%s\"%s\":{\"calls\":%llu,\"accepted\":%llu,\"rejected\":%llu,"
                "\"exceptions\":%llu,\"timeouts\":%llu}",
                t ? "," : "", kTargetNames[t],
                static_cast<unsigned long long>(c.calls),
                static_cast<unsigned long long>(c.accepted),
                static_cast<unsigned long long>(c.rejected),
                static_cast<unsigned long long>(c.exceptions),
                static_cast<unsigned long long>(c.timeouts));
  }
  std::printf("},\"targets_covered\":[");
  for (int t = 0; t < kTargetCount; ++t)
    std::printf("%s\"%s\"", t ? "," : "", kTargetNames[t]);
  std::printf("]}\n");
  std::printf("SUMMARY iterations=%llu crashes=%llu exceptions=%llu timeouts=%llu elapsed_ms=%llu\n",
              static_cast<unsigned long long>(executed),
              static_cast<unsigned long long>(gCrashTotal),
              static_cast<unsigned long long>(exceptions),
              static_cast<unsigned long long>(timeouts),
              static_cast<unsigned long long>(totalMs));
  std::fflush(stdout);
  return 0;
}
#endif
