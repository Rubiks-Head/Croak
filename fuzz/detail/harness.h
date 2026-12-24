#pragma once

#include "croak/http.h"
#include "croak/quic.h"
#include "hpack/hpack.h"
#include "qpack/qpack.h"
#include "quic_packet.h"
#include "detail/net/common.h"

#include <array>
#include <csetjmp>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#else
#include <csignal>
#endif

namespace croakfuzz {

using croak::Bytes;
using croak::View;

inline View asView(const Bytes& b) {
  static const uint8_t kEmptyByte = 0;
  return View(b.empty() ? &kEmptyByte : b.data(), b.size());
}

struct Rng {
  uint64_t s;
  explicit Rng(uint64_t seed) : s(seed) {}
  uint64_t next() {
    uint64_t z = (s += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
  }
  size_t pick(size_t n) { return n ? static_cast<size_t>(next() % n) : 0; }
};

enum Target {
  kHttp11 = 0,
  kHpackDecode,
  kQpackFieldSection,
  kQpackEncoderStream,
  kQuicVarint,
  kQuicOpenPacket,
  kCgt1Frame,
  kJsonParser,
  kTargetCount
};

extern const char* const kTargetNames[kTargetCount];

struct Counter {
  uint64_t calls = 0;
  uint64_t accepted = 0;
  uint64_t rejected = 0;
  uint64_t exceptions = 0;
  uint64_t timeouts = 0;
};

extern std::array<std::vector<Bytes>, kTargetCount> gCorpus;
extern croak::quicpkt::InitialKeys gInitialKeys;
extern bool gSelfTestCrash;

extern unsigned long gLastCrashCode;
extern uint64_t gCrashTotal;
extern const uint8_t* gActivePtr;
extern size_t gActiveLen;
extern uint64_t gActiveIter;
extern int gActiveTarget;
extern char gCrashHex[];

#ifdef _WIN32
extern jmp_buf gWinJmp;
#define FUZZ_TRY if (setjmp(gWinJmp) == 0)
#define FUZZ_EXCEPT else
#else
extern sigjmp_buf gJmp;
#define FUZZ_TRY if (sigsetjmp(gJmp, 1) == 0)
#define FUZZ_EXCEPT else
#endif

void installCrashHandlers();
void buildCorpus();
void validateCorpus();
Bytes mutate(Bytes in, Rng& r, const std::vector<Bytes>& corpus);
void executeTarget(Target t, const Bytes& data, Rng& r, Counter& cnt);
void guardedExecute(Target t, const Bytes& data, Rng& r, Counter& cnt, uint64_t iter);
croak::quicpkt::KeySet keySetFor(croak::quicpkt::Cipher c);
Bytes literal(const char* s);

}
