#include "detail/harness.h"

namespace croakfuzz {

const char* const kTargetNames[kTargetCount] = {
    "http1_parser", "hpack_decode", "qpack_field_section",
    "qpack_encoder_stream", "quic_varint", "quic_openPacket",
    "cgt1_frame_decode", "json_parser"};

unsigned long gLastCrashCode = 0;
uint64_t gCrashTotal = 0;
const uint8_t* gActivePtr = nullptr;
size_t gActiveLen = 0;
uint64_t gActiveIter = 0;
int gActiveTarget = -1;
char gCrashHex[12288];
static uint64_t gCrashPrinted = 0;

namespace {

void captureCrash(unsigned long code) {
  gLastCrashCode = code;
  gCrashTotal++;
  size_t pos = 0;
  static const char kDigits[] = "0123456789abcdef";
  const size_t maxLen = gActiveLen < 4096 ? gActiveLen : 4096;
  for (size_t i = 0; i < maxLen && pos + 2 < sizeof(gCrashHex); ++i) {
    gCrashHex[pos++] = kDigits[gActivePtr[i] >> 4];
    gCrashHex[pos++] = kDigits[gActivePtr[i] & 0x0f];
  }
  gCrashHex[pos] = '\0';
  if (gCrashPrinted < 8) {
    gCrashPrinted++;
    const int t = gActiveTarget >= 0 && gActiveTarget < kTargetCount ? gActiveTarget : 0;
    std::printf("CRASH iter=%llu target=%s code=0x%lx input_hex=%s\n",
                static_cast<unsigned long long>(gActiveIter), kTargetNames[t],
                code, gCrashHex);
    std::fflush(stdout);
  }
}

#ifdef _WIN32

LONG CALLBACK fuzzVectoredHandler(PEXCEPTION_POINTERS info) {
  const unsigned long code = info->ExceptionRecord->ExceptionCode;
  if (code == 0xE06D7363UL) return EXCEPTION_CONTINUE_SEARCH;
  captureCrash(code);
  longjmp(gWinJmp, 1);
}
#else
void fuzzSignalHandler(int sig) {
  captureCrash(static_cast<unsigned long>(sig));
  siglongjmp(gJmp, 1);
}
#endif

}

#ifdef _WIN32
jmp_buf gWinJmp;
#else
sigjmp_buf gJmp;
#endif

void installCrashHandlers() {
#ifdef _WIN32
  AddVectoredExceptionHandler(1, fuzzVectoredHandler);
#else
  for (int sig : {SIGSEGV, SIGBUS, SIGFPE, SIGILL, SIGABRT})
    std::signal(sig, fuzzSignalHandler);
#endif
}

__attribute__((noinline)) void guardedExecute(Target t, const Bytes& data,
                                              Rng& r, Counter& cnt, uint64_t iter) {
  gActivePtr = data.empty() ? reinterpret_cast<const uint8_t*>("") : data.data();
  gActiveLen = data.size();
  gActiveIter = iter;
  gActiveTarget = static_cast<int>(t);
  FUZZ_TRY {
    executeTarget(t, data, r, cnt);
  }
  FUZZ_EXCEPT {}
}

}
