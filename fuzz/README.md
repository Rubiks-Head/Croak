# Croak fuzz harness (v0.50.0-alpha)

Deterministic seeded mutation fuzzer targeting the Croak wire decoders. No external
libFuzzer is required; optional LLVM libFuzzer hooks are guarded by
`CROAK_FUZZ_LIBFUZZER`.

## Targets (8)

`http1_parser`, `hpack_decode`, `qpack_field_section`, `qpack_encoder_stream`,
`quic_varint`, `quic_openPacket`, `cgt1_frame_decode`, `json_parser`.

Valid corpus seeds are generated with the real encoders (`HPACK Encoder`,
`QPACK Encoder`, `buildHeader`/`sealPacket` with `deriveInitialKeys`,
`encodeGtFrame`, `jsonSerialize`) plus hand-crafted edge cases. Mutations include
bit flips, byte insert/delete/truncate, extreme bytes and varint continuations,
slice duplication and corpus splicing. `--validate` prints the count of valid
unmutated seeds per target; `--selftest-crash` verifies crash recovery and hex
capture.

## Build and run

```powershell
cmake -S croak/fuzz -B croak/fuzz/build -G Ninja -DCMAKE_BUILD_TYPE=Release
ninja -C croak/fuzz/build
node croak/fuzz/run.mjs --iterations=100000
```

`run.mjs` writes `croak/fuzz/report.json` containing `iterations`, `crashes`,
`hangs`, `timeouts`, `exceptions`, `elapsed_ms`, `targets_covered`, per-target
counters and `crash_samples` (exact reproducing `input_hex`).

Crashes are caught in-process via a vectored exception handler on Windows
(`EXCEPTION_ACCESS_VIOLATION`, etc.; C++ exceptions pass through to `catch`) or
POSIX signal handlers (`SIGSEGV`, `SIGBUS`, `SIGFPE`, `SIGILL`, `SIGABRT`), so the
run continues and records each reproducing input. `run.mjs` also has a
no-progress watchdog that reports hangs/timeouts.

## Deeper fuzzing with ASan / UBSan

Sanitizers must use the **same compiler and CRT as the BoringSSL static libraries**
(mixing GCC-built `libssl.a`/`libcrypto.a` with UCRT clang++ causes duplicate
`std::exception` typeinfo at link time). Build BoringSSL with the sanitizer
compiler first, then:

```powershell
cmake -S croak/fuzz -B croak/fuzz/build-asan -G Ninja `
  -DCMAKE_BUILD_TYPE=Debug `
  -DCMAKE_CXX_COMPILER=clang++ `
  -DCROAK_BORINGSSL_BUILD=<matching-boringssl-asan-build> `
  -DCROAK_BORINGSSL_ROOT=<boringssl-source-root> `
  -DCMAKE_CXX_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer" `
  -DCMAKE_EXE_LINKER_FLAGS="-fsanitize=address,undefined"
ninja -C croak/fuzz/build-asan
$env:ASAN_OPTIONS="detect_leaks=0"
$env:UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1"
node croak/fuzz/run.mjs --bin=croak/fuzz/build-asan/croak_fuzz.exe --iterations=100000
```

On Windows LLVM-MinGW, add the directory containing
`libclang_rt.asan_dynamic-x86_64.dll` to `PATH` before running. With GCC
toolchains that ship `libasan`/`libubsan`, replace `clang++` with `g++` and the
same `-fsanitize=address,undefined` flags.

## LLVM libFuzzer hooks

```powershell
cmake -S croak/fuzz -B croak/fuzz/build-libfuzzer -G Ninja `
  -DCMAKE_CXX_COMPILER=clang++ -DCROAK_FUZZ_LIBFUZZER=ON `
  -DCROAK_BORINGSSL_BUILD=<matching-boringssl-build> `
  -DCROAK_BORINGSSL_ROOT=<boringssl-source-root>
ninja -C croak/fuzz/build-libfuzzer
```
