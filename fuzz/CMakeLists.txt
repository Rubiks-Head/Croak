cmake_minimum_required(VERSION 3.20)
project(croak_fuzz LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

get_filename_component(CROAK_FUZZ_DIR "${CMAKE_CURRENT_SOURCE_DIR}" ABSOLUTE)
get_filename_component(CROAK_DEFAULT_ROOT "${CROAK_FUZZ_DIR}/.." ABSOLUTE)
set(CROAK_ROOT "${CROAK_DEFAULT_ROOT}" CACHE PATH "Path to croak root")
set(CROAK_BORINGSSL_BUILD "${CROAK_ROOT}/build/boringssl" CACHE PATH "BoringSSL CMake build dir")
set(CROAK_BORINGSSL_ROOT "" CACHE PATH "BoringSSL source root")
set(CROAK_ZLIB_INCLUDE "C:/Strawberry/c/include" CACHE PATH "zlib include dir")
set(CROAK_ZLIB_LIBRARY "C:/Strawberry/c/lib/libz.a" CACHE FILEPATH "zlib library")

if(NOT CROAK_BORINGSSL_ROOT)
  set(bs_root_file "${CROAK_ROOT}/build/vendor/boringssl-root.txt")
  if(EXISTS "${bs_root_file}")
    file(READ "${bs_root_file}" bs_root)
    string(STRIP "${bs_root}" bs_root)
    set(CROAK_BORINGSSL_ROOT "${bs_root}" CACHE PATH "BoringSSL source root" FORCE)
  else()
    set(CROAK_BORINGSSL_ROOT "${CROAK_ROOT}/build/vendor/boringssl-main" CACHE PATH "BoringSSL source root" FORCE)
  endif()
endif()

find_library(BORINGSSL_SSL NAMES ssl libssl.a PATHS "${CROAK_BORINGSSL_BUILD}"
             NO_DEFAULT_PATH REQUIRED)
find_library(BORINGSSL_CRYPTO NAMES crypto libcrypto.a PATHS "${CROAK_BORINGSSL_BUILD}"
             NO_DEFAULT_PATH REQUIRED)
set(BORINGSSL_INCLUDE "${CROAK_BORINGSSL_ROOT}/include")
if(NOT EXISTS "${BORINGSSL_INCLUDE}/openssl/hkdf.h")
  message(FATAL_ERROR "BoringSSL headers not found at ${BORINGSSL_INCLUDE}")
endif()

add_library(croak_core STATIC
  "${CROAK_ROOT}/src/http.cpp"
  "${CROAK_ROOT}/src/quic.cpp"
  "${CROAK_ROOT}/src/tls_boringssl.cpp"
  "${CROAK_ROOT}/src/engine.cpp"
  "${CROAK_ROOT}/src/net/tcp_transport.cpp"
)
target_include_directories(croak_core PUBLIC "${CROAK_ROOT}/include" "${BORINGSSL_INCLUDE}")
target_compile_definitions(croak_core PUBLIC CROAK_WITH_BORINGSSL=1)

set(FUZZ_INCLUDES
  "${CROAK_ROOT}/include"
  "${CROAK_ROOT}/modules/client"
  "${CROAK_ROOT}/modules/h2"
  "${CROAK_ROOT}/modules/h3"
  "${CROAK_ROOT}/modules/quic"
  "${CROAK_ROOT}/server"
  "${BORINGSSL_INCLUDE}"
  "${CROAK_ZLIB_INCLUDE}"
)

add_library(croak_fuzz_core STATIC
  "${CROAK_ROOT}/modules/quic/quic_packet_crypto.cpp"
  "${CROAK_ROOT}/modules/quic/quic_recovery.cpp"
  "${CROAK_ROOT}/modules/h2/hpack/hpack.cpp"
  "${CROAK_ROOT}/modules/h3/qpack/qpack_table.cpp"
  "${CROAK_ROOT}/modules/h3/qpack/qpack_codec.cpp"
  "${CROAK_ROOT}/modules/h3/qpack/huffman.cpp"
  "${CROAK_ROOT}/server/detail/net/common.cpp"
  "${CROAK_ROOT}/server/detail/net/extra/tls_shared.cpp"
  "${CROAK_ROOT}/server/detail/net/doh.cpp"
  "${CROAK_ROOT}/server/detail/net/extra/json.cpp"
  "${CROAK_ROOT}/modules/client/detail/codec.cpp"
  "${CROAK_ROOT}/modules/client/detail/base/util.cpp"
)
target_include_directories(croak_fuzz_core PUBLIC ${FUZZ_INCLUDES})
target_compile_definitions(croak_fuzz_core PUBLIC CROAK_WITH_BORINGSSL=1)

add_executable(croak_fuzz
  fuzz.cpp
  detail/barrier.cpp
  detail/corpus.cpp
  detail/targets.cpp
)
target_include_directories(croak_fuzz PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}" ${FUZZ_INCLUDES})
target_compile_definitions(croak_fuzz PRIVATE CROAK_WITH_BORINGSSL=1)
target_link_libraries(croak_fuzz PRIVATE
  croak_fuzz_core
  croak_core
  "${BORINGSSL_SSL}"
  "${BORINGSSL_CRYPTO}"
  "${CROAK_ZLIB_LIBRARY}"
)
if(WIN32)
  target_link_libraries(croak_fuzz PRIVATE ws2_32 crypt32)
else()
  target_link_libraries(croak_fuzz PRIVATE pthread)
endif()

option(CROAK_FUZZ_LIBFUZZER "Build croak_fuzz with LLVM libFuzzer hooks" OFF)
if(CROAK_FUZZ_LIBFUZZER)
  target_compile_definitions(croak_fuzz PRIVATE CROAK_FUZZ_LIBFUZZER=1)
  target_compile_options(croak_fuzz PRIVATE -fsanitize=fuzzer)
  target_link_options(croak_fuzz PRIVATE -fsanitize=fuzzer)
endif()
