cmake_minimum_required(VERSION 3.20)
project(croak_quic_packet LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CROAK_ROOT "" CACHE PATH "Path to croak root")
set(CROAK_CORE "" CACHE PATH "Path to libcroak_core.a (file or directory)")
set(CROAK_BORINGSSL_BUILD "" CACHE PATH "Path to BoringSSL CMake build dir")
set(CROAK_BORINGSSL_ROOT "" CACHE PATH "Path to BoringSSL source root")

if(NOT CROAK_ROOT OR NOT EXISTS "${CROAK_ROOT}/include/croak/buffer.h")
  message(FATAL_ERROR "CROAK_ROOT must point to the croak root with include/croak/buffer.h")
endif()
if(NOT CROAK_BORINGSSL_BUILD OR NOT CROAK_BORINGSSL_ROOT)
  message(FATAL_ERROR "CROAK_BORINGSSL_BUILD and CROAK_BORINGSSL_ROOT are required")
endif()

find_library(BORINGSSL_SSL NAMES ssl libssl.a PATHS "${CROAK_BORINGSSL_BUILD}"
             NO_DEFAULT_PATH REQUIRED)
find_library(BORINGSSL_CRYPTO NAMES crypto libcrypto.a PATHS "${CROAK_BORINGSSL_BUILD}"
             NO_DEFAULT_PATH REQUIRED)
set(BORINGSSL_INCLUDE "${CROAK_BORINGSSL_ROOT}/include")
if(NOT EXISTS "${BORINGSSL_INCLUDE}/openssl/hkdf.h")
  message(FATAL_ERROR "BoringSSL headers not found at ${BORINGSSL_INCLUDE}")
endif()

if(IS_DIRECTORY "${CROAK_CORE}")
  find_library(CROAK_CORE_LIB NAMES croak_core libcroak_core.a PATHS "${CROAK_CORE}"
               NO_DEFAULT_PATH REQUIRED)
else()
  set(CROAK_CORE_LIB "${CROAK_CORE}")
endif()
if(NOT EXISTS "${CROAK_CORE_LIB}")
  message(FATAL_ERROR "croak_core static library not found: ${CROAK_CORE}")
endif()

add_executable(quic_packet_test
  quic_packet_test.cpp
  quic_packet_crypto.cpp
  quic_recovery.cpp
)
target_include_directories(quic_packet_test PRIVATE
  "${CROAK_ROOT}/include"
  "${CMAKE_CURRENT_SOURCE_DIR}"
  "${BORINGSSL_INCLUDE}"
)
target_compile_definitions(quic_packet_test PRIVATE CROAK_WITH_BORINGSSL=1)
target_link_libraries(quic_packet_test PRIVATE
  "${CROAK_CORE_LIB}"
  "${BORINGSSL_SSL}"
  "${BORINGSSL_CRYPTO}"
)
if(WIN32)
  target_link_libraries(quic_packet_test PRIVATE ws2_32 crypt32)
else()
  target_link_libraries(quic_packet_test PRIVATE pthread)
endif()
