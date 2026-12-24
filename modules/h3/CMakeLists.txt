cmake_minimum_required(VERSION 3.20)
project(croak_h3 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CROAK_ROOT "" CACHE PATH "Path to croak root (contains include/croak)")
set(CROAK_CORE "" CACHE FILEPATH "Path to libcroak_core.a")
set(CROAK_BORINGSSL_BUILD "" CACHE PATH "Path to BoringSSL CMake build dir")
set(CROAK_BORINGSSL_ROOT "" CACHE PATH "Path to BoringSSL source root")

if(NOT CROAK_ROOT OR NOT EXISTS "${CROAK_ROOT}/include/croak/quic.h")
  message(FATAL_ERROR "CROAK_ROOT must point to the croak root directory")
endif()

add_executable(h3_client_test
  h3_client_test.cpp
  h3_client.cpp
  h3_control.cpp
  qpack/qpack_table.cpp
  qpack/qpack_codec.cpp
  qpack/huffman.cpp
  test_support/fake_h3.cpp
)

target_include_directories(h3_client_test PRIVATE
  "${CROAK_ROOT}/include"
  "${CMAKE_CURRENT_SOURCE_DIR}"
  "${CROAK_BORINGSSL_ROOT}/include"
)

target_compile_definitions(h3_client_test PRIVATE CROAK_WITH_BORINGSSL=1)

if(CROAK_CORE)
  target_link_libraries(h3_client_test PRIVATE "${CROAK_CORE}")
endif()

if(CROAK_BORINGSSL_BUILD)
  find_library(BORINGSSL_SSL NAMES ssl libssl.a PATHS "${CROAK_BORINGSSL_BUILD}" NO_DEFAULT_PATH REQUIRED)
  find_library(BORINGSSL_CRYPTO NAMES crypto libcrypto.a PATHS "${CROAK_BORINGSSL_BUILD}" NO_DEFAULT_PATH REQUIRED)
  target_link_libraries(h3_client_test PRIVATE "${BORINGSSL_SSL}" "${BORINGSSL_CRYPTO}")
endif()

if(WIN32)
  target_link_libraries(h3_client_test PRIVATE ws2_32 crypt32)
endif()
