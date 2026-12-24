cmake_minimum_required(VERSION 3.20)
project(croak_h3_datagram LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CROAK_ROOT "" CACHE PATH "Path to croak root (contains include/croak)")
set(CROAK_CORE "" CACHE FILEPATH "Path to libcroak_core.a")
set(CROAK_BORINGSSL_BUILD "" CACHE PATH "Path to BoringSSL CMake build dir")
set(CROAK_BORINGSSL_ROOT "" CACHE PATH "Path to BoringSSL source root")

if(NOT CROAK_ROOT)
  get_filename_component(CROAK_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../.." ABSOLUTE)
endif()
if(NOT EXISTS "${CROAK_ROOT}/include/croak/quic.h")
  message(FATAL_ERROR "CROAK_ROOT must point to the croak root directory")
endif()

if(NOT CROAK_BORINGSSL_BUILD)
  set(CROAK_BORINGSSL_BUILD "${CROAK_ROOT}/build/boringssl" CACHE PATH
      "Path to BoringSSL CMake build dir" FORCE)
endif()
if(NOT CROAK_BORINGSSL_ROOT)
  file(GLOB _bssl_dirs "${CROAK_ROOT}/build/vendor/boringssl-*")
  list(GET _bssl_dirs 0 _bssl_root)
  set(CROAK_BORINGSSL_ROOT "${_bssl_root}" CACHE PATH
      "Path to BoringSSL source root" FORCE)
endif()
if(NOT CROAK_CORE)
  set(CROAK_CORE "${CROAK_ROOT}/build/croak/libcroak_core.a" CACHE FILEPATH
      "Path to libcroak_core.a" FORCE)
endif()

find_library(BORINGSSL_SSL NAMES ssl libssl.a
  PATHS "${CROAK_BORINGSSL_BUILD}" NO_DEFAULT_PATH REQUIRED)
find_library(BORINGSSL_CRYPTO NAMES crypto libcrypto.a
  PATHS "${CROAK_BORINGSSL_BUILD}" NO_DEFAULT_PATH REQUIRED)
if(NOT EXISTS "${CROAK_BORINGSSL_ROOT}/include/openssl/ssl.h")
  message(FATAL_ERROR "BoringSSL headers not found at ${CROAK_BORINGSSL_ROOT}/include")
endif()
if(NOT EXISTS "${CROAK_CORE}")
  message(FATAL_ERROR "croak_core library not found at ${CROAK_CORE}")
endif()

add_executable(h3_datagram_test
  h3_datagram_test.cpp
  datagram_codec.cpp
  datagram_channel.cpp
)

target_include_directories(h3_datagram_test PRIVATE
  "${CROAK_ROOT}/include"
  "${CROAK_ROOT}/modules/quic"
  "${CROAK_ROOT}/modules/h3"
  "${CMAKE_CURRENT_SOURCE_DIR}"
  "${CROAK_BORINGSSL_ROOT}/include"
)

target_compile_definitions(h3_datagram_test PRIVATE CROAK_WITH_BORINGSSL=1)

target_link_libraries(h3_datagram_test PRIVATE
  "${CROAK_CORE}"
  "${BORINGSSL_SSL}"
  "${BORINGSSL_CRYPTO}"
)

if(WIN32)
  target_link_libraries(h3_datagram_test PRIVATE ws2_32 crypt32)
else()
  target_link_libraries(h3_datagram_test PRIVATE pthread)
endif()

enable_testing()
add_test(NAME h3_datagram_test COMMAND h3_datagram_test)
