cmake_minimum_required(VERSION 3.20)
project(croak_client_ext LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CROAK_ROOT "" CACHE PATH "Path to croak root")
set(CROAK_CORE "" CACHE FILEPATH "Path to libcroak_core.a")
set(CROAK_BORINGSSL_BUILD "" CACHE PATH "Path to BoringSSL build directory")
set(CROAK_BORINGSSL_ROOT "" CACHE PATH "Path to BoringSSL source root")
set(CROAK_ZLIB_INCLUDE "C:/Strawberry/c/include" CACHE PATH "zlib include directory")
set(CROAK_ZLIB_LIBRARY "C:/Strawberry/c/lib/libz.a" CACHE FILEPATH "zlib library")

foreach(req CROAK_ROOT CROAK_CORE CROAK_BORINGSSL_BUILD CROAK_BORINGSSL_ROOT)
  if(NOT ${req})
    message(FATAL_ERROR "${req} is required")
  endif()
endforeach()

set(VENDOR_CMAKE "${CROAK_ROOT}/build/vendor/codec-vendor.cmake")
if(NOT EXISTS "${VENDOR_CMAKE}")
  find_program(NODE_EXECUTABLE node REQUIRED)
  execute_process(
    COMMAND "${NODE_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/fetch_vendor.mjs"
    RESULT_VARIABLE vendor_result)
  if(NOT vendor_result EQUAL 0)
    message(FATAL_ERROR "fetch_vendor.mjs failed (${vendor_result})")
  endif()
endif()
include("${VENDOR_CMAKE}")

add_subdirectory("${CROAK_ROOT}/modules/client" "${CMAKE_BINARY_DIR}/croak_client" EXCLUDE_FROM_ALL)

add_executable(curl_ext_test
  curl_ext_test.cpp
  codec/codec_ext.cpp
  net/socks.cpp
  tls/tls_ext.cpp
  http/http_ext.cpp
  tests/tls_fixture.cpp
)
target_include_directories(curl_ext_test PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}"
  "${CMAKE_CURRENT_SOURCE_DIR}/.."
  "${CROAK_ROOT}/include"
  "${CROAK_BORINGSSL_ROOT}/include"
  "${CROAK_ZLIB_INCLUDE}"
  "${CROAK_EXT_BROTLI_INCLUDE}"
  "${CROAK_EXT_ZSTD_INCLUDE}"
)
target_link_libraries(curl_ext_test PRIVATE
  croak_client
  "${CROAK_CORE}"
  "${CROAK_BORINGSSL_BUILD}/libssl.a"
  "${CROAK_BORINGSSL_BUILD}/libcrypto.a"
  "${CROAK_ZLIB_LIBRARY}"
  ${CROAK_EXT_BROTLI_LIBS}
  ${CROAK_EXT_ZSTD_LIBS}
)
if(WIN32)
  target_link_libraries(curl_ext_test PRIVATE ws2_32 crypt32)
else()
  target_link_libraries(curl_ext_test PRIVATE pthread)
endif()
target_compile_definitions(curl_ext_test PRIVATE CROAK_WITH_BORINGSSL=1)
