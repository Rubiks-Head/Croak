cmake_minimum_required(VERSION 3.20)
project(croak_client_parity LANGUAGES CXX)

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

set(CROAK_CODEC_VENDOR "${CROAK_ROOT}/build/vendor/codec-vendor.cmake")
if(EXISTS "${CROAK_CODEC_VENDOR}")
  include("${CROAK_CODEC_VENDOR}")
  set(CROAK_CLIENT_SOURCES extra/codec/codec_ext.cpp)
  set(CROAK_CLIENT_INCLUDES "${CROAK_EXT_BROTLI_INCLUDE}" "${CROAK_EXT_ZSTD_INCLUDE}")
  set(CROAK_CLIENT_LIBS ${CROAK_EXT_BROTLI_LIBS} ${CROAK_EXT_ZSTD_LIBS})
  set(CROAK_CLIENT_DEFS CROAK_WITH_EXT_CODECS=1)
endif()

add_library(croak_client STATIC
  curl_parity.cpp
  detail/cookies.cpp
  detail/auth.cpp
  detail/multipart.cpp
  detail/codec.cpp
  detail/net/transport.cpp
  detail/base/util.cpp
  ${CROAK_CLIENT_SOURCES}
)
target_include_directories(croak_client PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}"
  "${CROAK_ROOT}/include"
  "${CROAK_BORINGSSL_ROOT}/include"
  "${CROAK_ZLIB_INCLUDE}"
  ${CROAK_CLIENT_INCLUDES}
)
target_link_libraries(croak_client PUBLIC
  "${CROAK_CORE}"
  "${CROAK_BORINGSSL_BUILD}/libssl.a"
  "${CROAK_BORINGSSL_BUILD}/libcrypto.a"
  "${CROAK_ZLIB_LIBRARY}"
  ${CROAK_CLIENT_LIBS}
)
if(WIN32)
  target_link_libraries(croak_client PUBLIC ws2_32 crypt32)
else()
  target_link_libraries(croak_client PUBLIC pthread)
endif()
target_compile_definitions(croak_client PUBLIC CROAK_WITH_BORINGSSL=1 ${CROAK_CLIENT_DEFS})

add_executable(client_parity_test
  curl_parity_test.cpp
  detail/net/test_server.cpp
)
target_link_libraries(client_parity_test PRIVATE croak_client)

add_executable(cookie_prefix_test
  detail/cookie_prefix_test.cpp
)
target_link_libraries(cookie_prefix_test PRIVATE croak_client)

enable_testing()
add_test(NAME client_parity_test COMMAND client_parity_test)
add_test(NAME cookie_prefix_test COMMAND cookie_prefix_test)
