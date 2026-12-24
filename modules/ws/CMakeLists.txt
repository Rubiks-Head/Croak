cmake_minimum_required(VERSION 3.20)
project(croak_ws_module LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CROAK_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../.." CACHE PATH "Croak root directory")
set(CROAK_CORE "" CACHE FILEPATH "Path to libcroak_core.a")
set(CROAK_BORINGSSL_BUILD "" CACHE PATH "BoringSSL CMake build directory")
set(CROAK_BORINGSSL_ROOT "" CACHE PATH "BoringSSL source directory")
set(CROAK_ZLIB_ROOT "C:/Strawberry/c" CACHE PATH "zlib install prefix")

if(NOT CROAK_CORE OR NOT EXISTS "${CROAK_CORE}")
  message(FATAL_ERROR "CROAK_CORE must point to libcroak_core.a")
endif()

find_library(BORINGSSL_SSL NAMES ssl libssl.a PATHS "${CROAK_BORINGSSL_BUILD}"
             NO_DEFAULT_PATH REQUIRED)
find_library(BORINGSSL_CRYPTO NAMES crypto libcrypto.a PATHS "${CROAK_BORINGSSL_BUILD}"
             NO_DEFAULT_PATH REQUIRED)
set(BORINGSSL_INCLUDE "${CROAK_BORINGSSL_ROOT}/include")
if(NOT EXISTS "${BORINGSSL_INCLUDE}/openssl/ssl.h")
  message(FATAL_ERROR "BoringSSL headers not found at ${BORINGSSL_INCLUDE}")
endif()

find_path(ZLIB_INCLUDE_DIR NAMES zlib.h
          HINTS "${CROAK_ZLIB_ROOT}/include" REQUIRED)
find_library(ZLIB_LIBRARY NAMES z zlib libz.a libzdll.a
             HINTS "${CROAK_ZLIB_ROOT}/lib" REQUIRED)

add_executable(ws_module_test
  ws_module_test.cpp
  ws.cpp
  detail/endpoint.cpp
  detail/tls_test.cpp
)
target_include_directories(ws_module_test PRIVATE
  "${CROAK_ROOT}/include"
  "${CMAKE_CURRENT_SOURCE_DIR}"
  "${BORINGSSL_INCLUDE}"
  "${ZLIB_INCLUDE_DIR}"
)
target_link_libraries(ws_module_test PRIVATE
  "${CROAK_CORE}"
  "${BORINGSSL_SSL}"
  "${BORINGSSL_CRYPTO}"
  "${ZLIB_LIBRARY}"
)
if(WIN32)
  target_link_libraries(ws_module_test PRIVATE ws2_32 crypt32)
else()
  target_link_libraries(ws_module_test PRIVATE pthread)
endif()

enable_testing()
add_test(NAME ws_module_test COMMAND ws_module_test)
