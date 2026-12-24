cmake_minimum_required(VERSION 3.20)
project(croak_adaptive_version LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CROAK_ROOT "" CACHE PATH "Path to croak root (contains include/croak)")
set(CROAK_CORE "" CACHE FILEPATH "Path to libcroak_core.a")
set(CROAK_BORINGSSL_BUILD "" CACHE PATH "Path to BoringSSL CMake build dir")
set(CROAK_BORINGSSL_ROOT "" CACHE PATH "Path to BoringSSL source root")

if(NOT CROAK_ROOT OR NOT EXISTS "${CROAK_ROOT}/include/croak/buffer.h")
  message(FATAL_ERROR "CROAK_ROOT must point to the croak root directory")
endif()
if(NOT CROAK_CORE OR NOT EXISTS "${CROAK_CORE}")
  message(FATAL_ERROR "CROAK_CORE must point to libcroak_core.a")
endif()
if(NOT CROAK_BORINGSSL_BUILD OR NOT CROAK_BORINGSSL_ROOT)
  message(FATAL_ERROR "CROAK_BORINGSSL_BUILD and CROAK_BORINGSSL_ROOT are required")
endif()

find_library(BORINGSSL_SSL NAMES ssl libssl.a PATHS "${CROAK_BORINGSSL_BUILD}"
             NO_DEFAULT_PATH REQUIRED)
find_library(BORINGSSL_CRYPTO NAMES crypto libcrypto.a PATHS "${CROAK_BORINGSSL_BUILD}"
             NO_DEFAULT_PATH REQUIRED)
set(BORINGSSL_INCLUDE "${CROAK_BORINGSSL_ROOT}/include")
if(NOT EXISTS "${BORINGSSL_INCLUDE}/openssl/ssl.h")
  message(FATAL_ERROR "BoringSSL headers not found at ${BORINGSSL_INCLUDE}")
endif()

add_executable(version_select_test
  version_select_test.cpp
  version_selector.cpp
)

target_include_directories(version_select_test PRIVATE
  "${CROAK_ROOT}/include"
  "${CMAKE_CURRENT_SOURCE_DIR}"
  "${BORINGSSL_INCLUDE}"
)
target_compile_definitions(version_select_test PRIVATE CROAK_WITH_BORINGSSL=1)

target_link_libraries(version_select_test PRIVATE
  "${CROAK_CORE}"
  "${BORINGSSL_SSL}"
  "${BORINGSSL_CRYPTO}"
  ws2_32
  crypt32
)
if(NOT WIN32)
  target_link_libraries(version_select_test PRIVATE pthread)
endif()

enable_testing()
add_test(NAME version_select_test COMMAND version_select_test)
