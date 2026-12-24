cmake_minimum_required(VERSION 3.20)
project(croak_scheduler LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CROAK_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../.." CACHE PATH "Croak root")
set(CROAK_CORE "${CROAK_ROOT}/build/croak/libcroak_core.a" CACHE FILEPATH "libcroak_core.a")
set(CROAK_BORINGSSL_BUILD "${CROAK_ROOT}/build/boringssl" CACHE PATH "BoringSSL build dir")
set(CROAK_BORINGSSL_ROOT "" CACHE PATH "BoringSSL source root")

if(NOT CROAK_BORINGSSL_ROOT)
  set(_bs_root_file "${CROAK_ROOT}/build/vendor/boringssl-root.txt")
  if(EXISTS "${_bs_root_file}")
    file(READ "${_bs_root_file}" _bs_root)
    string(STRIP "${_bs_root}" CROAK_BORINGSSL_ROOT)
    set(CROAK_BORINGSSL_ROOT "${CROAK_BORINGSSL_ROOT}" CACHE PATH "BoringSSL source root" FORCE)
  else()
    set(CROAK_BORINGSSL_ROOT "${CROAK_ROOT}/build/vendor/boringssl-main" CACHE PATH "BoringSSL source root")
  endif()
endif()

find_library(BORINGSSL_SSL NAMES ssl libssl.a PATHS "${CROAK_BORINGSSL_BUILD}"
             NO_DEFAULT_PATH REQUIRED)
find_library(BORINGSSL_CRYPTO NAMES crypto libcrypto.a PATHS "${CROAK_BORINGSSL_BUILD}"
             NO_DEFAULT_PATH REQUIRED)
set(BORINGSSL_INCLUDE "${CROAK_BORINGSSL_ROOT}/include")
if(NOT EXISTS "${BORINGSSL_INCLUDE}/openssl/ssl.h")
  message(FATAL_ERROR "BoringSSL headers not found at ${BORINGSSL_INCLUDE}")
endif()
if(NOT EXISTS "${CROAK_CORE}")
  message(FATAL_ERROR "croak_core library not found: ${CROAK_CORE}")
endif()

add_executable(scheduler_test
  scheduler_test.cpp
  src/stream_scheduler.cpp
  src/connection_scheduler.cpp
)
target_include_directories(scheduler_test PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}/include"
  "${CROAK_ROOT}/include"
  "${BORINGSSL_INCLUDE}"
)
target_compile_definitions(scheduler_test PRIVATE CROAK_WITH_BORINGSSL=1)
target_link_libraries(scheduler_test PRIVATE
  "${CROAK_CORE}"
  "${BORINGSSL_SSL}"
  "${BORINGSSL_CRYPTO}"
)
if(WIN32)
  target_link_libraries(scheduler_test PRIVATE ws2_32 crypt32)
else()
  target_link_libraries(scheduler_test PRIVATE pthread)
endif()

enable_testing()
add_test(NAME scheduler_test COMMAND scheduler_test)
