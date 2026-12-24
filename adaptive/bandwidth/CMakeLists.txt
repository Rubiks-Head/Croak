cmake_minimum_required(VERSION 3.20)
project(croak_bandwidth LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

get_filename_component(CROAK_ROOT_DEFAULT "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
set(CROAK_ROOT "${CROAK_ROOT_DEFAULT}" CACHE PATH "Path to croak root")
set(CROAK_CORE "${CROAK_ROOT}/build/croak" CACHE PATH "Path to libcroak_core.a (file or directory)")
set(CROAK_BORINGSSL_BUILD "${CROAK_ROOT}/build/boringssl" CACHE PATH "BoringSSL CMake build dir")
if(NOT CROAK_BORINGSSL_ROOT)
  file(GLOB _bs_roots "${CROAK_ROOT}/build/vendor/boringssl-*")
  if(_bs_roots)
    list(GET _bs_roots 0 _bs_first)
    set(CROAK_BORINGSSL_ROOT "${_bs_first}" CACHE PATH "BoringSSL source root" FORCE)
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

if(IS_DIRECTORY "${CROAK_CORE}")
  find_library(CROAK_CORE_LIB NAMES croak_core libcroak_core.a PATHS "${CROAK_CORE}"
               NO_DEFAULT_PATH REQUIRED)
else()
  set(CROAK_CORE_LIB "${CROAK_CORE}")
endif()
if(NOT EXISTS "${CROAK_CORE_LIB}")
  message(FATAL_ERROR "croak_core static library not found: ${CROAK_CORE_LIB}")
endif()

add_executable(bandwidth_test
  tests/bandwidth_test.cpp
  src/bbr_congestion_control.cpp
  src/bandwidth_allocator.cpp
  "${CROAK_ROOT}/modules/quic/quic_recovery.cpp"
)
target_include_directories(bandwidth_test PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}/include"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests"
  "${CROAK_ROOT}/include"
  "${CROAK_ROOT}/modules/quic"
  "${BORINGSSL_INCLUDE}"
)
target_compile_definitions(bandwidth_test PRIVATE CROAK_WITH_BORINGSSL=1)
target_link_libraries(bandwidth_test PRIVATE
  "${CROAK_CORE_LIB}"
  "${BORINGSSL_SSL}"
  "${BORINGSSL_CRYPTO}"
)
if(WIN32)
  target_link_libraries(bandwidth_test PRIVATE ws2_32 crypt32)
else()
  target_link_libraries(bandwidth_test PRIVATE pthread)
endif()

enable_testing()
add_test(NAME bandwidth_test COMMAND bandwidth_test)
