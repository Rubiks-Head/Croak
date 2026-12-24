cmake_minimum_required(VERSION 3.20)
project(croak_experimental LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CROAK_ROOT "" CACHE PATH "Path to croak root (contains include/croak)")
set(CROAK_CORE "" CACHE FILEPATH "Path to libcroak_core.a")
set(CROAK_BORINGSSL_BUILD "" CACHE PATH "Path to BoringSSL CMake build dir")
set(CROAK_BORINGSSL_ROOT "" CACHE PATH "Path to BoringSSL source root")

set(_exp_here "${CMAKE_CURRENT_SOURCE_DIR}")
if(NOT CROAK_ROOT)
  get_filename_component(CROAK_ROOT "${_exp_here}/.." ABSOLUTE)
endif()
if(NOT CROAK_CORE)
  set(CROAK_CORE "${CROAK_ROOT}/build/croak/libcroak_core.a")
endif()
if(NOT CROAK_BORINGSSL_BUILD)
  set(CROAK_BORINGSSL_BUILD "${CROAK_ROOT}/build/boringssl")
endif()
if(NOT CROAK_BORINGSSL_ROOT)
  set(_bs_root_file "${CROAK_ROOT}/build/vendor/boringssl-root.txt")
  if(EXISTS "${_bs_root_file}")
    file(READ "${_bs_root_file}" _bs_root_raw)
    string(STRIP "${_bs_root_raw}" CROAK_BORINGSSL_ROOT)
  else()
    set(CROAK_BORINGSSL_ROOT "${CROAK_ROOT}/build/vendor/boringssl-main")
  endif()
endif()

if(NOT EXISTS "${CROAK_ROOT}/include/croak/engine.h")
  message(FATAL_ERROR "CROAK_ROOT must point to the croak root directory")
endif()

find_library(BORINGSSL_SSL NAMES ssl libssl.a PATHS "${CROAK_BORINGSSL_BUILD}"
             NO_DEFAULT_PATH REQUIRED)
find_library(BORINGSSL_CRYPTO NAMES crypto libcrypto.a PATHS "${CROAK_BORINGSSL_BUILD}"
             NO_DEFAULT_PATH REQUIRED)
if(NOT EXISTS "${CROAK_BORINGSSL_ROOT}/include/openssl/ssl.h")
  message(FATAL_ERROR "BoringSSL headers not found at ${CROAK_BORINGSSL_ROOT}/include")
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

add_executable(experimental_test
  experimental_test.cpp
  detail/feature_flags.cpp
  detail/flag_parser.cpp
  detail/experimental_module.cpp
)
target_include_directories(experimental_test PRIVATE
  "${CROAK_ROOT}/include"
  "${CMAKE_CURRENT_SOURCE_DIR}"
  "${CROAK_BORINGSSL_ROOT}/include"
)
target_compile_definitions(experimental_test PRIVATE CROAK_WITH_BORINGSSL=1)
target_link_libraries(experimental_test PRIVATE
  "${CROAK_CORE_LIB}"
  "${BORINGSSL_SSL}"
  "${BORINGSSL_CRYPTO}"
  ws2_32
  crypt32
)
if(NOT WIN32)
  target_link_libraries(experimental_test PRIVATE pthread)
endif()

enable_testing()
add_test(NAME experimental_test COMMAND experimental_test)
