cmake_minimum_required(VERSION 3.20)
project(croak_h2 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CROAK_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../.." CACHE PATH "Croak root directory")
set(CROAK_CORE "" CACHE FILEPATH "Path to libcroak_core.a")
set(CROAK_BORINGSSL_BUILD "" CACHE PATH "BoringSSL CMake build directory")
set(CROAK_BORINGSSL_ROOT "" CACHE PATH "BoringSSL source directory")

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

add_executable(h2_client_test
  h2_client_test.cpp
  h2_client.cpp
  detail/h2_handlers.cpp
  hpack/hpack.cpp
)
target_include_directories(h2_client_test PRIVATE
  "${CROAK_ROOT}/include"
  "${CMAKE_CURRENT_SOURCE_DIR}"
  "${BORINGSSL_INCLUDE}"
)
target_compile_definitions(h2_client_test PRIVATE CROAK_CORE="${CROAK_CORE}")
target_link_libraries(h2_client_test PRIVATE
  "${CROAK_CORE}"
  "${BORINGSSL_SSL}"
  "${BORINGSSL_CRYPTO}"
)
if(WIN32)
  target_link_libraries(h2_client_test PRIVATE ws2_32 crypt32)
else()
  target_link_libraries(h2_client_test PRIVATE pthread)
endif()

enable_testing()
add_test(NAME h2_client_test COMMAND h2_client_test)
