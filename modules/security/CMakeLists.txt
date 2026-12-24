cmake_minimum_required(VERSION 3.20)
project(croak_security LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

get_filename_component(CROAK_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
set(CROAK_BORINGSSL_BUILD "${CROAK_ROOT}/build/boringssl" CACHE PATH "BoringSSL build dir")
set(CROAK_BORINGSSL_ROOT "" CACHE PATH "BoringSSL source root")
if(NOT CROAK_BORINGSSL_ROOT)
  file(READ "${CROAK_ROOT}/build/vendor/boringssl-root.txt" CROAK_BORINGSSL_ROOT)
  string(STRIP "${CROAK_BORINGSSL_ROOT}" CROAK_BORINGSSL_ROOT)
endif()

find_library(BORINGSSL_SSL NAMES ssl libssl.a PATHS "${CROAK_BORINGSSL_BUILD}"
             NO_DEFAULT_PATH REQUIRED)
find_library(BORINGSSL_CRYPTO NAMES crypto libcrypto.a PATHS "${CROAK_BORINGSSL_BUILD}"
             NO_DEFAULT_PATH REQUIRED)
set(BORINGSSL_INCLUDE "${CROAK_BORINGSSL_ROOT}/include")
if(NOT EXISTS "${BORINGSSL_INCLUDE}/openssl/ssl.h")
  message(FATAL_ERROR "BoringSSL headers not found at ${BORINGSSL_INCLUDE}")
endif()

add_library(croak_security STATIC
  cert_policy.cpp
  cert_helpers.cpp
  cert_integration.cpp)
target_include_directories(croak_security PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}" "${CROAK_ROOT}/include" "${BORINGSSL_INCLUDE}")
target_link_libraries(croak_security PUBLIC
  "${CROAK_ROOT}/build/croak/libcroak_core.a"
  "${BORINGSSL_SSL}" "${BORINGSSL_CRYPTO}" pthread)
if(WIN32)
  target_link_libraries(croak_security PUBLIC ws2_32 crypt32)
endif()
target_compile_definitions(croak_security PUBLIC CROAK_WITH_BORINGSSL=1)

add_executable(cert_validation_test tests/cert_validation_test.cpp)
target_link_libraries(cert_validation_test PRIVATE croak_security ws2_32 crypt32)

enable_testing()
add_test(NAME cert_validation_test COMMAND cert_validation_test)
