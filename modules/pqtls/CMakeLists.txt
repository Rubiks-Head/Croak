cmake_minimum_required(VERSION 3.20)
project(croak_pqtls LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CROAK_ROOT "" CACHE PATH "Path to croak root")
set(CROAK_CORE "" CACHE FILEPATH "Path to libcroak_core.a")
set(CROAK_BORINGSSL_BUILD "" CACHE PATH "Path to BoringSSL CMake build dir")
set(CROAK_BORINGSSL_ROOT "" CACHE PATH "Path to BoringSSL source root")

foreach(req CROAK_ROOT CROAK_CORE CROAK_BORINGSSL_BUILD CROAK_BORINGSSL_ROOT)
  if(NOT ${req})
    message(FATAL_ERROR "${req} is required")
  endif()
endforeach()

set(BORINGSSL_INCLUDE "${CROAK_BORINGSSL_ROOT}/include")
if(NOT EXISTS "${BORINGSSL_INCLUDE}/openssl/ssl.h")
  message(FATAL_ERROR "BoringSSL headers not found at ${BORINGSSL_INCLUDE}")
endif()

add_executable(pqtls_test
  pqtls.cpp
  pqtls_test.cpp
)
target_include_directories(pqtls_test PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}"
  "${CROAK_ROOT}/include"
  "${BORINGSSL_INCLUDE}"
)
target_compile_definitions(pqtls_test PRIVATE CROAK_WITH_BORINGSSL=1)
target_link_libraries(pqtls_test PRIVATE
  "${CROAK_CORE}"
  "${CROAK_BORINGSSL_BUILD}/libssl.a"
  "${CROAK_BORINGSSL_BUILD}/libcrypto.a"
)
if(WIN32)
  target_link_libraries(pqtls_test PRIVATE ws2_32 crypt32)
else()
  target_link_libraries(pqtls_test PRIVATE pthread)
endif()

enable_testing()
add_test(NAME pqtls_test COMMAND pqtls_test)
