cmake_minimum_required(VERSION 3.20)
project(croak LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CROAK_BORINGSSL_BUILD "" CACHE PATH "Path to BoringSSL CMake build dir")

add_library(croak_core STATIC
  src/http.cpp
  src/quic.cpp
  src/tls_boringssl.cpp
  src/engine.cpp
  src/net/tcp_transport.cpp
)
target_include_directories(croak_core PUBLIC include)

if(CROAK_BORINGSSL_BUILD)
  find_library(BORINGSSL_SSL NAMES ssl libssl.a PATHS "${CROAK_BORINGSSL_BUILD}" NO_DEFAULT_PATH REQUIRED)
  find_library(BORINGSSL_CRYPTO NAMES crypto libcrypto.a PATHS "${CROAK_BORINGSSL_BUILD}" NO_DEFAULT_PATH REQUIRED)
  set(BORINGSSL_INCLUDE "${CROAK_BORINGSSL_ROOT}/include")
  if(NOT EXISTS "${BORINGSSL_INCLUDE}/openssl/ssl.h")
    message(FATAL_ERROR "BoringSSL headers not found at ${BORINGSSL_INCLUDE}")
  endif()
  target_include_directories(croak_core PUBLIC "${BORINGSSL_INCLUDE}")
  target_link_libraries(croak_core PUBLIC "${BORINGSSL_SSL}" "${BORINGSSL_CRYPTO}" pthread)
  if(WIN32)
    target_link_libraries(croak_core PUBLIC ws2_32 crypt32)
  endif()
  target_compile_definitions(croak_core PUBLIC CROAK_WITH_BORINGSSL=1)
endif()

enable_testing()
add_executable(croak_test tests/engine_test.cpp)
target_link_libraries(croak_test PRIVATE croak_core)
add_test(NAME croak_test COMMAND croak_test)
