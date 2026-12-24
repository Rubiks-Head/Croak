cmake_minimum_required(VERSION 3.20)
project(croak_fastconnect LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

get_filename_component(CROAK_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)

set(CROAK_BORINGSSL_BUILD "" CACHE PATH "Path to BoringSSL CMake build dir")
set(CROAK_BORINGSSL_ROOT "" CACHE PATH "Path to BoringSSL source root")
if(NOT CROAK_BORINGSSL_BUILD)
  set(CROAK_BORINGSSL_BUILD "${CROAK_ROOT}/build/boringssl")
endif()
if(NOT CROAK_BORINGSSL_ROOT)
  file(GLOB _boringssl_roots "${CROAK_ROOT}/build/vendor/boringssl-*")
  if(_boringssl_roots)
    list(GET _boringssl_roots 0 CROAK_BORINGSSL_ROOT)
  else()
    message(FATAL_ERROR "Set CROAK_BORINGSSL_ROOT to the BoringSSL source root")
  endif()
endif()

find_library(BORINGSSL_SSL NAMES ssl libssl.a
             PATHS "${CROAK_BORINGSSL_BUILD}" NO_DEFAULT_PATH REQUIRED)
find_library(BORINGSSL_CRYPTO NAMES crypto libcrypto.a
             PATHS "${CROAK_BORINGSSL_BUILD}" NO_DEFAULT_PATH REQUIRED)
set(BORINGSSL_INCLUDE "${CROAK_BORINGSSL_ROOT}/include")
if(NOT EXISTS "${BORINGSSL_INCLUDE}/openssl/ssl.h")
  message(FATAL_ERROR "BoringSSL headers not found at ${BORINGSSL_INCLUDE}")
endif()

add_library(croak_core STATIC
  "${CROAK_ROOT}/src/http.cpp"
  "${CROAK_ROOT}/src/quic.cpp"
  "${CROAK_ROOT}/src/tls_boringssl.cpp"
  "${CROAK_ROOT}/src/engine.cpp"
  "${CROAK_ROOT}/src/net/tcp_transport.cpp"
)
target_include_directories(croak_core PUBLIC "${CROAK_ROOT}/include" "${BORINGSSL_INCLUDE}")
target_link_libraries(croak_core PUBLIC "${BORINGSSL_SSL}" "${BORINGSSL_CRYPTO}" pthread)
target_compile_definitions(croak_core PUBLIC CROAK_WITH_BORINGSSL=1)
if(WIN32)
  target_link_libraries(croak_core PUBLIC ws2_32 crypt32)
endif()

add_executable(fastconnect_test
  fastconnect_test.cpp
  session_ticket_store.cpp
  early_data.cpp
)
target_include_directories(fastconnect_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(fastconnect_test PRIVATE croak_core "${BORINGSSL_SSL}" "${BORINGSSL_CRYPTO}")
if(WIN32)
  target_link_libraries(fastconnect_test PRIVATE ws2_32 crypt32)
endif()

enable_testing()
add_test(NAME fastconnect_test COMMAND fastconnect_test)
