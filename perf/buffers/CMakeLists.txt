cmake_minimum_required(VERSION 3.20)
project(croak_adaptive_buffers LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

get_filename_component(CROAK_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)

if(NOT CROAK_BORINGSSL_BUILD AND EXISTS "${CROAK_ROOT}/build/boringssl/libssl.a")
  set(CROAK_BORINGSSL_BUILD "${CROAK_ROOT}/build/boringssl" CACHE PATH
      "BoringSSL CMake build directory" FORCE)
endif()
if(NOT CROAK_BORINGSSL_ROOT)
  file(GLOB CROAK_BORINGSSL_ROOTS "${CROAK_ROOT}/build/vendor/boringssl-*")
  if(CROAK_BORINGSSL_ROOTS)
    list(GET CROAK_BORINGSSL_ROOTS 0 CROAK_BORINGSSL_ROOT)
    set(CROAK_BORINGSSL_ROOT "${CROAK_BORINGSSL_ROOT}" CACHE PATH
        "BoringSSL source root with include/" FORCE)
  endif()
endif()

add_subdirectory("${CROAK_ROOT}" "${CMAKE_CURRENT_BINARY_DIR}/croak_root")

add_executable(adaptive_buffers_test adaptive_buffers_test.cpp)
target_include_directories(adaptive_buffers_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(adaptive_buffers_test PRIVATE
  croak_core
  "${BORINGSSL_SSL}"
  "${BORINGSSL_CRYPTO}"
  pthread
)
if(WIN32)
  target_link_libraries(adaptive_buffers_test PRIVATE ws2_32 crypt32)
endif()

enable_testing()
add_test(NAME adaptive_buffers_test COMMAND adaptive_buffers_test)
