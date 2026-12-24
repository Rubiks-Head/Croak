cmake_minimum_required(VERSION 3.20)
project(croak_zerocopy LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

get_filename_component(CROAK_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)

if(NOT DEFINED CROAK_BORINGSSL_BUILD OR "${CROAK_BORINGSSL_BUILD}" STREQUAL "")
  set(CROAK_BORINGSSL_BUILD "${CROAK_ROOT}/build/boringssl")
endif()
if(NOT DEFINED CROAK_BORINGSSL_ROOT OR "${CROAK_BORINGSSL_ROOT}" STREQUAL "")
  file(GLOB _boringssl_roots "${CROAK_ROOT}/build/vendor/boringssl-*")
  if(_boringssl_roots)
    list(GET _boringssl_roots 0 CROAK_BORINGSSL_ROOT)
  else()
    set(CROAK_BORINGSSL_ROOT "${CROAK_ROOT}/build/vendor/boringssl")
  endif()
endif()

if(TARGET croak_core)
  set(CROAK_CORE_TARGET croak_core)
else()
  add_library(croak_core STATIC IMPORTED)
  set_target_properties(croak_core PROPERTIES
    IMPORTED_LOCATION "${CROAK_ROOT}/build/croak/libcroak_core.a")
  target_include_directories(croak_core INTERFACE "${CROAK_ROOT}/include")
  set(CROAK_CORE_TARGET croak_core)
endif()

find_library(BORINGSSL_SSL NAMES ssl libssl.a PATHS "${CROAK_BORINGSSL_BUILD}"
  NO_DEFAULT_PATH REQUIRED)
find_library(BORINGSSL_CRYPTO NAMES crypto libcrypto.a PATHS "${CROAK_BORINGSSL_BUILD}"
  NO_DEFAULT_PATH REQUIRED)
set(BORINGSSL_INCLUDE "${CROAK_BORINGSSL_ROOT}/include")
if(NOT EXISTS "${BORINGSSL_INCLUDE}/openssl/ssl.h")
  message(FATAL_ERROR "BoringSSL headers not found at ${BORINGSSL_INCLUDE}")
endif()
target_include_directories(${CROAK_CORE_TARGET} INTERFACE "${BORINGSSL_INCLUDE}")

add_executable(zerocopy_test zerocopy_test.cpp zerocopy.cpp)
target_include_directories(zerocopy_test PRIVATE "${CROAK_ROOT}/include")
target_link_libraries(zerocopy_test PRIVATE
  ${CROAK_CORE_TARGET} "${BORINGSSL_SSL}" "${BORINGSSL_CRYPTO}")
target_compile_definitions(zerocopy_test PRIVATE CROAK_WITH_BORINGSSL=1)
if(WIN32)
  target_link_libraries(zerocopy_test PRIVATE ws2_32 crypt32)
else()
  target_link_libraries(zerocopy_test PRIVATE pthread)
endif()

enable_testing()
add_test(NAME zerocopy_test COMMAND zerocopy_test)
