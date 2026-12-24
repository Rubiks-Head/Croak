cmake_minimum_required(VERSION 3.20)
project(croak_smart_pool LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CROAK_ROOT "${CMAKE_CURRENT_LIST_DIR}/../.." CACHE PATH "Croak repository root")
get_filename_component(CROAK_ROOT "${CROAK_ROOT}" ABSOLUTE)

if(NOT CROAK_BORINGSSL_BUILD)
  set(CROAK_BORINGSSL_BUILD "${CROAK_ROOT}/build/boringssl" CACHE PATH "BoringSSL build dir")
endif()
if(NOT CROAK_BORINGSSL_ROOT)
  file(GLOB _bssl_candidates "${CROAK_ROOT}/build/vendor/boringssl-*")
  foreach(_candidate IN LISTS _bssl_candidates)
    if(EXISTS "${_candidate}/include/openssl/ssl.h")
      set(CROAK_BORINGSSL_ROOT "${_candidate}" CACHE PATH "BoringSSL source root")
      break()
    endif()
  endforeach()
endif()

find_library(BORINGSSL_SSL NAMES ssl libssl.a PATHS "${CROAK_BORINGSSL_BUILD}"
             NO_DEFAULT_PATH REQUIRED)
find_library(BORINGSSL_CRYPTO NAMES crypto libcrypto.a PATHS "${CROAK_BORINGSSL_BUILD}"
             NO_DEFAULT_PATH REQUIRED)
set(BORINGSSL_INCLUDE "${CROAK_BORINGSSL_ROOT}/include")
if(NOT EXISTS "${BORINGSSL_INCLUDE}/openssl/ssl.h")
  message(FATAL_ERROR "BoringSSL headers not found at ${BORINGSSL_INCLUDE}")
endif()

if(NOT TARGET croak_core)
  add_library(croak_core STATIC
    "${CROAK_ROOT}/src/http.cpp"
    "${CROAK_ROOT}/src/quic.cpp"
    "${CROAK_ROOT}/src/tls_boringssl.cpp"
    "${CROAK_ROOT}/src/engine.cpp"
    "${CROAK_ROOT}/src/net/tcp_transport.cpp"
  )
  target_include_directories(croak_core PUBLIC "${CROAK_ROOT}/include" "${BORINGSSL_INCLUDE}")
  target_compile_definitions(croak_core PUBLIC CROAK_WITH_BORINGSSL=1)
  target_link_libraries(croak_core PUBLIC "${BORINGSSL_SSL}" "${BORINGSSL_CRYPTO}" pthread)
  if(WIN32)
    target_link_libraries(croak_core PUBLIC ws2_32 crypt32)
  endif()
endif()

add_executable(smart_pool_test smart_pool_test.cpp)
target_include_directories(smart_pool_test PRIVATE
  "${CMAKE_CURRENT_LIST_DIR}"
  "${CROAK_ROOT}/include"
  "${BORINGSSL_INCLUDE}"
)
target_compile_definitions(smart_pool_test PRIVATE CROAK_WITH_BORINGSSL=1)
target_link_libraries(smart_pool_test PRIVATE
  croak_core
  "${BORINGSSL_SSL}"
  "${BORINGSSL_CRYPTO}"
  ws2_32
  crypt32
)
if(NOT WIN32)
  target_link_libraries(smart_pool_test PRIVATE pthread)
endif()

enable_testing()
add_test(NAME smart_pool_test COMMAND smart_pool_test)
