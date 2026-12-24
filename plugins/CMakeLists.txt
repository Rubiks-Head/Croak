cmake_minimum_required(VERSION 3.20)
project(croak_plugins LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CROAK_ROOT "" CACHE PATH "Path to croak root (contains include/croak)")
set(CROAK_CORE "" CACHE FILEPATH "Path to libcroak_core.a")
set(CROAK_BORINGSSL_BUILD "" CACHE PATH "Path to BoringSSL CMake build dir")
set(CROAK_BORINGSSL_ROOT "" CACHE PATH "Path to BoringSSL source root")

if(NOT CROAK_ROOT OR NOT EXISTS "${CROAK_ROOT}/include/croak/quic.h")
  message(FATAL_ERROR "CROAK_ROOT must point to the croak root directory")
endif()

set(PLUGIN_SOURCES
  plugin_registry.cpp
  detail/builtins/builtins.cpp
  detail/core/framed_transports.cpp
  detail/core/http_sessions.cpp
  detail/builtins/sample_custom.cpp
  detail/loader/dynamic_loader.cpp
)

add_library(croak_plugins STATIC ${PLUGIN_SOURCES})
target_include_directories(croak_plugins PUBLIC
  "${CROAK_ROOT}"
  "${CROAK_ROOT}/include"
  "${CROAK_BORINGSSL_ROOT}/include"
)
target_compile_definitions(croak_plugins PUBLIC CROAK_WITH_BORINGSSL=1)

set(PLUGIN_LINK_LIBS "")
if(CROAK_CORE)
  list(APPEND PLUGIN_LINK_LIBS "${CROAK_CORE}")
endif()
if(CROAK_BORINGSSL_BUILD)
  find_library(BORINGSSL_SSL NAMES ssl libssl.a PATHS "${CROAK_BORINGSSL_BUILD}" NO_DEFAULT_PATH REQUIRED)
  find_library(BORINGSSL_CRYPTO NAMES crypto libcrypto.a PATHS "${CROAK_BORINGSSL_BUILD}" NO_DEFAULT_PATH REQUIRED)
  list(APPEND PLUGIN_LINK_LIBS "${BORINGSSL_SSL}" "${BORINGSSL_CRYPTO}")
endif()
if(WIN32)
  list(APPEND PLUGIN_LINK_LIBS ws2_32 crypt32)
else()
  list(APPEND PLUGIN_LINK_LIBS pthread dl)
endif()

target_link_libraries(croak_plugins PUBLIC ${PLUGIN_LINK_LIBS})

add_library(sample_plugin_module SHARED
  detail/loader/sample_module.cpp
  detail/builtins/sample_custom.cpp
  detail/core/framed_transports.cpp
)
target_include_directories(sample_plugin_module PRIVATE
  "${CROAK_ROOT}"
  "${CROAK_ROOT}/include"
  "${CROAK_BORINGSSL_ROOT}/include"
)
target_compile_definitions(sample_plugin_module PRIVATE CROAK_WITH_BORINGSSL=1)
target_link_libraries(sample_plugin_module PRIVATE ${PLUGIN_LINK_LIBS})

add_library(bad_abi_plugin_module SHARED detail/loader/bad_abi_module.cpp)
target_include_directories(bad_abi_plugin_module PRIVATE
  "${CROAK_ROOT}"
  "${CROAK_ROOT}/include"
  "${CROAK_BORINGSSL_ROOT}/include"
)

add_executable(plugin_registry_test plugin_registry_test.cpp)
target_link_libraries(plugin_registry_test PRIVATE croak_plugins)
target_compile_definitions(plugin_registry_test PRIVATE
  CROAK_PLUGIN_TEST_MODULE_DIR="${CMAKE_CURRENT_BINARY_DIR}"
)

enable_testing()
add_test(NAME plugin_registry_test COMMAND plugin_registry_test)
