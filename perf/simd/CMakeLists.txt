cmake_minimum_required(VERSION 3.16)
project(croak_simd LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(croak_simd STATIC simd.cpp simd.h)
target_include_directories(croak_simd PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

if(MSVC)
  target_compile_options(croak_simd PRIVATE /O2)
else()
  target_compile_options(croak_simd PRIVATE -O2 -Wall -Wextra)
endif()

add_executable(croak_simd_test simd.cpp)
target_compile_definitions(croak_simd_test PRIVATE CROAK_SIMD_MAIN)
target_include_directories(croak_simd_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
if(MSVC)
  target_compile_options(croak_simd_test PRIVATE /O2)
else()
  target_compile_options(croak_simd_test PRIVATE -O2 -Wall -Wextra)
endif()

enable_testing()
add_test(NAME croak_simd_selftest COMMAND croak_simd_test)
