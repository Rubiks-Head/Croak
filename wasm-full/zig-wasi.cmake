# Zig clang toolchain for freestanding wasm32-wasi-musl static libraries.
# CROAK_ZIG_WRAPPERS must point to generated cc.cmd / cxx.cmd / ar.cmd / ranlib.cmd.
set(CMAKE_SYSTEM_NAME Generic)
set(CMAKE_SYSTEM_PROCESSOR wasm32)
set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)

list(APPEND CMAKE_TRY_COMPILE_PLATFORM_VARIABLES CROAK_ZIG_WRAPPERS)
if(NOT CROAK_ZIG_WRAPPERS)
  get_filename_component(_croak_root "${CMAKE_CURRENT_LIST_DIR}/.." ABSOLUTE)
  set(CROAK_ZIG_WRAPPERS "${_croak_root}/build/wasm-full-wrappers")
endif()
set(CMAKE_C_COMPILER "${CROAK_ZIG_WRAPPERS}/cc.cmd")
set(CMAKE_CXX_COMPILER "${CROAK_ZIG_WRAPPERS}/cxx.cmd")
set(CMAKE_AR "${CROAK_ZIG_WRAPPERS}/ar.cmd")
set(CMAKE_RANLIB "${CROAK_ZIG_WRAPPERS}/ranlib.cmd")
set(CMAKE_C_COMPILER_AR "${CMAKE_AR}")
set(CMAKE_CXX_COMPILER_AR "${CMAKE_AR}")
set(CMAKE_C_COMPILER_RANLIB "${CMAKE_RANLIB}")
set(CMAKE_CXX_COMPILER_RANLIB "${CMAKE_RANLIB}")

set(CMAKE_C_FLAGS_INIT "-O2 -ffunction-sections -fdata-sections")
set(CMAKE_CXX_FLAGS_INIT "-O2 -fno-exceptions -fno-rtti -ffunction-sections -fdata-sections")
