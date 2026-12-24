cmake_minimum_required(VERSION 3.20)
project(croak_c01_remediation LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

get_filename_component(CROAK_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../.." ABSOLUTE)
set(CROAK_CORE "${CROAK_ROOT}/build/croak/libcroak_core.a" CACHE FILEPATH "libcroak_core.a")
set(CROAK_BORINGSSL_BUILD "${CROAK_ROOT}/build/boringssl" CACHE PATH "BoringSSL build dir")
set(CROAK_BORINGSSL_ROOT "${CROAK_ROOT}/build/vendor/boringssl-main" CACHE PATH "BoringSSL source root")
if(NOT EXISTS "${CROAK_BORINGSSL_ROOT}/include/openssl/ssl.h" AND
   EXISTS "${CROAK_ROOT}/build/vendor/boringssl-root.txt")
  file(READ "${CROAK_ROOT}/build/vendor/boringssl-root.txt" CROAK_BS_ROOT_FILE)
  string(STRIP "${CROAK_BS_ROOT_FILE}" CROAK_BORINGSSL_ROOT)
endif()
set(CROAK_ZLIB_INCLUDE "C:/Strawberry/c/include" CACHE PATH "zlib include dir")
set(CROAK_ZLIB_LIBRARY "C:/Strawberry/c/lib/libz.a" CACHE FILEPATH "zlib library")
set(CROAK_CODEC_BUILD "${CROAK_ROOT}/build/vendor/codec-build" CACHE PATH "brotli/zstd build dir")

find_library(BORINGSSL_SSL NAMES ssl libssl.a PATHS "${CROAK_BORINGSSL_BUILD}"
             NO_DEFAULT_PATH REQUIRED)
find_library(BORINGSSL_CRYPTO NAMES crypto libcrypto.a PATHS "${CROAK_BORINGSSL_BUILD}"
             NO_DEFAULT_PATH REQUIRED)
set(BORINGSSL_INCLUDE "${CROAK_BORINGSSL_ROOT}/include")
if(NOT EXISTS "${BORINGSSL_INCLUDE}/openssl/ssl.h")
  message(FATAL_ERROR "BoringSSL headers not found at ${BORINGSSL_INCLUDE}")
endif()

set(C01_INCLUDES
  "${CROAK_ROOT}/include"
  "${CROAK_ROOT}/modules/client"
  "${CROAK_ROOT}/modules/h2"
  "${CROAK_ROOT}/modules/h3"
  "${CROAK_ROOT}/modules/quic"
  "${CROAK_ROOT}/modules/quic_driver"
  "${CROAK_ROOT}/modules/quic_driver/detail"
  "${CROAK_ROOT}/modules/quic_driver/detail/net"
  "${CROAK_ROOT}/modules/quic_driver/detail/tls"
  "${CROAK_ROOT}/modules/quic_driver/detail/frames"
  "${CROAK_ROOT}/modules/quic_driver/detail/api"
  "${CROAK_ROOT}/server"
  "${BORINGSSL_INCLUDE}"
  "${CROAK_ZLIB_INCLUDE}"
)

add_library(c01_proto STATIC
  "${CROAK_ROOT}/modules/h2/h2_client.cpp"
  "${CROAK_ROOT}/modules/h2/detail/h2_handlers.cpp"
  "${CROAK_ROOT}/modules/h2/hpack/hpack.cpp"
  "${CROAK_ROOT}/modules/h3/h3_client.cpp"
  "${CROAK_ROOT}/modules/h3/h3_control.cpp"
  "${CROAK_ROOT}/modules/h3/qpack/qpack_table.cpp"
  "${CROAK_ROOT}/modules/h3/qpack/qpack_codec.cpp"
  "${CROAK_ROOT}/modules/h3/qpack/huffman.cpp"
)
target_include_directories(c01_proto PUBLIC ${C01_INCLUDES})
target_compile_definitions(c01_proto PUBLIC CROAK_WITH_BORINGSSL=1)

add_library(c01_client STATIC
  "${CROAK_ROOT}/modules/client/curl_parity.cpp"
  "${CROAK_ROOT}/modules/client/detail/cookies.cpp"
  "${CROAK_ROOT}/modules/client/detail/auth.cpp"
  "${CROAK_ROOT}/modules/client/detail/multipart.cpp"
  "${CROAK_ROOT}/modules/client/detail/codec.cpp"
  "${CROAK_ROOT}/modules/client/detail/net/transport.cpp"
  "${CROAK_ROOT}/modules/client/detail/base/util.cpp"
)
target_include_directories(c01_client PUBLIC ${C01_INCLUDES})
target_compile_definitions(c01_client PUBLIC CROAK_WITH_BORINGSSL=1)

add_executable(c01_test
  c01_test.cpp
  "${CROAK_ROOT}/server/relay.cpp"
  "${CROAK_ROOT}/server/detail/cli.cpp"
  "${CROAK_ROOT}/server/detail/net/common.cpp"
  "${CROAK_ROOT}/server/detail/net/extra/tls_shared.cpp"
  "${CROAK_ROOT}/server/detail/net/doh.cpp"
  "${CROAK_ROOT}/server/detail/net/extra/json.cpp"
  "${CROAK_ROOT}/server/detail/ws/ws.cpp"
  "${CROAK_ROOT}/server/detail/ws/ws_client.cpp"
  "${CROAK_ROOT}/server/detail/tunnel/tunnel.cpp"
  "${CROAK_ROOT}/server/detail/rawtunnel/raw_tunnel.cpp"
  "${CROAK_ROOT}/server/detail/egress.cpp"
  "${CROAK_ROOT}/server/detail/sessions/common.cpp"
  "${CROAK_ROOT}/server/detail/sessions/h1.cpp"
  "${CROAK_ROOT}/server/detail/sessions/h2.cpp"
  "${CROAK_ROOT}/server/detail/sessions/h3.cpp"
  "${CROAK_ROOT}/server/detail/h3driver/h3_driver.cpp"
  "${CROAK_ROOT}/server/detail/h3driver/trust.cpp"
  "${CROAK_ROOT}/modules/quic/quic_packet_crypto.cpp"
  "${CROAK_ROOT}/modules/quic/quic_recovery.cpp"
  "${CROAK_ROOT}/modules/quic_driver/quic_tls_driver.cpp"
  "${CROAK_ROOT}/modules/quic_driver/detail/api/quic_tls_driver_api.cpp"
  "${CROAK_ROOT}/modules/quic_driver/detail/tls/quic_tls_init.cpp"
  "${CROAK_ROOT}/modules/quic_driver/detail/frames/quic_frames.cpp"
  "${CROAK_ROOT}/server/detail/testsupport/ws/ws_peer.cpp"
)
target_include_directories(c01_test PRIVATE ${C01_INCLUDES})
target_compile_definitions(c01_test PRIVATE CROAK_WITH_BORINGSSL=1)

set(C01_EXTRA_LIBS "")
foreach(lib
    "${CROAK_CODEC_BUILD}/brotli/libbrotlidec.a"
    "${CROAK_CODEC_BUILD}/brotli/libbrotlicommon.a"
    "${CROAK_CODEC_BUILD}/zstd/lib/libzstd.a")
  if(EXISTS "${lib}")
    list(APPEND C01_EXTRA_LIBS "${lib}")
  endif()
endforeach()

target_link_libraries(c01_test PRIVATE
  c01_proto
  c01_client
  "${CROAK_CORE}"
  "${BORINGSSL_SSL}"
  "${BORINGSSL_CRYPTO}"
  "${CROAK_ZLIB_LIBRARY}"
  ${C01_EXTRA_LIBS}
  ws2_32
  crypt32
)
if(NOT WIN32)
  target_link_libraries(c01_test PRIVATE pthread)
endif()

enable_testing()
add_test(NAME c01_test COMMAND c01_test)
