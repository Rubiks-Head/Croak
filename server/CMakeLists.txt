cmake_minimum_required(VERSION 3.20)
project(croak_relay LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CROAK_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/.." CACHE PATH "Croak root")
set(CROAK_CORE "${CROAK_ROOT}/build/croak/libcroak_core.a" CACHE FILEPATH "libcroak_core.a")
set(CROAK_CLIENT_LIB "${CROAK_ROOT}/build/modules/client/libcroak_client.a" CACHE FILEPATH "libcroak_client.a")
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

set(CROAK_INCLUDES
  "${CROAK_ROOT}/include"
  "${CROAK_ROOT}/modules/client"
  "${CROAK_ROOT}/modules/h2"
  "${CROAK_ROOT}/modules/h3"
  "${CROAK_ROOT}/modules/quic"
  "${CROAK_ROOT}/modules/quic_driver"
  "${CMAKE_CURRENT_SOURCE_DIR}"
  "${BORINGSSL_INCLUDE}"
  "${CROAK_ZLIB_INCLUDE}"
)

add_library(croak_relay_proto STATIC
  "${CROAK_ROOT}/modules/h2/h2_client.cpp"
  "${CROAK_ROOT}/modules/h2/detail/h2_handlers.cpp"
  "${CROAK_ROOT}/modules/h2/hpack/hpack.cpp"
  "${CROAK_ROOT}/modules/h3/h3_client.cpp"
  "${CROAK_ROOT}/modules/h3/h3_control.cpp"
  "${CROAK_ROOT}/modules/h3/qpack/qpack_table.cpp"
  "${CROAK_ROOT}/modules/h3/qpack/qpack_codec.cpp"
  "${CROAK_ROOT}/modules/h3/qpack/huffman.cpp"
)
target_include_directories(croak_relay_proto PUBLIC ${CROAK_INCLUDES})
target_compile_definitions(croak_relay_proto PUBLIC CROAK_WITH_BORINGSSL=1)

if(EXISTS "${CROAK_CLIENT_LIB}")
  add_library(croak_client STATIC IMPORTED GLOBAL)
  set_target_properties(croak_client PROPERTIES IMPORTED_LOCATION "${CROAK_CLIENT_LIB}"
                        INTERFACE_INCLUDE_DIRECTORIES "${CROAK_ROOT}/modules/client")
else()
  add_library(croak_client STATIC
    "${CROAK_ROOT}/modules/client/curl_parity.cpp"
    "${CROAK_ROOT}/modules/client/detail/cookies.cpp"
    "${CROAK_ROOT}/modules/client/detail/auth.cpp"
    "${CROAK_ROOT}/modules/client/detail/multipart.cpp"
    "${CROAK_ROOT}/modules/client/detail/codec.cpp"
    "${CROAK_ROOT}/modules/client/detail/net/transport.cpp"
    "${CROAK_ROOT}/modules/client/detail/base/util.cpp"
  )
  target_include_directories(croak_client PUBLIC ${CROAK_INCLUDES})
  target_compile_definitions(croak_client PUBLIC CROAK_WITH_BORINGSSL=1)
endif()

add_library(croak_relay_h3driver STATIC
  detail/h3driver/h3_driver.cpp
  detail/h3driver/trust.cpp
  "${CROAK_ROOT}/modules/quic_driver/quic_tls_driver.cpp"
  "${CROAK_ROOT}/modules/quic_driver/detail/tls/quic_tls_init.cpp"
  "${CROAK_ROOT}/modules/quic_driver/detail/frames/quic_frames.cpp"
  "${CROAK_ROOT}/modules/quic_driver/detail/net/udp.cpp"
  "${CROAK_ROOT}/modules/quic_driver/detail/api/quic_tls_driver_api.cpp"
  "${CROAK_ROOT}/modules/quic/quic_packet_crypto.cpp"
  "${CROAK_ROOT}/modules/quic/quic_recovery.cpp"
)
target_include_directories(croak_relay_h3driver PUBLIC ${CROAK_INCLUDES})
target_compile_definitions(croak_relay_h3driver PUBLIC CROAK_WITH_BORINGSSL=1)

add_executable(croak_relay_test
  relay.cpp
  relay_test.cpp
  detail/cli.cpp
  detail/rawtunnel/raw_tunnel.cpp
  detail/net/common.cpp
  detail/net/extra/tls_shared.cpp
  detail/net/doh.cpp
  detail/net/extra/json.cpp
  detail/ws/ws.cpp
  detail/ws/ws_client.cpp
  detail/tunnel/tunnel.cpp
  detail/rawtunnel/raw_tunnel.cpp
  detail/egress.cpp
  detail/sessions/common.cpp
  detail/sessions/h1.cpp
  detail/sessions/h2.cpp
  detail/sessions/h3.cpp
  detail/testsupport/test_server.cpp
  detail/testsupport/handler.cpp
  detail/testsupport/h2/h2_server.cpp
  detail/testsupport/ws/ws_peer.cpp
)
target_include_directories(croak_relay_test PRIVATE ${CROAK_INCLUDES})
target_compile_definitions(croak_relay_test PRIVATE CROAK_WITH_BORINGSSL=1)
set(RELAY_EXTRA_LIBS "")
foreach(lib
    "${CROAK_CODEC_BUILD}/brotli/libbrotlidec.a"
    "${CROAK_CODEC_BUILD}/brotli/libbrotlicommon.a"
    "${CROAK_CODEC_BUILD}/zstd/lib/libzstd.a")
  if(EXISTS "${lib}")
    list(APPEND RELAY_EXTRA_LIBS "${lib}")
  endif()
endforeach()

target_link_libraries(croak_relay_test PRIVATE
  croak_relay_h3driver
  croak_relay_proto
  croak_client
  "${CROAK_CORE}"
  "${BORINGSSL_SSL}"
  "${BORINGSSL_CRYPTO}"
  "${CROAK_ZLIB_LIBRARY}"
  ${RELAY_EXTRA_LIBS}
  ws2_32
  crypt32
)
if(NOT WIN32)
  target_link_libraries(croak_relay_test PRIVATE pthread)
endif()

add_executable(croak_h3driver_test
  detail/h3driver/test/h3driver_test.cpp
  detail/h3driver/test/origin.cpp
  relay.cpp
  detail/cli.cpp
  detail/rawtunnel/raw_tunnel.cpp
  detail/net/common.cpp
  detail/net/extra/tls_shared.cpp
  detail/net/doh.cpp
  detail/net/extra/json.cpp
  detail/ws/ws.cpp
  detail/ws/ws_client.cpp
  detail/tunnel/tunnel.cpp
  detail/rawtunnel/raw_tunnel.cpp
  detail/egress.cpp
  detail/sessions/common.cpp
  detail/sessions/h1.cpp
  detail/sessions/h2.cpp
  detail/sessions/h3.cpp
  detail/testsupport/test_server.cpp
  detail/testsupport/handler.cpp
  detail/testsupport/h2/h2_server.cpp
  detail/testsupport/ws/ws_peer.cpp
)
target_include_directories(croak_h3driver_test PRIVATE ${CROAK_INCLUDES})
target_compile_definitions(croak_h3driver_test PRIVATE CROAK_WITH_BORINGSSL=1)
target_link_libraries(croak_h3driver_test PRIVATE
  croak_relay_h3driver
  croak_relay_proto
  croak_client
  "${CROAK_CORE}"
  "${BORINGSSL_SSL}"
  "${BORINGSSL_CRYPTO}"
  "${CROAK_ZLIB_LIBRARY}"
  ${RELAY_EXTRA_LIBS}
  ws2_32
  crypt32
)
if(NOT WIN32)
  target_link_libraries(croak_h3driver_test PRIVATE pthread)
endif()

add_executable(ws_masking_test
  detail/ws/ws_masking_test.cpp
  detail/ws/ws.cpp
  detail/net/common.cpp
  detail/net/doh.cpp
)
target_include_directories(ws_masking_test PRIVATE ${CROAK_INCLUDES})
target_compile_definitions(ws_masking_test PRIVATE CROAK_WITH_BORINGSSL=1)
target_link_libraries(ws_masking_test PRIVATE
  croak_client
  "${CROAK_CORE}"
  "${BORINGSSL_SSL}"
  "${BORINGSSL_CRYPTO}"
  "${CROAK_ZLIB_LIBRARY}"
  ${RELAY_EXTRA_LIBS}
  ws2_32
  crypt32
)
if(NOT WIN32)
  target_link_libraries(ws_masking_test PRIVATE pthread)
endif()

enable_testing()
add_test(NAME croak_relay_test COMMAND croak_relay_test)
add_test(NAME croak_h3driver_test COMMAND croak_h3driver_test)
add_test(NAME ws_masking_test COMMAND ws_masking_test)
