cmake_minimum_required(VERSION 3.20)
project(croak_webtransport LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CROAK_ROOT "" CACHE PATH "Path to croak root")
set(CROAK_CORE "" CACHE PATH "Path to libcroak_core.a (file or directory)")
set(CROAK_BORINGSSL_BUILD "" CACHE PATH "Path to BoringSSL CMake build dir")
set(CROAK_BORINGSSL_ROOT "" CACHE PATH "Path to BoringSSL source root")
set(CROAK_ZLIB_INCLUDE "C:/Strawberry/c/include" CACHE PATH "zlib include dir")
set(CROAK_ZLIB_LIBRARY "C:/Strawberry/c/lib/libz.a" CACHE FILEPATH "zlib library")

if(NOT CROAK_ROOT OR NOT EXISTS "${CROAK_ROOT}/include/croak/buffer.h")
  message(FATAL_ERROR "CROAK_ROOT must point to the croak root with include/croak/buffer.h")
endif()
if(NOT CROAK_BORINGSSL_BUILD OR NOT CROAK_BORINGSSL_ROOT)
  message(FATAL_ERROR "CROAK_BORINGSSL_BUILD and CROAK_BORINGSSL_ROOT are required")
endif()

find_library(BORINGSSL_SSL NAMES ssl libssl.a PATHS "${CROAK_BORINGSSL_BUILD}"
             NO_DEFAULT_PATH REQUIRED)
find_library(BORINGSSL_CRYPTO NAMES crypto libcrypto.a PATHS "${CROAK_BORINGSSL_BUILD}"
             NO_DEFAULT_PATH REQUIRED)
set(BORINGSSL_INCLUDE "${CROAK_BORINGSSL_ROOT}/include")
if(NOT EXISTS "${BORINGSSL_INCLUDE}/openssl/hkdf.h")
  message(FATAL_ERROR "BoringSSL headers not found at ${BORINGSSL_INCLUDE}")
endif()

if(IS_DIRECTORY "${CROAK_CORE}")
  find_library(CROAK_CORE_LIB NAMES croak_core libcroak_core.a PATHS "${CROAK_CORE}"
               NO_DEFAULT_PATH REQUIRED)
else()
  set(CROAK_CORE_LIB "${CROAK_CORE}")
endif()
if(NOT EXISTS "${CROAK_CORE_LIB}")
  message(FATAL_ERROR "croak_core static library not found: ${CROAK_CORE}")
endif()

set(WT_INCLUDES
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
  "${CROAK_ROOT}/server"
  "${CMAKE_CURRENT_SOURCE_DIR}"
  "${BORINGSSL_INCLUDE}"
  "${CROAK_ZLIB_INCLUDE}"
)

add_library(croak_wt_core STATIC
  "${CROAK_ROOT}/modules/quic/quic_packet_crypto.cpp"
  "${CROAK_ROOT}/modules/quic/quic_recovery.cpp"
  "${CROAK_ROOT}/modules/quic_driver/quic_tls_driver.cpp"
  "${CROAK_ROOT}/modules/quic_driver/detail/api/quic_tls_driver_api.cpp"
  "${CROAK_ROOT}/modules/quic_driver/detail/tls/quic_tls_init.cpp"
  "${CROAK_ROOT}/modules/quic_driver/detail/net/udp.cpp"
  "${CROAK_ROOT}/modules/h3/h3_client.cpp"
  "${CROAK_ROOT}/modules/h3/h3_control.cpp"
  "${CROAK_ROOT}/modules/h3/qpack/qpack_table.cpp"
  "${CROAK_ROOT}/modules/h3/qpack/qpack_codec.cpp"
  "${CROAK_ROOT}/modules/h3/qpack/huffman.cpp"
  "${CROAK_ROOT}/modules/h2/h2_client.cpp"
  "${CROAK_ROOT}/modules/h2/detail/h2_handlers.cpp"
  "${CROAK_ROOT}/modules/h2/hpack/hpack.cpp"
  "${CROAK_ROOT}/server/detail/net/common.cpp"
  "${CROAK_ROOT}/server/detail/net/extra/tls_shared.cpp"
  "${CROAK_ROOT}/server/detail/net/doh.cpp"
  "${CROAK_ROOT}/server/detail/net/extra/json.cpp"
  "${CROAK_ROOT}/server/detail/egress.cpp"
  "${CROAK_ROOT}/server/detail/sessions/common.cpp"
  "${CROAK_ROOT}/server/detail/sessions/h1.cpp"
  "${CROAK_ROOT}/server/detail/sessions/h2.cpp"
  "${CROAK_ROOT}/server/detail/sessions/h3.cpp"
  "${CROAK_ROOT}/server/detail/ws/ws.cpp"
  "${CROAK_ROOT}/server/detail/ws/ws_client.cpp"
  "${CROAK_ROOT}/server/detail/tunnel/tunnel.cpp"
  "${CROAK_ROOT}/server/detail/rawtunnel/raw_tunnel.cpp"
  "${CROAK_ROOT}/server/detail/testsupport/test_server.cpp"
  "${CROAK_ROOT}/server/detail/testsupport/handler.cpp"
  "${CROAK_ROOT}/server/detail/testsupport/h2/h2_server.cpp"
)
target_include_directories(croak_wt_core PUBLIC ${WT_INCLUDES})
target_compile_definitions(croak_wt_core PUBLIC CROAK_WITH_BORINGSSL=1)

set(WT_EXTRA_LIBS "")
set(CROAK_CLIENT_LIB "${CROAK_ROOT}/build/modules/client/libcroak_client.a")
if(EXISTS "${CROAK_CLIENT_LIB}")
  add_library(croak_wt_client STATIC IMPORTED GLOBAL)
  set_target_properties(croak_wt_client PROPERTIES IMPORTED_LOCATION "${CROAK_CLIENT_LIB}"
                        INTERFACE_INCLUDE_DIRECTORIES "${CROAK_ROOT}/modules/client")
else()
  add_library(croak_wt_client STATIC
    "${CROAK_ROOT}/modules/client/curl_parity.cpp"
    "${CROAK_ROOT}/modules/client/detail/cookies.cpp"
    "${CROAK_ROOT}/modules/client/detail/auth.cpp"
    "${CROAK_ROOT}/modules/client/detail/multipart.cpp"
    "${CROAK_ROOT}/modules/client/detail/codec.cpp"
    "${CROAK_ROOT}/modules/client/detail/net/transport.cpp"
    "${CROAK_ROOT}/modules/client/detail/base/util.cpp"
  )
  target_include_directories(croak_wt_client PUBLIC ${WT_INCLUDES})
  target_compile_definitions(croak_wt_client PUBLIC CROAK_WITH_BORINGSSL=1)
endif()
foreach(lib
    "${CROAK_ROOT}/build/vendor/codec-build/brotli/libbrotlidec.a"
    "${CROAK_ROOT}/build/vendor/codec-build/brotli/libbrotlicommon.a"
    "${CROAK_ROOT}/build/vendor/codec-build/zstd/lib/libzstd.a")
  if(EXISTS "${lib}")
    list(APPEND WT_EXTRA_LIBS "${lib}")
  endif()
endforeach()

add_executable(webtransport_relay_test
  main.cpp
  webtransport_relay.cpp
  webtransport_relay_test.cpp
  detail/cert/cert.cpp
  detail/net/udp_listener.cpp
  detail/h3/quic_frames_wt.cpp
  detail/h3/h3_server.cpp
  detail/cgt/cgt_session.cpp
)
target_include_directories(webtransport_relay_test PRIVATE ${WT_INCLUDES})
target_compile_definitions(webtransport_relay_test PRIVATE CROAK_WITH_BORINGSSL=1)
target_link_libraries(webtransport_relay_test PRIVATE
  croak_wt_core
  croak_wt_client
  "${CROAK_CORE_LIB}"
  "${BORINGSSL_SSL}"
  "${BORINGSSL_CRYPTO}"
  "${CROAK_ZLIB_LIBRARY}"
  ${WT_EXTRA_LIBS}
  ws2_32
  crypt32
)
if(NOT WIN32)
  target_link_libraries(webtransport_relay_test PRIVATE pthread)
endif()

option(CROAK_CHROME_COMPAT "Enable Chrome 159 WebTransport/QUIC wire compat shims (opt-in)" OFF)
if(CROAK_CHROME_COMPAT)
  target_compile_definitions(webtransport_relay_test PRIVATE CROAK_CHROME_COMPAT_BUILD=1)
  foreach(sym
    _ZN5croak11quic_driver13QuicTlsDriver10initServerEP10ssl_ctx_stRKSt6vectorIhSaIhEES8_RNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE
    _ZN5croak11quic_driver13QuicTlsDriver10sendStreamEyNS_4ViewEb
    _ZN5croak7quicpkt10openPacketENS0_6CipherERKNS0_6KeySetENS_4ViewEyRNS0_12PacketHeaderERSt6vectorIhSaIhEEy
    _ZN5croak2h35qpack15readPrefixedIntENS_4ViewEjRyS3_
    _ZN5croak2h35qpack13huffmanDecodeENS_4ViewERNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE
    _ZN5croak17encodeStreamFrameEyyNS_4ViewEb
    _ZN5croak11quic_driver6detail10parseFrameENS_4ViewERNS1_11ParsedFrameE)
    target_link_options(webtransport_relay_test PRIVATE "-Wl,--wrap=${sym}")
  endforeach()
endif()

enable_testing()
add_test(NAME webtransport_relay_test COMMAND webtransport_relay_test)
