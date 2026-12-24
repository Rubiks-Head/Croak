#pragma once
#include "plugins/plugin_abi.h"

namespace croak {
namespace plugins {
namespace detail {

inline constexpr const char* kBoringTlsName = "boringssl-tls";
inline constexpr const char* kCgt1WsName = "cgt1-ws";
inline constexpr const char* kQuicH3Name = "quic-h3";
inline constexpr const char* kWebTransportRelayName = "webtransport-relay";
inline constexpr const char* kSampleCustomName = "sample-custom";

inline constexpr uint32_t kBoringTlsVersion = makeVersion(1, 0, 0);
inline constexpr uint32_t kCgt1WsVersion = makeVersion(1, 1, 0);
inline constexpr uint32_t kQuicH3Version = makeVersion(1, 0, 0);
inline constexpr uint32_t kWebTransportRelayVersion = makeVersion(0, 9, 0);
inline constexpr uint32_t kSampleCustomVersion = makeVersion(0, 1, 0);

inline constexpr uint64_t kBoringTlsCaps =
    static_cast<uint64_t>(PluginCapability::TlsSession) |
    static_cast<uint64_t>(PluginCapability::HttpSession);
inline constexpr uint64_t kCgt1WsCaps =
    static_cast<uint64_t>(PluginCapability::ByteTransport) |
    static_cast<uint64_t>(PluginCapability::WebSocket) |
    static_cast<uint64_t>(PluginCapability::Relay);
inline constexpr uint64_t kQuicH3Caps =
    static_cast<uint64_t>(PluginCapability::TlsSession) |
    static_cast<uint64_t>(PluginCapability::HttpSession) |
    static_cast<uint64_t>(PluginCapability::Quic) |
    static_cast<uint64_t>(PluginCapability::Datagram);
inline constexpr uint64_t kWebTransportRelayCaps =
    static_cast<uint64_t>(PluginCapability::ByteTransport) |
    static_cast<uint64_t>(PluginCapability::Quic) |
    static_cast<uint64_t>(PluginCapability::WebSocket) |
    static_cast<uint64_t>(PluginCapability::Datagram) |
    static_cast<uint64_t>(PluginCapability::Relay);
inline constexpr uint64_t kSampleCustomCaps =
    static_cast<uint64_t>(PluginCapability::ByteTransport);

}
}
}
