#pragma once

#include "croak/buffer.h"
#include <openssl/ssl.h>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace croak {
namespace pqtls {

enum class PqPolicy {
  ClassicOnly,
  HybridX25519MLKEM768,
  HybridX25519XWing,
  Auto,
};

#ifdef SSL_GROUP_X25519_MLKEM768
constexpr uint16_t kGroupX25519MLKEM768 = SSL_GROUP_X25519_MLKEM768;
#else
constexpr uint16_t kGroupX25519MLKEM768 = 0x11ec;
#endif
constexpr uint16_t kGroupX25519 = SSL_GROUP_X25519;
constexpr uint16_t kGroupP256 = SSL_GROUP_SECP256R1;
constexpr uint16_t kGroupP384 = SSL_GROUP_SECP384R1;

constexpr uint16_t kXwingHpkeKemId = 0x647a;

constexpr size_t kX25519MLKEM768KeyShareBytes = 32 + 1184;
constexpr size_t kQuicMinInitialDatagramBytes = 1200;

const char* groupListForPolicy(PqPolicy policy);

bool pqGroupsSupported();

bool policySupported(PqPolicy policy);

bool configurePqGroups(SSL_CTX* ctx, PqPolicy policy);

std::vector<uint16_t> clientHelloGroups(const SSL* ssl);
std::vector<uint16_t> clientHelloGroups(View tlsRecord);

bool parseClientHello(View tlsRecord, std::vector<uint16_t>& supportedGroups,
                      std::vector<uint16_t>& keyShareGroups,
                      std::vector<size_t>* keyShareSizes = nullptr);

}
}
