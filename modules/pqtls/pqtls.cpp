#include "pqtls.h"
#include <openssl/err.h>
#include <openssl/ex_data.h>
#include <cstring>
#include <string>

namespace croak {
namespace pqtls {
namespace {

struct NamedGroup {
  uint16_t id;
  const char* name;
};

constexpr NamedGroup kKnownGroups[] = {
    {kGroupX25519MLKEM768, "X25519MLKEM768"},
    {kGroupX25519, "X25519"},
    {kGroupP256, "P-256"},
    {kGroupP384, "P-384"},
};

constexpr const char* kClassicGroups = "X25519:P-256:P-384";
constexpr const char* kHybridMlkemGroups = "X25519MLKEM768:X25519:P-256:P-384";

struct CtxGroupList {
  std::vector<uint16_t> ids;
};

void freeCtxGroupList(void*, void* ptr, CRYPTO_EX_DATA*, int, long, void*) {
  delete static_cast<CtxGroupList*>(ptr);
}

int ctxGroupIndex() {
  static int index = [] {
    return SSL_CTX_get_ex_new_index(0, nullptr, nullptr, nullptr, freeCtxGroupList);
  }();
  return index;
}

bool hasGroupInBoringSsl(uint16_t id) {
  const char* name = SSL_get_group_name(id);
  return name != nullptr && std::strlen(name) > 0;
}

std::vector<uint16_t> defaultGroupIds() {
  std::vector<uint16_t> out;
  for (const auto& g : kKnownGroups) {
    if (hasGroupInBoringSsl(g.id)) out.push_back(g.id);
  }
  return out;
}

std::vector<uint16_t> groupsFromList(const char* list) {
  std::vector<uint16_t> out;
  if (!list) return out;
  const std::string s(list);
  size_t pos = 0;
  while (pos < s.size()) {
    const size_t sep = s.find(':', pos);
    const std::string name = s.substr(pos, sep == std::string::npos ? sep : sep - pos);
    for (const auto& g : kKnownGroups) {
      if (name == g.name && hasGroupInBoringSsl(g.id)) {
        out.push_back(g.id);
        break;
      }
    }
    if (sep == std::string::npos) break;
    pos = sep + 1;
  }
  return out;
}

struct Reader {
  View v;
  size_t pos = 0;

  bool bytes(size_t n, View& out) {
    if (pos > v.size || n > v.size - pos) return false;
    out = v.sub(pos, n);
    pos += n;
    return true;
  }
  bool u8(uint8_t& out) {
    View b;
    if (!bytes(1, b)) return false;
    out = b[0];
    return true;
  }
  bool u16(uint16_t& out) {
    View b;
    if (!bytes(2, b)) return false;
    out = static_cast<uint16_t>((b[0] << 8) | b[1]);
    return true;
  }
  bool u24(uint32_t& out) {
    View b;
    if (!bytes(3, b)) return false;
    out = (uint32_t(b[0]) << 16) | (uint32_t(b[1]) << 8) | b[2];
    return true;
  }
  bool vector8(View& out) {
    uint8_t n = 0;
    return u8(n) && bytes(n, out);
  }
  bool vector16(View& out) {
    uint16_t n = 0;
    return u16(n) && bytes(n, out);
  }
};

}

const char* groupListForPolicy(PqPolicy policy) {
  switch (policy) {
    case PqPolicy::ClassicOnly:
      return kClassicGroups;
    case PqPolicy::HybridX25519MLKEM768:
    case PqPolicy::Auto:
      return pqGroupsSupported() ? kHybridMlkemGroups : kClassicGroups;
    case PqPolicy::HybridX25519XWing:

      return nullptr;
  }
  return nullptr;
}

bool pqGroupsSupported() {
  const size_t count = SSL_get_all_group_names(nullptr, 0);
  std::vector<const char*> names(count);
  if (count > 0 && SSL_get_all_group_names(names.data(), names.size()) != count) {
    return false;
  }
  for (const char* n : names) {
    if (n && std::strcmp(n, "X25519MLKEM768") == 0) return true;
  }
  return hasGroupInBoringSsl(kGroupX25519MLKEM768);
}

bool policySupported(PqPolicy policy) {
  return groupListForPolicy(policy) != nullptr;
}

bool configurePqGroups(SSL_CTX* ctx, PqPolicy policy) {
  if (!ctx) return false;
  const char* list = groupListForPolicy(policy);
  if (!list) return false;
  if (SSL_CTX_set1_groups_list(ctx, list) != 1) return false;
  const int idx = ctxGroupIndex();
  if (idx >= 0) {
    auto* stored = new CtxGroupList{groupsFromList(list)};
    if (SSL_CTX_set_ex_data(ctx, idx, stored) != 1) {
      delete stored;
      return false;
    }
  }
  ERR_clear_error();
  return true;
}

std::vector<uint16_t> clientHelloGroups(const SSL* ssl) {
  if (!ssl) return {};
  SSL_CTX* ctx = SSL_get_SSL_CTX(ssl);
  if (!ctx) return {};
  const int idx = ctxGroupIndex();
  if (idx >= 0) {
    if (auto* stored = static_cast<CtxGroupList*>(SSL_CTX_get_ex_data(ctx, idx))) {
      return stored->ids;
    }
  }
  return defaultGroupIds();
}

std::vector<uint16_t> clientHelloGroups(View tlsRecord) {
  std::vector<uint16_t> groups, keyShares;
  return parseClientHello(tlsRecord, groups, keyShares) ? groups
                                                        : std::vector<uint16_t>{};
}

bool parseClientHello(View tlsRecord, std::vector<uint16_t>& supportedGroups,
                      std::vector<uint16_t>& keyShareGroups,
                      std::vector<size_t>* keyShareSizes) {
  supportedGroups.clear();
  keyShareGroups.clear();
  if (keyShareSizes) keyShareSizes->clear();
  Reader r{tlsRecord};
  uint8_t contentType = 0;
  uint16_t version = 0, recordLen = 0;
  if (!r.u8(contentType) || !r.u16(version) || !r.u16(recordLen)) return false;
  if (contentType != 0x16 || recordLen != tlsRecord.size - 5) return false;

  uint8_t handshakeType = 0;
  uint32_t handshakeLen = 0;
  if (!r.u8(handshakeType) || !r.u24(handshakeLen)) return false;
  if (handshakeType != 0x01 || handshakeLen != tlsRecord.size - 9) return false;

  uint16_t legacyVersion = 0;
  View random, sessionId, cipherSuites, compression, extensions;
  if (!r.u16(legacyVersion) || !r.bytes(32, random) || !r.vector8(sessionId) ||
      !r.vector16(cipherSuites) || !r.vector8(compression) ||
      !r.vector16(extensions)) {
    return false;
  }
  if (r.pos != tlsRecord.size) return false;

  Reader e{extensions};
  while (e.pos < extensions.size) {
    uint16_t extType = 0;
    View extData;
    if (!e.u16(extType) || !e.vector16(extData)) return false;
    if (extType == 0x000a) {
      Reader g{extData};
      View list;
      if (!g.vector16(list) || (list.size % 2) != 0 || g.pos != extData.size) {
        return false;
      }
      for (size_t i = 0; i < list.size; i += 2) {
        supportedGroups.push_back(static_cast<uint16_t>((list[i] << 8) | list[i + 1]));
      }
    } else if (extType == 0x0033) {
      Reader k{extData};
      View list;
      if (!k.vector16(list)) return false;
      Reader s{list};
      while (s.pos < list.size) {
        uint16_t group = 0;
        View pub;
        if (!s.u16(group) || !s.vector16(pub)) return false;
        keyShareGroups.push_back(group);
        if (keyShareSizes) keyShareSizes->push_back(pub.size);
      }
      if (k.pos != extData.size) return false;
    }
  }
  return !supportedGroups.empty();
}

}
}
