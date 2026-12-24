
#pragma once

#include <openssl/mem.h>
#include <openssl/ssl.h>
#include <cstdlib>
#include <cstring>

namespace {
struct TlsCtx;
constexpr uint32_t kSessionSlots = 32;

struct SessionSlot {
  char* host = nullptr;
  SSL_SESSION* session = nullptr;
};

void sessionCacheClear(SessionSlot* slots) {
  for (uint32_t i = 0; i < kSessionSlots; ++i) {
    OPENSSL_free(slots[i].host);
    SSL_SESSION_free(slots[i].session);
    slots[i].host = nullptr;
    slots[i].session = nullptr;
  }
}

void sessionCacheStore(SessionSlot* slots, const char* host,
                       SSL_SESSION* session) {
  if (!host || !*host || !session || !SSL_SESSION_is_resumable(session)) return;
  const size_t len = std::strlen(host);
  if (len > 255) return;
  for (uint32_t i = 0; i < kSessionSlots; ++i) {
    if (slots[i].host && std::strcmp(slots[i].host, host) == 0) {
      SSL_SESSION_free(slots[i].session);
      slots[i].session = session;
      return;
    }
  }
  uint32_t victim = 0;
  for (uint32_t i = 0; i < kSessionSlots; ++i) {
    if (!slots[i].host) { victim = i; break; }
    if (i > 0 && slots[i].session &&
        SSL_SESSION_should_be_single_use(slots[i].session) &&
        !SSL_SESSION_should_be_single_use(slots[victim].session)) victim = i;
  }
  char* copy = static_cast<char*>(OPENSSL_malloc(len + 1));
  if (!copy) return;
  std::memcpy(copy, host, len + 1);
  OPENSSL_free(slots[victim].host);
  SSL_SESSION_free(slots[victim].session);
  slots[victim].host = copy;
  slots[victim].session = session;
}

SSL_SESSION* sessionCacheTake(SessionSlot* slots, const char* host) {
  if (!host || !*host) return nullptr;
  for (int i = static_cast<int>(kSessionSlots) - 1; i >= 0; --i) {
    if (slots[i].host && std::strcmp(slots[i].host, host) == 0 &&
        slots[i].session && SSL_SESSION_is_resumable(slots[i].session)) {
      SSL_SESSION* s = slots[i].session;
      if (SSL_SESSION_should_be_single_use(s)) {
        slots[i].session = nullptr;
        OPENSSL_free(slots[i].host);
        slots[i].host = nullptr;
        return s;
      }
      SSL_SESSION_up_ref(s);
      return s;
    }
  }
  return nullptr;
}

}
