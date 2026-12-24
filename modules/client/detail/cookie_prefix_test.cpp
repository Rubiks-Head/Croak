#include "curl_parity.h"
#include <cmath>
#include <cstdio>
#include <cstdlib>

using namespace croak::client;

namespace {

int checks = 0;
#define CHECK(x) do { ++checks; if (!(x)) { std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); std::abort(); } } while (0)

constexpr double kNow = 2000000000.0;
constexpr double kCapSec = 400.0 * 24.0 * 3600.0;

void testSecurePrefix() {
  CookieJar jar;
  CHECK(jar.setFromSetCookie("__Secure-sid=1; Secure; Path=/", "example.com", "/", kNow) == 1);
  CHECK(jar.setFromSetCookie("__Secure-bad=1; Path=/", "example.com", "/", kNow) == 0);
  CHECK(jar.setFromSetCookie("__secure-ok=1; Path=/", "example.com", "/", kNow) == 1);
  CHECK(jar.cookieHeader("https", "example.com", "/", true, kNow) == "__Secure-sid=1; __secure-ok=1");
  CHECK(jar.cookieHeader("http", "example.com", "/", true, kNow) == "__secure-ok=1");
  CHECK(jar.cookies().size() == 2 && jar.cookies()[0].secure);
}

void testHostPrefix() {
  CookieJar jar;
  CHECK(jar.setFromSetCookie("__Host-sid=1; Secure; Path=/", "example.com", "/app", kNow) == 1);
  CHECK(jar.setFromSetCookie("__Host-nodomain=1; Secure; Path=/; Domain=example.com",
                             "example.com", "/", kNow) == 0);
  CHECK(jar.setFromSetCookie("__Host-nopath=1; Secure; Path=/app", "example.com", "/", kNow) == 0);
  CHECK(jar.setFromSetCookie("__Host-nosecure=1; Path=/", "example.com", "/", kNow) == 0);
  CHECK(jar.setFromSetCookie("__host-lower=1", "example.com", "/", kNow) == 1);
  CHECK(jar.cookieHeader("https", "example.com", "/", true, kNow) == "__Host-sid=1; __host-lower=1");
  CHECK(jar.cookieHeader("https", "sub.example.com", "/", true, kNow).empty());
  CHECK(jar.cookieHeader("http", "example.com", "/", true, kNow) == "__host-lower=1");
}

void testExpiryCap() {
  CookieJar jar;
  CHECK(jar.setFromSetCookie("cap=1; Expires=Wed, 21 Oct 2036 07:28:00 GMT",
                             "example.com", "/", kNow) == 1);
  CHECK(std::fabs(jar.cookies()[0].expires - (kNow + kCapSec)) < 1.0);
  CHECK(!jar.cookieHeader("https", "example.com", "/", true, kNow + kCapSec - 2).empty());
  CHECK(jar.cookieHeader("https", "example.com", "/", true, kNow + kCapSec + 2).empty());

  CookieJar jar2;
  CHECK(jar2.setFromSetCookie("maxcap=1; Max-Age=50000000", "example.com", "/", kNow) == 1);
  CHECK(std::fabs(jar2.cookies()[0].expires - (kNow + kCapSec)) < 1.0);

  CookieJar jar3;
  CHECK(jar3.setFromSetCookie("short=1; Max-Age=10", "example.com", "/", kNow) == 1);
  CHECK(std::fabs(jar3.cookies()[0].expires - (kNow + 10.0)) < 0.001);
}

}

int main() {
  testSecurePrefix();
  testHostPrefix();
  testExpiryCap();
  std::printf("cookie_prefix_test: %d checks passed\n", checks);
  return 0;
}
