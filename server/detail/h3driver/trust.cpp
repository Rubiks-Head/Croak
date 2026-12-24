#include "detail/h3driver/trust.h"

#include "croak/tls.h"
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <set>
#include <vector>

#ifdef _WIN32
#include <cstdio>
#include <process.h>
#else
#include <unistd.h>
#endif

namespace croak {
namespace relay {
namespace h3driver {
namespace {

std::mutex gCertMu;

void setCertFile(const char* path) {
#ifdef _WIN32
  _putenv_s("SSL_CERT_FILE", path);
#else
  setenv("SSL_CERT_FILE", path, 1);
#endif
}

std::vector<uint8_t> derOf(X509* cert) {
  uint8_t* p = nullptr;
  const int n = i2d_X509(cert, &p);
  std::vector<uint8_t> out;
  if (n > 0 && p) out.assign(p, p + n);
  if (p) OPENSSL_free(p);
  return out;
}

}

std::string systemRootPem(std::string& error) {
  SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
  if (!ctx) { error = "H3 trust: SSL_CTX_new failed"; return {}; }
  croak::loadSystemRootCerts(ctx);
  std::string pem;
  std::set<std::vector<uint8_t>> seen;
  STACK_OF(X509_OBJECT)* objs = X509_STORE_get0_objects(SSL_CTX_get_cert_store(ctx));
  if (objs) {
    BIO* bio = BIO_new(BIO_s_mem());
    for (int i = 0; i < sk_X509_OBJECT_num(objs); ++i) {
      X509* cert = X509_OBJECT_get0_X509(sk_X509_OBJECT_value(objs, i));
      if (!cert) continue;
      const auto der = derOf(cert);
      if (der.empty() || !seen.insert(der).second) continue;
      if (PEM_write_bio_X509(bio, cert) != 1) continue;
      char* data = nullptr;
      long len = BIO_get_mem_data(bio, &data);
      if (len > 0 && data) pem.append(data, static_cast<size_t>(len));
      (void)BIO_reset(bio);
    }
    BIO_free(bio);
  }
  SSL_CTX_free(ctx);
  if (pem.empty()) { error = "H3 trust: no OS root CAs available"; return {}; }
  return pem;
}

ScopedCertFile::ScopedCertFile(const std::string& pemContent) {
  gCertMu.lock();
  const char* old = std::getenv("SSL_CERT_FILE");
  if (old) { prev_ = old; hadPrev_ = true; }
  static uint64_t seq = 0;
  const std::string path =
      (std::filesystem::temp_directory_path() /
       ("croak_h3_trust_" + std::to_string(
#ifdef _WIN32
            _getpid()
#else
            getpid()
#endif
            ) + "_" + std::to_string(++seq) + ".pem")).string();
  {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out << pemContent;
  }
  path_ = path;
  setCertFile(path_.c_str());
}

ScopedCertFile::~ScopedCertFile() {
  if (hadPrev_) setCertFile(prev_.c_str());
#ifdef _WIN32
  _putenv_s("SSL_CERT_FILE", "");
#else
  unsetenv("SSL_CERT_FILE");
#endif
  if (!path_.empty()) {
    std::error_code ec;
    std::filesystem::remove(path_, ec);
  }
  gCertMu.unlock();
}

}
}
}
