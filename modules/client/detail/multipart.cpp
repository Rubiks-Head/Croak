#include "curl_parity.h"
#include "detail/base/util.h"
#include <openssl/rand.h>

namespace croak {
namespace client {
namespace {

std::string escapeQuoted(const std::string& s) {
  std::string out;
  for (char c : s) {
    if (c == '"' || c == '\\') out.push_back('\\');
    out.push_back(c);
  }
  return out;
}

}

std::string makeMultipartBoundary() {
  uint8_t r[12] = {};
  RAND_bytes(r, sizeof(r));
  return "----CroakBoundary" + detail::md5Hex(r, sizeof(r));
}

std::string multipartContentType(const std::string& boundary) {
  return "multipart/form-data; boundary=" + boundary;
}

Bytes buildMultipartBody(const std::vector<MultipartField>& fields, const std::string& boundary) {
  Bytes out;
  auto put = [&](const std::string& s) {
    append(out, View(reinterpret_cast<const uint8_t*>(s.data()), s.size()));
  };
  const std::string dash = "--" + boundary + "\r\n";
  for (const auto& f : fields) {
    put(dash);
    put("Content-Disposition: form-data; name=\"" + escapeQuoted(f.name) + "\"");
    if (!f.filename.empty()) put("; filename=\"" + escapeQuoted(f.filename) + "\"");
    put("\r\n");
    if (!f.filename.empty()) {
      put("Content-Type: " + (f.contentType.empty() ? "application/octet-stream" : f.contentType) +
          "\r\n");
    }
    put("\r\n");
    append(out, View(f.value));
    put("\r\n");
  }
  put("--" + boundary + "--\r\n");
  return out;
}

}
}
