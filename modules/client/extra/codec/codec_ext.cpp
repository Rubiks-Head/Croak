#include "curl_parity_ext.h"
#include <brotli/decode.h>
#include <zstd.h>
#include <cctype>
#include <cstdlib>
#include <cstring>

namespace croak {
namespace client {
namespace ext {
namespace {

constexpr size_t kMaxDecoded = 128u * 1024u * 1024u;

bool brotliStream(const Bytes& in, Bytes& out, std::string& error) {
  BrotliDecoderState* state = BrotliDecoderCreateInstance(nullptr, nullptr, nullptr);
  if (!state) { error = "brotli: encoder/decoder state allocation failed"; return false; }
  out.clear();
  size_t availIn = in.size();
  const uint8_t* nextIn = in.data();
  uint8_t chunk[16384];
  bool ok = false;
  for (;;) {
    size_t availOut = sizeof(chunk);
    uint8_t* nextOut = chunk;
    const BrotliDecoderResult r = BrotliDecoderDecompressStream(
        state, &availIn, &nextIn, &availOut, &nextOut, nullptr);
    const size_t produced = sizeof(chunk) - availOut;
    if (produced) {
      if (out.size() > kMaxDecoded - produced) {
        error = "brotli: decoded output exceeds limit";
        break;
      }
      out.insert(out.end(), nextOut - produced, nextOut);
    }
    if (r == BROTLI_DECODER_RESULT_SUCCESS) { ok = true; break; }
    if (r == BROTLI_DECODER_RESULT_ERROR) {
      error = std::string("brotli: ") + BrotliDecoderErrorString(BrotliDecoderGetErrorCode(state));
      break;
    }
    if (availIn == 0 && produced == 0) { error = "brotli: truncated input"; break; }
  }
  BrotliDecoderDestroyInstance(state);
  return ok;
}

bool zstdStream(const Bytes& in, Bytes& out, std::string& error) {
  ZSTD_DStream* dstream = ZSTD_createDStream();
  if (!dstream) { error = "zstd: DStream allocation failed"; return false; }
  out.clear();
  size_t pos = 0;
  bool ok = true;
  while (pos < in.size()) {
    ZSTD_inBuffer input{in.data() + pos, in.size() - pos, 0};
    if (ZSTD_isError(ZSTD_initDStream(dstream))) {
      error = "zstd: init failed"; ok = false; break;
    }
    bool frameDone = false;
    while (!frameDone) {
      uint8_t chunk[16384];
      ZSTD_outBuffer output{chunk, sizeof(chunk), 0};
      const size_t r = ZSTD_decompressStream(dstream, &output, &input);
      if (ZSTD_isError(r)) {
        error = std::string("zstd: ") + ZSTD_getErrorName(r);
        ok = false;
        break;
      }
      if (output.pos) {
        if (out.size() > kMaxDecoded - output.pos) {
          error = "zstd: decoded output exceeds limit"; ok = false; break;
        }
        out.insert(out.end(), chunk, chunk + output.pos);
      }
      frameDone = (r == 0);
      if (input.pos == input.size && output.pos == 0 && !frameDone) {
        error = "zstd: truncated frame"; ok = false; break;
      }
    }
    if (!ok) break;
    pos += input.pos;
    if (input.pos == 0) { error = "zstd: no input consumed"; ok = false; break; }
  }
  ZSTD_freeDStream(dstream);
  if (ok && out.empty() && !in.empty()) { error = "zstd: empty output"; return false; }
  return ok;
}

int cDecode(const Bytes& in, uint8_t** out, size_t* outLen,
            bool (*fn)(const Bytes&, Bytes&, std::string&)) {
  if (!out || !outLen) return -1;
  *out = nullptr;
  *outLen = 0;
  if (!in.empty() && !in.data()) return -1;
  Bytes decoded;
  std::string error;
  if (!fn(in, decoded, error)) return -1;
  uint8_t* buf = static_cast<uint8_t*>(std::malloc(decoded.size() ? decoded.size() : 1));
  if (!buf) return -1;
  if (!decoded.empty()) std::memcpy(buf, decoded.data(), decoded.size());
  *out = buf;
  *outLen = decoded.size();
  return 0;
}

}

bool decompressBrotli(const Bytes& in, Bytes& out, std::string& error) {
  return brotliStream(in, out, error);
}

bool decompressZstd(const Bytes& in, Bytes& out, std::string& error) {
  return zstdStream(in, out, error);
}

bool decompressExt(const std::string& encoding, const Bytes& in, Bytes& out, std::string& error) {
  std::string enc;
  for (char c : encoding) enc.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
  if (enc == "br") return decompressBrotli(in, out, error);
  if (enc == "zstd") return decompressZstd(in, out, error);
  error = "unsupported extended Content-Encoding '" + encoding + "'";
  return false;
}

extern "C" {

int croak_ext_decompress_brotli(const uint8_t* in, size_t in_len, uint8_t** out, size_t* out_len) {
  if (!in && in_len) return -1;
  Bytes data = in ? Bytes(in, in + in_len) : Bytes{};
  return cDecode(data, out, out_len, decompressBrotli);
}

int croak_ext_decompress_zstd(const uint8_t* in, size_t in_len, uint8_t** out, size_t* out_len) {
  if (!in && in_len) return -1;
  Bytes data = in ? Bytes(in, in + in_len) : Bytes{};
  return cDecode(data, out, out_len, decompressZstd);
}

void croak_ext_free(void* ptr) { std::free(ptr); }

}

}
}
}
