#pragma once

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>
#endif

#include "croak/buffer.h"
#include "croak/http.h"
#include "croak/tls.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace croak {
namespace zerocopy {

uint64_t copiedBytes();
void recordCopy(size_t n);
void resetCopiedBytes();

struct IoVec {
  const uint8_t* data = nullptr;
  size_t size = 0;

  IoVec() = default;
  IoVec(const uint8_t* p, size_t n) : data(p), size(n) {}
  explicit IoVec(View v) : data(v.data), size(v.size) {}
  explicit IoVec(const Bytes& b) : data(b.data()), size(b.size()) {}
  explicit IoVec(const std::string& s)
      : data(reinterpret_cast<const uint8_t*>(s.data())), size(s.size()) {}
  explicit IoVec(const char* s)
      : data(reinterpret_cast<const uint8_t*>(s)), size(std::strlen(s)) {}

  View view() const { return View(data, size); }
  bool empty() const { return size == 0; }
  uint8_t operator[](size_t i) const { return data[i]; }
  IoVec sub(size_t off, size_t n = SIZE_MAX) const {
    if (off >= size) return {};
    const size_t len = n == SIZE_MAX ? size - off : (n < size - off ? n : size - off);
    return {data + off, len};
  }
};

class ConstBufferSeq {
 public:
  void push(IoVec v) {
    if (v.empty()) return;
    vecs_.push_back(v);
    total_ += v.size;
  }
  void push(View v) { push(IoVec(v)); }
  void push(const Bytes& b) { push(IoVec(b)); }
  void push(const std::string& s) { push(IoVec(s)); }
  void clear() {
    vecs_.clear();
    total_ = 0;
  }

  size_t size() const { return total_; }
  size_t count() const { return vecs_.size(); }
  bool empty() const { return total_ == 0; }
  const IoVec& operator[](size_t i) const { return vecs_[i]; }
  const std::vector<IoVec>& vecs() const { return vecs_; }
  auto begin() const { return vecs_.begin(); }
  auto end() const { return vecs_.end(); }

  ConstBufferSeq sub(size_t off, size_t len = SIZE_MAX) const;
  Bytes concatenate() const;
  Bytes concatenateCounted() const;

 private:
  std::vector<IoVec> vecs_;
  size_t total_ = 0;
};

struct WriteStats {
  bool native = false;
  uint64_t bytesWritten = 0;
  uint64_t bytesCopied = 0;
  uint64_t nativeCalls = 0;
  uint64_t fallbackCalls = 0;
  uint64_t slices = 0;

  void add(const WriteStats& o) {
    native |= o.native;
    bytesWritten += o.bytesWritten;
    bytesCopied += o.bytesCopied;
    nativeCalls += o.nativeCalls;
    fallbackCalls += o.fallbackCalls;
    slices += o.slices;
  }
};

class NativeFdTransport : public croak::ByteTransport {
 public:
  virtual intptr_t nativeFd() const = 0;
};

class NativeSocketTransport final : public NativeFdTransport {
 public:
  NativeSocketTransport() = default;
  ~NativeSocketTransport() override;
  NativeSocketTransport(const NativeSocketTransport&) = delete;
  NativeSocketTransport& operator=(const NativeSocketTransport&) = delete;

  static bool pair(NativeSocketTransport& client, NativeSocketTransport& server,
                   std::string& error);
  void adopt(intptr_t fd);
  void close();
  intptr_t nativeFd() const override { return fd_; }
  bool send(View data) override;
  int recv(uint8_t* dst, size_t max) override;

 private:
  intptr_t fd_ = -1;
};

bool vectoredWrite(croak::ByteTransport& transport, const ConstBufferSeq& seq,
                   WriteStats* stats = nullptr);
bool vectoredWrite(croak::ByteTransport& transport, const ConstBufferSeq& seq,
                   WriteStats& stats);

template <class T>
auto vectoredWriteFd(T& transport, const ConstBufferSeq& seq,
                     WriteStats* stats = nullptr)
    -> decltype(transport.fd(), bool()) {
  const intptr_t fd = static_cast<intptr_t>(transport.fd());
  return vectoredWriteFdImpl(fd, transport, seq, stats);
}
bool vectoredWriteFdImpl(intptr_t fd, croak::ByteTransport& transport,
                         const ConstBufferSeq& seq, WriteStats* stats);
template <class T>
auto vectoredWriteFd(T& transport, const ConstBufferSeq& seq, WriteStats& stats)
    -> decltype(transport.fd(), bool()) {
  return vectoredWriteFdImpl(static_cast<intptr_t>(transport.fd()), transport,
                             seq, &stats);
}

class HeaderBodyWriter {
 public:

  ConstBufferSeq request(const croak::HttpRequest& req);
  ConstBufferSeq response(uint16_t status, View reason,
                          const croak::Headers& headers, View body);

  ConstBufferSeq fromParts(View header, const ConstBufferSeq& body);

  size_t lastHeaderBytes() const { return header_[active_].size(); }

 private:
  croak::Bytes& nextHeader();
  croak::Bytes header_[2];
  size_t active_ = 0;
};

class BufferPool {
 public:
  explicit BufferPool(size_t maxBytes = 16u << 20, size_t minClass = 4096,
                      size_t maxClass = 1u << 20);

  class Lease {
   public:
    Lease() = default;
    Lease(const Lease&) = delete;
    Lease& operator=(const Lease&) = delete;
    Lease(Lease&& o) noexcept
        : pool_(o.pool_), classSize_(o.classSize_), buf_(std::move(o.buf_)) {
      o.pool_ = nullptr;
      o.classSize_ = 0;
    }
    Lease& operator=(Lease&& o) noexcept;
    ~Lease();

    croak::Bytes& buffer() { return buf_; }
    const croak::Bytes& buffer() const { return buf_; }
    size_t capacity() const { return classSize_; }
    explicit operator bool() const { return pool_ != nullptr; }

   private:
    friend class BufferPool;
    Lease(BufferPool* pool, size_t classSize, croak::Bytes&& buf)
        : pool_(pool), classSize_(classSize), buf_(std::move(buf)) {}
    BufferPool* pool_ = nullptr;
    size_t classSize_ = 0;
    croak::Bytes buf_;
  };

  Lease acquire(size_t minSize);
  size_t bytesCached() const;
  size_t cachedBuffers() const;
  size_t allocations() const;
  size_t recycles() const;
  size_t evictions() const;
  size_t maxBytes() const { return maxBytes_; }

 private:
  void release(size_t classSize, croak::Bytes&& buf);
  size_t classFor(size_t minSize) const;

  const size_t maxBytes_;
  const size_t minClass_;
  const size_t maxClass_;
  mutable std::mutex mu_;
  std::unordered_map<size_t, std::vector<croak::Bytes>> buckets_;
  size_t cachedBytes_ = 0;
  size_t cachedBuffers_ = 0;
  size_t allocations_ = 0;
  size_t recycles_ = 0;
  size_t evictions_ = 0;
};

}
}
