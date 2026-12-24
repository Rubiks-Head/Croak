#include "zerocopy.h"

#include <algorithm>
#include <cctype>
#include <limits>

namespace croak {
namespace zerocopy {
namespace {

constexpr size_t kMaxIovecs = 1024;
constexpr size_t kMaxChunk = 64u << 20;

std::atomic<uint64_t> g_copiedBytes{0};

#ifdef _WIN32
struct WsaInit {
  WsaInit() {
    WSADATA d;
    WSAStartup(MAKEWORD(2, 2), &d);
  }
  ~WsaInit() { WSACleanup(); }
};
WsaInit g_wsa;
#endif

bool iequals(const std::string& a, const char* b) {
  size_t i = 0;
  for (; i < a.size() && b[i]; ++i) {
    if (std::tolower(static_cast<unsigned char>(a[i])) !=
        std::tolower(static_cast<unsigned char>(b[i])))
      return false;
  }
  return i == a.size() && b[i] == '\0';
}

size_t nextPow2(size_t v) {
  size_t p = 1;
  while (p < v && p <= (SIZE_MAX >> 1)) p <<= 1;
  return p < v ? v : p;
}

void setSockBuf(intptr_t fd, int bytes) {
#ifdef _WIN32
  setsockopt(static_cast<SOCKET>(fd), SOL_SOCKET, SO_SNDBUF,
             reinterpret_cast<const char*>(&bytes), sizeof(bytes));
  setsockopt(static_cast<SOCKET>(fd), SOL_SOCKET, SO_RCVBUF,
             reinterpret_cast<const char*>(&bytes), sizeof(bytes));
#else
  setsockopt(static_cast<int>(fd), SOL_SOCKET, SO_SNDBUF, &bytes, sizeof(bytes));
  setsockopt(static_cast<int>(fd), SOL_SOCKET, SO_RCVBUF, &bytes, sizeof(bytes));
#endif
}

#ifdef _WIN32
size_t buildWsaBufs(const ConstBufferSeq& seq, size_t offset, WSABUF* out) {
  size_t n = 0;
  for (const auto& v : seq) {
    if (offset >= v.size) {
      offset -= v.size;
      continue;
    }
    if (n == kMaxIovecs) break;
    const size_t off = offset;
    const size_t len = std::min(v.size - off, kMaxChunk);
    out[n].len = static_cast<ULONG>(len);
    out[n].buf = reinterpret_cast<char*>(const_cast<uint8_t*>(v.data + off));
    ++n;
    if (off + len < v.size) break;
    offset = 0;
  }
  return n;
}
#else
size_t buildIovecs(const ConstBufferSeq& seq, size_t offset, iovec* out) {
  size_t n = 0;
  constexpr size_t kPosixMax = 0x7ffff000;
  for (const auto& v : seq) {
    if (offset >= v.size) {
      offset -= v.size;
      continue;
    }
    if (n == kMaxIovecs) break;
    const size_t off = offset;
    const size_t len = std::min(v.size - off, std::min(kMaxChunk, kPosixMax));
    out[n].iov_base = const_cast<uint8_t*>(v.data + off);
    out[n].iov_len = len;
    ++n;
    if (off + len < v.size) break;
    offset = 0;
  }
  return n;
}
#endif

bool writeNative(intptr_t fd, const ConstBufferSeq& seq, WriteStats* stats) {
  if (fd == -1 || seq.empty()) return false;
  size_t offset = 0;
  uint64_t calls = 0;
  while (offset < seq.size()) {
#ifdef _WIN32
    WSABUF bufs[kMaxIovecs];
    const size_t n = buildWsaBufs(seq, offset, bufs);
    DWORD sent = 0;
    if (n == 0 || WSASend(static_cast<SOCKET>(fd), bufs, static_cast<DWORD>(n),
                          &sent, 0, nullptr, nullptr) != 0 ||
        sent == 0)
      return false;
    offset += sent;
#else
    iovec bufs[kMaxIovecs];
    const size_t n = buildIovecs(seq, offset, bufs);
    const ssize_t sent = ::writev(static_cast<int>(fd), bufs, static_cast<int>(n));
    if (n == 0 || sent <= 0) return false;
    offset += static_cast<size_t>(sent);
#endif
    ++calls;
  }
  if (stats) {
    stats->native = true;
    stats->bytesWritten += seq.size();
    stats->nativeCalls += calls;
    stats->slices += seq.count();
  }
  return true;
}

}

uint64_t copiedBytes() { return g_copiedBytes.load(std::memory_order_relaxed); }
void recordCopy(size_t n) { g_copiedBytes.fetch_add(n, std::memory_order_relaxed); }
void resetCopiedBytes() { g_copiedBytes.store(0, std::memory_order_relaxed); }

ConstBufferSeq ConstBufferSeq::sub(size_t off, size_t len) const {
  ConstBufferSeq out;
  if (off >= total_) return out;
  const size_t limit = std::min(len, total_ - off);
  size_t remaining = limit;
  for (const auto& v : vecs_) {
    if (remaining == 0) break;
    if (off >= v.size) {
      off -= v.size;
      continue;
    }
    const size_t take = std::min(remaining, v.size - off);
    out.push(v.sub(off, take));
    off = 0;
    remaining -= take;
  }
  return out;
}

Bytes ConstBufferSeq::concatenate() const {
  Bytes out;
  out.reserve(total_);
  for (const auto& v : vecs_) croak::append(out, v.view());
  return out;
}

Bytes ConstBufferSeq::concatenateCounted() const {
  Bytes out = concatenate();
  recordCopy(out.size());
  return out;
}

NativeSocketTransport::~NativeSocketTransport() { close(); }

void NativeSocketTransport::close() {
  if (fd_ == -1) return;
#ifdef _WIN32
  closesocket(static_cast<SOCKET>(fd_));
#else
  ::close(static_cast<int>(fd_));
#endif
  fd_ = -1;
}

void NativeSocketTransport::adopt(intptr_t fd) {
  close();
  fd_ = fd;
}

bool NativeSocketTransport::pair(NativeSocketTransport& client,
                                 NativeSocketTransport& server,
                                 std::string& error) {
  const intptr_t listener =
      static_cast<intptr_t>(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
  if (listener == -1) {
    error = "socket() failed";
    return false;
  }
  int one = 1;
  setsockopt(static_cast<SOCKET>(listener), SOL_SOCKET, SO_REUSEADDR,
             reinterpret_cast<const char*>(&one), sizeof(one));
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  if (::bind(static_cast<SOCKET>(listener), reinterpret_cast<sockaddr*>(&addr),
             sizeof(addr)) != 0 ||
      ::listen(static_cast<SOCKET>(listener), 1) != 0) {
    error = "bind/listen failed";
#ifdef _WIN32
    closesocket(static_cast<SOCKET>(listener));
#else
    ::close(static_cast<int>(listener));
#endif
    return false;
  }
  socklen_t alen = sizeof(addr);
  getsockname(static_cast<SOCKET>(listener), reinterpret_cast<sockaddr*>(&addr),
              &alen);
  const intptr_t c =
      static_cast<intptr_t>(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
  if (c == -1 ||
      ::connect(static_cast<SOCKET>(c), reinterpret_cast<sockaddr*>(&addr),
                sizeof(addr)) != 0) {
    error = "connect() failed";
    if (c != -1)
#ifdef _WIN32
      closesocket(static_cast<SOCKET>(c));
#else
      ::close(static_cast<int>(c));
#endif
#ifdef _WIN32
    closesocket(static_cast<SOCKET>(listener));
#else
    ::close(static_cast<int>(listener));
#endif
    return false;
  }
  const intptr_t s = static_cast<intptr_t>(
      ::accept(static_cast<SOCKET>(listener), nullptr, nullptr));
#ifdef _WIN32
  closesocket(static_cast<SOCKET>(listener));
#else
  ::close(static_cast<int>(listener));
#endif
  if (s == -1) {
    error = "accept() failed";
#ifdef _WIN32
    closesocket(static_cast<SOCKET>(c));
#else
    ::close(static_cast<int>(c));
#endif
    return false;
  }
  const int bufsize = 1 << 20;
  setSockBuf(c, bufsize);
  setSockBuf(s, bufsize);
  client.adopt(c);
  server.adopt(s);
  return true;
}

bool NativeSocketTransport::send(View data) {
  if (fd_ == -1) return false;
  size_t off = 0;
  while (off < data.size) {
    const int n = ::send(static_cast<SOCKET>(fd_),
                         reinterpret_cast<const char*>(data.data + off),
                         static_cast<int>(std::min(data.size - off, size_t(1 << 25))), 0);
    if (n <= 0) return false;
    off += static_cast<size_t>(n);
  }
  return true;
}

int NativeSocketTransport::recv(uint8_t* dst, size_t max) {
  if (fd_ == -1) return -1;
  return static_cast<int>(::recv(static_cast<SOCKET>(fd_),
                                 reinterpret_cast<char*>(dst),
                                 static_cast<int>(std::min(max, size_t(1 << 25))), 0));
}

bool vectoredWriteFdImpl(intptr_t fd, croak::ByteTransport& transport,
                         const ConstBufferSeq& seq, WriteStats* stats) {
  if (fd != -1) return writeNative(fd, seq, stats);

  WriteStats local{};
  Bytes flat = seq.concatenateCounted();
  local.fallbackCalls = 1;
  local.bytesCopied = flat.size();
  local.slices = seq.count();
  if (!flat.empty() && !transport.send(View(flat))) return false;
  local.bytesWritten = flat.size();
  local.native = false;
  if (stats) stats->add(local);
  return true;
}

bool vectoredWrite(croak::ByteTransport& transport, const ConstBufferSeq& seq,
                   WriteStats* stats) {
  auto* native = dynamic_cast<NativeFdTransport*>(&transport);
  if (native) return writeNative(native->nativeFd(), seq, stats);
  WriteStats local{};
  Bytes flat = seq.concatenateCounted();
  local.fallbackCalls = 1;
  local.bytesCopied = flat.size();
  local.slices = seq.count();
  if (!flat.empty() && !transport.send(View(flat))) return false;
  local.bytesWritten = flat.size();
  local.native = false;
  if (stats) stats->add(local);
  return true;
}

bool vectoredWrite(croak::ByteTransport& transport, const ConstBufferSeq& seq,
                   WriteStats& stats) {
  return vectoredWrite(transport, seq, &stats);
}

croak::Bytes& HeaderBodyWriter::nextHeader() {
  active_ ^= 1;
  header_[active_].clear();
  return header_[active_];
}

ConstBufferSeq HeaderBodyWriter::request(const croak::HttpRequest& req) {
  auto& h = nextHeader();
  croak::append(h, req.method.c_str());
  croak::append(h, " ");
  croak::append(h, req.path.c_str());
  croak::append(h, " HTTP/1.1\r\n");
  croak::append(h, "Host: ");
  croak::append(h, req.host.c_str());
  croak::append(h, "\r\n");
  bool hasContentLength = false;
  for (const auto& [name, value] : req.headers) {
    if (iequals(name, "host") || iequals(name, "connection") ||
        iequals(name, "transfer-encoding") || iequals(name, "content-length")) {
      if (iequals(name, "content-length")) hasContentLength = true;
      continue;
    }
    croak::append(h, name.c_str());
    croak::append(h, ": ");
    croak::append(h, value.c_str());
    croak::append(h, "\r\n");
  }
  if (!hasContentLength && !req.body.empty()) {
    croak::append(h, "Content-Length: ");
    croak::append(h, std::to_string(req.body.size).c_str());
    croak::append(h, "\r\n");
  }
  croak::append(h, "Connection: close\r\n\r\n");

  ConstBufferSeq seq;
  seq.push(IoVec(h));
  seq.push(IoVec(req.body));
  return seq;
}

ConstBufferSeq HeaderBodyWriter::response(uint16_t status, View reason,
                                          const croak::Headers& headers,
                                          View body) {
  auto& h = nextHeader();
  croak::append(h, "HTTP/1.1 ");
  croak::append(h, std::to_string(status).c_str());
  croak::append(h, " ");
  croak::append(h, reason);
  croak::append(h, "\r\n");
  bool hasContentLength = false;
  for (const auto& [name, value] : headers) {
    if (iequals(name, "content-length")) hasContentLength = true;
    croak::append(h, name.c_str());
    croak::append(h, ": ");
    croak::append(h, value.c_str());
    croak::append(h, "\r\n");
  }
  if (!hasContentLength && !body.empty()) {
    croak::append(h, "Content-Length: ");
    croak::append(h, std::to_string(body.size).c_str());
    croak::append(h, "\r\n");
  }
  croak::append(h, "\r\n");

  ConstBufferSeq seq;
  seq.push(IoVec(h));
  seq.push(IoVec(body));
  return seq;
}

ConstBufferSeq HeaderBodyWriter::fromParts(View header,
                                           const ConstBufferSeq& body) {
  ConstBufferSeq seq;
  seq.push(header);
  for (const auto& v : body) seq.push(v.view());
  return seq;
}

BufferPool::BufferPool(size_t maxBytes, size_t minClass, size_t maxClass)
    : maxBytes_(maxBytes),
      minClass_(nextPow2(std::max<size_t>(minClass, 1))),
      maxClass_(nextPow2(std::max<size_t>(maxClass, 1))) {}

size_t BufferPool::classFor(size_t minSize) const {
  if (minSize <= minClass_) return minClass_;
  if (minSize <= maxClass_) {
    size_t c = minClass_;
    while (c < minSize) c <<= 1;
    return c;
  }
  return nextPow2(minSize);
}

BufferPool::Lease BufferPool::acquire(size_t minSize) {
  const size_t cls = classFor(minSize);
  croak::Bytes buf;
  bool recycled = false;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = buckets_.find(cls);
    if (it != buckets_.end() && !it->second.empty()) {
      buf = std::move(it->second.back());
      it->second.pop_back();
      cachedBytes_ -= cls;
      --cachedBuffers_;
      ++recycles_;
      recycled = true;
    } else {
      ++allocations_;
    }
  }
  if (!recycled) buf.assign(cls, 0);
  return Lease(this, cls, std::move(buf));
}

void BufferPool::release(size_t classSize, croak::Bytes&& buf) {
  std::lock_guard<std::mutex> lk(mu_);
  if (classSize <= maxBytes_ && cachedBytes_ + classSize <= maxBytes_) {
    buckets_[classSize].push_back(std::move(buf));
    cachedBytes_ += classSize;
    ++cachedBuffers_;
  } else {
    ++evictions_;
  }
}

BufferPool::Lease& BufferPool::Lease::operator=(Lease&& o) noexcept {
  if (this != &o) {
    if (pool_) pool_->release(classSize_, std::move(buf_));
    pool_ = o.pool_;
    classSize_ = o.classSize_;
    buf_ = std::move(o.buf_);
    o.pool_ = nullptr;
    o.classSize_ = 0;
  }
  return *this;
}

BufferPool::Lease::~Lease() {
  if (pool_) pool_->release(classSize_, std::move(buf_));
}

size_t BufferPool::bytesCached() const {
  std::lock_guard<std::mutex> lk(mu_);
  return cachedBytes_;
}
size_t BufferPool::cachedBuffers() const {
  std::lock_guard<std::mutex> lk(mu_);
  return cachedBuffers_;
}
size_t BufferPool::allocations() const {
  std::lock_guard<std::mutex> lk(mu_);
  return allocations_;
}
size_t BufferPool::recycles() const {
  std::lock_guard<std::mutex> lk(mu_);
  return recycles_;
}
size_t BufferPool::evictions() const {
  std::lock_guard<std::mutex> lk(mu_);
  return evictions_;
}

}
}
