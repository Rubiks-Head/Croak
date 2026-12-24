#include "zerocopy.h"

#include "croak/buffer.h"
#include "croak/http.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

using namespace croak;
using namespace croak::zerocopy;

namespace {

#define CHECK(cond, msg)                                              \
  do {                                                                \
    if (!(cond)) {                                                    \
      std::cerr << "FAIL (" << __LINE__ << "): " << (msg) << "\n";    \
      return false;                                                   \
    }                                                                 \
  } while (0)

constexpr size_t kBodySize = 65536;
constexpr size_t kBodySlices = 4;
constexpr int kIters = 1000;

class MemoryTransport final : public ByteTransport {
 public:
  bool send(View d) override {
    croak::append(data_, d);
    ++sends;
    return true;
  }
  int recv(uint8_t*, size_t) override { return 0; }
  Bytes data_;
  size_t sends = 0;
};

uint8_t bodyByte(size_t index, int iter) {
  return static_cast<uint8_t>(((index + static_cast<size_t>(iter) * 17) * 31 + iter) & 0xFF);
}

void fillBody(Bytes& body, int iter) {
  for (size_t i = 0; i < body.size(); ++i) body[i] = bodyByte(i, iter);
}

std::string seqTag(int iter) {
  std::string s = std::to_string(iter);
  return std::string(6 - std::min<size_t>(s.size(), 6), '0') + s;
}

std::string expectedHeader(int iter, size_t bodyLen) {
  const std::string tag = seqTag(iter);
  std::string h = "POST /upload HTTP/1.1\r\nHost: example.test\r\nX-Seq: " + tag +
                  "\r\nContent-Type: application/octet-stream\r\nContent-Length: " +
                  std::to_string(bodyLen) + "\r\nConnection: close\r\n\r\n";
  return h;
}

ConstBufferSeq buildSeq(HeaderBodyWriter& writer, HttpRequest& req,
                        const Bytes& body) {
  req.body = View(body);
  ConstBufferSeq whole = writer.request(req);
  ConstBufferSeq bodyParts;
  const size_t chunk = body.size() / kBodySlices;
  for (size_t i = 0; i < kBodySlices; ++i)
    bodyParts.push(whole[1].view().sub(i * chunk, chunk));
  return writer.fromParts(whole[0].view(), bodyParts);
}

bool verifyStream(NativeSocketTransport& rx,
                  const std::vector<std::string>& headers, size_t bodyLen,
                  std::string& error) {
  const size_t headerLen = headers.empty() ? 0 : headers[0].size();
  Bytes scratch(65536);
  size_t got = 0;
  for (int iter = 0; iter < static_cast<int>(headers.size()); ++iter) {
    size_t hpos = 0;
    while (hpos < headerLen) {
      const int n = rx.recv(scratch.data(), headerLen - hpos);
      if (n <= 0) {
        error = "header EOF at iter " + std::to_string(iter);
        return false;
      }
      if (std::memcmp(scratch.data(), headers[iter].data() + hpos,
                      static_cast<size_t>(n)) != 0) {
        error = "header mismatch at iter " + std::to_string(iter);
        return false;
      }
      hpos += static_cast<size_t>(n);
      got += static_cast<size_t>(n);
    }
    size_t bpos = 0;
    while (bpos < bodyLen) {
      const int n = rx.recv(scratch.data(),
                            std::min(bodyLen - bpos, scratch.size()));
      if (n <= 0) {
        error = "body EOF at iter " + std::to_string(iter);
        return false;
      }
      for (int j = 0; j < n; ++j) {
        if (scratch[j] != bodyByte(bpos + static_cast<size_t>(j), iter)) {
          error = "body mismatch at iter " + std::to_string(iter) + " byte " +
                  std::to_string(bpos + static_cast<size_t>(j));
          return false;
        }
      }
      bpos += static_cast<size_t>(n);
      got += static_cast<size_t>(n);
    }
  }
  const size_t expected =
      headers.size() * (headerLen + bodyLen);
  if (got != expected) {
    error = "byte count mismatch: " + std::to_string(got) +
            " vs " + std::to_string(expected);
    return false;
  }
  return true;
}

bool testIoVecAndSubRanges() {
  Bytes data = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9};
  IoVec v(data);
  CHECK(v.size == 10, "IoVec size");
  CHECK(v.sub(3, 4).size == 4 && v.sub(3, 4).data == data.data() + 3,
        "IoVec sub pointer must alias");
  CHECK(v.sub(3, 4)[2] == 5, "IoVec sub content");
  CHECK(v.sub(8, 100).size == 2 && v.sub(8, 100)[1] == 9, "IoVec sub clamp");
  CHECK(v.sub(10).empty() && v.sub(100, 5).empty(), "IoVec sub out of range");
  CHECK(v.sub(0, SIZE_MAX).size == 10, "IoVec sub full");
  CHECK(View(data).sub(4, 3).equals("\x04\x05\x06"), "View sub parity");
  return true;
}

bool testConstBufferSeqSub() {
  const char* a = "HELLO";
  const char* b = " ";
  const char* c = "WORLD!!";
  ConstBufferSeq s;
  s.push(IoVec(a));
  s.push(IoVec(b));
  s.push(IoVec(c));
  CHECK(s.size() == 13 && s.count() == 3, "seq total/count");
  const Bytes ref = s.concatenate();
  CHECK(std::memcmp(ref.data(), "HELLO WORLD!!", 13) == 0, "concatenate bytes");

  const ConstBufferSeq mid = s.sub(2, 9);
  CHECK(mid.size() == 9, "sub length");
  CHECK(mid[0].data == reinterpret_cast<const uint8_t*>(a) + 2,
        "sub zero-copy alias first descriptor");
  CHECK(std::memcmp(mid.concatenate().data(), "LLO WORLD", 9) == 0,
        "sub crosses slice boundaries");
  const ConstBufferSeq tail = s.sub(12, 100);
  CHECK(tail.size() == 1 && tail[0].data == reinterpret_cast<const uint8_t*>(c) + 6,
        "sub clamp/alias");
  CHECK(s.sub(0, SIZE_MAX).size() == 13, "sub full");
  CHECK(s.sub(6, 0).empty() && s.sub(13, 1).empty(), "sub empty");
  ConstBufferSeq nested = mid.sub(1, 6);
  CHECK(std::memcmp(nested.concatenate().data(), "LO WOR", 6) == 0,
        "nested sub-range");
  return true;
}

bool testVectoredWriteFallback() {
  MemoryTransport mem;
  ConstBufferSeq seq;
  seq.push(IoVec("GET / HTTP/1.1\r\n"));
  seq.push(IoVec("Host: x\r\n\r\n"));
  seq.push(IoVec("BODY!"));
  WriteStats st;
  resetCopiedBytes();
  CHECK(vectoredWrite(mem, seq, st), "fallback vectoredWrite");
  CHECK(!st.native && st.fallbackCalls == 1 && st.nativeCalls == 0,
        "fallback path used");
  CHECK(st.bytesCopied == seq.size() && copiedBytes() == seq.size(),
        "fallback coalesces once");
  CHECK(mem.sends == 1 && mem.data_ == seq.concatenate(),
        "fallback single send exact bytes");
  return true;
}

bool testHeaderBodyWriterAndNative() {
  HeaderBodyWriter writer;
  HttpRequest req;
  req.method = "POST";
  req.host = "example.test";
  req.path = "/api";
  req.headers = {{"X-A", "1"}, {"Connection", "keep-alive"},
                 {"Content-Length", "999"}, {"Host", "ignored"}};
  Bytes body(1000);
  for (size_t i = 0; i < body.size(); ++i) body[i] = static_cast<uint8_t>(i);
  req.body = View(body);
  ConstBufferSeq seq = writer.request(req);
  const Bytes ref = serializeRequest(req);
  CHECK(seq.count() == 2 && seq.size() == ref.size(), "request seq shape");
  CHECK(seq.concatenate() == ref, "request parity with croak::serializeRequest");
  CHECK(writer.lastHeaderBytes() < 256, "header stays small");

  ConstBufferSeq rseq = writer.response(200, IoVec("OK").view(),
                                        {{"Content-Type", "text/plain"}},
                                        View(body));
  const Bytes rref = rseq.concatenate();
  const char* kRespHead =
      "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
      "Content-Length: 1000\r\n\r\n";
  const size_t headLen = std::strlen(kRespHead);
  CHECK(rref.size() == headLen + body.size(), "response total length");
  CHECK(std::memcmp(rref.data(), kRespHead, headLen) == 0,
        "response header format");
  CHECK(std::memcmp(rref.data() + headLen, body.data(), body.size()) == 0,
        "response body bytes");

  NativeSocketTransport tx, rx;
  std::string err;
  CHECK(NativeSocketTransport::pair(tx, rx, err), err.c_str());
  WriteStats st;
  resetCopiedBytes();
  CHECK(vectoredWrite(tx, seq, st), "native vectoredWrite");
  CHECK(st.native && st.nativeCalls >= 1 && st.slices == 2,
        "native WSABUF/writev path");
  CHECK(st.bytesCopied == 0 && copiedBytes() == 0, "zero body copies on native path");
  Bytes received(ref.size());
  size_t got = 0;
  while (got < received.size()) {
    const int n = rx.recv(received.data() + got, received.size() - got);
    if (n <= 0) break;
    got += static_cast<size_t>(n);
  }
  CHECK(got == ref.size() && received == ref, "native wire bytes exact");

  struct FdOnlyTransport final : ByteTransport {
    intptr_t fd_ = -1;
    explicit FdOnlyTransport(intptr_t fd) : fd_(fd) {}
    intptr_t fd() const { return fd_; }
    bool send(View d) override {
      size_t off = 0;
      while (off < d.size) {
        const int n = ::send(static_cast<SOCKET>(fd_),
                             reinterpret_cast<const char*>(d.data + off),
                             static_cast<int>(d.size - off), 0);
        if (n <= 0) return false;
        off += static_cast<size_t>(n);
      }
      return true;
    }
    int recv(uint8_t*, size_t) override { return 0; }
  } fdOnly(tx.nativeFd());
  resetCopiedBytes();
  CHECK(vectoredWriteFd(fdOnly, seq, st) && st.native && st.bytesCopied == 0 &&
            copiedBytes() == 0,
        "vectoredWriteFd uses fd() with zero copies");
  Bytes received2(ref.size());
  got = 0;
  while (got < received2.size()) {
    const int n = rx.recv(received2.data() + got, received2.size() - got);
    if (n <= 0) break;
    got += static_cast<size_t>(n);
  }
  CHECK(got == ref.size() && received2 == ref, "vectoredWriteFd wire bytes exact");
  return true;
}

bool testBufferPool() {
  {
    BufferPool pool(16384, 4096, 8192);
    auto a = pool.acquire(100);
    auto b = pool.acquire(5000);
    auto c = pool.acquire(9000);
    CHECK(a.capacity() == 4096 && a.buffer().size() == 4096, "min class");
    CHECK(b.capacity() == 8192 && b.buffer().size() == 8192, "power-of-two class");
    CHECK(c.capacity() == 16384, "oversize class");
    CHECK(pool.allocations() == 3, "fresh allocations");
    a = BufferPool::Lease();
    b = BufferPool::Lease();
    c = BufferPool::Lease();
    CHECK(pool.bytesCached() <= pool.maxBytes(), "max bytes cap respected");
    CHECK(pool.evictions() >= 1, "eviction when cap exceeded");
  }
  {
    BufferPool pool(32768, 4096, 8192);
    {
      auto a = pool.acquire(5000);
      std::memset(a.buffer().data(), 0xAB, 16);
    }
    CHECK(pool.allocations() == 1 && pool.recycles() == 0, "first allocate");
    CHECK(pool.bytesCached() == 8192 && pool.cachedBuffers() == 1, "cached 1");
    {
      auto a = pool.acquire(5000);
      CHECK(a.capacity() == 8192 && a.buffer()[0] == 0xAB, "recycled buffer identity");
      CHECK(pool.allocations() == 1 && pool.recycles() == 1, "reuse, no new alloc");
      CHECK(pool.bytesCached() == 0, "lease removes from cache");
    }
    CHECK(pool.bytesCached() == 8192 && pool.evictions() == 0, "returned to cache");
  }
  {
    BufferPool pool(32768, 4096, 16384);
    std::atomic<bool> ok{true};
    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t) {
      threads.emplace_back([&pool, &ok, t] {
        for (int i = 0; i < 100; ++i) {
          auto lease = pool.acquire(4096 + static_cast<size_t>(i % 3) * 4096);
          if (lease.capacity() < 4096 + static_cast<size_t>(i % 3) * 4096)
            ok.store(false);
          if (lease.buffer().size() != lease.capacity()) ok.store(false);
          std::memset(lease.buffer().data(), static_cast<int>(t + 1), 32);
          for (int j = 0; j < 32; ++j)
            if (lease.buffer()[j] != static_cast<uint8_t>(t + 1)) ok.store(false);
        }
      });
    }
    for (auto& th : threads) th.join();
    CHECK(ok.load(), "multithread pool contents/capacity");
    CHECK(pool.bytesCached() <= pool.maxBytes(), "multithread cap respected");
    CHECK(pool.allocations() + pool.recycles() == 400, "pool op accounting");
  }
  return true;
}

double runLeg(bool native, const std::vector<std::string>& headers,
              uint64_t& copied, uint64_t& written, std::string& error) {
  NativeSocketTransport tx, rx;
  if (!NativeSocketTransport::pair(tx, rx, error)) return 0.0;
  Bytes body(kBodySize);
  HeaderBodyWriter writer;
  HttpRequest req;
  req.method = "POST";
  req.host = "example.test";
  req.path = "/upload";
  req.headers = {{"X-Seq", ""}, {"Content-Type", "application/octet-stream"}};
  std::thread reader([&] { verifyStream(rx, headers, kBodySize, error); });

  WriteStats total;
  resetCopiedBytes();
  const auto t0 = std::chrono::steady_clock::now();
  for (int i = 0; i < kIters; ++i) {
    fillBody(body, i);
    req.headers[0].second = seqTag(i);
    ConstBufferSeq seq = buildSeq(writer, req, body);
    if (native) {
      WriteStats st;
      if (!vectoredWrite(tx, seq, st)) {
        error = "native vectoredWrite failed";
        break;
      }
      total.add(st);
    } else {
      Bytes flat = seq.concatenateCounted();
      if (!tx.send(View(flat))) {
        error = "baseline send failed";
        break;
      }
    }
  }
  const auto t1 = std::chrono::steady_clock::now();
  tx.close();
  reader.join();
  copied = copiedBytes();
  written = native ? total.bytesWritten
                   : static_cast<uint64_t>(kIters) * (headers[0].size() + kBodySize);
  const double ms =
      std::chrono::duration<double, std::milli>(t1 - t0).count();
  if (native && (total.bytesCopied != 0 || total.nativeCalls == 0))
    error = "native path did not use vectored syscall with zero copies";
  if (native)
    std::cout << "  native syscalls=" << total.nativeCalls
              << " slices/call=" << total.slices / std::max<uint64_t>(1, total.nativeCalls)
              << " stats.bytesCopied=" << total.bytesCopied << "\n";
  else
    std::cout << "  baseline sends=" << kIters << " concat copies=" << copied << "\n";
  return ms;
}

}

int main() {
  if (!testIoVecAndSubRanges() || !testConstBufferSeqSub() ||
      !testVectoredWriteFallback() || !testHeaderBodyWriterAndNative() ||
      !testBufferPool()) {
    std::cerr << "CORRECTNESS TESTS FAILED\n";
    return 1;
  }
  std::cout << "Correctness tests: PASS (IoVec/ConstBufferSeq sub-ranges, "
               "native+fallback writes, HeaderBodyWriter, BufferPool)\n";

  std::vector<std::string> headers(kIters);
  for (int i = 0; i < kIters; ++i) headers[i] = expectedHeader(i, kBodySize);

  uint64_t nativeCopied = 0, nativeWritten = 0, baseCopied = 0, baseWritten = 0;
  std::string nativeErr, baseErr;
  const double nativeMs = runLeg(true, headers, nativeCopied, nativeWritten, nativeErr);
  const double baseMs = runLeg(false, headers, baseCopied, baseWritten, baseErr);
  if (!nativeErr.empty() || !baseErr.empty()) {
    std::cerr << "BENCHMARK FAILED: native='" << nativeErr
              << "' baseline='" << baseErr << "'\n";
    return 1;
  }
  if (nativeCopied != 0 || baseCopied == 0 || nativeWritten != baseWritten) {
    std::cerr << "BENCHMARK COPY ASSERTION FAILED\n";
    return 1;
  }
  auto mibPerSec = [](uint64_t bytes, double ms) {
    return static_cast<double>(bytes) / (1024.0 * 1024.0) / (ms / 1000.0);
  };
  std::cout << "\nBenchmark: 1000 x 64 KiB header+body writes (" << kBodySlices
            << " body slices + 1 header, " << nativeWritten << " bytes total)\n";
  std::cout << "  zero-copy native : " << nativeMs << " ms, "
            << mibPerSec(nativeWritten, nativeMs) << " MiB/s, copied "
            << nativeCopied << " B\n";
  std::cout << "  baseline concat  : " << baseMs << " ms, "
            << mibPerSec(baseWritten, baseMs) << " MiB/s, copied "
            << baseCopied << " B\n";
  std::cout << "  copy reduction   : " << baseCopied << " B -> " << nativeCopied
            << " B = 100.00% (0 full-body copies on native path)\n";
  std::cout << "ALL TESTS PASS\n";
  return 0;
}
