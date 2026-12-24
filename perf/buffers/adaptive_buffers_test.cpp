#include "adaptive_buffer.h"
#include "adaptive_ring_queue.h"

#include <openssl/sha.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

using namespace croak;
using namespace croak::buffers;

namespace {

int checks = 0;
#define CHECK(x) do { ++checks; if (!(x)) { \
  std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); std::abort(); } } while (0)

uint8_t patternAt(uint64_t idx) {
  return static_cast<uint8_t>((idx * 131u) ^ (idx >> 8) ^ (idx * 7u) ^ 0x5au);
}

void fillPattern(Bytes& out, uint64_t offset) {
  const size_t n = out.size();
  for (size_t i = 0; i < n; ++i) out[i] = patternAt(offset + i);
}

void digest(const Bytes& data, uint8_t out[SHA256_DIGEST_LENGTH]) {
  SHA256(data.data(), data.size(), out);
}

void drainZeroCopy(AdaptiveRingQueue& q, Bytes& out) {
  for (;;) {
    const View peeked = q.peek();
    const View v = q.pop();
    if (v.empty()) break;
    CHECK(peeked.data == v.data && peeked.size == v.size);
    out.insert(out.end(), v.data, v.data + v.size);
  }
}

void drainCopy(AdaptiveRingQueue& q, Bytes& out) {
  for (;;) {
    const Bytes part = q.popCopy();
    if (part.empty()) break;
    out.insert(out.end(), part.begin(), part.end());
  }
}

void testAdaptiveBufferPolicy() {
  BufferPolicy p;
  p.initialCapacity = 1024;
  p.minCapacity = 512;
  p.ceiling = 64 * 1024;
  p.cooldownMs = 0;
  p.minSamples = 3;
  AdaptiveBuffer b(p);
  CHECK(b.capacity() >= p.initialCapacity);
  CHECK(b.peakMemory() == b.capacity());

  Bytes big(16 * 1024);
  fillPattern(big, 0);
  CHECK(b.append(View(big)));
  CHECK(b.size() == big.size());
  CHECK(b.capacity() >= big.size() && b.capacity() <= p.ceiling);
  CHECK(b.ewmaChunk() >= 16000.0);
  const size_t grownCap = b.capacity();

  Bytes small(64);
  fillPattern(small, big.size());
  for (int i = 0; i < 20; ++i) CHECK(b.append(View(small)));
  CHECK(b.ewmaChunk() < 16000.0);
  CHECK(b.capacity() <= grownCap);

  CHECK(!b.reserveFor(p.ceiling + 1));
  CHECK(b.ceilingRejections() == 1);
  CHECK(b.peakMemory() <= p.ceiling);

  Bytes popped(b.size());
  std::memcpy(popped.data(), b.view().data, b.size());
  CHECK(b.consume(b.size()) == popped.size());
  const size_t beforeIdle = b.capacity();
  CHECK(b.releaseIdle(60000) == 0);
  std::this_thread::sleep_for(std::chrono::milliseconds(3));
  const size_t freed = b.releaseIdle(1);
  CHECK(freed > 0 && b.capacity() < beforeIdle);
  CHECK(b.capacity() >= p.minCapacity);
  CHECK(b.peakMemory() == grownCap);

  AdaptiveBuffer stable(p);
  for (int i = 0; i < 1200; ++i) {
    const size_t n = (i & 1) ? 64 : 8192;
    Bytes chunk(n);
    fillPattern(chunk, static_cast<uint64_t>(i) * 4096);
    CHECK(stable.append(View(chunk)));
    CHECK(stable.consume(n) == n);
  }
  CHECK(stable.peakMemory() <= p.ceiling);
  CHECK(stable.resizeCount() <= 10);
  std::printf("[policy] ewma=%.1f peakMemory=%zu resizes=%llu grows=%llu shrinks=%llu\n",
              stable.ewmaChunk(), stable.peakMemory(),
              static_cast<unsigned long long>(stable.resizeCount()),
              static_cast<unsigned long long>(stable.growCount()),
              static_cast<unsigned long long>(stable.shrinkCount()));
}

void testBurstyTraffic() {
  BufferPolicy p;
  p.initialCapacity = 4096;
  p.minCapacity = 2048;
  p.ceiling = 128 * 1024;
  p.cooldownMs = 50;
  p.minSamples = 4;
  p.ewmaAlpha = 0.25;
  p.ewmaHorizon = 2.0;

  AdaptiveRingQueue q(p);
  Bytes expected;
  Bytes received;
  expected.reserve(12 * 1024 * 1024);
  received.reserve(12 * 1024 * 1024);

  for (int i = 0; i < 600; ++i) {

    const size_t n = (i & 1) ? (64 + static_cast<size_t>(i % 5) * 32)
                             : (16384 + static_cast<size_t>(i * 37) % 32768);
    Bytes chunk(n);
    fillPattern(chunk, expected.size());
    expected.insert(expected.end(), chunk.begin(), chunk.end());
    CHECK(q.push(View(chunk)));
    CHECK(q.accounting().capacityBytes <= p.ceiling);
    CHECK(q.peakMemory() <= p.ceiling);

    const size_t drainWant = q.size() / 2;
    size_t drained = 0;
    while (drained < drainWant) {
      const View v = q.pop(std::min(drainWant - drained, q.size()));
      if (v.empty()) break;
      received.insert(received.end(), v.data, v.data + v.size);
      drained += v.size;
    }
  }
  drainZeroCopy(q, received);

  CHECK(received.size() == expected.size());
  uint8_t h1[SHA256_DIGEST_LENGTH], h2[SHA256_DIGEST_LENGTH];
  digest(expected, h1);
  digest(received, h2);
  CHECK(std::memcmp(h1, h2, sizeof(h1)) == 0);
  CHECK(received == expected);

  const RingAccounting a = q.accounting();
  CHECK(a.peakMemoryBytes <= p.ceiling);
  CHECK(a.capacityBytes <= p.ceiling);
  CHECK(a.resizes <= 12);
  CHECK(a.bytesPushed == expected.size());
  CHECK(a.bytesPopped == expected.size());
  CHECK(q.ewmaChunk() > 0.0);
  std::printf("[bursty] bytes=%llu peakMemory=%zu peakQueued=%zu capacity=%zu "
              "ewmaChunk=%.1f resizes=%llu grows=%llu shrinks=%llu sha256=",
              static_cast<unsigned long long>(a.bytesPushed), a.peakMemoryBytes,
              a.peakQueuedBytes, a.capacityBytes, q.ewmaChunk(),
              static_cast<unsigned long long>(a.resizes),
              static_cast<unsigned long long>(a.grows),
              static_cast<unsigned long long>(a.shrinks));
  for (int i = 0; i < 8; ++i) std::printf("%02x", h1[i]);
  std::printf("\n");
}

void testBackpressureBlockingRelease() {
  BufferPolicy p;
  p.initialCapacity = 2048;
  p.minCapacity = 2048;
  p.ceiling = 32 * 1024;
  p.cooldownMs = 5000;
  p.minSamples = 100;

  AdaptiveRingQueue q(p);
  const size_t chunkSize = 8 * 1024;
  Bytes expected;
  Bytes received;
  expected.reserve(32 * chunkSize);
  received.reserve(32 * chunkSize);

  Bytes chunk(chunkSize);
  int prefill = 0;
  for (; prefill < 32; ++prefill) {
    fillPattern(chunk, expected.size());
    if (!q.push(View(chunk))) break;
    expected.insert(expected.end(), chunk.begin(), chunk.end());
  }
  CHECK(prefill >= 2);
  CHECK(q.backpressure());
  CHECK(q.wouldBackpressure(1024));
  CHECK(q.capacity() == p.ceiling);
  CHECK(q.peakMemory() == p.ceiling);

  fillPattern(chunk, expected.size());
  CHECK(!q.pushBlocking(View(chunk), 15));

  std::atomic<bool> producerDone{false};
  std::atomic<bool> producerOk{true};
  std::thread producer([&] {
    while (expected.size() < 32 * chunkSize) {
      Bytes part(chunkSize);
      fillPattern(part, expected.size());
      if (!q.pushBlocking(View(part), 0)) { producerOk = false; break; }
      expected.insert(expected.end(), part.begin(), part.end());
    }
    producerDone = true;
  });

  std::this_thread::sleep_for(std::chrono::milliseconds(20));
  CHECK(!producerDone.load());
  CHECK(q.backpressure());

  while (!producerDone.load() || !q.empty()) {
    drainCopy(q, received);
    std::this_thread::yield();
  }
  producer.join();
  CHECK(producerOk.load());
  CHECK(!q.backpressure());
  CHECK(received == expected);

  const RingAccounting a = q.accounting();
  CHECK(a.peakMemoryBytes <= p.ceiling);
  CHECK(a.backpressureEvents > 0);
  CHECK(a.bytesPushed == expected.size());
  CHECK(a.bytesPopped == expected.size());
  std::printf("[backpressure] bytes=%llu peakMemory=%zu backpressureEvents=%llu "
              "prefillChunks=%d\n",
              static_cast<unsigned long long>(a.bytesPushed), a.peakMemoryBytes,
              static_cast<unsigned long long>(a.backpressureEvents), prefill);
}

void testShrinkAndIdleRelease() {
  BufferPolicy p;
  p.initialCapacity = 4096;
  p.minCapacity = 1024;
  p.ceiling = 64 * 1024;
  p.ewmaAlpha = 0.5;
  p.ewmaDownAlpha = 0.25;
  p.ewmaHorizon = 1.0;
  p.cooldownMs = 0;
  p.minSamples = 3;

  AdaptiveRingQueue q(p);
  Bytes burst(40 * 1024);
  fillPattern(burst, 0);
  CHECK(q.push(View(burst)));
  const size_t grown = q.capacity();
  const size_t peak = q.peakMemory();
  CHECK(grown >= burst.size() && peak == grown);
  CHECK(q.peek().data != nullptr && q.peek().size == burst.size());
  Bytes received;
  drainZeroCopy(q, received);
  CHECK(received == burst);
  CHECK(q.empty());

  size_t lastCap = q.capacity();
  uint64_t monotonicShrinks = 0;
  for (int i = 0; i < 120; ++i) {
    Bytes small(64);
    fillPattern(small, static_cast<uint64_t>(i) * 64);
    CHECK(q.push(View(small)));
    const View v = q.pop();
    CHECK(v.size == small.size() && std::memcmp(v.data, small.data(), v.size) == 0);
    if (q.capacity() < lastCap) ++monotonicShrinks;
    lastCap = q.capacity();
    CHECK(q.capacity() >= p.minCapacity);
  }
  CHECK(q.accounting().shrinks >= 1);
  CHECK(q.accounting().resizes <= 10);
  CHECK(q.peakMemory() == peak);
  CHECK(q.ewmaChunk() < 1000.0);

  const size_t beforeIdle = q.capacity();
  CHECK(q.releaseIdle(60000) == 0);
  std::this_thread::sleep_for(std::chrono::milliseconds(3));
  const size_t freed = q.releaseIdle(1);
  CHECK(beforeIdle - freed == q.capacity());
  CHECK(q.capacity() == p.minCapacity);
  CHECK(q.peakMemory() == peak);
  std::printf("[shrink] grown=%zu shrunk=%zu peakMemory=%zu shrinks=%llu "
              "resizes=%llu ewmaChunk=%.1f idleFreed=%zu\n",
              grown, beforeIdle, peak,
              static_cast<unsigned long long>(q.accounting().shrinks),
              static_cast<unsigned long long>(q.accounting().resizes),
              q.ewmaChunk(), freed);
}

}

int main() {
  testAdaptiveBufferPolicy();
  testBurstyTraffic();
  testBackpressureBlockingRelease();
  testShrinkAndIdleRelease();
  std::printf("PASS: %d checks\n", checks);
  return 0;
}
