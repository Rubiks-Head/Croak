#include "plugins/detail/core/internal.h"
#include <algorithm>
#include <cstring>

namespace croak {
namespace plugins {
namespace detail {
namespace {

enum class FrameStyle { Cgt1, WtRelay, SampleTag };
constexpr char kSampleTag[] = "CROAK-CUSTOM";

class FramedTransport final : public croak::ByteTransport {
 public:
  FramedTransport(croak::ByteTransport& upstream, FrameStyle style)
      : up_(upstream), style_(style) {}

  bool send(View data) override {
    Bytes frame;
    if (style_ == FrameStyle::WtRelay) frame.push_back(0x00);
    if (style_ == FrameStyle::SampleTag) {
      append(frame, View(reinterpret_cast<const uint8_t*>(kSampleTag), sizeof(kSampleTag) - 1));
    }
    append(frame, View(writeVarint(data.size)));
    append(frame, data);
    return up_.send(View(frame));
  }

  int recv(uint8_t* dst, size_t max) override {
    if (max == 0) return 0;
    if (off_ == pending_.size()) {
      if (!nextFrame()) return eof_ ? 0 : -1;
      off_ = 0;
      if (pending_.empty()) return 0;
    }
    const size_t n = std::min(max, pending_.size() - off_);
    std::memcpy(dst, pending_.data() + off_, n);
    off_ += n;
    return static_cast<int>(n);
  }

 private:
  bool readExact(uint8_t* dst, size_t n) {
    size_t got = 0;
    while (got < n) {
      const int r = up_.recv(dst + got, n - got);
      if (r < 0) return false;
      if (r == 0) { eof_ = (got == 0); return false; }
      got += static_cast<size_t>(r);
    }
    return true;
  }

  bool readVarintFromUpstream(uint64_t& value) {
    uint8_t head = 0;
    if (!readExact(&head, 1)) return false;
    const size_t extra = size_t{1} << (head >> 6);
    Bytes v;
    v.push_back(head);
    if (extra > 1) {
      uint8_t tail[7] = {};
      if (!readExact(tail, extra - 1)) return false;
      v.insert(v.end(), tail, tail + extra - 1);
    }
    size_t used = 0;
    return croak::readVarint(View(v), value, used) && used == v.size();
  }

  bool nextFrame() {
    pending_.clear();
    if (style_ == FrameStyle::WtRelay) {
      uint8_t channel = 0;
      if (!readExact(&channel, 1)) return false;
      if (channel != 0x00 && channel != 0x01) return false;
    } else if (style_ == FrameStyle::SampleTag) {
      uint8_t tag[sizeof(kSampleTag) - 1] = {};
      if (!readExact(tag, sizeof(tag))) return false;
      if (std::memcmp(tag, kSampleTag, sizeof(tag)) != 0) return false;
    }
    uint64_t len = 0;
    if (!readVarintFromUpstream(len)) return false;
    if (len > 16 * 1024 * 1024) return false;
    pending_.resize(static_cast<size_t>(len));
    if (len && !readExact(pending_.data(), static_cast<size_t>(len))) return false;
    return true;
  }

  croak::ByteTransport& up_;
  FrameStyle style_;
  Bytes pending_;
  size_t off_ = 0;
  bool eof_ = false;
};

}

std::unique_ptr<croak::ByteTransport> makeCgt1Transport(croak::ByteTransport& upstream) {
  return std::make_unique<FramedTransport>(upstream, FrameStyle::Cgt1);
}

std::unique_ptr<croak::ByteTransport> makeWtRelayTransport(croak::ByteTransport& upstream) {
  return std::make_unique<FramedTransport>(upstream, FrameStyle::WtRelay);
}

std::unique_ptr<croak::ByteTransport> makeSampleCustomTransport(croak::ByteTransport& upstream) {
  return std::make_unique<FramedTransport>(upstream, FrameStyle::SampleTag);
}

}
}
}
