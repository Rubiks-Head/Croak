#pragma once

#include "croak/buffer.h"
#include "quic_frames.h"
#include <functional>

namespace croak {
namespace webtransport {
namespace detail {

std::function<void(View)>* activeDatagramSink();

class DatagramSinkScope {
 public:
  explicit DatagramSinkScope(const std::function<void(View)>& sink);
  ~DatagramSinkScope();
  DatagramSinkScope(const DatagramSinkScope&) = delete;
  DatagramSinkScope& operator=(const DatagramSinkScope&) = delete;
};

}
}
}
