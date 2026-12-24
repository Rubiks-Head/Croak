#pragma once
#include "detail/testsupport/test_server.h"

namespace croak {
namespace relay {
namespace testsupport {
namespace h2 {

void serveH2(croak::ByteTransport& wire, intptr_t rawFd, TestHandler& ctx);

}
}
}
}
