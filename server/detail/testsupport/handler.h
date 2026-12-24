#pragma once
#include "detail/testsupport/test_server.h"

namespace croak {
namespace relay {
namespace testsupport {

TestResponse handleTestRequest(const std::string& method, const UrlSpec& u,
                               const croak::Headers& headers, const Bytes& body,
                               TestHandler& ctx);

Bytes largeBody(size_t bytes = 600 * 1024);

}
}
}
