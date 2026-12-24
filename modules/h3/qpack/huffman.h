#pragma once
#include "croak/buffer.h"
#include <cstddef>
#include <cstdint>
#include <string>

namespace croak {
namespace h3 {
namespace qpack {

bool huffmanDecode(View encoded, std::string& out);

}
}
}
